//! Search by meaning: one pipeline for every surface (MCP `semantic_search`,
//! the web "by meaning" search). The adapters build a [`Viewer`] and the
//! filter criteria, hand over a ready query, and map the [`Outcome`] to their
//! own vocabulary (an error, a notice, JSON, HTML).

use std::sync::Arc;

use anyhow::{Context, Result};

use crate::keyring::Unlocked;
use crate::user_db::vectors::{has_candidates, passage, search as vector_search};
use crate::user_db::{Document, ListFilter, Viewer, get_document_text};

/// What the pipeline needs from the embedding model. The real model is
/// [`crate::embed::Engine`]; tests use a fake.
pub trait Embedder: Send + Sync + 'static {
    /// Whether a query could be embedded now. Never downloads, never waits
    /// for an inference. May touch the disk, so call it off the async threads.
    fn is_available(&self) -> bool;
    fn embed_query(&self, text: &str) -> Result<Vec<f32>>;
}

impl Embedder for crate::embed::Engine {
    fn is_available(&self) -> bool {
        crate::embed::Engine::is_available(self)
    }

    fn embed_query(&self, text: &str) -> Result<Vec<f32>> {
        crate::embed::Engine::embed_query(self, text)
    }
}

/// One document that matched: its best passage and the cosine score.
pub struct Hit {
    pub doc: Document,
    pub score: f32,
    pub passage: String,
}

pub enum Outcome {
    /// There is no model to search with: it is missing, or embedding the
    /// query failed (logged).
    Unavailable,
    /// Best matches first, at most the limit. Empty when nothing visible to
    /// the viewer is indexed or matches the criteria.
    Hits(Vec<Hit>),
}

/// Searches the documents `viewer` may see, under `criteria` (tags, dates;
/// the viewer's channel, cap and allow-list are applied here). Returns at most
/// `limit` hits, each with a passage of at most `passage_max` characters.
/// Tag names the viewer may not see are removed from the hits.
///
/// The model is never loaded when nothing visible is indexed: the answer
/// reveals nothing the viewer cannot see anyway.
pub async fn search(
    engine: Arc<dyn Embedder>,
    u: &Arc<Unlocked>,
    viewer: &Viewer,
    criteria: ListFilter,
    text: String,
    limit: usize,
    passage_max: usize,
) -> Result<Outcome> {
    let probe = engine.clone();
    let available = tokio::task::spawn_blocking(move || probe.is_available())
        .await
        .context("meaning search: model probe task")?;
    if !available {
        return Ok(Outcome::Unavailable);
    }

    let (v, un) = (viewer.clone(), u.clone());
    let scoped = tokio::task::spawn_blocking(move || {
        un.with_db(|c| -> Result<Option<ListFilter>> {
            let Some(f) = v.scoped(c, criteria)? else {
                return Ok(None);
            };
            Ok(has_candidates(c, &f)?.then_some(f))
        })
    })
    .await
    .context("meaning search: candidate task")?
    .context("meaning search: candidates")?;
    let Some(filter) = scoped else {
        return Ok(Outcome::Hits(Vec::new()));
    };

    let qv = match tokio::task::spawn_blocking(move || engine.embed_query(&text))
        .await
        .context("meaning search: embedding task")?
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "semantic query embedding failed");
            return Ok(Outcome::Unavailable);
        }
    };

    let (v, un) = (viewer.clone(), u.clone());
    let hits = tokio::task::spawn_blocking(move || {
        un.with_db(|c| -> Result<Vec<Hit>> {
            let found = vector_search(c, &qv, &filter, limit)?;
            let mut docs = Vec::with_capacity(found.len());
            let mut rest = Vec::with_capacity(found.len());
            for (doc, score, chunk) in found {
                let text = get_document_text(c, &doc.id)?.unwrap_or_default();
                rest.push((score, passage(&text, chunk.start, chunk.end, passage_max)));
                docs.push(doc);
            }
            v.redact_tags(c, docs.iter_mut())?;
            Ok(docs
                .into_iter()
                .zip(rest)
                .map(|(doc, (score, excerpt))| Hit {
                    doc,
                    score,
                    passage: excerpt,
                })
                .collect())
        })
    })
    .await
    .context("meaning search: search task")?
    .context("meaning search: vector search")?;
    Ok(Outcome::Hits(hits))
}

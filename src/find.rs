//! Finding documents for a viewer: the list, a word search or a search by
//! meaning, paged and sorted. The surfaces (web pages, MCP tools) build a
//! [`Request`] and render the [`Outcome`]; the viewer's scope, the paging
//! rule, the sort and the tag redaction are applied here, so a surface cannot
//! forget them.

use std::sync::Arc;

use anyhow::{Context, Result};

use crate::keyring::Unlocked;
use crate::meaning::{self, Embedder};
use crate::user_db::{Document, Level, ListFilter, Viewer, list_documents, search};

pub enum Mode {
    /// Everything the viewer may see.
    List,
    /// Full-text search (FTS5 syntax is the caller's text).
    Words(String),
    /// Search by meaning. Not paged: the best `limit` documents.
    Meaning {
        engine: Arc<dyn Embedder>,
        text: String,
        limit: usize,
        passage_max: usize,
    },
}

pub struct Request {
    pub mode: Mode,
    /// Tags, dates, transcription. The channel, cap and allow-list come from
    /// the viewer; the sort and the paging fields of this filter are ignored.
    pub criteria: ListFilter,
    /// Newest first instead of best first (words and meaning) or the default
    /// order (list, which is already newest first).
    pub newest: bool,
    /// Page size, for list and words.
    pub limit: usize,
    pub offset: usize,
}

/// A found document.
pub struct Found {
    pub doc: Document,
    /// The level the viewer sees it at (words only). Below `Full` means
    /// metadata only: no content snippet.
    pub level: Option<Level>,
    /// Words: the matching snippet with the FTS markers. Meaning: the
    /// passage. Only for documents readable at `Full`.
    pub snippet: Option<String>,
    /// Meaning only.
    pub score: Option<f32>,
}

pub enum Outcome {
    /// A search by meaning without a model (missing or failed).
    Unavailable,
    /// `has_next` is only ever true for list and words.
    Found { items: Vec<Found>, has_next: bool },
}

pub async fn find(u: &Arc<Unlocked>, viewer: &Viewer, req: Request) -> Result<Outcome> {
    let Request {
        mode,
        criteria,
        newest,
        limit,
        offset,
    } = req;
    match mode {
        Mode::Meaning {
            engine,
            text,
            limit: best,
            passage_max,
        } => {
            // Meaning is not paged: its own best-N is the only limit.
            let criteria = ListFilter {
                limit: 0,
                offset: 0,
                sort_newest: false,
                ..criteria
            };
            let hits = match meaning::search(engine, u, viewer, criteria, text, best, passage_max)
                .await?
            {
                meaning::Outcome::Unavailable => return Ok(Outcome::Unavailable),
                meaning::Outcome::Hits(h) => h,
            };
            let mut items: Vec<Found> = hits
                .into_iter()
                .map(|h| Found {
                    doc: h.doc,
                    level: None,
                    snippet: Some(h.passage),
                    score: Some(h.score),
                })
                .collect();
            if newest {
                // The best documents, then newest first among them.
                items.sort_by(|a, b| {
                    b.doc
                        .created_at
                        .cmp(&a.doc.created_at)
                        .then_with(|| a.doc.id.cmp(&b.doc.id))
                });
            }
            Ok(Outcome::Found {
                items,
                has_next: false,
            })
        }
        mode => {
            let (v, un) = (viewer.clone(), u.clone());
            let (items, has_next) = tokio::task::spawn_blocking(move || {
                un.with_db(|c| page(c, &v, mode, criteria, newest, limit, offset))
            })
            .await
            .context("find: task")?
            .context("find: query")?;
            Ok(Outcome::Found { items, has_next })
        }
    }
}

/// One page of the list or of a word search.
fn page(
    c: &rusqlite::Connection,
    viewer: &Viewer,
    mode: Mode,
    criteria: ListFilter,
    newest: bool,
    limit: usize,
    offset: usize,
) -> Result<(Vec<Found>, bool)> {
    let Some(mut f) = viewer.scoped(c, criteria)? else {
        return Ok((Vec::new(), false));
    };
    f.sort_newest = newest;
    // One extra row tells whether there is a next page.
    f.limit = u32::try_from(limit + 1).context("find: limit too large")?;
    f.offset = u32::try_from(offset).context("find: offset too large")?;
    let mut items: Vec<Found> = match mode {
        Mode::Words(text) => search(c, &text, &f)?
            .into_iter()
            .map(|h| Found {
                doc: h.doc,
                level: Some(h.level),
                snippet: h.snippet,
                score: None,
            })
            .collect(),
        Mode::List => list_documents(c, &f)?
            .into_iter()
            .map(|doc| Found {
                doc,
                level: None,
                snippet: None,
                score: None,
            })
            .collect(),
        Mode::Meaning { .. } => unreachable!("meaning is handled by the caller"),
    };
    let has_next = items.len() > limit;
    items.truncate(limit);
    viewer.redact_tags(c, items.iter_mut().map(|i| &mut i.doc))?;
    Ok((items, has_next))
}

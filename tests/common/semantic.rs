//! Helpers for tests of the search pipelines: a fake embedding model and
//! documents that are indexed for it without any model files.
#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use personal_media::embed::MODEL;
use personal_media::embed::chunk::Chunk;
use personal_media::keyring::Unlocked;
use personal_media::meaning::Embedder;
use personal_media::user_db::vectors::replace_vectors;
use personal_media::user_db::{
    Channel, Level, NewDocument, TextStatus, insert_document, set_document_access, set_text,
};

use super::TestApp;

/// A model that embeds every query to `vec` and counts how often it is asked.
pub struct Fake {
    pub available: bool,
    pub fail: bool,
    pub vec: Vec<f32>,
    pub embeds: AtomicUsize,
}

impl Fake {
    pub fn new(vec: Vec<f32>) -> Arc<Fake> {
        Arc::new(Fake {
            available: true,
            fail: false,
            vec,
            embeds: AtomicUsize::new(0),
        })
    }

    pub fn embeds(&self) -> usize {
        self.embeds.load(Ordering::SeqCst)
    }
}

impl Embedder for Fake {
    fn is_available(&self) -> bool {
        self.available
    }

    fn embed_query(&self, _: &str) -> anyhow::Result<Vec<f32>> {
        self.embeds.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            anyhow::bail!("model blew up");
        }
        Ok(self.vec.clone())
    }
}

pub fn setup() -> (TestApp, Arc<Unlocked>) {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    (t, u)
}

/// A document with text and one vector, indexed for semantic search.
/// A distinct fake hash per id (documents with equal hashes are duplicates).
fn sha_of(id: &str) -> [u8; 32] {
    let mut sha = [0u8; 32];
    for (i, b) in id.bytes().enumerate() {
        sha[i % 32] ^= b.wrapping_add(i as u8).wrapping_mul(31);
    }
    sha[31] = id.len() as u8;
    sha
}

pub fn doc(u: &Unlocked, id: &str, tags: &[&str], text: &str, vector: Vec<f32>) {
    doc_dated(u, id, tags, None, text, vector);
}

pub fn doc_dated(
    u: &Unlocked,
    id: &str,
    tags: &[&str],
    date: Option<&str>,
    text: &str,
    vector: Vec<f32>,
) {
    doc_at(u, id, tags, date, 100, text, vector);
}

/// [`doc`] with a date and a creation time.
pub fn doc_at(
    u: &Unlocked,
    id: &str,
    tags: &[&str],
    date: Option<&str>,
    created_at: i64,
    text: &str,
    vector: Vec<f32>,
) {
    u.with_db(|c| {
        insert_document(
            c,
            &NewDocument {
                id: id.into(),
                wrapped_dek: vec![1],
                original_filename: format!("{id}.txt"),
                title: id.into(),
                mime: "text/plain".into(),
                size: 1,
                sha256: sha_of(id),
                document_date: date.map(str::to_owned),
                tags: tags.iter().map(|t| t.to_string()).collect(),
                created_at,
            },
        )
        .unwrap();
        set_text(c, id, TextStatus::Done, Some(text), None, 1).unwrap();
        set_document_access(c, id, Channel::SemanticIndex, Some(Level::Full)).unwrap();
        let end = text.chars().count();
        replace_vectors(c, id, MODEL.name, &[(Chunk { start: 0, end }, vector)]).unwrap();
    });
}

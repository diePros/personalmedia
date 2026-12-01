//! Document dates found in a document's text: the detector's result, the rule
//! for when it may be written, the write after extraction and the one-time
//! backfill of documents stored before detection existed.
//!
//! The overwrite rule lives here and nowhere else: a detected date is written
//! only to a document that has no date and whose date nobody set or cleared
//! (`date_source` is NULL or `detected`). The backfill is one stepper with two
//! drivers: [`spawn_backfill`] (a thread started on unlock) and
//! [`run_backfill`] (to completion, for callers that want it finished).

use std::sync::Arc;

use anyhow::Result;
use rusqlite::{Connection, params};

use crate::keyring::Unlocked;
use crate::user_db::{get_setting, set_setting};

/// Documents per lock hold of the backfill.
const BACKFILL_BATCH: usize = 25;
/// Settings key and value that mark the one-time backfill as done.
const BACKFILL_KEY: &str = "date_backfill";
const BACKFILL_VALUE: &str = "v1";

/// The ISO date the finder picks from `text`, if any. Pure: call it before
/// taking the database lock.
pub fn detect(text: &str, today: time::Date) -> Option<String> {
    let date = crate::dates::detect_date(text, today)?;
    Some(format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    ))
}

/// Write a detected date if the overwrite rule allows it; returns whether it
/// was set. The check and the write are one statement, so a user's or AI's
/// date set meanwhile is never overwritten. The date is metadata: the search
/// index needs no rebuild.
pub fn set_detected(conn: &Connection, id: &str, iso: &str, now: i64) -> Result<bool> {
    let n = conn.execute(
        "UPDATE documents SET document_date = ?2, date_source = 'detected', updated_at = ?3
         WHERE id = ?1 AND document_date IS NULL
           AND (date_source IS NULL OR date_source = 'detected')",
        params![id, iso, now],
    )?;
    Ok(n > 0)
}

/// After extraction finished with text: detect (without the database lock),
/// then write under it. A failure is only logged; returns whether a date was
/// set.
pub fn on_extracted(u: &Unlocked, id: &str, text: &str) -> bool {
    let today = time::OffsetDateTime::now_utc().date();
    let Some(iso) = detect(text, today) else {
        return false;
    };
    match u.with_db(|c| set_detected(c, id, &iso, now_secs())) {
        Ok(set) => {
            if set {
                tracing::info!(doc_id = %id, "document date found in text");
            }
            set
        }
        Err(e) => {
            tracing::warn!(doc_id = %id, error = %e, "date detection failed");
            false
        }
    }
}

/// Where the backfill stands between steps.
#[derive(Debug, Default)]
pub struct Backfill {
    after: String,
}

/// What one [`Backfill::step`] did.
#[derive(Debug, PartialEq, Eq)]
pub struct Progress {
    /// Documents dated by this step.
    pub set: usize,
    /// The last batch was written and the done marker is stored (also true
    /// when the backfill had already run).
    pub done: bool,
}

impl Backfill {
    pub fn new() -> Backfill {
        Backfill::default()
    }

    /// One batch: read under the lock, detect without it, write under it
    /// again (the marker goes in with the last batch). Dateless documents
    /// with OCR text only; transcriptions are left to the AI, as in the live
    /// path. Does nothing once the marker is stored.
    pub fn step(&mut self, u: &Unlocked, today: time::Date, now: i64) -> Result<Progress> {
        let (rows, next) = u.with_db(|c| read_batch(c, &self.after, BACKFILL_BATCH))?;
        let dates: Vec<(String, String)> = rows
            .iter()
            .filter_map(|(id, text)| Some((id.clone(), detect(text, today)?)))
            .collect();
        let last = next.is_none();
        let set = u.with_db(|c| -> Result<usize> {
            let mut set = 0;
            for (id, iso) in &dates {
                if set_detected(c, id, iso, now)? {
                    set += 1;
                }
            }
            if last {
                set_setting(c, BACKFILL_KEY, BACKFILL_VALUE)?;
            }
            Ok(set)
        })?;
        if let Some(id) = next {
            self.after = id;
        }
        Ok(Progress { set, done: last })
    }
}

/// The whole backfill on the calling thread; returns how many documents were
/// dated (zero, with nothing touched, when it already ran).
pub fn run_backfill(u: &Unlocked, today: time::Date, now: i64) -> Result<usize> {
    let mut backfill = Backfill::new();
    let mut total = 0;
    loop {
        let p = backfill.step(u, today, now)?;
        total += p.set;
        if p.done {
            return Ok(total);
        }
    }
}

/// Run the backfill on its own thread so login never waits for it. The thread
/// holds only a `Weak`: once the user is locked out it stops (without the done
/// marker, so it resumes at the next unlock) instead of keeping the keys alive.
pub fn spawn_backfill(u: &Arc<Unlocked>) {
    let weak = Arc::downgrade(u);
    let spawned = std::thread::Builder::new()
        .name("date-backfill".into())
        .spawn(move || {
            let today = time::OffsetDateTime::now_utc().date();
            let mut backfill = Backfill::new();
            loop {
                let Some(u) = weak.upgrade() else { return };
                let step = backfill.step(&u, today, now_secs());
                drop(u);
                match step {
                    Ok(Progress { done: true, .. }) => return,
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "date backfill failed");
                        return;
                    }
                }
            }
        });
    if let Err(e) = spawned {
        tracing::warn!(error = %e, "could not start date backfill");
    }
}

/// Up to `limit` dateless documents with OCR text and `id > after`, in id
/// order, and the id to continue after (`None` on the last batch or when the
/// backfill already ran).
#[allow(clippy::type_complexity)]
fn read_batch(
    conn: &Connection,
    after: &str,
    limit: usize,
) -> Result<(Vec<(String, String)>, Option<String>)> {
    if get_setting(conn, BACKFILL_KEY)?.as_deref() == Some(BACKFILL_VALUE) {
        return Ok((Vec::new(), None));
    }
    let mut stmt = conn.prepare(
        "SELECT d.id, t.content FROM documents d
         JOIN document_text t ON t.document_id = d.id
         WHERE d.id > ?1 AND d.document_date IS NULL
           AND (d.date_source IS NULL OR d.date_source = 'detected')
           AND d.text_source != 'transcription'
         ORDER BY d.id LIMIT ?2",
    )?;
    let rows: Vec<(String, String)> = stmt
        .query_map(params![after, limit as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let next = (rows.len() >= limit)
        .then(|| rows.last().map(|(id, _)| id.clone()))
        .flatten();
    Ok((rows, next))
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

//! Folder registry (`folders`): the folder paths the user has created, so an
//! empty folder survives without a document in it.

use anyhow::Result;
use rusqlite::{Connection, params};

/// Registers `path` (already validated by `crate::folders`). Idempotent.
pub fn create_folder(conn: &Connection, path: &str) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO folders(path) VALUES (?1)",
        params![path],
    )?;
    Ok(())
}

/// All registered folder paths, sorted.
pub fn list_registry(conn: &Connection) -> Result<Vec<String>> {
    let mut st = conn.prepare("SELECT path FROM folders ORDER BY path")?;
    let rows = st.query_map([], |r| r.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

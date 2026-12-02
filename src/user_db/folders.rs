//! Folder registry (`folders`): the folder paths the user has created, so an
//! empty folder survives without a document in it.

use std::collections::{BTreeMap, HashSet};

use anyhow::Result;
use rusqlite::{Connection, params};

use super::documents::{ListFilter, list_tags, visible_doc_tags};

/// A direct child folder with its subtree document count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderEntry {
    pub path: String,
    pub name: String,
    pub count: usize,
}

/// `(path, parent)` for each folder implied by `raw`: its prefixes when it is a
/// clean folder path, otherwise (a stray slash or space already in the db) the
/// raw name as a single root folder.
fn implied_folders(raw: &str) -> Vec<(String, Option<String>)> {
    if crate::folders::validate_path(raw).as_deref() != Ok(raw) {
        return vec![(raw.to_string(), None)];
    }
    let mut out = Vec::new();
    let mut end = 0;
    for seg in raw.split('/') {
        end += seg.len() + usize::from(end > 0);
        let path = &raw[..end];
        out.push((
            path.to_string(),
            crate::folders::parent(path).map(String::from),
        ));
    }
    out
}

/// Every folder with its parent and the visible documents at or below it.
fn folder_tree(
    conn: &Connection,
    f: &ListFilter,
) -> Result<BTreeMap<String, (Option<String>, HashSet<String>)>> {
    let mut tree: BTreeMap<String, (Option<String>, HashSet<String>)> = BTreeMap::new();
    let names = list_tags(conn)?
        .into_iter()
        .map(|(_, n)| n)
        .chain(list_registry(conn)?);
    for name in names {
        for (path, parent) in implied_folders(&name) {
            tree.entry(path).or_insert((parent, HashSet::new()));
        }
    }
    for (doc, tag) in visible_doc_tags(conn, f)? {
        for (path, _) in implied_folders(&tag) {
            if let Some((_, docs)) = tree.get_mut(&path) {
                docs.insert(doc.clone());
            }
        }
    }
    Ok(tree)
}

/// The direct child folders of `parent` (`None` = root), sorted by name. A
/// folder exists if it is a prefix of any tag (visible or not) or a registry
/// path; `count` is the distinct documents visible under `f` at or below it.
pub fn folder_entries(
    conn: &Connection,
    f: &ListFilter,
    parent: Option<&str>,
) -> Result<Vec<FolderEntry>> {
    Ok(folder_tree(conn, f)?
        .into_iter()
        .filter(|(_, (p, _))| p.as_deref() == parent)
        .map(|(path, (p, docs))| FolderEntry {
            // A root folder is its whole path (a stray-slash tag keeps its slash).
            name: match p {
                Some(p) => path[p.len() + 1..].to_string(),
                None => path.clone(),
            },
            path,
            count: docs.len(),
        })
        .collect::<Vec<_>>())
}

/// Every existing folder path, sorted (for the folder picker).
pub fn all_folder_paths(conn: &Connection) -> Result<Vec<String>> {
    let f = ListFilter::default();
    Ok(folder_tree(conn, &f)?.into_keys().collect())
}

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

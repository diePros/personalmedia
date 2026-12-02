//! Folder registry (`folders`): the folder paths the user has created, so an
//! empty folder survives without a document in it.

use std::collections::{BTreeMap, HashSet};

use anyhow::Result;
use rusqlite::{Connection, params};

use super::documents::{ListFilter, list_tags, reindex, visible_doc_tags};
use super::meta::list_token_meta;
use crate::folders::{MAX_DEPTH, MAX_PATH_CHARS, PathError, is_within, validate_path};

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

type FolderTree = BTreeMap<String, (Option<String>, HashSet<String>)>;

/// Every folder with its parent and the visible documents at or below it.
fn folder_tree(conn: &Connection, f: &ListFilter) -> Result<FolderTree> {
    let mut tree = FolderTree::new();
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

#[derive(Debug)]
pub enum FolderError {
    Invalid(PathError),
    /// The target lies at or below the folder being moved.
    IntoItself,
    NotFound,
    /// A tag at or below the folder still has documents.
    NotEmpty,
    /// Deleting would remove a tag these tokens' allow-lists name.
    BlockedByTokens(Vec<String>),
    Db(anyhow::Error),
}

impl From<anyhow::Error> for FolderError {
    fn from(e: anyhow::Error) -> Self {
        FolderError::Db(e)
    }
}

impl From<rusqlite::Error> for FolderError {
    fn from(e: rusqlite::Error) -> Self {
        FolderError::Db(e.into())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RenameOutcome {
    /// `tags` tag rows were renamed or merged.
    Done { tags: usize },
    /// `to` already exists as a folder (a tag or registry path at or below
    /// it), so the rename merges into it; `documents` carry a tag that merges
    /// into an existing tag (0 when only the folders merge).
    NeedsConfirm { documents: usize },
    /// A merge would delete a tag these tokens' allow-lists name.
    BlockedByTokens(Vec<String>),
}

/// Tags `(id, name)` at or below `path`.
fn tags_within(conn: &Connection, path: &str) -> Result<Vec<(i64, String)>> {
    Ok(list_tags(conn)?
        .into_iter()
        .filter(|(_, n)| is_within(n, path))
        .collect())
}

/// Distinct documents carrying any of `tag_ids`.
fn documents_on(conn: &Connection, tag_ids: &[i64]) -> Result<Vec<String>> {
    let mut st = conn.prepare_cached("SELECT document_id FROM document_tags WHERE tag_id = ?1")?;
    let mut out: Vec<String> = Vec::new();
    for id in tag_ids {
        for doc in st.query_map([id], |r| r.get::<_, String>(0))? {
            let doc = doc?;
            if !out.contains(&doc) {
                out.push(doc);
            }
        }
    }
    Ok(out)
}

/// Names of the tokens whose tag allow-list names any of `tag_ids`.
fn tokens_naming(conn: &Connection, tag_ids: &[i64]) -> Result<Vec<String>> {
    Ok(list_token_meta(conn)?
        .into_iter()
        .filter(|t| {
            t.scope
                .tags
                .as_ref()
                .is_some_and(|ids| ids.iter().any(|id| tag_ids.contains(id)))
        })
        .map(|t| t.name)
        .collect())
}

/// The length and depth caps of a folder path, for `new`, the rewrite of
/// `old`. A cap is only enforced when the rename makes the name worse: a tag
/// already over it (lenient tag writes are not depth-capped) may still move
/// sideways or up. Empty segments are not checked: a legacy stray-slash name
/// keeps its shape.
fn check_caps(new: &str, old: &str) -> Result<(), FolderError> {
    let chars = |p: &str| p.chars().count();
    let depth = |p: &str| p.split('/').count();
    if chars(new) > MAX_PATH_CHARS && chars(new) > chars(old) {
        return Err(FolderError::Invalid(PathError::TooLong));
    }
    if depth(new) > MAX_DEPTH && depth(new) > depth(old) {
        return Err(FolderError::Invalid(PathError::TooDeep));
    }
    Ok(())
}

/// Moves or renames folder `from` (an exact existing name, so a legacy
/// malformed tag can be fixed) to `to`, rewriting every tag and registry path
/// at or below it. When `to` already exists as a folder (other than through
/// `from` itself) the rename needs `confirmed`; a rewritten name that already
/// exists merges into that tag, refused while a token's allow-list names the
/// tag that would disappear. Refused if a rewritten name would exceed the
/// path caps and is longer or deeper than before. Renamed tags keep their
/// ids. One transaction.
pub fn rename_folder(
    conn: &Connection,
    from: &str,
    to: &str,
    confirmed: bool,
) -> Result<RenameOutcome, FolderError> {
    let to = validate_path(to).map_err(FolderError::Invalid)?;
    if is_within(&to, from) {
        return Err(FolderError::IntoItself);
    }
    let rewrite = |name: &str| format!("{to}{}", &name[from.len()..]);
    let tx = conn.unchecked_transaction()?;
    let mut sources = tags_within(&tx, from)?;
    let registry: Vec<String> = list_registry(&tx)?
        .into_iter()
        .filter(|p| is_within(p, from))
        .collect();
    if sources.is_empty() && registry.is_empty() {
        return Err(FolderError::NotFound);
    }
    for name in sources.iter().map(|(_, n)| n).chain(&registry) {
        check_caps(&rewrite(name), name)?;
    }
    // A merge target is a tag that stays where it is; a source can only be
    // hit by another source's new name when moving up (`A/B` to `A`).
    let staying: BTreeMap<String, i64> = list_tags(&tx)?
        .into_iter()
        .filter(|(_, n)| !is_within(n, from))
        .map(|(id, n)| (n, id))
        .collect();
    let merges: Vec<(i64, i64)> = sources
        .iter()
        .filter_map(|(id, n)| staying.get(&rewrite(n)).map(|t| (*id, *t)))
        .collect();
    // `to` already exists as a folder in its own right: a staying tag or a
    // registry path at or below it. What only the moved folder implies does
    // not count, so moving `A/B` up to an otherwise empty `A` just moves.
    let target_exists = staying.keys().any(|n| is_within(n, &to))
        || list_registry(&tx)?
            .iter()
            .any(|p| is_within(p, &to) && !is_within(p, from));
    let merged: Vec<i64> = merges.iter().map(|(s, _)| *s).collect();
    if (target_exists || !merges.is_empty()) && !confirmed {
        return Ok(RenameOutcome::NeedsConfirm {
            documents: documents_on(&tx, &merged)?.len(),
        });
    }
    let blocking = tokens_naming(&tx, &merged)?;
    if !blocking.is_empty() {
        return Ok(RenameOutcome::BlockedByTokens(blocking));
    }
    let ids: Vec<i64> = sources.iter().map(|(id, _)| *id).collect();
    let affected = documents_on(&tx, &ids)?;
    for (source, target) in &merges {
        tx.execute(
            "INSERT OR IGNORE INTO document_tags(document_id, tag_id)
             SELECT document_id, ?2 FROM document_tags WHERE tag_id = ?1",
            params![source, target],
        )?;
        tx.execute("DELETE FROM document_tags WHERE tag_id = ?1", [source])?;
        tx.execute("DELETE FROM tags WHERE id = ?1", [source])?;
    }
    // Shortest first: moving up, a new name can equal a shorter source's old
    // name, which by then has already moved away.
    sources.retain(|(id, _)| !merges.iter().any(|(s, _)| s == id));
    sources.sort_by_key(|(_, n)| n.len());
    for (id, name) in &sources {
        tx.execute(
            "UPDATE tags SET name = ?1 WHERE id = ?2",
            params![rewrite(name), id],
        )?;
    }
    for path in &registry {
        tx.execute("DELETE FROM folders WHERE path = ?1", [path])?;
    }
    for path in &registry {
        tx.execute(
            "INSERT OR IGNORE INTO folders(path) VALUES (?1)",
            [rewrite(path)],
        )?;
    }
    for doc in &affected {
        reindex(&tx, doc)?;
    }
    tx.commit()?;
    Ok(RenameOutcome::Done {
        tags: merges.len() + sources.len(),
    })
}

/// Deletes an empty folder: its registry paths and unused tags at or below
/// `path`. Refused while any tag there still has a document, or while a
/// token's allow-list names one of those tags.
pub fn delete_folder(conn: &Connection, path: &str) -> Result<(), FolderError> {
    let tx = conn.unchecked_transaction()?;
    let tags = tags_within(&tx, path)?;
    let ids: Vec<i64> = tags.iter().map(|(id, _)| *id).collect();
    if !documents_on(&tx, &ids)?.is_empty() {
        return Err(FolderError::NotEmpty);
    }
    let registry: Vec<String> = list_registry(&tx)?
        .into_iter()
        .filter(|p| is_within(p, path))
        .collect();
    if tags.is_empty() && registry.is_empty() {
        return Err(FolderError::NotFound);
    }
    let blocking = tokens_naming(&tx, &ids)?;
    if !blocking.is_empty() {
        return Err(FolderError::BlockedByTokens(blocking));
    }
    for p in &registry {
        tx.execute("DELETE FROM folders WHERE path = ?1", [p])?;
    }
    for id in &ids {
        tx.execute("DELETE FROM tags WHERE id = ?1", [id])?;
    }
    tx.commit()?;
    Ok(())
}

use personal_media::crypto::Key32;
use personal_media::documents::{Edit, edit_document};
use personal_media::folders::PathError;
use personal_media::user_db::*;
use rusqlite::Connection;

fn raw_conn(path: &std::path::Path) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex::encode([7u8; 32])))
        .unwrap();
    conn
}

fn db() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let conn = open_user_db(&dir.path().join("index.db"), &Key32::from_bytes([7; 32])).unwrap();
    (dir, conn)
}

#[test]
fn registry_roundtrip_is_idempotent() {
    let (_dir, conn) = db();
    create_folder(&conn, "A/B").unwrap();
    create_folder(&conn, "A/B").unwrap();
    assert_eq!(list_registry(&conn).unwrap(), ["A/B"]);
}

#[test]
fn old_database_migrates_to_v6() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("index.db");
    {
        // A real v5 database: v1 through v5 migrations.
        let conn = raw_conn(&path);
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.execute_batch("PRAGMA user_version = 1;").unwrap();
        conn.execute_batch(MIGRATION_V2).unwrap();
        conn.execute_batch(MIGRATION_V3).unwrap();
        conn.execute_batch(MIGRATION_V4).unwrap();
        conn.execute_batch(MIGRATION_V5).unwrap();
        let v: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 5);
    }
    let conn = open_user_db(&path, &Key32::from_bytes([7; 32])).unwrap();
    let v: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, 6);
    create_folder(&conn, "Finance").unwrap();
    assert_eq!(list_registry(&conn).unwrap(), ["Finance"]);
}

fn doc_with(conn: &Connection, id: &str, tags: &[&str]) {
    insert_document(
        conn,
        &NewDocument {
            id: id.into(),
            wrapped_dek: vec![0; 4],
            original_filename: format!("{id}.pdf"),
            title: id.into(),
            mime: "application/pdf".into(),
            size: 1,
            sha256: [id.len() as u8; 32],
            document_date: None,
            tags: tags.iter().map(|t| t.to_string()).collect(),
            created_at: 1,
        },
    )
    .unwrap();
}

fn entries(conn: &Connection, parent: Option<&str>) -> Vec<(String, String, usize)> {
    let f = Viewer::web().filter();
    folder_entries(conn, &f, parent)
        .unwrap()
        .into_iter()
        .map(|e| (e.path, e.name, e.count))
        .collect()
}

fn row(p: &str, n: &str, c: usize) -> (String, String, usize) {
    (p.into(), n.into(), c)
}

#[test]
fn root_lists_top_level_with_subtree_counts() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["Finance/Taxes/2024", "Finance/Taxes/2023"]);
    doc_with(&conn, "bb", &["Finance/Taxes/2023"]);
    doc_with(&conn, "ccc", &["Finance"]);
    doc_with(&conn, "dddd", &["Home"]);
    assert_eq!(
        entries(&conn, None),
        [row("Finance", "Finance", 3), row("Home", "Home", 1)]
    );
    assert_eq!(
        entries(&conn, Some("Finance")),
        [row("Finance/Taxes", "Taxes", 2)]
    );
}

#[test]
fn children_of_a_folder() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["Finance/Taxes/2024"]);
    doc_with(&conn, "bb", &["Finance/Bank"]);
    assert_eq!(
        entries(&conn, Some("Finance")),
        [
            row("Finance/Bank", "Bank", 1),
            row("Finance/Taxes", "Taxes", 1)
        ]
    );
    assert_eq!(
        entries(&conn, Some("Finance/Taxes")),
        [row("Finance/Taxes/2024", "2024", 1)]
    );
}

#[test]
fn registry_only_folder_appears_with_zero() {
    let (_d, conn) = db();
    create_folder(&conn, "Empty/Inner").unwrap();
    assert_eq!(entries(&conn, None), [row("Empty", "Empty", 0)]);
    assert_eq!(
        entries(&conn, Some("Empty")),
        [row("Empty/Inner", "Inner", 0)]
    );
    assert_eq!(all_folder_paths(&conn).unwrap(), ["Empty", "Empty/Inner"]);
}

#[test]
fn hidden_document_not_counted_but_folder_appears() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["Secret/Box"]);
    set_document_access(&conn, "a", Channel::Web, Some(Level::Off)).unwrap();
    assert_eq!(entries(&conn, None), [row("Secret", "Secret", 0)]);
    assert_eq!(
        entries(&conn, Some("Secret")),
        [row("Secret/Box", "Box", 0)]
    );
}

#[test]
fn legacy_tag_with_stray_slash_is_listed_by_raw_name() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["plain"]);
    conn.execute("INSERT INTO tags(name) VALUES ('A/')", [])
        .unwrap();
    conn.execute(
        "INSERT INTO document_tags(document_id, tag_id) SELECT 'a', id FROM tags WHERE name = 'A/'",
        [],
    )
    .unwrap();
    assert_eq!(
        entries(&conn, None),
        [row("A/", "A/", 1), row("plain", "plain", 1)]
    );
}

fn tag_id(conn: &Connection, name: &str) -> Option<i64> {
    list_tags(conn)
        .unwrap()
        .into_iter()
        .find(|(_, n)| n == name)
        .map(|(id, _)| id)
}

fn tag_names(conn: &Connection) -> Vec<String> {
    list_tags(conn)
        .unwrap()
        .into_iter()
        .map(|(_, n)| n)
        .collect()
}

fn doc_tags(conn: &Connection, id: &str) -> Vec<String> {
    get_document(conn, id).unwrap().unwrap().tags
}

fn hit_ids(conn: &Connection, q: &str) -> Vec<String> {
    search(conn, q, &Viewer::web().filter())
        .unwrap()
        .into_iter()
        .map(|h| h.doc.id)
        .collect()
}

#[test]
fn rename_moves_subtree_and_keeps_tag_ids() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["Old/Sub", "Old", "Older"]);
    let sub = tag_id(&conn, "Old/Sub").unwrap();
    let old = tag_id(&conn, "Old").unwrap();
    let out = rename_folder(&conn, "Old", "New/Place", false).unwrap();
    assert_eq!(out, RenameOutcome::Done { tags: 2 });
    assert_eq!(tag_id(&conn, "New/Place/Sub"), Some(sub));
    assert_eq!(tag_id(&conn, "New/Place"), Some(old));
    // `Older` is not inside `Old` (segment-aware).
    assert_eq!(tag_names(&conn), ["New/Place", "New/Place/Sub", "Older"]);
    assert_eq!(
        doc_tags(&conn, "a"),
        ["New/Place", "New/Place/Sub", "Older"]
    );
}

#[test]
fn rename_updates_search() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["Steuerkram"]);
    assert_eq!(hit_ids(&conn, "steuerkram"), ["a"]);
    rename_folder(&conn, "Steuerkram", "Finanzamt", false).unwrap();
    assert_eq!(hit_ids(&conn, "finanzamt"), ["a"]);
    assert!(hit_ids(&conn, "steuerkram").is_empty());
}

#[test]
fn rename_into_itself_refused() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["A/B"]);
    assert!(matches!(
        rename_folder(&conn, "A", "A/B", true),
        Err(FolderError::IntoItself)
    ));
    assert!(matches!(
        rename_folder(&conn, "A", "A", true),
        Err(FolderError::IntoItself)
    ));
    assert!(matches!(
        rename_folder(&conn, "A", "A//", true),
        Err(FolderError::Invalid(_))
    ));
    assert!(matches!(
        rename_folder(&conn, "Nope", "X", true),
        Err(FolderError::NotFound)
    ));
    assert_eq!(tag_names(&conn), ["A/B"]);
}

#[test]
fn rename_onto_existing_needs_confirm_then_merges() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["Src/X"]);
    doc_with(&conn, "bb", &["Src/X", "Src/Y"]);
    doc_with(&conn, "ccc", &["Dst/X"]);
    let y = tag_id(&conn, "Src/Y").unwrap();
    let dst_x = tag_id(&conn, "Dst/X").unwrap();
    assert_eq!(
        rename_folder(&conn, "Src", "Dst", false).unwrap(),
        RenameOutcome::NeedsConfirm { documents: 2 }
    );
    assert_eq!(tag_names(&conn), ["Dst/X", "Src/X", "Src/Y"]);
    assert_eq!(
        rename_folder(&conn, "Src", "Dst", true).unwrap(),
        RenameOutcome::Done { tags: 2 }
    );
    assert_eq!(tag_names(&conn), ["Dst/X", "Dst/Y"]);
    assert_eq!(tag_id(&conn, "Dst/X"), Some(dst_x));
    assert_eq!(tag_id(&conn, "Dst/Y"), Some(y));
    assert_eq!(doc_tags(&conn, "a"), ["Dst/X"]);
    assert_eq!(doc_tags(&conn, "bb"), ["Dst/X", "Dst/Y"]);
    let mut hits = hit_ids(&conn, "dst");
    hits.sort();
    assert_eq!(hits, ["a", "bb", "ccc"]);
    assert!(hit_ids(&conn, "src").is_empty());
}

#[test]
fn merge_with_doc_carrying_both_tags_dedupes() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["Src", "Dst"]);
    assert_eq!(
        rename_folder(&conn, "Src", "Dst", true).unwrap(),
        RenameOutcome::Done { tags: 1 }
    );
    assert_eq!(tag_names(&conn), ["Dst"]);
    assert_eq!(doc_tags(&conn, "a"), ["Dst"]);
}

#[test]
fn merge_blocked_by_token_names_it() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["Src/X"]);
    doc_with(&conn, "bb", &["Dst/X"]);
    let src = tag_id(&conn, "Src/X").unwrap();
    insert_token_meta(
        &conn,
        &TokenMeta {
            id: "tok1".into(),
            name: "claude".into(),
            scope: TokenScope {
                access: Access::Read,
                content: Content::FullText,
                tags: Some(vec![src]),
            },
            created_at: 1,
            last_used_at: None,
            grant: None,
        },
    )
    .unwrap();
    assert_eq!(
        rename_folder(&conn, "Src", "Dst", true).unwrap(),
        RenameOutcome::BlockedByTokens(vec!["claude".into()])
    );
    assert_eq!(tag_names(&conn), ["Dst/X", "Src/X"]);
    assert_eq!(tag_id(&conn, "Src/X"), Some(src));
    assert_eq!(doc_tags(&conn, "a"), ["Src/X"]);
}

#[test]
fn rename_of_registry_only_folder() {
    let (_d, conn) = db();
    create_folder(&conn, "Empty/Inner").unwrap();
    create_folder(&conn, "Elsewhere").unwrap();
    assert_eq!(
        rename_folder(&conn, "Empty", "Moved", false).unwrap(),
        RenameOutcome::Done { tags: 0 }
    );
    assert_eq!(list_registry(&conn).unwrap(), ["Elsewhere", "Moved/Inner"]);
    // Onto an existing registry folder: `Other` exists, so it asks first
    // (no document is affected); confirmed, the paths become one row.
    create_folder(&conn, "Other/Inner").unwrap();
    assert_eq!(
        rename_folder(&conn, "Moved", "Other", false).unwrap(),
        RenameOutcome::NeedsConfirm { documents: 0 }
    );
    rename_folder(&conn, "Moved", "Other", true).unwrap();
    assert_eq!(list_registry(&conn).unwrap(), ["Elsewhere", "Other/Inner"]);
}

#[test]
fn rename_onto_folder_existing_only_below_needs_confirm() {
    // No tag is named `B`, but `B/x` makes `B` an existing folder.
    let (_d, conn) = db();
    doc_with(&conn, "a", &["A/y"]);
    doc_with(&conn, "bb", &["B/x"]);
    assert_eq!(
        rename_folder(&conn, "A", "B", false).unwrap(),
        RenameOutcome::NeedsConfirm { documents: 0 }
    );
    assert_eq!(tag_names(&conn), ["A/y", "B/x"]);
    assert_eq!(
        rename_folder(&conn, "A", "B", true).unwrap(),
        RenameOutcome::Done { tags: 1 }
    );
    assert_eq!(tag_names(&conn), ["B/x", "B/y"]);
}

#[test]
fn rename_onto_registry_only_folder_needs_confirm() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["A"]);
    create_folder(&conn, "B").unwrap();
    assert_eq!(
        rename_folder(&conn, "A", "B", false).unwrap(),
        RenameOutcome::NeedsConfirm { documents: 0 }
    );
    assert_eq!(doc_tags(&conn, "a"), ["A"]);
    rename_folder(&conn, "A", "B", true).unwrap();
    assert_eq!(doc_tags(&conn, "a"), ["B"]);
}

#[test]
fn rename_up_onto_ancestor_with_other_content_needs_confirm() {
    // `A` holds more than the moved folder (`A/C`), so it exists on its own.
    let (_d, conn) = db();
    doc_with(&conn, "a", &["A/B"]);
    doc_with(&conn, "bb", &["A/C"]);
    assert_eq!(
        rename_folder(&conn, "A/B", "A", false).unwrap(),
        RenameOutcome::NeedsConfirm { documents: 0 }
    );
}

#[test]
fn legacy_malformed_tag_can_be_renamed() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["plain"]);
    conn.execute("INSERT INTO tags(name) VALUES ('A/')", [])
        .unwrap();
    conn.execute(
        "INSERT INTO document_tags(document_id, tag_id) SELECT 'a', id FROM tags WHERE name = 'A/'",
        [],
    )
    .unwrap();
    let id = tag_id(&conn, "A/").unwrap();
    assert_eq!(
        rename_folder(&conn, "A/", "A", false).unwrap(),
        RenameOutcome::Done { tags: 1 }
    );
    assert_eq!(tag_id(&conn, "A"), Some(id));
    assert_eq!(doc_tags(&conn, "a"), ["A", "plain"]);
}

#[test]
fn delete_refuses_folder_with_documents() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["Full/Deep"]);
    create_folder(&conn, "Full/Empty").unwrap();
    assert!(matches!(
        delete_folder(&conn, "Full"),
        Err(FolderError::NotEmpty)
    ));
    assert_eq!(tag_names(&conn), ["Full/Deep"]);
    assert_eq!(list_registry(&conn).unwrap(), ["Full/Empty"]);
}

#[test]
fn delete_empty_registry_folder() {
    let (_d, conn) = db();
    create_folder(&conn, "Gone/Inner").unwrap();
    create_folder(&conn, "Gone").unwrap();
    create_folder(&conn, "Gonezo").unwrap();
    // An unused tag below it goes too.
    conn.execute("INSERT INTO tags(name) VALUES ('Gone/Unused')", [])
        .unwrap();
    delete_folder(&conn, "Gone").unwrap();
    assert_eq!(list_registry(&conn).unwrap(), ["Gonezo"]);
    assert!(tag_names(&conn).is_empty());
    assert!(matches!(
        delete_folder(&conn, "Gone"),
        Err(FolderError::NotFound)
    ));
}

#[test]
fn rename_up_onto_own_ancestor_shifts_subtree() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["A/B", "A/B/B"]);
    let ab = tag_id(&conn, "A/B").unwrap();
    let abb = tag_id(&conn, "A/B/B").unwrap();
    assert_eq!(
        rename_folder(&conn, "A/B", "A", false).unwrap(),
        RenameOutcome::Done { tags: 2 }
    );
    assert_eq!(tag_id(&conn, "A"), Some(ab));
    assert_eq!(tag_id(&conn, "A/B"), Some(abb));
    assert_eq!(doc_tags(&conn, "a"), ["A", "A/B"]);
}

fn add_token(conn: &Connection, id: &str, name: &str, tags: Vec<i64>) {
    insert_token_meta(
        conn,
        &TokenMeta {
            id: id.into(),
            name: name.into(),
            scope: TokenScope {
                access: Access::Read,
                content: Content::FullText,
                tags: Some(tags),
            },
            created_at: 1,
            last_used_at: None,
            grant: None,
        },
    )
    .unwrap();
}

#[test]
fn delete_refused_while_token_names_an_unused_tag() {
    let (_d, conn) = db();
    // The iOS setup's `inbox` tag: allowed by a token, no documents yet.
    conn.execute("INSERT INTO tags(name) VALUES ('Box/inbox')", [])
        .unwrap();
    create_folder(&conn, "Box/Sub").unwrap();
    let inbox = tag_id(&conn, "Box/inbox").unwrap();
    add_token(&conn, "tok1", "iPhone", vec![inbox]);
    add_token(&conn, "tok2", "other", vec![999]);
    match delete_folder(&conn, "Box") {
        Err(FolderError::BlockedByTokens(names)) => assert_eq!(names, ["iPhone"]),
        other => panic!("{other:?}"),
    }
    // Nothing changed.
    assert_eq!(tag_id(&conn, "Box/inbox"), Some(inbox));
    assert_eq!(list_registry(&conn).unwrap(), ["Box/Sub"]);
    // A sibling folder the token does not name still deletes.
    delete_folder(&conn, "Box/Sub").unwrap();
    assert!(list_registry(&conn).unwrap().is_empty());
}

#[test]
fn rename_refused_when_rewritten_path_too_deep() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["A/B/C"]);
    create_folder(&conn, "A/B/C/D/E").unwrap();
    // The registry path would become P/Q/R/S/T/B/C/D/E: 9 levels.
    assert!(matches!(
        rename_folder(&conn, "A", "P/Q/R/S/T", false),
        Err(FolderError::Invalid(PathError::TooDeep))
    ));
    assert_eq!(tag_names(&conn), ["A/B/C"]);
    assert_eq!(list_registry(&conn).unwrap(), ["A/B/C/D/E"]);
    assert_eq!(doc_tags(&conn, "a"), ["A/B/C"]);
}

#[test]
fn rename_refused_when_rewritten_tag_too_long() {
    let (_d, conn) = db();
    let long = format!("L/{}", "y".repeat(150));
    doc_with(&conn, "a", &[long.as_str()]);
    let to = "z".repeat(100);
    assert!(matches!(
        rename_folder(&conn, "L", &to, false),
        Err(FolderError::Invalid(PathError::TooLong))
    ));
    assert_eq!(tag_names(&conn), std::slice::from_ref(&long));
    assert_eq!(doc_tags(&conn, "a"), [long]);
}

#[test]
fn rename_allowed_when_it_does_not_deepen_an_over_cap_tag() {
    // Lenient tag writes (MCP, free text) are not depth-capped: a 10-level
    // tag exists. Renaming its root keeps it 10 deep, so that is no reason
    // to refuse; pushing it deeper still is.
    let (_d, conn) = db();
    let deep = ["a"; 10].join("/");
    doc_with(&conn, "x", &[deep.as_str()]);
    assert_eq!(doc_tags(&conn, "x"), std::slice::from_ref(&deep));
    assert!(matches!(
        rename_folder(&conn, "a", "p/q", false),
        Err(FolderError::Invalid(PathError::TooDeep))
    ));
    assert_eq!(
        rename_folder(&conn, "a", "b", false).unwrap(),
        RenameOutcome::Done { tags: 1 }
    );
    assert_eq!(doc_tags(&conn, "x"), [format!("b/{}", ["a"; 9].join("/"))]);
}

#[test]
fn rename_allowed_when_it_does_not_lengthen_an_over_cap_tag() {
    let (_d, conn) = db();
    let long = format!("Lx/{}", "y".repeat(250));
    doc_with(&conn, "x", &[long.as_str()]);
    assert!(matches!(
        rename_folder(&conn, "Lx", "Lxx", false),
        Err(FolderError::Invalid(PathError::TooLong))
    ));
    rename_folder(&conn, "Lx", "L", false).unwrap();
    assert_eq!(doc_tags(&conn, "x"), [format!("L/{}", "y".repeat(250))]);
}

#[test]
fn rename_keeps_legacy_stray_slash_descendant() {
    // Only the caps are checked on rewritten names: a legacy `A/` below `A`
    // must not block renaming `A` (it moves as `B/`, still malformed).
    let (_d, conn) = db();
    doc_with(&conn, "a", &["A/x"]);
    conn.execute("INSERT INTO tags(name) VALUES ('A/')", [])
        .unwrap();
    assert_eq!(
        rename_folder(&conn, "A", "B", false).unwrap(),
        RenameOutcome::Done { tags: 2 }
    );
    assert_eq!(tag_names(&conn), ["B/", "B/x"]);
}

// Legacy tag names with a slash plus spaces or a stray slash (stored before
// folders existed) keep their exact name and id on every write.

/// Attaches the legacy tag `name` (inserted raw, as before the feature) to
/// `doc` (none if empty) and returns its id.
fn legacy_tag(conn: &Connection, doc: &str, name: &str) -> i64 {
    conn.execute("INSERT OR IGNORE INTO tags(name) VALUES (?1)", [name])
        .unwrap();
    let id = tag_id(conn, name).unwrap();
    if !doc.is_empty() {
        conn.execute(
            "INSERT INTO document_tags(document_id, tag_id) VALUES (?1, ?2)",
            rusqlite::params![doc, id],
        )
        .unwrap();
    }
    id
}

fn visible(conn: &Connection, v: &Viewer) -> Vec<String> {
    list_documents(conn, &v.filter())
        .unwrap()
        .into_iter()
        .map(|d| d.id)
        .collect()
}

fn token_viewer(ids: Vec<i64>) -> Viewer {
    Viewer::mcp(Level::Full, Some(ids))
}

#[test]
fn web_edit_keeps_legacy_tag_id_and_token_scope() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &[]);
    let id = legacy_tag(&conn, "a", "Work / Projects");
    let token = token_viewer(vec![id]);
    assert_eq!(visible(&conn, &token), ["a"]);
    let tags = doc_tags(&conn, "a");
    edit_document(
        &conn,
        &Viewer::web(),
        "a",
        &Edit {
            title: Some("renamed"),
            tags: Some(&tags),
            ..Default::default()
        },
        5,
    )
    .unwrap();
    assert_eq!(doc_tags(&conn, "a"), ["Work / Projects"]);
    assert_eq!(tag_id(&conn, "Work / Projects"), Some(id));
    assert_eq!(tag_id(&conn, "Work/Projects"), None);
    assert_eq!(visible(&conn, &token), ["a"]);
}

#[test]
fn add_to_folder_keeps_legacy_tag() {
    // The web "Add to folder" is an edit with the current tags plus the path.
    let (_d, conn) = db();
    doc_with(&conn, "a", &[]);
    let id = legacy_tag(&conn, "a", "Inbox/");
    let mut tags = doc_tags(&conn, "a");
    tags.push("Archive/2026".into());
    edit_document(
        &conn,
        &Viewer::web(),
        "a",
        &Edit {
            tags: Some(&tags),
            ..Default::default()
        },
        5,
    )
    .unwrap();
    assert_eq!(doc_tags(&conn, "a"), ["Archive/2026", "Inbox/"]);
    assert_eq!(tag_id(&conn, "Inbox/"), Some(id));
    assert_eq!(tag_id(&conn, "Inbox"), None);
}

#[test]
fn web_edit_keeps_legacy_tag_with_surrounding_spaces() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &[]);
    let id = legacy_tag(&conn, "a", " x ");
    let tags = doc_tags(&conn, "a");
    edit_document(
        &conn,
        &Viewer::web(),
        "a",
        &Edit {
            title: Some("t"),
            tags: Some(&tags),
            ..Default::default()
        },
        5,
    )
    .unwrap();
    assert_eq!(doc_tags(&conn, "a"), [" x "]);
    assert_eq!(tag_id(&conn, " x "), Some(id));
    assert_eq!(tag_id(&conn, "x"), None);
}

#[test]
fn a_clean_new_name_still_normalises() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &[" New / Path ", "flat "]);
    assert_eq!(doc_tags(&conn, "a"), ["New/Path", "flat"]);
}

#[test]
fn web_edit_does_not_widen_a_token() {
    let (_d, conn) = db();
    doc_with(&conn, "f", &["Finance"]);
    doc_with(&conn, "s", &[]);
    legacy_tag(&conn, "s", "Finance /Secret");
    let token = token_viewer(vec![tag_id(&conn, "Finance").unwrap()]);
    assert_eq!(visible(&conn, &token), ["f"]);
    let tags = doc_tags(&conn, "s");
    edit_document(
        &conn,
        &Viewer::web(),
        "s",
        &Edit {
            title: Some("t"),
            tags: Some(&tags),
            ..Default::default()
        },
        5,
    )
    .unwrap();
    assert_eq!(doc_tags(&conn, "s"), ["Finance /Secret"]);
    assert_eq!(visible(&conn, &token), ["f"]);
}

#[test]
fn token_edit_keeps_hidden_legacy_tag() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &["Finance"]);
    legacy_tag(&conn, "a", "Finance /Secret");
    let token = token_viewer(vec![tag_id(&conn, "Finance").unwrap()]);
    let mut d = get_document(&conn, "a").unwrap().unwrap();
    token.redact_tags(&conn, [&mut d]).unwrap();
    assert_eq!(d.tags, ["Finance"]);
    // Typed by the token, the name means a clean `Finance/Secret` (it never
    // reuses a hidden exact name), which it may write.
    assert!(token.allows(&conn, "Finance /Secret").unwrap());
    edit_document(
        &conn,
        &token,
        "a",
        &Edit {
            tags: Some(&d.tags),
            ..Default::default()
        },
        5,
    )
    .unwrap();
    assert_eq!(doc_tags(&conn, "a"), ["Finance", "Finance /Secret"]);
}

#[test]
fn token_on_legacy_tag_can_use_it() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &[]);
    let id = legacy_tag(&conn, "a", "Work / Projects");
    let token = token_viewer(vec![id]);
    assert!(token.allows(&conn, "Work / Projects").unwrap());
    // A new name below it would be stored clean (`Work/Projects/Sub`), which
    // the token would not see, so it may not write it.
    assert!(!token.allows(&conn, "Work / Projects/Sub").unwrap());
    assert!(!token.allows(&conn, "Work").unwrap());
    edit_document(
        &conn,
        &token,
        "a",
        &Edit {
            tags: Some(&["Work / Projects".to_string()]),
            ..Default::default()
        },
        5,
    )
    .unwrap();
    assert_eq!(doc_tags(&conn, "a"), ["Work / Projects"]);
    // Its uploads fall back to its own tag and stay visible to it, not to `Work`.
    let tags = token.tags_for_upload(&conn, vec![]).unwrap();
    doc_with(
        &conn,
        "up",
        &tags.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(doc_tags(&conn, "up"), ["Work / Projects"]);
    assert_eq!(visible(&conn, &token), ["a", "up"]);
    doc_with(&conn, "w", &["Work"]);
    let work = token_viewer(vec![tag_id(&conn, "Work").unwrap()]);
    assert_eq!(visible(&conn, &work), ["w"]);
}

#[test]
fn token_on_trailing_slash_tag_uploads_into_it() {
    let (_d, conn) = db();
    doc_with(&conn, "a", &[]);
    let id = legacy_tag(&conn, "a", "Inbox/");
    let token = token_viewer(vec![id]);
    let tags = token.tags_for_upload(&conn, vec![]).unwrap();
    doc_with(
        &conn,
        "up",
        &tags.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(doc_tags(&conn, "up"), ["Inbox/"]);
    assert_eq!(visible(&conn, &token), ["a", "up"]);
}

// A restricted token must not learn whether a tag outside its allow-list
// exists: writing a name gives the same outcome whether or not a hidden
// legacy tag of exactly that name is there, and never attaches it.

/// A db with doc `a` tagged `Finance`, optionally a hidden legacy
/// `Finance /Secret` on another doc, and a `Finance` token.
fn finance_setup(hidden: bool) -> (tempfile::TempDir, Connection, Viewer) {
    let (d, conn) = db();
    doc_with(&conn, "a", &["Finance"]);
    if hidden {
        doc_with(&conn, "owner", &[]);
        legacy_tag(&conn, "owner", "Finance /Secret");
    }
    let token = token_viewer(vec![tag_id(&conn, "Finance").unwrap()]);
    (d, conn, token)
}

#[test]
fn token_edit_cannot_probe_hidden_tag_names() {
    let outcome = |hidden: bool| {
        let (_d, conn, token) = finance_setup(hidden);
        let allows = token.allows(&conn, "Finance /Secret").unwrap();
        let r = edit_document(
            &conn,
            &token,
            "a",
            &Edit {
                tags: Some(&["Finance /Secret".to_string()]),
                ..Default::default()
            },
            5,
        )
        .map_err(|e| format!("{e:?}"));
        (allows, r, doc_tags(&conn, "a"))
    };
    let without = outcome(false);
    assert_eq!(without, (true, Ok(()), vec!["Finance/Secret".to_string()]));
    assert_eq!(outcome(true), without);
}

#[test]
fn token_upload_cannot_probe_hidden_tag_names() {
    let outcome = |hidden: bool| {
        let (_d, conn, token) = finance_setup(hidden);
        let tags = token
            .tags_for_upload(&conn, vec!["Finance /Secret".into()])
            .unwrap();
        doc_with(
            &conn,
            "up",
            &tags.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        let mut d = get_document(&conn, "up").unwrap().unwrap();
        let all = d.tags.clone();
        token.redact_tags(&conn, [&mut d]).unwrap();
        (all, d.tags)
    };
    let without = outcome(false);
    assert_eq!(without.0, ["Finance/Secret"]);
    assert_eq!(outcome(true), without);
}

#[test]
fn owner_still_reuses_a_hidden_legacy_name() {
    let (_d, conn, _token) = finance_setup(true);
    let id = tag_id(&conn, "Finance /Secret").unwrap();
    edit_document(
        &conn,
        &Viewer::web(),
        "a",
        &Edit {
            tags: Some(&["Finance /Secret".to_string()]),
            ..Default::default()
        },
        5,
    )
    .unwrap();
    assert_eq!(doc_tags(&conn, "a"), ["Finance /Secret"]);
    assert_eq!(tag_id(&conn, "Finance /Secret"), Some(id));
}

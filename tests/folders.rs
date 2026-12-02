use personal_media::crypto::Key32;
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

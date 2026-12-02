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

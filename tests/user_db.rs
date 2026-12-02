use personal_media::crypto::Key32;
use personal_media::user_db::*;
use rusqlite::Connection;

fn db() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let conn = open_user_db(&dir.path().join("index.db"), &Key32::from_bytes([7; 32])).unwrap();
    (dir, conn)
}

fn nd(id: &str, title: &str, filename: &str, tags: &[&str], created_at: i64) -> NewDocument {
    NewDocument {
        id: id.into(),
        wrapped_dek: vec![1, 2, 3],
        original_filename: filename.into(),
        title: title.into(),
        mime: "application/pdf".into(),
        size: 42,
        sha256: [id.as_bytes()[0]; 32],
        document_date: None,
        tags: tags.iter().map(|s| s.to_string()).collect(),
        created_at,
    }
}

fn add(conn: &Connection, id: &str, title: &str, tags: &[&str], content: &str) {
    insert_document(conn, &nd(id, title, &format!("{id}.pdf"), tags, 100)).unwrap();
    set_text(conn, id, TextStatus::Done, Some(content), Some(1), 7).unwrap();
}

fn web() -> ListFilter {
    ListFilter {
        access: Some(AccessFilter {
            channel: Channel::Web,
            cap: Level::Full,
        }),
        ..Default::default()
    }
}

fn mcp(cap: Level) -> ListFilter {
    ListFilter {
        access: Some(AccessFilter {
            channel: Channel::Mcp,
            cap,
        }),
        ..Default::default()
    }
}

/// A user's edit of the metadata, as the web does it.
fn update_document_meta(
    conn: &Connection,
    id: &str,
    title: Option<&str>,
    date: Option<Option<&str>>,
    tags: Option<&[String]>,
    now: i64,
) -> anyhow::Result<()> {
    update_document_meta_sourced(conn, id, title, date, tags, None, DateSource::User, now)
}

fn ids(h: &[SearchHit]) -> Vec<&str> {
    h.iter().map(|h| h.doc.id.as_str()).collect()
}

#[test]
fn insert_get_list_roundtrip() {
    let (_d, conn) = db();
    let mut a = nd("a1", "Mietvertrag", "miete.pdf", &["wohnen", "vertrag"], 10);
    a.document_date = Some("2025-01-02".into());
    insert_document(&conn, &a).unwrap();
    insert_document(&conn, &nd("b1", "Zweites", "z.pdf", &[], 20)).unwrap();
    let got = get_document(&conn, "a1").unwrap().unwrap();
    assert_eq!(got.title, "Mietvertrag");
    assert_eq!(got.size, 42);
    assert_eq!(got.wrapped_dek, vec![1, 2, 3]);
    assert_eq!(got.sha256_hex, hex::encode([b'a'; 32]));
    assert_eq!(got.text_status, TextStatus::Pending);
    assert_eq!(got.tags, vec!["vertrag", "wohnen"]);
    assert_eq!(got.document_date.as_deref(), Some("2025-01-02"));
    assert!(get_document(&conn, "nope").unwrap().is_none());
    assert_eq!(
        find_by_sha256(&conn, &[b'b'; 32]).unwrap().unwrap().id,
        "b1"
    );
    let list = list_documents(&conn, &ListFilter::default()).unwrap();
    assert_eq!(
        list.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["b1", "a1"]
    );
    assert_eq!(pending_document_ids(&conn).unwrap().len(), 2);
    set_text(&conn, "a1", TextStatus::Done, Some("x"), Some(3), 7).unwrap();
    assert_eq!(pending_document_ids(&conn).unwrap(), vec!["b1"]);
    assert_eq!(
        get_document(&conn, "a1").unwrap().unwrap().page_count,
        Some(3)
    );
}

#[test]
fn search_finds_content_with_umlaut_folding() {
    let (_d, conn) = db();
    add(&conn, "a1", "Vertrag", &[], "Kündigungsfrist drei Monate");
    let hits = search(&conn, "kundigungsfrist", &web()).unwrap();
    assert_eq!(ids(&hits), ["a1"]);
    assert!(hits[0].snippet.as_ref().unwrap().contains('\u{2}'));
    assert_eq!(hits[0].level, Level::Full);
}

#[test]
fn prefix_search_on_last_term() {
    let (_d, conn) = db();
    add(&conn, "a1", "Vertrag", &[], "Kündigungsfrist drei Monate");
    assert_eq!(search(&conn, "kundig", &web()).unwrap().len(), 1);
    assert_eq!(search(&conn, "drei kundig", &web()).unwrap().len(), 1);
    assert_eq!(search(&conn, "kundig drei", &web()).unwrap().len(), 0);
}

#[test]
fn metadata_only_never_matches_content() {
    let (_d, conn) = db();
    add(&conn, "a1", "Brief", &[], "das ist geheim");
    assert!(
        search(&conn, "geheim", &mcp(Level::Metadata))
            .unwrap()
            .is_empty()
    );
    // Ruling AJ: without an override the cap governs, so a Full cap sees content
    // even though the stored mcp default is metadata.
    assert_eq!(search(&conn, "geheim", &mcp(Level::Full)).unwrap().len(), 1);
    set_document_access(&conn, "a1", Channel::Mcp, Some(Level::Full)).unwrap();
    let hits = search(&conn, "geheim", &mcp(Level::Full)).unwrap();
    assert_eq!(hits.len(), 1);
    assert!(hits[0].snippet.is_some());
    // cap still limits an overridden-full document
    assert!(
        search(&conn, "geheim", &mcp(Level::Metadata))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn switchboard_off_hides_document() {
    let (_d, conn) = db();
    add(&conn, "a1", "Brief", &[], "geheim");
    add(&conn, "b1", "Zweit", &[], "geheim");
    set_document_access(&conn, "a1", Channel::Web, Some(Level::Off)).unwrap();
    let l = list_documents(&conn, &web()).unwrap();
    assert_eq!(l.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(), ["b1"]);
    assert_eq!(ids(&search(&conn, "geheim", &web()).unwrap()), ["b1"]);
    let none = ListFilter::default();
    assert_eq!(list_documents(&conn, &none).unwrap().len(), 2);
    assert_eq!(search(&conn, "geheim", &none).unwrap().len(), 2);
    // cap Off sees nothing
    assert!(list_documents(&conn, &mcp(Level::Off)).unwrap().is_empty());
    assert!(
        search(&conn, "geheim", &mcp(Level::Off))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn switchboard_defaults_and_effective_level() {
    let (_d, conn) = db();
    add(&conn, "a1", "Brief", &[], "x");
    let d = get_access_defaults(&conn).unwrap();
    assert_eq!(d.level(Channel::Web), Level::Full);
    assert_eq!(d.level(Channel::Mcp), Level::Metadata);
    assert_eq!(d.level(Channel::SemanticIndex), Level::Off);
    assert!(Level::Off < Level::Metadata && Level::Metadata < Level::Full);
    let eff = |c, cap| effective_level(&conn, "a1", c, cap).unwrap();
    // Ruling AJ: the stored mcp default is ignored; the cap governs.
    assert_eq!(eff(Channel::Mcp, Level::Full), Level::Full);
    assert_eq!(eff(Channel::Mcp, Level::Metadata), Level::Metadata);
    let mut nd_ = d.clone();
    nd_.0.insert(Channel::Mcp, Level::Full);
    set_access_defaults(&conn, &nd_).unwrap();
    assert_eq!(get_access_defaults(&conn).unwrap(), nd_);
    assert_eq!(eff(Channel::Mcp, Level::Full), Level::Full);
    assert_eq!(eff(Channel::Mcp, Level::Metadata), Level::Metadata);
    set_document_access(&conn, "a1", Channel::Mcp, Some(Level::Off)).unwrap();
    assert_eq!(eff(Channel::Mcp, Level::Full), Level::Off);
    assert_eq!(
        document_overrides(&conn, "a1").unwrap().get(&Channel::Mcp),
        Some(&Level::Off)
    );
    set_document_access(&conn, "a1", Channel::Mcp, None).unwrap();
    assert!(document_overrides(&conn, "a1").unwrap().is_empty());
    assert_eq!(eff(Channel::Mcp, Level::Full), Level::Full);
    assert_eq!(
        serde_json::to_string(&Channel::SemanticIndex).unwrap(),
        "\"semantic_index\""
    );
}

#[test]
fn metadata_level_hit_has_no_snippet() {
    let (_d, conn) = db();
    add(&conn, "a1", "Steuerbescheid", &[], "inhalt");
    let hits = search(&conn, "steuer", &mcp(Level::Metadata)).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].level, Level::Metadata);
    assert!(hits[0].snippet.is_none());
}

#[test]
fn mixed_levels_merge_and_paginate() {
    let (_d, conn) = db();
    add(&conn, "a1", "alpha", &[], "alpha");
    add(&conn, "b1", "alpha", &[], "beta");
    // b1 is limited by an explicit per-document override; a1 follows the cap.
    set_document_access(&conn, "b1", Channel::Mcp, Some(Level::Metadata)).unwrap();
    let mut f = mcp(Level::Full);
    let hits = search(&conn, "alpha", &f).unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits.iter().filter(|h| h.level == Level::Full).count(), 1);
    f.limit = 1;
    f.offset = 1;
    assert_eq!(search(&conn, "alpha", &f).unwrap().len(), 1);
}

#[test]
fn search_input_is_literal_and_cannot_escape_columns() {
    let (_d, conn) = db();
    add(&conn, "a1", "Brief", &[], "geheim");
    let inputs = [
        "geheim\" OR content:geheim",
        "content: geheim",
        "NEAR(geheim",
        "*",
        "-geheim",
        "\"",
        "\"\"",
        "(",
        "title:x OR content:geheim",
    ];
    set_document_access(&conn, "a1", Channel::Mcp, Some(Level::Full)).unwrap();
    for q in inputs {
        let hits = search(&conn, q, &mcp(Level::Metadata)).unwrap();
        assert!(hits.is_empty(), "leaked for {q:?}");
        search(&conn, q, &mcp(Level::Full)).unwrap();
    }
}

#[test]
fn tag_filters() {
    let (_d, conn) = db();
    add(&conn, "a1", "t1", &["a", "b"], "x");
    add(&conn, "b1", "t2", &["a"], "x");
    add(&conn, "c1", "t3", &["b"], "x");
    let f = ListFilter {
        tags_all: vec!["a".into(), "b".into()],
        ..Default::default()
    };
    let l = list_documents(&conn, &f).unwrap();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].id, "a1");
    let id_a = tag_ids(&conn, &["a".to_string()]).unwrap()[0];
    let f = ListFilter {
        tag_allow: Some(vec![id_a]),
        ..Default::default()
    };
    assert_eq!(list_documents(&conn, &f).unwrap().len(), 2);
    assert_eq!(search(&conn, "x", &f).unwrap().len(), 2);
    let f = ListFilter {
        tag_allow: Some(vec![]),
        ..Default::default()
    };
    assert!(list_documents(&conn, &f).unwrap().is_empty());
    assert_eq!(list_tags(&conn).unwrap().len(), 2);
}

#[test]
fn date_filters_inclusive() {
    let (_d, conn) = db();
    for (id, date) in [
        ("a1", Some("2025-01-01")),
        ("b1", Some("2025-06-01")),
        ("c1", None),
    ] {
        let mut n = nd(id, "t", "f.pdf", &[], 1);
        n.document_date = date.map(String::from);
        insert_document(&conn, &n).unwrap();
    }
    let f = ListFilter {
        date_from: Some("2025-01-01".into()),
        date_to: Some("2025-06-01".into()),
        ..Default::default()
    };
    assert_eq!(list_documents(&conn, &f).unwrap().len(), 2);
    let f = ListFilter {
        date_from: Some("2025-02-01".into()),
        ..Default::default()
    };
    let l = list_documents(&conn, &f).unwrap();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].id, "b1");
}

#[test]
fn update_meta_reindexes() {
    let (_d, conn) = db();
    add(&conn, "a1", "Altertitel", &["old"], "x");
    update_document_meta(
        &conn,
        "a1",
        Some("Neuertitel"),
        Some(Some("2025-03-03")),
        Some(&["fresh".to_string()]),
        500,
    )
    .unwrap();
    assert_eq!(search(&conn, "neuertitel", &web()).unwrap().len(), 1);
    assert!(search(&conn, "altertitel", &web()).unwrap().is_empty());
    assert_eq!(search(&conn, "fresh", &web()).unwrap().len(), 1);
    assert!(search(&conn, "old", &web()).unwrap().is_empty());
    let d = get_document(&conn, "a1").unwrap().unwrap();
    assert_eq!(d.updated_at, 500);
    assert_eq!(d.document_date.as_deref(), Some("2025-03-03"));
    update_document_meta(&conn, "a1", None, Some(None), None, 501).unwrap();
    assert!(
        get_document(&conn, "a1")
            .unwrap()
            .unwrap()
            .document_date
            .is_none()
    );
}

#[test]
fn delete_removes_from_fts() {
    let (_d, conn) = db();
    add(&conn, "a1", "Brief", &["t"], "geheim");
    set_document_access(&conn, "a1", Channel::Web, Some(Level::Off)).unwrap();
    delete_document(&conn, "a1").unwrap();
    assert!(
        search(&conn, "geheim", &ListFilter::default())
            .unwrap()
            .is_empty()
    );
    assert!(get_document(&conn, "a1").unwrap().is_none());
    let n: i64 = conn
        .query_row("SELECT count(*) FROM document_access", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}

#[test]
fn token_meta_roundtrip() {
    let (_d, conn) = db();
    let t = TokenMeta {
        id: "tok1".into(),
        name: "claude".into(),
        scope: TokenScope {
            access: Access::ReadWrite,
            content: Content::MetadataOnly,
            tags: Some(vec![1, 2]),
        },
        created_at: 5,
        last_used_at: None,
        grant: None,
    };
    insert_token_meta(&conn, &t).unwrap();
    let got = get_token_meta(&conn, "tok1").unwrap().unwrap();
    assert_eq!(got.scope, t.scope);
    assert_eq!(got.grant, None);
    assert_eq!(got.name, "claude");
    touch_token(&conn, "tok1", 99).unwrap();
    assert_eq!(list_token_meta(&conn).unwrap()[0].last_used_at, Some(99));
    delete_token_meta(&conn, "tok1").unwrap();
    assert!(get_token_meta(&conn, "tok1").unwrap().is_none());
    assert_eq!(get_setting(&conn, "k").unwrap(), None);
    set_setting(&conn, "k", "v").unwrap();
    set_setting(&conn, "k", "w").unwrap();
    assert_eq!(get_setting(&conn, "k").unwrap().as_deref(), Some("w"));
    assert_eq!(
        serde_json::to_string(&t.scope).unwrap(),
        r#"{"access":"read_write","content":"metadata_only","tags":[1,2]}"#
    );
}

#[test]
fn wrong_key_fails_to_open() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("index.db");
    drop(open_user_db(&p, &Key32::from_bytes([1; 32])).unwrap());
    assert!(open_user_db(&p, &Key32::from_bytes([2; 32])).is_err());
    assert!(open_user_db(&p, &Key32::from_bytes([1; 32])).is_ok());
}

#[test]
fn db_file_has_no_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    {
        let conn = open_user_db(&dir.path().join("index.db"), &Key32::from_bytes([9; 32])).unwrap();
        let mut n = nd(
            "a1",
            "Bescheid",
            "Steuerbescheid_2025.pdf",
            &["finanzamt"],
            1,
        );
        n.title = "Bescheid".into();
        insert_document(&conn, &n).unwrap();
        set_text(
            &conn,
            "a1",
            TextStatus::Done,
            Some("Einkommensteuer"),
            Some(1),
            7,
        )
        .unwrap();
    }
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let raw = std::fs::read(entry.unwrap().path()).unwrap();
        for needle in [
            "Steuerbescheid_2025.pdf",
            "finanzamt",
            "Einkommensteuer",
            "Bescheid",
        ] {
            assert!(
                !raw.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "{needle}"
            );
        }
    }
}

#[test]
fn temp_store_is_memory_and_set_text_bumps_updated_at() {
    let (_d, conn) = db();
    let ts: i64 = conn
        .query_row("PRAGMA temp_store", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ts, 2);
    insert_document(&conn, &nd("a1", "t", "f.pdf", &[], 1)).unwrap();
    set_text(&conn, "a1", TextStatus::Done, Some("x"), None, 777).unwrap();
    assert_eq!(get_document(&conn, "a1").unwrap().unwrap().updated_at, 777);
}

fn mcp_full() -> ListFilter {
    mcp(Level::Full)
}

#[test]
fn list_tags_visible_hides_tags_only_on_hidden_documents() {
    let (_d, conn) = db();
    add(&conn, "a1", "Shown", &["steuer"], "x");
    add(&conn, "b1", "Hidden", &["geheim", "steuer"], "x");
    add(&conn, "c1", "Hidden2", &["nur-hidden"], "x");
    set_document_access(&conn, "a1", Channel::Mcp, Some(Level::Full)).unwrap();
    set_document_access(&conn, "b1", Channel::Mcp, Some(Level::Off)).unwrap();
    set_document_access(&conn, "c1", Channel::Mcp, Some(Level::Off)).unwrap();
    // Orphan tag: attached to a document that was then deleted.
    add(&conn, "d1", "Gone", &["orphan"], "x");
    delete_document(&conn, "d1").unwrap();

    let names = |f: &ListFilter| -> Vec<String> {
        list_tags_visible(&conn, f)
            .unwrap()
            .into_iter()
            .map(|(_, n)| n)
            .collect()
    };
    assert_eq!(names(&mcp_full()), ["steuer"]);
    // Unfiltered owner/admin view still sees everything.
    assert_eq!(list_tags(&conn).unwrap().len(), 4);
    assert_eq!(names(&ListFilter::default()).len(), 3); // orphan still absent
    // cap Off sees no tags.
    assert!(names(&mcp(Level::Off)).is_empty());
}

#[test]
fn list_tags_visible_respects_tag_allow() {
    let (_d, conn) = db();
    add(&conn, "a1", "A", &["steuer", "miete"], "x");
    add(&conn, "b1", "B", &["bank"], "x");
    for id in ["a1", "b1"] {
        set_document_access(&conn, id, Channel::Mcp, Some(Level::Full)).unwrap();
    }
    let steuer = tag_ids(&conn, &["steuer".to_string()]).unwrap()[0];
    let f = ListFilter {
        tag_allow: Some(vec![steuer]),
        ..mcp_full()
    };
    let names: Vec<String> = list_tags_visible(&conn, &f)
        .unwrap()
        .into_iter()
        .map(|(_, n)| n)
        .collect();
    // Ruling N: only allowed tags are listed, never a visible document's other tags.
    assert_eq!(names, ["steuer"]);
    let none = ListFilter {
        tag_allow: Some(vec![]),
        ..mcp_full()
    };
    assert!(list_tags_visible(&conn, &none).unwrap().is_empty());
}

#[test]
fn find_by_sha256_visible_ignores_hidden_documents() {
    let (_d, conn) = db();
    add(&conn, "a1", "A", &[], "x");
    set_document_access(&conn, "a1", Channel::Mcp, Some(Level::Off)).unwrap();
    let sha = [b'a'; 32];
    assert!(
        find_by_sha256_visible(&conn, &sha, &mcp_full())
            .unwrap()
            .is_none()
    );
    assert!(
        find_by_sha256_visible(&conn, &sha, &web())
            .unwrap()
            .is_some()
    );
    assert!(
        find_by_sha256_visible(&conn, &sha, &ListFilter::default())
            .unwrap()
            .is_some()
    );
}

#[test]
fn deleted_tag_ids_are_never_reused() {
    let (_d, conn) = db();
    let a = tag_ids(&conn, &["a".to_string(), "b".to_string()]).unwrap();
    conn.execute("DELETE FROM tags WHERE id = ?1", [a[1]])
        .unwrap();
    let c = tag_ids(&conn, &["c".to_string()]).unwrap();
    assert!(
        c[0] > a[1],
        "tag id {} reused after delete of {}",
        c[0],
        a[1]
    );
}

#[test]
fn hidden_from_lists_documents_whose_effective_level_is_off() {
    let (_d, conn) = db();
    for (id, created) in [("a1", 10), ("b1", 20), ("c1", 30), ("d1", 40)] {
        insert_document(&conn, &nd(id, id, &format!("{id}.pdf"), &["t"], created)).unwrap();
    }
    set_document_access(&conn, "a1", Channel::Web, Some(Level::Off)).unwrap();
    set_document_access(&conn, "b1", Channel::Web, Some(Level::Metadata)).unwrap();
    set_document_access(&conn, "c1", Channel::Mcp, Some(Level::Off)).unwrap();
    set_document_access(&conn, "d1", Channel::Web, Some(Level::Off)).unwrap();
    let ids = |ch| -> Vec<String> {
        hidden_from(&conn, ch)
            .unwrap()
            .into_iter()
            .map(|d| d.id)
            .collect()
    };
    // Newest first; only an effective level of off counts.
    assert_eq!(ids(Channel::Web), ["d1", "a1"]);
    assert_eq!(ids(Channel::Mcp), ["c1"]);
    assert_eq!(hidden_from(&conn, Channel::Web).unwrap()[0].tags, ["t"]);

    // Documents without an override follow the channel default.
    let mut defaults = get_access_defaults(&conn).unwrap();
    defaults.0.insert(Channel::Web, Level::Off);
    set_access_defaults(&conn, &defaults).unwrap();
    assert_eq!(ids(Channel::Web), ["d1", "c1", "a1"]);
}

#[test]
fn full_text_token_sees_content_despite_metadata_default() {
    let (_d, conn) = db();
    add(&conn, "a1", "Brief", &[], "das ist geheim");
    assert_eq!(
        get_access_defaults(&conn).unwrap().level(Channel::Mcp),
        Level::Metadata
    );
    assert_eq!(
        effective_level(&conn, "a1", Channel::Mcp, Level::Full).unwrap(),
        Level::Full
    );
    let hits = search(&conn, "geheim", &mcp(Level::Full)).unwrap();
    assert_eq!(hits.len(), 1);
    assert!(hits[0].snippet.is_some());
}

#[test]
fn per_document_override_still_limits_full_text_token() {
    let (_d, conn) = db();
    add(&conn, "a1", "Brief", &[], "das ist geheim");
    set_document_access(&conn, "a1", Channel::Mcp, Some(Level::Metadata)).unwrap();
    assert_eq!(
        effective_level(&conn, "a1", Channel::Mcp, Level::Full).unwrap(),
        Level::Metadata
    );
    assert!(
        search(&conn, "geheim", &mcp(Level::Full))
            .unwrap()
            .is_empty()
    );
    set_document_access(&conn, "a1", Channel::Mcp, Some(Level::Off)).unwrap();
    assert!(list_documents(&conn, &mcp(Level::Full)).unwrap().is_empty());
}

#[test]
fn metadata_token_never_sees_content_without_override() {
    let (_d, conn) = db();
    add(&conn, "a1", "Brief", &[], "das ist geheim");
    assert_eq!(
        effective_level(&conn, "a1", Channel::Mcp, Level::Metadata).unwrap(),
        Level::Metadata
    );
    assert!(
        search(&conn, "geheim", &mcp(Level::Metadata))
            .unwrap()
            .is_empty()
    );
    // An override of Full cannot raise a metadata token either.
    set_document_access(&conn, "a1", Channel::Mcp, Some(Level::Full)).unwrap();
    assert!(
        search(&conn, "geheim", &mcp(Level::Metadata))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn web_channel_still_uses_user_default() {
    let (_d, conn) = db();
    add(&conn, "a1", "Brief", &[], "das ist geheim");
    let mut d = get_access_defaults(&conn).unwrap();
    d.0.insert(Channel::Web, Level::Metadata);
    set_access_defaults(&conn, &d).unwrap();
    assert_eq!(
        effective_level(&conn, "a1", Channel::Web, Level::Full).unwrap(),
        Level::Metadata
    );
    assert!(search(&conn, "geheim", &web()).unwrap().is_empty());
    d.0.insert(Channel::Web, Level::Off);
    set_access_defaults(&conn, &d).unwrap();
    assert!(list_documents(&conn, &web()).unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// v3: notes, text source, FTS with a notes column
// ---------------------------------------------------------------------------

fn raw_conn(path: &std::path::Path) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex::encode([7u8; 32])))
        .unwrap();
    conn
}

/// An index DB as an older release left it (`upto` = 1, 2 or 3) with two documents.
fn old_db(path: &std::path::Path, upto: i64) {
    let conn = raw_conn(path);
    conn.execute_batch(SCHEMA_V1).unwrap();
    conn.execute_batch("PRAGMA user_version = 1;").unwrap();
    if upto >= 2 {
        conn.execute_batch(MIGRATION_V2).unwrap();
    }
    if upto >= 3 {
        conn.execute_batch(MIGRATION_V3).unwrap();
    }
    for (id, title) in [("a1", "Rechnung"), ("b2", "Brief")] {
        conn.execute(
            "INSERT INTO documents(id, wrapped_dek, original_filename, title, mime, size, sha256,
                created_at, updated_at, text_status)
             VALUES (?1, x'010203', ?2, ?3, 'application/pdf', 1, x'00', 100, 100, 'done')",
            rusqlite::params![id, format!("{id}.pdf"), title],
        )
        .unwrap();
    }
    conn.execute_batch(
        "INSERT INTO tags(name) VALUES ('steuer');
         INSERT INTO document_tags VALUES ('a1', 1);
         INSERT INTO document_text VALUES ('a1', 'Strom und Wasser');
         INSERT INTO document_text VALUES ('b2', 'Hallo');
         INSERT INTO documents_fts(doc_id, title, filename, tags, content)
            VALUES ('a1', 'Rechnung', 'a1.pdf', 'steuer', 'Strom und Wasser');
         INSERT INTO documents_fts(doc_id, title, filename, tags, content)
            VALUES ('b2', 'Brief', 'b2.pdf', '', 'Hallo');",
    )
    .unwrap();
}

fn all() -> ListFilter {
    ListFilter {
        access: None,
        ..ListFilter::default()
    }
}

#[test]
fn index_migration_v3_rebuilds_fts_once() {
    for from in [1, 2] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.db");
        old_db(&path, from);

        let conn = open_user_db(&path, &Key32::from_bytes([7; 32])).unwrap();
        let v: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 5, "from v{from}");

        // Old content, title and tag are still searchable.
        for (q, id) in [
            ("strom", "a1"),
            ("rechnung", "a1"),
            ("steuer", "a1"),
            ("hallo", "b2"),
        ] {
            let hits = search(&conn, q, &all()).unwrap();
            assert_eq!(ids(&hits), [id], "{q} from v{from}");
        }
        let a1 = get_document(&conn, "a1").unwrap().unwrap();
        assert_eq!(a1.notes, "");
        assert_eq!(a1.text_source, TextSource::Ocr);

        // Notes are searchable (also at the metadata level) and re-saved ones too.
        assert!(search(&conn, "tiramisu", &all()).unwrap().is_empty());
        set_notes(&conn, "b2", "tiramisu recipe", 5).unwrap();
        let hits = search(&conn, "tiramisu", &all()).unwrap();
        assert_eq!(ids(&hits), ["b2"]);
        let meta_only = ListFilter {
            access: Some(AccessFilter {
                channel: Channel::Mcp,
                cap: Level::Metadata,
            }),
            ..ListFilter::default()
        };
        let hits = search(&conn, "tiramisu", &meta_only).unwrap();
        assert_eq!(ids(&hits), ["b2"]);
        assert!(hits[0].snippet.is_none());
        // Content still does not match at the metadata level.
        assert!(search(&conn, "hallo", &meta_only).unwrap().is_empty());

        // Re-saving the notes of both rows gives their FTS rows new rowids
        // (3 and 4); a second rebuild would renumber them 1 and 2.
        set_notes(&conn, "a1", "kept", 6).unwrap();
        set_notes(&conn, "b2", "tiramisu recipe", 7).unwrap();
        let rowids = |c: &rusqlite::Connection| -> Vec<(i64, String)> {
            c.prepare("SELECT rowid, doc_id FROM documents_fts ORDER BY rowid")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        let before = rowids(&conn);
        assert_eq!(before.iter().map(|r| r.0).min(), Some(3), "from v{from}");

        // Opening again does not migrate (or rebuild) a second time.
        drop(conn);
        let conn = open_user_db(&path, &Key32::from_bytes([7; 32])).unwrap();
        assert_eq!(ids(&search(&conn, "tiramisu", &all()).unwrap()), ["b2"]);
        let n: i64 = conn
            .query_row("SELECT count(*) FROM documents_fts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(rowids(&conn), before, "second open rebuilt the FTS table");
    }
}

#[test]
fn readonly_open_reads_v1_v2_and_v3_without_migrating() {
    for v in [1, 2, 3] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.db");
        old_db(&path, v);
        let conn = open_user_db_readonly(&path, &Key32::from_bytes([7; 32])).unwrap();
        let docs = list_documents(&conn, &all()).unwrap();
        assert!(!docs.is_empty(), "v{v}");
        let d = get_document(&conn, &docs[0].id).unwrap().unwrap();
        assert_eq!(d.notes, "");
        let ver: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, v, "recover must not migrate");
    }
}

#[test]
fn text_source_follows_the_writer() {
    let (_d, conn) = db();
    insert_document(&conn, &nd("a1", "T", "a1.pdf", &[], 1)).unwrap();
    set_text(&conn, "a1", TextStatus::Done, Some("ocr text"), Some(2), 2).unwrap();
    assert_eq!(
        get_document(&conn, "a1").unwrap().unwrap().text_source,
        TextSource::Ocr
    );
    set_transcription(&conn, "a1", "hand text", 3).unwrap();
    let d = get_document(&conn, "a1").unwrap().unwrap();
    assert_eq!(d.text_source, TextSource::Transcription);
    assert_eq!(d.page_count, Some(2));
    set_text(&conn, "a1", TextStatus::Failed, None, None, 4).unwrap();
    assert_eq!(
        get_document(&conn, "a1").unwrap().unwrap().text_source,
        TextSource::None
    );
}

#[test]
fn late_extraction_never_overwrites_a_transcription() {
    let dir = tempfile::tempdir().unwrap();
    let conn = open_user_db(&dir.path().join("index.db"), &Key32::from_bytes([7; 32])).unwrap();
    insert_document(&conn, &nd("d1", "Brief", "d1.pdf", &[], 100)).unwrap();
    set_transcription(&conn, "d1", "handwritten words", 5).unwrap();
    // The OCR result arrives afterwards: nothing changes.
    let stored = personal_media::user_db::set_extracted_text(
        &conn,
        "d1",
        TextStatus::Done,
        Some("garbled ocr"),
        Some(1),
        6,
    )
    .unwrap();
    assert!(!stored);
    assert_eq!(
        get_document_text(&conn, "d1").unwrap().as_deref(),
        Some("handwritten words")
    );
    let d = get_document(&conn, "d1").unwrap().unwrap();
    assert_eq!(d.text_source, TextSource::Transcription);
    // Without a transcription the result is stored as OCR.
    insert_document(&conn, &nd("d2", "Zettel", "d2.pdf", &[], 100)).unwrap();
    assert!(
        personal_media::user_db::set_extracted_text(
            &conn,
            "d2",
            TextStatus::Done,
            Some("ocr text"),
            Some(1),
            6
        )
        .unwrap()
    );
    assert_eq!(
        get_document(&conn, "d2").unwrap().unwrap().text_source,
        TextSource::Ocr
    );
}

#[test]
fn metadata_and_notes_update_together() {
    let dir = tempfile::tempdir().unwrap();
    let conn = open_user_db(&dir.path().join("index.db"), &Key32::from_bytes([7; 32])).unwrap();
    insert_document(&conn, &nd("d1", "Brief", "d1.pdf", &[], 100)).unwrap();
    personal_media::user_db::update_document_meta_sourced(
        &conn,
        "d1",
        Some("Neuer Titel"),
        None,
        None,
        Some("kochbuch rezept"),
        DateSource::User,
        200,
    )
    .unwrap();
    let d = get_document(&conn, "d1").unwrap().unwrap();
    assert_eq!(
        (d.title.as_str(), d.notes.as_str()),
        ("Neuer Titel", "kochbuch rezept")
    );
    assert_eq!(ids(&search(&conn, "kochbuch", &all()).unwrap()), ["d1"]);
    assert_eq!(ids(&search(&conn, "neuer", &all()).unwrap()), ["d1"]);
}

#[test]
fn needs_transcription_filter() {
    let (_d, conn) = db();
    add(&conn, "a1", "tagged none", &["handwritten"], "x");
    add(&conn, "b2", "tagged done", &["handwritten", "diary"], "x");
    add(&conn, "c3", "untagged", &["diary"], "x");
    add(&conn, "d4", "wrong case", &["Handwritten"], "x");
    set_transcription(&conn, "b2", "typed text", 9).unwrap();

    let f = ListFilter {
        needs_transcription: true,
        ..web()
    };
    let got: Vec<String> = list_documents(&conn, &f)
        .unwrap()
        .into_iter()
        .map(|d| d.id)
        .collect();
    assert_eq!(got, ["a1"]);

    // Combines with tags_all and the allow-list (only narrows).
    let both = ListFilter {
        tags_all: vec!["diary".into()],
        ..f.clone()
    };
    assert!(list_documents(&conn, &both).unwrap().is_empty());
    let allow_other = ListFilter {
        tag_allow: Some(tag_ids(&conn, &["diary".to_string()]).unwrap()),
        ..f.clone()
    };
    assert!(list_documents(&conn, &allow_other).unwrap().is_empty());
    let allow_hw = ListFilter {
        tag_allow: Some(tag_ids(&conn, &["handwritten".to_string()]).unwrap()),
        ..f.clone()
    };
    assert_eq!(list_documents(&conn, &allow_hw).unwrap().len(), 1);

    // Off by default; search honours it too.
    assert_eq!(list_documents(&conn, &web()).unwrap().len(), 4);
    let hits = search(&conn, "x", &f).unwrap();
    assert_eq!(ids(&hits), ["a1"]);
}

// ---------------------------------------------------------------------------
// v4: remembered devices
// ---------------------------------------------------------------------------

#[test]
fn index_migration_v3_to_v4_keeps_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("index.db");
    {
        // A real v3 database: v1 + v2 + v3 migrations, with data.
        let conn = raw_conn(&path);
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.execute_batch("PRAGMA user_version = 1;").unwrap();
        conn.execute_batch(MIGRATION_V2).unwrap();
        conn.execute_batch(MIGRATION_V3).unwrap();
        conn.execute(
            "INSERT INTO documents(id, wrapped_dek, original_filename, title, mime, size, sha256,
                created_at, updated_at, text_status)
             VALUES ('a1', x'010203', 'a1.pdf', 'Rechnung', 'application/pdf', 1, x'00', 100, 100, 'done')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO token_meta(id, name, scope_json, created_at) VALUES ('t1','bot','{}',5)",
            [],
        )
        .unwrap();
    }
    let conn = open_user_db(&path, &Key32::from_bytes([7; 32])).unwrap();
    let v: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, 5);
    conn.execute(
        "INSERT INTO device_meta(id, label, created_at) VALUES ('d1','Mac · Safari',9)",
        [],
    )
    .unwrap();
    let title: String = conn
        .query_row("SELECT title FROM documents WHERE id='a1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(title, "Rechnung");
    let name: String = conn
        .query_row("SELECT name FROM token_meta WHERE id='t1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(name, "bot");
    drop(conn);
    // Reopening does not migrate again.
    open_user_db(&path, &Key32::from_bytes([7; 32])).unwrap();
}

#[test]
fn search_newest_orders_by_created_at() {
    let (_d, conn) = db();
    // The older document is the stronger match.
    for (id, at, text) in [
        ("old", 100, "zebra zebra zebra"),
        ("new", 200, "one zebra among many other filler words here"),
    ] {
        insert_document(&conn, &nd(id, id, &format!("{id}.pdf"), &[], at)).unwrap();
        set_text(&conn, id, TextStatus::Done, Some(text), Some(1), 7).unwrap();
    }
    let ids = |f: &ListFilter| -> Vec<String> {
        search(&conn, "zebra", f)
            .unwrap()
            .into_iter()
            .map(|h| h.doc.id)
            .collect()
    };
    assert_eq!(ids(&web()), ["old", "new"]);
    let newest = ListFilter {
        sort_newest: true,
        ..web()
    };
    assert_eq!(ids(&newest), ["new", "old"]);
}

fn v4_db(path: &std::path::Path) {
    let conn = raw_conn(path);
    conn.execute_batch(SCHEMA_V1).unwrap();
    conn.execute_batch("PRAGMA user_version = 1;").unwrap();
    conn.execute_batch(MIGRATION_V2).unwrap();
    conn.execute_batch(MIGRATION_V3).unwrap();
    conn.execute_batch(MIGRATION_V4).unwrap();
    conn.execute(
        "INSERT INTO documents(id, wrapped_dek, original_filename, title, mime, size, sha256,
            document_date, created_at, updated_at, text_status)
         VALUES ('a1', x'010203', 'a1.pdf', 'Rechnung', 'application/pdf', 1, x'00',
                 '2025-03-04', 100, 100, 'done')",
        [],
    )
    .unwrap();
}

#[test]
fn index_migration_v4_to_v5_keeps_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("index.db");
    v4_db(&path);
    let conn = open_user_db(&path, &Key32::from_bytes([7; 32])).unwrap();
    let v: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, 5);
    let (date, source): (Option<String>, Option<String>) = conn
        .query_row(
            "SELECT document_date, date_source FROM documents WHERE id='a1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(date.as_deref(), Some("2025-03-04"));
    assert_eq!(source, None);
    let d = get_document(&conn, "a1").unwrap().unwrap();
    assert_eq!(d.date_source, None);
    // The CHECK constraint rejects unknown sources.
    assert!(
        conn.execute("UPDATE documents SET date_source = 'bogus'", [])
            .is_err()
    );
    drop(conn);
    // Reopening does not migrate again.
    open_user_db(&path, &Key32::from_bytes([7; 32])).unwrap();
}

#[test]
fn readonly_open_of_v4_still_works() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("index.db");
    v4_db(&path);
    let conn = open_user_db_readonly(&path, &Key32::from_bytes([7; 32])).unwrap();
    let docs = list_documents(&conn, &all()).unwrap();
    assert_eq!(docs.len(), 1);
    assert_eq!(docs[0].document_date.as_deref(), Some("2025-03-04"));
    assert_eq!(docs[0].date_source, None);
    let d = get_document(&conn, "a1").unwrap().unwrap();
    assert_eq!(d.date_source, None);
    let ver: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, 4, "recover must not migrate");
}

/// The rule "may this viewer see this document at all" lives in the list and
/// search SQL clauses and, for single documents, in `effective_level` plus a
/// tag check. `get_document_visible` runs the SQL clause for one id; this
/// matrix pins it to the Rust rule over channel x default x override x cap x
/// tag allow-list.
#[test]
fn single_get_agrees_with_effective_level_and_tag_rule() {
    let (_d, conn) = db();
    let levels = [Level::Off, Level::Metadata, Level::Full];
    let overrides: [Option<Level>; 4] = [
        None,
        Some(Level::Off),
        Some(Level::Metadata),
        Some(Level::Full),
    ];
    // One document per override, each tagged "a" (and one also "c").
    let docs = ["d-none", "d-off", "d-meta", "d-full"];
    for id in docs {
        add(&conn, id, id, &["a"], "text");
    }
    add(&conn, "d-ac", "d-ac", &["a", "c"], "text");
    let ids_ab = tag_ids(&conn, &["a".to_owned(), "b".to_owned()]).unwrap();
    let (tag_a, tag_b) = (ids_ab[0], ids_ab[1]);
    let allows: [Option<Vec<i64>>; 5] = [
        None,
        Some(vec![]),
        Some(vec![tag_a]),
        Some(vec![tag_b]),
        Some(vec![tag_a, tag_b]),
    ];
    let mut checked = 0;
    for default in levels {
        set_access_defaults(
            &conn,
            &AccessDefaults(
                [Channel::Web, Channel::Mcp, Channel::SemanticIndex]
                    .into_iter()
                    .map(|c| (c, default))
                    .collect(),
            ),
        )
        .unwrap();
        for (id, over) in docs.iter().zip(overrides) {
            for channel in [Channel::Web, Channel::Mcp] {
                set_document_access(&conn, id, channel, over).unwrap();
            }
        }
        for channel in [Channel::Web, Channel::Mcp] {
            for id in docs.iter().chain(&["d-ac"]) {
                for cap in levels {
                    for allow in &allows {
                        let f = ListFilter {
                            access: Some(AccessFilter { channel, cap }),
                            tag_allow: allow.clone(),
                            ..Default::default()
                        };
                        let doc = get_document(&conn, id).unwrap().unwrap();
                        let level = effective_level(&conn, id, channel, cap).unwrap();
                        let tag_ok = match allow {
                            None => true,
                            Some(ids) => doc.tags.iter().any(|t| {
                                ids.iter()
                                    .any(|i| (*i == tag_a && t == "a") || (*i == tag_b && t == "b"))
                            }),
                        };
                        let want = level != Level::Off && tag_ok;
                        let got = get_document_visible(&conn, id, &f).unwrap().is_some();
                        assert_eq!(
                            got, want,
                            "{channel:?} default={default:?} {id} cap={cap:?} allow={allow:?}"
                        );
                        // The list clause agrees with the single get.
                        let listed = list_documents(&conn, &f)
                            .unwrap()
                            .iter()
                            .any(|d| d.id == *id);
                        assert_eq!(
                            listed, want,
                            "list: {channel:?} {id} cap={cap:?} allow={allow:?}"
                        );
                        checked += 1;
                    }
                }
            }
        }
    }
    assert_eq!(checked, 3 * 2 * 5 * 3 * 5);
}

/// Ruling AJ: the MCP channel ignores the stored user default.
#[test]
fn mcp_ignores_the_stored_default() {
    let (_d, conn) = db();
    add(&conn, "x", "x", &["a"], "text");
    set_access_defaults(
        &conn,
        &AccessDefaults(
            [(Channel::Web, Level::Full), (Channel::Mcp, Level::Off)]
                .into_iter()
                .collect(),
        ),
    )
    .unwrap();
    assert_eq!(
        effective_level(&conn, "x", Channel::Mcp, Level::Full).unwrap(),
        Level::Full
    );
    assert!(
        get_document_visible(&conn, "x", &mcp(Level::Full))
            .unwrap()
            .is_some()
    );
}

// ---------------------------------------------------------------------------
// Viewer: tag-scope rules
// ---------------------------------------------------------------------------

/// A viewer limited to the tag `work` (documents also carry other tags).
fn work_viewer(conn: &Connection) -> Viewer {
    let allow = tag_ids(conn, &["work".to_owned()]).unwrap();
    Viewer::mcp(Level::Full, Some(allow))
}

#[test]
fn scoped_filter_on_a_foreign_tag_sees_nothing() {
    let (_d, conn) = db();
    add(&conn, "a", "a", &["work", "private"], "x");
    let v = work_viewer(&conn);
    let ask = |tags: &[&str]| {
        v.scoped(
            &conn,
            ListFilter {
                tags_all: tags.iter().map(|t| t.to_string()).collect(),
                ..Default::default()
            },
        )
        .unwrap()
    };
    assert!(ask(&["work"]).is_some());
    assert!(ask(&[]).is_some());
    assert!(ask(&["private"]).is_none(), "outside the allow-list");
    assert!(ask(&["work", "private"]).is_none());
}

#[test]
fn scoped_transcription_filter_implies_the_handwritten_tag() {
    let (_d, conn) = db();
    add(&conn, "a", "a", &["work", "handwritten"], "x");
    let only_work = work_viewer(&conn);
    let ask = |v: &Viewer| {
        v.scoped(
            &conn,
            ListFilter {
                needs_transcription: true,
                ..Default::default()
            },
        )
        .unwrap()
    };
    assert!(
        ask(&only_work).is_none(),
        "handwritten is not allowed, so asking for it would leak tag membership"
    );
    let allow = tag_ids(&conn, &["work".to_owned(), "handwritten".to_owned()]).unwrap();
    assert!(ask(&Viewer::mcp(Level::Full, Some(allow))).is_some());
    assert!(ask(&Viewer::web()).is_some());
}

#[test]
fn scoped_applies_the_viewers_channel_cap_and_allow_list() {
    let (_d, conn) = db();
    add(&conn, "w", "w", &["work"], "x");
    add(&conn, "p", "p", &["private"], "x");
    let v = work_viewer(&conn);
    let f = v
        .scoped(
            &conn,
            ListFilter {
                limit: 7,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(f.limit, 7, "the caller's own fields stay");
    let seen: Vec<_> = list_documents(&conn, &f)
        .unwrap()
        .into_iter()
        .map(|d| d.id)
        .collect();
    assert_eq!(seen, ["w"]);
}

#[test]
fn redact_tags_hides_names_outside_the_allow_list() {
    let (_d, conn) = db();
    add(&conn, "a", "a", &["work", "hiv-therapy"], "x");
    let mut docs = vec![get_document(&conn, "a").unwrap().unwrap()];
    work_viewer(&conn).redact_tags(&conn, &mut docs).unwrap();
    assert_eq!(docs[0].tags, ["work"]);
    let mut docs = vec![get_document(&conn, "a").unwrap().unwrap()];
    Viewer::web().redact_tags(&conn, &mut docs).unwrap();
    assert_eq!(
        docs[0].tags,
        ["hiv-therapy", "work"],
        "no allow-list, no change"
    );
}

#[test]
fn tags_for_upload_keeps_an_allowed_tag_or_adds_the_first() {
    let (_d, conn) = db();
    let allow = tag_ids(&conn, &["work".to_owned(), "extra".to_owned()]).unwrap();
    let v = Viewer::mcp(Level::Full, Some(allow));
    assert_eq!(
        v.tags_for_upload(&conn, vec!["extra".into()]).unwrap(),
        ["extra"]
    );
    assert_eq!(
        v.tags_for_upload(&conn, vec!["other".into()]).unwrap(),
        ["other", "work"]
    );
    assert_eq!(v.tags_for_upload(&conn, vec![]).unwrap(), ["work"]);
    // No allowed tag exists: nothing to add.
    let none = Viewer::mcp(Level::Full, Some(vec![]));
    assert!(none.tags_for_upload(&conn, vec!["x".into()]).is_err());
    // Unrestricted: untouched.
    assert_eq!(
        Viewer::web()
            .tags_for_upload(&conn, vec!["x".into()])
            .unwrap(),
        ["x"]
    );
}

#[test]
fn tag_writes_normalise_paths() {
    let (_d, conn) = db();
    add(
        &conn,
        "n1",
        "t",
        &[" Finance / Taxes ", "A//B", "plain", "plain"],
        "x",
    );
    let mut got = get_document(&conn, "n1").unwrap().unwrap().tags;
    got.sort();
    assert_eq!(got, vec!["A/B", "Finance/Taxes", "plain"]);
}

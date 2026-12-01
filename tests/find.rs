//! Finding documents for a viewer (list, words, meaning): paging, sorting,
//! scope and redaction, at the interface of `find` with a fake model.

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use common::semantic::*;
use personal_media::find::{Found, Mode, Outcome, Request, find};
use personal_media::keyring::Unlocked;
use personal_media::user_db::{Channel, Level, ListFilter, Viewer, set_document_access, tag_ids};

fn request(mode: Mode, limit: usize, offset: usize) -> Request {
    Request {
        mode,
        criteria: ListFilter::default(),
        newest: false,
        limit,
        offset,
    }
}

async fn found(u: &Arc<Unlocked>, viewer: &Viewer, req: Request) -> (Vec<Found>, bool) {
    match find(u, viewer, req).await.unwrap() {
        Outcome::Found { items, has_next } => (items, has_next),
        Outcome::Unavailable => panic!("unexpected: the model was unavailable"),
    }
}

fn ids(items: &[Found]) -> Vec<&str> {
    items.iter().map(|i| i.doc.id.as_str()).collect()
}

/// Five documents, created at 10..50, newest listed first.
fn five(u: &Unlocked) {
    for (n, id) in ["a", "b", "c", "d", "e"].into_iter().enumerate() {
        doc_at(
            u,
            id,
            &[],
            None,
            10 * (n as i64 + 1),
            "text",
            vec![1.0, 0.0],
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_list_is_paged_and_knows_whether_another_page_follows() {
    let (_t, u) = setup();
    five(&u);
    let web = Viewer::web();
    let (p1, next) = found(&u, &web, request(Mode::List, 2, 0)).await;
    assert_eq!(ids(&p1), ["e", "d"], "newest first");
    assert!(next);
    let (p3, next) = found(&u, &web, request(Mode::List, 2, 4)).await;
    assert_eq!(ids(&p3), ["a"]);
    assert!(!next);
    let (p2, next) = found(&u, &web, request(Mode::List, 2, 2)).await;
    assert_eq!(ids(&p2), ["c", "b"]);
    assert!(next);
    // A page that ends exactly on the last document has no next page.
    let (tail, next) = found(&u, &web, request(Mode::List, 2, 3)).await;
    assert_eq!(ids(&tail), ["b", "a"]);
    assert!(!next);
    let (last, next) = found(&u, &web, request(Mode::List, 5, 0)).await;
    assert_eq!(last.len(), 5);
    assert!(!next);
}

#[tokio::test(flavor = "multi_thread")]
async fn words_find_content_and_give_a_snippet_only_for_full_text() {
    let (_t, u) = setup();
    doc(&u, "full", &[], "the needle is here", vec![1.0, 0.0]);
    doc(&u, "needle-title", &[], "other text", vec![1.0, 0.0]);
    u.with_db(|c| set_document_access(c, "needle-title", Channel::Web, Some(Level::Metadata)))
        .unwrap();
    let (items, next) = found(
        &u,
        &Viewer::web(),
        request(Mode::Words("needle".into()), 10, 0),
    )
    .await;
    assert!(!next);
    let by_id = |id: &str| items.iter().find(|i| i.doc.id == id).unwrap();
    assert_eq!(by_id("full").level, Some(Level::Full));
    assert!(by_id("full").snippet.is_some());
    assert_eq!(by_id("needle-title").level, Some(Level::Metadata));
    assert!(
        by_id("needle-title").snippet.is_none(),
        "content stays out of a metadata-level hit"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn newest_orders_words_by_creation_time() {
    let (_t, u) = setup();
    for (id, at) in [("old", 10), ("new", 30), ("mid", 20)] {
        doc_at(&u, id, &[], None, at, "needle", vec![1.0, 0.0]);
    }
    let mut req = request(Mode::Words("needle".into()), 10, 0);
    req.newest = true;
    let (items, _) = found(&u, &Viewer::web(), req).await;
    assert_eq!(ids(&items), ["new", "mid", "old"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tag_scoped_viewer_gets_its_tags_only_in_every_mode() {
    let (_t, u) = setup();
    doc(&u, "work", &["work", "secret"], "needle", vec![1.0, 0.0]);
    doc(&u, "home", &["home"], "needle", vec![1.0, 0.0]);
    let allow = u.with_db(|c| tag_ids(c, &["work".to_owned()])).unwrap();
    let viewer = Viewer::mcp(Level::Full, Some(allow));
    let engine = Fake::new(vec![1.0, 0.0]);
    let meaning = || Mode::Meaning {
        engine: engine.clone(),
        text: "q".into(),
        limit: 10,
        passage_max: 50,
    };
    for mode in [Mode::List, Mode::Words("needle".into()), meaning()] {
        let (items, _) = found(&u, &viewer, request(mode, 10, 0)).await;
        assert_eq!(ids(&items), ["work"]);
        assert_eq!(items[0].doc.tags, ["work"], "the other tag name is removed");
    }
    // A filter on a tag outside the allow-list finds nothing, in every mode.
    for mode in [Mode::List, Mode::Words("needle".into()), meaning()] {
        let mut req = request(mode, 10, 0);
        req.criteria.tags_all = vec!["home".into()];
        let (items, next) = found(&u, &viewer, req).await;
        assert!(items.is_empty() && !next);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn meaning_is_not_paged_and_can_be_ordered_newest() {
    let (_t, u) = setup();
    doc_at(&u, "near", &[], None, 10, "n", vec![1.0, 0.0]);
    doc_at(&u, "mid", &[], None, 30, "m", vec![0.8, 0.6]);
    doc_at(&u, "far", &[], None, 20, "f", vec![0.0, 1.0]);
    let engine = Fake::new(vec![1.0, 0.0]);
    let mode = |e: &Arc<Fake>| Mode::Meaning {
        engine: e.clone(),
        text: "q".into(),
        limit: 3,
        passage_max: 50,
    };
    // Paging fields are ignored: the best three, best first.
    let (best, next) = found(&u, &Viewer::web(), request(mode(&engine), 1, 2)).await;
    assert_eq!(ids(&best), ["near", "mid", "far"]);
    assert!(!next);
    assert!(best[0].score.unwrap() > best[1].score.unwrap());
    assert!(best.iter().all(|i| i.snippet.is_some()));
    // Newest first among the best.
    let mut req = request(mode(&engine), 1, 0);
    req.newest = true;
    let (newest, _) = found(&u, &Viewer::web(), req).await;
    assert_eq!(ids(&newest), ["mid", "far", "near"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn meaning_without_a_model_is_unavailable() {
    let (_t, u) = setup();
    doc(&u, "a", &[], "text", vec![1.0, 0.0]);
    let engine = Arc::new(Fake {
        available: false,
        fail: false,
        vec: vec![],
        embeds: AtomicUsize::new(0),
    });
    let req = request(
        Mode::Meaning {
            engine,
            text: "q".into(),
            limit: 5,
            passage_max: 50,
        },
        10,
        0,
    );
    assert!(matches!(
        find(&u, &Viewer::web(), req).await.unwrap(),
        Outcome::Unavailable
    ));
}

#[test]
fn criteria_narrow_only_with_tags_dates_or_transcription() {
    assert!(!ListFilter::default().narrows());
    let with = |f: fn(&mut ListFilter)| {
        let mut l = ListFilter::default();
        f(&mut l);
        l.narrows()
    };
    assert!(with(|l| l.tags_all = vec!["x".into()]));
    assert!(with(|l| l.date_from = Some("2024-01-01".into())));
    assert!(with(|l| l.date_to = Some("2024-01-01".into())));
    assert!(with(|l| l.needs_transcription = true));
}

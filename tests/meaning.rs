//! The search-by-meaning pipeline, tested at its own interface with a fake
//! embedding model: no model files, no HTTP, no MCP.

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use common::semantic::*;
use personal_media::keyring::Unlocked;
use personal_media::meaning::{Hit, Outcome, search};
use personal_media::user_db::{Channel, Level, ListFilter, Viewer, set_document_access, tag_ids};

async fn run(
    engine: &Arc<Fake>,
    u: &Arc<Unlocked>,
    viewer: &Viewer,
    criteria: ListFilter,
    limit: usize,
    passage_max: usize,
) -> Outcome {
    search(
        engine.clone(),
        u,
        viewer,
        criteria,
        "wohnung".into(),
        limit,
        passage_max,
    )
    .await
    .unwrap()
}

fn hits(o: Outcome) -> Vec<Hit> {
    match o {
        Outcome::Hits(h) => h,
        Outcome::Unavailable => panic!("expected hits, the model was unavailable"),
    }
}

fn ids(h: &[Hit]) -> Vec<&str> {
    h.iter().map(|h| h.doc.id.as_str()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_model_is_unavailable_and_nothing_is_embedded() {
    let (_t, u) = setup();
    doc(&u, "a", &[], "text", vec![1.0, 0.0]);
    let engine = Arc::new(Fake {
        available: false,
        fail: false,
        vec: vec![1.0, 0.0],
        embeds: AtomicUsize::new(0),
    });
    let o = run(&engine, &u, &Viewer::web(), ListFilter::default(), 5, 100).await;
    assert!(matches!(o, Outcome::Unavailable));
    assert_eq!(engine.embeds(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_embedding_is_unavailable() {
    let (_t, u) = setup();
    doc(&u, "a", &[], "text", vec![1.0, 0.0]);
    let engine = Arc::new(Fake {
        available: true,
        fail: true,
        vec: vec![],
        embeds: AtomicUsize::new(0),
    });
    let o = run(&engine, &u, &Viewer::web(), ListFilter::default(), 5, 100).await;
    assert!(matches!(o, Outcome::Unavailable));
    assert_eq!(engine.embeds(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn hits_come_best_first_up_to_the_limit_with_capped_passages() {
    let (_t, u) = setup();
    doc(&u, "near", &[], "abcdefghij", vec![1.0, 0.0]);
    doc(&u, "mid", &[], "klmnopqrst", vec![0.8, 0.6]);
    doc(&u, "far", &[], "uvwxyz", vec![0.0, 1.0]);
    let engine = Fake::new(vec![1.0, 0.0]);
    let all = hits(run(&engine, &u, &Viewer::web(), ListFilter::default(), 10, 5).await);
    assert_eq!(ids(&all), ["near", "mid", "far"]);
    assert!(all[0].score > all[1].score && all[1].score > all[2].score);
    assert_eq!(
        all[0].passage, "abcd…",
        "cut to the cap, the ellipsis included"
    );
    assert_eq!(all[2].passage, "uvwx…");
    let two = hits(run(&engine, &u, &Viewer::web(), ListFilter::default(), 2, 100).await);
    assert_eq!(ids(&two), ["near", "mid"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_visible_loads_no_model() {
    let (_t, u) = setup();
    let engine = Fake::new(vec![1.0, 0.0]);
    // Nothing indexed at all.
    let o = run(&engine, &u, &Viewer::web(), ListFilter::default(), 5, 100).await;
    assert!(hits(o).is_empty());
    // Indexed, but the semantic index switch is off for the document.
    doc(&u, "a", &[], "text", vec![1.0, 0.0]);
    u.with_db(|c| set_document_access(c, "a", Channel::SemanticIndex, Some(Level::Off)))
        .unwrap();
    let o = run(&engine, &u, &Viewer::web(), ListFilter::default(), 5, 100).await;
    assert!(hits(o).is_empty());
    // Indexed, but hidden on the viewer's channel.
    u.with_db(|c| {
        set_document_access(c, "a", Channel::SemanticIndex, Some(Level::Full)).unwrap();
        set_document_access(c, "a", Channel::Web, Some(Level::Off)).unwrap();
    });
    let o = run(&engine, &u, &Viewer::web(), ListFilter::default(), 5, 100).await;
    assert!(hits(o).is_empty());
    // Indexed, but the viewer's cap is below full text.
    u.with_db(|c| set_document_access(c, "a", Channel::Web, None))
        .unwrap();
    let capped = Viewer::mcp(Level::Metadata, None);
    let o = run(&engine, &u, &capped, ListFilter::default(), 5, 100).await;
    assert!(hits(o).is_empty());
    assert_eq!(engine.embeds(), 0, "the model was never asked");
}

#[tokio::test(flavor = "multi_thread")]
async fn criteria_narrow_the_search() {
    let (_t, u) = setup();
    doc(&u, "work", &["work"], "w", vec![1.0, 0.0]);
    doc(&u, "home", &["home"], "h", vec![1.0, 0.0]);
    let engine = Fake::new(vec![1.0, 0.0]);
    let criteria = ListFilter {
        tags_all: vec!["work".into()],
        ..Default::default()
    };
    let h = hits(run(&engine, &u, &Viewer::web(), criteria, 5, 100).await);
    assert_eq!(ids(&h), ["work"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tag_scoped_viewer_sees_only_its_tags_and_never_the_others() {
    let (_t, u) = setup();
    doc(&u, "work", &["work", "hiv-therapy"], "w", vec![1.0, 0.0]);
    doc(&u, "home", &["home"], "h", vec![1.0, 0.0]);
    let engine = Fake::new(vec![1.0, 0.0]);
    let allow = u.with_db(|c| tag_ids(c, &["work".to_owned()])).unwrap();
    let viewer = Viewer::mcp(Level::Full, Some(allow));
    let h = hits(run(&engine, &u, &viewer, ListFilter::default(), 5, 100).await);
    assert_eq!(ids(&h), ["work"]);
    assert_eq!(h[0].doc.tags, ["work"], "the hidden tag name is removed");
    // Asking for a tag outside the allow-list finds nothing, and does not
    // even load the model.
    let before = engine.embeds();
    let foreign = ListFilter {
        tags_all: vec!["home".into()],
        ..Default::default()
    };
    let h = hits(run(&engine, &u, &viewer, foreign, 5, 100).await);
    assert!(h.is_empty());
    assert_eq!(engine.embeds(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_level_below_full_hides_the_document_on_its_channel() {
    let (_t, u) = setup();
    let engine = Fake::new(vec![1.0, 0.0]);
    let viewers = [
        ("web", Viewer::web(), Channel::Web),
        ("mcp", Viewer::mcp(Level::Full, None), Channel::Mcp),
    ];
    let mut n = 0u8;
    for hide in [Level::Metadata, Level::Off] {
        for channel in [Channel::Web, Channel::Mcp, Channel::SemanticIndex] {
            // Each document needs its own first letter (the test sha).
            let id = format!("{}-{channel:?}-{hide:?}", (b'a' + n) as char);
            n += 1;
            doc(&u, &id, &[], "text", vec![1.0, 0.0]);
            u.with_db(|c| set_document_access(c, &id, channel, Some(hide)))
                .unwrap();
            for (name, viewer, own) in &viewers {
                let h = hits(run(&engine, &u, viewer, ListFilter::default(), 50, 100).await);
                // Hidden for the viewer whose channel it is, and for everyone
                // when the semantic index itself is lowered.
                let hidden = channel == Channel::SemanticIndex || channel == *own;
                assert_eq!(!ids(&h).contains(&id.as_str()), hidden, "{id} for {name}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn date_criteria_narrow_the_search() {
    let (_t, u) = setup();
    doc_dated(&u, "jan", &[], Some("2024-01-10"), "a", vec![1.0, 0.0]);
    doc_dated(&u, "jun", &[], Some("2024-06-10"), "b", vec![1.0, 0.0]);
    doc_dated(&u, "next", &[], Some("2025-01-10"), "c", vec![1.0, 0.0]);
    let engine = Fake::new(vec![1.0, 0.0]);
    let criteria = ListFilter {
        date_from: Some("2024-03-01".into()),
        date_to: Some("2024-12-31".into()),
        ..Default::default()
    };
    let h = hits(run(&engine, &u, &Viewer::web(), criteria, 5, 100).await);
    assert_eq!(ids(&h), ["jun"]);
}

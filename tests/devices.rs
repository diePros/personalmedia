//! Remembered-device tokens: storage, resume, expiry, eviction, revocation.

mod common;

use std::sync::Arc;

use common::*;
use personal_media::devices::{
    CurrentSession, DEVICE_TTL_SECS, MAX_DEVICES, RevokeFailure, Targets, create_device,
    device_label, resume_device, revoke,
};
use personal_media::keyring::Unlocked;
use personal_media::tokens::{authenticate, create_token};
use personal_media::user_db::{Access, Content, TokenScope, list_device_meta};

const NOW: i64 = 1_800_000_000;

fn setup() -> (TestApp, Arc<Unlocked>) {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    (t, u)
}

fn user_id(t: &TestApp) -> String {
    t.state.sys.user_by_name("alice").unwrap().unwrap().id
}

fn id_of(token: &str) -> &str {
    token
        .strip_prefix("pmd_")
        .unwrap()
        .split('_')
        .next()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn create_then_resume_returns_same_user_and_device_id() {
    let (t, u) = setup();
    let token = create_device(&t.state.sys, &u, "Mac · Safari", NOW).unwrap();
    assert!(token.starts_with("pmd_"));
    let r = resume_device(&t.state, &token, NOW + 10).unwrap();
    assert_eq!(r.user.id, user_id(&t));
    assert_eq!(r.device_id, id_of(&token));
    let metas = r.unlocked.with_db(list_device_meta).unwrap();
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].label, "Mac · Safari");
    assert_eq!(metas[0].last_used_at, Some(NOW + 10));
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_secret_fails_not_genuine() {
    let (t, u) = setup();
    let token = create_device(&t.state.sys, &u, "x", NOW).unwrap();
    let bad = format!("{}{}", &token[..token.len() - 64], "0".repeat(64));
    let e = resume_device(&t.state, &bad, NOW + 1).err().unwrap();
    assert!(!e.genuine);
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_token_fails_genuine() {
    let (t, u) = setup();
    let token = create_device(&t.state.sys, &u, "x", NOW).unwrap();
    let e = resume_device(&t.state, &token, NOW + DEVICE_TTL_SECS + 1)
        .err()
        .unwrap();
    assert!(e.genuine);
    // A wrong secret on an expired row is still not genuine.
    let bad = format!("{}{}", &token[..token.len() - 64], "0".repeat(64));
    let e = resume_device(&t.state, &bad, NOW + DEVICE_TTL_SECS + 1)
        .err()
        .unwrap();
    assert!(!e.genuine);
}

#[tokio::test(flavor = "multi_thread")]
async fn sliding_expiry_extends_at_most_once_a_day() {
    let (t, u) = setup();
    let token = create_device(&t.state.sys, &u, "x", NOW).unwrap();
    let id = id_of(&token).to_owned();
    let exp = || t.state.sys.token_full(&id).unwrap().unwrap().expires_at;
    assert_eq!(exp(), Some(NOW + DEVICE_TTL_SECS));
    resume_device(&t.state, &token, NOW).unwrap();
    resume_device(&t.state, &token, NOW + 3600).unwrap();
    assert_eq!(exp(), Some(NOW + DEVICE_TTL_SECS));
    resume_device(&t.state, &token, NOW + 2 * 86400).unwrap();
    assert_eq!(exp(), Some(NOW + 2 * 86400 + DEVICE_TTL_SECS));
}

#[tokio::test(flavor = "multi_thread")]
async fn twenty_first_device_evicts_least_recently_used() {
    let (t, u) = setup();
    let mut tokens = Vec::new();
    for i in 0..MAX_DEVICES {
        tokens.push(create_device(&t.state.sys, &u, &format!("d{i}"), NOW + i as i64).unwrap());
    }
    // Use the oldest one, so the second-oldest is now the least recent.
    resume_device(&t.state, &tokens[0], NOW + 100).unwrap();
    let new = create_device(&t.state.sys, &u, "new", NOW + 200).unwrap();
    let metas = u.with_db(list_device_meta).unwrap();
    assert_eq!(metas.len(), MAX_DEVICES);
    assert!(resume_device(&t.state, &tokens[1], NOW + 300).is_err());
    assert!(resume_device(&t.state, &tokens[0], NOW + 300).is_ok());
    assert!(resume_device(&t.state, &new, NOW + 300).is_ok());
    assert_eq!(
        t.state.sys.token_ids_for_user(&user_id(&t)).unwrap().len(),
        MAX_DEVICES
    );
}

/// A session of alice's, tied to `device` if given. Returns its id.
fn session_on(t: &TestApp, u: &Arc<Unlocked>, device: Option<&str>) -> String {
    let user = t.state.sys.user_by_name("alice").unwrap().unwrap();
    t.state
        .sessions
        .create(&user, u.clone(), None, device.map(str::to_owned))
        .0
}

fn live(t: &TestApp, session: &str) -> bool {
    t.state.sessions.get(session).is_some()
}

/// Makes the system `tokens` table refuse deletes, like a failing disk.
fn break_system_deletes(t: &TestApp) {
    let conn =
        rusqlite::Connection::open(t.dir.path().join(personal_media::system_db::SYSTEM_DB_FILE))
            .unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_token_delete BEFORE DELETE ON tokens \
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
    )
    .unwrap();
}

/// Makes the user's device metadata refuse deletes.
fn break_meta_deletes(u: &Unlocked) {
    u.with_db(|c| {
        c.execute_batch(
            "CREATE TRIGGER fail_meta_delete BEFORE DELETE ON device_meta \
             BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
        )?;
        anyhow::Ok(())
    })
    .unwrap();
}

fn current<'a>(id: &'a str, device: Option<&'a str>) -> Option<CurrentSession<'a>> {
    Some(CurrentSession {
        id,
        device_id: device,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_one_and_foreign_device() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let a = create_device(sys, &u, "a", NOW).unwrap();
    let b = create_device(sys, &u, "b", NOW).unwrap();
    let out = revoke(sys, ss, &u, Targets::Devices(&["nope"]), None);
    assert!(out.revoked.is_empty() && out.failure.is_none());
    let out = revoke(sys, ss, &u, Targets::Devices(&[id_of(&a)]), None);
    assert_eq!(out.revoked, [id_of(&a)]);
    assert!(out.failure.is_none());
    assert!(resume_device(&t.state, &a, NOW + 1).is_err());
    assert!(resume_device(&t.state, &b, NOW + 1).is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_all_devices_keeps_mcp_tokens() {
    let (t, u) = setup();
    let scope = TokenScope {
        access: Access::Read,
        content: Content::FullText,
        tags: None,
    };
    let mcp = create_token(&t.state.sys, &u, "bot", scope, NOW).unwrap();
    let d1 = create_device(&t.state.sys, &u, "a", NOW).unwrap();
    let d2 = create_device(&t.state.sys, &u, "b", NOW).unwrap();
    let out = revoke(&t.state.sys, &t.state.sessions, &u, Targets::All, None);
    assert_eq!(out.revoked.len(), 2);
    assert!(resume_device(&t.state, &d1, NOW + 1).is_err());
    assert!(resume_device(&t.state, &d2, NOW + 1).is_err());
    assert!(u.with_db(list_device_meta).unwrap().is_empty());
    let state = t.state.clone();
    let ok = tokio::task::spawn_blocking(move || authenticate(&state, &mcp).is_ok())
        .await
        .unwrap();
    assert!(ok);
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_a_device_ends_only_its_sessions() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let a = create_device(sys, &u, "a", NOW).unwrap();
    let b = create_device(sys, &u, "b", NOW).unwrap();
    let (on_a, on_b) = (
        session_on(&t, &u, Some(id_of(&a))),
        session_on(&t, &u, Some(id_of(&b))),
    );
    let plain = session_on(&t, &u, None);
    revoke(sys, ss, &u, Targets::Devices(&[id_of(&a)]), None);
    assert!(!live(&t, &on_a));
    assert!(live(&t, &on_b) && live(&t, &plain));
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_the_current_device_keeps_its_session_without_the_device() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let a = create_device(sys, &u, "a", NOW).unwrap();
    let here = session_on(&t, &u, Some(id_of(&a)));
    let out = revoke(
        sys,
        ss,
        &u,
        Targets::Devices(&[id_of(&a)]),
        current(&here, Some(id_of(&a))),
    );
    assert!(out.current_device_revoked);
    let s = ss.get(&here).expect("the session in use survives");
    assert_eq!(s.device_id, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_system_revoke_still_ends_the_sessions() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let a = create_device(sys, &u, "a", NOW).unwrap();
    let on_a = session_on(&t, &u, Some(id_of(&a)));
    break_system_deletes(&t);
    let out = revoke(sys, ss, &u, Targets::Devices(&[id_of(&a)]), None);
    assert!(matches!(out.failure, Some(RevokeFailure::System(_))));
    assert!(out.revoked.is_empty());
    assert!(!live(&t, &on_a));
    assert!(
        resume_device(&t.state, &a, NOW + 1).is_ok(),
        "the row is still there: the caller is told it failed"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_meta_cleanup_still_revokes_access_and_ends_sessions() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let a = create_device(sys, &u, "a", NOW).unwrap();
    let on_a = session_on(&t, &u, Some(id_of(&a)));
    break_meta_deletes(&u);
    let out = revoke(sys, ss, &u, Targets::Devices(&[id_of(&a)]), None);
    assert!(matches!(out.failure, Some(RevokeFailure::Meta(_))));
    assert_eq!(
        out.revoked,
        [id_of(&a)],
        "the system row, which grants access, is gone"
    );
    assert!(!live(&t, &on_a));
    assert!(resume_device(&t.state, &a, NOW + 1).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn others_keeps_the_current_device_and_ends_every_other_session() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let a = create_device(sys, &u, "a", NOW).unwrap();
    let b = create_device(sys, &u, "b", NOW).unwrap();
    let here = session_on(&t, &u, Some(id_of(&a)));
    let (on_b, plain) = (
        session_on(&t, &u, Some(id_of(&b))),
        session_on(&t, &u, None),
    );
    let out = revoke(
        sys,
        ss,
        &u,
        Targets::Others,
        current(&here, Some(id_of(&a))),
    );
    assert_eq!(out.revoked, [id_of(&b)]);
    assert!(!out.current_device_revoked);
    assert!(live(&t, &here));
    assert_eq!(ss.get(&here).unwrap().device_id.as_deref(), Some(id_of(&a)));
    assert!(!live(&t, &on_b) && !live(&t, &plain));
    assert!(resume_device(&t.state, &a, NOW + 1).is_ok());
    assert!(resume_device(&t.state, &b, NOW + 1).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_others_revoke_still_ends_every_other_session() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let a = create_device(sys, &u, "a", NOW).unwrap();
    let b = create_device(sys, &u, "b", NOW).unwrap();
    let here = session_on(&t, &u, Some(id_of(&a)));
    let on_b = session_on(&t, &u, Some(id_of(&b)));
    break_system_deletes(&t);
    let out = revoke(
        sys,
        ss,
        &u,
        Targets::Others,
        current(&here, Some(id_of(&a))),
    );
    assert!(matches!(out.failure, Some(RevokeFailure::System(_))));
    assert!(live(&t, &here));
    assert!(!live(&t, &on_b));
}

#[tokio::test(flavor = "multi_thread")]
async fn all_without_a_current_session_ends_every_session() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let a = create_device(sys, &u, "a", NOW).unwrap();
    let (on_a, plain) = (
        session_on(&t, &u, Some(id_of(&a))),
        session_on(&t, &u, None),
    );
    revoke(sys, ss, &u, Targets::All, None);
    assert!(!live(&t, &on_a) && !live(&t, &plain));
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_all_revoke_still_ends_other_sessions_and_unlinks_the_current_one() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let a = create_device(sys, &u, "a", NOW).unwrap();
    let b = create_device(sys, &u, "b", NOW).unwrap();
    let here = session_on(&t, &u, Some(id_of(&a)));
    let on_b = session_on(&t, &u, Some(id_of(&b)));
    break_system_deletes(&t);
    let out = revoke(sys, ss, &u, Targets::All, current(&here, Some(id_of(&a))));
    assert!(matches!(out.failure, Some(RevokeFailure::System(_))));
    assert!(!out.current_device_revoked, "the row is still there");
    assert!(!live(&t, &on_b));
    assert_eq!(ss.get(&here).unwrap().device_id, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_row_without_metadata_is_revoked_and_its_sessions_end() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let a = create_device(sys, &u, "a", NOW).unwrap();
    let on_a = session_on(&t, &u, Some(id_of(&a)));
    u.with_db(|c| personal_media::user_db::delete_device_meta(c, id_of(&a)))
        .unwrap();
    let out = revoke(sys, ss, &u, Targets::Devices(&[id_of(&a)]), None);
    assert_eq!(out.revoked, [id_of(&a)]);
    assert!(out.failure.is_none());
    assert!(!live(&t, &on_a));
    assert!(resume_device(&t.state, &a, NOW + 1).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn another_users_device_is_left_alone() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let bob = t.session_for("bob");
    let bob_u = t.state.sessions.get(&bob.cookie).unwrap().unlocked;
    let theirs = create_device(sys, &bob_u, "bob's", NOW).unwrap();
    let bob_user = sys.user_by_name("bob").unwrap().unwrap();
    let (bob_session, _) = ss.create(
        &bob_user,
        bob_u.clone(),
        None,
        Some(id_of(&theirs).to_owned()),
    );
    let out = revoke(sys, ss, &u, Targets::Devices(&[id_of(&theirs)]), None);
    assert!(out.revoked.is_empty() && out.failure.is_none());
    assert!(
        live(&t, &bob_session),
        "a session of another user never ends"
    );
    assert!(resume_device(&t.state, &theirs, NOW + 1).is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_lookup_never_ends_another_users_session() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let bob = t.session_for("bob");
    let bob_u = t.state.sessions.get(&bob.cookie).unwrap().unlocked;
    let theirs = create_device(sys, &bob_u, "bob's", NOW).unwrap();
    let bob_user = sys.user_by_name("bob").unwrap().unwrap();
    let (bob_session, _) = ss.create(
        &bob_user,
        bob_u.clone(),
        None,
        Some(id_of(&theirs).to_owned()),
    );
    // The ownership lookup itself fails: the system database is gone.
    let conn =
        rusqlite::Connection::open(t.dir.path().join(personal_media::system_db::SYSTEM_DB_FILE))
            .unwrap();
    conn.execute_batch("ALTER TABLE tokens RENAME TO tokens_away;")
        .unwrap();
    let out = revoke(sys, ss, &u, Targets::Devices(&[id_of(&theirs)]), None);
    assert!(matches!(out.failure, Some(RevokeFailure::System(_))));
    assert!(live(&t, &bob_session));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failure_that_leaves_access_outranks_a_failed_cleanup() {
    let (t, u) = setup();
    let (sys, ss) = (&t.state.sys, &t.state.sessions);
    let a = create_device(sys, &u, "a", NOW).unwrap();
    let b = create_device(sys, &u, "b", NOW).unwrap();
    // Cleanup of A fails (metadata delete); B's system row cannot be deleted.
    let conn =
        rusqlite::Connection::open(t.dir.path().join(personal_media::system_db::SYSTEM_DB_FILE))
            .unwrap();
    conn.execute_batch(&format!(
        "CREATE TRIGGER keep_b BEFORE DELETE ON tokens WHEN old.token_id = '{}' \
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
        id_of(&b)
    ))
    .unwrap();
    break_meta_deletes(&u);
    let out = revoke(sys, ss, &u, Targets::Devices(&[id_of(&a), id_of(&b)]), None);
    assert!(matches!(out.failure, Some(RevokeFailure::System(_))));
    assert_eq!(out.revoked, [id_of(&a)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_meta_cleanup_for_all_and_others_still_revokes_access() {
    for all in [true, false] {
        let (t, u) = setup();
        let (sys, ss) = (&t.state.sys, &t.state.sessions);
        let a = create_device(sys, &u, "a", NOW).unwrap();
        let b = create_device(sys, &u, "b", NOW).unwrap();
        let on_b = session_on(&t, &u, Some(id_of(&b)));
        break_meta_deletes(&u);
        let (targets, cur) = if all {
            (Targets::All, None)
        } else {
            (Targets::Others, current("here", Some(id_of(&a))))
        };
        let out = revoke(sys, ss, &u, targets, cur);
        assert!(matches!(out.failure, Some(RevokeFailure::Meta(_))));
        assert!(resume_device(&t.state, &b, NOW + 1).is_err());
        assert!(!live(&t, &on_b));
        assert_eq!(resume_device(&t.state, &a, NOW + 1).is_err(), all);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn device_token_is_not_an_mcp_bearer() {
    let (t, u) = setup();
    let token = create_device(&t.state.sys, &u, "x", NOW).unwrap();
    assert!(authenticate(&t.state, &token).is_err());
    // Same id and secret under the static prefix is no bearer either.
    let as_static = token.replacen("pmd_", "pm_", 1);
    assert!(authenticate(&t.state, &as_static).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_token_does_not_resume() {
    let (t, u) = setup();
    let scope = TokenScope {
        access: Access::Read,
        content: Content::FullText,
        tags: None,
    };
    let mcp = create_token(&t.state.sys, &u, "bot", scope, NOW).unwrap();
    assert!(resume_device(&t.state, &mcp, NOW).is_err());
    let as_device = mcp.replacen("pm_", "pmd_", 1);
    assert!(resume_device(&t.state, &as_device, NOW).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn disabled_user_does_not_resume() {
    let (t, u) = setup();
    let token = create_device(&t.state.sys, &u, "x", NOW).unwrap();
    t.state.sys.set_disabled(&user_id(&t), true).unwrap();
    assert!(resume_device(&t.state, &token, NOW + 1).is_err());
}

#[test]
fn device_label_table() {
    let cases = [
        (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
            "iPhone · Safari",
        ),
        (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
            "iPhone · Safari",
        ),
        (
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
            "Android · Chrome",
        ),
        (
            "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
            "Linux · Firefox",
        ),
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
            "Mac · Safari",
        ),
        (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36 Edg/124.0",
            "Windows · Edge",
        ),
        ("", "Unknown device · Browser"),
    ];
    for (ua, want) in cases {
        assert_eq!(device_label(ua), want, "{ua}");
    }
    assert_eq!(device_label(&"x".repeat(500)).chars().count(), 24);
    assert!(
        device_label(&format!("Firefox/1 {}", "a".repeat(100)))
            .chars()
            .count()
            <= 60
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn resume_after_restart_unlocks_a_locked_user() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let token = {
        let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
        create_device(&t.state.sys, &u, "x", NOW).unwrap()
    };
    t.state.sessions.remove(&c.cookie);
    assert!(t.state.keyring.get(&user_id(&t)).is_none());
    let r = resume_device(&t.state, &token, NOW + 5).unwrap();
    assert_eq!(r.user.id, user_id(&t));
    let metas = r.unlocked.with_db(list_device_meta).unwrap();
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].last_used_at, Some(NOW + 5));
}

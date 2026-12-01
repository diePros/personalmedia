//! Remembered devices: a `pmd_{id}_{secret}` token kept in a cookie lets a
//! browser resume without the password. Like MCP tokens, the system row holds
//! the UMK wrapped under a key derived from the secret; label and last use
//! live in the user's index DB. Device tokens expire (sliding) and are never
//! valid MCP bearers.

use std::sync::Arc;

use anyhow::Context;
use zeroize::Zeroizing;

use crate::crypto::{INFO_DEVICE, Key32, aad, fill_random, secret_kek, unwrap_key, wrap_key};
use crate::keyring::Unlocked;
use crate::system_db::{SystemDb, UserRow};
use crate::tokens::split_token;
use crate::user_db::{
    DeviceMeta, delete_all_device_meta, delete_device_meta, insert_device_meta, list_device_meta,
    touch_device_meta,
};
use crate::web::AppState;
use crate::web::session::SessionStore;

/// `tokens.kind` of a device row.
const KIND_DEVICE: &str = "device";
const PREFIX: &str = "pmd_";
/// Lifetime of a device token, renewed on use.
pub const DEVICE_TTL_SECS: i64 = 90 * 24 * 3600;
/// Remembered devices per user; the least recently used one is evicted.
pub const MAX_DEVICES: usize = 20;
/// The expiry is pushed out at most this often.
const SLIDE_EVERY_SECS: i64 = 24 * 3600;

/// Creates a device token for `u`. Returns the full `pmd_…` token; it cannot
/// be recovered later. The system row is written first and removed again if
/// the metadata insert fails.
pub fn create_device(
    sys: &SystemDb,
    u: &Unlocked,
    label: &str,
    now: i64,
) -> anyhow::Result<String> {
    let mut id_bytes = [0u8; 16];
    fill_random(&mut id_bytes);
    let id = hex::encode(id_bytes);
    let mut secret = Zeroizing::new([0u8; 32]);
    fill_random(secret.as_mut());
    let secret_hex = Zeroizing::new(hex::encode(secret.as_slice()));

    let kek = secret_kek(&secret, INFO_DEVICE);
    let wrapped = wrap_key(&kek, u.umk(), aad::umk_device(&id).as_bytes());
    sys.insert_device_token(&id, &u.user_id, &wrapped, now + DEVICE_TTL_SECS)
        .context("storing device token")?;

    let meta = DeviceMeta {
        id: id.clone(),
        label: label.to_owned(),
        created_at: now,
        last_used_at: Some(now),
    };
    if let Err(e) = u.with_db(|c| insert_device_meta(c, &meta)) {
        if let Err(e2) = sys.delete_token(&id) {
            tracing::error!(error = %e2, "could not roll back device row");
        }
        return Err(e.context("storing device metadata"));
    }

    // Over the cap: evict the least recently used (the list is newest first),
    // never the device just created. A failure here must not lose the token.
    if let Err(e) = evict_over_cap(sys, u, &id) {
        tracing::error!(error = %e, "could not evict old devices");
    }
    Ok(format!("{PREFIX}{id}_{}", secret_hex.as_str()))
}

fn evict_over_cap(sys: &SystemDb, u: &Unlocked, keep: &str) -> anyhow::Result<()> {
    let all = u.with_db(list_device_meta)?;
    for old in all.iter().skip(MAX_DEVICES).filter(|d| d.id != keep) {
        sys.delete_token(&old.id)?;
        u.with_db(|c| delete_device_meta(c, &old.id))?;
    }
    Ok(())
}

/// A successfully resumed device login.
pub struct Resumed {
    pub user: UserRow,
    pub unlocked: Arc<Unlocked>,
    pub device_id: String,
}

/// Why a resume failed. `genuine`: the secret was right but the row had
/// expired (the normal end of a device's life, not a guess). `internal`: a
/// database or unlock error, nothing to do with the token: callers keep the
/// cookie and count no failure.
#[derive(Debug)]
pub struct ResumeFail {
    pub genuine: bool,
    pub internal: bool,
}

impl ResumeFail {
    const BAD: ResumeFail = ResumeFail {
        genuine: false,
        internal: false,
    };
    const INTERNAL: ResumeFail = ResumeFail {
        genuine: false,
        internal: true,
    };
}

fn unwrap_with_secret(id: &str, secret_hex: &str, wrapped: &[u8]) -> Option<Key32> {
    let mut secret = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(secret_hex, secret.as_mut()).ok()?;
    let kek = secret_kek(&secret, INFO_DEVICE);
    unwrap_key(&kek, wrapped, aad::umk_device(id).as_bytes()).ok()
}

/// Resumes a login from a `pmd_` token. Blocking (SQLite).
pub fn resume_device(state: &AppState, token: &str, now: i64) -> Result<Resumed, ResumeFail> {
    let (id, secret_hex) = split_token(token, PREFIX).ok_or(ResumeFail::BAD)?;
    let row = state
        .sys
        .token_full(id)
        .map_err(|e| {
            tracing::error!(error = %e, "device lookup failed");
            ResumeFail::INTERNAL
        })?
        .ok_or(ResumeFail::BAD)?;
    if row.kind != KIND_DEVICE {
        return Err(ResumeFail::BAD);
    }
    let Some(expires_at) = row.expires_at else {
        return Err(ResumeFail::BAD);
    };
    let umk = unwrap_with_secret(id, secret_hex, &row.wrapped);
    if expires_at <= now {
        return Err(ResumeFail {
            genuine: umk.is_some(),
            internal: false,
        });
    }
    let umk = umk.ok_or(ResumeFail::BAD)?;
    let user = state
        .sys
        .user_by_id(&row.user_id)
        .map_err(|e| {
            tracing::error!(error = %e, "user lookup failed");
            ResumeFail::INTERNAL
        })?
        .ok_or(ResumeFail::BAD)?;
    if user.disabled {
        return Err(ResumeFail::BAD);
    }
    let unlocked = state
        .keyring
        .unlock(&row.user_id, umk, &user.index_key_wrapped)
        .map_err(|e| {
            tracing::error!(error = %e, "device unlock failed");
            ResumeFail::INTERNAL
        })?;

    // Sliding expiry, written at most once a day.
    if expires_at < now + DEVICE_TTL_SECS - SLIDE_EVERY_SECS
        && let Err(e) = state.sys.set_token_expiry(id, now + DEVICE_TTL_SECS)
    {
        tracing::warn!(error = %e, "could not extend device expiry");
    }
    if let Err(e) = unlocked.with_db(|c| touch_device_meta(c, id, now)) {
        tracing::warn!(error = %e, "could not update device last_used_at");
    }
    Ok(Resumed {
        user,
        unlocked,
        device_id: id.to_owned(),
    })
}

/// Which devices a revocation applies to.
pub enum Targets<'a> {
    /// These devices, if they are the user's. Ids that are not theirs are
    /// skipped (nothing is revoked, nothing ends).
    Devices(&'a [&'a str]),
    /// Every device except the current session's own, and every session of
    /// the user except the current one.
    Others,
    /// Every device. Every session of the user ends except the current one,
    /// which only stops belonging to its device.
    All,
}

/// The session a request runs in, if any.
#[derive(Clone, Copy)]
pub struct CurrentSession<'a> {
    pub id: &'a str,
    /// The remembered device the session was started from, if any.
    pub device_id: Option<&'a str>,
}

/// Which half of a revocation failed. The storage and the sessions are
/// handled separately: sessions end whatever the storage did.
#[derive(Debug)]
pub enum RevokeFailure {
    /// The system row, which is what grants access. It may still exist.
    System(anyhow::Error),
    /// The metadata in the user's database. Access is already gone.
    Meta(anyhow::Error),
}

impl std::fmt::Display for RevokeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RevokeFailure::System(e) | RevokeFailure::Meta(e) => e.fmt(f),
        }
    }
}

/// What a revocation did.
#[derive(Debug)]
pub struct Revocation {
    /// Devices whose system row is gone.
    pub revoked: Vec<String>,
    /// The first storage error, if any.
    pub failure: Option<RevokeFailure>,
    /// The current session's own device is among the revoked ones: its cookie
    /// should go too.
    pub current_device_revoked: bool,
}

/// Revokes devices of `u` and ends the sessions that depend on them.
///
/// Order: the system row goes first (it grants access), then the metadata in
/// the user's database, then the sessions. Sessions of every targeted device
/// end even when the storage fails, because the row may be gone already or
/// the user wants the device signed out regardless; the current session
/// is the exception, it only loses its device. Only `u`'s own sessions can
/// end, whatever ids are passed. MCP tokens are untouched.
pub fn revoke(
    sys: &SystemDb,
    sessions: &SessionStore,
    u: &Unlocked,
    targets: Targets<'_>,
    current: Option<CurrentSession<'_>>,
) -> Revocation {
    let done = match &targets {
        Targets::Devices(ids) => revoke_listed(sys, u, ids),
        Targets::Others => {
            let keep = current.and_then(|c| c.device_id);
            revoke_rows(
                u,
                || sys.delete_device_tokens_except(&u.user_id, keep),
                |c, ids| ids.iter().try_for_each(|id| delete_device_meta(c, id)),
            )
        }
        Targets::All => revoke_rows(
            u,
            || sys.delete_device_tokens(&u.user_id),
            |c, _| delete_all_device_meta(c),
        ),
    };

    // The session in use only loses its device; the other sessions of that
    // device end below.
    if let Some(c) = current
        && let Some(own) = c.device_id
        && (matches!(targets, Targets::All) || done.ends(own))
    {
        sessions.clear_device(c.id);
    }
    for id in done.ended() {
        sessions.remove_user_device(&u.user_id, id);
    }
    if matches!(targets, Targets::Others | Targets::All) {
        match current {
            Some(c) => sessions.remove_user_except(&u.user_id, c.id),
            None => sessions.remove_user(&u.user_id),
        }
    }

    let current_device_revoked = current
        .and_then(|c| c.device_id)
        .is_some_and(|d| done.revoked.iter().any(|r| r == d));
    Revocation {
        revoked: done.revoked,
        failure: done.failure,
        current_device_revoked,
    }
}

/// What the storage half did.
struct Storage {
    /// Devices whose system row is gone.
    revoked: Vec<String>,
    /// Devices whose revoke failed before the system row went; their sessions
    /// end anyway.
    failed: Vec<String>,
    failure: Option<RevokeFailure>,
}

impl Storage {
    fn ended(&self) -> impl Iterator<Item = &String> {
        self.revoked.iter().chain(&self.failed)
    }

    fn ends(&self, device_id: &str) -> bool {
        self.ended().any(|d| d == device_id)
    }

    /// Keeps the most severe failure: an access-granting row that survives
    /// outranks a metadata cleanup that failed.
    fn fail(&mut self, new: RevokeFailure) {
        let replace = matches!(
            (&self.failure, &new),
            (None, _) | (Some(RevokeFailure::Meta(_)), RevokeFailure::System(_))
        );
        if replace {
            self.failure = Some(new);
        }
    }
}

/// Listed devices: every id is tried.
fn revoke_listed(sys: &SystemDb, u: &Unlocked, ids: &[&str]) -> Storage {
    let mut out = Storage {
        revoked: Vec::new(),
        failed: Vec::new(),
        failure: None,
    };
    for id in ids {
        match revoke_one(sys, u, id) {
            Ok(true) => out.revoked.push((*id).to_owned()),
            Ok(false) => {}
            Err((system_row_gone, e)) => {
                if system_row_gone {
                    out.revoked.push((*id).to_owned());
                } else {
                    out.failed.push((*id).to_owned());
                }
                out.fail(e);
            }
        }
    }
    out
}

/// One of the user's devices. `Ok(false)` if it is not one of theirs. On
/// error, whether the system row is already gone.
///
/// The system row decides ownership, because it is what grants access. A
/// leftover metadata entry without a row is cleaned up as well, and a device
/// row without metadata is revoked.
fn revoke_one(
    sys: &SystemDb,
    u: &Unlocked,
    device_id: &str,
) -> Result<bool, (bool, RevokeFailure)> {
    let row = sys
        .token_full(device_id)
        .map_err(|e| (false, RevokeFailure::System(e)))?;
    let row_is_theirs = row.is_some_and(|r| r.kind == KIND_DEVICE && r.user_id == u.user_id);
    if row_is_theirs {
        sys.delete_token(device_id)
            .map_err(|e| (false, RevokeFailure::System(e)))?;
    } else {
        // No row of theirs grants access; only a metadata entry can remain.
        let listed = u
            .with_db(list_device_meta)
            .map_err(|e| (false, RevokeFailure::Meta(e)))?
            .iter()
            .any(|d| d.id == device_id);
        if !listed {
            return Ok(false);
        }
    }
    u.with_db(|c| delete_device_meta(c, device_id))
        .map_err(|e| (row_is_theirs, RevokeFailure::Meta(e)))?;
    Ok(true)
}

/// Rows chosen by the system database, based on its rows: a device without
/// metadata is revoked too. Then the metadata goes.
fn revoke_rows(
    u: &Unlocked,
    delete_rows: impl FnOnce() -> anyhow::Result<Vec<String>>,
    delete_meta: impl FnOnce(&rusqlite::Connection, &[String]) -> anyhow::Result<()>,
) -> Storage {
    let mut out = Storage {
        revoked: Vec::new(),
        failed: Vec::new(),
        failure: None,
    };
    match delete_rows() {
        Ok(ids) => out.revoked = ids,
        Err(e) => {
            out.fail(RevokeFailure::System(e));
            return out;
        }
    }
    if let Err(e) = u.with_db(|c| delete_meta(c, &out.revoked)) {
        out.fail(RevokeFailure::Meta(e));
    }
    out
}

/// A short "{platform} · {browser}" label from a User-Agent.
pub fn device_label(user_agent: &str) -> String {
    let ua = user_agent;
    let has = |s: &str| ua.contains(s);
    // iOS UAs say "like Mac OS X" and Android ones "Linux", so order matters.
    let platform = if has("iPhone") {
        "iPhone"
    } else if has("iPad") {
        "iPad"
    } else if has("Android") {
        "Android"
    } else if has("Mac") {
        "Mac"
    } else if has("Windows") {
        "Windows"
    } else if has("Linux") {
        "Linux"
    } else {
        "Unknown device"
    };
    // Chrome-based UAs also say "Safari", Edge also "Chrome".
    let browser = if has("Firefox/") || has("FxiOS") {
        "Firefox"
    } else if has("Edg/") {
        "Edge"
    } else if has("Chrome/") || has("CriOS") {
        "Chrome"
    } else if has("Safari")
        || ((has("iPhone") || has("iPad"))
            && has("AppleWebKit")
            && !has("CriOS")
            && !has("FxiOS")
            && !has("EdgiOS"))
    {
        // An installed iOS web app sends no "Safari/" token.
        "Safari"
    } else {
        "Browser"
    };
    format!("{platform} · {browser}").chars().take(60).collect()
}

//! Documents UI and upload API: list/search, upload, detail, raw/download,
//! edit, delete, retry extraction and the per-document access switchboard.
//!
//! Switchboard rule (Ruling G): every web read goes through
//! [`web_filter`] (`channel = Web`, `cap = Full`). A document whose effective
//! web level is `Off` is hidden: absent from list and search, and its detail,
//! raw and download pages are 404. At `Metadata` only the metadata and the
//! switchboard form are shown. Edit, delete and retry work at `Metadata` too
//! (they reveal no content); preview, raw and download need `Full`.
//! `POST /documents/{id}/access` is exempt so the owner can always change it.

#![allow(clippy::result_large_err)] // helpers return a ready `Response` as the error

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use askama::Template;
use axum::Router;
use axum::body::Body;
use axum::extract::{
    ConnectInfo, DefaultBodyLimit, FromRequest, FromRequestParts, Multipart, Path, Query, RawQuery,
    Request, State,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use serde::Deserialize;

use super::session::{AuthRejection, CsrfForm, CurrentUser, NoFields};
use super::{AppState, CspOverride, Page, is_htmx, render};
use crate::documents::{DocError, OnDuplicate, UploadMeta, validate_meta};
use crate::find::{Found, Mode, Outcome, Request as FindRequest, find};
use crate::keyring::Unlocked;
use crate::user_db::vectors::embed_status_words;
use crate::user_db::{
    Channel, Document, FolderError, Level, ListFilter, RenameOutcome, TextStatus, Viewer,
    all_folder_paths, document_overrides, effective_level, folder_entries, get_access_defaults,
    get_document, list_tags_visible, set_document_access,
};

const PAGE_SIZE: u32 = 50;
const CHUNK: usize = 64 * 1024;
/// Slack on top of `max_upload_bytes` for the multipart framing and text fields.
const BODY_SLACK: usize = 1024 * 1024;

/// MIME types served inline by `/raw`. Everything else (HTML, SVG, ...) is
/// only ever offered as a download.
const INLINE_MIMES: &[&str] = &[
    "application/pdf",
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
];

/// CSP for `/raw`. `style-src 'unsafe-inline'` is needed by the browsers'
/// built-in PDF viewers; `object-src 'self'` and `frame-ancestors 'self'`
/// let our own page embed the response.
const RAW_CSP: &str = "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; \
                       object-src 'self'; frame-ancestors 'self'";

pub fn routes(state: &AppState) -> Router<AppState> {
    let limit = state.cfg.max_upload_bytes as usize + BODY_SLACK;
    Router::new()
        .route("/documents", get(list_page))
        .route("/search", get(search_page))
        .route("/documents/{id}", get(detail_page).post(edit))
        .route("/documents/{id}/raw", get(raw))
        .route("/documents/{id}/download", get(download))
        .route("/documents/{id}/delete", post(delete))
        .route("/documents/{id}/retry", post(retry))
        .route("/documents/{id}/access", post(set_access))
        .route("/documents/{id}/folder", post(doc_folder))
        .route("/folders/create", post(folder_create))
        .route("/folders/rename", post(folder_rename))
        .route("/folders/delete", post(folder_delete))
        .route(
            "/api/upload",
            post(upload)
                .layer(DefaultBodyLimit::max(limit))
                .layer(axum::middleware::map_response(json_upload_errors)),
        )
}

pub(super) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The owner's web view: switchboard channel `Web`, capped at `Full`.
pub fn web_filter() -> ListFilter {
    Viewer::web().filter()
}

fn web_level(conn: &rusqlite::Connection, id: &str) -> anyhow::Result<Level> {
    effective_level(conn, id, Channel::Web, Level::Full)
}

fn err(status: StatusCode, msg: &'static str) -> Response {
    (status, msg).into_response()
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "documents request failed");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

pub(super) fn doc_error(e: DocError) -> Response {
    match e {
        DocError::TooLarge => json_error(StatusCode::PAYLOAD_TOO_LARGE, "upload too large"),
        e @ DocError::QuotaExceeded { .. } => (
            StatusCode::PAYLOAD_TOO_LARGE,
            axum::Json(serde_json::json!({
                "status": "quota_exceeded",
                "message": e.to_string(),
            })),
        )
            .into_response(),
        DocError::NotFound => StatusCode::NOT_FOUND.into_response(),
        DocError::InvalidDate => json_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid date"),
        DocError::InvalidInput(msg) => json_error(StatusCode::UNPROCESSABLE_ENTITY, msg),
        e @ (DocError::NotesTooLong | DocError::TagNotAllowed) => {
            json_error(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string())
        }
        DocError::Internal(e) => internal(e),
    }
}

/// Every error `/api/upload` answers carries the JSON shape of
/// [`json_error`], including the ones raised before the handler (bearer
/// `401` with an empty body, the rate limiter's `429` text, body-limit and
/// multipart rejections), so the iOS Shortcut can read `status` and `message`.
/// Headers such as `WWW-Authenticate` and `Retry-After` are kept.
async fn json_upload_errors(resp: Response) -> Response {
    let status = resp.status();
    let is_json = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if (!status.is_client_error() && !status.is_server_error()) || is_json {
        return resp;
    }
    let msg = match status {
        StatusCode::UNAUTHORIZED => "Not signed in or the token was revoked",
        StatusCode::FORBIDDEN => "Not allowed",
        StatusCode::PAYLOAD_TOO_LARGE => "Upload too large",
        StatusCode::TOO_MANY_REQUESTS => "Too many attempts, try again later",
        StatusCode::SERVICE_UNAVAILABLE => "Server busy, try again",
        s if s.is_server_error() => "Server error",
        _ => "Upload failed",
    };
    let (mut parts, _) = resp.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::CONTENT_TYPE);
    (
        parts,
        axum::Json(serde_json::json!({ "status": "error", "message": msg, "error": msg })),
    )
        .into_response()
}

/// A multipart read error: `413` when the body limit was hit, else `400`.
pub(super) fn multipart_error(e: &axum::extract::multipart::MultipartError) -> Response {
    match e.status() {
        StatusCode::PAYLOAD_TOO_LARGE => {
            json_error(StatusCode::PAYLOAD_TOO_LARGE, "upload too large")
        }
        _ => json_error(StatusCode::BAD_REQUEST, "malformed multipart body"),
    }
}

/// `{"status":"error","message":…}`; `error` repeats the message for the
/// page scripts that read it.
pub(super) fn json_error(status: StatusCode, msg: &str) -> Response {
    (
        status,
        axum::Json(serde_json::json!({ "status": "error", "message": msg, "error": msg })),
    )
        .into_response()
}

/// Runs index DB work off the async threads.
pub(super) async fn db<T: Send + 'static>(
    u: &Arc<Unlocked>,
    f: impl FnOnce(&rusqlite::Connection) -> T + Send + 'static,
) -> Result<T, Response> {
    let u = u.clone();
    tokio::task::spawn_blocking(move || u.with_db(f))
        .await
        .map_err(internal)
}

/// The document if it exists and its web level is at least `min`; the level too.
/// `None` is a 404 for the caller (missing, hidden or not high enough).
async fn visible(
    u: &Arc<Unlocked>,
    id: &str,
    min: Level,
) -> Result<Option<(Document, Level)>, Response> {
    let id = id.to_owned();
    let found = db(u, move |c| -> anyhow::Result<Option<(Document, Level)>> {
        let Some(seen) = Viewer::web().document(c, &id)? else {
            return Ok(None);
        };
        Ok((seen.level >= min).then_some((seen.doc, seen.level)))
    })
    .await?
    .map_err(internal)?;
    Ok(found)
}

fn redirect_to(headers: &HeaderMap, to: &str) -> Response {
    let Ok(to) = HeaderValue::from_str(to) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if is_htmx(headers) {
        (StatusCode::OK, [("hx-redirect", to)]).into_response()
    } else {
        (StatusCode::SEE_OTHER, [(header::LOCATION, to)]).into_response()
    }
}

// ---------------------------------------------------------------------------
// Content-Disposition
// ---------------------------------------------------------------------------

const FALLBACK_MAX: usize = 150;

/// ASCII-only stand-in for a file name: non-ASCII, control characters, `"`,
/// `\` and `/` become `_`; at most 150 characters, keeping the extension.
fn ascii_fallback(filename: &str) -> String {
    let mut s: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii() && !c.is_ascii_control() && !matches!(c, '"' | '\\' | '/') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.len() > FALLBACK_MAX {
        let ext_len = s
            .rfind('.')
            .map(|i| s.len() - i)
            .filter(|n| *n <= 20)
            .unwrap_or(0);
        let ext = s[s.len() - ext_len..].to_owned();
        s.truncate(FALLBACK_MAX - ext_len);
        s.push_str(&ext);
    }
    if s.is_empty() {
        s.push_str("download");
    }
    s
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `kind` (`attachment` or `inline`) with a quoted ASCII `filename` and an
/// RFC 8187 `filename*` carrying the real name. Never contains CR or LF.
pub fn content_disposition(kind: &str, filename: &str) -> HeaderValue {
    let value = format!(
        "{kind}; filename=\"{}\"; filename*=UTF-8''{}",
        ascii_fallback(filename),
        percent_encode(filename)
    );
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static("attachment"))
}

// ---------------------------------------------------------------------------
// Upload
// ---------------------------------------------------------------------------

pub(super) fn parse_tags(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Longest text field accepted before the file. Text fields are buffered in
/// memory, so they are capped far below the upload limit.
pub(super) const TEXT_FIELD_MAX: usize = 8 * 1024;

pub(super) async fn read_text_field(
    mut field: axum::extract::multipart::Field<'_>,
) -> Result<String, Response> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match field.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len() + chunk.len() > TEXT_FIELD_MAX {
                    return Err(json_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "form field too large",
                    ));
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => return Err(multipart_error(&e)),
        }
    }
    String::from_utf8(buf)
        .map_err(|_| json_error(StatusCode::BAD_REQUEST, "malformed multipart body"))
}

async fn upload(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let (mut parts, body) = req.into_parts();
    let user = CurrentUser::from_request_parts(&mut parts, &state).await;
    let has_bearer = parts.headers.contains_key(header::AUTHORIZATION);
    // Auth runs before the body is looked at.
    let (unlocked, principal) = match user {
        Ok(CurrentUser(session)) => (session.unlocked.clone(), None),
        Err(AuthRejection::Login { .. }) if has_bearer => {
            match crate::mcp::bearer_principal(&state, peer, &parts.headers).await {
                Ok(p) => (p.unlocked.clone(), Some(p)),
                Err(resp) => return resp,
            }
        }
        Err(e) => return e.into_response(),
    };
    // The request length bounds the file; it is what the quota reserves.
    let size_hint = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    // Answer a quota refusal before the body is read: a browser that is still
    // sending gets the message instead of a connection reset.
    if let Some(n) = size_hint
        && let Err(e) = state.quotas.check_room(&unlocked.user_id, n).await
    {
        return doc_error(DocError::QuotaExceeded {
            used: e.used,
            limit: e.limit,
        });
    }
    let multipart = match Multipart::from_request(Request::from_parts(parts, body), &state).await {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    match principal {
        None => handle_upload(&state, unlocked, multipart, size_hint).await,
        Some(p) => {
            if !p.can_write() {
                return json_error(StatusCode::FORBIDDEN, "token is read-only");
            }
            handle_upload_inner(&state, unlocked, multipart, Some(&p), size_hint).await
        }
    }
}

/// Stores one uploaded file for `unlocked` and answers with the JSON
/// `StoreOutcome` (`stored` or `duplicate`); `TooLarge` is 413, `InvalidDate`
/// 422. The caller authenticates; this does no auth or CSRF checks.
///
/// The text fields `title`, `tags`, `date` and `on_duplicate` must come
/// **before** the `file` field: the file is streamed into the encrypted
/// store without buffering, so everything after it is never read. A request
/// without a `file` field is a 400.
pub async fn handle_upload(
    state: &AppState,
    unlocked: Arc<Unlocked>,
    multipart: Multipart,
    size_hint: Option<u64>,
) -> Response {
    handle_upload_inner(state, unlocked, multipart, None, size_hint).await
}

/// With a `principal` (bearer upload): duplicate detection only sees what the
/// token may see, and the tags are forced to include an allowed one.
async fn handle_upload_inner(
    state: &AppState,
    unlocked: Arc<Unlocked>,
    mut multipart: Multipart,
    principal: Option<&crate::tokens::Principal>,
    size_hint: Option<u64>,
) -> Response {
    let (mut title, mut tags, mut date, mut on_dup) = (None, Vec::new(), None, OnDuplicate::Skip);
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => return json_error(StatusCode::BAD_REQUEST, "missing file field"),
            Err(e) => return multipart_error(&e),
        };
        let name = field.name().unwrap_or_default().to_owned();
        if name == "file" {
            let filename = field
                .file_name()
                .filter(|f| !f.is_empty())
                .unwrap_or("upload")
                .to_owned();
            if let Err(e) = validate_meta(title.as_deref(), Some(&filename), &tags) {
                return doc_error(e);
            }
            let tags = match principal {
                Some(p) => {
                    let (viewer, given) = (p.viewer(), std::mem::take(&mut tags));
                    match db(&unlocked, move |c| viewer.tags_for_upload(c, given)).await {
                        Ok(Ok(t)) => t,
                        Ok(Err(_)) => {
                            return json_error(StatusCode::FORBIDDEN, "token has no usable tag");
                        }
                        Err(r) => return r,
                    }
                }
                None => std::mem::take(&mut tags),
            };
            let meta = UploadMeta {
                filename,
                mime: field.content_type().map(str::to_owned),
                title: title.take(),
                tags,
                document_date: date.take(),
                date_source: None,
            };
            let filter = principal.map_or_else(web_filter, |p| p.viewer().filter());
            // A body error while the file streams in means the client went away.
            let client_gone = Arc::new(AtomicBool::new(false));
            let flag = client_gone.clone();
            let body =
                field.map(move |chunk| chunk.inspect_err(|_| flag.store(true, Ordering::Relaxed)));
            return match state
                .docs
                .store_sized(
                    &unlocked,
                    meta,
                    Box::pin(body),
                    on_dup,
                    Some(&filter),
                    now(),
                    size_hint,
                )
                .await
            {
                Ok(outcome) => axum::Json(outcome).into_response(),
                Err(DocError::Internal(_)) if client_gone.load(Ordering::Relaxed) => {
                    tracing::info!("upload aborted by the client");
                    json_error(StatusCode::BAD_REQUEST, "upload aborted")
                }
                Err(e) => doc_error(e),
            };
        }
        let value = match read_text_field(field).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        match name.as_str() {
            "title" => title = Some(value).filter(|v| !v.trim().is_empty()),
            "tags" => tags = parse_tags(&value),
            "date" => date = Some(value.trim().to_owned()).filter(|v| !v.is_empty()),
            "on_duplicate" => {
                on_dup = match value.as_str() {
                    "skip" | "" => OnDuplicate::Skip,
                    "keep" => OnDuplicate::Keep,
                    _ => return json_error(StatusCode::BAD_REQUEST, "bad on_duplicate"),
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// List and search
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct ListQuery {
    q: Option<String>,
    tag: Option<String>,
    from: Option<String>,
    to: Option<String>,
    needs_transcription: Option<String>,
    page: Option<String>,
    /// `words` (default) or `meaning`.
    mode: Option<String>,
    /// `best` (default) or `newest`.
    sort: Option<String>,
    /// Documents page only: the folder being browsed (`None` = root). Not a
    /// search parameter.
    folder: Option<String>,
}

impl ListQuery {
    fn newest(&self) -> bool {
        non_empty(&self.sort).is_some_and(|v| v == "newest")
    }

    /// Any search text or filter: what `/search` needs to show a list.
    fn is_active(&self) -> bool {
        non_empty(&self.q).is_some()
            || non_empty(&self.tag).is_some()
            || non_empty(&self.from).is_some()
            || non_empty(&self.to).is_some()
            || needs_transcription_on(self)
    }

    /// Whether the old `/documents?...` search URL is being used.
    fn has_search_params(&self) -> bool {
        [
            &self.q,
            &self.tag,
            &self.from,
            &self.to,
            &self.needs_transcription,
            &self.mode,
            &self.sort,
        ]
        .iter()
        .any(|v| v.is_some())
    }
}

fn non_empty(s: &Option<String>) -> Option<String> {
    s.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// HTML-escape first, then turn the FTS markers into `<mark>`. The result is
/// safe to render with `|safe`.
fn snippet_html(s: &str) -> String {
    escape_html(s)
        .replace('\u{2}', "<mark>")
        .replace('\u{3}', "</mark>")
}

pub(super) fn format_date(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .map(|d| d.date().to_string())
        .unwrap_or_default()
}

pub(super) fn human_size(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

struct Row {
    id: String,
    title: String,
    date: Option<String>,
    tags: Vec<String>,
    /// Already HTML-escaped, with `<mark>` tags.
    snippet: Option<String>,
    metadata_only: bool,
    /// Search by meaning only: the relative match, 0-100.
    match_pct: Option<u32>,
    created_at: i64,
    /// The day heading shown before this row (the Documents list only: set on
    /// the first row of each group).
    heading: Option<String>,
}

struct ResultsView {
    /// Replaces the list (search by meaning: model missing, nothing indexed).
    notice: Option<&'static str>,
    rows: Vec<Row>,
    searching: bool,
    page_no: u32,
    prev_url: Option<String>,
    next_url: Option<String>,
}

/// Consecutive rows under one day heading (`None`: ungrouped results).
struct Group<'a> {
    heading: Option<&'a str>,
    rows: &'a [Row],
}

impl ResultsView {
    /// The rows split into runs, one per heading; each starts at a row that
    /// carries a heading. Without headings, a single group.
    fn groups(&self) -> Vec<Group<'_>> {
        let mut groups: Vec<Group<'_>> = Vec::new();
        let mut start = 0;
        for i in 1..=self.rows.len() {
            if i == self.rows.len() || self.rows[i].heading.is_some() {
                groups.push(Group {
                    heading: self.rows[start].heading.as_deref(),
                    rows: &self.rows[start..i],
                });
                start = i;
            }
        }
        groups
    }
}

#[derive(Template)]
#[template(path = "_results.html")]
struct ResultsPartial {
    results: ResultsView,
}

#[derive(Template)]
#[template(path = "documents.html")]
struct DocumentsPage {
    page: Page,
    results: ResultsView,
    folder: FolderView,
}

/// One step of the folder breadcrumb.
struct Crumb {
    name: String,
    url: String,
}

/// A child folder tile.
struct FolderTile {
    name: String,
    count: usize,
    url: String,
}

/// The folder part of the Documents page.
struct FolderView {
    /// The folder being browsed; `None` at the root.
    path: Option<String>,
    /// Root first; empty at the root.
    crumbs: Vec<Crumb>,
    subfolders: Vec<FolderTile>,
    /// No documents at or below this folder (the delete form's gate).
    can_delete: bool,
}

/// The folder param by raw name: legacy tags may carry spaces, so it is not
/// trimmed. Only an empty value means the root.
fn raw_folder(q: &ListQuery) -> Option<String> {
    q.folder.clone().filter(|f| !f.is_empty())
}

fn folder_url(path: &str) -> String {
    let q = serde_urlencoded::to_string([("folder", path)]).unwrap_or_default();
    format!("/documents?{q}")
}

/// Root first, then one crumb per segment. A name that is not a clean path
/// (legacy stray slash or spaces around a segment) is listed at the root by
/// its raw name, so it is a single crumb, as in `parent_url`.
fn crumbs_for(path: &str) -> Vec<Crumb> {
    let mut crumbs = vec![Crumb {
        name: "Documents".into(),
        url: "/documents".into(),
    }];
    if crate::folders::validate_path(path).as_deref() != Ok(path) {
        crumbs.push(Crumb {
            name: path.into(),
            url: folder_url(path),
        });
        return crumbs;
    }
    let mut acc = String::new();
    for seg in path.split('/') {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        crumbs.push(Crumb {
            name: seg.into(),
            url: folder_url(&acc),
        });
    }
    crumbs
}

async fn folder_view(
    session: &super::session::Session,
    path: Option<String>,
) -> Result<FolderView, Response> {
    let lookup = path.clone();
    let (entries, own) = db(&session.unlocked, move |c| {
        let f = web_filter();
        let entries = folder_entries(c, &f, lookup.as_deref())?;
        // Own subtree count (`None`: unknown). A legacy name that is not a
        // valid path is listed at the root, so look there before the parent.
        let own = match &lookup {
            Some(p) => {
                let mut found = None;
                for parent in [None, crate::folders::parent(p)] {
                    found = folder_entries(c, &f, parent)?
                        .into_iter()
                        .find(|e| &e.path == p);
                    if found.is_some() {
                        break;
                    }
                }
                found.map(|e| e.count)
            }
            None => None,
        };
        Ok::<_, anyhow::Error>((entries, own))
    })
    .await?
    .map_err(internal)?;
    Ok(FolderView {
        crumbs: path.as_deref().map(crumbs_for).unwrap_or_default(),
        subfolders: entries
            .into_iter()
            .map(|e| FolderTile {
                url: folder_url(&e.path),
                name: e.name,
                count: e.count,
            })
            .collect(),
        can_delete: own == Some(0),
        path,
    })
}

#[derive(Template)]
#[template(path = "search.html")]
struct SearchPage {
    page: Page,
    results: ResultsView,
    tags: Vec<String>,
    q: String,
    tag: String,
    from: String,
    to: String,
    needs_transcription: bool,
    meaning: bool,
    newest: bool,
    /// The Best match / Newest switch: only meaningful with a query.
    show_sort: bool,
    filters_open: bool,
}

const SEARCH_HINT: &str = "Search your documents by words or meaning.";
const MEANING_NO_MODEL: &str = "Search by meaning isn't available yet. Turn on the semantic index in Settings → Access defaults (or per document); the model downloads on first indexing.";
const MEANING_NO_INDEX: &str = "No documents are indexed for meaning search yet.";
const MEANING_NO_MATCH: &str = "No matches for these filters.";
const MEANING_BUSY: &str = "A search by meaning is already running. Try again in a moment.";
/// Documents shown for a meaning query (no paging: every document has a score).
const MEANING_LIMIT: usize = 20;
/// Longest query embedded, in characters (as for the MCP tool).
const MEANING_QUERY_MAX: usize = 1000;
/// Longest passage shown, in characters.
const MEANING_PASSAGE_MAX: usize = 300;

/// A cosine score as a percentage. e5 scores are compressed (roughly
/// 0.75-0.92 for related text), so this is only a relative indicator of how
/// well results rank against each other, not a probability. Not rescaled.
fn match_pct(score: f32) -> u32 {
    (score * 100.0).round().clamp(0.0, 100.0) as u32
}

fn needs_transcription_on(q: &ListQuery) -> bool {
    non_empty(&q.needs_transcription).is_some_and(|v| v == "1")
}

fn page_url(base: &str, q: &ListQuery, page: u32) -> String {
    let mut pairs: Vec<(&str, String)> = Vec::new();
    if base == "/documents"
        && let Some(f) = raw_folder(q)
    {
        pairs.push(("folder", f));
    }
    for (k, v) in [
        ("q", &q.q),
        ("tag", &q.tag),
        ("from", &q.from),
        ("to", &q.to),
    ] {
        if let Some(v) = non_empty(v) {
            pairs.push((k, v));
        }
    }
    if needs_transcription_on(q) {
        pairs.push(("needs_transcription", "1".into()));
    }
    if base == "/search" && q.newest() {
        pairs.push(("sort", "newest".into()));
    }
    pairs.push(("page", page.to_string()));
    format!(
        "{base}?{}",
        serde_urlencoded::to_string(&pairs).unwrap_or_default()
    )
}

#[derive(Clone, Copy, PartialEq)]
enum Surface {
    Documents,
    Search,
}

impl Surface {
    fn base(self) -> &'static str {
        match self {
            Surface::Documents => "/documents",
            Surface::Search => "/search",
        }
    }
}

/// A found document as a table row. A meaning hit carries its passage and
/// match percentage, a word hit its snippet (and says when only the metadata
/// is readable).
fn row_for(item: Found) -> Row {
    if item.score.is_some() {
        Row {
            snippet: item.snippet.as_deref().map(escape_html),
            match_pct: item.score.map(match_pct),
            ..row_of(item.doc)
        }
    } else {
        Row {
            metadata_only: item.level.is_some_and(|l| l < Level::Full),
            snippet: item.snippet.as_deref().map(snippet_html),
            ..row_of(item.doc)
        }
    }
}

/// Query params to a request for `find` and a results view; shared by
/// `/documents` and `/search`. `Err` is a finished response (busy slot,
/// database error).
async fn run_query(
    state: &AppState,
    session: &super::session::Session,
    query: &ListQuery,
    surface: Surface,
) -> Result<(ResultsView, Vec<String>), Response> {
    let page_no = query
        .page
        .as_deref()
        .and_then(|p| p.trim().parse::<u32>().ok())
        .filter(|p| *p >= 1)
        .unwrap_or(1)
        .min(100_000);
    let q = non_empty(&query.q);
    let criteria = ListFilter {
        tags_all: match surface {
            Surface::Documents => raw_folder(query),
            Surface::Search => None,
        }
        .or_else(|| non_empty(&query.tag))
        .into_iter()
        .collect(),
        date_from: non_empty(&query.from),
        date_to: non_empty(&query.to),
        needs_transcription: needs_transcription_on(query),
        ..ListFilter::default()
    };
    // With a tag or date filter, "nothing indexed" would mislead.
    let narrows = criteria.narrows();
    // Nothing to search for: the Search page shows only its hint.
    let idle = surface == Surface::Search && !query.is_active();
    let meaning = q.is_some() && query.mode.as_deref() == Some("meaning");
    // One meaning query per session at a time.
    let slot = if meaning {
        let Some(slot) = state.sessions.try_begin_meaning(&session.id) else {
            let results = ResultsView {
                notice: Some(MEANING_BUSY),
                rows: vec![],
                searching: true,
                page_no: 1,
                prev_url: None,
                next_url: None,
            };
            let mut resp = render(&ResultsPartial { results });
            *resp.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            return Err(resp);
        };
        Some(slot)
    } else {
        None
    };

    let mut rows: Vec<Row> = vec![];
    let mut has_next = false;
    let mut meaning_view: Option<ResultsView> = None;
    if !idle {
        let mode = match &q {
            Some(text) if meaning => Mode::Meaning {
                engine: state.engine.clone(),
                text: text.chars().take(MEANING_QUERY_MAX).collect(),
                limit: MEANING_LIMIT,
                passage_max: MEANING_PASSAGE_MAX,
            },
            Some(text) => Mode::Words(text.clone()),
            None => Mode::List,
        };
        let request = FindRequest {
            mode,
            criteria,
            newest: query.newest(),
            limit: PAGE_SIZE as usize,
            offset: ((page_no - 1) * PAGE_SIZE) as usize,
        };
        let outcome = find(&session.unlocked, &Viewer::web(), request)
            .await
            .map_err(internal)?;
        drop(slot);
        let meaning_base = || ResultsView {
            notice: None,
            rows: vec![],
            searching: true,
            page_no: 1,
            prev_url: None,
            next_url: None,
        };
        match outcome {
            Outcome::Unavailable => {
                meaning_view = Some(ResultsView {
                    notice: Some(MEANING_NO_MODEL),
                    ..meaning_base()
                });
            }
            Outcome::Found { items, .. } if meaning => {
                let rows: Vec<Row> = items.into_iter().map(row_for).collect();
                // Every document with vectors scores; none means nothing is
                // indexed.
                let notice = rows.is_empty().then_some(if narrows {
                    MEANING_NO_MATCH
                } else {
                    MEANING_NO_INDEX
                });
                meaning_view = Some(ResultsView {
                    notice,
                    rows,
                    ..meaning_base()
                });
            }
            Outcome::Found {
                items,
                has_next: more,
            } => {
                rows = items.into_iter().map(row_for).collect();
                has_next = more;
            }
        }
    }
    // Only the Search page has a tag filter.
    let tags = if surface == Surface::Search {
        let loaded = db(&session.unlocked, move |c| {
            list_tags_visible(c, &web_filter())
        })
        .await?
        .map_err(internal)?;
        loaded.into_iter().map(|(_, n)| n).collect()
    } else {
        vec![]
    };
    let base = surface.base();
    let results = meaning_view.unwrap_or_else(|| ResultsView {
        notice: idle.then_some(SEARCH_HINT),
        rows,
        searching: q.is_some(),
        page_no,
        prev_url: (page_no > 1).then(|| page_url(base, query, page_no - 1)),
        next_url: has_next.then(|| page_url(base, query, page_no + 1)),
    });
    Ok((results, tags))
}

fn vary_htmx(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("HX-Request"));
    resp
}

async fn list_page(
    State(state): State<AppState>,
    CurrentUser(session): CurrentUser,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
    Query(query): Query<ListQuery>,
) -> Response {
    // Old bookmarks: search and filters moved to /search.
    if query.has_search_params() {
        let to = format!("/search?{}", raw.unwrap_or_default());
        return Redirect::to(&to).into_response();
    }
    let (mut results, _tags) = match run_query(&state, &session, &query, Surface::Documents).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    add_day_headings(&mut results.rows, now(), tz_offset_from(&headers));
    vary_htmx(if is_htmx(&headers) {
        render(&ResultsPartial { results })
    } else {
        let folder = match folder_view(&session, raw_folder(&query)).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        render(&DocumentsPage {
            page: Page::for_session(&session),
            results,
            folder,
        })
    })
}

async fn search_page(
    State(state): State<AppState>,
    CurrentUser(session): CurrentUser,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    let (results, tags) = match run_query(&state, &session, &query, Surface::Search).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let q = non_empty(&query.q).unwrap_or_default();
    let tag = non_empty(&query.tag).unwrap_or_default();
    let from = non_empty(&query.from).unwrap_or_default();
    let to = non_empty(&query.to).unwrap_or_default();
    let needs_transcription = needs_transcription_on(&query);
    vary_htmx(if is_htmx(&headers) {
        render(&ResultsPartial { results })
    } else {
        render(&SearchPage {
            page: Page::for_session(&session),
            results,
            tags,
            filters_open: !tag.is_empty()
                || !from.is_empty()
                || !to.is_empty()
                || needs_transcription,
            show_sort: !q.is_empty(),
            newest: query.newest(),
            meaning: query.mode.as_deref() == Some("meaning"),
            q,
            tag,
            from,
            to,
            needs_transcription,
        })
    })
}

fn row_of(d: Document) -> Row {
    Row {
        id: d.id,
        title: d.title,
        date: d.document_date,
        tags: d.tags,
        snippet: None,
        metadata_only: false,
        match_pct: None,
        created_at: d.created_at,
        heading: None,
    }
}

/// The browser's UTC offset in minutes east of UTC, from the `pm_tz` cookie.
/// Anything that is not an integer within +-840 (UTC+14 / UTC-14 and a bit
/// more) counts as UTC. On the first visit the page renders in UTC: app.js sets
/// the cookie only after that page has loaded.
fn tz_offset_from(headers: &HeaderMap) -> i32 {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix("pm_tz="))
        .and_then(|v| v.trim().parse::<i32>().ok())
        .filter(|m| (-840..=840).contains(m))
        .unwrap_or(0)
}

/// The Documents list heading for a document created at `created_at`, in the
/// viewer's local days (`tz_offset_min`: minutes east of UTC): `Today`,
/// `Yesterday`, `This week`, then `<Month> <YYYY>`. `This week` means the
/// last 7 local days (today included) minus today and yesterday, so 2 to 6
/// days back. A date in the future counts as today.
fn day_group(created_at: i64, now: i64, tz_offset_min: i32) -> String {
    let shift = i64::from(tz_offset_min) * 60;
    let day = |ts: i64| (ts + shift).div_euclid(86_400);
    match day(now) - day(created_at) {
        ..=0 => "Today".to_owned(),
        1 => "Yesterday".to_owned(),
        2..=6 => "This week".to_owned(),
        _ => {
            let d = time::OffsetDateTime::from_unix_timestamp(created_at + shift)
                .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
            format!("{} {}", d.month(), d.year())
        }
    }
}

/// Mark the first row of each run of equal headings. Per page of results, so
/// a heading can repeat on the next page.
fn add_day_headings(rows: &mut [Row], now: i64, tz_offset_min: i32) {
    let mut last: Option<String> = None;
    for row in rows {
        let g = day_group(row.created_at, now, tz_offset_min);
        if last.as_deref() != Some(&g) {
            row.heading = Some(g.clone());
            last = Some(g);
        }
    }
}

// ---------------------------------------------------------------------------
// Detail
// ---------------------------------------------------------------------------

struct Opt {
    value: &'static str,
    label: String,
    selected: bool,
}

struct SwitchRow {
    name: &'static str,
    label: &'static str,
    options: Vec<Opt>,
}

#[derive(Template)]
#[template(path = "document.html")]
struct DetailPage {
    page: Page,
    id: String,
    title: String,
    filename: String,
    mime: String,
    size: String,
    date: String,
    /// "found in text" / "set by AI" after the date; empty otherwise.
    date_hint: &'static str,
    tags_csv: String,
    tags: Vec<String>,
    notes: String,
    /// "Recognised by OCR" / "Transcribed by an AI assistant (date)".
    text_source: String,
    transcribed: bool,
    created: String,
    status: &'static str,
    can_retry: bool,
    /// Web level is `Full`: preview and download are shown. The edit and
    /// access forms do not depend on it.
    full: bool,
    preview_pdf: bool,
    preview_image: bool,
    switches: Vec<SwitchRow>,
    embed_status: &'static str,
    /// Every folder path, for the folder picker's `<datalist>`.
    folder_paths: Vec<String>,
}

fn mime_essence(mime: &str) -> String {
    mime.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn status_words(s: TextStatus) -> &'static str {
    match s {
        TextStatus::Pending => "Text extraction is in progress",
        TextStatus::Done => "Text extracted",
        TextStatus::Failed => "Text extraction failed",
        TextStatus::Unsupported => "Text extraction is not available for this file type",
    }
}

const CHANNELS: [(Channel, &str); 3] = [
    (Channel::Web, "Web"),
    (Channel::Mcp, "MCP (AI assistants)"),
    (Channel::SemanticIndex, "Semantic index"),
];

fn switch_rows(c: &rusqlite::Connection, id: &str) -> anyhow::Result<Vec<SwitchRow>> {
    let defaults = get_access_defaults(c)?;
    let overrides = document_overrides(c, id)?;
    Ok(CHANNELS
        .iter()
        .map(|(ch, label)| {
            let current = overrides.get(ch).copied();
            let default_label = if *ch == Channel::Mcp {
                "follow app permission".to_owned()
            } else {
                format!("default ({})", defaults.level(*ch).as_str())
            };
            let mut options = vec![Opt {
                value: "default",
                label: default_label,
                selected: current.is_none(),
            }];
            for l in [Level::Off, Level::Metadata, Level::Full] {
                options.push(Opt {
                    value: l.as_str(),
                    label: l.as_str().to_owned(),
                    selected: current == Some(l),
                });
            }
            SwitchRow {
                name: ch.as_str(),
                label,
                options,
            }
        })
        .collect())
}

async fn detail_page(CurrentUser(session): CurrentUser, Path(id): Path<String>) -> Response {
    let (doc, level) = match visible(&session.unlocked, &id, Level::Metadata).await {
        Ok(Some(v)) => v,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(r) => return r,
    };
    let doc_id = doc.id.clone();
    let (switches, embed_status, folder_paths) = match db(&session.unlocked, move |c| {
        Ok::<_, anyhow::Error>((
            switch_rows(c, &doc_id)?,
            embed_status_words(c, &doc_id)?,
            all_folder_paths(c)?,
        ))
    })
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return internal(e),
        Err(r) => return r,
    };
    let full = level == Level::Full;
    let essence = mime_essence(&doc.mime);
    render(&DetailPage {
        page: Page::for_session(&session),
        title: doc.title,
        filename: doc.original_filename,
        size: human_size(doc.size),
        date: doc.document_date.unwrap_or_default(),
        date_hint: match doc.date_source {
            Some(crate::user_db::DateSource::Detected) => "found in text",
            Some(crate::user_db::DateSource::Ai) => "set by AI",
            _ => "",
        },
        tags_csv: doc.tags.join(", "),
        notes: doc.notes,
        text_source: match doc.text_source {
            crate::user_db::TextSource::Transcription => format!(
                "transcribed by an AI assistant ({})",
                format_date(doc.updated_at)
            ),
            crate::user_db::TextSource::Ocr => "recognised by OCR".to_owned(),
            crate::user_db::TextSource::None => "none".to_owned(),
        },
        transcribed: doc.text_source == crate::user_db::TextSource::Transcription,
        tags: doc.tags,
        created: format_date(doc.created_at),
        status: status_words(doc.text_status),
        can_retry: doc.text_status == TextStatus::Failed,
        preview_pdf: full && essence == "application/pdf",
        preview_image: full
            && essence != "application/pdf"
            && INLINE_MIMES.contains(&essence.as_str()),
        mime: doc.mime,
        id: doc.id,
        full,
        switches,
        embed_status,
        folder_paths,
    })
}

// ---------------------------------------------------------------------------
// Raw and download
// ---------------------------------------------------------------------------

/// Streams the decrypted blob: a blocking task reads 64 KiB chunks into a
/// small bounded channel, so memory stays flat for big files.
fn stream_body(mut reader: impl std::io::Read + Send + 'static) -> Body {
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(4);
    tokio::task::spawn_blocking(move || {
        let mut buf = vec![0u8; CHUNK];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx
                        .blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    let _ = tx.blocking_send(Err(e));
                    break;
                }
            }
        }
    });
    channel_body(rx)
}

/// A response body fed by a bounded channel (the other end is a blocking task).
pub(super) fn channel_body(rx: tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>) -> Body {
    Body::from_stream(stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|item| (item, rx))
    }))
}

async fn open_blob(
    state: &AppState,
    u: &Arc<Unlocked>,
    id: &str,
) -> Result<(Document, Body), Response> {
    let (docs, u, id) = (state.docs.clone(), u.clone(), id.to_owned());
    let (doc, reader) = tokio::task::spawn_blocking(move || docs.open_plaintext(&u, &id))
        .await
        .map_err(internal)?
        .map_err(doc_error)?;
    let body = stream_body(reader);
    Ok((doc, body))
}

fn blob_response(
    doc: &Document,
    body: Body,
    content_type: HeaderValue,
    disposition: HeaderValue,
) -> Response {
    let mut resp = Response::new(body);
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, content_type);
    h.insert(header::CONTENT_DISPOSITION, disposition);
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(doc.size));
    resp
}

async fn raw(
    State(state): State<AppState>,
    CurrentUser(session): CurrentUser,
    Path(id): Path<String>,
) -> Response {
    let (doc, _) = match visible(&session.unlocked, &id, Level::Full).await {
        Ok(Some(v)) => v,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(r) => return r,
    };
    let essence = mime_essence(&doc.mime);
    if !INLINE_MIMES.contains(&essence.as_str()) {
        return redirect_to(
            &HeaderMap::new(),
            &format!("/documents/{}/download", doc.id),
        );
    }
    let (doc, body) = match open_blob(&state, &session.unlocked, &id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Ok(content_type) = HeaderValue::from_str(&essence) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut resp = blob_response(
        &doc,
        body,
        content_type,
        content_disposition("inline", &doc.original_filename),
    );
    resp.headers_mut().insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("SAMEORIGIN"),
    );
    resp.extensions_mut().insert(CspOverride(RAW_CSP.into()));
    resp
}

async fn download(
    State(state): State<AppState>,
    CurrentUser(session): CurrentUser,
    Path(id): Path<String>,
) -> Response {
    match visible(&session.unlocked, &id, Level::Full).await {
        Ok(Some(_)) => {}
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(r) => return r,
    }
    let (doc, body) = match open_blob(&state, &session.unlocked, &id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    blob_response(
        &doc,
        body,
        HeaderValue::from_static("application/octet-stream"),
        content_disposition("attachment", &doc.original_filename),
    )
}

// ---------------------------------------------------------------------------
// Edit, delete, retry, access
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct EditForm {
    #[serde(default)]
    title: String,
    #[serde(default)]
    date: String,
    #[serde(default)]
    tags: String,
    #[serde(default)]
    notes: String,
}

async fn edit(
    CurrentUser(session): CurrentUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    CsrfForm(form): CsrfForm<EditForm>,
) -> Response {
    let title = form.title.trim().to_owned();
    let date = form.date.trim().to_owned();
    let tags = parse_tags(&form.tags);
    let notes = form.notes.trim().to_owned();
    let (u, doc_id) = (session.unlocked.clone(), id.clone());
    let result = tokio::task::spawn_blocking(move || {
        u.with_db(|c| {
            crate::documents::edit_document(
                c,
                &Viewer::web(),
                &doc_id,
                &crate::documents::Edit {
                    title: (!title.is_empty()).then_some(title.as_str()),
                    date: Some((!date.is_empty()).then_some(date.as_str())),
                    tags: Some(&tags),
                    notes: Some(&notes),
                    ..Default::default()
                },
                now(),
            )
        })
    })
    .await;
    match result {
        Ok(Ok(())) => redirect_to(&headers, &format!("/documents/{id}")),
        Ok(Err(DocError::InvalidDate)) => err(StatusCode::UNPROCESSABLE_ENTITY, "Invalid date"),
        Ok(Err(DocError::NotesTooLong)) => {
            err(StatusCode::UNPROCESSABLE_ENTITY, "Notes are too long")
        }
        Ok(Err(e)) => doc_error(e),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct DeleteForm {
    confirm: Option<String>,
}

async fn delete(
    State(state): State<AppState>,
    CurrentUser(session): CurrentUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    CsrfForm(form): CsrfForm<DeleteForm>,
) -> Response {
    match visible(&session.unlocked, &id, Level::Metadata).await {
        Ok(Some(_)) => {}
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(r) => return r,
    }
    if form.confirm.as_deref() != Some("on") {
        return err(
            StatusCode::BAD_REQUEST,
            "Tick the confirmation box to delete this document",
        );
    }
    let (docs, u) = (state.docs.clone(), session.unlocked.clone());
    match tokio::task::spawn_blocking(move || docs.delete(&u, &Viewer::web(), &id)).await {
        Ok(Ok(())) => redirect_to(&headers, "/documents"),
        Ok(Err(e)) => doc_error(e),
        Err(e) => internal(e),
    }
}

async fn retry(
    State(state): State<AppState>,
    CurrentUser(session): CurrentUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    CsrfForm(_): CsrfForm<NoFields>,
) -> Response {
    let doc = match visible(&session.unlocked, &id, Level::Metadata).await {
        Ok(Some((d, _))) => d,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(r) => return r,
    };
    if doc.text_status != TextStatus::Failed {
        return err(StatusCode::CONFLICT, "Extraction has not failed");
    }
    let (docs, u, doc_id) = (state.docs.clone(), session.unlocked.clone(), id.clone());
    match tokio::task::spawn_blocking(move || docs.retry_extraction(&u, &Viewer::web(), &doc_id))
        .await
    {
        Ok(Ok(())) => redirect_to(&headers, &format!("/documents/{id}")),
        Ok(Err(e)) => doc_error(e),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct AccessForm {
    web: String,
    mcp: String,
    semantic_index: String,
}

fn parse_override(s: &str) -> Option<Option<Level>> {
    match s {
        "default" => Some(None),
        "off" => Some(Some(Level::Off)),
        "metadata" => Some(Some(Level::Metadata)),
        "full" => Some(Some(Level::Full)),
        _ => None,
    }
}

/// Exempt from the web-visibility check: the owner can always change access,
/// including un-hiding a document.
async fn set_access(
    State(state): State<AppState>,
    CurrentUser(session): CurrentUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    CsrfForm(form): CsrfForm<AccessForm>,
) -> Response {
    let (Some(web), Some(mcp), Some(sem)) = (
        parse_override(&form.web),
        parse_override(&form.mcp),
        parse_override(&form.semantic_index),
    ) else {
        return err(StatusCode::UNPROCESSABLE_ENTITY, "Invalid access level");
    };
    let doc_id = id.clone();
    let result = db(
        &session.unlocked,
        move |c| -> anyhow::Result<Option<Level>> {
            if get_document(c, &doc_id)?.is_none() {
                return Ok(None);
            }
            // All three overrides change together or not at all.
            let tx = c.unchecked_transaction()?;
            set_document_access(&tx, &doc_id, Channel::Web, web)?;
            set_document_access(&tx, &doc_id, Channel::Mcp, mcp)?;
            set_document_access(&tx, &doc_id, Channel::SemanticIndex, sem)?;
            tx.commit()?;
            Ok(Some(web_level(c, &doc_id)?))
        },
    )
    .await;
    if matches!(result, Ok(Ok(Some(_)))) {
        // Lowering already deleted vectors inside set_document_access.
        let (queue, u, doc) = (state.queue.clone(), session.unlocked.clone(), id.clone());
        let _ = tokio::task::spawn_blocking(move || queue.enqueue_embed_if_needed(&u, &doc)).await;
    }
    match result {
        Ok(Ok(Some(Level::Off))) => redirect_to(&headers, "/documents"),
        Ok(Ok(Some(_))) => redirect_to(&headers, &format!("/documents/{id}")),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => internal(e),
        Err(r) => r,
    }
}

// ---------------------------------------------------------------------------
// Folders
// ---------------------------------------------------------------------------

fn text(status: StatusCode, msg: String) -> Response {
    (status, msg).into_response()
}

fn folder_error(e: FolderError) -> Response {
    match e {
        FolderError::Invalid(p) => err(StatusCode::UNPROCESSABLE_ENTITY, p.message()),
        FolderError::IntoItself => err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "A folder cannot be moved into itself",
        ),
        FolderError::NotFound => StatusCode::NOT_FOUND.into_response(),
        FolderError::NotEmpty => err(
            StatusCode::CONFLICT,
            "This folder still has documents. Move or delete them first.",
        ),
        FolderError::BlockedByTokens(names) => text(
            StatusCode::CONFLICT,
            format!(
                "This folder has a tag that these access tokens are limited to: {}. \
                 Edit them in Settings first.",
                names.join(", ")
            ),
        ),
        FolderError::Db(e) => internal(e),
    }
}

/// The folder above `path` as a page URL; the Documents root for a top-level
/// folder or a legacy name that is not a clean path (listed at the root).
fn parent_url(path: &str) -> String {
    let parent = match crate::folders::validate_path(path) {
        Ok(clean) if clean == path => crate::folders::parent(path),
        _ => None,
    };
    parent.map_or_else(|| "/documents".to_owned(), folder_url)
}

#[derive(Deserialize)]
struct FolderCreateForm {
    #[serde(default)]
    parent: String,
    #[serde(default)]
    name: String,
}

async fn folder_create(
    CurrentUser(session): CurrentUser,
    headers: HeaderMap,
    CsrfForm(form): CsrfForm<FolderCreateForm>,
) -> Response {
    let raw = if form.parent.trim().is_empty() {
        form.name
    } else {
        format!("{}/{}", form.parent, form.name)
    };
    let path = match crate::folders::validate_path(&raw) {
        Ok(p) => p,
        Err(e) => return folder_error(FolderError::Invalid(e)),
    };
    let p = path.clone();
    match db(&session.unlocked, move |c| {
        crate::user_db::create_folder(c, &p)
    })
    .await
    {
        Ok(Ok(())) => redirect_to(&headers, &folder_url(&path)),
        Ok(Err(e)) => internal(e),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct FolderRenameForm {
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    confirm: Option<String>,
}

#[derive(Template)]
#[template(path = "folder_confirm.html")]
struct FolderConfirmPage {
    page: Page,
    from: String,
    to: String,
    documents: usize,
    cancel_url: String,
}

/// `from` is the exact existing name (a legacy malformed name can be fixed);
/// `to` is validated.
async fn folder_rename(
    CurrentUser(session): CurrentUser,
    headers: HeaderMap,
    CsrfForm(form): CsrfForm<FolderRenameForm>,
) -> Response {
    let to = match crate::folders::validate_path(&form.to) {
        Ok(p) => p,
        Err(e) => return folder_error(FolderError::Invalid(e)),
    };
    // The form is prefilled with the current path: submitting it unchanged
    // is a no-op, not a move into itself.
    if to == form.from {
        return redirect_to(&headers, &folder_url(&to));
    }
    let confirmed = form.confirm.as_deref() == Some("on");
    let (from, target) = (form.from.clone(), to.clone());
    let outcome = match db(&session.unlocked, move |c| {
        crate::user_db::rename_folder(c, &from, &target, confirmed)
    })
    .await
    {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return folder_error(e),
        Err(r) => return r,
    };
    match outcome {
        RenameOutcome::Done { .. } => redirect_to(&headers, &folder_url(&to)),
        RenameOutcome::NeedsConfirm { documents } => render(&FolderConfirmPage {
            page: Page::for_session(&session),
            cancel_url: folder_url(&form.from),
            from: form.from,
            to,
            documents,
        }),
        RenameOutcome::BlockedByTokens(names) => text(
            StatusCode::CONFLICT,
            format!(
                "This would merge away a folder that these access tokens are limited to: {}. \
                 Edit them in Settings first.",
                names.join(", ")
            ),
        ),
    }
}

#[derive(Deserialize)]
struct FolderDeleteForm {
    #[serde(default)]
    path: String,
}

/// `path` is the exact existing name, so a legacy name can be deleted too.
async fn folder_delete(
    CurrentUser(session): CurrentUser,
    headers: HeaderMap,
    CsrfForm(form): CsrfForm<FolderDeleteForm>,
) -> Response {
    let path = form.path;
    let p = path.clone();
    match db(&session.unlocked, move |c| {
        crate::user_db::delete_folder(c, &p)
    })
    .await
    {
        Ok(Ok(())) => redirect_to(&headers, &parent_url(&path)),
        Ok(Err(e)) => folder_error(e),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct DocFolderForm {
    #[serde(default)]
    folder: String,
}

/// Files the document into a folder: adds the (strictly validated) path to
/// its tags through `edit_document`, so the tag rules apply as for an edit.
async fn doc_folder(
    CurrentUser(session): CurrentUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    CsrfForm(form): CsrfForm<DocFolderForm>,
) -> Response {
    let folder = match crate::folders::validate_path(&form.folder) {
        Ok(p) => p,
        Err(e) => return folder_error(FolderError::Invalid(e)),
    };
    let (u, doc_id) = (session.unlocked.clone(), id.clone());
    let result = tokio::task::spawn_blocking(move || {
        u.with_db(|c| {
            let viewer = Viewer::web();
            let seen = viewer.document(c, &doc_id)?.ok_or(DocError::NotFound)?;
            let mut tags = seen.doc.tags;
            if !tags.contains(&folder) {
                tags.push(folder);
            }
            crate::documents::edit_document(
                c,
                &viewer,
                &doc_id,
                &crate::documents::Edit {
                    tags: Some(&tags),
                    ..Default::default()
                },
                now(),
            )
        })
    })
    .await;
    match result {
        Ok(Ok(())) => redirect_to(&headers, &format!("/documents/{id}")),
        Ok(Err(e)) => doc_error(e),
        Err(e) => internal(e),
    }
}

#[cfg(test)]
mod meaning_tests {
    use super::*;
    use crate::user_db::vectors::passage;

    /// 2026-11-17 12:28:00 UTC.
    const NOW: i64 = 1_794_918_480;
    const DAY: i64 = 86_400;

    #[test]
    fn day_group_labels() {
        // Offset +60: local time is 13:28 on 2026-11-17.
        assert_eq!(day_group(NOW, NOW, 60), "Today");
        assert_eq!(day_group(NOW - 3600, NOW, 60), "Today");
        assert_eq!(day_group(NOW - DAY, NOW, 60), "Yesterday");
        assert_eq!(day_group(NOW - 3 * DAY, NOW, 60), "This week");
        // "This week" is 2 to 6 local days back, today and yesterday excluded.
        assert_eq!(day_group(NOW - 2 * DAY, NOW, 60), "This week");
        assert_eq!(day_group(NOW - 6 * DAY, NOW, 60), "This week");
        assert_eq!(day_group(NOW - 7 * DAY, NOW, 60), "November 2026");
        assert_eq!(day_group(NOW - 40 * DAY, NOW, 60), "October 2026");
        // A future date is today.
        assert_eq!(day_group(NOW + 5 * DAY, NOW, 60), "Today");
    }

    #[test]
    fn day_group_uses_the_local_day() {
        // 23:30 UTC on the 16th is 01:30 on the 17th at +120: Today, and the
        // UTC reading (Yesterday) differs.
        let ts = NOW - 13 * 3600; // 2026-11-16 23:28 UTC
        assert_eq!(day_group(ts, NOW, 0), "Yesterday");
        assert_eq!(day_group(ts, NOW, 120), "Today");
        // Month boundary in local time: 2026-11-30 23:30 UTC is 1 December at +60.
        let nov30 = 1_796_081_400; // 2026-11-30 23:30 UTC
        let later = nov30 + 20 * DAY;
        assert_eq!(day_group(nov30, later, 0), "November 2026");
        assert_eq!(day_group(nov30, later, 60), "December 2026");
    }

    #[test]
    fn tz_cookie_parsing() {
        let h = |v: &str| {
            let mut m = HeaderMap::new();
            m.insert(header::COOKIE, HeaderValue::from_str(v).unwrap());
            m
        };
        assert_eq!(tz_offset_from(&HeaderMap::new()), 0);
        assert_eq!(tz_offset_from(&h("a=b; pm_tz=60; c=d")), 60);
        assert_eq!(tz_offset_from(&h("pm_tz=-300")), -300);
        assert_eq!(tz_offset_from(&h("pm_tz=840")), 840);
        assert_eq!(tz_offset_from(&h("pm_tz=841")), 0);
        assert_eq!(tz_offset_from(&h("pm_tz=-841")), 0);
        assert_eq!(tz_offset_from(&h("pm_tz=abc")), 0);
        assert_eq!(tz_offset_from(&h("pm_tz=999999")), 0);
        assert_eq!(tz_offset_from(&h("pm_tz=99999999999999999999")), 0);
        assert_eq!(tz_offset_from(&h("pm_tz=")), 0);
    }

    #[test]
    fn passage_cut_on_char_boundary_with_ellipsis() {
        let text = "ä".repeat(400);
        let p = passage(&text, 0, 400, MEANING_PASSAGE_MAX);
        assert_eq!(p.chars().count(), MEANING_PASSAGE_MAX);
        assert!(p.ends_with('…'));
        // Exactly at the cap is not cut.
        let exact = passage(&text, 0, MEANING_PASSAGE_MAX, MEANING_PASSAGE_MAX);
        assert_eq!(exact.chars().count(), MEANING_PASSAGE_MAX);
        assert!(!exact.ends_with('…'));
        assert_eq!(passage("abcdef", 1, 3, MEANING_PASSAGE_MAX), "bc");
    }

    #[test]
    fn match_percentage_rounds_and_clamps() {
        assert_eq!(match_pct(0.846), 85);
        assert_eq!(match_pct(-0.2), 0);
        assert_eq!(match_pct(1.0001), 100);
    }
}

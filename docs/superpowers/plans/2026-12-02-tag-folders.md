# Tag Folders Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let tag names form a hierarchy (`Finance/Taxes/2024`) and give the Documents page a browsable folder view with create, rename, move, merge and delete-empty.

**Architecture:** Tags stay the source of truth (`tags`, `document_tags` unchanged). A pure module `src/folders.rs` owns path rules. A new `src/user_db/folders.rs` owns the empty-folder registry, the folder listing with visibility-aware counts, and the prefix rewrite. Token allow-lists inherit downwards in SQL (by name prefix), so sub-tags created later are covered. The web layer only maps outcomes to pages.

**Tech Stack:** Rust, axum, Askama templates, htmx (vendored), SQLCipher via rusqlite. Tests: `cargo test` (integration tests in `tests/`).

**Spec:** `docs/superpowers/specs/2026-12-02-tag-folders-design.md`

## Global Constraints

- Registry table lives in the per-user SQLCipher db as migration v6 (current latest is v5). Nothing in the system db.
- No outbound requests, no new vendored or CDN scripts, no new plaintext on disk.
- Tags are case-sensitive and unique; the FTS `tags` column holds full names, so every rename or merge reindexes affected documents.
- Path rules: segments trimmed, no empty segment, at most 200 characters, at most 8 segments.
- A folder lists documents tagged exactly with its path; tile counts are subtree totals of distinct documents visible to the web channel.
- Tag writes from MCP, upload API, share sheet and iOS shortcut normalise paths (never reject). Only the new folder forms and the folder picker reject with a message.
- Token allow-lists inherit downwards for all tokens: allowing `Finance` covers `Finance/…`.
- Merge is refused while any token's allow-list references a tag that would be merged away; the error names the tokens.
- All mutating routes are POST with the existing CSRF field (`CsrfForm`).
- Commits end with the attribution lines from the session's system reminder.

## Review Focus

- A tag containing no slash (every existing tag) must behave exactly as before in lists, search and tokens. (Task 4)
- Moving a folder into its own descendant (`A` to `A/B`) must be refused, not loop or corrupt. (Task 5)
- Merging where a document carries both the source and target tag must leave exactly one tag row link, not fail on the primary key. (Task 5)
- A document hidden from the web channel is never counted or listed in a folder, but its folder still appears with count 0. (Task 3)
- A tag with a stray slash (`A/`, `A//B`, ` x `) already in the db is reachable via `?folder=` by its raw name and can be renamed. (Tasks 5, 6)
- Rename/merge leaves search finding the document by its new tag name. (Task 5)

## File Structure

- Create `src/folders.rs`: pure path rules (no db).
- Create `src/user_db/folders.rs`: registry, listing, rename/merge, delete.
- Modify `src/user_db/mod.rs`: `MIGRATION_V6`, run it, re-export folder items.
- Modify `src/user_db/documents.rs`: lenient normalisation in `normalize_tags`, inheritance in `tag_allow_condition` and `list_tags_visible`, `reindex` made `pub(crate)`.
- Modify `src/user_db/viewer.rs`: expanded `allowed_tag_names`, new `explicit_tag_names`.
- Modify `src/web/docs.rs`: `folder` query param, folder view, management routes, picker route.
- Modify `templates/documents.html`, `templates/document.html`, create `templates/folder_confirm.html`, modify `static/app.css`.
- Modify `README.md`, `GLOSSARY.md`, `docs/setup.md`.
- Tests: create `tests/folders.rs` (db level), extend `tests/web_docs.rs`, `tests/mcp.rs`, `tests/user_db.rs`.

---

### Task 1: Path rules

**Files:**
- Create: `src/folders.rs`; modify `src/lib.rs` (add `pub mod folders;`)
- Modify: `src/user_db/documents.rs` (`normalize_tags`)
- Test: unit tests in `src/folders.rs`

**Interfaces:**
- Produces:
  - `pub const MAX_PATH_CHARS: usize = 200; pub const MAX_DEPTH: usize = 8;`
  - `pub enum PathError { Empty, EmptySegment, TooLong, TooDeep }` with `pub fn message(&self) -> &'static str`
  - `pub fn validate_path(raw: &str) -> Result<String, PathError>`: trims each segment, rejects empty segments (leading, trailing or doubled slash), enforces caps.
  - `pub fn normalize_path(raw: &str) -> Option<String>`: trims segments, drops empty ones, no caps; `None` when nothing is left.
  - `pub fn parent(path: &str) -> Option<&str>` (`"A/B"` gives `Some("A")`, `"A"` gives `None`)
  - `pub fn is_within(path: &str, ancestor: &str) -> bool` (equal, or starts with `ancestor + "/"`)

- [ ] **Step 1: Write failing unit tests** in `src/folders.rs`: `validate_trims_segments` (`" A / B "` gives `"A/B"`), `validate_rejects_empty_segment` (`"A//B"`, `"/A"`, `"A/"` give `EmptySegment`; `"  "` gives `Empty`), `validate_caps` (201 chars gives `TooLong`; 9 segments gives `TooDeep`), `normalize_drops_empty_segments` (`"A//B/"` gives `Some("A/B")`, `"/"` gives `None`, `"plain"` gives `Some("plain")`), `is_within_is_segment_aware` (`is_within("AB", "A")` is false, `is_within("A/B", "A")` true, `is_within("A", "A")` true), `parent_of`.
- [ ] **Step 2:** Run `cargo test -p personal-media folders::` (or `cargo test folders`). Expected: FAIL (module missing).
- [ ] **Step 3:** Implement the signatures above in `src/folders.rs`.
- [ ] **Step 4:** In `normalize_tags` (`src/user_db/documents.rs`) map each tag through `crate::folders::normalize_path`, skipping `None`, keeping the existing dedupe. Add a test in `tests/user_db.rs`, `tag_writes_normalise_paths`: storing tags `[" Finance / Taxes ", "A//B", "plain", "plain"]` yields `["Finance/Taxes", "A/B", "plain"]`.
- [ ] **Step 5:** Run `cargo test`. Expected: all PASS.
- [ ] **Step 6:** Commit `feat: folder path rules and lenient tag normalisation`.

### Task 2: Registry table and create

**Files:**
- Create: `src/user_db/folders.rs`
- Modify: `src/user_db/mod.rs` (add `mod folders;`, `pub use folders::*`-style re-exports matching how `devices` is re-exported, `MIGRATION_V6`, add `(6, MIGRATION_V6)` to the migration loop), `tests/user_db.rs:949` (expected version 5 becomes 6)
- Test: `tests/folders.rs`

**Interfaces:**
- Produces: `MIGRATION_V6` = `CREATE TABLE folders (path TEXT PRIMARY KEY); PRAGMA user_version = 6;`
  `pub fn create_folder(conn: &Connection, path: &str) -> Result<()>` (idempotent `INSERT OR IGNORE`; caller validated the path)
  `pub fn list_registry(conn: &Connection) -> Result<Vec<String>>` (sorted)

- [ ] **Step 1: Failing tests** in `tests/folders.rs` (use the fixture style of `tests/user_db.rs` to open a temp db): `registry_roundtrip_is_idempotent` (create `A/B` twice, `list_registry` returns `["A/B"]`); `old_database_migrates_to_v6` (db at version 5 gains the table, version is 6).
- [ ] **Step 2:** Run `cargo test --test folders`. Expected: FAIL.
- [ ] **Step 3:** Implement migration and functions.
- [ ] **Step 4:** Update the version assertion in `tests/user_db.rs`, run `cargo test`. Expected: PASS.
- [ ] **Step 5:** Commit `feat: folder registry table (migration v6)`.

### Task 3: Folder listing with counts

**Files:**
- Modify: `src/user_db/folders.rs`, `src/user_db/documents.rs` (expose whatever small `pub(crate)` helper is needed to run the visibility clause: `access_clause` + `tag_allow_condition`)
- Test: `tests/folders.rs`

**Interfaces:**
- Consumes: `ListFilter` (use `Viewer::web().filter()` as `f`), `list_tags`, `list_registry`.
- Produces:
  `pub struct FolderEntry { pub path: String, pub name: String, pub count: usize }`
  `pub fn folder_entries(conn: &Connection, f: &ListFilter, parent: Option<&str>) -> Result<Vec<FolderEntry>>`: the direct child folders of `parent` (`None` = root). A folder exists if it is a prefix of any tag name (visible or not) or a registry path or a prefix of one. `count` = distinct documents visible under `f` whose tags are at or below the folder. Sorted by `name`. A tag with stray slashes is listed under its raw name at the root (a tag that does not pass `validate_path` is treated as one segment).
  `pub fn all_folder_paths(conn: &Connection) -> Result<Vec<String>>`: every existing folder path, sorted (for the picker).

- [ ] **Step 1: Failing tests** in `tests/folders.rs`: `root_lists_top_level_with_subtree_counts` (docs tagged `Finance/Taxes/2024`, `Finance/Taxes/2023`, `Finance`, `Home`; root gives `Finance` count 3 and `Home` 1; a doc tagged both `Finance/Taxes/2024` and `Finance/Taxes/2023` counts once in `Finance/Taxes`), `children_of_a_folder`, `registry_only_folder_appears_with_zero`, `hidden_document_not_counted_but_folder_appears` (set the doc's Web access to `Off` via `set_document_access`; folder still listed with count 0), `legacy_tag_with_stray_slash_is_listed_by_raw_name` (insert tag `"A/"` directly).
- [ ] **Step 2:** Run `cargo test --test folders`. Expected: FAIL.
- [ ] **Step 3:** Implement. Approach: load the (document id, tag name) pairs for documents visible under `f` with one query using the existing visibility clauses, then aggregate in Rust with a `HashSet<doc id>` per folder.
- [ ] **Step 4:** Run `cargo test --test folders`. Expected: PASS.
- [ ] **Step 5:** Commit `feat: folder listing with visibility-aware counts`.

### Task 4: Token allow-lists inherit downwards

**Files:**
- Modify: `src/user_db/documents.rs` (`tag_allow_condition`, `list_tags_visible`), `src/user_db/viewer.rs`
- Test: `tests/mcp.rs`, `tests/folders.rs`

**Interfaces:**
- Produces: `Viewer::allowed_tag_names(&self, c) -> Result<Option<Vec<String>>>` now returns the allowed tags plus every existing tag below them. New `Viewer::explicit_tag_names(&self, c) -> Result<Option<Vec<String>>>` returns only the tags the token lists (the old behaviour), and `tags_for_upload` uses it for the "first allowed tag" fallback so an upload is never auto-tagged with a descendant.
- SQL rule used by both `tag_allow_condition` and the `t.id IN (...)` clause of `list_tags_visible`: a tag `t` is allowed when `t.id` is an allowed id, or `t.name` starts with `a.name || '/'` for an allowed tag `a` (use `substr(t.name, 1, length(a.name) + 1) = a.name || '/'`, not `LIKE`, so `_` and `%` in names are not wildcards).

- [ ] **Step 1: Failing tests:** in `tests/mcp.rs`, `restricted_token_inherits_subfolders`: docs tagged `Finance`, `Finance/Taxes`, `Home`; a token restricted to `Finance` sees the first two in `search_documents`/`list_documents`, `list_tags` returns `["Finance","Finance/Taxes"]`, and `get_document` of the `Home` doc is "document not found". `inheritance_is_segment_aware`: a doc tagged `Financed` is not visible to the `Finance` token. `inheritance_covers_tags_created_later`: after the token exists, add a doc tagged `Finance/New`; it is visible. `upload_fallback_uses_explicit_tag`: restricted upload with no tags gets the token's listed tag, not a descendant. `unrestricted_and_flat_tags_unchanged`: existing tests keep passing.
- [ ] **Step 2:** Run `cargo test --test mcp restricted_token_inherits`. Expected: FAIL.
- [ ] **Step 3:** Implement as specified.
- [ ] **Step 4:** Run `cargo test` (the whole suite, the existing restricted-token tests are the regression check). Expected: PASS.
- [ ] **Step 5:** Commit `feat: token tag allow-lists cover sub-folders`.

### Task 5: Rename, move, merge, delete

**Files:**
- Modify: `src/user_db/folders.rs`, `src/user_db/documents.rs` (`reindex` to `pub(crate)`)
- Test: `tests/folders.rs`

**Interfaces:**
- Consumes: `folders::{validate_path, is_within}`, `list_token_meta` (token `scope.tags` hold tag ids), `reindex`.
- Produces:
  `pub enum FolderError { Invalid(PathError), IntoItself, NotFound, NotEmpty, Db(anyhow::Error) }` (`From<anyhow::Error>`)
  `pub enum RenameOutcome { Done { tags: usize }, NeedsConfirm { documents: usize }, BlockedByTokens(Vec<String>) }`
  `pub fn rename_folder(conn: &Connection, from: &str, to: &str, confirmed: bool) -> Result<RenameOutcome, FolderError>`
  `pub fn delete_folder(conn: &Connection, path: &str) -> Result<(), FolderError>`
- Behaviour of `rename_folder` (one transaction): `to` is validated with `validate_path` (except that `from` is taken as an exact existing name, so legacy malformed tags can be renamed); `to` within `from` gives `IntoItself`; `from` that is neither a tag, a prefix of a tag, nor a registry path gives `NotFound`. Every tag `T` with `is_within(T, from)` is rewritten to `to + T[from.len()..]`. If a rewritten name already exists as a tag, that is a merge: without `confirmed` return `NeedsConfirm { documents }` (distinct documents on the source tags that collide); with `confirmed`, first return `BlockedByTokens(names)` if any token's allow-list holds a colliding source tag id, otherwise re-point with `INSERT OR IGNORE INTO document_tags ... SELECT` then delete the source tag row. Non-colliding tags are renamed in place (`UPDATE tags SET name`, the id is kept, so token allow-lists follow). Registry paths are rewritten the same way (`INSERT OR IGNORE` then delete the old). Every affected document is reindexed.
- `delete_folder`: `NotEmpty` when any tag at or below `path` has a document; otherwise removes registry rows at or below `path` and the unused tag rows at or below it; `NotFound` when nothing existed.

- [ ] **Step 1: Failing tests** in `tests/folders.rs`: `rename_moves_subtree_and_keeps_tag_ids`, `rename_updates_search` (word search by the new tag name finds the document, the old name does not), `rename_into_itself_refused`, `rename_onto_existing_needs_confirm_then_merges`, `merge_with_doc_carrying_both_tags_dedupes`, `merge_blocked_by_token_names_it` (a token with `tags: Some(vec![source_tag_id])`; the outcome lists the token's name and nothing changed), `rename_of_registry_only_folder`, `legacy_malformed_tag_can_be_renamed` (`"A/"` to `"A"`), `delete_refuses_folder_with_documents`, `delete_empty_registry_folder`.
- [ ] **Step 2:** Run `cargo test --test folders`. Expected: FAIL.
- [ ] **Step 3:** Implement as specified.
- [ ] **Step 4:** Run `cargo test --test folders`. Expected: PASS.
- [ ] **Step 5:** Commit `feat: rename, move, merge and delete folders`.

### Task 6: Folder view on the Documents page

**Files:**
- Modify: `src/web/docs.rs` (`ListQuery` gets `folder: Option<String>`, not counted in `has_search_params`; `list_page`; `DocumentsPage` gets `folder: FolderView`), `templates/documents.html`, `static/app.css`
- Test: `tests/web_docs.rs`

**Interfaces:**
- Consumes: `folder_entries`, `Viewer::web().filter()`, `find` with `criteria.tags_all = vec![folder]`.
- Produces: `GET /documents?folder=<path>`. `FolderView { path: Option<String>, crumbs: Vec<Crumb { name, url }>, subfolders: Vec<FolderEntry-with-url>, can_delete: bool }`. At the root: subfolders plus the existing recent list unchanged. In a folder: breadcrumb, subfolders, then only documents directly tagged with the path. `page_url` keeps `folder` when paging. An unknown folder path renders an empty folder page (200), not 404 (the registry can legitimately be empty and legacy names are free text).

- [ ] **Step 1: Failing tests** in `tests/web_docs.rs`: `root_shows_folder_tiles_with_counts` (upload docs with tags `Finance/Taxes`, `Home`; `/documents` HTML contains links `/documents?folder=Finance` and `/documents?folder=Home` and the recent list), `folder_page_lists_direct_documents_and_subfolders`, `folder_page_has_breadcrumb`, `folder_view_hides_web_off_documents`, `folder_param_is_url_decoded_for_legacy_names` (`?folder=A%2F`).
- [ ] **Step 2:** Run `cargo test --test web_docs folder`. Expected: FAIL.
- [ ] **Step 3:** Implement. Tiles are a `<ul class="folder-grid">` of links, reuse existing spacing and colour tokens in `static/app.css` (works at the `width < 40rem` breakpoint, keep tap targets at least as large as `.doc-item`).
- [ ] **Step 4:** Run `cargo test --test web_docs`. Expected: PASS (existing list tests untouched).
- [ ] **Step 5:** Commit `feat: browse documents by folder`.

### Task 7: Management forms and the folder picker

**Files:**
- Modify: `src/web/docs.rs` (routes below, handlers `folder_create`, `folder_rename`, `folder_delete`, `doc_folder`), `templates/documents.html`, `templates/document.html`, create `templates/folder_confirm.html`
- Test: `tests/web_docs.rs`

**Interfaces:**
- Produces (all `CsrfForm`, all POST, `redirect_to` like `edit`):
  - `POST /folders/create` `{parent: String, name: String}`: path is `parent/name` validated with `validate_path`; invalid gives 422 with `PathError::message()`; redirects to `/documents?folder=<new path>`.
  - `POST /folders/rename` `{from, to, confirm: Option<String>}`: `Done` redirects to the new folder; `NeedsConfirm` renders `folder_confirm.html` (names both folders and the document count, resubmits with `confirm=on`); `BlockedByTokens` gives 409 naming the tokens and saying to edit them first; `IntoItself` and invalid paths give 422.
  - `POST /folders/delete` `{path}`: `NotEmpty` gives 409 with a message; success redirects to the parent folder.
  - `POST /documents/{id}/folder` `{folder}`: validates strictly, adds the tag to the document through `crate::documents::edit_document` with the existing tags plus the new one (so allow-list rules apply), redirects to the document.
- Folder page shows, below the tiles: a "New folder" input, a "Rename or move" input prefilled with the current path, and Delete (only when `can_delete`). The document page gets a "Folder" input with `<datalist id="folder-paths">` built from `all_folder_paths` next to the Tags field, which is left as is.

- [ ] **Step 1: Failing tests** in `tests/web_docs.rs`: `create_folder_shows_empty_folder`, `create_folder_rejects_bad_name` (`"a//b"` gives 422), `rename_folder_moves_documents_and_redirects`, `rename_onto_existing_shows_confirm_then_merges`, `rename_into_itself_is_422`, `delete_empty_folder_ok_and_nonempty_409`, `doc_folder_picker_adds_tag`, `folder_routes_require_csrf` (missing token is rejected like the other forms).
- [ ] **Step 2:** Run `cargo test --test web_docs`. Expected: FAIL on the new tests.
- [ ] **Step 3:** Implement handlers and templates following the structure of `edit` and `delete` in `src/web/docs.rs`.
- [ ] **Step 4:** Run `cargo test`. Expected: PASS.
- [ ] **Step 5:** Commit `feat: create, rename, move and delete folders; folder picker`.

### Task 8: Docs and full verification

**Files:** `README.md` (Features list), `GLOSSARY.md` (terms **Folder**, **Folder registry**, and a line under Tag allow-list that it inherits downwards), `docs/setup.md` (a short "Folders" note, including that moving a folder changes what tokens scoped to the old or new parent can see).

- [ ] **Step 1:** Write the doc changes.
- [ ] **Step 2:** Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`. Expected: all clean/PASS.
- [ ] **Step 3:** Start the app (`PM_PUBLIC_URL=http://127.0.0.1:8080 PM_DATA_DIR=/tmp/pm-data cargo run -- serve`), create folders, move one, and confirm the page renders at phone width (use the `run` skill).
- [ ] **Step 4:** Commit `docs: tag folders`.

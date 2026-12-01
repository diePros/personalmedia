# Architecture deepening: design decisions

Output of the 2026-12-01 architecture review. Vocabulary: module, interface, depth, seam, adapter, leverage, locality (codebase-design skill); domain terms in `GLOSSARY.md`. Nothing here is implemented yet. This file records the decisions so they survive between sessions.

## Candidates and order

| # | Candidate | Status |
|---|-----------|--------|
| 3 | Device revocation lifecycle | implemented on `refactor/device-revocation` |
| 2 | Document visibility and mutation (Viewer) | implemented on `refactor/document-access` |
| 6 | Tag-scope policy into the Viewer / Principal | implemented on `refactor/tag-scope` |
| 1 | One semantic-search pipeline for MCP and web | implemented on `refactor/meaning-search` |
| 5 | Pull search/list orchestration out of `web/docs.rs` | implemented on `refactor/document-search` |
| 4 | Date detection lifecycle (backfill) | implemented on `refactor/date-detection` |

Order: 3, 2, then grill and build 6, 1, 5 (they depend on the real interface from 2), with 4 free-floating. Not a candidate: the upload path (`Documents::store*`) is already deep.

Project-wide decisions:

- One branch per candidate, merged separately; release batched at the end (after a backup).
- Strictly behavior-preserving. Divergences between copies are listed and decided one at a time, never folded in silently.
- Replace, don't layer: once a new module is tested at its own interface, delete the HTTP/MCP tests that only re-test domain logic. Keep adapter-mapping tests (status codes, error text, HTML notices).
- Before each candidate: characterization tests of today's behavior first, then test-first refactor, full suite green, code review, merge.

## Candidate 3: device revocation

Problem: seven call sites (`web/auth.rs:78-90, 595-631, 728-733`; `web/settings.rs:633-655, 1171-1262`; `web/admin.rs`) each repeat device revoke, session end and cookie handling. Four recent fix commits touch exactly this.

Decisions:

- The module extends `src/devices.rs` and takes the `SessionStore` as an argument. Handlers keep only redirect, notice and `Set-Cookie`.
- One revoke interface with a scope (one device, all, all except the current one, forget on logout, replace on login) and an optional session to keep.
- Fixed ordering inside the module: system row first (it grants access), then the user's metadata row, then sessions end.
- Error policy (the one behavior change): sessions for the targeted devices always end, even when the storage revoke fails. Affects the logout loop (`auth.rs:630`, ends sessions only on success today) and replace-on-login (only logs today).
- Out of scope: `tokens.evict_user` (MCP token cache) and user deletion in `admin.rs`.
- Typed outcome: the ids revoked, which half failed (system row, metadata cleanup, neither), and whether the current device was included. Handlers map it to notices and status.
- Tests: fault injection through the real databases first; add a storage trait only if that proves impractical. Cookie-expiry tests that need the 1.1 s sleep stay in the HTTP layer.
- Outcome (as built): `revoke()` returns the revoked ids, the first/most severe failure (`System` outranks `Meta`) and whether the current session's device was revoked. Ownership is decided by the system row (kind `device`, same user), so a device row without metadata is revoked and a foreign id is ignored. Session ending is scoped to the acting user (`SessionStore::remove_user_device`). The settings and password-change handlers clear the device cookie whenever the current device's row is gone, even if the cleanup failed. Accepted trade-off: after a failed revoke the current session loses its device link while the cookie stays.

## Candidate 2: document visibility and mutation

Problem: "may this caller see or change this document" exists as SQL (`user_db/documents.rs`: `access_clause`, `tag_allow_condition`), as Rust twice (`mcp.rs` `visible_doc`/`full_doc`, `web/docs.rs` `visible`), and as cap checks in handlers. Web checks in one blocking task and mutates in another (`Documents` then re-reads); MCP `update_document` does check, tag rule and write on one connection lock.

Decisions:

- **Viewer**: one value for who is looking (channel, cap, optional tag allow-list). Web builds one with channel `Web`, cap `Full`, no tags; MCP builds it from the `Principal`. The module answers "this document, at what Level, or hidden". Hidden is NotFound; each adapter keeps mapping NotFound to its own 404 or error string. The Viewer carries the tag allow-list from the start; candidate 6 only moves the remaining tag rules in (hidden tags stay, tags for upload).
- **Locking**: the interface takes the open connection, so the visibility check and the write run under one lock. Web `edit` moves to that model.
- **One implementation of the rule**: visibility ("visible at all") reuses the SQL clause for single documents. The SQL only tests `!= 'off'`, so the Level (Metadata vs Full) still comes from `effective_level`. A matrix test (channel x cap x override x tag allow-list) asserts SQL and `effective_level` agree. Write this test before switching any adapter.
- **One edit operation**: takes a Viewer and the new title, date, tags and notes; owns validation (`validate_meta`, `validate_date`, notes length), the tag rules and the visibility check. `Documents::update`, `update_with_notes` and `set_notes` are removed. `DateSource` is a parameter: web writes a user date, MCP writes `Ai`. `Documents` keeps blobs, quotas and the extraction/embed queues.
- **Delete**: `Documents::delete` takes a Viewer and checks visibility first. Blob-first ordering is unchanged. The check and the delete are not atomic; accepted, because the only race is the owner changing access while deleting their own document.
- **Scope**: web `edit`, `retry`, notes and access form, and MCP `update_document`, `set_notes`, `set_transcription` all go through the module. "Enqueue embed after a write" stays with callers until candidate 1.
- Build in sub-steps, each its own commit with the suite green: Viewer and visibility check, then the edit operation, then delete.

## Open for later rounds

- Candidate 6, 1, 5 and 4 are not designed. Findings from the exploration that feed them:
  - 1: `mcp::semantic_search` and `web::meaning_results` duplicate probe, candidates, embed, degrade, passages. Only MCP applies the tag rule; query cap rejects in MCP and truncates in web. Word search has the same split.
  - 5: `run_query` mixes domain outcomes (busy meaning slot as a 429) with HTTP; sort is SQL for word search and Rust for meaning search.
  - 4: `backfill_detected_dates` is a synchronous copy of the loop in `extract.rs::spawn_date_backfill`; `apply_detected_date` is test-only code in production; tests poll with `wait_date_backfill` and `wait_locked`.
  - 6: `Principal::allowed_tag_names` rescans tags on every call.

## Appendix: candidate 2 behavior inventory

Written from the code before and during the refactor. "Hidden" = the Viewer may not see the document (Level `Off` on its channel under its cap, or no allowed tag).

### Who sees what

| Viewer | Channel | Cap | Tag allow-list | Default Level |
|--------|---------|-----|----------------|---------------|
| Web session | `Web` | `Full` | none | stored user default (Full unless changed) |
| MCP token | `Mcp` | token content scope (`Metadata` or `Full`) | token tags, or none | ignored (Ruling AJ: treated as `Full` before the cap) |

Effective Level = `min(override or default, cap)`. A document with Level `Off`, or without any allowed tag, is hidden and answers as "not found". The rule is one SQL clause for lists, searches and single documents (`get_document_visible`); `tests/user_db.rs::single_get_agrees_with_effective_level_and_tag_rule` pins it to `effective_level` over channel x default x override x cap x allow-list (450 cells) and to `list_documents`.

### Operations

| Operation | Needs | Hidden | Level too low | Checked where |
|-----------|-------|--------|---------------|---------------|
| Web detail page | Metadata | 404 | n/a (page shows less at Metadata) | `visible(min)` in `web/docs.rs` |
| Web raw / download | Full | 404 | 404 | `visible(Full)` |
| Web edit (title, date, tags, notes) | any visible | 404 | n/a | `edit_document`, one lock |
| Web retry extraction | any visible, text status `Failed` (else 409) | 404 | n/a | handler `visible` (needs the status), then `Documents::retry_extraction` re-checks |
| Web delete | any visible, confirm box (else 400) | 404 before the 400 | n/a | handler `visible` keeps that order, then `Documents::delete` re-checks |
| Web access form | exempt: the owner can always change access, including un-hiding | 404 only if missing | n/a | none by design |
| Web scan notes | the document just stored | n/a | n/a | `edit_document` with `Viewer::unrestricted()`, so a web default of Off cannot drop the notes |
| MCP get_document | any visible | not found | text only at Full | `visible_doc` -> `Viewer::document` |
| MCP update_document | any visible | not found | n/a | `edit_document`, one lock, date source `Ai` |
| MCP set_notes | any visible (also at Metadata) | not found | n/a | `edit_document`, one lock |
| MCP set_transcription, get_page_image | cap `Full` and Level `Full` | not found | "token cannot ..." (different text from not found) | `full_doc_on`; transcription checks and writes under one lock |
| MCP list / search / tags | filter from the Viewer | omitted | metadata-only results | `Viewer::filter()` |

### Edit rules (single operation)

- Order of errors when several inputs are invalid: not found, title/tags limits, date, notes length, tag rule. Before: web checked date then limits; MCP limits, tag rule, date. Unified on purpose.
- Date: a change is recorded with the caller's source (`User` for web, `Ai` for MCP) only when the date actually differs; clearing records the source with a NULL date so detection never refills it.
- Tag allow-list viewers: the new tags must include an allowed tag (else "tags must include an allowed tag"); tags the viewer cannot see stay on the document.
- Notes: at most `NOTES_MAX_CHARS`. Adapters map `NotesTooLong` to their own text (web: 422 "Notes are too long"; MCP: "notes too long (at most N characters)").

### Deliberately unchanged

- Delete and retry check visibility twice (the handler for its 404-before-400 order and the status check, then the `Documents` method at the write): two cheap lookups, accepted.
- Delete order: blob first, then the row (a failed row delete after the blob is gone is pre-existing).
- The check and the delete are not atomic (file system in between); the only race is the owner changing access while deleting their own document.
- Embedding after a write stays with the callers (candidate 1).
- Web access-form exemption stays outside the visibility rule.

### Follow-ups noticed in review, not done

- `Viewer::document` costs about three queries plus a settings JSON parse; the level could come from the same SQL statement.
- `Principal::viewer()` clones the tag ids on every call and `allowed_tag_names` rescans the tag table: candidate 6.

## Candidate 6: tag-scope rules (as built)

Decisions: the three remaining tag rules are `Viewer` methods that take the open connection; no resolved-scope type (the allowed names are resolved per call from the small tag table); one operation builds a filter or answers "nothing visible"; redaction stays a plain method until candidate 1.

- `Viewer::scoped(conn, filter)`: overlays the viewer's channel, cap and allow-list on the caller's filter; `None` when the filter names a tag outside the allow-list, including the `handwritten` tag a transcription filter implies.
- `Viewer::redact_tags(conn, docs)`: drops tag names outside the allow-list; callers redact a whole batch once.
- `Viewer::tags_for_upload(conn, tags)`: keeps an allowed tag or adds the first one; fails when none exists.
- Gone: `mcp.rs` `restrict_tags` and `tags_filter_allowed`, `Principal::allowed_tag_names`, `tags_for_upload` and `filter`, and the `visible_doc` pass-through.
- Known, accepted: `scoped` compares filter tags exactly while upload and edit compare trimmed tags (it fails closed); each method rescans the tag table once.

## Candidate 1: meaning search (as built)

Decisions: one async operation owns the pipeline; an `Embedder` trait is the seam (real `embed::Engine`, fake in tests, so the pipeline needs no model files); each adapter keeps its own query rule (MCP rejects over 1000 characters, web truncates); word search stays out (candidate 5); real-model tests that only re-test pipeline behavior are pruned, one real-model end-to-end test stays per adapter.

- `meaning::search(engine, unlocked, viewer, criteria, text, limit, passage_max) -> Outcome`. `Outcome` is `Unavailable` (model missing or embedding failed) or `Hits` (possibly empty). Planned as three outcomes; "nothing visible" and "no match" collapsed into an empty `Hits` because neither adapter tells them apart.
- Inside: probe the model (never downloads), apply `Viewer::scoped` and skip the model entirely when nothing visible is indexed, embed, vector search, passages, redact tag names once per batch. The web adapter now gets the tag rules for free.
- Stays in the adapters: query limits, the web "one meaning slot per session" rule, match percentage, HTML escaping, notices, JSON shape.
- Tests: `tests/meaning.rs` (8, fake model). Deleted: `mcp_semantic::semantic_search_without_candidates_does_not_load_the_model` (covered by the fake-model tests). Kept on purpose after review: the real-model `semantic_search_ignores_non_full_documents_and_tokens` and `web_semantic_search_respects_switchboard`, because they also prove each adapter passes the right Viewer (the fake tests cannot see that; `AppState.engine` is the concrete engine).
- Known, not done: the pipeline scans the candidates twice (pre-check, then search), as both adapters did before.

## Candidate 5: find (as built)

Decisions: one module for list, words and meaning; web `/documents` and `/search` use all three, MCP `search_documents` and `list_documents` use words and list (MCP `semantic_search` stays on `meaning::search`); the module takes a limit and an offset and reports `has_next` by fetching one extra row; meaning results are re-sorted newest-first inside the module (still the best N by score, as before); the one-meaning-slot rule, rendering and notices stay in web; tests that prove a surface passes the right viewer or mode stay, only clear duplicates may go (none were deleted).

- `find::find(unlocked, viewer, Request{ mode, criteria, newest, limit, offset }) -> Outcome::{Unavailable, Found{items, has_next}}`. `Mode::Meaning` carries its engine, text, best-N limit and passage cap. `Found` has the document, its level (words), the snippet or passage and the score (meaning).
- `ListFilter::narrows()` replaces the web's inline "is a filter active" flag.
- Gone from the surfaces: the web `meaning_results`, the hand-built `search`/`list_documents` calls with `scoped` and `redact_tags` in MCP, and the meaning sort in the web handler.
- Tests: `tests/find.rs` (7, fake model); shared helpers in `tests/common/semantic.rs`.
- Review follow-ups: meaning ignores the paging fields and sort of the criteria (zeroed in `find`); limit and offset are range-checked; `redact_tags` takes an iterator, so no document is cloned; `row_for` derives its branch from the item; the web slot is released right after `find`; the test helper hashes the whole id. Left on purpose: MCP `semantic_search` stays on `meaning::search` (decided in Q2); the Search page loads its tag list in a second database round trip.

## Candidate 4: document dates (as built)

Decisions: one module, `document_date` (`src/document_date.rs`), owns the overwrite rule, the live write after extraction and the backfill; `dates.rs` stays the pure detector. The backfill is one stepper (`Backfill::step`, 25 documents per lock hold) with two drivers: `spawn_backfill` (thread holding a `Weak`, started by the web unlock hook) and `run_backfill` (to completion on the calling thread). The unlock hook moved from `ExtractQueue` to the web `UnlockHooks`, switched by `Config::date_backfill_on_unlock` (true from the environment, false in `Config::for_tests`), so tests need no polling.

Behavior inventory (unchanged):
- Written only when `document_date IS NULL` and `date_source` is NULL or `detected`; check and write are one statement; AI and user dates, legacy dates and user clears are never overwritten; a detected date is not replaced by a later detection.
- Live path: after extraction ends `Done` with text, detect without the database lock, write under it; failure is only logged.
- Backfill: dateless documents with OCR text (transcriptions skipped), id order, batches of 25, marker `date_backfill = v1` written with the last batch; a second run does nothing; stops (no marker) when the user is locked out and resumes at the next unlock; a read or write error is logged and stops it.

Gone: `detect_date_iso`, `set_detected_date`, `apply_detected_date`, `backfill_*` in `user_db`, the duplicate backfill loops (test copy and extract thread), `wait_date_backfill`, `wait_locked`. Tests: `tests/dates_pipeline.rs` (policy, one-go and multi-batch backfill, the one real unlock wiring test that still polls the marker).

Review follow-ups: the stepper takes a `Weak` and upgrades it only around the database reads and writes (a lock-out during detection ends it, as before); `on_extracted` returns nothing. Left on purpose: the config switch (an injected hook was considered, the flag is simpler), `run_backfill` used only by tests, an already-done index still rewrites the marker on each unlock (as before), `wait_locked` replaced by a plain assert (the hook is off in tests).

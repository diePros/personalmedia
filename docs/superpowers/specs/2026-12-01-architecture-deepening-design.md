# Architecture deepening: design decisions

Output of the 2026-12-01 architecture review. Vocabulary: module, interface, depth, seam, adapter, leverage, locality (codebase-design skill); domain terms in `GLOSSARY.md`. Nothing here is implemented yet. This file records the decisions so they survive between sessions.

## Candidates and order

| # | Candidate | Status |
|---|-----------|--------|
| 3 | Device revocation lifecycle | implemented on `refactor/device-revocation` |
| 2 | Document visibility and mutation (Viewer) | designed |
| 6 | Tag-scope policy into the Viewer / Principal | not designed (small after 2) |
| 1 | One semantic-search pipeline for MCP and web | not designed (after 2) |
| 5 | Pull search/list orchestration out of `web/docs.rs` | not designed (after 1) |
| 4 | Date detection lifecycle (backfill) | not designed, independent, any time |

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

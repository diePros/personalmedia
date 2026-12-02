# Glossary

Domain terms used in this codebase. Architecture vocabulary (module, interface, seam, depth) lives in the codebase-design skill, not here.

## Access

**Channel**: a route by which content leaves the vault: `Web`, `Mcp`, or `SemanticIndex` (`src/user_db/access.rs`).

**Level**: how much of a document a channel may see: `Off < Metadata < Full`.

**Access switchboard**: the per-channel defaults plus per-document overrides that decide a document's Level (spec 13a).

**Override**: a Level stored for one document on one channel; wins over the channel default.

**Cap**: an upper bound applied after the override/default. For the `Mcp` channel it comes from the token's content scope (`Metadata` or `Full`). Effective level = `min(override or default, cap)`.

**Ruling AJ**: on the `Mcp` channel the token or app scope governs, so the stored user default is ignored (treated as `Full` before the cap applies).

**Principal**: an authenticated MCP/API caller: unlocked user, token, and its scope (cap, read/write, optional tag allow-list) (`src/tokens.rs`).

**Tag allow-list**: an optional restriction on a token so it sees and writes only documents carrying allowed tags. It inherits downwards: allowing `Finance` also allows `Finance/Taxes` and every folder below it. This applies to all tokens.

**Folder**: a tag path whose segments are joined by `/` (`Finance/Taxes/2024`; a folder created, renamed or moved through the folder forms has at most 8 segments and 200 characters, `src/folders.rs`; tags written leniently, such as free-text, upload or MCP tags, are not capped on depth). Folders are not a separate store: a folder exists while a tag at or below it is in use, or while it is in the folder registry. A document is listed in the folder named exactly like one of its tags and counted in every folder above it. Rename, move and merge rewrite the tags beneath the folder.

**Folder registry**: the per-user `folders` table of folder paths created explicitly, so an empty folder survives with no documents (`src/user_db/folders.rs`). Tags stay the source of truth; the registry only adds folders.

**Viewer**: who is looking at a document: a channel, a cap and an optional tag allow-list (`src/user_db/viewer.rs`). The web session is `Viewer::web()`; an MCP token's Viewer comes from its Principal. A document the Viewer may not see is hidden, which callers treat as not found. `Viewer::unrestricted()` is the owner acting on a document the system itself just stored (a scan's notes): no switchboard rule applies. See `docs/superpowers/specs/2026-12-01-architecture-deepening-design.md`.

## Devices and sessions

**Session**: a live, in-memory login held by the `SessionStore`; ends on idle timeout, the maximum age, logout or restart.

**Remembered device**: a browser that can resume a session without a password. It is a system-db token row (what grants access) plus a metadata row in the user's db. The system row is revoked first.

**Device revocation**: removing remembered devices and ending the sessions that depend on them, through `devices::revoke` (`src/devices.rs`). Scopes: named devices, all other devices, all devices. The system row goes first, then the metadata, then the sessions; sessions of the targeted devices end even if the storage fails, and only the acting user's own sessions can end. The session in use keeps running but loses its device link. Handlers only map the outcome to a page and a cookie.

## Search

**Meaning search**: search by embedding similarity instead of words (MCP `semantic_search`, the web "by meaning" search). One pipeline, `meaning::search` (`src/meaning.rs`): model available? anything visible? embed the query, find the best passage per document. Each surface maps the outcome (unavailable, or hits) to its own vocabulary. Only documents at Full on the viewer's channel and with the semantic index switch at Full take part.

**Embedder**: what the pipeline needs from the model (available? embed a query). The real model is `embed::Engine`; tests use a fake.

**Find**: getting documents for a viewer as a list, a word search or a meaning search, paged and sorted (`find::find`, `src/find.rs`). It applies the viewer's scope and redacts hidden tag names, so a surface (web page, MCP tool) cannot forget either. The web one-meaning-query-per-session rule, query length rules, rendering and notices stay in the surfaces.

## Documents

**Document date**: the date a document is about, with a source (`user`, `ai`, `detected`). A detected date is written only to a document with no date whose date nobody set or cleared. `document_date::set_detected` holds that rule; `on_extracted` is the write after extraction and `Backfill` the one-time pass over older documents (`src/document_date.rs`).


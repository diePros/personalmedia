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

**Tag allow-list**: an optional restriction on a token so it sees and writes only documents carrying allowed tags.

**Viewer** _(planned, not yet in code)_: who is looking at a document: a channel, a cap and an optional tag allow-list. The web session is `Viewer(Web, Full, no tags)`; an MCP token's Viewer is built from its Principal. A document the Viewer may not see is hidden, which callers treat as not found. See `docs/superpowers/specs/2026-12-01-architecture-deepening-design.md`.

## Devices and sessions

**Session**: a live, in-memory login held by the `SessionStore`; ends on idle timeout, the maximum age, logout or restart.

**Remembered device**: a browser that can resume a session without a password. It is a system-db token row (what grants access) plus a metadata row in the user's db. The system row is revoked first.

**Device revocation**: removing a remembered device and ending every session that came from it. Which sessions end, and the cookie the browser is sent, are decided by the caller today; consolidating that is architecture-review candidate 3.

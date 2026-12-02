# Tag folders: a browsable hierarchy over tags

Date: 2026-12-02. Status: approved by the owner (2026-12-02).

## Intent

The owner likes tags but misses folders. Tags are flat free-text names today, so there is no way to
organise many of them and no way to manage them (rename, move, merge). This change lets tag names
form a hierarchy (`Finance/Taxes/2024`) and gives the Documents page a folder view to dig through
it, plus the management operations that make a hierarchy livable.

Why this and not a separate folder system: tags stay the single source of truth, so search, MCP,
share-sheet tagging, the iOS shortcut and export keep working unchanged, and a document can still
live in several places at once (multi-valued, like tags). The owner chose this explicitly: a
document shows up in every folder it is tagged for.

## Goals

- Browse documents as folders: top-level folders, open one to see its subfolders and the documents
  tagged exactly with that folder's path, keep digging, with a breadcrumb back up.
- Create empty folders ahead of time.
- Rename a folder, move a folder under another, and merge into an existing folder. All of these are
  prefix rewrites over the tags beneath the folder.
- File a document into a folder without typing a path from memory (folder picker on the document
  page, next to the existing tags field).
- Existing flat tags keep working and simply appear as top-level folders.

## Non-goals

- No drag and drop, no multi-select or bulk move (a separate feature; it would use these
  operations later).
- No one-folder-per-document rule. A document can be in many folders.
- No change to MCP tools, search ranking, or export format.
- No folder-level access settings. Access stays per document and per channel.
- No trash or undo (a separate usability item).

## Anti-goals (a failure even if it technically works)

- Any new plaintext on disk, any outbound request, any client-side dependency fetched from a CDN.
- A restricted MCP token learning folder names, empty-folder names or counts outside its scope.
- A rename or merge that can silently lose a document's tags or leave search results stale.

## Constraints

- Per-user data lives in the SQLCipher database (`src/user_db/`); the new registry table goes there,
  as a versioned migration after the current latest. Nothing goes in the system database.
- Tags are case-sensitive and unique today (`tags.name UNIQUE`); the `tags` column of the FTS index
  holds the full names, so rename and merge must reindex every affected document.
- Token allow-lists store tag ids (`tag_allow`), and `Viewer` hides tag names outside them
  (`allowed_tag_names`, `redact_tags`, `scoped`, `tags_for_upload` in `src/user_db/viewer.rs`).
- Server-rendered Askama templates with htmx; vendored JS only (`static/VENDORED.md`).
- The folder tree is computed server-side while the user is unlocked, like all search.

## Approaches considered

- **A. Slash names, tree derived on read.** Cheapest, no schema change; but a folder exists only
  while a document carries a tag under it, so you cannot create a folder first and empty folders
  vanish.
- **B. Real folder table with `parent_id`.** Empty folders and clean moves; but tags stop being free
  text and the migration touches FTS, MCP matching, allow-lists, export and the share/iOS tag flows.
- **C. A, plus a registry of empty folder paths.** Chosen by the owner. Tags stay the source of
  truth; one small table holds folders that exist without documents.

## Design

### Data model

- A folder is a path of segments joined by `/`. Folder `P` "contains" a document when the document
  has the tag named exactly `P` (direct membership). A document tagged `A/B/C` appears in folder
  `A/B/C` only; it contributes to the counts of `A` and `A/B`, but is not listed in them.
- The set of folders is: every prefix of every tag name that is in use, plus every path in the new
  `folders` table (`path TEXT PRIMARY KEY`). The registry stores only folders that were created
  explicitly; it may contain paths that also exist through tags (harmless).
- Tag names stay in `tags`/`document_tags`; no change to those tables.
- Path rules (builder to finalise, enforced in one place used by every tag write): segments are
  trimmed, no empty segments, no leading/trailing/double slash, a sensible length cap. An existing
  tag that violates the rules is left alone and shown as a top-level folder with its raw name.

### Browsing (Documents page)

- `GET /documents?folder=Finance/Taxes` (no `folder` = root). The page shows a breadcrumb, a grid
  or list of subfolders with subtree document counts, then the documents directly in this folder,
  using the existing result list (day grouping, paging, `metadata only` marker).
- At the root, the existing recent-documents list stays below the folders so nothing regresses
  (my call). Search and its tag filter on `/search` are unchanged.
- Web is an unrestricted viewer with the web channel's access rules; the folder counts and lists go
  through `find::find` / the same visibility rules, so documents hidden from the web channel are not
  counted or listed.

### Management

- New folder (creates a registry row), rename, move, merge-into, delete-empty. Rename and move are
  the same operation (change a path prefix). If the target path already exists as a folder, it is a
  merge: tags under the source are renamed to their counterparts under the target; documents that
  would end up with the same tag twice are deduplicated. Executed in one transaction, with a
  reindex of affected documents, then registry rows under the prefix are rewritten the same way.
- Deleting is only allowed for a folder with no documents beneath it and no registry subfolders
  holding documents; it removes registry rows only. It never deletes documents or tags with
  documents (my call, avoids a destructive path while there is no trash).
- Rename onto an existing path is an implicit merge, so the UI shows a confirm step first ("`A` already
  exists: merge N documents into it?"). Rename and move keep the tag's id (an `UPDATE` of the name), so
  token allow-lists follow the tag automatically. A true merge deletes the source tag row; it is
  refused while any token's allow-list references a source tag, naming the tokens, because re-pointing
  would widen their scope and dropping would narrow it silently (my call; the owner edits the token,
  then retries).
- Folder counts and lists exclude documents the web channel cannot see. Empty and all-hidden folders
  still appear, with a count of 0. The builder chooses the counting path (a new aggregate query is
  fine); it must apply the same visibility rule as `find`.
- Existing tags that break the path rules can be opened via `?folder=` with their raw name and can be
  renamed (the exact tag only, the new name validated), which is how they get fixed.
- The web UI and the folder picker reject invalid paths with a message. Every other tag write (MCP,
  share sheet, iOS shortcut, upload API) normalises instead of rejecting (trim segments, drop empty
  ones), so nothing that works today starts failing (my call).
- Registry rows are never auto-pruned. "Delete" is offered on any folder with no documents beneath
  it, and removes the registry rows under it (tag rows with no documents are left to the existing
  orphan handling).
- All mutating routes are POST with the existing CSRF field, behind the logged-in session.

### Filing a document

- The document page keeps the tags field and adds a folder picker (an input with suggestions from
  the existing folder paths) that adds a tag. The recent-tags list on the scan screen and the
  token creation tag chooser show full paths.

### Tokens and allow-lists (decided: automatic inheritance for all tokens)

- Proposed default (my call): an allow-list entry for `Finance` also covers `Finance/…`. This is
  resolved when the viewer is built (expand each allowed tag to all existing tags under its prefix),
  so sub-tags created later are included without editing the token.
- This widens what existing tokens see only where an allowed tag already has slash-named children.
  The owner confirmed they use no slashes in tags today, so no existing token widens.
- Folder names from the registry are not exposed to MCP at all: `list_tags` keeps listing the
  `tags` table, and the registry is never visible to a restricted viewer. Prefix expansion does not
  reveal names outside the allowed prefix.

### Privacy

- The registry table is inside the encrypted database; no new plaintext metadata, no new network
  use, no new vendored scripts. Folder names are tag names, which are already encrypted today.

## Left to the builder

- Layout of the folder grid versus list and the mobile behaviour (follow `static/app.css` and the
  mobile layout design).
- Migration number and table details, the path-validation helper, the exact SQL for prefix rewrites
  and subtree counts, and the folder picker widget (a `<datalist>` is fine).
- Test plan, including the allow-list expansion and the visibility-of-counts cases.
- Where the code lives: a small module that owns the path rules, tree building and the prefix
  rewrite, so the web layer only maps outcomes to pages (the same shape as `find` and `devices`).

## Calls I made (check these)

0. Merge is refused while a token references a source tag; rename/move onto an existing path asks
   for confirmation; non-web tag writes normalise, the web UI rejects; malformed old tags can be
   renamed.

1. Direct membership only: a folder lists documents tagged exactly with its path, not those in
   subfolders; counts on folder tiles are subtree totals.
2. The root keeps the recent-documents list under the folders.
3. Delete is limited to empty folders.
4. Allow-lists inherit downwards for all tokens (owner confirmed).
5. Case-sensitive paths, as tags are today.

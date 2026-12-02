//! Who is looking at a document: a channel, a cap and an optional tag
//! allow-list. One place answers "may this viewer see this document, and at
//! which level", for lists, searches and single documents alike.

use anyhow::Result;
use rusqlite::Connection;

use super::access::{AccessFilter, Channel, Level, effective_level};
use super::documents::{Document, ListFilter, get_document_visible, list_tags, stored_tag_name};
use crate::folders::is_within;

/// The tag a transcription filter implies.
const HANDWRITTEN: &str = "handwritten";

/// A document as a viewer sees it.
pub struct Seen {
    pub doc: Document,
    /// The viewer's effective level: `Metadata` or `Full` (an `Off` document
    /// is hidden, never returned).
    pub level: Level,
}

#[derive(Clone, Debug)]
pub struct Viewer {
    channel: Channel,
    cap: Level,
    /// Sees every document at `Full`, whatever the switchboard says.
    unrestricted: bool,
    /// Tag ids; the document must carry any of them. `None` = no restriction.
    tag_allow: Option<Vec<i64>>,
}

impl Viewer {
    /// The signed-in owner on the web: the Web channel at full cap.
    pub fn web() -> Viewer {
        Viewer {
            channel: Channel::Web,
            cap: Level::Full,
            unrestricted: false,
            tag_allow: None,
        }
    }

    /// The owner acting on a document the system itself just stored (a scan's
    /// notes, say): no switchboard rule applies, so hiding the document from
    /// the web by default does not make it unreachable for its own creation.
    pub fn unrestricted() -> Viewer {
        Viewer {
            unrestricted: true,
            ..Viewer::web()
        }
    }

    /// An MCP caller: the MCP channel, capped by its token, limited to the
    /// tags its token allows.
    pub fn mcp(cap: Level, tag_allow: Option<Vec<i64>>) -> Viewer {
        Viewer {
            channel: Channel::Mcp,
            cap,
            unrestricted: false,
            tag_allow,
        }
    }

    pub fn cap(&self) -> Level {
        self.cap
    }

    /// The filter every list and search of this viewer starts from.
    pub fn filter(&self) -> ListFilter {
        ListFilter {
            access: (!self.unrestricted).then_some(AccessFilter {
                channel: self.channel,
                cap: self.cap,
            }),
            tag_allow: self.tag_allow.clone(),
            ..ListFilter::default()
        }
    }

    /// The document, if this viewer may see it at all. Missing and hidden are
    /// the same answer (`None`); callers turn it into their own "not found".
    pub fn document(&self, c: &Connection, id: &str) -> Result<Option<Seen>> {
        let Some(doc) = get_document_visible(c, id, &self.filter())? else {
            return Ok(None);
        };
        let level = if self.unrestricted {
            Level::Full
        } else {
            effective_level(c, id, self.channel, self.cap)?
        };
        Ok(Some(Seen { doc, level }))
    }

    /// Names of the tags the token lists, in allow-list order (`None` = no
    /// restriction). Unlike `allowed_tag_names` this has no descendants.
    pub fn explicit_tag_names(&self, c: &Connection) -> Result<Option<Vec<String>>> {
        let Some(ids) = &self.tag_allow else {
            return Ok(None);
        };
        let all = list_tags(c)?;
        Ok(Some(
            ids.iter()
                .filter_map(|id| all.iter().find(|(i, _)| i == id).map(|(_, n)| n.clone()))
                .collect(),
        ))
    }

    /// Names of the allowed tags: the listed ones in allow-list order, then
    /// every existing tag below them (`None` = no restriction).
    pub fn allowed_tag_names(&self, c: &Connection) -> Result<Option<Vec<String>>> {
        let Some(mut names) = self.explicit_tag_names(c)? else {
            return Ok(None);
        };
        let explicit = names.clone();
        // The read side's test on stored names (`tag_allowed_sql`): a raw
        // prefix match, so a legacy name only has descendants by its raw name.
        for (_, n) in list_tags(c)? {
            let below = explicit.iter().any(|a| is_within(&n, a));
            if below && !names.contains(&n) {
                names.push(n);
            }
        }
        Ok(Some(names))
    }

    /// `f` with this viewer's switchboard channel, cap and allow-list applied,
    /// or `None` when nothing can match: a viewer with an allow-list that
    /// filters on a tag outside it sees nothing, exactly as if the tag did not
    /// exist. A transcription filter implicitly filters on `handwritten`, so
    /// that tag must be allowed too (else it would leak tag membership).
    pub fn scoped(&self, c: &Connection, mut f: ListFilter) -> Result<Option<ListFilter>> {
        if let Some(allowed) = self.allowed_tag_names(c)? {
            let implied = f.needs_transcription.then_some(HANDWRITTEN);
            let wanted = f.tags_all.iter().map(String::as_str).chain(implied);
            if !wanted.into_iter().all(|t| allowed.iter().any(|a| a == t)) {
                return Ok(None);
            }
        }
        let base = self.filter();
        f.access = base.access;
        f.tag_allow = base.tag_allow;
        Ok(Some(f))
    }

    /// Drops tag names outside the allow-list from `docs` (no-op without one).
    pub fn redact_tags<'a>(
        &self,
        c: &Connection,
        docs: impl IntoIterator<Item = &'a mut Document>,
    ) -> Result<()> {
        if let Some(allowed) = self.allowed_tag_names(c)? {
            for d in docs {
                d.tags.retain(|t| allowed.contains(t));
            }
        }
        Ok(())
    }

    /// The name `raw` is stored as when this viewer writes it. Like
    /// [`stored_tag_name`] (an existing exact legacy name is reused), except
    /// that a viewer with an allow-list only reuses a name it can see: any
    /// other is normalised, so the outcome never depends on whether a tag
    /// outside its allow-list exists (it cannot probe hidden names).
    pub fn stored_name(&self, c: &Connection, raw: &str) -> Result<Option<String>> {
        let stored = stored_tag_name(c, raw)?;
        let Some(allowed) = self.allowed_tag_names(c)? else {
            return Ok(stored);
        };
        Ok(match stored {
            Some(s) if allowed.contains(&s) => Some(s),
            _ => crate::folders::normalize_path(raw),
        })
    }

    /// `tags` as this viewer's write stores them (see [`Self::stored_name`]),
    /// dropping names that are left empty. Unchanged without an allow-list.
    pub fn stored_names(&self, c: &Connection, tags: Vec<String>) -> Result<Vec<String>> {
        if self.tag_allow.is_none() {
            return Ok(tags);
        }
        let mut out = Vec::with_capacity(tags.len());
        for t in &tags {
            if let Some(s) = self.stored_name(c, t)? {
                out.push(s);
            }
        }
        Ok(out)
    }

    /// Whether this viewer may attach `name` to a document: the name it is
    /// stored as (see [`Self::stored_name`]) equals a listed tag or lies
    /// below one, whether or not the tag exists yet. That is the same test
    /// the read side applies to stored names, so what a viewer may write is
    /// what it can then see. Always true without an allow-list.
    pub fn allows(&self, c: &Connection, name: &str) -> Result<bool> {
        let Some(explicit) = self.explicit_tag_names(c)? else {
            return Ok(true);
        };
        let Some(name) = self.stored_name(c, name)? else {
            return Ok(false);
        };
        Ok(explicit.iter().any(|a| is_within(&name, a)))
    }

    /// For an upload by a viewer with an allow-list: `tags` as it stores them
    /// (see [`Self::stored_names`]), with the first listed tag added when none
    /// of them is allowed. Fails when the token lists no existing tag.
    pub fn tags_for_upload(&self, c: &Connection, tags: Vec<String>) -> Result<Vec<String>> {
        let Some(explicit) = self.explicit_tag_names(c)? else {
            return Ok(tags);
        };
        let mut tags = self.stored_names(c, tags)?;
        for t in &tags {
            if self.allows(c, t)? {
                return Ok(tags);
            }
        }
        let first = explicit
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("token has no usable tag"))?;
        tags.push(first);
        Ok(tags)
    }
}

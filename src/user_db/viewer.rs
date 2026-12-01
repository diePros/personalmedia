//! Who is looking at a document: a channel, a cap and an optional tag
//! allow-list. One place answers "may this viewer see this document, and at
//! which level", for lists, searches and single documents alike.

use anyhow::Result;
use rusqlite::Connection;

use super::access::{AccessFilter, Channel, Level, effective_level};
use super::documents::{Document, ListFilter, get_document_visible, list_tags};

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

    /// Names of the allowed tags in allow-list order (`None` = no restriction).
    pub fn allowed_tag_names(&self, c: &Connection) -> Result<Option<Vec<String>>> {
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
}

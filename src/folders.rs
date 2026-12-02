//! Folder paths for tags: `/`-separated segments, e.g. `Finance/Taxes/2026`.
//! A tag with slashes is a path; its parents are the folders above it.

pub const MAX_PATH_CHARS: usize = 200;
pub const MAX_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    Empty,
    EmptySegment,
    TooLong,
    TooDeep,
}

impl PathError {
    pub fn message(&self) -> &'static str {
        match self {
            PathError::Empty => "folder path is empty",
            PathError::EmptySegment => "folder path has an empty segment",
            PathError::TooLong => "folder path is too long",
            PathError::TooDeep => "folder path is nested too deeply",
        }
    }
}

/// Trim each segment and reject empty ones (leading, trailing or doubled `/`).
pub fn validate_path(raw: &str) -> Result<String, PathError> {
    let segs: Vec<&str> = raw.split('/').map(str::trim).collect();
    if segs.iter().all(|s| s.is_empty()) {
        return Err(PathError::Empty);
    }
    if segs.iter().any(|s| s.is_empty()) {
        return Err(PathError::EmptySegment);
    }
    let path = segs.join("/");
    if path.chars().count() > MAX_PATH_CHARS {
        return Err(PathError::TooLong);
    }
    if segs.len() > MAX_DEPTH {
        return Err(PathError::TooDeep);
    }
    Ok(path)
}

/// Trim each segment and drop empty ones; `None` when nothing is left. No caps.
pub fn normalize_path(raw: &str) -> Option<String> {
    let segs: Vec<&str> = raw
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        None
    } else {
        Some(segs.join("/"))
    }
}

/// The folder above `path`, if it is nested.
pub fn parent(path: &str) -> Option<&str> {
    path.rfind('/').map(|i| &path[..i])
}

/// `path` is `ancestor` itself or lies below it (segment-aware).
pub fn is_within(path: &str, ancestor: &str) -> bool {
    path == ancestor
        || path
            .strip_prefix(ancestor)
            .is_some_and(|r| r.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_trims_segments() {
        assert_eq!(validate_path(" A / B ").unwrap(), "A/B");
    }

    #[test]
    fn validate_rejects_empty_segment() {
        assert_eq!(validate_path("A//B"), Err(PathError::EmptySegment));
        assert_eq!(validate_path("/A"), Err(PathError::EmptySegment));
        assert_eq!(validate_path("A/"), Err(PathError::EmptySegment));
        assert_eq!(validate_path("  "), Err(PathError::Empty));
    }

    #[test]
    fn validate_caps() {
        let long = "x".repeat(201);
        assert_eq!(validate_path(&long), Err(PathError::TooLong));
        let deep = vec!["a"; 9].join("/");
        assert_eq!(validate_path(&deep), Err(PathError::TooDeep));
        assert!(validate_path(&vec!["a"; 8].join("/")).is_ok());
    }

    #[test]
    fn normalize_drops_empty_segments() {
        assert_eq!(normalize_path("A//B/").as_deref(), Some("A/B"));
        assert_eq!(normalize_path("/"), None);
        assert_eq!(normalize_path("plain").as_deref(), Some("plain"));
    }

    #[test]
    fn is_within_is_segment_aware() {
        assert!(!is_within("AB", "A"));
        assert!(is_within("A/B", "A"));
        assert!(is_within("A", "A"));
    }

    #[test]
    fn parent_of() {
        assert_eq!(parent("A/B"), Some("A"));
        assert_eq!(parent("A/B/C"), Some("A/B"));
        assert_eq!(parent("A"), None);
    }
}

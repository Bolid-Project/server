//! Turning a client's `Slug` header into a safe resource name.

use crate::path::{ACL_SUFFIX, META_SUFFIX};

const MAX_LEN: usize = 128;

/// Sanitises a `Slug` header value into a path segment, or `None` if nothing
/// usable is left. Only RFC 3986 unreserved characters are kept; runs of other
/// characters become a single `-`. Names that would make the resource look
/// like an auxiliary resource get a `-` appended.
pub fn sanitize(slug: &str) -> Option<String> {
    let mut out = String::with_capacity(slug.len().min(MAX_LEN));
    let mut last_dash = false;
    for c in slug.trim().chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') {
            out.push(c);
            last_dash = c == '-';
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= MAX_LEN {
            break;
        }
    }
    let out = out.trim_matches('-').trim_end_matches('/');
    if out.is_empty() || out.chars().all(|c| c == '.') {
        return None;
    }
    let mut out = out.to_owned();
    if out.ends_with(ACL_SUFFIX) || out.ends_with(META_SUFFIX) {
        out.push('-');
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::sanitize;

    #[test]
    fn keeps_safe_names() {
        assert_eq!(sanitize("foobar").as_deref(), Some("foobar"));
        assert_eq!(sanitize("note.ttl").as_deref(), Some("note.ttl"));
    }

    #[test]
    fn replaces_unsafe_characters() {
        assert_eq!(
            sanitize("hello world/../x").as_deref(),
            Some("hello-world-..-x")
        );
        assert_eq!(sanitize("  café  ").as_deref(), Some("caf"));
    }

    #[test]
    fn rejects_empty_and_dot_names() {
        assert_eq!(sanitize(""), None);
        assert_eq!(sanitize("///"), None);
        assert_eq!(sanitize(".."), None);
    }

    #[test]
    fn avoids_auxiliary_suffixes() {
        assert_eq!(sanitize("x.acl").as_deref(), Some("x.acl-"));
        assert_eq!(sanitize(".meta").as_deref(), Some(".meta-"));
    }
}

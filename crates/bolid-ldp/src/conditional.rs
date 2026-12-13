//! Conditional requests (RFC 9110 §13): `If-Match` and `If-None-Match`.
//!
//! Solid Protocol: servers MUST support conditional requests for writes, so
//! clients can avoid lost updates.

use http::{HeaderMap, Method, header};

/// What to do after evaluating preconditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precondition {
    /// Carry on with the request.
    Proceed,
    /// Answer `304 Not Modified` (GET/HEAD only).
    NotModified,
    /// Answer `412 Precondition Failed`.
    Failed,
}

/// Evaluates preconditions against the target's current entity tag, or
/// `None` if the target does not exist.
pub fn evaluate(method: &Method, headers: &HeaderMap, current: Option<&str>) -> Precondition {
    let current = current.map(|tag| [tag]);
    evaluate_any(method, headers, current.as_ref().map(|t| &t[..]))
}

/// Like [`evaluate`], for a target with several current representations
/// (one per negotiated format): a tag matches if it names any of them. An
/// existing target may have no tags, in which case only `*` matches it.
pub fn evaluate_any<T: AsRef<str>>(
    method: &Method,
    headers: &HeaderMap,
    current: Option<&[T]>,
) -> Precondition {
    if let Some(if_match) = header_str(headers, header::IF_MATCH) {
        let ok = match current {
            None => false,
            Some(tags) => {
                if_match.trim() == "*"
                    || tags
                        .iter()
                        .any(|t| list_contains(&if_match, t.as_ref(), true))
            }
        };
        if !ok {
            return Precondition::Failed;
        }
    }
    if let Some(if_none_match) = header_str(headers, header::IF_NONE_MATCH) {
        let matched = match current {
            None => false,
            Some(tags) => {
                if_none_match.trim() == "*"
                    || tags
                        .iter()
                        .any(|t| list_contains(&if_none_match, t.as_ref(), false))
            }
        };
        if matched {
            return if *method == Method::GET || *method == Method::HEAD {
                Precondition::NotModified
            } else {
                Precondition::Failed
            };
        }
    }
    Precondition::Proceed
}

fn header_str(headers: &HeaderMap, name: header::HeaderName) -> Option<String> {
    let values: Vec<&str> = headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    (!values.is_empty()).then(|| values.join(","))
}

/// Does a comma-separated entity-tag list contain `etag`?
/// Strong comparison ignores weak tags; weak comparison ignores the `W/` prefix.
fn list_contains(list: &str, etag: &str, strong: bool) -> bool {
    let current_weak = etag.starts_with("W/");
    let current = etag.trim_start_matches("W/");
    list.split(',').map(str::trim).any(|candidate| {
        let weak = candidate.starts_with("W/");
        if strong && (weak || current_weak) {
            return false;
        }
        candidate.trim_start_matches("W/") == current
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn headers(name: header::HeaderName, value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(name, HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn no_preconditions_proceed() {
        assert_eq!(
            evaluate(&Method::PUT, &HeaderMap::new(), None),
            Precondition::Proceed
        );
    }

    #[test]
    fn if_none_match_star_blocks_overwrite() {
        let h = headers(header::IF_NONE_MATCH, "*");
        assert_eq!(
            evaluate(&Method::PUT, &h, Some("\"a\"")),
            Precondition::Failed
        );
        assert_eq!(evaluate(&Method::PUT, &h, None), Precondition::Proceed);
    }

    #[test]
    fn if_none_match_on_get_is_not_modified() {
        let h = headers(header::IF_NONE_MATCH, "\"x\", \"a\"");
        assert_eq!(
            evaluate(&Method::GET, &h, Some("\"a\"")),
            Precondition::NotModified
        );
        assert_eq!(
            evaluate(&Method::GET, &h, Some("\"b\"")),
            Precondition::Proceed
        );
    }

    #[test]
    fn if_match_requires_strong_match() {
        let h = headers(header::IF_MATCH, "\"a\"");
        assert_eq!(
            evaluate(&Method::PUT, &h, Some("\"a\"")),
            Precondition::Proceed
        );
        assert_eq!(
            evaluate(&Method::PUT, &h, Some("\"b\"")),
            Precondition::Failed
        );
        assert_eq!(evaluate(&Method::PUT, &h, None), Precondition::Failed);
        let weak = headers(header::IF_MATCH, "W/\"a\"");
        assert_eq!(
            evaluate(&Method::PUT, &weak, Some("\"a\"")),
            Precondition::Failed
        );
    }

    #[test]
    fn if_match_star_needs_existing_resource() {
        let h = headers(header::IF_MATCH, "*");
        assert_eq!(
            evaluate(&Method::DELETE, &h, Some("\"a\"")),
            Precondition::Proceed
        );
        assert_eq!(evaluate(&Method::DELETE, &h, None), Precondition::Failed);
    }

    #[test]
    fn any_representation_tag_matches() {
        let tags = ["\"a\"".to_owned(), "\"a-jsonld\"".to_owned()];
        let h = headers(header::IF_MATCH, "\"a-jsonld\"");
        assert_eq!(
            evaluate_any(&Method::PUT, &h, Some(&tags[..])),
            Precondition::Proceed
        );
        let h = headers(header::IF_MATCH, "\"b\"");
        assert_eq!(
            evaluate_any(&Method::PUT, &h, Some(&tags[..])),
            Precondition::Failed
        );
        let none: [String; 0] = [];
        let star = headers(header::IF_MATCH, "*");
        assert_eq!(
            evaluate_any(&Method::POST, &star, Some(&none[..])),
            Precondition::Proceed
        );
        assert_eq!(
            evaluate_any(&Method::POST, &h, Some(&none[..])),
            Precondition::Failed
        );
    }
}

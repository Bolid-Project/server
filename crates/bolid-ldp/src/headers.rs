//! Response headers required by the Solid Protocol and LDP.

use bolid_vocab::{ldp, pim};

use crate::{AuxiliaryKind, ResourcePath};

/// `Link` header values for a resource: its LDP types (`rel="type"`) and its
/// ACL (`rel="acl"`).
pub fn links(base_url: &str, path: &ResourcePath) -> Vec<String> {
    let mut out = vec![format!("<{}>; rel=\"type\"", ldp::RESOURCE.as_str())];
    if path.is_container() {
        out.push(format!("<{}>; rel=\"type\"", ldp::CONTAINER.as_str()));
        out.push(format!("<{}>; rel=\"type\"", ldp::BASIC_CONTAINER.as_str()));
    }
    if path.is_root() {
        out.push(format!("<{}>; rel=\"type\"", pim::STORAGE.as_str()));
    }
    if let Some(acl) = path.auxiliary(AuxiliaryKind::Acl) {
        out.push(format!("<{}>; rel=\"acl\"", acl.to_iri(base_url)));
    }
    out
}

/// Methods allowed on a resource, for the `Allow` header.
pub fn allow(path: &ResourcePath) -> &'static str {
    if path.is_root() {
        "GET, HEAD, OPTIONS, POST, PUT"
    } else if path.is_container() {
        "GET, HEAD, OPTIONS, POST, PUT, DELETE"
    } else {
        "GET, HEAD, OPTIONS, PATCH, PUT, DELETE"
    }
}

/// Media types accepted in PUT bodies, for the `Accept-Put` header. Any
/// type is stored; RDF types are also checked for syntax.
pub const ACCEPT_PUT: &str = "*/*";

/// Media types accepted in POST bodies, for the `Accept-Post` header.
pub const ACCEPT_POST: &str = "*/*";

/// Parses `Link` request headers and reports whether one declares
/// `rel="type"` with the given target IRI.
pub fn link_declares_type(values: &[&str], target: &str) -> bool {
    values.iter().flat_map(|v| v.split(',')).any(|link| {
        let mut parts = link.split(';').map(str::trim);
        let Some(uri) = parts.next() else {
            return false;
        };
        let uri = uri.trim_start_matches('<').trim_end_matches('>');
        uri == target
            && parts.any(|p| {
                p.split_once('=').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("rel")
                        && v.trim()
                            .trim_matches('"')
                            .split_whitespace()
                            .any(|r| r == "type")
                })
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_links_include_types_and_acl() {
        let links = links("http://x/", &ResourcePath::parse("/a/").unwrap());
        assert!(links.iter().any(|l| l.contains("ldp#BasicContainer")));
        assert!(links.contains(&"<http://x/a/.acl>; rel=\"acl\"".to_owned()));
    }

    #[test]
    fn acl_resource_has_no_acl_link() {
        let links = links("http://x/", &ResourcePath::parse("/a/.acl").unwrap());
        assert!(!links.iter().any(|l| l.contains("rel=\"acl\"")));
    }

    #[test]
    fn detects_basic_container_link() {
        let t = ldp::BASIC_CONTAINER.as_str();
        assert!(link_declares_type(&[&format!("<{t}>; rel=\"type\"")], t));
        assert!(link_declares_type(
            &[&format!("<http://a>; rel=\"x\", <{t}>; rel=type")],
            t
        ));
        assert!(!link_declares_type(
            &[&format!("<{t}>; rel=\"describedby\"")],
            t
        ));
    }
}

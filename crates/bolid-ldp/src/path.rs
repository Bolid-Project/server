//! Resource paths with Solid's slash semantics.
//!
//! Solid Protocol §3.1: a path ending in `/` is a container, anything else is
//! a non-container resource, and `/foo` and `/foo/` cannot both exist.

use std::fmt;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

/// Characters left unencoded in a path segment: RFC 3986 unreserved characters
/// plus the sub-delimiters and `:`/`@` allowed in `pchar`.
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'!')
    .remove(b'$')
    .remove(b'&')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')')
    .remove(b'*')
    .remove(b'+')
    .remove(b',')
    .remove(b';')
    .remove(b'=')
    .remove(b':')
    .remove(b'@');

/// Suffix that identifies an ACL auxiliary resource (WAC §4.2 recommends it).
pub const ACL_SUFFIX: &str = ".acl";
/// Suffix that identifies a description resource (`describedby`).
pub const META_SUFFIX: &str = ".meta";
/// Name suffix of shape tree manager resources (Shape Trees §3.1).
pub const SHAPETREE_SUFFIX: &str = ".shapetree";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PathError {
    #[error("path must start with '/'")]
    NotAbsolute,
    #[error("empty path segment")]
    EmptySegment,
    #[error("dot segments are not allowed")]
    DotSegment,
    #[error("path segment is not valid UTF-8")]
    InvalidUtf8,
    #[error("encoded '/' or NUL is not allowed in a segment")]
    ForbiddenCharacter,
}

/// The kinds of auxiliary resource a server links to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuxiliaryKind {
    Acl,
    Description,
    /// A shape tree manager.
    ShapeTree,
}

impl AuxiliaryKind {
    /// The name suffix of auxiliary resources of this kind.
    pub fn suffix(self) -> &'static str {
        match self {
            Self::Acl => ACL_SUFFIX,
            Self::Description => META_SUFFIX,
            Self::ShapeTree => SHAPETREE_SUFFIX,
        }
    }

    pub const ALL: [Self; 3] = [Self::Acl, Self::Description, Self::ShapeTree];
}

/// A decoded resource path. Segments never contain `/`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ResourcePath {
    segments: Vec<String>,
    container: bool,
}

impl ResourcePath {
    /// The storage root, `/`.
    pub fn root() -> Self {
        Self {
            segments: Vec::new(),
            container: true,
        }
    }

    /// Parses the path component of a request URI (still percent-encoded).
    pub fn parse(path: &str) -> Result<Self, PathError> {
        let rest = path.strip_prefix('/').ok_or(PathError::NotAbsolute)?;
        if rest.is_empty() {
            return Ok(Self::root());
        }
        let container = rest.ends_with('/');
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let mut segments = Vec::new();
        for raw in rest.split('/') {
            let decoded = percent_decode_str(raw)
                .decode_utf8()
                .map_err(|_| PathError::InvalidUtf8)?;
            match decoded.as_ref() {
                "" => return Err(PathError::EmptySegment),
                "." | ".." => return Err(PathError::DotSegment),
                s if s.contains(['/', '\0']) => return Err(PathError::ForbiddenCharacter),
                _ => segments.push(decoded.into_owned()),
            }
        }
        Ok(Self {
            segments,
            container,
        })
    }

    pub fn is_root(&self) -> bool {
        self.segments.is_empty()
    }

    pub fn is_container(&self) -> bool {
        self.container
    }

    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// Last segment, without trailing slash. `None` for the root.
    pub fn name(&self) -> Option<&str> {
        self.segments.last().map(String::as_str)
    }

    /// The container this resource is a member of. `None` for the root.
    pub fn parent(&self) -> Option<Self> {
        let (_, init) = self.segments.split_last()?;
        Some(Self {
            segments: init.to_vec(),
            container: true,
        })
    }

    /// Every container from the root down to (excluding) this resource.
    pub fn ancestors(&self) -> Vec<Self> {
        let mut out = Vec::with_capacity(self.segments.len());
        for i in 0..self.segments.len() {
            out.push(Self {
                segments: self.segments[..i].to_vec(),
                container: true,
            });
        }
        out
    }

    /// A child of this container.
    ///
    /// # Panics
    /// If `self` is not a container or `name` is not a valid segment.
    pub fn child(&self, name: &str, container: bool) -> Self {
        assert!(self.container, "only containers have children");
        assert!(
            !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0']),
            "invalid segment {name:?}"
        );
        let mut segments = self.segments.clone();
        segments.push(name.to_owned());
        Self {
            segments,
            container,
        }
    }

    /// The same name with the other slash semantics (`/foo` ↔ `/foo/`).
    /// `None` for the root.
    pub fn with_other_kind(&self) -> Option<Self> {
        (!self.is_root()).then(|| Self {
            segments: self.segments.clone(),
            container: !self.container,
        })
    }

    /// The auxiliary kind, if this path names an auxiliary resource.
    pub fn auxiliary_kind(&self) -> Option<AuxiliaryKind> {
        if self.container {
            return None;
        }
        let name = self.name()?;
        AuxiliaryKind::ALL
            .into_iter()
            .find(|kind| name.ends_with(kind.suffix()))
    }

    /// The auxiliary resource of `kind` for this resource.
    /// `None` when this is itself an auxiliary resource.
    pub fn auxiliary(&self, kind: AuxiliaryKind) -> Option<Self> {
        if self.auxiliary_kind().is_some() {
            return None;
        }
        let suffix = kind.suffix();
        Some(if self.container {
            self.child(suffix, false)
        } else {
            let mut segments = self.segments.clone();
            if let Some(last) = segments.last_mut() {
                last.push_str(suffix);
            }
            Self {
                segments,
                container: false,
            }
        })
    }

    /// The resource an auxiliary resource belongs to.
    pub fn subject_of_auxiliary(&self) -> Option<Self> {
        let suffix = self.auxiliary_kind()?.suffix();
        let name = self.name()?;
        if name == suffix {
            return self.parent();
        }
        let mut segments = self.segments.clone();
        if let Some(last) = segments.last_mut() {
            last.truncate(last.len() - suffix.len());
        }
        Some(Self {
            segments,
            container: false,
        })
    }

    /// Percent-encoded path, starting with `/`.
    pub fn to_url_path(&self) -> String {
        let mut out = String::from("/");
        for (i, segment) in self.segments.iter().enumerate() {
            if i > 0 {
                out.push('/');
            }
            out.extend(utf8_percent_encode(segment, SEGMENT));
        }
        if self.container && !self.is_root() {
            out.push('/');
        }
        out
    }

    /// Absolute IRI under `base_url` (which must end with `/`).
    pub fn to_iri(&self, base_url: &str) -> String {
        let base = base_url.strip_suffix('/').unwrap_or(base_url);
        format!("{base}{}", self.to_url_path())
    }
}

impl fmt::Display for ResourcePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_url_path())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> ResourcePath {
        ResourcePath::parse(s).unwrap()
    }

    #[test]
    fn parses_slash_semantics() {
        assert!(p("/").is_root());
        assert!(p("/a/b/").is_container());
        assert!(!p("/a/b").is_container());
        assert_eq!(p("/a/b").segments(), ["a", "b"]);
    }

    #[test]
    fn decodes_and_reencodes() {
        let path = p("/caf%C3%A9/hello%20world.txt");
        assert_eq!(path.segments(), ["café", "hello world.txt"]);
        assert_eq!(path.to_url_path(), "/caf%C3%A9/hello%20world.txt");
    }

    #[test]
    fn rejects_unsafe_paths() {
        assert_eq!(ResourcePath::parse("a"), Err(PathError::NotAbsolute));
        assert_eq!(ResourcePath::parse("/a//b"), Err(PathError::EmptySegment));
        assert_eq!(ResourcePath::parse("/a/../b"), Err(PathError::DotSegment));
        assert_eq!(
            ResourcePath::parse("/a/%2e%2e/b"),
            Err(PathError::DotSegment)
        );
        assert_eq!(
            ResourcePath::parse("/a%2Fb"),
            Err(PathError::ForbiddenCharacter)
        );
        assert_eq!(
            ResourcePath::parse("/a%00"),
            Err(PathError::ForbiddenCharacter)
        );
    }

    #[test]
    fn parent_and_ancestors() {
        assert_eq!(p("/a/b/c").parent(), Some(p("/a/b/")));
        assert_eq!(p("/a/").parent(), Some(p("/")));
        assert_eq!(p("/").parent(), None);
        assert_eq!(p("/a/b/c").ancestors(), vec![p("/"), p("/a/"), p("/a/b/")]);
    }

    #[test]
    fn acl_paths_round_trip() {
        assert_eq!(p("/a/").auxiliary(AuxiliaryKind::Acl), Some(p("/a/.acl")));
        assert_eq!(
            p("/a/x.ttl").auxiliary(AuxiliaryKind::Acl),
            Some(p("/a/x.ttl.acl"))
        );
        assert_eq!(p("/").auxiliary(AuxiliaryKind::Acl), Some(p("/.acl")));
        assert_eq!(p("/a/.acl").subject_of_auxiliary(), Some(p("/a/")));
        assert_eq!(
            p("/a/x.ttl.acl").subject_of_auxiliary(),
            Some(p("/a/x.ttl"))
        );
        assert_eq!(p("/a/x.acl").auxiliary(AuxiliaryKind::Acl), None);
    }

    #[test]
    fn iri_joins_base() {
        assert_eq!(
            p("/a/b/").to_iri("https://pod.example/"),
            "https://pod.example/a/b/"
        );
    }
}

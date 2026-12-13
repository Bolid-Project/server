//! Solid PATCH: N3 Patch (Solid Protocol §5.3.1) and SPARQL 1.1 Update,
//! applied to the RDF dataset of a target document.
//!
//! Errors map onto the status codes the Solid Protocol asks for: a body that
//! does not parse is a 400, an N3 Patch that breaks the document constraints
//! is a 422, and a patch that does not fit the target's current state is a
//! 409.

mod n3;
mod sparql;

use oxrdf::Dataset;

pub use n3::N3Patch;

/// Media type of N3 Patch documents.
pub const N3_PATCH: &str = "text/n3";
/// Media type of SPARQL Update requests.
pub const SPARQL_UPDATE: &str = "application/sparql-update";
/// Value of the `Accept-Patch` header.
pub const ACCEPT_PATCH: &str = "text/n3, application/sparql-update";

/// A parsed patch.
#[derive(Debug, Clone)]
pub enum Patch {
    N3(N3Patch),
    Sparql(spargebra::Update),
}

/// Why a patch could not be parsed or applied.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PatchError {
    /// The body's media type is not a patch format (415).
    #[error("unsupported patch media type {0}; use text/n3 or application/sparql-update")]
    UnsupportedMediaType(String),
    /// The body does not parse (400).
    #[error("invalid patch: {0}")]
    Syntax(String),
    /// The patch parses but breaks the patch document rules, or asks for an
    /// operation the server does not perform on a single document (422).
    #[error("unprocessable patch: {0}")]
    Unprocessable(String),
    /// The patch does not apply to the target's current state (409).
    #[error("patch does not apply: {0}")]
    Conflict(String),
}

impl Patch {
    /// Parses a PATCH body. `base_iri` is the target resource's IRI.
    pub fn parse(content_type: &str, body: &[u8], base_iri: &str) -> Result<Self, PatchError> {
        let essence = content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        match essence.as_str() {
            N3_PATCH => N3Patch::parse(body, base_iri).map(Patch::N3),
            SPARQL_UPDATE => sparql::parse(body, base_iri).map(Patch::Sparql),
            _ => Err(PatchError::UnsupportedMediaType(essence)),
        }
    }

    /// Applies the patch to `dataset` in place. On error the dataset may be
    /// partly modified, so callers apply patches to a copy.
    pub fn apply(&self, dataset: &mut Dataset) -> Result<(), PatchError> {
        match self {
            Patch::N3(p) => p.apply(dataset),
            Patch::Sparql(u) => sparql::apply(u, dataset),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_types_select_the_language() {
        let base = "http://pod.example/doc";
        assert!(matches!(
            Patch::parse("text/n3; charset=utf-8", b"", base),
            Err(PatchError::Unprocessable(_))
        ));
        assert!(matches!(
            Patch::parse("Application/SPARQL-Update", b"INSERT DATA {}", base),
            Ok(Patch::Sparql(_))
        ));
        assert_eq!(
            Patch::parse("text/turtle", b"", base).unwrap_err(),
            PatchError::UnsupportedMediaType("text/turtle".into())
        );
    }
}

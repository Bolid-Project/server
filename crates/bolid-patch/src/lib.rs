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
use spargebra::GraphUpdateOperation;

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

/// What a patch does, for authorization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Effects {
    /// It reads the target: N3 conditions or deletions, a SPARQL `WHERE`.
    pub reads: bool,
    /// It adds triples.
    pub inserts: bool,
    /// It removes triples.
    pub deletes: bool,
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

    /// What the patch does to the target, which decides the access modes
    /// it needs (Solid Protocol §5.3.1): inserting is an Append, reading
    /// (conditions or a `WHERE` clause) is a Read, and deleting is a Read
    /// and a Write.
    pub fn effects(&self) -> Effects {
        match self {
            Patch::N3(p) => Effects {
                reads: p.reads(),
                inserts: p.inserts(),
                deletes: p.deletes(),
            },
            Patch::Sparql(u) => u.operations.iter().fold(Effects::default(), |e, op| {
                let op = match op {
                    GraphUpdateOperation::InsertData { data } => Effects {
                        inserts: !data.is_empty(),
                        ..Effects::default()
                    },
                    GraphUpdateOperation::DeleteData { data } => Effects {
                        reads: !data.is_empty(),
                        deletes: !data.is_empty(),
                        ..Effects::default()
                    },
                    GraphUpdateOperation::DeleteInsert { delete, insert, .. } => Effects {
                        reads: true,
                        inserts: !insert.is_empty(),
                        deletes: !delete.is_empty(),
                    },
                    // Refused when applied; treat as a full rewrite.
                    _ => Effects {
                        reads: true,
                        inserts: true,
                        deletes: true,
                    },
                };
                Effects {
                    reads: e.reads || op.reads,
                    inserts: e.inserts || op.inserts,
                    deletes: e.deletes || op.deletes,
                }
            }),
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

    fn effects(content_type: &str, body: &str) -> (bool, bool, bool) {
        let e = Patch::parse(content_type, body.as_bytes(), "http://pod.example/doc")
            .unwrap()
            .effects();
        (e.reads, e.inserts, e.deletes)
    }

    #[test]
    fn effects_decide_the_access_modes() {
        let n3 = "@prefix solid: <http://www.w3.org/ns/solid/terms#>.\n";
        assert_eq!(
            effects(
                N3_PATCH,
                &format!("{n3}_:p a solid:InsertDeletePatch; solid:inserts {{ <a> <b> <c> }}.")
            ),
            (false, true, false)
        );
        assert_eq!(
            effects(
                N3_PATCH,
                &format!("{n3}_:p a solid:InsertDeletePatch; solid:deletes {{ <a> <b> <c> }}.")
            ),
            (true, false, true)
        );
        assert_eq!(
            effects(SPARQL_UPDATE, "INSERT DATA { <a> <b> <c> }"),
            (false, true, false)
        );
        assert_eq!(
            effects(SPARQL_UPDATE, "DELETE DATA { <a> <b> <c> }"),
            (true, false, true)
        );
        assert_eq!(
            effects(SPARQL_UPDATE, "INSERT { ?s <b> <d> } WHERE { ?s <b> <c> }"),
            (true, true, false)
        );
        assert_eq!(effects(SPARQL_UPDATE, "CLEAR DEFAULT"), (true, true, true));
    }
}

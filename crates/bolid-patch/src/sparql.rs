//! SPARQL 1.1 Update against a single document's dataset.

use oxrdf::{Dataset, GraphName, Quad, Term};
use spareval::{DeleteInsertQuad, QueryEvaluator};
use spargebra::{GraphUpdateOperation, SparqlParser, Update};

use crate::PatchError;

pub(crate) fn parse(body: &[u8], base_iri: &str) -> Result<Update, PatchError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| PatchError::Syntax("SPARQL Update must be UTF-8".into()))?;
    SparqlParser::new()
        .with_base_iri(base_iri)
        .map_err(|e| PatchError::Syntax(e.to_string()))?
        .parse_update(text)
        .map_err(|e| PatchError::Syntax(e.to_string()))
}

/// Applies each operation in order. Graph management operations (LOAD,
/// CLEAR, CREATE, DROP) are refused: a document is not a graph store, and
/// LOAD would make the server fetch arbitrary URLs.
pub(crate) fn apply(update: &Update, dataset: &mut Dataset) -> Result<(), PatchError> {
    let evaluator = QueryEvaluator::new();
    for operation in &update.operations {
        match operation {
            GraphUpdateOperation::InsertData { data } => {
                for quad in data {
                    dataset.insert(&Quad::new(
                        quad.subject.clone(),
                        quad.predicate.clone(),
                        quad.object.clone(),
                        graph_name(&quad.graph_name),
                    ));
                }
            }
            GraphUpdateOperation::DeleteData { data } => {
                for quad in data {
                    dataset.remove(&Quad::new(
                        quad.subject.clone(),
                        quad.predicate.clone(),
                        Term::from(quad.object.clone()),
                        graph_name(&quad.graph_name),
                    ));
                }
            }
            GraphUpdateOperation::DeleteInsert {
                delete,
                insert,
                using,
                pattern,
            } => {
                let changes = evaluator
                    .prepare_delete_insert(
                        delete.clone(),
                        insert.clone(),
                        update.base_iri.clone(),
                        using.clone(),
                        pattern,
                    )
                    .execute(&*dataset)
                    .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                    .map_err(|e| PatchError::Unprocessable(e.to_string()))?;
                // Deletions happen before insertions (SPARQL 1.1 Update §3.1.3).
                for change in &changes {
                    if let DeleteInsertQuad::Delete(q) = change {
                        dataset.remove(q);
                    }
                }
                for change in &changes {
                    if let DeleteInsertQuad::Insert(q) = change {
                        dataset.insert(q);
                    }
                }
            }
            other => {
                return Err(PatchError::Unprocessable(format!(
                    "unsupported SPARQL Update operation: {other}"
                )));
            }
        }
    }
    Ok(())
}

fn graph_name(g: &spargebra::term::GraphName) -> GraphName {
    match g {
        spargebra::term::GraphName::NamedNode(n) => GraphName::NamedNode(n.clone()),
        spargebra::term::GraphName::DefaultGraph => GraphName::DefaultGraph,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Patch;
    use oxrdf::{Literal, NamedNode};

    const BASE: &str = "http://pod.example/doc";

    fn apply_to(dataset: &mut Dataset, update: &str) -> Result<(), PatchError> {
        Patch::parse("application/sparql-update", update.as_bytes(), BASE)?.apply(dataset)
    }

    fn quad(s: &str, p: &str, o: &str) -> Quad {
        Quad::new(
            NamedNode::new(format!("{BASE}#{s}")).unwrap(),
            NamedNode::new(format!("{BASE}#{p}")).unwrap(),
            Literal::new_simple_literal(o),
            GraphName::DefaultGraph,
        )
    }

    #[test]
    fn insert_and_delete_data() {
        let mut d = Dataset::new();
        apply_to(
            &mut d,
            r#"INSERT DATA { <#a> <#name> "A" . <#b> <#name> "B" }"#,
        )
        .unwrap();
        assert!(d.contains(&quad("a", "name", "A")));
        apply_to(&mut d, r#"DELETE DATA { <#a> <#name> "A" }"#).unwrap();
        assert!(!d.contains(&quad("a", "name", "A")));
        assert_eq!(d.len(), 1);
    }

    #[test]
    fn delete_insert_where() {
        let mut d = Dataset::new();
        d.insert(&quad("a", "name", "old"));
        apply_to(
            &mut d,
            r#"DELETE { ?s <#name> ?o } INSERT { ?s <#name> "new" } WHERE { ?s <#name> ?o }"#,
        )
        .unwrap();
        assert!(d.contains(&quad("a", "name", "new")));
        assert!(!d.contains(&quad("a", "name", "old")));
    }

    #[test]
    fn operations_run_in_sequence() {
        let mut d = Dataset::new();
        apply_to(
            &mut d,
            r#"INSERT DATA { <#a> <#n> "1" } ; DELETE { ?s <#n> "1" } INSERT { ?s <#n> "2" } WHERE { ?s <#n> "1" }"#,
        )
        .unwrap();
        assert_eq!(d.iter().collect::<Vec<_>>(), [quad("a", "n", "2").as_ref()]);
    }

    #[test]
    fn graph_management_is_refused() {
        let mut d = Dataset::new();
        for op in [
            "LOAD <http://example.org/x>",
            "CLEAR DEFAULT",
            "DROP ALL",
            "CREATE GRAPH <http://example.org/g>",
        ] {
            assert!(
                matches!(apply_to(&mut d, op), Err(PatchError::Unprocessable(_))),
                "{op}"
            );
        }
    }

    #[test]
    fn syntax_errors_are_reported() {
        assert!(matches!(
            Patch::parse("application/sparql-update", b"INSERT NOPE", BASE),
            Err(PatchError::Syntax(_))
        ));
        assert!(matches!(
            Patch::parse("application/sparql-update", &[0xff, 0xfe], BASE),
            Err(PatchError::Syntax(_))
        ));
    }
}

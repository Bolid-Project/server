//! N3 Patch (Solid Protocol §5.3.1).

use std::collections::{BTreeSet, HashSet};

use bolid_vocab::{rdf, solid};
use oxrdf::{BlankNode, Dataset, GraphName, NamedNode, NamedOrBlankNode, Quad, Term, Variable};
use oxttl::n3::{N3Parser, N3Quad, N3Term};
use spareval::{QueryEvaluator, QueryResults, QuerySolution};
use spargebra::Query;
use spargebra::algebra::GraphPattern;
use spargebra::term::{NamedNodePattern, TermPattern, TriplePattern};

use crate::PatchError;

/// A validated N3 Patch: the `solid:where`, `solid:deletes` and
/// `solid:inserts` formulae of its single patch resource.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct N3Patch {
    pub conditions: Vec<TriplePattern>,
    pub deletions: Vec<TriplePattern>,
    pub insertions: Vec<TriplePattern>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Where,
    Deletes,
    Inserts,
}

impl Part {
    fn name(self) -> &'static str {
        match self {
            Part::Where => "solid:where",
            Part::Deletes => "solid:deletes",
            Part::Inserts => "solid:inserts",
        }
    }
}

fn unprocessable(message: impl Into<String>) -> PatchError {
    PatchError::Unprocessable(message.into())
}

impl N3Patch {
    /// Parses and validates an N3 Patch document (server-patch-n3-*):
    /// exactly one patch resource, at most one of each formula, non-nested
    /// formulae of triples and triple patterns, no blank nodes in insertions
    /// or deletions, and no variables there that `solid:where` lacks.
    pub fn parse(body: &[u8], base_iri: &str) -> Result<Self, PatchError> {
        let parser = N3Parser::new()
            .with_base_iri(base_iri)
            .map_err(|e| PatchError::Syntax(e.to_string()))?;
        let quads = parser
            .for_slice(body)
            .collect::<Result<Vec<N3Quad>, _>>()
            .map_err(|e| PatchError::Syntax(e.to_string()))?;
        let formulae: HashSet<BlankNode> = quads
            .iter()
            .filter_map(|q| match &q.graph_name {
                GraphName::BlankNode(b) => Some(b.clone()),
                _ => None,
            })
            .collect();

        let mut subjects: Vec<&N3Term> = Vec::new();
        let mut parts: Vec<(Part, &N3Term)> = Vec::new();
        for quad in quads.iter().filter(|q| q.graph_name.is_default_graph()) {
            let N3Term::NamedNode(predicate) = &quad.predicate else {
                continue;
            };
            let part = if predicate.as_ref() == solid::WHERE {
                Some(Part::Where)
            } else if predicate.as_ref() == solid::DELETES {
                Some(Part::Deletes)
            } else if predicate.as_ref() == solid::INSERTS {
                Some(Part::Inserts)
            } else {
                None
            };
            let typed = predicate.as_ref() == rdf::TYPE
                && matches!(&quad.object, N3Term::NamedNode(t)
                    if t.as_ref() == solid::INSERT_DELETE_PATCH || t.as_ref() == solid::PATCH);
            if part.is_none() && !typed {
                continue;
            }
            if !subjects.contains(&&quad.subject) {
                subjects.push(&quad.subject);
            }
            if let Some(part) = part {
                parts.push((part, &quad.object));
            }
        }
        match subjects.as_slice() {
            [] => return Err(unprocessable("the document contains no patch resource")),
            [N3Term::NamedNode(_) | N3Term::BlankNode(_)] => {}
            [_] => {
                return Err(unprocessable(
                    "a patch resource must be identified by an IRI or a blank node",
                ));
            }
            _ => {
                return Err(unprocessable(
                    "the document must contain exactly one patch resource",
                ));
            }
        }

        let mut patch = N3Patch::default();
        for part in [Part::Where, Part::Deletes, Part::Inserts] {
            let objects: Vec<&N3Term> = parts
                .iter()
                .filter(|(p, _)| *p == part)
                .map(|(_, o)| *o)
                .collect();
            let formula = match objects.as_slice() {
                [] => continue,
                [N3Term::BlankNode(b)] => b,
                [_] => return Err(unprocessable(format!("{} must be a formula", part.name()))),
                _ => {
                    return Err(unprocessable(format!(
                        "a patch resource has at most one {}",
                        part.name()
                    )));
                }
            };
            let graph = GraphName::BlankNode(formula.clone());
            let patterns = quads
                .iter()
                .filter(|q| q.graph_name == graph)
                .map(|q| pattern(q, part, &formulae))
                .collect::<Result<Vec<_>, _>>()?;
            match part {
                Part::Where => patch.conditions = patterns,
                Part::Deletes => patch.deletions = patterns,
                Part::Inserts => patch.insertions = patterns,
            }
        }

        let bound = variables(&patch.conditions);
        let unbound: Vec<String> = variables(&patch.deletions)
            .union(&variables(&patch.insertions))
            .filter(|v| !bound.contains(*v))
            .map(ToString::to_string)
            .collect();
        if !unbound.is_empty() {
            return Err(unprocessable(format!(
                "variables {} do not occur in solid:where",
                unbound.join(", ")
            )));
        }
        Ok(patch)
    }

    /// Whether the patch has conditions, which makes it a Read.
    pub fn reads(&self) -> bool {
        !self.conditions.is_empty() || !self.deletions.is_empty()
    }

    /// Whether the patch deletes, which makes it a Write.
    pub fn deletes(&self) -> bool {
        !self.deletions.is_empty()
    }

    /// Whether the patch inserts, which makes it an Append.
    pub fn inserts(&self) -> bool {
        !self.insertions.is_empty()
    }

    /// Applies the patch to the default graph of `dataset`
    /// (server-patch-n3-semantics):
    ///
    /// 1. `solid:where` must have exactly one mapping in the dataset, or 409.
    /// 2. The mapped deletions must all be present, or 409.
    /// 3. Deletions are removed, then insertions are added.
    pub fn apply(&self, dataset: &mut Dataset) -> Result<(), PatchError> {
        let solution = self.single_mapping(dataset)?;
        let deletions = instantiate(&self.deletions, &solution)?;
        let insertions = instantiate(&self.insertions, &solution)?;
        if let Some(missing) = deletions.iter().find(|q| !dataset.contains(*q)) {
            return Err(PatchError::Conflict(format!(
                "the triple to delete is not in the document: {missing}"
            )));
        }
        for q in &deletions {
            dataset.remove(q);
        }
        for q in &insertions {
            dataset.insert(q);
        }
        Ok(())
    }

    fn single_mapping(&self, dataset: &Dataset) -> Result<QuerySolution, PatchError> {
        let query = Query::Select {
            dataset: None,
            pattern: GraphPattern::Distinct {
                inner: Box::new(GraphPattern::Project {
                    inner: Box::new(GraphPattern::Bgp {
                        patterns: self.conditions.clone(),
                    }),
                    variables: variables(&self.conditions).into_iter().collect(),
                }),
            },
            base_iri: None,
        };
        let evaluator = QueryEvaluator::new();
        let results = evaluator
            .prepare(&query)
            .execute(dataset)
            .map_err(|e| unprocessable(e.to_string()))?;
        let QueryResults::Solutions(solutions) = results else {
            unreachable!("a SELECT query returns solutions");
        };
        let mut found = Vec::new();
        for solution in solutions.take(2) {
            found.push(solution.map_err(|e| unprocessable(e.to_string()))?);
        }
        match found.len() {
            1 => Ok(found.remove(0)),
            0 => Err(PatchError::Conflict(
                "solid:where matches nothing in the document".into(),
            )),
            _ => Err(PatchError::Conflict(
                "solid:where matches the document in more than one way".into(),
            )),
        }
    }
}

/// Converts a triple of a formula into a triple pattern.
fn pattern(
    quad: &N3Quad,
    part: Part,
    formulae: &HashSet<BlankNode>,
) -> Result<TriplePattern, PatchError> {
    let term = |t: &N3Term| -> Result<TermPattern, PatchError> {
        Ok(match t {
            N3Term::NamedNode(n) => TermPattern::NamedNode(n.clone()),
            N3Term::Literal(l) => TermPattern::Literal(l.clone()),
            N3Term::Variable(v) => TermPattern::Variable(v.clone()),
            N3Term::BlankNode(b) if formulae.contains(b) => {
                return Err(unprocessable(format!(
                    "{} must not contain nested formulae",
                    part.name()
                )));
            }
            N3Term::BlankNode(_) if part != Part::Where => {
                return Err(unprocessable(format!(
                    "{} must not contain blank nodes",
                    part.name()
                )));
            }
            N3Term::BlankNode(b) => TermPattern::BlankNode(b.clone()),
        })
    };
    let predicate = match &quad.predicate {
        N3Term::NamedNode(n) => NamedNodePattern::NamedNode(n.clone()),
        N3Term::Variable(v) => NamedNodePattern::Variable(v.clone()),
        _ => {
            return Err(unprocessable(format!(
                "{} has a predicate that is not an IRI or variable",
                part.name()
            )));
        }
    };
    Ok(TriplePattern {
        subject: term(&quad.subject)?,
        predicate,
        object: term(&quad.object)?,
    })
}

fn variables(patterns: &[TriplePattern]) -> BTreeSet<Variable> {
    let mut out = BTreeSet::new();
    for p in patterns {
        if let TermPattern::Variable(v) = &p.subject {
            out.insert(v.clone());
        }
        if let NamedNodePattern::Variable(v) = &p.predicate {
            out.insert(v.clone());
        }
        if let TermPattern::Variable(v) = &p.object {
            out.insert(v.clone());
        }
    }
    out
}

/// Fills a template's variables from the mapping. Templates hold no blank
/// nodes (checked on parse), and every variable is bound by `solid:where`.
fn instantiate(
    templates: &[TriplePattern],
    solution: &QuerySolution,
) -> Result<Vec<Quad>, PatchError> {
    let value = |t: &TermPattern| -> Option<Term> {
        match t {
            TermPattern::NamedNode(n) => Some(n.clone().into()),
            TermPattern::Literal(l) => Some(l.clone().into()),
            TermPattern::Variable(v) => solution.get(v).cloned(),
            _ => None,
        }
    };
    templates
        .iter()
        .map(|t| {
            let conflict =
                || PatchError::Conflict(format!("the mapping does not give an RDF triple for {t}"));
            let subject = NamedOrBlankNode::try_from(value(&t.subject).ok_or_else(conflict)?)
                .map_err(|_| conflict())?;
            let predicate = match &t.predicate {
                NamedNodePattern::NamedNode(n) => n.clone(),
                NamedNodePattern::Variable(v) => solution
                    .get(v)
                    .cloned()
                    .and_then(|t| NamedNode::try_from(t).ok())
                    .ok_or_else(conflict)?,
            };
            let object = value(&t.object).ok_or_else(conflict)?;
            Ok(Quad::new(
                subject,
                predicate,
                object,
                GraphName::DefaultGraph,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxrdf::Literal;

    const BASE: &str = "http://pod.example/doc";
    const PREFIXES: &str =
        "@prefix solid: <http://www.w3.org/ns/solid/terms#>.\n@prefix ex: <http://example.org/>.\n";

    fn parse(body: &str) -> Result<N3Patch, PatchError> {
        N3Patch::parse(format!("{PREFIXES}{body}").as_bytes(), BASE)
    }

    fn q(s: &str, p: &str, o: &str) -> Quad {
        Quad::new(
            NamedNode::new(format!("http://example.org/{s}")).unwrap(),
            NamedNode::new(format!("http://example.org/{p}")).unwrap(),
            Literal::new_simple_literal(o),
            GraphName::DefaultGraph,
        )
    }

    fn unprocessable(body: &str) -> String {
        match parse(body) {
            Err(PatchError::Unprocessable(m)) => m,
            other => panic!("expected 422 for {body}: {other:?}"),
        }
    }

    #[test]
    fn inserts_into_an_empty_document() {
        let p =
            parse("_:p a solid:InsertDeletePatch; solid:inserts { ex:a ex:name \"A\" }.").unwrap();
        assert!(p.inserts() && !p.reads() && !p.deletes());
        let mut d = Dataset::new();
        p.apply(&mut d).unwrap();
        assert!(d.contains(&q("a", "name", "A")));
    }

    #[test]
    fn where_binds_variables_for_deletes_and_inserts() {
        let p = parse(
            "<#patch> a solid:InsertDeletePatch;
               solid:where { ?x ex:name \"old\" };
               solid:deletes { ?x ex:name \"old\" };
               solid:inserts { ?x ex:name \"new\" }.",
        )
        .unwrap();
        assert!(p.reads() && p.deletes() && p.inserts());
        let mut d = Dataset::new();
        d.insert(&q("a", "name", "old"));
        p.apply(&mut d).unwrap();
        assert_eq!(
            d.iter().collect::<Vec<_>>(),
            [q("a", "name", "new").as_ref()]
        );
    }

    #[test]
    fn where_must_match_exactly_once() {
        let p = parse("_:p solid:where { ?x ex:name ?n }; solid:inserts { ?x ex:seen \"y\" }.")
            .unwrap();
        let mut d = Dataset::new();
        assert!(matches!(p.apply(&mut d), Err(PatchError::Conflict(_))));
        d.insert(&q("a", "name", "A"));
        d.insert(&q("b", "name", "B"));
        assert!(matches!(p.apply(&mut d), Err(PatchError::Conflict(_))));
        d.remove(&q("b", "name", "B"));
        p.apply(&mut d).unwrap();
        assert!(d.contains(&q("a", "seen", "y")));
    }

    #[test]
    fn deletions_must_all_be_present() {
        let p =
            parse("_:p a solid:InsertDeletePatch; solid:deletes { ex:a ex:name \"A\" }.").unwrap();
        let mut d = Dataset::new();
        assert!(matches!(p.apply(&mut d), Err(PatchError::Conflict(_))));
    }

    #[test]
    fn legacy_patch_type_is_accepted() {
        // The test suite still uses solid:Patch.
        assert!(parse("_:p a solid:Patch; solid:inserts { <> ex:t \"x\" }.").is_ok());
    }

    #[test]
    fn document_rules_are_enforced_with_422() {
        assert!(unprocessable("ex:a ex:b ex:c.").contains("no patch resource"));
        assert!(
            unprocessable(
                "_:p solid:inserts { ex:a ex:b \"1\" }. _:q solid:inserts { ex:a ex:b \"2\" }."
            )
            .contains("exactly one")
        );
        assert!(
            unprocessable("_:p solid:inserts { ex:a ex:b \"1\" }, { ex:a ex:b \"2\" }.")
                .contains("at most one")
        );
        assert!(unprocessable("_:p solid:inserts ex:a.").contains("formula"));
        assert!(unprocessable("_:p solid:inserts { _:b ex:b \"1\" }.").contains("blank nodes"));
        assert!(unprocessable("_:p solid:deletes { ex:a ex:b _:b }.").contains("blank nodes"));
        assert!(unprocessable("_:p solid:inserts { ?x ex:b \"1\" }.").contains("?x"));
        assert!(
            unprocessable("_:p solid:inserts { ex:a ex:b { ex:c ex:d ex:e } }.").contains("nested")
        );
        assert!(
            unprocessable("\"lit\" solid:inserts { ex:a ex:b \"1\" }.")
                .contains("IRI or a blank node")
        );
    }

    #[test]
    fn blank_nodes_in_where_act_as_wildcards() {
        let p =
            parse("_:p solid:where { ?x ex:name _:any }; solid:inserts { ?x ex:named \"yes\" }.")
                .unwrap();
        let mut d = Dataset::new();
        d.insert(&q("a", "name", "A"));
        p.apply(&mut d).unwrap();
        assert!(d.contains(&q("a", "named", "yes")));
    }

    #[test]
    fn syntax_errors_are_400() {
        assert!(matches!(
            parse("_:p solid:inserts {"),
            Err(PatchError::Syntax(_))
        ));
    }
}

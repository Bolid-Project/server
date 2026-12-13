//! Joins spec requirements, our implementation status and a Conformance Test
//! Harness EARL report, and decides whether the build should fail.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use bolid_vocab::{earl, spec, td};
use oxrdf::{Graph, NamedNode, NamedNodeRef, NamedOrBlankNodeRef, TermRef};

/// Namespace for Bolid's own terms (implementation status).
pub const BOLID_NS: &str = "https://github.com/Bolid-Project/server/ns#";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Implemented,
    Planned,
    NotApplicable,
}

impl Status {
    fn from_iri(iri: &str) -> Option<Self> {
        match iri.strip_prefix(BOLID_NS)? {
            "Implemented" => Some(Self::Implemented),
            "Planned" => Some(Self::Planned),
            "NotApplicable" => Some(Self::NotApplicable),
            _ => None,
        }
    }
}

/// Outcome of one test case in the harness report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    Passed,
    Failed,
    CantTell,
    Inapplicable,
    Untested,
}

impl Outcome {
    fn from_iri(iri: NamedNodeRef<'_>) -> Option<Self> {
        [
            (earl::PASSED, Self::Passed),
            (earl::FAILED, Self::Failed),
            (earl::CANT_TELL, Self::CantTell),
            (earl::INAPPLICABLE, Self::Inapplicable),
            (earl::UNTESTED, Self::Untested),
        ]
        .into_iter()
        .find_map(|(term, outcome)| (term == iri).then_some(outcome))
    }
}

/// Inputs to a check. Every part is optional so the check still runs when,
/// for example, the harness could not produce a report.
#[derive(Debug, Default)]
pub struct Inputs {
    /// Extracted requirement graphs (`spec:requirement` triples).
    pub requirements: Option<Graph>,
    /// `<requirement> bolid:status bolid:Implemented` statements.
    pub status: Graph,
    /// The harness's `report.ttl`.
    pub report: Option<Graph>,
    /// Test case IRIs that passed before and must keep passing.
    pub expected_pass: BTreeSet<String>,
}

#[derive(Debug, Default)]
pub struct CheckResult {
    /// Problems that fail the build.
    pub errors: Vec<String>,
    /// Test cases passing that are not yet in the expected-pass list.
    pub newly_passing: Vec<String>,
    /// Human-readable Markdown summary.
    pub summary: String,
}

pub fn check(inputs: &Inputs) -> CheckResult {
    let mut result = CheckResult::default();

    let status = statuses(&inputs.status, &mut result.errors);
    let requirements = inputs.requirements.as_ref().map(requirement_levels);

    if let Some(requirements) = &requirements {
        for iri in status.keys() {
            if !requirements.contains_key(iri) {
                result
                    .errors
                    .push(format!("status given for unknown requirement {iri}"));
            }
        }
    }

    let (outcomes, references) = inputs
        .report
        .as_ref()
        .map(|r| (outcomes(r), references(r)))
        .unwrap_or_default();

    for tc in &inputs.expected_pass {
        match outcomes.get(tc) {
            Some(Outcome::Passed) => {}
            Some(other) => result.errors.push(format!(
                "regression: {tc} was expected to pass but is {other:?}"
            )),
            None => result.errors.push(format!(
                "regression: {tc} was expected to pass but did not run"
            )),
        }
    }
    for (tc, outcome) in &outcomes {
        if *outcome == Outcome::Passed && !inputs.expected_pass.contains(tc) {
            result.newly_passing.push(tc.clone());
        }
    }

    for (tc, reqs) in &references {
        if outcomes.get(tc) != Some(&Outcome::Failed) {
            continue;
        }
        for req in reqs {
            if status.get(req) == Some(&Status::Implemented) {
                result.errors.push(format!(
                    "{req} is marked implemented but its test {tc} failed"
                ));
            }
        }
    }

    result.summary = summary(
        requirements.as_ref(),
        &status,
        inputs.report.is_some(),
        &outcomes,
        &result,
    );
    result
}

fn statuses(graph: &Graph, errors: &mut Vec<String>) -> BTreeMap<String, Status> {
    let predicate = NamedNode::new_unchecked(format!("{BOLID_NS}status"));
    let mut map = BTreeMap::new();
    for triple in graph.triples_for_predicate(&predicate) {
        let subject = triple.subject.to_string();
        let subject = subject
            .trim_start_matches('<')
            .trim_end_matches('>')
            .to_owned();
        match triple.object {
            TermRef::NamedNode(n) => match Status::from_iri(n.as_str()) {
                Some(s) => {
                    map.insert(subject, s);
                }
                None => errors.push(format!("unknown status {n} for {subject}")),
            },
            other => errors.push(format!("status of {subject} must be an IRI, got {other}")),
        }
    }
    map
}

/// Requirement IRI → level local name (`MUST`, `SHOULD`, …, or `unknown`).
fn requirement_levels(graph: &Graph) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for triple in graph.triples_for_predicate(spec::REQUIREMENT) {
        let TermRef::NamedNode(req) = triple.object else {
            continue;
        };
        let level = graph
            .object_for_subject_predicate(req, spec::REQUIREMENT_LEVEL)
            .and_then(|t| match t {
                TermRef::NamedNode(n) => n.as_str().strip_prefix(spec::NS).map(str::to_owned),
                _ => None,
            })
            .unwrap_or_else(|| "unknown".to_owned());
        map.insert(req.as_str().to_owned(), level);
    }
    map
}

/// Test case IRI → outcome, from `earl:Assertion`s.
fn outcomes(report: &Graph) -> BTreeMap<String, Outcome> {
    let mut map = BTreeMap::new();
    for assertion in report.subjects_for_predicate_object(oxrdf::vocab::rdf::TYPE, earl::ASSERTION)
    {
        let Some(TermRef::NamedNode(test)) =
            report.object_for_subject_predicate(assertion, earl::TEST)
        else {
            continue;
        };
        let outcome = report
            .object_for_subject_predicate(assertion, earl::RESULT)
            .and_then(term_as_subject)
            .and_then(|r| report.object_for_subject_predicate(r, earl::OUTCOME))
            .and_then(|o| match o {
                TermRef::NamedNode(n) => Outcome::from_iri(n),
                _ => None,
            });
        if let Some(outcome) = outcome {
            map.insert(test.as_str().to_owned(), outcome);
        }
    }
    map
}

/// Test case IRI → requirement IRIs it covers.
fn references(report: &Graph) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for tc in report.subjects_for_predicate_object(oxrdf::vocab::rdf::TYPE, td::TEST_CASE) {
        let NamedOrBlankNodeRef::NamedNode(tc) = tc else {
            continue;
        };
        for req in report.objects_for_subject_predicate(tc, spec::REQUIREMENT_REFERENCE) {
            if let TermRef::NamedNode(req) = req {
                map.entry(tc.as_str().to_owned())
                    .or_default()
                    .push(req.as_str().to_owned());
            }
        }
    }
    map
}

fn term_as_subject(term: TermRef<'_>) -> Option<NamedOrBlankNodeRef<'_>> {
    match term {
        TermRef::NamedNode(n) => Some(n.into()),
        TermRef::BlankNode(b) => Some(b.into()),
        TermRef::Literal(_) => None,
    }
}

fn summary(
    requirements: Option<&BTreeMap<String, String>>,
    status: &BTreeMap<String, Status>,
    has_report: bool,
    outcomes: &BTreeMap<String, Outcome>,
    result: &CheckResult,
) -> String {
    let mut s = String::from("## Solid conformance\n\n");

    if let Some(requirements) = requirements {
        // spec base → level → status → count
        let mut table: BTreeMap<String, BTreeMap<String, BTreeMap<Status, usize>>> =
            BTreeMap::new();
        for (iri, level) in requirements {
            let spec_base = iri.split_once('#').map_or(iri.as_str(), |(b, _)| b);
            let st = status.get(iri).copied().unwrap_or(Status::Planned);
            *table
                .entry(spec_base.to_owned())
                .or_default()
                .entry(level.clone())
                .or_default()
                .entry(st)
                .or_default() += 1;
        }
        s.push_str("### Requirements\n\n| Spec | Level | Implemented | Planned | N/A |\n| --- | --- | --- | --- | --- |\n");
        for (spec_base, levels) in &table {
            for (level, counts) in levels {
                let get = |st| counts.get(&st).copied().unwrap_or(0);
                let _ = writeln!(
                    s,
                    "| {spec_base} | {level} | {} | {} | {} |",
                    get(Status::Implemented),
                    get(Status::Planned),
                    get(Status::NotApplicable)
                );
            }
        }
        s.push('\n');
    } else {
        let _ = writeln!(
            s,
            "{} requirement(s) have a status. No extracted requirements were given.\n",
            status.len()
        );
    }

    s.push_str("### Test harness\n\n");
    if has_report {
        let mut counts: BTreeMap<Outcome, usize> = BTreeMap::new();
        for o in outcomes.values() {
            *counts.entry(*o).or_default() += 1;
        }
        s.push_str("| Outcome | Test cases |\n| --- | --- |\n");
        for (o, n) in &counts {
            let _ = writeln!(s, "| {o:?} | {n} |");
        }
        s.push('\n');
    } else {
        s.push_str("The harness produced no report. See the harness log for why.\n\n");
    }

    if !result.newly_passing.is_empty() {
        s.push_str("### Newly passing (add to `conformance/expected-pass.txt`)\n\n");
        for tc in &result.newly_passing {
            let _ = writeln!(s, "- {tc}");
        }
        s.push('\n');
    }
    if !result.errors.is_empty() {
        s.push_str("### Errors\n\n");
        for e in &result.errors {
            let _ = writeln!(s, "- {e}");
        }
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdf::read_turtle;
    use std::path::Path;

    fn fixture(name: &str) -> Graph {
        read_turtle(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(name),
        )
        .unwrap()
    }

    const MANIFEST: &str = "https://github.com/solid-contrib/specification-tests/blob/main/protocol/solid-protocol-test-manifest.ttl#";

    fn inputs() -> Inputs {
        Inputs {
            requirements: Some(fixture("requirements.ttl")),
            status: fixture("status.ttl"),
            report: Some(fixture("report.ttl")),
            expected_pass: BTreeSet::new(),
        }
    }

    #[test]
    fn reads_outcomes_and_reports_new_passes() {
        let result = check(&inputs());
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(
            result.newly_passing,
            vec![format!("{MANIFEST}read-method-support")]
        );
        assert!(result.summary.contains("| Passed | 1 |"));
        assert!(result.summary.contains("| Failed | 1 |"));
    }

    #[test]
    fn expected_pass_that_fails_is_a_regression() {
        let mut inputs = inputs();
        inputs
            .expected_pass
            .insert(format!("{MANIFEST}cors-simple-requests"));
        let result = check(&inputs);
        assert_eq!(result.errors.len(), 1);
        assert!(result.errors[0].starts_with("regression:"));
    }

    #[test]
    fn expected_pass_without_report_is_a_regression() {
        let mut inputs = inputs();
        inputs.report = None;
        inputs
            .expected_pass
            .insert(format!("{MANIFEST}read-method-support"));
        let result = check(&inputs);
        assert!(result.errors[0].contains("did not run"));
        assert!(result.summary.contains("produced no report"));
    }

    #[test]
    fn implemented_requirement_with_failing_test_is_an_error() {
        let mut inputs = inputs();
        inputs.status = fixture("status-cors-implemented.ttl");
        let result = check(&inputs);
        assert_eq!(result.errors.len(), 1);
        assert!(result.errors[0].contains("server-cors is marked implemented"));
    }

    #[test]
    fn status_for_unknown_requirement_is_an_error() {
        let mut inputs = inputs();
        inputs.status = fixture("status-unknown.ttl");
        let result = check(&inputs);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("unknown requirement"))
        );
    }
}

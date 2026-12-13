//! Extracts requirements from a Solid specification's HTML+RDFa.
//!
//! Solid specs mark each requirement up like this:
//!
//! ```html
//! <span about="" id="server-http" rel="spec:requirement" resource="#server-http">
//!   <span property="spec:statement">
//!     <span rel="spec:requirementSubject" resource="#Server">Servers</span>
//!     <span rel="spec:requirementLevel" resource="spec:MUST">MUST</span> conform to …
//!   </span>
//! </span>
//! ```
//!
//! This is not a general RDFa processor: it reads exactly this pattern, which
//! is the one the Solid QA guidelines ask spec editors to use.

use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use bolid_vocab::spec;
use oxiri::{Iri, IriRef};
use oxrdf::{Literal, NamedNode, Triple};
use scraper::{ElementRef, Html, Selector};

/// One requirement found in a spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    pub iri: NamedNode,
    pub statement: String,
    pub subject: Option<NamedNode>,
    pub level: Option<NamedNode>,
}

/// Returns every requirement in `html`, in document order.
///
/// `base` is the IRI the spec is published at (e.g.
/// `https://solidproject.org/TR/protocol`); relative IRIs resolve against it.
pub fn extract(html: &str, base: &str) -> Result<Vec<Requirement>> {
    let base = Iri::parse(base.to_owned()).with_context(|| format!("invalid base IRI {base}"))?;
    let doc = Html::parse_document(html);
    let prefixes = prefixes(&doc);
    let resolver = Resolver {
        base: &base,
        prefixes: &prefixes,
    };

    let any_rel = Selector::parse("[rel]").expect("static selector");
    let any_property = Selector::parse("[property]").expect("static selector");

    let mut out = Vec::new();
    for element in doc.select(&any_rel) {
        if !has_token(element.value().attr("rel"), "spec:requirement") {
            continue;
        }
        let Some(resource) = element.value().attr("resource") else {
            bail!("spec:requirement element without a resource attribute");
        };
        let iri = resolver.resolve(resource)?;

        let statement_el = element
            .select(&any_property)
            .find(|e| has_token(e.value().attr("property"), "spec:statement"));
        let statement = statement_el.map_or_else(|| text_of(element), text_of);

        let scope = statement_el.unwrap_or(element);
        let subject = find_rel(scope, &any_rel, "spec:requirementSubject")
            .map(|r| resolver.resolve(r))
            .transpose()?;
        let level = find_rel(scope, &any_rel, "spec:requirementLevel")
            .map(|r| resolver.resolve(r))
            .transpose()?;

        out.push(Requirement {
            iri,
            statement,
            subject,
            level,
        });
    }
    Ok(out)
}

/// Converts requirements to RDF triples, rooted at the spec's `base` IRI.
pub fn to_triples(base: &str, requirements: &[Requirement]) -> Result<Vec<Triple>> {
    let spec_node = NamedNode::new(base)?;
    let mut triples = Vec::with_capacity(requirements.len() * 4);
    for r in requirements {
        triples.push(Triple::new(
            spec_node.clone(),
            spec::REQUIREMENT,
            r.iri.clone(),
        ));
        triples.push(Triple::new(
            r.iri.clone(),
            spec::STATEMENT,
            Literal::new_simple_literal(&r.statement),
        ));
        if let Some(subject) = &r.subject {
            triples.push(Triple::new(
                r.iri.clone(),
                spec::REQUIREMENT_SUBJECT,
                subject.clone(),
            ));
        }
        if let Some(level) = &r.level {
            triples.push(Triple::new(
                r.iri.clone(),
                spec::REQUIREMENT_LEVEL,
                level.clone(),
            ));
        }
    }
    Ok(triples)
}

struct Resolver<'a> {
    base: &'a Iri<String>,
    prefixes: &'a HashMap<String, String>,
}

impl Resolver<'_> {
    /// Resolves a CURIE (`spec:MUST`) or a relative/absolute IRI.
    fn resolve(&self, value: &str) -> Result<NamedNode> {
        if let Some((prefix, local)) = value.split_once(':') {
            if let Some(ns) = self.prefixes.get(prefix) {
                return Ok(NamedNode::new(format!("{ns}{local}"))?);
            }
        }
        let reference =
            IriRef::parse(value).with_context(|| format!("invalid IRI reference {value:?}"))?;
        let iri = self
            .base
            .resolve(&reference)
            .with_context(|| format!("cannot resolve {value:?}"))?;
        Ok(NamedNode::new(iri.into_inner())?)
    }
}

/// Collects `prefix="p: iri …"` declarations, plus the `spec:` default.
fn prefixes(doc: &Html) -> HashMap<String, String> {
    let mut map = HashMap::from([("spec".to_owned(), spec::NS.to_owned())]);
    let with_prefix = Selector::parse("[prefix]").expect("static selector");
    for element in doc.select(&with_prefix) {
        let declared = element.value().attr("prefix").unwrap_or_default();
        let mut tokens = declared.split_whitespace();
        while let (Some(name), Some(iri)) = (tokens.next(), tokens.next()) {
            if let Some(name) = name.strip_suffix(':') {
                map.insert(name.to_owned(), iri.to_owned());
            }
        }
    }
    map
}

fn has_token(attr: Option<&str>, token: &str) -> bool {
    attr.is_some_and(|a| a.split_whitespace().any(|t| t == token))
}

fn find_rel<'a>(scope: ElementRef<'a>, any_rel: &Selector, rel: &str) -> Option<&'a str> {
    scope
        .select(any_rel)
        .find(|e| has_token(e.value().attr("rel"), rel))
        .and_then(|e| e.value().attr("resource"))
}

/// Text content with whitespace collapsed.
fn text_of(element: ElementRef<'_>) -> String {
    element
        .text()
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "https://solidproject.org/TR/protocol";

    const HTML: &str = r##"<html prefix="spec: http://www.w3.org/ns/spec# ex: http://example.org/">
      <body><p>
        <span about="" id="server-http" rel="spec:requirement" resource="#server-http"><a class="self-link" href="#server-http"></a><span property="spec:statement"><span rel="spec:requirementSubject" resource="#Server">Servers</span> <span rel="spec:requirementLevel" resource="spec:MUST">MUST</span> conform to
          <cite>HTTP Semantics</cite>.</span></span>
        <span about="" id="client-x" rel="spec:requirement" resource="#client-x"><span property="spec:statement"><span rel="spec:requirementSubject" resource="ex:Client">Clients</span> <span rel="spec:requirementLevel" resource="spec:SHOULDNOT">SHOULD NOT</span> do X.</span></span>
        <a rel="author" href="https://example.org/me">not a requirement</a>
      </p></body></html>"##;

    #[test]
    fn extracts_requirements_with_subject_and_level() {
        let reqs = extract(HTML, BASE).unwrap();
        assert_eq!(reqs.len(), 2);

        assert_eq!(
            reqs[0].iri.as_str(),
            "https://solidproject.org/TR/protocol#server-http"
        );
        assert_eq!(reqs[0].statement, "Servers MUST conform to HTTP Semantics.");
        assert_eq!(
            reqs[0].subject.as_ref().unwrap().as_str(),
            "https://solidproject.org/TR/protocol#Server"
        );
        assert_eq!(reqs[0].level.as_ref().unwrap().as_ref(), spec::MUST);

        assert_eq!(
            reqs[1].subject.as_ref().unwrap().as_str(),
            "http://example.org/Client"
        );
        assert_eq!(reqs[1].level.as_ref().unwrap().as_ref(), spec::SHOULD_NOT);
    }

    #[test]
    fn triples_link_spec_to_requirements() {
        let reqs = extract(HTML, BASE).unwrap();
        let triples = to_triples(BASE, &reqs).unwrap();
        assert_eq!(triples.len(), 8);
        assert!(
            triples
                .iter()
                .any(|t| t.subject.to_string() == format!("<{BASE}>")
                    && t.predicate.as_ref() == spec::REQUIREMENT)
        );
    }

    #[test]
    fn requirement_without_resource_is_an_error() {
        let html = r#"<span rel="spec:requirement">oops</span>"#;
        assert!(extract(html, BASE).is_err());
    }
}

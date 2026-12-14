//! Shape Trees (<https://shapetrees.org/TR/specification/>), independent of
//! HTTP and storage.
//!
//! - [`ShapeTree`]: a shape tree read from its RDF document (`st:expectsType`,
//!   `rdfs:label`, `st:shape`, `st:contains`, `st:references`).
//! - [`Manager`] and [`Assignment`]: shape tree manager documents, read and
//!   written as Turtle.
//! - [`Resolver`]: loads shape trees and ShEx schemas through [`Documents`]
//!   and runs the spec's *Validate Resource* and *Validate Contained
//!   Resource* algorithms (§5.3, §5.4).
//! - [`shex`]: the ShExC subset used for `st:shape` validation.

pub mod shex;

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

use bolid_rdf::Format;
use bolid_vocab::{rdf, rdfs, shape_trees as st};
use oxrdf::{Graph, NamedNode, NamedNodeRef, NamedOrBlankNodeRef, TermRef};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A loaded document.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub content_type: String,
    pub body: Vec<u8>,
    /// The document URL, for relative IRIs.
    pub url: String,
}

/// Loads shape tree and schema documents by URL (without fragment).
pub trait Documents: Send + Sync {
    fn load<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Loaded, String>>;
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum ShapeTreeError {
    /// The resource does not conform.
    #[error("{0}")]
    Invalid(String),
    /// A shape tree, schema or manager cannot be loaded or understood.
    #[error("{0}")]
    Unavailable(String),
}

fn invalid<T>(m: impl Into<String>) -> Result<T, ShapeTreeError> {
    Err(ShapeTreeError::Invalid(m.into()))
}

/// The resource types a shape tree can expect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceType {
    /// `st:Container`.
    Container,
    /// `st:Resource`: an RDF document.
    Rdf,
    /// `st:NonRDFResource`.
    NonRdf,
}

impl ResourceType {
    fn from_iri(iri: NamedNodeRef<'_>) -> Option<Self> {
        if iri == st::CONTAINER {
            Some(Self::Container)
        } else if iri == st::RESOURCE {
            Some(Self::Rdf)
        } else if iri == st::NON_RDF_RESOURCE {
            Some(Self::NonRdf)
        } else {
            None
        }
    }
}

/// A shape tree reference (`st:references`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub shape_tree: String,
    pub via_predicate: Option<String>,
    pub via_shape_path: Option<String>,
}

/// A shape tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapeTree {
    pub iri: String,
    pub expects_type: Option<ResourceType>,
    /// The only name a managed resource may have (a static resource).
    pub label: Option<String>,
    pub shape: Option<String>,
    pub contains: Vec<String>,
    pub references: Vec<Reference>,
}

fn objects<'g>(
    graph: &'g Graph,
    subject: NamedOrBlankNodeRef<'_>,
    predicate: NamedNodeRef<'_>,
) -> impl Iterator<Item = TermRef<'g>> + 'g {
    graph
        .objects_for_subject_predicate(subject, predicate)
        .collect::<Vec<_>>()
        .into_iter()
}

fn named(term: TermRef<'_>) -> Option<String> {
    match term {
        TermRef::NamedNode(n) => Some(n.as_str().to_owned()),
        _ => None,
    }
}

fn literal(term: TermRef<'_>) -> Option<String> {
    match term {
        TermRef::Literal(l) => Some(l.value().to_owned()),
        _ => None,
    }
}

impl ShapeTree {
    /// Reads the shape tree `iri` from `graph`. `None` if `graph` says
    /// nothing about it.
    pub fn from_graph(graph: &Graph, iri: &str) -> Result<Option<Self>, ShapeTreeError> {
        let node = NamedNode::new(iri)
            .map_err(|e| ShapeTreeError::Unavailable(format!("bad shape tree IRI {iri}: {e}")))?;
        let s: NamedOrBlankNodeRef<'_> = node.as_ref().into();
        if graph.triples_for_subject(s).next().is_none() {
            return Ok(None);
        }
        let expects_type = match objects(graph, s, st::EXPECTS_TYPE).next() {
            None => None,
            Some(TermRef::NamedNode(t)) => Some(ResourceType::from_iri(t).ok_or_else(|| {
                ShapeTreeError::Unavailable(format!("{iri}: unknown st:expectsType {t}"))
            })?),
            Some(other) => {
                return Err(ShapeTreeError::Unavailable(format!(
                    "{iri}: st:expectsType must be an IRI, not {other}"
                )));
            }
        };
        let references = objects(graph, s, st::REFERENCES)
            .filter_map(|r| match r {
                TermRef::NamedNode(n) => Some(NamedOrBlankNodeRef::from(n)),
                TermRef::BlankNode(b) => Some(NamedOrBlankNodeRef::from(b)),
                _ => None,
            })
            .filter_map(|r| {
                Some(Reference {
                    shape_tree: objects(graph, r, st::REFERENCES_SHAPE_TREE).find_map(named)?,
                    via_predicate: objects(graph, r, st::VIA_PREDICATE).find_map(named),
                    via_shape_path: objects(graph, r, st::VIA_SHAPE_PATH).find_map(literal),
                })
            })
            .collect();
        Ok(Some(Self {
            iri: iri.to_owned(),
            expects_type,
            label: objects(graph, s, rdfs::LABEL).find_map(literal),
            shape: objects(graph, s, st::SHAPE).find_map(named),
            contains: objects(graph, s, st::CONTAINS).filter_map(named).collect(),
            references,
        }))
    }
}

/// A resource proposed for validation.
#[derive(Debug, Clone, Copy)]
pub struct Candidate<'a> {
    /// Its name: the last path segment, without a trailing `/`.
    pub name: &'a str,
    pub resource_type: ResourceType,
    /// Its RDF content, for shape validation.
    pub graph: Option<&'a Graph>,
}

/// A positive validation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validated {
    /// The shape tree the resource conforms to.
    pub tree: String,
    pub shape: Option<String>,
    pub focus: Option<String>,
}

/// Loads (and caches) shape trees and schemas, and validates resources.
pub struct Resolver<'a> {
    documents: &'a dyn Documents,
    graphs: HashMap<String, Graph>,
    schemas: HashMap<String, shex::Schema>,
}

/// A URL without its fragment.
pub fn document_of(iri: &str) -> &str {
    iri.split('#').next().unwrap_or(iri)
}

impl<'a> Resolver<'a> {
    pub fn new(documents: &'a dyn Documents) -> Self {
        Self {
            documents,
            graphs: HashMap::new(),
            schemas: HashMap::new(),
        }
    }

    async fn load(&self, url: &str) -> Result<Loaded, ShapeTreeError> {
        self.documents
            .load(url)
            .await
            .map_err(|e| ShapeTreeError::Unavailable(format!("cannot load {url}: {e}")))
    }

    /// The shape tree `iri`.
    pub async fn tree(&mut self, iri: &str) -> Result<ShapeTree, ShapeTreeError> {
        let url = document_of(iri).to_owned();
        if !self.graphs.contains_key(&url) {
            let loaded = self.load(&url).await?;
            let format = Format::from_media_type(&loaded.content_type).ok_or_else(|| {
                ShapeTreeError::Unavailable(format!(
                    "{url}: shape trees must be RDF, not {}",
                    loaded.content_type
                ))
            })?;
            let document = bolid_rdf::parse(&loaded.body, format, &loaded.url)
                .map_err(|e| ShapeTreeError::Unavailable(format!("{url}: {e}")))?;
            let graph: Graph = document
                .quads
                .iter()
                .filter(|q| q.graph_name.is_default_graph())
                .map(|q| oxrdf::TripleRef::new(&q.subject, &q.predicate, &q.object))
                .collect();
            self.graphs.insert(url.clone(), graph);
        }
        ShapeTree::from_graph(&self.graphs[&url], iri)?.ok_or_else(|| {
            ShapeTreeError::Unavailable(format!("{url} does not describe the shape tree {iri}"))
        })
    }

    async fn schema(&mut self, shape: &str) -> Result<&shex::Schema, ShapeTreeError> {
        let url = document_of(shape).to_owned();
        if !self.schemas.contains_key(&url) {
            let loaded = self.load(&url).await?;
            let text = String::from_utf8(loaded.body)
                .map_err(|_| ShapeTreeError::Unavailable(format!("{url} is not UTF-8")))?;
            let schema = shex::Schema::parse(&text, &loaded.url)
                .map_err(|e| ShapeTreeError::Unavailable(format!("{url}: {e}")))?;
            self.schemas.insert(url.clone(), schema);
        }
        let schema = &self.schemas[&url];
        if !schema.has_shape(shape) {
            return Err(ShapeTreeError::Unavailable(format!(
                "{url} has no shape {shape}"
            )));
        }
        Ok(schema)
    }

    /// Validate Resource (§5.4): whether `candidate` conforms to the shape
    /// tree `tree`.
    pub async fn validate(
        &mut self,
        tree: &str,
        candidate: Candidate<'_>,
        focus: Option<&str>,
    ) -> Result<Validated, ShapeTreeError> {
        let tree = self.tree(tree).await?;
        if let Some(expected) = tree.expects_type {
            if expected != candidate.resource_type {
                return invalid(format!(
                    "{} expects a {expected:?} resource, not {:?}",
                    tree.iri, candidate.resource_type
                ));
            }
        }
        if let Some(label) = &tree.label {
            if label != candidate.name {
                return invalid(format!("{} only allows the name {label:?}", tree.iri));
            }
        }
        let mut validated = Validated {
            tree: tree.iri.clone(),
            shape: tree.shape.clone(),
            focus: None,
        };
        if let Some(shape) = &tree.shape {
            let Some(graph) = candidate.graph else {
                return invalid(format!("{} needs RDF content for {shape}", tree.iri));
            };
            let schema = self.schema(shape).await?;
            validated.focus = Some(conforming_node(schema, graph, shape, focus)?);
        }
        Ok(validated)
    }

    /// Validate Contained Resource (§5.3): which shape tree of
    /// `parent`'s `st:contains` `candidate` conforms to. `None` when
    /// `parent` contains nothing in particular (the new resource is not
    /// managed).
    pub async fn validate_contained(
        &mut self,
        parent: &str,
        candidate: Candidate<'_>,
        target: Option<&str>,
        focus: Option<&str>,
    ) -> Result<Option<Validated>, ShapeTreeError> {
        let parent = self.tree(parent).await?;
        if parent.contains.is_empty() {
            return Ok(None);
        }
        if let Some(target) = target {
            if !parent.contains.iter().any(|c| c == target) {
                return invalid(format!("{} does not contain {target}", parent.iri));
            }
            return self.validate(target, candidate, focus).await.map(Some);
        }
        let mut reasons = Vec::new();
        for tree in &parent.contains {
            match self.validate(tree, candidate, focus).await {
                Ok(v) => return Ok(Some(v)),
                Err(ShapeTreeError::Invalid(m)) => reasons.push(m),
                Err(e) => return Err(e),
            }
        }
        invalid(format!(
            "the resource matches none of the shape trees {} contains: {}",
            parent.iri,
            reasons.join("; ")
        ))
    }
}

/// The focus node conforming to `shape`: `focus` when given, else the
/// first subject of `graph` that conforms.
fn conforming_node(
    schema: &shex::Schema,
    graph: &Graph,
    shape: &str,
    focus: Option<&str>,
) -> Result<String, ShapeTreeError> {
    let unavailable = |e: shex::ShexError| ShapeTreeError::Unavailable(e.to_string());
    if let Some(focus) = focus {
        let node = NamedNode::new(focus)
            .map_err(|e| ShapeTreeError::Invalid(format!("bad focus node {focus}: {e}")))?;
        return if schema
            .conforms(graph, node.as_ref().into(), shape)
            .map_err(unavailable)?
        {
            Ok(focus.to_owned())
        } else {
            invalid(format!("{focus} does not conform to {shape}"))
        };
    }
    let mut subjects: Vec<NamedNode> = graph
        .iter()
        .filter_map(|t| match t.subject {
            NamedOrBlankNodeRef::NamedNode(n) => Some(n.into_owned()),
            NamedOrBlankNodeRef::BlankNode(_) => None,
        })
        .collect();
    subjects.sort();
    subjects.dedup();
    for subject in subjects {
        if schema
            .conforms(graph, subject.as_ref().into(), shape)
            .map_err(unavailable)?
        {
            return Ok(subject.into_string());
        }
    }
    invalid(format!("no node of the resource conforms to {shape}"))
}

/// A shape tree assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    pub iri: String,
    pub assigns: String,
    pub manages: String,
    pub root: String,
    pub focus: Option<String>,
    pub shape: Option<String>,
}

/// A shape tree manager document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Manager {
    pub assignments: Vec<Assignment>,
}

impl Manager {
    /// Reads the assignments of the manager document `graph` (at `iri`).
    /// Every assignment must name the shape tree, the managed resource
    /// (`managed`) and a root assignment.
    pub fn from_graph(graph: &Graph, iri: &str, managed: &str) -> Result<Self, ShapeTreeError> {
        let bad = |m: String| ShapeTreeError::Invalid(format!("{iri}: {m}"));
        let mut assignments = Vec::new();
        let mut nodes: Vec<NamedOrBlankNodeRef<'_>> = graph
            .triples_for_predicate(st::HAS_ASSIGNMENT)
            .filter_map(|t| match t.object {
                TermRef::NamedNode(n) => Some(n.into()),
                _ => None,
            })
            .collect();
        nodes.extend(
            graph
                .subjects_for_predicate_object(rdf::TYPE, st::ASSIGNMENT)
                .filter(|s| matches!(s, NamedOrBlankNodeRef::NamedNode(_))),
        );
        nodes.sort_by_key(|n| n.to_string());
        nodes.dedup();
        for node in nodes {
            let NamedOrBlankNodeRef::NamedNode(n) = node else {
                continue;
            };
            let get = |p| objects(graph, node, p).find_map(named);
            let assigns = get(st::ASSIGNS).ok_or_else(|| bad(format!("{n} has no st:assigns")))?;
            let manages = get(st::MANAGES).ok_or_else(|| bad(format!("{n} has no st:manages")))?;
            if manages != managed {
                return Err(bad(format!("{n} manages {manages}, not {managed}")));
            }
            let root = get(st::HAS_ROOT_ASSIGNMENT)
                .ok_or_else(|| bad(format!("{n} has no st:hasRootAssignment")))?;
            assignments.push(Assignment {
                iri: n.as_str().to_owned(),
                assigns,
                manages,
                root,
                focus: get(st::FOCUS_NODE),
                shape: get(st::SHAPE),
            });
        }
        Ok(Self { assignments })
    }

    /// The manager as Turtle, with IRIs written in full.
    pub fn to_turtle(&self) -> String {
        let mut out = format!("@prefix st: <{}>.\n\n<> a st:Manager", st::NS);
        for a in &self.assignments {
            out.push_str(&format!(";\n    st:hasAssignment <{}>", a.iri));
        }
        out.push_str(".\n");
        for a in &self.assignments {
            out.push_str(&format!(
                "\n<{}> a st:Assignment;\n    st:assigns <{}>;\n    st:manages <{}>;\n    st:hasRootAssignment <{}>",
                a.iri, a.assigns, a.manages, a.root
            ));
            if let Some(f) = &a.focus {
                out.push_str(&format!(";\n    st:focusNode <{f}>"));
            }
            if let Some(s) = &a.shape {
                out.push_str(&format!(";\n    st:shape <{s}>"));
            }
            out.push_str(".\n");
        }
        out
    }

    /// A fresh assignment IRI in the manager at `manager_iri`.
    pub fn new_assignment_iri(&self, manager_iri: &str) -> String {
        (1..)
            .map(|n| format!("{manager_iri}#assignment{n}"))
            .find(|iri| self.assignments.iter().all(|a| a.iri != *iri))
            .expect("an unused name exists")
    }
}

#[cfg(test)]
mod tests;

use std::collections::HashMap;

use super::*;

const TREES: &str = "https://trees.example/project";
const SHAPES: &str = "https://shapes.example/project";

/// Documents served from memory.
#[derive(Default)]
struct Docs(HashMap<String, (String, String)>);

impl Docs {
    fn with(mut self, url: &str, content_type: &str, body: &str) -> Self {
        self.0
            .insert(url.to_owned(), (content_type.to_owned(), body.to_owned()));
        self
    }
}

impl Documents for Docs {
    fn load<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Loaded, String>> {
        let found = self.0.get(url).cloned();
        Box::pin(async move {
            let (content_type, body) = found.ok_or_else(|| "404".to_owned())?;
            Ok(Loaded {
                content_type,
                body: body.into_bytes(),
                url: url.to_owned(),
            })
        })
    }
}

fn turtle(text: &str, base: &str) -> Graph {
    let mut g = Graph::new();
    for t in oxttl::TurtleParser::new()
        .with_base_iri(base)
        .unwrap()
        .for_slice(text.as_bytes())
    {
        g.insert(&t.unwrap());
    }
    g
}

const TREE_DOC: &str = "@prefix st: <https://w3id.org/shapetrees#>.
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#>.
<#ProjectsTree> a st:ShapeTree; st:expectsType st:Container; st:contains <#ProjectTree>, <#ReadmeTree>.
<#ProjectTree> a st:ShapeTree; st:expectsType st:Resource; st:shape <https://shapes.example/project#Project>;
    st:references [ st:referencesShapeTree <#TaskTree>; st:viaPredicate <https://ex.example/hasTask> ].
<#ReadmeTree> a st:ShapeTree; st:expectsType st:NonRDFResource; rdfs:label \"README\".
<#TaskTree> a st:ShapeTree; st:expectsType st:Resource.
<#Leaf> a st:ShapeTree.
<#Bad> st:expectsType st:Nonsense.
";

const SHEX: &str = "PREFIX ex: <https://ex.example/>
PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>
BASE <https://shapes.example/project>
# A project.
<#Project> CLOSED EXTRA a {
  a [ ex:Project ] ;
  ex:name xsd:string ;
  ex:status [ \"open\" \"closed\" ] ? ;
  ex:hasTask @<#Task> * ;
  ex:owner IRI {0,2}
}
<#Task> { ex:title LITERAL ; ^ex:hasTask . + ; ( ex:due xsd:dateTime | ex:done [ true ] ) }
start = @<#Project>
";

fn docs() -> Docs {
    Docs::default()
        .with(TREES, "text/turtle", TREE_DOC)
        .with(SHAPES, "text/shex", SHEX)
}

fn project(extra: &str) -> Graph {
    turtle(
        &format!(
            "@prefix ex: <https://ex.example/>.
<#it> a ex:Project; ex:name \"Bolid\"; ex:hasTask <#t1>.
<#t1> ex:title \"Write tests\"; ex:done true.
{extra}"
        ),
        "https://pod.example/projects/p1",
    )
}

fn rdf<'a>(name: &'a str, graph: &'a Graph) -> Candidate<'a> {
    Candidate {
        name,
        resource_type: ResourceType::Rdf,
        graph: Some(graph),
    }
}

#[tokio::test]
async fn trees_are_read_from_their_documents() {
    let docs = docs();
    let mut resolver = Resolver::new(&docs);
    let tree = resolver
        .tree(&format!("{TREES}#ProjectTree"))
        .await
        .unwrap();
    assert_eq!(tree.expects_type, Some(ResourceType::Rdf));
    assert_eq!(
        tree.shape.as_deref(),
        Some("https://shapes.example/project#Project")
    );
    assert_eq!(
        tree.references,
        vec![Reference {
            shape_tree: format!("{TREES}#TaskTree"),
            via_predicate: Some("https://ex.example/hasTask".into()),
            via_shape_path: None,
        }]
    );
    let projects = resolver
        .tree(&format!("{TREES}#ProjectsTree"))
        .await
        .unwrap();
    assert_eq!(projects.contains.len(), 2);
    for (iri, message) in [
        (format!("{TREES}#Missing"), "does not describe"),
        (format!("{TREES}#Bad"), "unknown st:expectsType"),
        ("https://nowhere.example/t#x".to_owned(), "cannot load"),
    ] {
        let e = resolver.tree(&iri).await.unwrap_err();
        assert!(e.to_string().contains(message), "{iri}: {e}");
    }
    let plain = Docs::default().with(TREES, "text/plain", "x");
    let e = Resolver::new(&plain)
        .tree(&format!("{TREES}#x"))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("must be RDF"), "{e}");
}

#[tokio::test]
async fn resources_are_validated_against_shapes() {
    let docs = docs();
    let mut resolver = Resolver::new(&docs);
    let tree = format!("{TREES}#ProjectTree");
    let graph = project("");
    let v = resolver
        .validate(&tree, rdf("p1", &graph), None)
        .await
        .unwrap();
    assert_eq!(
        v.focus.as_deref(),
        Some("https://pod.example/projects/p1#it")
    );
    // With the focus node given.
    let v = resolver
        .validate(
            &tree,
            rdf("p1", &graph),
            Some("https://pod.example/projects/p1#it"),
        )
        .await
        .unwrap();
    assert_eq!(v.tree, tree);
    let e = resolver
        .validate(
            &tree,
            rdf("p1", &graph),
            Some("https://pod.example/projects/p1#t1"),
        )
        .await
        .unwrap_err();
    assert!(matches!(e, ShapeTreeError::Invalid(_)), "{e}");

    for (extra, why) in [
        ("<#it> ex:unknown 1.", "closed shape"),
        ("<#it> ex:name \"Again\".", "too many names"),
        ("<#it> ex:status \"lost\".", "value set"),
        (
            "<#t1> ex:due \"soon\".",
            "both alternatives, wrong datatype",
        ),
        ("<#it> ex:owner <#a>, <#b>, <#c>.", "cardinality {0,2}"),
        ("<#it> ex:owner \"me\".", "node kind"),
    ] {
        let graph = project(extra);
        let e = resolver.validate(&tree, rdf("p1", &graph), None).await;
        assert!(matches!(e, Err(ShapeTreeError::Invalid(_))), "{why}: {e:?}");
    }
    // EXTRA a: other types are fine.
    let graph = project("<#it> a ex:Thing.");
    assert!(
        resolver
            .validate(&tree, rdf("p1", &graph), None)
            .await
            .is_ok()
    );
    // A task without its project does not conform (inverse constraint).
    let graph = turtle(
        "@prefix ex: <https://ex.example/>. <#it> a ex:Project; ex:name \"x\"; ex:hasTask <#t>. <#t> ex:done true.",
        "https://pod.example/p",
    );
    assert!(
        resolver
            .validate(&tree, rdf("p", &graph), None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn type_label_and_content_are_checked() {
    let docs = docs();
    let mut resolver = Resolver::new(&docs);
    let readme = format!("{TREES}#ReadmeTree");
    let ok = Candidate {
        name: "README",
        resource_type: ResourceType::NonRdf,
        graph: None,
    };
    assert!(resolver.validate(&readme, ok, None).await.is_ok());
    let e = resolver
        .validate(
            &readme,
            Candidate {
                name: "NOTES",
                ..ok
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("only allows the name"), "{e}");
    let e = resolver
        .validate(
            &readme,
            Candidate {
                resource_type: ResourceType::Container,
                ..ok
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("expects"), "{e}");
    let e = resolver
        .validate(
            &format!("{TREES}#ProjectTree"),
            Candidate {
                resource_type: ResourceType::Rdf,
                ..ok
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("needs RDF content"), "{e}");
}

#[tokio::test]
async fn contained_resources_match_one_of_the_trees() {
    let docs = docs();
    let mut resolver = Resolver::new(&docs);
    let parent = format!("{TREES}#ProjectsTree");
    let graph = project("");
    let v = resolver
        .validate_contained(&parent, rdf("p1", &graph), None, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.tree, format!("{TREES}#ProjectTree"));
    let readme = Candidate {
        name: "README",
        resource_type: ResourceType::NonRdf,
        graph: None,
    };
    let v = resolver
        .validate_contained(&parent, readme, None, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.tree, format!("{TREES}#ReadmeTree"));
    // A target tree narrows the choice.
    let e = resolver
        .validate_contained(&parent, readme, Some(&format!("{TREES}#ProjectTree")), None)
        .await
        .unwrap_err();
    assert!(matches!(e, ShapeTreeError::Invalid(_)));
    let e = resolver
        .validate_contained(&parent, readme, Some(&format!("{TREES}#TaskTree")), None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("does not contain"), "{e}");
    let other = Candidate {
        name: "x",
        ..readme
    };
    let e = resolver
        .validate_contained(&parent, other, None, None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("matches none"), "{e}");
    // A tree without st:contains does not manage its members.
    let v = resolver
        .validate_contained(&format!("{TREES}#Leaf"), other, None, None)
        .await
        .unwrap();
    assert!(v.is_none());
}

#[tokio::test]
async fn broken_schemas_are_unavailable() {
    for (schema, message) in [
        ("<#Project> { <p> . ; <q> @<#Nope> }", "undefined shape"),
        ("<#Project> { <p> xsd:string }", "undeclared prefix"),
        ("<#Project> { <p> LITERAL MINLENGTH 3 }", "facets"),
        ("<#Project> { (<p> . ; <q> .)* }", "cardinality on groups"),
        ("<#Project> { <p> [ <a>~ ] }", "stems"),
        ("<#Project> { <p> . } %ex:act{ %}", "semantic actions"),
        ("<#Project> @<#Other> AND { }", "AND, OR and NOT"),
        ("<#Project> IRI", "only { } shapes"),
        ("<#Project> { $<x> <p> . }", "labels"),
        ("IMPORT <x>", "IMPORT"),
        ("<#Project> { <p> . {3,1} }", "maximum below minimum"),
        ("<#Project { }", "unterminated IRI"),
        ("<#Project> { <p> [ \"x ] }", "unterminated string"),
        ("<#Project> { <p> . } ¤", "unexpected character"),
        ("PREFIX ex <x>", "PREFIX needs"),
    ] {
        let docs = docs().with(SHAPES, "text/shex", schema);
        let mut resolver = Resolver::new(&docs);
        let graph = project("");
        let e = resolver
            .validate(&format!("{TREES}#ProjectTree"), rdf("p1", &graph), None)
            .await
            .unwrap_err();
        assert!(matches!(e, ShapeTreeError::Unavailable(_)), "{schema}: {e}");
        assert!(e.to_string().contains(message), "{schema}: {e}");
    }
    let docs = docs().with(SHAPES, "text/shex", "<#Other> { }");
    let graph = project("");
    let e = Resolver::new(&docs)
        .validate(&format!("{TREES}#ProjectTree"), rdf("p1", &graph), None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("has no shape"), "{e}");
}

#[test]
fn shex_value_sets_and_languages() {
    let schema = shex::Schema::parse(
        "PREFIX ex: <https://ex.example/>
         <S> CLOSED { ex:l [ \"chat\"@fr 'x'^^ex:dt 3 false ex:a ] + ; ex:b BNODE ? ; ex:n NONLITERAL ? }
         <E> { }",
        "https://s.example/",
    )
    .unwrap();
    let g = turtle(
        "@prefix ex: <https://ex.example/>. <n> ex:l \"chat\"@fr, \"x\"^^ex:dt, 3, false, ex:a; ex:b []; ex:n <m>.",
        "https://d.example/",
    );
    let node = NamedNode::new("https://d.example/n").unwrap();
    assert!(
        schema
            .conforms(&g, node.as_ref().into(), "https://s.example/S")
            .unwrap()
    );
    let g2 = turtle(
        "@prefix ex: <https://ex.example/>. <n> ex:l \"chat\"@en.",
        "https://d.example/",
    );
    assert!(
        !schema
            .conforms(&g2, node.as_ref().into(), "https://s.example/S")
            .unwrap()
    );
    // An empty shape accepts any node, an empty CLOSED one only bare nodes.
    assert!(
        schema
            .conforms(&g, node.as_ref().into(), "https://s.example/E")
            .unwrap()
    );
    assert!(
        schema
            .conforms(&g, node.as_ref().into(), "https://s.example/X")
            .is_err()
    );
}

#[test]
fn managers_round_trip() {
    let manager_iri = "https://pod.example/data/.shapetree";
    let mut manager = Manager::default();
    let iri = manager.new_assignment_iri(manager_iri);
    manager.assignments.push(Assignment {
        iri: iri.clone(),
        assigns: format!("{TREES}#ProjectsTree"),
        manages: "https://pod.example/data/".into(),
        root: iri.clone(),
        focus: Some("https://pod.example/data/#it".into()),
        shape: Some(format!("{SHAPES}#Project")),
    });
    assert_eq!(
        manager.new_assignment_iri(manager_iri),
        format!("{manager_iri}#assignment2")
    );
    let graph = turtle(&manager.to_turtle(), manager_iri);
    let read = Manager::from_graph(&graph, manager_iri, "https://pod.example/data/").unwrap();
    assert_eq!(read, manager);
    let e = Manager::from_graph(&graph, manager_iri, "https://pod.example/other/").unwrap_err();
    assert!(e.to_string().contains("manages"), "{e}");
    for (doc, message) in [
        (
            "<> <https://w3id.org/shapetrees#hasAssignment> <#a>. <#a> <https://w3id.org/shapetrees#manages> <x>.",
            "st:assigns",
        ),
        (
            "<> <https://w3id.org/shapetrees#hasAssignment> <#a>. <#a> <https://w3id.org/shapetrees#assigns> <x>.",
            "st:manages",
        ),
        (
            "<> <https://w3id.org/shapetrees#hasAssignment> <#a>. <#a> <https://w3id.org/shapetrees#assigns> <x>; <https://w3id.org/shapetrees#manages> <https://pod.example/data/>.",
            "st:hasRootAssignment",
        ),
    ] {
        let graph = turtle(doc, manager_iri);
        let e = Manager::from_graph(&graph, manager_iri, "https://pod.example/data/").unwrap_err();
        assert!(e.to_string().contains(message), "{message}: {e}");
    }
    assert_eq!(document_of("https://a.example/x#y"), "https://a.example/x");
}

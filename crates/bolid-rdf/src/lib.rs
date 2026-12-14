//! RDF formats for Bolid: parsing and serialization of every concrete syntax
//! the Solid specifications use (Turtle, JSON-LD, N-Triples, N-Quads, TriG,
//! N3 and RDF/XML).
//!
//! Documents are kept as datasets. Formats without named graphs receive the
//! default graph only, as RDF 1.1 Concepts §4 expects of a consumer that
//! wants a graph from a dataset.

use oxrdf::{GraphNameRef, Quad, Triple};
use oxrdfio::{JsonLdProfileSet, RdfFormat, RdfParser, RdfSerializer};

/// A concrete RDF syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    Turtle,
    JsonLd,
    NTriples,
    NQuads,
    TriG,
    N3,
    RdfXml,
}

impl Format {
    /// Every format, in the server's order of preference for content
    /// negotiation. Turtle and JSON-LD come first because the Solid Protocol
    /// requires them.
    pub const ALL: [Format; 7] = [
        Format::Turtle,
        Format::JsonLd,
        Format::NTriples,
        Format::NQuads,
        Format::TriG,
        Format::RdfXml,
        Format::N3,
    ];

    /// The registered media type.
    pub const fn media_type(self) -> &'static str {
        match self {
            Format::Turtle => "text/turtle",
            Format::JsonLd => "application/ld+json",
            Format::NTriples => "application/n-triples",
            Format::NQuads => "application/n-quads",
            Format::TriG => "application/trig",
            Format::N3 => "text/n3",
            Format::RdfXml => "application/rdf+xml",
        }
    }

    /// A short name, used for diagnostics and entity-tag suffixes.
    pub const fn short_name(self) -> &'static str {
        match self {
            Format::Turtle => "ttl",
            Format::JsonLd => "jsonld",
            Format::NTriples => "nt",
            Format::NQuads => "nq",
            Format::TriG => "trig",
            Format::N3 => "n3",
            Format::RdfXml => "rdf",
        }
    }

    /// Whether the syntax can carry named graphs.
    pub const fn supports_datasets(self) -> bool {
        matches!(self, Format::JsonLd | Format::NQuads | Format::TriG)
    }

    /// The format of a `Content-Type` value, ignoring parameters and case.
    ///
    /// Only registered RDF media types count: `application/json`,
    /// `text/plain` and `application/xml` are not treated as RDF, so such
    /// documents are stored as opaque bytes.
    pub fn from_media_type(content_type: &str) -> Option<Format> {
        let essence = content_type.split(';').next()?.trim();
        Format::ALL
            .into_iter()
            .find(|f| f.media_type().eq_ignore_ascii_case(essence))
    }

    fn oxrdfio(self) -> RdfFormat {
        match self {
            Format::Turtle => RdfFormat::Turtle,
            Format::JsonLd => RdfFormat::JsonLd {
                profile: JsonLdProfileSet::empty(),
            },
            Format::NTriples => RdfFormat::NTriples,
            Format::NQuads => RdfFormat::NQuads,
            Format::TriG => RdfFormat::TriG,
            Format::N3 => RdfFormat::N3,
            Format::RdfXml => RdfFormat::RdfXml,
        }
    }
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.oxrdfio().name())
    }
}

/// Why a document could not be parsed or serialized.
#[derive(Debug, thiserror::Error)]
pub enum RdfError {
    #[error("invalid {format}: {message}")]
    Syntax { format: Format, message: String },
    #[error("invalid base IRI {0}")]
    BaseIri(String),
    #[error("cannot write {format}: {message}")]
    Serialize { format: Format, message: String },
}

/// An RDF dataset together with the prefixes it was written with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Document {
    pub quads: Vec<Quad>,
    pub prefixes: Vec<(String, String)>,
}

impl Document {
    /// A document holding triples in the default graph.
    pub fn from_triples(triples: impl IntoIterator<Item = Triple>) -> Self {
        Self {
            quads: triples
                .into_iter()
                .map(|t| t.in_graph(oxrdf::GraphName::DefaultGraph))
                .collect(),
            prefixes: Vec::new(),
        }
    }

    /// Adds a prefix to use when serializing.
    #[must_use]
    pub fn with_prefix(mut self, name: &str, iri: &str) -> Self {
        self.prefixes.push((name.to_owned(), iri.to_owned()));
        self
    }

    /// Whether any quad is outside the default graph.
    pub fn has_named_graphs(&self) -> bool {
        self.quads.iter().any(|q| !q.graph_name.is_default_graph())
    }
}

/// Parses `bytes` in `format`, resolving relative IRIs against `base_iri`.
///
/// JSON-LD remote contexts are not fetched: a document that needs one is
/// rejected rather than making the server issue requests on a client's
/// behalf.
pub fn parse(bytes: &[u8], format: Format, base_iri: &str) -> Result<Document, RdfError> {
    parse_with_contexts(bytes, format, base_iri, &[])
}

/// Like [`parse`], with JSON-LD contexts known in advance: `contexts` maps
/// context URLs to their JSON-LD documents. Other remote contexts are still
/// refused.
pub fn parse_with_contexts(
    bytes: &[u8],
    format: Format,
    base_iri: &str,
    contexts: &[(&str, &str)],
) -> Result<Document, RdfError> {
    let parser = RdfParser::from_format(format.oxrdfio())
        .with_base_iri(base_iri)
        .map_err(|_| RdfError::BaseIri(base_iri.to_owned()))?;
    let mut parser = parser.for_slice(bytes);
    if !contexts.is_empty() {
        let contexts: Vec<(String, String)> = contexts
            .iter()
            .map(|(url, doc)| ((*url).to_owned(), (*doc).to_owned()))
            .collect();
        parser = parser.with_document_loader(move |url| {
            let (url, document) = contexts
                .iter()
                .find(|(known, _)| *known == url)
                .ok_or_else(|| format!("remote JSON-LD contexts are not fetched: {url}"))?;
            Ok(oxrdfio::LoadedDocument {
                url: url.clone(),
                content: document.as_bytes().to_vec(),
                format: RdfFormat::JsonLd {
                    profile: JsonLdProfileSet::empty(),
                },
            })
        });
    }
    let mut quads = Vec::new();
    for quad in parser.by_ref() {
        quads.push(quad.map_err(|e| RdfError::Syntax {
            format,
            message: e.to_string(),
        })?);
    }
    let prefixes = parser
        .prefixes()
        .map(|(name, iri)| (name.to_owned(), iri.to_owned()))
        .collect();
    Ok(Document { quads, prefixes })
}

/// Serializes `document` in `format`. Formats without named graphs get the
/// default graph only.
pub fn serialize(document: &Document, format: Format) -> Result<Vec<u8>, RdfError> {
    let err = |message: String| RdfError::Serialize { format, message };
    let mut serializer = RdfSerializer::from_format(format.oxrdfio());
    for (name, iri) in &document.prefixes {
        // A prefix the serializer rejects is only lost as an abbreviation.
        if let Ok(s) = serializer.clone().with_prefix(name, iri) {
            serializer = s;
        }
    }
    let mut writer = serializer.for_writer(Vec::new());
    for quad in &document.quads {
        if !format.supports_datasets() && quad.graph_name.as_ref() != GraphNameRef::DefaultGraph {
            continue;
        }
        writer
            .serialize_quad(quad)
            .map_err(|e| err(e.to_string()))?;
    }
    writer.finish().map_err(|e| err(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxrdf::{GraphName, Literal, NamedNode};

    const BASE: &str = "http://pod.example/doc";

    fn node(iri: &str) -> NamedNode {
        NamedNode::new(iri).unwrap()
    }

    fn sample() -> Document {
        Document::from_triples([
            Triple::new(
                node("http://pod.example/doc#it"),
                node("http://schema.org/name"),
                Literal::new_simple_literal("Bolid \"pod\""),
            ),
            Triple::new(
                node("http://pod.example/doc#it"),
                node("http://www.w3.org/1999/02/22-rdf-syntax-ns#type"),
                node("http://schema.org/Thing"),
            ),
        ])
        .with_prefix("schema", "http://schema.org/")
    }

    fn sorted(mut quads: Vec<Quad>) -> Vec<String> {
        quads.sort_by_key(ToString::to_string);
        quads.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn every_format_round_trips() {
        let doc = sample();
        for format in Format::ALL {
            let bytes = serialize(&doc, format).unwrap();
            let back = parse(&bytes, format, BASE).unwrap();
            assert_eq!(
                sorted(back.quads),
                sorted(doc.quads.clone()),
                "{format}: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }

    #[test]
    fn relative_iris_resolve_against_the_base() {
        let doc = parse(b"<#it> a <Thing> .", Format::Turtle, BASE).unwrap();
        assert_eq!(
            doc.quads[0].subject.to_string(),
            "<http://pod.example/doc#it>"
        );
        assert_eq!(
            doc.quads[0].object.to_string(),
            "<http://pod.example/Thing>"
        );
    }

    #[test]
    fn prefixes_are_kept() {
        let doc = parse(
            b"@prefix ex: <http://example.org/> . ex:a ex:b ex:c .",
            Format::Turtle,
            BASE,
        )
        .unwrap();
        assert_eq!(doc.prefixes, [("ex".into(), "http://example.org/".into())]);
        let ttl = String::from_utf8(serialize(&doc, Format::Turtle).unwrap()).unwrap();
        assert!(ttl.contains("ex:a ex:b ex:c"), "{ttl}");
    }

    #[test]
    fn syntax_errors_name_the_format() {
        let err = parse(b"<a> <b> .", Format::Turtle, BASE).unwrap_err();
        assert!(err.to_string().starts_with("invalid Turtle"), "{err}");
        let err = parse(b"{\"@id\": ", Format::JsonLd, BASE).unwrap_err();
        assert!(err.to_string().starts_with("invalid JSON-LD"), "{err}");
    }

    #[test]
    fn bad_base_is_reported() {
        assert!(matches!(
            parse(b"", Format::Turtle, "not an iri"),
            Err(RdfError::BaseIri(_))
        ));
    }

    #[test]
    fn known_contexts_are_used() {
        let json = br#"{"@context": "https://example.org/ctx", "@id": "x", "name": "y"}"#;
        let contexts = [(
            "https://example.org/ctx",
            r#"{"@context": {"name": "http://schema.org/name"}}"#,
        )];
        let doc = parse_with_contexts(json, Format::JsonLd, BASE, &contexts).unwrap();
        assert_eq!(doc.quads.len(), 1);
        let other = br#"{"@context": "https://example.org/other", "@id": "x", "name": "y"}"#;
        assert!(parse_with_contexts(other, Format::JsonLd, BASE, &contexts).is_err());
    }

    #[test]
    fn remote_json_ld_contexts_are_not_fetched() {
        let json = br#"{"@context": "https://example.org/ctx.jsonld", "@id": "x", "name": "y"}"#;
        assert!(parse(json, Format::JsonLd, BASE).is_err());
    }

    #[test]
    fn named_graphs_survive_dataset_formats_only() {
        let json = br#"{
          "@context": {"ex": "http://example.org/ns/"},
          "@id": "ex:test", "@type": "ex:Graph",
          "@graph": {"@id": "ex:naughty", "@type": "ex:Trial"}
        }"#;
        let doc = parse(json, Format::JsonLd, BASE).unwrap();
        assert!(doc.has_named_graphs());
        for format in [Format::JsonLd, Format::TriG, Format::NQuads] {
            let back = parse(&serialize(&doc, format).unwrap(), format, BASE).unwrap();
            assert_eq!(sorted(back.quads), sorted(doc.quads.clone()), "{format}");
        }
        let ttl = parse(
            &serialize(&doc, Format::Turtle).unwrap(),
            Format::Turtle,
            BASE,
        )
        .unwrap();
        assert!(!ttl.has_named_graphs());
        let default: Vec<Quad> = doc
            .quads
            .iter()
            .filter(|q| q.graph_name == GraphName::DefaultGraph)
            .cloned()
            .collect();
        assert_eq!(sorted(ttl.quads), sorted(default));
    }

    #[test]
    fn media_types_are_strict() {
        assert_eq!(
            Format::from_media_type("text/turtle; charset=utf-8"),
            Some(Format::Turtle)
        );
        assert_eq!(
            Format::from_media_type("Application/LD+JSON; profile=\"x\""),
            Some(Format::JsonLd)
        );
        for t in ["application/json", "text/plain", "application/xml", ""] {
            assert_eq!(Format::from_media_type(t), None, "{t}");
        }
        for f in Format::ALL {
            assert_eq!(Format::from_media_type(f.media_type()), Some(f));
            assert!(!f.short_name().is_empty());
        }
    }

    #[test]
    fn n3_is_parsed_and_written_as_its_turtle_subset() {
        let doc = parse(b"<#a> <#b> <#c> .", Format::N3, BASE).unwrap();
        assert_eq!(doc.quads.len(), 1);
        let n3 = serialize(&doc, Format::N3).unwrap();
        assert_eq!(parse(&n3, Format::N3, BASE).unwrap().quads, doc.quads);
    }
}

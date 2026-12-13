//! Small Turtle I/O helpers.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use oxrdf::{Graph, Triple};
use oxttl::{TurtleParser, TurtleSerializer};

/// Parses a Turtle file into a graph.
pub fn read_turtle(path: &Path) -> Result<Graph> {
    let file =
        std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let base = format!("file://{}", path.display());
    let mut graph = Graph::new();
    for triple in TurtleParser::new()
        .with_base_iri(base)?
        .for_reader(std::io::BufReader::new(file))
    {
        graph.insert(&triple.with_context(|| format!("invalid Turtle in {}", path.display()))?);
    }
    Ok(graph)
}

/// Writes triples as Turtle with the given prefixes.
pub fn write_turtle<W: Write>(
    writer: W,
    prefixes: &[(&str, &str)],
    triples: &[Triple],
) -> Result<W> {
    let mut serializer = TurtleSerializer::new();
    for (name, iri) in prefixes {
        serializer = serializer.with_prefix(*name, *iri)?;
    }
    let mut serializer = serializer.for_writer(writer);
    for triple in triples {
        serializer.serialize_triple(triple)?;
    }
    Ok(serializer.finish()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxrdf::{Literal, NamedNode};

    fn scratch(name: &str, contents: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("bolid-spec-rdf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn written_turtle_uses_prefixes_and_reads_back() {
        let triple = Triple::new(
            NamedNode::new("http://example.org/s").unwrap(),
            NamedNode::new("http://example.org/p").unwrap(),
            Literal::new_simple_literal("o"),
        );
        let bytes = write_turtle(
            Vec::new(),
            &[("ex", "http://example.org/")],
            std::slice::from_ref(&triple),
        )
        .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.starts_with("@prefix ex: <http://example.org/> ."),
            "{text}"
        );
        assert!(text.contains("ex:s ex:p \"o\""), "{text}");

        let graph = read_turtle(&scratch("roundtrip.ttl", &text)).unwrap();
        assert_eq!(graph.len(), 1);
        assert!(graph.contains(&triple));
    }

    #[test]
    fn relative_iris_resolve_against_the_file() {
        let path = scratch("relative.ttl", "<#a> <#b> <#c> .\n");
        let graph = read_turtle(&path).unwrap();
        let subject = graph.iter().next().unwrap().subject.to_string();
        assert_eq!(subject, format!("<file://{}#a>", path.display()));
    }

    #[test]
    fn invalid_prefix_iri_is_an_error() {
        assert!(write_turtle(Vec::new(), &[("ex", "not an iri")], &[]).is_err());
    }

    #[test]
    fn missing_and_invalid_files_are_errors() {
        let err = read_turtle(std::path::Path::new("/nonexistent.ttl")).unwrap_err();
        assert!(err.to_string().starts_with("cannot open /nonexistent.ttl"));

        let path = scratch("invalid.ttl", "this is not turtle");
        let err = read_turtle(&path).unwrap_err();
        assert!(err.to_string().starts_with("invalid Turtle in"), "{err:#}");
    }
}

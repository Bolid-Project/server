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

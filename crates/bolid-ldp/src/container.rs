//! Container representations.

use bolid_vocab::{ldp, pim, rdf};
use oxrdf::{NamedNode, Triple};
use oxttl::TurtleSerializer;

use crate::ResourcePath;

/// A member listed in a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub path: ResourcePath,
}

/// Containment triples (`ldp:contains`) and types for a container.
pub fn triples(base_url: &str, container: &ResourcePath, members: &[Member]) -> Vec<Triple> {
    let subject = NamedNode::new_unchecked(container.to_iri(base_url));
    let mut out = vec![
        Triple::new(subject.clone(), rdf::TYPE, ldp::BASIC_CONTAINER),
        Triple::new(subject.clone(), rdf::TYPE, ldp::CONTAINER),
        Triple::new(subject.clone(), rdf::TYPE, ldp::RESOURCE),
    ];
    if container.is_root() {
        out.push(Triple::new(subject.clone(), rdf::TYPE, pim::STORAGE));
    }
    for member in members {
        let object = NamedNode::new_unchecked(member.path.to_iri(base_url));
        out.push(Triple::new(subject.clone(), ldp::CONTAINS, object.clone()));
        let kind = if member.path.is_container() {
            ldp::BASIC_CONTAINER
        } else {
            ldp::RESOURCE
        };
        out.push(Triple::new(object, rdf::TYPE, kind));
    }
    out
}

/// Container representation as Turtle.
pub fn to_turtle(base_url: &str, container: &ResourcePath, members: &[Member]) -> String {
    let serializer = TurtleSerializer::new()
        .with_prefix("ldp", ldp::NS)
        .and_then(|s| s.with_prefix("pim", pim::NS))
        .expect("static prefixes are valid");
    let mut writer = serializer.for_writer(Vec::new());
    for triple in triples(base_url, container, members) {
        writer
            .serialize_triple(&triple)
            .expect("writing to a Vec cannot fail");
    }
    let bytes = writer.finish().expect("writing to a Vec cannot fail");
    String::from_utf8(bytes).expect("Turtle output is UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_members_with_types() {
        let container = ResourcePath::parse("/a/").unwrap();
        let members = [
            Member {
                path: ResourcePath::parse("/a/b/").unwrap(),
            },
            Member {
                path: ResourcePath::parse("/a/c.txt").unwrap(),
            },
        ];
        let ttl = to_turtle("http://x/", &container, &members);
        assert!(ttl.contains("ldp:contains <http://x/a/b/>"), "{ttl}");
        assert!(ttl.contains("<http://x/a/c.txt>"), "{ttl}");
        assert!(!ttl.contains("pim:Storage"), "{ttl}");
    }

    #[test]
    fn root_is_a_storage() {
        let ttl = to_turtle("http://x/", &ResourcePath::root(), &[]);
        assert!(ttl.contains("pim:Storage"), "{ttl}");
    }
}

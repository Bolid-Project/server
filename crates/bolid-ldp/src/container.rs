//! Container representations.

use bolid_vocab::{ldp, pim, rdf};
use oxrdf::{NamedNode, Triple};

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

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(base: &str, container: &ResourcePath, members: &[Member]) -> Vec<String> {
        triples(base, container, members)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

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
        let t = lines("http://x/", &container, &members);
        let contains = format!("<http://x/a/> <{}> <http://x/a/b/>", ldp::CONTAINS.as_str());
        assert!(t.contains(&contains), "{t:?}");
        let typed = format!(
            "<http://x/a/c.txt> <{}> <{}>",
            rdf::TYPE.as_str(),
            ldp::RESOURCE.as_str()
        );
        assert!(t.contains(&typed), "{t:?}");
        assert!(
            !t.iter().any(|l| l.contains(pim::STORAGE.as_str())),
            "{t:?}"
        );
    }

    #[test]
    fn root_is_a_storage() {
        let t = lines("http://x/", &ResourcePath::root(), &[]);
        assert!(t.iter().any(|l| l.contains(pim::STORAGE.as_str())), "{t:?}");
    }
}

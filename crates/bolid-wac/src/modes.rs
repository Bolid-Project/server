//! Access modes (WAC §4.3).

use std::fmt;
use std::ops::{BitAnd, BitOr, BitOrAssign};

use bolid_vocab::acl;
use oxrdf::NamedNodeRef;

/// A set of access modes. `acl:Write` implies `acl:Append`, so a set that
/// holds Write always holds Append too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct Modes(u8);

impl Modes {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1);
    pub const APPEND: Self = Self(2);
    /// Write, with the Append it implies.
    pub const WRITE: Self = Self(4 | 2);
    pub const CONTROL: Self = Self(8);
    pub const ALL: Self = Self(15);

    /// The mode an `acl:mode` object names, if it is one of the four.
    pub fn from_iri(iri: NamedNodeRef<'_>) -> Option<Self> {
        [
            (acl::READ, Self::READ),
            (acl::APPEND, Self::APPEND),
            (acl::WRITE, Self::WRITE),
            (acl::CONTROL, Self::CONTROL),
        ]
        .into_iter()
        .find_map(|(term, mode)| (term == iri).then_some(mode))
    }

    /// Whether every mode in `other` is in `self`.
    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for Modes {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for Modes {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for Modes {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// Access-mode tokens as the `WAC-Allow` header writes them (WAC §6.1),
/// separated by spaces, e.g. `read write append`.
impl fmt::Display for Modes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = [
            (Self(1), "read"),
            (Self(4), "write"),
            (Self(2), "append"),
            (Self(8), "control"),
        ];
        let mut first = true;
        for (mode, name) in names {
            if self.contains(mode) {
                if !first {
                    f.write_str(" ")?;
                }
                f.write_str(name)?;
                first = false;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_implies_append() {
        assert!(Modes::WRITE.contains(Modes::APPEND));
        assert!(!Modes::APPEND.contains(Modes::WRITE));
    }

    #[test]
    fn modes_come_from_acl_terms() {
        assert_eq!(Modes::from_iri(acl::READ), Some(Modes::READ));
        assert_eq!(Modes::from_iri(acl::CONTROL), Some(Modes::CONTROL));
        assert_eq!(Modes::from_iri(acl::AGENT), None);
    }

    #[test]
    fn display_lists_header_tokens() {
        assert_eq!(Modes::ALL.to_string(), "read write append control");
        assert_eq!((Modes::READ | Modes::APPEND).to_string(), "read append");
        assert_eq!(Modes::NONE.to_string(), "");
        assert_eq!((Modes::ALL & Modes::READ), Modes::READ);
        assert!(Modes::NONE.is_empty());
    }
}

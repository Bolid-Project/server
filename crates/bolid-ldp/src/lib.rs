//! Resource semantics from the Solid Protocol and LDP, independent of HTTP
//! framework and storage.

pub mod accept;
pub mod conditional;
pub mod container;
pub mod headers;
pub mod path;
pub mod slug;

pub use path::{AuxiliaryKind, PathError, ResourcePath};

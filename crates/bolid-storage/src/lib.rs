//! Resource storage.
//!
//! [`FsStore`] keeps resources on the local filesystem:
//!
//! - a container is a directory, a document is a file;
//! - every name on disk is percent-encoded (only `[A-Za-z0-9-._~]` stay
//!   literal), so no resource name can clash with the server's own files;
//! - metadata lives next to the data: `<name>!meta` for a document and
//!   `!meta` inside a container's directory. `!` never appears in an encoded
//!   name.
//!
//! Writes go to a temporary file first and are renamed into place, so a crash
//! never leaves a half-written resource. Writes are serialised by a
//! store-wide lock. Callers that need a precondition check and a write to be
//! atomic, or reads that see a consistent version, must coordinate above the
//! store (the server holds a read/write lock per request).

mod fs;

pub use fs::FsStore;

use std::time::SystemTime;

use bolid_ldp::ResourcePath;
use serde::{Deserialize, Serialize};

/// What is known about a document.
///
/// Only the content type is stored in the sidecar. The entity tag, size and
/// modification time come from the data file itself, so they always describe
/// the bytes on disk, even after a crash between writing data and metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentMeta {
    pub content_type: String,
    /// Strong entity tag, including quotes.
    pub etag: String,
    pub modified: SystemTime,
    pub size: u64,
}

/// The part of [`DocumentMeta`] kept in the sidecar file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredDocumentMeta {
    pub content_type: String,
}

/// Metadata kept for a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerMeta {
    pub modified: SystemTime,
}

/// What a path currently refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Document(DocumentMeta),
    Container(ContainerMeta),
}

/// Result of a write that may create the resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteOutcome {
    Created,
    Replaced,
}

/// Result of a delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteOutcome {
    Deleted,
    NotFound,
    /// The container still has members.
    NotEmpty,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The write clashes with what exists, e.g. `/foo` exists and `/foo/` was
    /// requested, or an ancestor of the target is a document.
    #[error("conflict: {0}")]
    Conflict(String),
    /// A path segment is too long to store once encoded.
    #[error("name too long: {0}")]
    NameTooLong(String),
    #[error("corrupt metadata for {path}: {source}")]
    CorruptMeta {
        path: String,
        source: serde_json::Error,
    },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T, E = StoreError> = std::result::Result<T, E>;

/// Helper for callers: the paths of a container's members.
pub type Members = Vec<ResourcePath>;

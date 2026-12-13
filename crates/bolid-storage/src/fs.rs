use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use bolid_ldp::ResourcePath;
use bytes::Bytes;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use tokio::sync::Mutex;

use crate::{
    ContainerMeta, DeleteOutcome, DocumentMeta, Entry, Members, Result, StoreError,
    StoredDocumentMeta, WriteOutcome,
};

/// Everything except unreserved characters is encoded, so `!` (used for
/// metadata file names) never appears in an encoded resource name.
const ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

const META: &str = "!meta";

/// Most filesystems cap a path component at 255 bytes; leave room for the
/// `!meta` sidecar suffix.
const MAX_ENCODED_SEGMENT: usize = 255 - META.len();
const TMP_PREFIX: &str = "!tmp-";

/// Filesystem-backed store. See the crate docs for the layout.
#[derive(Debug)]
pub struct FsStore {
    root: PathBuf,
    write_lock: Mutex<()>,
}

impl FsStore {
    /// Opens (and creates if needed) a store rooted at `root`.
    pub async fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        tokio::fs::create_dir_all(&root).await?;
        let store = Self {
            root,
            write_lock: Mutex::new(()),
        };
        let root_meta = store.container_meta_file(&ResourcePath::root());
        if !exists(&root_meta).await? {
            store.write_container_meta(&ResourcePath::root()).await?;
        }
        Ok(store)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// What exists at exactly this path (respecting slash semantics).
    pub async fn get(&self, path: &ResourcePath) -> Result<Option<Entry>> {
        if !storable(path) {
            return Ok(None);
        }
        if path.is_container() {
            let dir = self.data_path(path);
            if !is_dir(&dir).await? {
                return Ok(None);
            }
            let meta = read_meta::<ContainerMeta>(&self.container_meta_file(path), path).await?;
            let meta = match meta {
                Some(m) => m,
                None => ContainerMeta {
                    modified: tokio::fs::metadata(&dir).await?.modified()?,
                },
            };
            Ok(Some(Entry::Container(meta)))
        } else {
            let file = self.data_path(path);
            let Some(meta) = self.document_meta(path, &file).await? else {
                return Ok(None);
            };
            Ok(Some(Entry::Document(meta)))
        }
    }

    async fn document_meta(
        &self,
        path: &ResourcePath,
        file: &Path,
    ) -> Result<Option<DocumentMeta>> {
        let md = match tokio::fs::metadata(file).await {
            Ok(md) if md.is_file() => md,
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == ErrorKind::NotFound || e.kind() == ErrorKind::NotADirectory => {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        // Data without metadata was written outside the server.
        let content_type = read_meta::<StoredDocumentMeta>(&self.document_meta_file(path), path)
            .await?
            .map_or_else(|| "application/octet-stream".to_owned(), |m| m.content_type);
        Ok(Some(DocumentMeta {
            content_type,
            etag: etag_for(&md)?,
            modified: md.modified()?,
            size: md.len(),
        }))
    }

    /// Whether the same name exists with the other slash semantics.
    pub async fn exists_with_other_kind(&self, path: &ResourcePath) -> Result<bool> {
        match path.with_other_kind() {
            Some(other) => Ok(self.get(&other).await?.is_some()),
            None => Ok(false),
        }
    }

    /// Reads a document's body.
    pub async fn read(&self, path: &ResourcePath) -> Result<Option<Bytes>> {
        debug_assert!(!path.is_container());
        if !storable(path) {
            return Ok(None);
        }
        match tokio::fs::read(self.data_path(path)).await {
            Ok(bytes) => Ok(Some(Bytes::from(bytes))),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Members of a container, sorted, excluding auxiliary resources.
    pub async fn members(&self, container: &ResourcePath) -> Result<Members> {
        let mut out = Vec::new();
        if !storable(container) {
            return Ok(out);
        }
        let mut entries = match tokio::fs::read_dir(self.data_path(container)).await {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.into()),
        };
        while let Some(entry) = entries.next_entry().await? {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.contains('!') {
                continue;
            }
            let Ok(decoded) = percent_decode_str(&name).decode_utf8() else {
                continue;
            };
            let is_dir = entry.file_type().await?.is_dir();
            let child = container.child(&decoded, is_dir);
            if child.auxiliary_kind().is_none() {
                out.push(child);
            }
        }
        out.sort();
        Ok(out)
    }

    /// Creates or replaces a document, creating missing ancestor containers.
    pub async fn put_document(
        &self,
        path: &ResourcePath,
        content_type: &str,
        body: Bytes,
    ) -> Result<(WriteOutcome, DocumentMeta)> {
        debug_assert!(!path.is_container());
        let _guard = self.write_lock.lock().await;
        self.check_can_create(path).await?;
        self.create_ancestors(path).await?;

        let file = self.data_path(path);
        let outcome = if is_file(&file).await? {
            WriteOutcome::Replaced
        } else {
            WriteOutcome::Created
        };
        let stored = StoredDocumentMeta {
            content_type: content_type.to_owned(),
        };
        // Metadata first: a crash before the data rename leaves the old bytes
        // with the new content type, never new bytes described as the old ones.
        write_atomic(
            &self.document_meta_file(path),
            &serde_json::to_vec(&stored).expect("metadata serialises"),
        )
        .await?;
        write_atomic(&file, &body).await?;
        let meta = self.document_meta(path, &file).await?.ok_or_else(|| {
            std::io::Error::new(ErrorKind::NotFound, "document vanished after write")
        })?;
        if outcome == WriteOutcome::Created {
            if let Some(parent) = path.parent() {
                self.write_container_meta(&parent).await?;
            }
        }
        Ok((outcome, meta))
    }

    /// Creates a container (and missing ancestors). Returns `Replaced` if it
    /// already existed, in which case nothing changes.
    pub async fn create_container(&self, path: &ResourcePath) -> Result<WriteOutcome> {
        debug_assert!(path.is_container());
        let _guard = self.write_lock.lock().await;
        if is_dir(&self.data_path(path)).await? {
            return Ok(WriteOutcome::Replaced);
        }
        self.check_can_create(path).await?;
        self.create_ancestors(path).await?;
        tokio::fs::create_dir(self.data_path(path)).await?;
        self.write_container_meta(path).await?;
        if let Some(parent) = path.parent() {
            self.write_container_meta(&parent).await?;
        }
        Ok(WriteOutcome::Created)
    }

    /// Picks a member name for a POST: `preferred` if free (under both slash
    /// semantics), else `preferred` with a random suffix, else a UUID.
    pub async fn free_name(
        &self,
        container: &ResourcePath,
        preferred: Option<&str>,
    ) -> Result<String> {
        if let Some(name) = preferred {
            if !self.name_taken(container, name).await? {
                return Ok(name.to_owned());
            }
            let candidate = format!("{name}-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
            if !self.name_taken(container, &candidate).await? {
                return Ok(candidate);
            }
        }
        loop {
            let candidate = uuid::Uuid::new_v4().to_string();
            if !self.name_taken(container, &candidate).await? {
                return Ok(candidate);
            }
        }
    }

    async fn name_taken(&self, container: &ResourcePath, name: &str) -> Result<bool> {
        let file = self.data_path(&container.child(name, false));
        Ok(exists(&file).await?)
    }

    /// Deletes a resource and its auxiliary resources. Containers must be
    /// empty apart from auxiliary resources. The root cannot be deleted.
    pub async fn delete(&self, path: &ResourcePath) -> Result<DeleteOutcome> {
        let _guard = self.write_lock.lock().await;
        if !storable(path) {
            return Ok(DeleteOutcome::NotFound);
        }
        if path.is_container() {
            let dir = self.data_path(path);
            if !is_dir(&dir).await? {
                return Ok(DeleteOutcome::NotFound);
            }
            if !self.members(path).await?.is_empty() {
                return Ok(DeleteOutcome::NotEmpty);
            }
            tokio::fs::remove_dir_all(&dir).await?;
        } else {
            let file = self.data_path(path);
            if !is_file(&file).await? {
                return Ok(DeleteOutcome::NotFound);
            }
            remove_if_exists(&file).await?;
            remove_if_exists(&self.document_meta_file(path)).await?;
            for kind in [
                bolid_ldp::AuxiliaryKind::Acl,
                bolid_ldp::AuxiliaryKind::Description,
            ] {
                // `x.acl/` could be a container; only a document is auxiliary.
                if let Some(aux) = path.auxiliary(kind) {
                    if is_file(&self.data_path(&aux)).await? {
                        remove_if_exists(&self.data_path(&aux)).await?;
                        remove_if_exists(&self.document_meta_file(&aux)).await?;
                    }
                }
            }
        }
        if let Some(parent) = path.parent() {
            self.write_container_meta(&parent).await?;
        }
        Ok(DeleteOutcome::Deleted)
    }

    /// Fails if a name is too long to store, an ancestor is a document, or
    /// the other slash variant exists.
    async fn check_can_create(&self, path: &ResourcePath) -> Result<()> {
        if let Some(segment) = path.segments().iter().find(|s| !segment_fits(s)) {
            return Err(StoreError::NameTooLong(format!(
                "{}… is longer than {MAX_ENCODED_SEGMENT} bytes once encoded",
                segment.chars().take(32).collect::<String>()
            )));
        }
        for ancestor in path.ancestors() {
            if let Some(as_doc) = ancestor.with_other_kind() {
                if is_file(&self.data_path(&as_doc)).await? {
                    return Err(StoreError::Conflict(format!(
                        "{as_doc} is a document, so {path} cannot be created under it"
                    )));
                }
            }
        }
        if self.exists_with_other_kind(path).await? {
            return Err(StoreError::Conflict(format!(
                "{} already exists",
                path.with_other_kind().expect("non-root")
            )));
        }
        Ok(())
    }

    async fn create_ancestors(&self, path: &ResourcePath) -> Result<()> {
        for ancestor in path.ancestors() {
            let dir = self.data_path(&ancestor);
            if !is_dir(&dir).await? {
                tokio::fs::create_dir(&dir).await?;
                self.write_container_meta(&ancestor).await?;
                if let Some(parent) = ancestor.parent() {
                    self.write_container_meta(&parent).await?;
                }
            }
        }
        Ok(())
    }

    async fn write_container_meta(&self, path: &ResourcePath) -> Result<()> {
        let meta = ContainerMeta {
            modified: SystemTime::now(),
        };
        write_atomic(
            &self.container_meta_file(path),
            &serde_json::to_vec(&meta).expect("metadata serialises"),
        )
        .await
    }

    fn data_path(&self, path: &ResourcePath) -> PathBuf {
        let mut out = self.root.clone();
        for segment in path.segments() {
            out.push(encode(segment));
        }
        out
    }

    fn document_meta_file(&self, path: &ResourcePath) -> PathBuf {
        let mut file = self.data_path(path).into_os_string();
        file.push(META);
        PathBuf::from(file)
    }

    fn container_meta_file(&self, path: &ResourcePath) -> PathBuf {
        self.data_path(path).join(META)
    }
}

fn encode(segment: &str) -> String {
    utf8_percent_encode(segment, ENCODE).to_string()
}

/// Entity tag from the data file's identity, size and modification time.
/// Every write renames a new file into place, so on Unix the inode alone
/// already changes with each version.
fn etag_for(md: &std::fs::Metadata) -> std::io::Result<String> {
    let mut hasher = DefaultHasher::new();
    md.len().hash(&mut hasher);
    md.modified()?.hash(&mut hasher);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        md.ino().hash(&mut hasher);
        md.dev().hash(&mut hasher);
    }
    Ok(format!("\"{:016x}-{:x}\"", hasher.finish(), md.len()))
}

async fn read_meta<T: serde::de::DeserializeOwned>(
    file: &Path,
    path: &ResourcePath,
) -> Result<Option<T>> {
    match tokio::fs::read(file).await {
        Ok(bytes) => {
            serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|source| StoreError::CorruptMeta {
                    path: path.to_string(),
                    source,
                })
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

async fn write_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
    let dir = target.parent().expect("store paths have a parent");
    let tmp = dir.join(format!("{TMP_PREFIX}{}", uuid::Uuid::new_v4().simple()));
    tokio::fs::write(&tmp, bytes).await?;
    if let Err(e) = tokio::fs::rename(&tmp, target).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e.into());
    }
    Ok(())
}

async fn remove_if_exists(file: &Path) -> Result<()> {
    match tokio::fs::remove_file(file).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

async fn exists(p: &Path) -> std::io::Result<bool> {
    tokio::fs::try_exists(p).await
}

async fn is_dir(p: &Path) -> std::io::Result<bool> {
    match tokio::fs::metadata(p).await {
        Ok(m) => Ok(m.is_dir()),
        Err(e) if e.kind() == ErrorKind::NotFound || e.kind() == ErrorKind::NotADirectory => {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Whether every name in the path fits in a file name with room for its
/// sidecar suffix. A path that does not can never have been created, so it is
/// reported as absent instead of surfacing the file system's error.
fn storable(path: &ResourcePath) -> bool {
    path.segments().iter().all(|s| segment_fits(s))
}

fn segment_fits(segment: &str) -> bool {
    encode(segment).len() <= MAX_ENCODED_SEGMENT
}

async fn is_file(p: &Path) -> std::io::Result<bool> {
    match tokio::fs::metadata(p).await {
        Ok(m) => Ok(m.is_file()),
        Err(e) if e.kind() == ErrorKind::NotFound || e.kind() == ErrorKind::NotADirectory => {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> ResourcePath {
        ResourcePath::parse(s).unwrap()
    }

    async fn store() -> (tempfile::TempDir, FsStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = FsStore::open(dir.path()).await.unwrap();
        (dir, store)
    }

    #[tokio::test]
    async fn root_exists_after_open() {
        let (_d, s) = store().await;
        assert!(matches!(
            s.get(&ResourcePath::root()).await.unwrap(),
            Some(Entry::Container(_))
        ));
        assert!(s.members(&ResourcePath::root()).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn put_creates_ancestors_and_lists_members() {
        let (_d, s) = store().await;
        let (outcome, meta) = s
            .put_document(&p("/a/b/c.txt"), "text/plain", Bytes::from_static(b"hi"))
            .await
            .unwrap();
        assert_eq!(outcome, WriteOutcome::Created);
        assert_eq!(meta.size, 2);
        assert_eq!(s.members(&p("/")).await.unwrap(), vec![p("/a/")]);
        assert_eq!(s.members(&p("/a/")).await.unwrap(), vec![p("/a/b/")]);
        assert_eq!(s.members(&p("/a/b/")).await.unwrap(), vec![p("/a/b/c.txt")]);
        assert_eq!(s.read(&p("/a/b/c.txt")).await.unwrap().unwrap(), "hi");
        let Some(Entry::Document(m)) = s.get(&p("/a/b/c.txt")).await.unwrap() else {
            panic!("expected document");
        };
        assert_eq!(m.content_type, "text/plain");
    }

    #[tokio::test]
    async fn replace_changes_etag() {
        let (_d, s) = store().await;
        let (_, m1) = s
            .put_document(&p("/x"), "text/plain", Bytes::from_static(b"1"))
            .await
            .unwrap();
        let (o, m2) = s
            .put_document(&p("/x"), "text/plain", Bytes::from_static(b"2"))
            .await
            .unwrap();
        assert_eq!(o, WriteOutcome::Replaced);
        assert_ne!(m1.etag, m2.etag);
    }

    #[tokio::test]
    async fn slash_semantics_conflicts() {
        let (_d, s) = store().await;
        s.put_document(&p("/foo"), "text/plain", Bytes::new())
            .await
            .unwrap();
        assert!(matches!(
            s.create_container(&p("/foo/")).await,
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            s.put_document(&p("/foo/bar"), "text/plain", Bytes::new())
                .await,
            Err(StoreError::Conflict(_))
        ));
        s.create_container(&p("/dir/")).await.unwrap();
        assert!(matches!(
            s.put_document(&p("/dir"), "text/plain", Bytes::new()).await,
            Err(StoreError::Conflict(_))
        ));
        assert!(s.get(&p("/foo/")).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn names_are_encoded_and_cannot_hit_metadata() {
        let (d, s) = store().await;
        s.put_document(&p("/x!meta"), "text/plain", Bytes::from_static(b"user"))
            .await
            .unwrap();
        s.put_document(&p("/x"), "text/plain", Bytes::from_static(b"other"))
            .await
            .unwrap();
        assert_eq!(s.read(&p("/x!meta")).await.unwrap().unwrap(), "user");
        assert!(d.path().join("x%21meta").exists());
        let mut members = s.members(&p("/")).await.unwrap();
        members.sort();
        assert_eq!(members, vec![p("/x"), p("/x!meta")]);
    }

    #[tokio::test]
    async fn auxiliary_resources_are_hidden_and_deleted_with_subject() {
        let (_d, s) = store().await;
        s.put_document(&p("/a/x"), "text/plain", Bytes::new())
            .await
            .unwrap();
        s.put_document(&p("/a/x.acl"), "text/turtle", Bytes::new())
            .await
            .unwrap();
        s.put_document(&p("/a/.acl"), "text/turtle", Bytes::new())
            .await
            .unwrap();
        assert_eq!(s.members(&p("/a/")).await.unwrap(), vec![p("/a/x")]);
        assert_eq!(s.delete(&p("/a/x")).await.unwrap(), DeleteOutcome::Deleted);
        assert!(s.get(&p("/a/x.acl")).await.unwrap().is_none());
        // Only the container's own ACL is left, so it counts as empty.
        assert_eq!(s.delete(&p("/a/")).await.unwrap(), DeleteOutcome::Deleted);
        assert!(s.get(&p("/a/")).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn container_named_like_an_acl_survives_document_delete() {
        let (_d, s) = store().await;
        s.put_document(&p("/x"), "text/plain", Bytes::new())
            .await
            .unwrap();
        s.create_container(&p("/x.acl/")).await.unwrap();
        assert_eq!(s.delete(&p("/x")).await.unwrap(), DeleteOutcome::Deleted);
        assert!(s.get(&p("/x.acl/")).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn etag_and_size_follow_the_data_file() {
        let (d, s) = store().await;
        let (_, written) = s
            .put_document(&p("/x"), "text/plain", Bytes::from_static(b"abc"))
            .await
            .unwrap();
        let Some(Entry::Document(read)) = s.get(&p("/x")).await.unwrap() else {
            panic!("expected document");
        };
        assert_eq!(written, read);
        // Data replaced behind the server's back: the tag must change.
        std::fs::write(d.path().join("x.tmp"), b"abcdef").unwrap();
        std::fs::rename(d.path().join("x.tmp"), d.path().join("x")).unwrap();
        let Some(Entry::Document(after)) = s.get(&p("/x")).await.unwrap() else {
            panic!("expected document");
        };
        assert_ne!(after.etag, read.etag);
        assert_eq!(after.size, 6);
    }

    #[tokio::test]
    async fn overlong_names_are_rejected_before_writing() {
        let (_d, s) = store().await;
        let long = format!("/{}", "a".repeat(MAX_ENCODED_SEGMENT + 1));
        let err = s
            .put_document(&p(&long), "text/plain", Bytes::new())
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::NameTooLong(_)));
        assert!(s.members(&p("/")).await.unwrap().is_empty());
        let fits = format!("/{}", "a".repeat(MAX_ENCODED_SEGMENT));
        s.put_document(&p(&fits), "text/plain", Bytes::new())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn non_empty_container_is_protected() {
        let (_d, s) = store().await;
        s.put_document(&p("/a/x"), "text/plain", Bytes::new())
            .await
            .unwrap();
        assert_eq!(s.delete(&p("/a/")).await.unwrap(), DeleteOutcome::NotEmpty);
        assert_eq!(
            s.delete(&p("/nope")).await.unwrap(),
            DeleteOutcome::NotFound
        );
    }

    #[tokio::test]
    async fn free_name_avoids_both_kinds() {
        let (_d, s) = store().await;
        s.create_container(&p("/c/foo/")).await.unwrap();
        let name = s.free_name(&p("/c/"), Some("foo")).await.unwrap();
        assert_ne!(name, "foo");
        assert!(name.starts_with("foo-"));
        assert_eq!(s.free_name(&p("/c/"), Some("bar")).await.unwrap(), "bar");
    }
}

//! Request handling for LDP resources (Solid Protocol §4 and §5), authorized
//! with Web Access Control.
//!
//! Each handler checks the access modes its operation needs before it
//! reveals anything about the target. A missing target is reported as 404
//! only to callers who may read it; others get the same 401 or 403 they
//! would get if it existed.

use axum::Extension;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use bolid_auth::Credentials;
use bolid_ldp::conditional::{self, Precondition};
use bolid_ldp::container::{self, Member};
use bolid_ldp::{AuxiliaryKind, ResourcePath, accept, headers as ldp_headers, slug};
use bolid_patch::{Patch, PatchError};
use bolid_rdf::{Document, Format};
use bolid_storage::{DeleteOutcome, DocumentMeta, Entry, FsStore, StoreError, WriteOutcome};
use bolid_vocab::{acl, ldp, pim};
use bolid_wac::{Access, Modes, Requester};
use oxrdf::{Dataset, QuadRef};

use crate::AppState;
use crate::changes::{self, Change};
use crate::config::AccessSystem;
#[cfg(feature = "shapetrees")]
use crate::shapetrees;
use crate::wac::{default_graph, requester};

pub async fn handle(
    State(state): State<AppState>,
    credentials: Option<Extension<Credentials>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = match ResourcePath::parse(uri.path()) {
        Ok(path) => path,
        Err(e) => return error(StatusCode::BAD_REQUEST, &format!("invalid path: {e}")),
    };
    let credentials = credentials.map_or(Credentials::Anonymous, |Extension(c)| c);
    let caller = Caller {
        who: requester(&credentials, &headers),
    };
    let lock = state.lock.clone();
    // Authorization runs under the same lock as the operation, so an ACL
    // cannot change between the check and the access.
    let result = match method {
        Method::GET | Method::HEAD => {
            let read = lock.read().await;
            let result = match caller.require(&state, &path, Modes::READ).await {
                Ok(access) => get(&state, &method, &path, &headers).await.map(|mut r| {
                    // server-wac-allow
                    set(r.headers_mut(), WAC_ALLOW, &access.header_value());
                    r
                }),
                Err(e) => Err(e),
            };
            drop(read);
            #[cfg(feature = "notifications")]
            let result = match result {
                Ok(r) => {
                    let who = crate::notify::subscriber_of(&caller.who);
                    Ok(crate::notify::prep(&state, &method, &path, who, &headers, r).await)
                }
                Err(e) => Err(e),
            };
            result
        }
        Method::PUT => {
            let _write = lock.write().await;
            put(&state, &caller, &path, &headers, body).await
        }
        Method::POST => {
            let _write = lock.write().await;
            post(&state, &caller, &path, &headers, body).await
        }
        Method::DELETE => {
            let _write = lock.write().await;
            delete(&state, &caller, &path, &headers).await
        }
        Method::OPTIONS => Ok(options(&state, &path)),
        Method::PATCH => {
            let _write = lock.write().await;
            patch(&state, &caller, &path, &headers, body).await
        }
        _ => Ok(method_not_allowed(&state, &path)),
    };
    let mut response = result.unwrap_or_else(|e| e.into_response());
    // Handlers that describe another resource (POST's new member) set their
    // own; everything else, errors included, describes the target.
    if !response.headers().contains_key(header::ALLOW) {
        add_resource_headers(response.headers_mut(), &state, &path);
    }
    response
}

const WAC_ALLOW: header::HeaderName = header::HeaderName::from_static("wac-allow");

/// Who is asking, as WAC sees it.
struct Caller<'a> {
    who: Requester<'a>,
}

impl Caller<'_> {
    /// Modes granted on `path` to the caller and to the public.
    async fn access(&self, state: &AppState, path: &ResourcePath) -> Result<Access, Failure> {
        Ok(state
            .access
            .access(&state.store, &state.base_url, path, &self.who)
            .await?)
    }

    /// Fails with 401 or 403 unless the caller has all of `needed` on `path`.
    async fn require(
        &self,
        state: &AppState,
        path: &ResourcePath,
        needed: Modes,
    ) -> Result<Access, Failure> {
        let access = self.access(state, path).await?;
        self.check(state, &access, needed)?;
        Ok(access)
    }

    fn check(&self, state: &AppState, access: &Access, needed: Modes) -> Result<(), Failure> {
        if access.user.contains(needed) {
            Ok(())
        } else if self.who.webid.is_some() {
            Err(Failure::Forbidden)
        } else {
            Err(Failure::Unauthenticated(state.base_url.clone()))
        }
    }

    /// A missing target is only reported to callers who may read it.
    fn check_absent(&self, state: &AppState, access: &Access) -> Result<Response, Failure> {
        self.check(state, access, Modes::READ)?;
        Ok(error(StatusCode::NOT_FOUND, "not found"))
    }
}

async fn get(
    state: &AppState,
    method: &Method,
    path: &ResourcePath,
    request: &HeaderMap,
) -> Result<Response, Failure> {
    let Some(entry) = state.store.get(path).await? else {
        return Ok(error(StatusCode::NOT_FOUND, "not found"));
    };
    let accept = request.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    let (representation, modified) = match entry {
        Entry::Container(meta) => {
            let Some(format) = negotiate(accept, None) else {
                return Ok(not_acceptable());
            };
            let bytes = container_representation(state, path, format).await?;
            (Representation::generated(format, bytes), meta.modified)
        }
        Entry::Document(meta) => {
            let modified = meta.modified;
            match Format::from_media_type(&meta.content_type) {
                // Non-RDF documents have a single representation.
                None => (Representation::stored(meta), modified),
                Some(stored) => match negotiate(accept, Some(stored)) {
                    None => return Ok(not_acceptable()),
                    Some(format) if format == stored => (Representation::stored(meta), modified),
                    Some(format) => (Representation::converted(meta, format), modified),
                },
            }
        }
    };

    // Preconditions are evaluated before any body is read or converted.
    let etag = representation.etag.clone();
    let stored_size = representation.size;
    let mut response = match conditional::evaluate(method, request, Some(&etag)) {
        Precondition::Proceed => {
            let Some((content_type, bytes)) = representation.load(state, path, method).await?
            else {
                return Ok(error(StatusCode::NOT_FOUND, "not found"));
            };
            let size = bytes.as_ref().map_or(stored_size, |b| b.len() as u64);
            let body = match bytes {
                Some(b) if *method != Method::HEAD => Body::from(b),
                _ => Body::empty(),
            };
            let mut r = (StatusCode::OK, body).into_response();
            set(r.headers_mut(), header::CONTENT_TYPE, &content_type);
            set(r.headers_mut(), header::CONTENT_LENGTH, &size.to_string());
            r
        }
        Precondition::NotModified => StatusCode::NOT_MODIFIED.into_response(),
        Precondition::Failed => StatusCode::PRECONDITION_FAILED.into_response(),
    };
    let h = response.headers_mut();
    set(h, header::ETAG, &etag);
    set(h, header::LAST_MODIFIED, &httpdate::fmt_http_date(modified));
    add_resource_headers(h, state, path);
    Ok(response)
}

/// The representation a GET selected, before its body is loaded.
struct Representation {
    etag: String,
    /// Size of the stored bytes; only meaningful for `Stored`.
    size: u64,
    kind: RepresentationKind,
}

enum RepresentationKind {
    /// The document's bytes as stored.
    Stored { content_type: String },
    /// The stored RDF document, converted to another format.
    Converted { from: Format, to: Format },
    /// A generated representation (containers).
    Generated { format: Format, bytes: Bytes },
}

impl Representation {
    fn stored(meta: DocumentMeta) -> Self {
        Self {
            etag: meta.etag,
            size: meta.size,
            kind: RepresentationKind::Stored {
                content_type: meta.content_type,
            },
        }
    }

    fn converted(meta: DocumentMeta, to: Format) -> Self {
        let from = Format::from_media_type(&meta.content_type).expect("caller checked RDF");
        Self {
            etag: variant_etag(&meta.etag, to),
            size: meta.size,
            kind: RepresentationKind::Converted { from, to },
        }
    }

    fn generated(format: Format, bytes: Bytes) -> Self {
        Self {
            etag: content_etag(&bytes),
            size: bytes.len() as u64,
            kind: RepresentationKind::Generated { format, bytes },
        }
    }

    /// The content type and body. The body is `None` for a stored document
    /// on HEAD, which needs only its size; `Ok(None)` means the document
    /// vanished.
    async fn load(
        self,
        state: &AppState,
        path: &ResourcePath,
        method: &Method,
    ) -> Result<Option<(String, Option<Bytes>)>, Failure> {
        Ok(Some(match self.kind {
            RepresentationKind::Generated { format, bytes } => {
                (format.media_type().to_owned(), Some(bytes))
            }
            RepresentationKind::Stored { content_type } if *method == Method::HEAD => {
                (content_type, None)
            }
            RepresentationKind::Stored { content_type } => {
                let Some(bytes) = state.store.read(path).await? else {
                    return Ok(None);
                };
                (content_type, Some(bytes))
            }
            RepresentationKind::Converted { from, to } => {
                let Some(bytes) = state.store.read(path).await? else {
                    return Ok(None);
                };
                let iri = path.to_iri(&state.base_url);
                let converted = bolid_rdf::parse(&bytes, from, &iri)
                    .and_then(|doc| bolid_rdf::serialize(&doc, to))
                    .map_err(|e| Failure::Rdf(path.to_string(), e))?;
                (to.media_type().to_owned(), Some(Bytes::from(converted)))
            }
        }))
    }
}

/// Picks the RDF format to answer with. The stored format, if any, wins
/// ties so that documents are served as written when the client does not
/// mind.
fn negotiate(accept: Option<&str>, stored: Option<Format>) -> Option<Format> {
    let mut offered: Vec<Format> = stored.into_iter().collect();
    offered.extend(Format::ALL.into_iter().filter(|f| Some(*f) != stored));
    let media_types: Vec<&str> = offered.iter().map(|f| f.media_type()).collect();
    accept::choose(accept, &media_types).map(|i| offered[i])
}

fn not_acceptable() -> Response {
    let offered: Vec<&str> = Format::ALL.iter().map(|f| f.media_type()).collect();
    error(
        StatusCode::NOT_ACCEPTABLE,
        &format!("available media types: {}", offered.join(", ")),
    )
}

/// Entity tag of a document converted to `format`: strong, and distinct
/// from the stored representation's.
fn variant_etag(stored: &str, format: Format) -> String {
    let inner = stored.trim_start_matches("W/").trim_matches('"');
    format!("\"{inner}-{}\"", format.short_name())
}

/// Rejects RDF bodies that do not parse. Other media types are stored as
/// opaque bytes.
fn check_rdf(content_type: &str, body: &[u8], iri: &str) -> Option<Response> {
    #[cfg(feature = "did")]
    if bolid_did::is_did_media_type(content_type) {
        return check_did_document(body, iri);
    }
    let format = Format::from_media_type(content_type)?;
    let e = bolid_rdf::parse(body, format, iri).err()?;
    Some(error(StatusCode::BAD_REQUEST, &e.to_string()))
}

/// did:solid Create and Update: a DID document must be valid for the DID
/// its URL maps to. It is stored as written and served as
/// `application/did+ld+json`.
#[cfg(feature = "did")]
fn check_did_document(body: &[u8], iri: &str) -> Option<Response> {
    match bolid_did::validate(body, iri) {
        Ok(_) => None,
        Err(e @ bolid_did::DidError::Syntax(_)) => {
            Some(error(StatusCode::BAD_REQUEST, &e.to_string()))
        }
        Err(e @ bolid_did::DidError::Invalid(_)) => {
            Some(error(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string()))
        }
    }
}

async fn put(
    state: &AppState,
    caller: &Caller<'_>,
    path: &ResourcePath,
    request: &HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let store = &state.store;
    let current = current_etags(state, path, request).await?;
    // server-update-operation / server-create-operation: replacing needs
    // Write, creating needs Append (which Write implies).
    let needed = if current.is_some() {
        Modes::WRITE
    } else {
        Modes::APPEND
    };
    caller.require(state, path, needed).await?;
    let Some(content_type) = content_type(request) else {
        return Ok(missing_content_type());
    };
    if let Some(r) = check_preconditions(&Method::PUT, request, current.as_deref()) {
        return Ok(r);
    }
    if let Some(r) = check_acl_write(state, path, Some(&content_type)).await? {
        return Ok(r);
    }

    if path.is_container() {
        if current.is_some() {
            return Ok(error(
                StatusCode::CONFLICT,
                "the container already exists; its containment cannot be replaced",
            ));
        }
        if !body.is_empty() {
            return Ok(error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "container representations in the request body are not supported yet",
            ));
        }
        #[cfg(feature = "shapetrees")]
        let pending =
            shapetrees::before_write(state, path, shapetrees::New::Container, request, false)
                .await?;
        store.create_container(path).await?;
        #[cfg(feature = "shapetrees")]
        pending.apply(state).await?;
        changes::publish(state, &Method::PUT, Change::Created, path, None);
        let mut r = StatusCode::CREATED.into_response();
        set(
            r.headers_mut(),
            header::LOCATION,
            &path.to_iri(&state.base_url),
        );
        add_resource_headers(r.headers_mut(), state, path);
        return Ok(r);
    }

    if declares_container(request) {
        return Ok(error(
            StatusCode::CONFLICT,
            "a container must be created at a URI ending with '/'",
        ));
    }
    if let Some(r) = check_rdf(&content_type, &body, &path.to_iri(&state.base_url)) {
        return Ok(r);
    }
    if is_root_acl(path) {
        let format = Format::from_media_type(&content_type).expect("checked by check_acl_write");
        let document = bolid_rdf::parse(&body, format, &path.to_iri(&state.base_url))
            .map_err(|e| Failure::Rdf(path.to_string(), e))?;
        if let Some(r) = check_root_acl(state, &document) {
            return Ok(r);
        }
    }
    #[cfg(feature = "shapetrees")]
    let pending = shapetrees::before_write(
        state,
        path,
        shapetrees::New::document(&content_type, &body, &path.to_iri(&state.base_url)),
        request,
        current.is_some(),
    )
    .await?;
    let (outcome, meta) = store.put_document(path, &content_type, body).await?;
    #[cfg(feature = "shapetrees")]
    pending.apply(state).await?;
    changes::publish(
        state,
        &Method::PUT,
        (&outcome).into(),
        path,
        Some(&meta.etag),
    );
    let status = match outcome {
        WriteOutcome::Created => StatusCode::CREATED,
        WriteOutcome::Replaced => StatusCode::NO_CONTENT,
    };
    let mut r = status.into_response();
    let h = r.headers_mut();
    set(h, header::ETAG, &meta.etag);
    if outcome == WriteOutcome::Created {
        set(h, header::LOCATION, &path.to_iri(&state.base_url));
    }
    add_resource_headers(h, state, path);
    Ok(r)
}

async fn post(
    state: &AppState,
    caller: &Caller<'_>,
    path: &ResourcePath,
    request: &HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let store = &state.store;
    let current = current_etags(state, path, request).await?;
    let access = caller.access(state, path).await?;
    if current.is_none() {
        return caller.check_absent(state, &access);
    }
    // server-create-operation: adding a member appends to the container.
    caller.check(state, &access, Modes::APPEND)?;
    if !path.is_container() {
        return Ok(method_not_allowed(state, path));
    }
    let Some(content_type) = content_type(request) else {
        return Ok(missing_content_type());
    };
    if let Some(r) = check_preconditions(&Method::POST, request, current.as_deref()) {
        return Ok(r);
    }

    let wants_container = declares_container(request);
    let preferred = request
        .get("slug")
        .and_then(|v| v.to_str().ok())
        .and_then(slug::sanitize);
    let name = store.free_name(path, preferred.as_deref()).await?;
    let target = path.child(&name, wants_container);

    let mut r = StatusCode::CREATED.into_response();
    if wants_container {
        if !body.is_empty() {
            return Ok(error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "container representations in the request body are not supported yet",
            ));
        }
        #[cfg(feature = "shapetrees")]
        let pending =
            shapetrees::before_write(state, &target, shapetrees::New::Container, request, false)
                .await?;
        store.create_container(&target).await?;
        #[cfg(feature = "shapetrees")]
        pending.apply(state).await?;
        changes::publish(state, &Method::POST, Change::Created, &target, None);
    } else {
        if let Some(r) = check_rdf(&content_type, &body, &target.to_iri(&state.base_url)) {
            return Ok(r);
        }
        #[cfg(feature = "shapetrees")]
        let pending = shapetrees::before_write(
            state,
            &target,
            shapetrees::New::document(&content_type, &body, &target.to_iri(&state.base_url)),
            request,
            false,
        )
        .await?;
        let (_, meta) = store.put_document(&target, &content_type, body).await?;
        #[cfg(feature = "shapetrees")]
        pending.apply(state).await?;
        changes::publish(
            state,
            &Method::POST,
            Change::Created,
            &target,
            Some(&meta.etag),
        );
        set(r.headers_mut(), header::ETAG, &meta.etag);
    }
    let h = r.headers_mut();
    set(h, header::LOCATION, &target.to_iri(&state.base_url));
    add_resource_headers(h, state, &target);
    Ok(r)
}

/// PATCH with N3 Patch or SPARQL Update (Solid Protocol §5.3.1). A missing
/// target is created as Turtle, with its intermediate containers.
async fn patch(
    state: &AppState,
    caller: &Caller<'_>,
    path: &ResourcePath,
    request: &HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let Some(content_type) = content_type(request) else {
        return Ok(missing_content_type());
    };
    let iri = path.to_iri(&state.base_url);
    let patch = match Patch::parse(&content_type, &body, &iri) {
        Ok(patch) => patch,
        Err(e) => return Ok(patch_error(&e)),
    };
    // Solid Protocol §5.3.1: inserting needs Append; conditions and
    // deletions need Read; deleting needs Write.
    let effects = patch.effects();
    let mut needed = Modes::NONE;
    if effects.reads {
        needed |= Modes::READ;
    }
    if effects.inserts {
        needed |= Modes::APPEND;
    }
    if effects.deletes {
        needed |= Modes::WRITE;
    }
    if needed.is_empty() {
        needed = Modes::APPEND;
    }
    caller.require(state, path, needed).await?;
    if path.is_container() {
        // Containers have no stored description yet, only server-managed
        // containment (server-protect-containment).
        return Ok(error(
            StatusCode::CONFLICT,
            "containers cannot be patched: their containment triples are managed by the server",
        ));
    }

    let current = current_etags(state, path, request).await?;
    if let Some(r) = check_preconditions(&Method::PATCH, request, current.as_deref()) {
        return Ok(r);
    }
    if let Some(r) = check_acl_write(state, path, None).await? {
        return Ok(r);
    }
    let (stored_type, format, mut document) = match state.store.get(path).await? {
        None => (
            Format::Turtle.media_type().to_owned(),
            Format::Turtle,
            Document::default(),
        ),
        Some(Entry::Container(_)) => unreachable!("container paths end with '/'"),
        Some(Entry::Document(meta)) => {
            let Some(format) = Format::from_media_type(&meta.content_type) else {
                return Ok(error(
                    StatusCode::CONFLICT,
                    "only RDF documents can be patched",
                ));
            };
            let Some(bytes) = state.store.read(path).await? else {
                return Ok(error(StatusCode::NOT_FOUND, "not found"));
            };
            let document = bolid_rdf::parse(&bytes, format, &iri)
                .map_err(|e| Failure::Rdf(path.to_string(), e))?;
            (meta.content_type, format, document)
        }
    };

    let mut dataset: Dataset = document.quads.iter().collect();
    if let Err(e) = patch.apply(&mut dataset) {
        return Ok(patch_error(&e));
    }
    document.quads = dataset.iter().map(QuadRef::into_owned).collect();
    if !format.supports_datasets() && document.has_named_graphs() {
        return Ok(error(
            StatusCode::CONFLICT,
            &format!("{format} documents cannot hold named graphs"),
        ));
    }
    if is_root_acl(path) {
        if let Some(r) = check_root_acl(state, &document) {
            return Ok(r);
        }
    }
    #[cfg(feature = "shapetrees")]
    let pending = shapetrees::before_write(
        state,
        path,
        shapetrees::New::graph(default_graph(&document)),
        request,
        current.is_some(),
    )
    .await?;
    let bytes =
        bolid_rdf::serialize(&document, format).map_err(|e| Failure::Rdf(path.to_string(), e))?;
    let (outcome, meta) = state
        .store
        .put_document(path, &stored_type, Bytes::from(bytes))
        .await?;
    #[cfg(feature = "shapetrees")]
    pending.apply(state).await?;
    changes::publish(
        state,
        &Method::PATCH,
        (&outcome).into(),
        path,
        Some(&meta.etag),
    );
    let mut r = match outcome {
        WriteOutcome::Created => StatusCode::CREATED,
        WriteOutcome::Replaced => StatusCode::NO_CONTENT,
    }
    .into_response();
    let h = r.headers_mut();
    set(h, header::ETAG, &meta.etag);
    if outcome == WriteOutcome::Created {
        set(h, header::LOCATION, &iri);
    }
    add_resource_headers(h, state, path);
    Ok(r)
}

fn patch_error(e: &PatchError) -> Response {
    let status = match e {
        PatchError::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        PatchError::Syntax(_) => StatusCode::BAD_REQUEST,
        PatchError::Unprocessable(_) => StatusCode::UNPROCESSABLE_ENTITY,
        PatchError::Conflict(_) => StatusCode::CONFLICT,
    };
    error(status, &e.to_string())
}

async fn delete(
    state: &AppState,
    caller: &Caller<'_>,
    path: &ResourcePath,
    request: &HeaderMap,
) -> Result<Response, Failure> {
    if path.is_root() {
        return Ok(method_not_allowed(state, path));
    }
    let current = current_etags(state, path, request).await?;
    let access = caller.access(state, path).await?;
    if current.is_none() {
        return caller.check_absent(state, &access);
    }
    // server-delete-operation: Write on the resource and on its container.
    // An auxiliary resource is not a member of the container; deleting an
    // ACL resource needs Control on its subject, which `access` reflects.
    // Deleting a container also needs Read on it, since the answer (409 if
    // it has members) tells whether it is empty.
    let needed = if path.is_container() {
        Modes::WRITE | Modes::READ
    } else {
        Modes::WRITE
    };
    caller.check(state, &access, needed)?;
    if path.auxiliary_kind().is_none() {
        if let Some(parent) = path.parent() {
            caller.require(state, &parent, Modes::WRITE).await?;
        }
    }
    if is_root_acl(path) {
        return Ok(error(
            StatusCode::CONFLICT,
            "the root container's ACL cannot be deleted",
        ));
    }
    if let Some(r) = check_preconditions(&Method::DELETE, request, current.as_deref()) {
        return Ok(r);
    }
    #[cfg(feature = "shapetrees")]
    let pending = shapetrees::before_delete(state, path).await?;
    Ok(match state.store.delete(path).await? {
        DeleteOutcome::Deleted => {
            #[cfg(feature = "shapetrees")]
            pending.apply(state).await?;
            changes::publish(state, &Method::DELETE, Change::Deleted, path, None);
            StatusCode::NO_CONTENT.into_response()
        }
        DeleteOutcome::NotFound => error(StatusCode::NOT_FOUND, "not found"),
        DeleteOutcome::NotEmpty => error(StatusCode::CONFLICT, "the container is not empty"),
    })
}

fn options(state: &AppState, path: &ResourcePath) -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    add_resource_headers(r.headers_mut(), state, path);
    r
}

fn method_not_allowed(state: &AppState, path: &ResourcePath) -> Response {
    let mut r = error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    add_resource_headers(r.headers_mut(), state, path);
    r
}

/// Links describing an ACL resource: the access conditions WAC supports,
/// or, for an ACP Access Control Resource, its type and the access modes and
/// context attributes the engine supports (ACP §7.2).
fn acl_resource_links(state: &AppState) -> Vec<String> {
    let link = |target: &str, rel: &str| format!("<{target}>; rel=\"{rel}\"");
    match state.access.system() {
        // server-link-condition: every ACL resource can be an effective one.
        AccessSystem::Wac => bolid_wac::SUPPORTED_CONDITIONS
            .iter()
            .map(|c| link(c.as_str(), acl::CONDITION.as_str()))
            .collect(),
        #[cfg(feature = "acp")]
        AccessSystem::Acp => std::iter::once(link(
            bolid_vocab::acp::ACCESS_CONTROL_RESOURCE.as_str(),
            "type",
        ))
        .chain(
            bolid_acp::SUPPORTED_MODES
                .iter()
                .map(|m| link(m.as_str(), bolid_vocab::acp::GRANT.as_str())),
        )
        .chain(
            bolid_acp::SUPPORTED_ATTRIBUTES
                .iter()
                .map(|a| link(a.as_str(), bolid_vocab::acp::ATTRIBUTE.as_str())),
        )
        .collect(),
        #[cfg(not(feature = "acp"))]
        AccessSystem::Acp => Vec::new(),
    }
}

/// Headers every response about a resource carries: Link, Allow, Accept-Post,
/// Accept-Put, Accept-Patch.
fn add_resource_headers(h: &mut HeaderMap, state: &AppState, path: &ResourcePath) {
    for link in ldp_headers::links(&state.base_url, path) {
        if let Ok(v) = HeaderValue::from_str(&link) {
            h.append(header::LINK, v);
        }
    }
    // resource-server-link-storage-description-resource
    #[cfg(feature = "notifications")]
    if let Ok(v) = HeaderValue::from_str(&crate::notify::storage_description_link(&state.base_url))
    {
        h.append(header::LINK, v);
    }
    #[cfg(feature = "shapetrees")]
    for link in shapetrees::links(&state.base_url, path) {
        if let Ok(v) = HeaderValue::from_str(&link) {
            h.append(header::LINK, v);
        }
    }
    if path.auxiliary_kind() == Some(AuxiliaryKind::Acl) {
        for link in acl_resource_links(state) {
            if let Ok(v) = HeaderValue::from_str(&link) {
                h.append(header::LINK, v);
            }
        }
    }
    h.insert(
        header::ALLOW,
        HeaderValue::from_static(ldp_headers::allow(path)),
    );
    if path.is_container() {
        h.insert(
            "accept-post",
            HeaderValue::from_static(ldp_headers::ACCEPT_POST),
        );
    }
    h.insert(
        "accept-put",
        HeaderValue::from_static(ldp_headers::ACCEPT_PUT),
    );
    if !path.is_container() {
        h.insert(
            "accept-patch",
            HeaderValue::from_static(bolid_patch::ACCEPT_PATCH),
        );
    }
    h.append(header::VARY, HeaderValue::from_static("Accept"));
}

/// Entity tags of the target's current representations, or `None` if it
/// does not exist. A precondition matches if it names any of them.
///
/// Converted and generated representations are only tagged when the request
/// carries a precondition that needs them: a container's tags come from
/// rendering it in every format.
async fn current_etags(
    state: &AppState,
    path: &ResourcePath,
    request: &HeaderMap,
) -> Result<Option<Vec<String>>, Failure> {
    let wanted = has_preconditions(request);
    Ok(match state.store.get(path).await? {
        None => None,
        Some(Entry::Document(meta)) => {
            let mut tags = Vec::new();
            if wanted && Format::from_media_type(&meta.content_type).is_some() {
                tags.extend(Format::ALL.iter().map(|f| variant_etag(&meta.etag, *f)));
            }
            tags.push(meta.etag);
            Some(tags)
        }
        Some(Entry::Container(_)) if !wanted => Some(Vec::new()),
        Some(Entry::Container(_)) => {
            let doc = container_document(state, path).await?;
            let mut tags = Vec::new();
            for format in Format::ALL {
                if let Ok(bytes) = bolid_rdf::serialize(&doc, format) {
                    tags.push(content_etag(&bytes));
                }
            }
            Some(tags)
        }
    })
}

fn has_preconditions(request: &HeaderMap) -> bool {
    request.contains_key(header::IF_MATCH) || request.contains_key(header::IF_NONE_MATCH)
}

/// A container's description, which is generated from its members.
async fn container_document(state: &AppState, path: &ResourcePath) -> Result<Document, Failure> {
    generated_container_document(&state.store, &state.base_url, path).await
}

pub(crate) async fn generated_container_document(
    store: &FsStore,
    base_url: &str,
    path: &ResourcePath,
) -> Result<Document, Failure> {
    let members: Vec<Member> = store
        .members(path)
        .await?
        .into_iter()
        .map(|path| Member { path })
        .collect();
    Ok(
        Document::from_triples(container::triples(base_url, path, &members))
            .with_prefix("ldp", ldp::NS)
            .with_prefix("pim", pim::NS),
    )
}

/// The entity tag a plain GET of `path` would return, `None` if it does
/// not exist (the `state` of notifications).
#[cfg_attr(not(feature = "notifications"), allow(dead_code))]
pub(crate) async fn default_etag(
    store: &FsStore,
    base_url: &str,
    path: &ResourcePath,
) -> Option<String> {
    match store.get(path).await.ok()?? {
        Entry::Document(meta) => Some(meta.etag),
        Entry::Container(_) => {
            let doc = generated_container_document(store, base_url, path)
                .await
                .ok()?;
            let format = negotiate(None, None)?;
            bolid_rdf::serialize(&doc, format)
                .ok()
                .map(|b| content_etag(&b))
        }
    }
}

async fn container_representation(
    state: &AppState,
    path: &ResourcePath,
    format: Format,
) -> Result<Bytes, Failure> {
    let doc = container_document(state, path).await?;
    let bytes =
        bolid_rdf::serialize(&doc, format).map_err(|e| Failure::Rdf(path.to_string(), e))?;
    Ok(Bytes::from(bytes))
}

fn check_preconditions(
    method: &Method,
    request: &HeaderMap,
    current: Option<&[String]>,
) -> Option<Response> {
    match conditional::evaluate_any(method, request, current) {
        Precondition::Proceed => None,
        Precondition::NotModified => Some(StatusCode::NOT_MODIFIED.into_response()),
        Precondition::Failed => Some(error(
            StatusCode::PRECONDITION_FAILED,
            "precondition failed",
        )),
    }
}

fn is_root_acl(path: &ResourcePath) -> bool {
    path.auxiliary_kind() == Some(AuxiliaryKind::Acl)
        && path.subject_of_auxiliary().is_some_and(|s| s.is_root())
}

/// Checks a write to an ACL resource: it must be RDF (when the media type
/// is known) and belong to a resource that exists.
async fn check_acl_write(
    state: &AppState,
    path: &ResourcePath,
    content_type: Option<&str>,
) -> Result<Option<Response>, Failure> {
    if path.auxiliary_kind() != Some(AuxiliaryKind::Acl) {
        return Ok(None);
    }
    if content_type.is_some_and(|t| Format::from_media_type(t).is_none()) {
        return Ok(Some(error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "an ACL resource must be an RDF document",
        )));
    }
    let subject = path
        .subject_of_auxiliary()
        .expect("ACL paths have a subject");
    if state.store.get(&subject).await?.is_none() {
        return Ok(Some(error(
            StatusCode::NOT_FOUND,
            "the resource this ACL would belong to does not exist",
        )));
    }
    Ok(None)
}

/// The root ACL must keep an Authorization granting Control
/// (server-root-container-acl-authorization-control), or the pod would be
/// locked for good.
fn check_root_acl(state: &AppState, document: &Document) -> Option<Response> {
    let root = ResourcePath::root().to_iri(&state.base_url);
    (!state.access.grants_control(&default_graph(document), &root)).then(|| {
        error(
            StatusCode::CONFLICT,
            "the root container's ACL must grant acl:Control on the root to some agent",
        )
    })
}

fn declares_container(request: &HeaderMap) -> bool {
    let links: Vec<&str> = request
        .get_all(header::LINK)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    ldp_headers::link_declares_type(&links, ldp::BASIC_CONTAINER.as_str())
        || ldp_headers::link_declares_type(&links, ldp::CONTAINER.as_str())
}

fn content_type(request: &HeaderMap) -> Option<String> {
    request
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn content_etag(bytes: &[u8]) -> String {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    format!("\"{:016x}\"", hasher.finish())
}

fn missing_content_type() -> Response {
    error(StatusCode::BAD_REQUEST, "a Content-Type header is required")
}

/// Why a handler could not answer normally.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A stored document could not be converted to the negotiated format.
    #[error("cannot convert {0}: {1}")]
    Rdf(String, bolid_rdf::RdfError),
    #[error(transparent)]
    Wac(#[from] bolid_wac::WacError),
    /// The authenticated caller lacks the access modes needed.
    #[error("forbidden")]
    Forbidden,
    /// An anonymous caller lacks the access modes needed; carries the realm.
    #[error("authentication required")]
    Unauthenticated(String),
    /// The request is refused with this status and explanation.
    #[cfg_attr(not(feature = "shapetrees"), allow(dead_code))]
    #[error("{1}")]
    Rejected(StatusCode, String),
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        match self {
            Failure::Store(StoreError::Conflict(msg)) => error(StatusCode::CONFLICT, &msg),
            Failure::Store(StoreError::NameTooLong(msg)) => error(StatusCode::URI_TOO_LONG, &msg),
            Failure::Forbidden => error(StatusCode::FORBIDDEN, "access denied"),
            Failure::Unauthenticated(realm) => crate::auth::challenge(&realm, None),
            Failure::Rejected(status, message) => error(status, &message),
            other => {
                tracing::error!(error = %other, "request failed");
                error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        }
    }
}

fn error(status: StatusCode, message: &str) -> Response {
    let mut r = (status, format!("{message}\n")).into_response();
    set(
        r.headers_mut(),
        header::CONTENT_TYPE,
        "text/plain; charset=utf-8",
    );
    r
}

fn set(h: &mut HeaderMap, name: header::HeaderName, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        h.insert(name, v);
    }
}

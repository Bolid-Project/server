//! Request handling for LDP resources (Solid Protocol §4 and §5).
//!
//! There is no access control yet: every request is treated as allowed.

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use bolid_ldp::conditional::{self, Precondition};
use bolid_ldp::container::{self, Member};
use bolid_ldp::{ResourcePath, headers as ldp_headers, slug};
use bolid_storage::{DeleteOutcome, Entry, StoreError, WriteOutcome};
use bolid_vocab::ldp;

use crate::AppState;

const TURTLE: &str = "text/turtle";

pub async fn handle(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = match ResourcePath::parse(uri.path()) {
        Ok(path) => path,
        Err(e) => return error(StatusCode::BAD_REQUEST, &format!("invalid path: {e}")),
    };
    let lock = state.lock.clone();
    let result = match method {
        Method::GET | Method::HEAD => {
            let _read = lock.read().await;
            get(&state, &method, &path, &headers).await
        }
        Method::PUT => {
            let _write = lock.write().await;
            put(&state, &path, &headers, body).await
        }
        Method::POST => {
            let _write = lock.write().await;
            post(&state, &path, &headers, body).await
        }
        Method::DELETE => {
            let _write = lock.write().await;
            delete(&state, &path, &headers).await
        }
        Method::OPTIONS => Ok(options(&state, &path)),
        Method::PATCH if content_type(&headers).is_none() => Ok(missing_content_type()),
        _ => Ok(method_not_allowed(&state, &path)),
    };
    let mut response = result.unwrap_or_else(|e| store_error(&e));
    // Handlers that describe another resource (POST's new member) set their
    // own; everything else, errors included, describes the target.
    if !response.headers().contains_key(header::ALLOW) {
        add_resource_headers(response.headers_mut(), &state, &path);
    }
    response
}

async fn get(
    state: &AppState,
    method: &Method,
    path: &ResourcePath,
    request: &HeaderMap,
) -> Result<Response, StoreError> {
    let store = &state.store;
    let Some(entry) = store.get(path).await? else {
        return Ok(error(StatusCode::NOT_FOUND, "not found"));
    };
    // Preconditions are evaluated on metadata, so HEAD and 304/412 answers
    // never read the body.
    let (content_type, etag, modified, size, container_body) = match entry {
        Entry::Document(meta) => (meta.content_type, meta.etag, meta.modified, meta.size, None),
        Entry::Container(meta) => {
            let turtle = container_turtle(state, path).await?;
            let etag = content_etag(turtle.as_bytes());
            let size = turtle.len() as u64;
            (
                format!("{TURTLE}; charset=utf-8"),
                etag,
                meta.modified,
                size,
                Some(Bytes::from(turtle)),
            )
        }
    };

    let mut response = match conditional::evaluate(method, request, Some(&etag)) {
        Precondition::Proceed => {
            let body = if *method == Method::HEAD {
                Body::empty()
            } else if let Some(body) = container_body {
                Body::from(body)
            } else {
                match store.read(path).await? {
                    Some(bytes) => Body::from(bytes),
                    None => return Ok(error(StatusCode::NOT_FOUND, "not found")),
                }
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

async fn put(
    state: &AppState,
    path: &ResourcePath,
    request: &HeaderMap,
    body: Bytes,
) -> Result<Response, StoreError> {
    let Some(content_type) = content_type(request) else {
        return Ok(missing_content_type());
    };
    let store = &state.store;
    let current = current_etag(state, path, request).await?;
    if let Some(r) = check_preconditions(&Method::PUT, request, current.as_deref()) {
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
        store.create_container(path).await?;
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
    let (outcome, meta) = store.put_document(path, &content_type, body).await?;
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
    path: &ResourcePath,
    request: &HeaderMap,
    body: Bytes,
) -> Result<Response, StoreError> {
    let store = &state.store;
    let current = current_etag(state, path, request).await?;
    if current.is_none() {
        return Ok(error(
            StatusCode::NOT_FOUND,
            "the target container does not exist",
        ));
    }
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
        store.create_container(&target).await?;
    } else {
        let (_, meta) = store.put_document(&target, &content_type, body).await?;
        set(r.headers_mut(), header::ETAG, &meta.etag);
    }
    let h = r.headers_mut();
    set(h, header::LOCATION, &target.to_iri(&state.base_url));
    add_resource_headers(h, state, &target);
    Ok(r)
}

async fn delete(
    state: &AppState,
    path: &ResourcePath,
    request: &HeaderMap,
) -> Result<Response, StoreError> {
    if path.is_root() {
        return Ok(method_not_allowed(state, path));
    }
    let current = current_etag(state, path, request).await?;
    if let Some(r) = check_preconditions(&Method::DELETE, request, current.as_deref()) {
        return Ok(r);
    }
    Ok(match state.store.delete(path).await? {
        DeleteOutcome::Deleted => StatusCode::NO_CONTENT.into_response(),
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

/// Headers every response about a resource carries: Link, Allow, Accept-Post.
fn add_resource_headers(h: &mut HeaderMap, state: &AppState, path: &ResourcePath) {
    for link in ldp_headers::links(&state.base_url, path) {
        if let Ok(v) = HeaderValue::from_str(&link) {
            h.append(header::LINK, v);
        }
    }
    h.insert(
        header::ALLOW,
        HeaderValue::from_static(ldp_headers::allow(path)),
    );
    if path.is_container() {
        h.insert("accept-post", HeaderValue::from_static("*/*"));
    }
    h.append(header::VARY, HeaderValue::from_static("Accept"));
}

/// Current entity tag of the target, or `None` if it does not exist.
///
/// A container's tag is derived from its whole representation, so it is only
/// computed when the request carries a precondition that needs it; otherwise
/// an existing container gets a placeholder tag.
async fn current_etag(
    state: &AppState,
    path: &ResourcePath,
    request: &HeaderMap,
) -> Result<Option<String>, StoreError> {
    Ok(match state.store.get(path).await? {
        None => None,
        Some(Entry::Document(meta)) => Some(meta.etag),
        Some(Entry::Container(_)) if !has_preconditions(request) => Some(String::new()),
        Some(Entry::Container(_)) => Some(content_etag(
            container_turtle(state, path).await?.as_bytes(),
        )),
    })
}

fn has_preconditions(request: &HeaderMap) -> bool {
    request.contains_key(header::IF_MATCH) || request.contains_key(header::IF_NONE_MATCH)
}

/// A container's representation, which is generated from its members.
async fn container_turtle(state: &AppState, path: &ResourcePath) -> Result<String, StoreError> {
    let members: Vec<Member> = state
        .store
        .members(path)
        .await?
        .into_iter()
        .map(|path| Member { path })
        .collect();
    Ok(container::to_turtle(&state.base_url, path, &members))
}

fn check_preconditions(
    method: &Method,
    request: &HeaderMap,
    current: Option<&str>,
) -> Option<Response> {
    match conditional::evaluate(method, request, current) {
        Precondition::Proceed => None,
        Precondition::NotModified => Some(StatusCode::NOT_MODIFIED.into_response()),
        Precondition::Failed => Some(error(
            StatusCode::PRECONDITION_FAILED,
            "precondition failed",
        )),
    }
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

fn store_error(e: &StoreError) -> Response {
    match e {
        StoreError::Conflict(msg) => error(StatusCode::CONFLICT, msg),
        StoreError::NameTooLong(msg) => error(StatusCode::URI_TOO_LONG, msg),
        other => {
            tracing::error!(error = %other, "storage error");
            error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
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

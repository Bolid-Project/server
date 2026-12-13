//! CORS (Solid Protocol §8.1).
//!
//! Solid apps run on any origin, so every origin is allowed and mirrored back.
//! Credentials travel in `Authorization`/`DPoP` headers, which is why the
//! allowed request headers mirror whatever the preflight asks for. Exposed
//! response headers are listed explicitly: the protocol's tests reject `*`.

use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::Response;

const ALLOW_METHODS: &str = "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE";

const EXPOSE_HEADERS: &str = "Accept-Events, Accept-Patch, Accept-Post, Accept-Put, Accept-Signature, Allow, Content-Length, \
     Content-Location, Content-Type, ETag, Events, Last-Modified, Link, Location, Updates-Via, \
     Vary, WAC-Allow, WWW-Authenticate";

pub async fn layer(request: Request, next: Next) -> Response {
    let origin = request.headers().get(header::ORIGIN).cloned();
    let is_preflight = request.method() == Method::OPTIONS
        && origin.is_some()
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);

    let requested_headers = request
        .headers()
        .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
        .cloned();

    // Preflights still reach the OPTIONS handler, so they describe the
    // resource (Allow, Accept-Post, Link) like any other OPTIONS response.
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    if is_preflight {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(ALLOW_METHODS),
        );
        if let Some(requested) = requested_headers {
            headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, requested);
        }
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("1728000"),
        );
        headers.append(
            header::VARY,
            HeaderValue::from_static(
                "Access-Control-Request-Method, Access-Control-Request-Headers",
            ),
        );
    }
    decorate(headers, origin.as_ref());
    response
}

fn decorate(headers: &mut HeaderMap, origin: Option<&HeaderValue>) {
    if let Some(origin) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static(EXPOSE_HEADERS),
        );
    }
    // The response depends on Origin even when none was sent.
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
    merge_vary(headers);
}

/// Folds every `Vary` line into one: some clients (the conformance harness
/// among them) only read the first line of a repeated header.
fn merge_vary(headers: &mut HeaderMap) {
    let mut names: Vec<String> = Vec::new();
    for value in headers.get_all(header::VARY) {
        for name in value.to_str().unwrap_or_default().split(',') {
            let name = name.trim();
            if !name.is_empty() && !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                names.push(name.to_owned());
            }
        }
    }
    if let Ok(v) = HeaderValue::from_str(&names.join(", ")) {
        headers.insert(header::VARY, v);
    }
}

//! Authentication middleware (Solid-OIDC). Every request is authenticated
//! before it reaches a handler; handlers find the result as a
//! [`Credentials`] request extension. Invalid credentials are a 401 with a
//! `WWW-Authenticate` challenge (RFC 9449 §7.1). Missing credentials are
//! anonymous: deciding whether that is enough is authorization's job.

use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bolid_auth::{ALGORITHMS, AuthError, Credentials, RequestInfo};

use crate::AppState;

pub async fn layer(State(state): State<AppState>, mut request: Request, next: Next) -> Response {
    let headers = request.headers();
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let path_and_query = request.uri().path_and_query().map_or("/", |p| p.as_str());
    let url = format!("{}{path_and_query}", state.base_url.trim_end_matches('/'));
    let info = RequestInfo {
        method: request.method().as_str(),
        url: &url,
        authorization: text(header::AUTHORIZATION.as_str()),
        dpop: text("dpop"),
    };
    match state.auth.authenticate(info).await {
        Ok(credentials) => {
            if let Credentials::Agent(agent) = &credentials {
                tracing::debug!(webid = %agent.webid, client = ?agent.client_id, "authenticated");
            }
            request.extensions_mut().insert(credentials);
            next.run(request).await
        }
        Err(e) => {
            tracing::info!(error = %e, "authentication failed");
            unauthorized(&state.base_url, &e)
        }
    }
}

/// `401` with a DPoP challenge describing the error.
pub fn unauthorized(realm: &str, error: &AuthError) -> Response {
    challenge(realm, Some(error))
}

/// `401` with a DPoP challenge (RFC 9449 §7.1). Without an error, the
/// request simply carried no credentials and needs some.
pub fn challenge(realm: &str, error: Option<&AuthError>) -> Response {
    let mut challenge = format!("DPoP realm=\"{realm}\", algs=\"{ALGORITHMS}\"");
    let body = match error {
        Some(error) => {
            let description = error.to_string().replace(['"', '\\'], "'");
            challenge.push_str(&format!(
                ", error=\"{}\", error_description=\"{description}\"",
                error.code()
            ));
            format!("{error}\n")
        }
        None => "authentication required\n".to_owned(),
    };
    let mut r = (StatusCode::UNAUTHORIZED, body).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&challenge) {
        h.insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

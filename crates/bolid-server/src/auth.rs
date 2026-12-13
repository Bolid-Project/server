//! Authentication middleware (Solid-OIDC, and HttpSig with the `httpsig`
//! feature). Every request is authenticated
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
    #[cfg(feature = "httpsig")]
    if info_is_httpsig(text(header::AUTHORIZATION.as_str())) {
        let verified = state
            .httpsig
            .verify(bolid_httpsig::Request {
                method: request.method().as_str(),
                target_uri: &url,
                headers,
            })
            .await;
        return match verified {
            Ok(v) => {
                tracing::debug!(webid = %v.webid, keyid = %v.keyid, "authenticated with HttpSig");
                request
                    .extensions_mut()
                    .insert(Credentials::Agent(bolid_auth::Agent {
                        webid: v.webid,
                        client_id: None,
                        issuer: None,
                    }));
                next.run(request).await
            }
            Err(e) => {
                tracing::info!(error = %e, "HttpSig authentication failed");
                httpsig_unauthorized(&state.base_url, &e)
            }
        };
    }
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

#[cfg(feature = "httpsig")]
fn info_is_httpsig(authorization: Option<&str>) -> bool {
    authorization.is_some_and(bolid_httpsig::is_httpsig)
}

/// `401` for rejected HttpSig credentials: the usual challenges, with the
/// error on the HttpSig one.
#[cfg(feature = "httpsig")]
fn httpsig_unauthorized(realm: &str, error: &bolid_httpsig::HttpSigError) -> Response {
    let mut r = challenge(realm, None);
    let description = error.to_string().replace(['"', '\\'], "'");
    let value = format!(
        "{} realm=\"{realm}\", error=\"{}\", error_description=\"{description}\"",
        bolid_httpsig::SCHEME,
        error.code()
    );
    let h = r.headers_mut();
    // Replace the bare HttpSig challenge with the one naming the error.
    let dpop: Vec<HeaderValue> = h
        .get_all(header::WWW_AUTHENTICATE)
        .iter()
        .filter(|v| v.as_bytes().starts_with(b"DPoP"))
        .cloned()
        .collect();
    h.remove(header::WWW_AUTHENTICATE);
    for v in dpop {
        h.append(header::WWW_AUTHENTICATE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&value) {
        h.append(header::WWW_AUTHENTICATE, v);
    }
    *r.body_mut() = axum::body::Body::from(format!("{error}\n"));
    r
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
    // HttpSig: the client may sign instead (an `Accept-Signature` says what).
    #[cfg(feature = "httpsig")]
    {
        if let Ok(v) =
            HeaderValue::from_str(&format!("{} realm=\"{realm}\"", bolid_httpsig::SCHEME))
        {
            h.append(header::WWW_AUTHENTICATE, v);
        }
        h.insert(
            "accept-signature",
            HeaderValue::from_static(bolid_httpsig::ACCEPT_SIGNATURE),
        );
    }
    r
}

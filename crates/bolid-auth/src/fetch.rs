//! Fetching issuer metadata, keys and WebID profiles.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

use jsonwebtoken::jwk::JwkSet;
use serde::Deserialize;

use crate::AuthError;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A fetched document.
#[derive(Debug, Clone)]
pub struct Fetched {
    pub content_type: String,
    pub body: Vec<u8>,
    /// The URL the body came from, after redirects.
    pub url: String,
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct FetchError(pub String);

/// HTTP GET, abstracted so tests can serve fixtures.
pub trait Fetch: Send + Sync {
    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: &'a str,
    ) -> BoxFuture<'a, Result<Fetched, FetchError>>;
}

/// Largest document read from an issuer or WebID host.
const MAX_BODY: usize = 1024 * 1024;

/// [`Fetch`] over HTTPS with `reqwest`. Plain HTTP is only used for
/// loopback hosts, so that a local identity provider works in development.
#[derive(Debug, Clone)]
pub struct HttpFetch {
    client: reqwest::Client,
}

impl HttpFetch {
    pub fn new() -> Result<Self, FetchError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    attempt.error("too many redirects")
                } else if check_url(attempt.url().as_str()).is_err() {
                    attempt.error("redirect to a disallowed URL")
                } else {
                    attempt.follow()
                }
            }))
            .user_agent(concat!("bolid/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| FetchError(e.to_string()))?;
        Ok(Self { client })
    }
}

impl Fetch for HttpFetch {
    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: &'a str,
    ) -> BoxFuture<'a, Result<Fetched, FetchError>> {
        Box::pin(async move {
            check_url(url).map_err(FetchError)?;
            let err = |e: reqwest::Error| FetchError(format!("{url}: {e}"));
            let mut response = self
                .client
                .get(url)
                .header(reqwest::header::ACCEPT, accept)
                .send()
                .await
                .map_err(err)?
                .error_for_status()
                .map_err(err)?;
            let content_type = response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            let final_url = response.url().to_string();
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(err)? {
                if body.len() + chunk.len() > MAX_BODY {
                    return Err(FetchError(format!(
                        "{url}: response larger than {MAX_BODY} bytes"
                    )));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(Fetched {
                content_type,
                body,
                url: final_url,
            })
        })
    }
}

/// Only `https:` URLs, or `http:` on a loopback host, are fetched.
pub(crate) fn check_url(url: &str) -> Result<(), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("{url} is not an absolute URL"))?;
    match scheme.to_ascii_lowercase().as_str() {
        "https" => Ok(()),
        "http" if is_loopback(rest) => Ok(()),
        "http" => Err(format!("{url} must use https")),
        _ => Err(format!("{url} must use https")),
    }
}

fn is_loopback(rest: &str) -> bool {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[derive(Deserialize)]
struct ProviderMetadata {
    issuer: String,
    jwks_uri: String,
}

/// Discovers an issuer's keys (OpenID Connect Discovery §4).
pub(crate) async fn issuer_keys(fetch: &dyn Fetch, issuer: &str) -> Result<JwkSet, AuthError> {
    let unavailable = |e: String| AuthError::Unavailable(format!("{issuer}: {e}"));
    let config_url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let config = fetch
        .get(&config_url, "application/json")
        .await
        .map_err(|e| unavailable(e.0))?;
    let metadata: ProviderMetadata = serde_json::from_slice(&config.body)
        .map_err(|e| unavailable(format!("bad provider metadata: {e}")))?;
    if !crate::same_issuer(&metadata.issuer, issuer) {
        return Err(AuthError::InvalidToken(format!(
            "the provider at {issuer} calls itself {}",
            metadata.issuer
        )));
    }
    check_url(&metadata.jwks_uri).map_err(unavailable)?;
    let jwks = fetch
        .get(&metadata.jwks_uri, "application/json")
        .await
        .map_err(|e| unavailable(e.0))?;
    serde_json::from_slice(&jwks.body).map_err(|e| unavailable(format!("bad key set: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_or_loopback_http() {
        for ok in [
            "https://idp.example/",
            "http://localhost:3001/",
            "http://127.0.0.1/x",
            "http://[::1]:8080/",
            "HTTP://LOCALHOST/",
        ] {
            assert!(check_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://idp.example/",
            "http://localhost.evil.example/",
            "ftp://localhost/",
            "file:///etc/passwd",
            "idp.example",
            "http://user@10.0.0.1/",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn http_fetch_refuses_disallowed_urls_before_connecting() {
        let fetch = HttpFetch::new().unwrap();
        let err = fetch.get("http://example.org/", "*/*").await.unwrap_err();
        assert!(err.0.contains("https"), "{err}");
    }
}

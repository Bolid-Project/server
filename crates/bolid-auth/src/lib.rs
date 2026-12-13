//! Solid-OIDC authentication for a resource server.
//!
//! A request carries an access token in `Authorization: DPoP <token>` and a
//! DPoP proof (RFC 9449) in the `DPoP` header. [`Authenticator`] checks, in
//! order:
//!
//! 1. the access token: signed by its issuer's key (found through OpenID
//!    discovery), audience `solid`, not expired, bound to a DPoP key
//!    (`cnf.jkt`), naming a WebID;
//! 2. the DPoP proof: signed by the key the token is bound to, for this
//!    method and URL, fresh, not replayed, and hashing this token (`ath`)
//!    when it says so;
//! 3. the WebID: its profile names the token's issuer as `solid:oidcIssuer`.
//!
//! Requests without `Authorization` are anonymous. Deciding what an agent may
//! do is authorization, which is not this crate's job.

mod fetch;
mod jwt;
mod webid;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::JwkSet;

pub use fetch::{BoxFuture, Fetch, FetchError, Fetched, HttpFetch};

/// Who made a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credentials {
    Anonymous,
    Agent(Agent),
}

/// An authenticated agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    /// The WebID the token was issued for.
    pub webid: String,
    /// The client application (`client_id` or `azp` claim), if named.
    pub client_id: Option<String>,
    /// The OpenID provider that issued the token; `None` when the agent
    /// proved its identity without one (HttpSig).
    pub issuer: Option<String>,
}

/// What the authenticator needs from a request.
#[derive(Debug, Clone, Copy)]
pub struct RequestInfo<'a> {
    pub method: &'a str,
    /// The absolute URL the client addressed, as the DPoP `htu` names it.
    pub url: &'a str,
    pub authorization: Option<&'a str>,
    pub dpop: Option<&'a str>,
}

/// Why a request's credentials were rejected. Every variant is a 401.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("{0}")]
    InvalidRequest(String),
    #[error("invalid access token: {0}")]
    InvalidToken(String),
    #[error("invalid DPoP proof: {0}")]
    InvalidProof(String),
    #[error("{0}")]
    UntrustedIssuer(String),
    #[error("cannot verify the token: {0}")]
    Unavailable(String),
}

impl AuthError {
    /// The `error` code for `WWW-Authenticate` (RFC 6750 §3.1, RFC 9449 §7.1).
    pub fn code(&self) -> &'static str {
        match self {
            AuthError::InvalidRequest(_) => "invalid_request",
            AuthError::InvalidProof(_) => "invalid_dpop_proof",
            _ => "invalid_token",
        }
    }
}

/// Signature algorithms accepted for tokens and proofs, as advertised in
/// `WWW-Authenticate`.
pub const ALGORITHMS: &str = "ES256 ES384 RS256 RS384 RS512 PS256 PS384 PS512 EdDSA";

/// Tunables. The defaults suit a public server.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Allowed clock difference for `exp`/`iat`, and the window in which a
    /// DPoP proof's `iat` must fall.
    pub leeway: Duration,
    /// How long issuer keys and WebID issuer lists are cached.
    pub cache_ttl: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            leeway: Duration::from_secs(120),
            cache_ttl: Duration::from_secs(300),
        }
    }
}

/// A cached value and when it was fetched, keyed by issuer or WebID.
type Cache<T> = Mutex<HashMap<String, (Arc<T>, Instant)>>;

/// Verifies Solid-OIDC credentials. Cheap to share: clone the `Arc`.
pub struct Authenticator {
    fetch: Arc<dyn Fetch>,
    settings: Settings,
    keys: Cache<JwkSet>,
    issuers: Cache<Vec<String>>,
    seen_proofs: Mutex<HashMap<String, u64>>,
}

impl std::fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authenticator")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl Authenticator {
    pub fn new(fetch: Arc<dyn Fetch>, settings: Settings) -> Self {
        Self {
            fetch,
            settings,
            keys: Mutex::default(),
            issuers: Mutex::default(),
            seen_proofs: Mutex::default(),
        }
    }

    /// Authenticates a request.
    pub async fn authenticate(&self, request: RequestInfo<'_>) -> Result<Credentials, AuthError> {
        let Some(authorization) = request.authorization else {
            return Ok(Credentials::Anonymous);
        };
        let token = parse_authorization(authorization)?;
        let proof = request
            .dpop
            .ok_or_else(|| AuthError::InvalidProof("the DPoP header is missing".into()))?;

        let issuer = jwt::unverified_issuer(token)?;
        fetch::check_url(&issuer).map_err(|e| AuthError::InvalidToken(format!("issuer: {e}")))?;
        let keys = self.issuer_keys(&issuer, jwt::key_id(token)?).await?;
        let claims = jwt::verify_access_token(token, &keys, &issuer, &self.settings)?;
        let proof_claims = jwt::verify_proof(proof, token, &claims.jkt, request, &self.settings)?;
        self.check_replay(&proof_claims.jti, proof_claims.iat)?;

        let trusted = self.webid_issuers(&claims.webid).await?;
        if !trusted.iter().any(|i| same_issuer(i, &issuer)) {
            return Err(AuthError::UntrustedIssuer(format!(
                "the profile of {} does not list {issuer} as its solid:oidcIssuer",
                claims.webid
            )));
        }
        Ok(Credentials::Agent(Agent {
            webid: claims.webid,
            client_id: claims.client_id,
            issuer: Some(issuer),
        }))
    }

    /// The issuer's signing keys, refetched when a token names a key the
    /// cached set lacks (key rotation) or the cache is stale.
    async fn issuer_keys(
        &self,
        issuer: &str,
        kid: Option<String>,
    ) -> Result<Arc<JwkSet>, AuthError> {
        let cached = self.keys.lock().expect("poisoned").get(issuer).cloned();
        if let Some((set, at)) = cached {
            let fresh = at.elapsed() < self.settings.cache_ttl;
            let has_key = kid.as_deref().is_none_or(|k| set.find(k).is_some());
            if fresh && has_key {
                return Ok(set);
            }
        }
        let set = Arc::new(fetch::issuer_keys(self.fetch.as_ref(), issuer).await?);
        self.keys
            .lock()
            .expect("poisoned")
            .insert(issuer.to_owned(), (set.clone(), Instant::now()));
        Ok(set)
    }

    async fn webid_issuers(&self, webid: &str) -> Result<Arc<Vec<String>>, AuthError> {
        let cached = self.issuers.lock().expect("poisoned").get(webid).cloned();
        if let Some((list, at)) = cached {
            if at.elapsed() < self.settings.cache_ttl {
                return Ok(list);
            }
        }
        let list = Arc::new(webid::oidc_issuers(self.fetch.as_ref(), webid).await?);
        self.issuers
            .lock()
            .expect("poisoned")
            .insert(webid.to_owned(), (list.clone(), Instant::now()));
        Ok(list)
    }

    /// Rejects a proof whose `jti` was already used (RFC 9449 §11.1). Proofs
    /// are only remembered while their `iat` is inside the accepted window.
    fn check_replay(&self, jti: &str, iat: u64) -> Result<(), AuthError> {
        let now = jwt::now();
        let window = self.settings.leeway.as_secs();
        let mut seen = self.seen_proofs.lock().expect("poisoned");
        seen.retain(|_, expires| *expires > now);
        if seen.contains_key(jti) {
            return Err(AuthError::InvalidProof(
                "this proof was already used".into(),
            ));
        }
        seen.insert(jti.to_owned(), iat + window);
        Ok(())
    }
}

/// Extracts the token from `Authorization: DPoP <token>`.
fn parse_authorization(value: &str) -> Result<&str, AuthError> {
    let (scheme, token) = value
        .trim()
        .split_once(' ')
        .ok_or_else(|| AuthError::InvalidRequest("malformed Authorization header".into()))?;
    if scheme.eq_ignore_ascii_case("dpop") {
        Ok(token.trim())
    } else if scheme.eq_ignore_ascii_case("bearer") {
        Err(AuthError::InvalidToken(
            "Solid-OIDC access tokens must be DPoP-bound: use the DPoP scheme".into(),
        ))
    } else {
        Err(AuthError::InvalidRequest(format!(
            "unsupported authorization scheme {scheme}"
        )))
    }
}

/// Issuer IRIs compare equal up to a trailing slash: providers and profiles
/// disagree on it.
fn same_issuer(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

#[cfg(test)]
mod tests;

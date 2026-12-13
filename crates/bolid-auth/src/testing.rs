//! A fake identity provider and fetcher for tests (feature `testing`).
//!
//! The keys below are throwaway P-256 keys generated for tests only.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use jsonwebtoken::jwk::{Jwk, ThumbprintHash};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};

use crate::{BoxFuture, Fetch, FetchError, Fetched};

const ISSUER_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJWbIqUx3Q3LRc/+w\nAuakscMV5VHg/W685az3IvLG9aehRANCAARGjIzsR6iUBuVhapbDSG570oK9WHva\nPqH1Ad8u49l0bjuOpcSmvbBfzkTsZeiSO+k027Djsubs3zAdc2FVefqi\n-----END PRIVATE KEY-----";
const ISSUER_X: &str = "RoyM7EeolAblYWqWw0hue9KCvVh72j6h9QHfLuPZdG4";
const ISSUER_Y: &str = "O46lxKa9sF_OROxl6JI76TTbsOOy5uzfMB1zYVV5-qI";
const CLIENT_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKF1ZIa+gP8yuQfDP\nkS+KwzH7AIWX5hxFlzjkZJA6UM6hRANCAAQ+8Yz1yQ4htwmimegrTf/Y8WHhlDha\nSKiM3T8kJZfxIVt2XW+uGOywoVO+fB/MVx1lRolnOMdUy6AjRfmB+DHb\n-----END PRIVATE KEY-----";
const CLIENT_X: &str = "PvGM9ckOIbcJopnoK03_2PFh4ZQ4WkiojN0_JCWX8SE";
const CLIENT_Y: &str = "W3Zdb64Y7LChU758H8xXHWVGiWc4x1TLoCNF-YH4Mds";
const OTHER_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgaRsoCotnOmZiJE+k\naMKeVsRux7526J3BdQ8uuDiT8XuhRANCAAQfE0bPEGpN/1e3Mq+4EF4SR/8YdWfT\nqdd2oZ+JXT/WAcmLP1zWcoajo7Z7R6Vp/EtENahBJ7h5ClBaZtLs8u/a\n-----END PRIVATE KEY-----";
const OTHER_X: &str = "HxNGzxBqTf9XtzKvuBBeEkf_GHVn06nXdqGfiV0_1gE";
const OTHER_Y: &str = "yYs_XNZyhqOjtntHpWn8S0Q1qEEnuHkKUFpm0uzy79o";

fn jwk(x: &str, y: &str, kid: Option<&str>) -> Value {
    let mut v = json!({"kty": "EC", "crv": "P-256", "x": x, "y": y, "alg": "ES256"});
    if let Some(kid) = kid {
        v["kid"] = json!(kid);
    }
    v
}

fn key(pem: &str) -> EncodingKey {
    EncodingKey::from_ec_pem(pem.as_bytes()).expect("test key")
}

/// A fake OpenID provider with one signing key, and a client with one DPoP
/// key. A third key stands in for an attacker.
pub struct TestIdp {
    pub issuer: String,
}

pub const KID: &str = "test-key";

impl TestIdp {
    pub fn new(issuer: &str) -> Self {
        Self {
            issuer: issuer.to_owned(),
        }
    }

    /// The thumbprint of the client's DPoP key.
    pub fn jkt(&self) -> String {
        let jwk: Jwk = serde_json::from_value(jwk(CLIENT_X, CLIENT_Y, None)).expect("jwk");
        jwk.thumbprint(ThumbprintHash::SHA256)
    }

    /// A fetcher serving this provider's metadata and keys, plus a WebID
    /// profile listing it as issuer.
    pub fn fetch(&self, webid: &str) -> StubFetch {
        let fetch = StubFetch::default();
        let base = self.issuer.trim_end_matches('/');
        fetch.serve(
            &format!("{base}/.well-known/openid-configuration"),
            "application/json",
            &json!({"issuer": self.issuer, "jwks_uri": format!("{base}/jwks")}).to_string(),
        );
        fetch.serve(
            &format!("{base}/jwks"),
            "application/json",
            &json!({"keys": [jwk(ISSUER_X, ISSUER_Y, Some(KID))]}).to_string(),
        );
        fetch.serve(
            webid.split('#').next().unwrap_or_default(),
            "text/turtle",
            &format!(
                "<{webid}> <http://www.w3.org/ns/solid/terms#oidcIssuer> <{}> .",
                self.issuer
            ),
        );
        fetch
    }

    /// The standard claims of an access token for `webid`, valid now.
    pub fn claims(&self, webid: &str) -> Value {
        let now = crate::jwt::now();
        json!({
            "iss": self.issuer,
            "aud": ["solid", "https://app.example/id"],
            "webid": webid,
            "client_id": "https://app.example/id",
            "iat": now,
            "exp": now + 300,
            "cnf": {"jkt": self.jkt()},
        })
    }

    /// Signs access token claims with the issuer's key.
    pub fn sign_token(&self, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(KID.into());
        header.typ = Some("at+jwt".into());
        encode(&header, claims, &key(ISSUER_PEM)).expect("sign")
    }

    /// Signs access token claims with a key the issuer does not publish.
    pub fn forge_token(&self, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(KID.into());
        encode(&header, claims, &key(OTHER_PEM)).expect("sign")
    }

    pub fn token(&self, webid: &str) -> String {
        self.sign_token(&self.claims(webid))
    }

    /// The claims of a DPoP proof for a request.
    pub fn proof_claims(&self, method: &str, url: &str, token: Option<&str>) -> Value {
        use base64::Engine;
        use sha2::Digest;
        let mut claims = json!({
            "jti": format!("{:x}", rand_id()),
            "htm": method,
            "htu": url,
            "iat": crate::jwt::now(),
        });
        if let Some(token) = token {
            claims["ath"] = json!(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(sha2::Sha256::digest(token.as_bytes()))
            );
        }
        claims
    }

    /// Signs proof claims with the client's DPoP key.
    pub fn sign_proof(&self, claims: &Value) -> String {
        self.sign_proof_with(claims, CLIENT_PEM, CLIENT_X, CLIENT_Y)
    }

    /// Signs proof claims with another key, embedding that key.
    pub fn sign_proof_with_other_key(&self, claims: &Value) -> String {
        self.sign_proof_with(claims, OTHER_PEM, OTHER_X, OTHER_Y)
    }

    fn sign_proof_with(&self, claims: &Value, pem: &str, x: &str, y: &str) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.typ = Some("dpop+jwt".into());
        header.jwk = Some(serde_json::from_value(jwk(x, y, None)).expect("jwk"));
        encode(&header, claims, &key(pem)).expect("sign")
    }

    pub fn proof(&self, method: &str, url: &str, token: &str) -> String {
        self.sign_proof(&self.proof_claims(method, url, Some(token)))
    }
}

fn rand_id() -> u128 {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed) as u128;
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    t ^ (n << 64)
}

/// A [`Fetch`] that serves fixed documents and counts requests.
#[derive(Default)]
pub struct StubFetch {
    docs: Mutex<HashMap<String, Fetched>>,
    calls: AtomicUsize,
}

impl StubFetch {
    pub fn serve(&self, url: &str, content_type: &str, body: &str) {
        self.docs.lock().expect("poisoned").insert(
            url.to_owned(),
            Fetched {
                content_type: content_type.to_owned(),
                body: body.as_bytes().to_vec(),
                url: url.to_owned(),
            },
        );
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl Fetch for StubFetch {
    fn get<'a>(
        &'a self,
        url: &'a str,
        _accept: &'a str,
    ) -> BoxFuture<'a, Result<Fetched, FetchError>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let found = self.docs.lock().expect("poisoned").get(url).cloned();
        Box::pin(async move { found.ok_or_else(|| FetchError(format!("{url}: 404"))) })
    }
}

//! A test key and request signer (feature `testing`). The private key is
//! public: never trust it outside tests.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue};
use jsonwebtoken::{Algorithm, EncodingKey};
use serde_json::json;

const PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MC4CAQAwBQYDK2VwBCIEIIGTTZUqWFvDWZiZVAmlGGtwUSyV6qjLvcfO5JukvejK\n\
-----END PRIVATE KEY-----\n";
const PUBLIC_X: &str = "alhJc01qv5GxvvmM8Npzw2Q5iYlLoghOH8SqEs3e6Vw";

/// An Ed25519 key controlled by `webid`, published at `keyid`.
#[derive(Debug, Clone)]
pub struct TestKey {
    pub webid: String,
    pub keyid: String,
}

impl TestKey {
    pub fn new(webid: &str, keyid: &str) -> Self {
        Self {
            webid: webid.to_owned(),
            keyid: keyid.to_owned(),
        }
    }

    /// The public key as a JWK.
    pub fn jwk() -> serde_json::Value {
        json!({"kty": "OKP", "crv": "Ed25519", "x": PUBLIC_X})
    }

    /// A JSON key document describing the key.
    pub fn key_document(&self) -> String {
        json!({
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"],
            "id": self.keyid,
            "type": "JsonWebKey2020",
            "controller": self.webid,
            "publicKeyJwk": Self::jwk(),
        })
        .to_string()
    }

    /// Turtle for a WebID profile that lists the key.
    pub fn profile(&self) -> String {
        format!(
            "<{}> <http://www.w3.org/ns/auth/cert#key> <{}> .",
            self.webid, self.keyid
        )
    }

    /// Signs `@method`, `@target-uri` and `authorization`, adding the
    /// `Authorization`, `Signature-Input` and `Signature` headers.
    pub fn sign(&self, method: &str, target_uri: &str, created: i64, headers: &mut HeaderMap) {
        self.sign_with(method, target_uri, created, headers, &self.keyid);
    }

    /// Like [`TestKey::sign`], naming `keyid` in the signature parameters.
    pub fn sign_with(
        &self,
        method: &str,
        target_uri: &str,
        created: i64,
        headers: &mut HeaderMap,
        keyid: &str,
    ) {
        let authorization = "HttpSig proof=sig1";
        let params = format!(
            "(\"@method\" \"@target-uri\" \"authorization\");created={created};keyid=\"{keyid}\";alg=\"ed25519\""
        );
        let base = format!(
            "\"@method\": {method}\n\"@target-uri\": {target_uri}\n\"authorization\": {authorization}\n\"@signature-params\": {params}"
        );
        let key = EncodingKey::from_ed_pem(PRIVATE_PEM.as_bytes()).expect("valid test key");
        let signature = jsonwebtoken::crypto::sign(base.as_bytes(), &key, Algorithm::EdDSA)
            .expect("signing works");
        let signature = STANDARD.encode(URL_SAFE_NO_PAD.decode(signature).expect("base64url"));
        let mut set = |name: &'static str, value: String| {
            headers.insert(name, HeaderValue::from_str(&value).expect("ASCII"));
        };
        set("authorization", authorization.to_owned());
        set("signature-input", format!("sig1={params}"));
        set("signature", format!("sig1=:{signature}:"));
    }
}

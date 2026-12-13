use std::sync::Arc;

use bolid_auth::testing::StubFetch;
use http::HeaderValue;

use super::testing::TestKey;
use super::*;

const POD: &str = "https://pod.example/";
const WEBID: &str = "https://alice.example/profile/card#me";
const PROFILE: &str = "https://alice.example/profile/card";
const KEYID: &str = "https://alice.example/keys/1#key";
const URL: &str = "https://pod.example/notes/a.ttl";
const NOW: i64 = 1_800_000_000;

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(NOW as u64)
}

fn key() -> TestKey {
    TestKey::new(WEBID, KEYID)
}

/// A fetcher serving the key document and Alice's profile listing it.
fn fetch() -> StubFetch {
    let fetch = StubFetch::default();
    fetch.serve(
        "https://alice.example/keys/1",
        "application/ld+json",
        &key().key_document(),
    );
    fetch.serve(PROFILE, "text/turtle", &key().profile());
    fetch
}

fn signed(method: &str, created: i64) -> HeaderMap {
    let mut headers = HeaderMap::new();
    key().sign(method, URL, created, &mut headers);
    headers
}

async fn verify_with(
    fetch: StubFetch,
    method: &str,
    headers: &HeaderMap,
) -> Result<Verified, HttpSigError> {
    HttpSig::new(Arc::new(fetch), Settings::default())
        .verify_at(
            Request {
                method,
                target_uri: URL,
                headers,
            },
            now(),
        )
        .await
}

async fn verify(headers: &HeaderMap) -> Result<Verified, HttpSigError> {
    verify_with(fetch(), "GET", headers).await
}

#[tokio::test]
async fn valid_signature_identifies_the_controller() {
    let verified = verify(&signed("GET", NOW - 10)).await.unwrap();
    assert_eq!(
        verified,
        Verified {
            webid: WEBID.to_owned(),
            keyid: KEYID.to_owned()
        }
    );
}

#[tokio::test]
async fn signature_is_bound_to_the_method_and_target() {
    let headers = signed("PUT", NOW);
    let e = verify(&headers).await.unwrap_err();
    assert!(matches!(e, HttpSigError::Rejected(_)), "{e}");
    let e = HttpSig::new(Arc::new(fetch()), Settings::default())
        .verify_at(
            Request {
                method: "GET",
                target_uri: "https://pod.example/other",
                headers: &signed("GET", NOW),
            },
            now(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), "invalid_signature");
}

#[tokio::test]
async fn timing_is_checked() {
    for (created, message) in [(NOW - 301, "too old"), (NOW + 61, "future")] {
        let e = verify(&signed("GET", created)).await.unwrap_err();
        assert!(e.to_string().contains(message), "{e}");
    }
    let mut headers = signed("GET", NOW);
    let input = headers["signature-input"]
        .to_str()
        .unwrap()
        .replace(";alg=", &format!(";expires={};alg=", NOW - 1));
    headers.insert("signature-input", HeaderValue::from_str(&input).unwrap());
    let e = verify(&headers).await.unwrap_err();
    assert!(e.to_string().contains("expired"), "{e}");
}

#[tokio::test]
async fn the_webid_must_vouch_for_the_key() {
    let fetch = fetch();
    fetch.serve(
        PROFILE,
        "text/turtle",
        &format!("<{WEBID}> <http://xmlns.com/foaf/0.1/name> \"Alice\"."),
    );
    let e = verify_with(fetch, "GET", &signed("GET", NOW))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("does not list the key"), "{e}");

    // A key described in the profile document itself needs no link.
    let fetch = StubFetch::default();
    let in_profile = TestKey::new(WEBID, "https://alice.example/profile/card#key");
    fetch.serve(
        PROFILE,
        "text/turtle",
        &format!(
            "<{}> <https://w3id.org/security#controller> <{WEBID}>;\n  <https://w3id.org/security#publicKeyJwk> {:?} .",
            in_profile.keyid,
            TestKey::jwk().to_string()
        ),
    );
    let mut headers = HeaderMap::new();
    in_profile.sign("GET", URL, NOW, &mut headers);
    let verified = verify_with(fetch, "GET", &headers).await.unwrap();
    assert_eq!(verified.webid, WEBID);
}

#[tokio::test]
async fn unreachable_documents_are_unavailable() {
    let e = verify_with(StubFetch::default(), "GET", &signed("GET", NOW))
        .await
        .unwrap_err();
    assert!(matches!(e, HttpSigError::Unavailable(_)), "{e}");
    let fetch = StubFetch::default();
    fetch.serve(
        "https://alice.example/keys/1",
        "application/ld+json",
        &key().key_document(),
    );
    let e = verify_with(fetch, "GET", &signed("GET", NOW))
        .await
        .unwrap_err();
    assert!(matches!(e, HttpSigError::Unavailable(_)), "{e}");
}

#[tokio::test]
async fn relative_keyids_resolve_against_the_target() {
    let local = TestKey::new(WEBID, "https://pod.example/keys/k#it");
    let fetch = fetch();
    fetch.serve(
        "https://pod.example/keys/k",
        "application/json",
        &local.key_document(),
    );
    fetch.serve(PROFILE, "text/turtle", &local.profile());
    let mut headers = HeaderMap::new();
    local.sign_with("GET", URL, NOW, &mut headers, "/keys/k#it");
    let verified = verify_with(fetch, "GET", &headers).await.unwrap();
    assert_eq!(verified.keyid, "https://pod.example/keys/k#it");
    let _ = POD;
}

#[tokio::test]
async fn key_documents_must_describe_a_public_key() {
    let cases = [
        ("application/json", serde_json::json!({"id": KEYID, "controller": WEBID}).to_string(), "no publicKeyJwk"),
        ("application/json", serde_json::json!({"id": KEYID, "publicKeyJwk": TestKey::jwk()}).to_string(), "no controller"),
        ("application/json", serde_json::json!({"id": "#other", "publicKeyJwk": TestKey::jwk(), "controller": WEBID}).to_string(), "does not describe"),
        ("application/json", serde_json::json!({"id": KEYID, "controller": WEBID, "publicKeyJwk": {"kty": "oct", "k": "c2VjcmV0"}}).to_string(), "symmetric"),
        ("application/json", serde_json::json!({"id": KEYID, "controller": WEBID, "publicKeyJwk": {"kty": "nope"}}).to_string(), "usable JWK"),
        ("text/turtle", format!("<{KEYID}> <https://w3id.org/security#controller> <{WEBID}> ."), "no sec:publicKeyJwk"),
        ("text/turtle", format!("<{KEYID}> <https://w3id.org/security#publicKeyJwk> {:?} .", TestKey::jwk().to_string()), "no sec:controller"),
        ("text/plain", "hello".to_owned(), "unsupported key document type"),
        ("application/json", "{".to_owned(), "invalid JSON"),
    ];
    for (content_type, body, message) in cases {
        let fetch = fetch();
        fetch.serve("https://alice.example/keys/1", content_type, &body);
        let e = verify_with(fetch, "GET", &signed("GET", NOW))
            .await
            .unwrap_err();
        assert!(e.to_string().contains(message), "{message}: {e}");
    }
    // A DID-style controller document listing the key in verificationMethod.
    let fetch = fetch();
    fetch.serve(
        "https://alice.example/keys/1",
        "application/ld+json",
        &serde_json::json!({
            "id": "https://alice.example/keys/1",
            "controller": WEBID,
            "verificationMethod": [{"id": "#key", "type": "JsonWebKey2020", "publicKeyJwk": TestKey::jwk()}],
        })
        .to_string(),
    );
    assert!(verify_with(fetch, "GET", &signed("GET", NOW)).await.is_ok());
}

#[tokio::test]
async fn requests_must_be_well_formed() {
    let base = signed("GET", NOW);
    let with = |name: &'static str, value: &str| {
        let mut h = base.clone();
        h.insert(name, HeaderValue::from_str(value).unwrap());
        h
    };
    let without = |name: &'static str| {
        let mut h = base.clone();
        h.remove(name);
        h
    };
    let input = base["signature-input"].to_str().unwrap().to_owned();
    let cases = [
        (without("authorization"), "missing authorization"),
        (without("signature"), "missing signature"),
        (with("authorization", "HttpSig"), "proof="),
        (with("authorization", "HttpSig proof=sig2"), "no sig2"),
        (with("authorization", "DPoP abc"), "not an HttpSig"),
        (
            with("signature-input", "nonsense("),
            "malformed Signature-Input",
        ),
        (with("signature", "sig1=\"text\""), "byte sequence"),
        (with("signature", "(("), "malformed Signature"),
        (
            with(
                "signature-input",
                &input.replace("\"authorization\"", "\"date\""),
            ),
            "must cover",
        ),
        (
            with("signature-input", &input.replace(";keyid=", ";kid=")),
            "no keyid",
        ),
        (
            with("signature-input", &input.replace(";created=", ";made=")),
            "no created",
        ),
        (
            with(
                "signature-input",
                &input.replace(";alg=\"ed25519\"", ";alg=\"hmac-sha256\""),
            ),
            "unsupported alg",
        ),
        (
            with(
                "signature-input",
                &input.replace(";alg=\"ed25519\"", ";alg=1"),
            ),
            "alg must be",
        ),
        (
            with(
                "signature-input",
                &input.replace(";alg=", ";expires=\"x\";alg="),
            ),
            "expires must be",
        ),
        (
            with(
                "signature-input",
                &input.replace("(\"@method\"", "(1 \"@method\""),
            ),
            "must be strings",
        ),
        (
            with(
                "signature-input",
                &input.replace("(\"@method\"", "(\"@status\" \"@method\""),
            ),
            "unsupported derived",
        ),
        (
            with(
                "signature-input",
                &input.replace("(\"@method\"", "(\"date\" \"@method\""),
            ),
            "date is missing",
        ),
        (
            with(
                "signature-input",
                &input.replace("(\"@method\"", "(\"x\";sf \"@method\""),
            ),
            "parameters are not supported",
        ),
    ];
    for (headers, message) in cases {
        let e = verify(&headers).await.unwrap_err();
        assert!(e.to_string().contains(message), "{message}: {e}");
    }
}

#[test]
fn components_follow_rfc_9421() {
    let mut headers = HeaderMap::new();
    headers.append("x-list", HeaderValue::from_static(" a "));
    headers.append("x-list", HeaderValue::from_static("b"));
    let request = Request {
        method: "POST",
        target_uri: "https://Pod.Example:8443/a/b?x=1",
        headers: &headers,
    };
    let c = |name| component(&request, name).unwrap();
    assert_eq!(c("@method"), "POST");
    assert_eq!(c("@authority"), "pod.example:8443");
    assert_eq!(c("@scheme"), "https");
    assert_eq!(c("@path"), "/a/b");
    assert_eq!(c("@query"), "?x=1");
    assert_eq!(c("@request-target"), "/a/b?x=1");
    assert_eq!(c("x-list"), "a, b");
    let root = Request {
        target_uri: "https://pod.example",
        ..request
    };
    assert_eq!(component(&root, "@path").unwrap(), "/");
    assert_eq!(component(&root, "@query").unwrap(), "?");
    assert_eq!(component(&root, "@request-target").unwrap(), "/");
}

#[test]
fn algorithms_follow_the_key() {
    let jwk = |v: serde_json::Value| serde_json::from_value::<Jwk>(v).unwrap();
    let ed = jwk(TestKey::jwk());
    assert_eq!(algorithm(None, &ed).unwrap(), Algorithm::EdDSA);
    assert_eq!(algorithm(Some("ed25519"), &ed).unwrap(), Algorithm::EdDSA);
    for (alg, expected) in [
        ("rsa-pss-sha512", Algorithm::PS512),
        ("rsa-v1_5-sha256", Algorithm::RS256),
        ("ecdsa-p256-sha256", Algorithm::ES256),
        ("ecdsa-p384-sha384", Algorithm::ES384),
    ] {
        assert_eq!(algorithm(Some(alg), &ed).unwrap(), expected);
    }
    let ec = |crv: &str| jwk(serde_json::json!({"kty": "EC", "crv": crv, "x": "AA", "y": "AA"}));
    assert_eq!(algorithm(None, &ec("P-256")).unwrap(), Algorithm::ES256);
    assert_eq!(algorithm(None, &ec("P-384")).unwrap(), Algorithm::ES384);
    assert!(algorithm(None, &ec("P-521")).is_err());
    let rsa = jwk(serde_json::json!({"kty": "RSA", "n": "AQAB", "e": "AQAB"}));
    assert_eq!(algorithm(None, &rsa).unwrap(), Algorithm::PS512);
    let rsa256 = jwk(serde_json::json!({"kty": "RSA", "n": "AQAB", "e": "AQAB", "alg": "RS256"}));
    assert_eq!(algorithm(None, &rsa256).unwrap(), Algorithm::RS256);
    let hmac = jwk(serde_json::json!({"kty": "oct", "k": "AA", "alg": "HS256"}));
    assert!(algorithm(None, &hmac).is_err());
    let oct = jwk(serde_json::json!({"kty": "oct", "k": "AA"}));
    assert!(algorithm(None, &oct).is_err());
}

#[test]
fn recognises_the_method() {
    assert!(is_httpsig("HttpSig proof=sig1"));
    assert!(is_httpsig("httpsig"));
    assert!(!is_httpsig("DPoP token"));
    assert_eq!(
        HttpSigError::InvalidRequest(String::new()).code(),
        "invalid_request"
    );
    assert_eq!(
        proof_label("HttpSig proof=\"sig1\", webid=x").unwrap(),
        "sig1"
    );
}

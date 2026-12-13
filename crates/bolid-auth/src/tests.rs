//! Authentication flow tests against a fake identity provider. Each names the
//! Solid-OIDC or RFC 9449 rule it covers.

use std::sync::Arc;

use serde_json::json;

use crate::testing::{StubFetch, TestIdp};
use crate::{Agent, AuthError, Authenticator, Credentials, RequestInfo, Settings};

const ISSUER: &str = "https://idp.example/";
const WEBID: &str = "https://alice.example/profile/card#me";
const URL: &str = "https://pod.example/data/doc.ttl";

fn setup() -> (TestIdp, Arc<StubFetch>, Authenticator) {
    let idp = TestIdp::new(ISSUER);
    let fetch = Arc::new(idp.fetch(WEBID));
    let auth = Authenticator::new(fetch.clone(), Settings::default());
    (idp, fetch, auth)
}

async fn run(auth: &Authenticator, token: &str, proof: &str) -> Result<Credentials, AuthError> {
    let authorization = format!("DPoP {token}");
    auth.authenticate(RequestInfo {
        method: "GET",
        url: URL,
        authorization: Some(&authorization),
        dpop: Some(proof),
    })
    .await
}

fn alice() -> Credentials {
    Credentials::Agent(Agent {
        webid: WEBID.into(),
        client_id: Some("https://app.example/id".into()),
        issuer: Some(ISSUER.into()),
    })
}

#[tokio::test]
async fn no_authorization_is_anonymous() {
    let (_, _, auth) = setup();
    let request = RequestInfo {
        method: "GET",
        url: URL,
        authorization: None,
        dpop: None,
    };
    assert_eq!(auth.authenticate(request).await, Ok(Credentials::Anonymous));
}

#[tokio::test]
async fn valid_token_and_proof_identify_the_webid() {
    let (idp, fetch, auth) = setup();
    let token = idp.token(WEBID);
    assert_eq!(
        run(&auth, &token, &idp.proof("GET", URL, &token)).await,
        Ok(alice())
    );
    let calls = fetch.calls();
    // Keys and the WebID's issuers are cached.
    assert_eq!(
        run(&auth, &token, &idp.proof("GET", URL, &token)).await,
        Ok(alice())
    );
    assert_eq!(fetch.calls(), calls);
}

#[tokio::test]
async fn proofs_without_ath_and_with_query_strings_are_accepted() {
    let (idp, _, auth) = setup();
    let token = idp.token(WEBID);
    let proof = idp.sign_proof(&idp.proof_claims("get", &format!("{URL}#frag"), None));
    let authorization = format!("DPoP {token}");
    let request = RequestInfo {
        method: "GET",
        url: &format!("{URL}?x=1"),
        authorization: Some(&authorization),
        dpop: Some(&proof),
    };
    assert_eq!(auth.authenticate(request).await, Ok(alice()));
}

#[tokio::test]
async fn bearer_and_unknown_schemes_are_rejected() {
    let (_, _, auth) = setup();
    for (header, code) in [
        ("Bearer abc", "invalid_token"),
        ("Basic abc", "invalid_request"),
        ("DPoP", "invalid_request"),
    ] {
        let err = auth
            .authenticate(RequestInfo {
                method: "GET",
                url: URL,
                authorization: Some(header),
                dpop: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), code, "{header}: {err}");
    }
}

#[tokio::test]
async fn missing_proof_is_rejected() {
    let (idp, _, auth) = setup();
    let authorization = format!("DPoP {}", idp.token(WEBID));
    let err = auth
        .authenticate(RequestInfo {
            method: "GET",
            url: URL,
            authorization: Some(&authorization),
            dpop: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidProof(_)), "{err}");
}

#[tokio::test]
async fn token_rules() {
    // Solid-OIDC §8.3: signature, audience, expiry, DPoP binding, WebID.
    let (idp, _, auth) = setup();
    let base = idp.claims(WEBID);
    let cases = [
        ("forged signature", idp.forge_token(&base)),
        (
            "wrong audience",
            idp.sign_token(&{
                let mut c = base.clone();
                c["aud"] = json!("https://other.example/");
                c
            }),
        ),
        (
            "expired",
            idp.sign_token(&{
                let mut c = base.clone();
                c["exp"] = json!(crate::jwt::now() - 3600);
                c
            }),
        ),
        (
            "unbound",
            idp.sign_token(&{
                let mut c = base.clone();
                c.as_object_mut().unwrap().remove("cnf");
                c
            }),
        ),
        (
            "no webid",
            idp.sign_token(&{
                let mut c = base.clone();
                c.as_object_mut().unwrap().remove("webid");
                c["sub"] = json!("alice");
                c
            }),
        ),
        ("not a JWT", "abc.def".to_owned()),
    ];
    for (name, token) in cases {
        let err = run(&auth, &token, &idp.proof("GET", URL, &token))
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidToken(_)), "{name}: {err}");
    }
}

#[tokio::test]
async fn sub_is_the_webid_when_it_is_a_url() {
    let (idp, _, auth) = setup();
    let mut claims = idp.claims(WEBID);
    claims.as_object_mut().unwrap().remove("webid");
    claims["sub"] = json!(WEBID);
    let token = idp.sign_token(&claims);
    assert_eq!(
        run(&auth, &token, &idp.proof("GET", URL, &token)).await,
        Ok(alice())
    );
}

#[tokio::test]
async fn proof_rules() {
    // RFC 9449 §4.3: key binding, typ, htm, htu, iat, ath.
    let (idp, _, auth) = setup();
    let token = idp.token(WEBID);
    let claims = idp.proof_claims("GET", URL, Some(&token));
    let with = |k: &str, v: serde_json::Value| {
        let mut c = claims.clone();
        c[k] = v;
        idp.sign_proof(&c)
    };
    let cases = [
        ("other key", idp.sign_proof_with_other_key(&claims)),
        ("method", with("htm", json!("PUT"))),
        ("url", with("htu", json!("https://pod.example/other"))),
        ("stale", with("iat", json!(crate::jwt::now() - 3600))),
        ("future", with("iat", json!(crate::jwt::now() + 3600))),
        ("ath", with("ath", json!("AAAA"))),
        ("access token as proof", token.clone()),
    ];
    for (name, proof) in cases {
        let err = run(&auth, &token, &proof).await.unwrap_err();
        assert!(matches!(err, AuthError::InvalidProof(_)), "{name}: {err}");
        assert_eq!(err.code(), "invalid_dpop_proof");
    }
}

#[tokio::test]
async fn proofs_cannot_be_replayed() {
    let (idp, _, auth) = setup();
    let token = idp.token(WEBID);
    let proof = idp.proof("GET", URL, &token);
    assert!(run(&auth, &token, &proof).await.is_ok());
    let err = run(&auth, &token, &proof).await.unwrap_err();
    assert!(err.to_string().contains("already used"), "{err}");
}

#[tokio::test]
async fn the_webid_must_trust_the_issuer() {
    // Solid-OIDC §5.1: the issuer must be listed as solid:oidcIssuer.
    let (idp, fetch, auth) = setup();
    fetch.serve(
        "https://alice.example/profile/card",
        "text/turtle",
        "<#me> <http://www.w3.org/ns/solid/terms#oidcIssuer> <https://elsewhere.example/> .",
    );
    let token = idp.token(WEBID);
    let err = run(&auth, &token, &idp.proof("GET", URL, &token))
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::UntrustedIssuer(_)), "{err}");
    assert_eq!(err.code(), "invalid_token");
}

#[tokio::test]
async fn issuers_match_up_to_a_trailing_slash() {
    let idp = TestIdp::new("https://idp.example");
    let fetch = Arc::new(idp.fetch(WEBID));
    fetch.serve(
        "https://alice.example/profile/card",
        "application/ld+json",
        r#"{"@id": "https://alice.example/profile/card#me",
            "http://www.w3.org/ns/solid/terms#oidcIssuer": {"@id": "https://idp.example/"}}"#,
    );
    let auth = Authenticator::new(fetch, Settings::default());
    let token = idp.token(WEBID);
    assert!(
        run(&auth, &token, &idp.proof("GET", URL, &token))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn unreachable_issuers_and_profiles_are_reported() {
    let idp = TestIdp::new(ISSUER);
    let auth = Authenticator::new(Arc::new(StubFetch::default()), Settings::default());
    let token = idp.token(WEBID);
    let err = run(&auth, &token, &idp.proof("GET", URL, &token))
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Unavailable(_)), "{err}");

    let fetch = idp.fetch(WEBID);
    fetch.serve("https://alice.example/profile/card", "text/html", "<html/>");
    let auth = Authenticator::new(Arc::new(fetch), Settings::default());
    let err = run(&auth, &token, &idp.proof("GET", URL, &token))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("unsupported profile type"),
        "{err}"
    );
}

#[tokio::test]
async fn insecure_issuers_are_refused() {
    let idp = TestIdp::new("http://idp.example/");
    let auth = Authenticator::new(Arc::new(idp.fetch(WEBID)), Settings::default());
    let token = idp.token(WEBID);
    let err = run(&auth, &token, &idp.proof("GET", URL, &token))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("https"), "{err}");
}

#[tokio::test]
async fn provider_metadata_must_name_the_issuer() {
    let idp = TestIdp::new(ISSUER);
    let fetch = idp.fetch(WEBID);
    fetch.serve(
        "https://idp.example/.well-known/openid-configuration",
        "application/json",
        r#"{"issuer": "https://evil.example/", "jwks_uri": "https://idp.example/jwks"}"#,
    );
    let auth = Authenticator::new(Arc::new(fetch), Settings::default());
    let token = idp.token(WEBID);
    let err = run(&auth, &token, &idp.proof("GET", URL, &token))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("calls itself"), "{err}");
}

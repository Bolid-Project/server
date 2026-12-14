use super::*;

const URL: &str = "https://pod.example/alice/did";
const DID: &str = "did:solid:pod.example:alice:did";

fn document(extra: &str) -> String {
    format!(
        r##"{{
  "@context": ["https://www.w3.org/ns/did/v1", "https://solid.example/context"],
  "id": "{DID}",
  "controller": "{DID}",
  "verificationMethod": [{{
    "id": "{DID}#key-1",
    "type": "JsonWebKey2020",
    "controller": "{DID}",
    "publicKeyJwk": {{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}
  }}],
  "authentication": ["#key-1"],
  "service": [{{"id": "#storage", "type": "SolidStorage", "serviceEndpoint": "https://pod.example/alice/"}}]{extra}
}}"##
    )
}

fn err(body: &str, url: &str) -> DidError {
    validate(body.as_bytes(), url).unwrap_err()
}

// Method-specific identifier and Mapping a DID to an HTTP URL.
#[test]
fn dids_map_to_https_urls_and_back() {
    let did = SolidDid::parse("did:solid:server.example:guinan").unwrap();
    assert_eq!(did.url(), "https://server.example/guinan");
    assert_eq!(did.to_string(), "did:solid:server.example:guinan");
    assert_eq!(SolidDid::from_url(&did.url()), Some(did));

    let root = SolidDid::parse("did:solid:server.example").unwrap();
    assert_eq!(root.url(), "https://server.example/");
    assert_eq!(SolidDid::from_url("https://server.example/"), Some(root));
    assert_eq!(
        SolidDid::from_url("https://server.example"),
        SolidDid::parse("did:solid:server.example").ok()
    );
}

#[test]
fn invalid_dids_are_refused() {
    for did in [
        "did:web:server.example",
        "DID:SOLID:server.example",
        "did:solid:",
        "did:solid:localhost",
        "did:solid:127.0.0.1",
        "did:solid:server.example%3A8443",
        "did:solid:Server.example",
        "did:solid:-bad.example",
        "did:solid:server.example::x",
        "did:solid:server.example:a/b",
    ] {
        assert!(SolidDid::parse(did).is_err(), "{did}");
    }
    for url in [
        "http://server.example/a",
        "https://server.example:8443/a",
        "https://10.0.0.1/a",
        "https://server.example/a/",
        "https://server.example/a?q",
        "https://server.example/a#f",
    ] {
        assert_eq!(SolidDid::from_url(url), None, "{url}");
    }
}

#[test]
fn media_type() {
    assert!(is_did_media_type("application/did+ld+json"));
    assert!(is_did_media_type("Application/DID+LD+JSON; charset=utf-8"));
    assert!(!is_did_media_type("application/ld+json"));
}

#[test]
fn valid_documents_are_read_as_rdf() {
    let doc = validate(document("").as_bytes(), URL).unwrap();
    assert_eq!(doc.id, DID);
    let triples: Vec<String> = doc.rdf.quads.iter().map(ToString::to_string).collect();
    assert!(
        triples.iter().any(
            |t| t.contains("https://w3id.org/security#authenticationMethod")
                && t.contains(&format!("<{DID}#key-1>"))
        ),
        "{triples:#?}"
    );
    assert!(
        triples
            .iter()
            .any(|t| t.contains("https://w3id.org/security#controller")),
        "{triples:#?}"
    );

    // The context of the spec's example, as a single string.
    let minimal = format!(r#"{{"@context": "https://w3.org/ns/did/v1", "id": "{DID}"}}"#);
    validate(minimal.as_bytes(), URL).unwrap();
}

// Representation: the DID Core context comes first; every term is a DID
// Core one.
#[test]
fn context_and_terms_are_checked() {
    let no_context = format!(r#"{{"id": "{DID}"}}"#);
    assert!(matches!(err(&no_context, URL), DidError::Invalid(m) if m.contains("@context")));
    let wrong_first = format!(
        r#"{{"@context": ["https://solid.example/context", "https://www.w3.org/ns/did/v1"], "id": "{DID}"}}"#
    );
    assert!(matches!(err(&wrong_first, URL), DidError::Invalid(m) if m.contains("first")));
    let object_context = format!(r#"{{"@context": [{{"x": "y"}}], "id": "{DID}"}}"#);
    assert!(matches!(err(&object_context, URL), DidError::Invalid(_)));
    assert!(matches!(
        err(&document(r#", "nickname": "al""#), URL),
        DidError::Invalid(m) if m.contains("nickname")
    ));
}

#[test]
fn the_id_names_the_did_of_the_url() {
    assert!(matches!(
        err(&document(""), "https://pod.example/bob/did"),
        DidError::Invalid(m) if m.contains("did:solid:pod.example:bob:did")
    ));
    // Development pods (plain HTTP, ports) only check the path.
    validate(document("").as_bytes(), "http://localhost:3000/alice/did").unwrap();
    assert!(validate(document("").as_bytes(), "http://localhost:3000/bob/did").is_err());
    let not_solid = r#"{"@context": "https://www.w3.org/ns/did/v1", "id": "did:web:pod.example"}"#;
    assert!(validate(not_solid.as_bytes(), URL).is_err());
    let no_id = r#"{"@context": "https://www.w3.org/ns/did/v1"}"#;
    assert!(validate(no_id.as_bytes(), URL).is_err());
}

#[test]
fn syntax_errors_are_not_validation_errors() {
    assert!(matches!(err("{", URL), DidError::Syntax(_)));
    assert!(matches!(err("[]", URL), DidError::Invalid(_)));
}

#[test]
fn verification_methods_and_services_are_checked() {
    let doc = |methods: &str| {
        format!(
            r#"{{"@context": "https://www.w3.org/ns/did/v1", "id": "{DID}", "verificationMethod": {methods}}}"#
        )
    };
    let method = |extra: &str| {
        format!(r##"[{{"id": "#k", "type": "JsonWebKey2020", "controller": "{DID}"{extra}}}]"##)
    };
    validate(doc(&method("")).as_bytes(), URL).unwrap();
    for bad in [
        r##"{"id": "#k"}"##.to_owned(),
        "[1]".to_owned(),
        r##"[{"id": "#k", "type": "X"}]"##.to_owned(),
        method(r#", "publicKeyJwk": "k""#),
        method(r#", "publicKeyJwk": {"kty": "OKP", "d": "secret"}"#),
        method(r#", "publicKeyJwk": {}, "publicKeyMultibase": "z6M""#),
        method(r#", "secret": 1"#),
        r##"[{"id": "#k", "type": "X", "controller": "https://alice.example/"}]"##.to_owned(),
        r##"[{"id": "k", "type": "X", "controller": "did:solid:pod.example"}]"##.to_owned(),
    ] {
        assert!(validate(doc(&bad).as_bytes(), URL).is_err(), "{bad}");
    }

    let with = |key: &str, value: &str| {
        format!(
            r#"{{"@context": "https://www.w3.org/ns/did/v1", "id": "{DID}", "{key}": {value}}}"#
        )
    };
    validate(with("authentication", &method("")).as_bytes(), URL).unwrap();
    validate(with("controller", &format!(r#"["{DID}"]"#)).as_bytes(), URL).unwrap();
    validate(
        with("alsoKnownAs", r#"["https://alice.example/#me"]"#).as_bytes(),
        URL,
    )
    .unwrap();
    for (key, value) in [
        ("authentication", r##""#k""##),
        ("authentication", r#"["https://x.example/k"]"#),
        ("controller", "1"),
        ("controller", "[1]"),
        ("controller", r#""alice""#),
        ("alsoKnownAs", r#""https://alice.example/""#),
        ("alsoKnownAs", "[1]"),
        ("service", "{}"),
        ("service", r##"[{"id": "#s", "type": "X"}]"##),
        (
            "service",
            r##"[{"id": "#s", "type": "X", "serviceEndpoint": 1}]"##,
        ),
        ("verificationMethod", "{}"),
    ] {
        assert!(
            validate(with(key, value).as_bytes(), URL).is_err(),
            "{key}: {value}"
        );
    }
}

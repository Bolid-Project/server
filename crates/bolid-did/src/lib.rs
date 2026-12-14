//! The Solid DID method (<https://solid.github.io/did-method-solid/>),
//! independent of HTTP and storage.
//!
//! - [`SolidDid`]: `did:solid:` identifiers and their mapping to and from
//!   HTTPS URLs (§ Mapping a DID to an HTTP URL).
//! - [`validate`]: checks a DID document written to a URL: JSON-LD with the
//!   DID Core context first, an `id` naming the DID of that URL, and only
//!   DID Core properties.
//!
//! The Solid context is still a TODO in the spec, so any further context
//! entries are accepted as it, and are not fetched.

use std::fmt;

use bolid_rdf::{Document, Format};
use serde_json::{Map, Value};

/// The DID method name.
pub const METHOD: &str = "solid";
/// The media type of DID documents (DID Core, JSON-LD representation).
pub const MEDIA_TYPE: &str = "application/did+ld+json";
/// The DID Core context, which must come first in `@context`.
pub const DID_CONTEXT: &str = "https://www.w3.org/ns/did/v1";
/// The spec's own example spells the DID Core context without `www`.
const DID_CONTEXT_ALIAS: &str = "https://w3.org/ns/did/v1";
/// The DID Core v1 context document, so that it is never fetched.
pub const DID_CONTEXT_DOCUMENT: &str = include_str!("did-v1.jsonld");

/// Whether `content_type` is the DID document media type.
pub fn is_did_media_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|essence| essence.trim().eq_ignore_ascii_case(MEDIA_TYPE))
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DidError {
    /// The body is not JSON(-LD) (400).
    #[error("{0}")]
    Syntax(String),
    /// The body is not a valid Solid DID document for its URL (422).
    #[error("{0}")]
    Invalid(String),
}

fn invalid<T>(m: impl Into<String>) -> Result<T, DidError> {
    Err(DidError::Invalid(m.into()))
}

/// A `did:solid` identifier: a domain name and optional path segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolidDid {
    pub domain: String,
    pub path: Vec<String>,
}

impl SolidDid {
    /// Parses `did:solid:<domain>(:<segment>)*`. The prefix must be
    /// lowercase; the domain must be a fully qualified domain name, not an
    /// IP address, without port.
    pub fn parse(did: &str) -> Result<Self, DidError> {
        let Some(rest) = did.strip_prefix("did:solid:") else {
            return invalid(format!("{did} does not start with did:solid:"));
        };
        let mut parts = rest.split(':');
        let domain = parts.next().unwrap_or_default();
        check_domain(domain)?;
        let path: Vec<String> = parts.map(str::to_owned).collect();
        if path.iter().any(|s| !valid_segment(s)) {
            return invalid(format!("{did} has an invalid path segment"));
        }
        Ok(Self {
            domain: domain.to_owned(),
            path,
        })
    }

    /// The HTTPS URL of the DID document: `:` become `/`, prefixed with
    /// `https://`. A DID without path maps to the domain's root.
    pub fn url(&self) -> String {
        let mut url = format!("https://{}/", self.domain);
        url.push_str(&self.path.join("/"));
        url
    }

    /// The DID whose document lives at `url`, if `url` can be one: HTTPS,
    /// a domain name without port, no query or fragment, no trailing `/`
    /// after a path.
    pub fn from_url(url: &str) -> Option<Self> {
        let rest = url.strip_prefix("https://")?;
        if rest.contains(['?', '#']) {
            return None;
        }
        let (domain, path) = rest.split_once('/').unwrap_or((rest, ""));
        check_domain(domain).ok()?;
        let path: Vec<String> = if path.is_empty() {
            Vec::new()
        } else {
            path.split('/').map(str::to_owned).collect()
        };
        path.iter().all(|s| valid_segment(s)).then(|| Self {
            domain: domain.to_owned(),
            path,
        })
    }
}

impl fmt::Display for SolidDid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "did:{METHOD}:{}", self.domain)?;
        for s in &self.path {
            write!(f, ":{s}")?;
        }
        Ok(())
    }
}

/// A path segment of a DID: non-empty, and made of characters that are
/// valid in a DID's method-specific identifier (`idchar` or `%XX`).
fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '%'))
}

/// RFC 1035/1123 host names: dot-separated labels of letters, digits and
/// hyphens, at least two labels, not all-numeric (no IPv4), no port.
fn check_domain(domain: &str) -> Result<(), DidError> {
    let labels: Vec<&str> = domain.split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if domain.len() > 253 || labels.len() < 2 || !labels.iter().all(label_ok) {
        return invalid(format!(
            "{domain:?} is not a fully qualified domain name (IP addresses and ports are not allowed)"
        ));
    }
    if labels.iter().all(|l| l.chars().all(|c| c.is_ascii_digit())) {
        return invalid(format!("{domain} is an IP address"));
    }
    if domain.chars().any(|c| c.is_ascii_uppercase()) {
        return invalid(format!("{domain} must be lowercase"));
    }
    Ok(())
}

/// DID Core properties of a DID document (DID Core §5).
const DOCUMENT_PROPERTIES: &[&str] = &[
    "@context",
    "id",
    "alsoKnownAs",
    "controller",
    "verificationMethod",
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
    "service",
];

/// Verification relationships: lists of verification methods or references.
const RELATIONSHIPS: &[&str] = &[
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// Properties of a verification method (DID Core §5.2).
const METHOD_PROPERTIES: &[&str] = &[
    "id",
    "type",
    "controller",
    "publicKeyJwk",
    "publicKeyMultibase",
];

/// Properties of a service (DID Core §5.4).
const SERVICE_PROPERTIES: &[&str] = &["id", "type", "serviceEndpoint"];

/// A DID document that passed [`validate`].
#[derive(Debug, Clone)]
pub struct DidDocument {
    /// The DID it describes.
    pub id: String,
    /// Its RDF reading.
    pub rdf: Document,
}

/// Checks the DID document `body` written to `url`.
///
/// The `id` must be a `did:solid` DID. When `url` is an HTTPS URL that a
/// DID can map to, `id` must be that DID; otherwise (a pod served over plain
/// HTTP or on a port, in development) its path must match `url`'s.
pub fn validate(body: &[u8], url: &str) -> Result<DidDocument, DidError> {
    let json: Value = serde_json::from_slice(body)
        .map_err(|e| DidError::Syntax(format!("a DID document must be JSON: {e}")))?;
    let Value::Object(doc) = &json else {
        return invalid("a DID document must be a JSON object");
    };
    let contexts = check_context(doc)?;
    for key in doc.keys() {
        if !DOCUMENT_PROPERTIES.contains(&key.as_str()) {
            return invalid(format!("{key} is not a DID Core property"));
        }
    }
    let Some(Value::String(id)) = doc.get("id") else {
        return invalid("a DID document must have an id");
    };
    let did = SolidDid::parse(id)?;
    match SolidDid::from_url(url) {
        Some(expected) if expected != did => {
            return invalid(format!("the document at {url} must describe {expected}"));
        }
        Some(_) => {}
        None => {
            let path = url
                .split_once("://")
                .and_then(|(_, rest)| rest.split_once('/'))
                .map_or("", |(_, p)| p);
            if did.path.join("/") != path {
                return invalid(format!(
                    "the document at {url} must describe a DID whose path is {path:?}"
                ));
            }
        }
    }
    if let Some(controller) = doc.get("controller") {
        for c in strings_or_list(controller, "controller")? {
            check_did_url(c, "controller")?;
        }
    }
    if let Some(aka) = doc.get("alsoKnownAs") {
        let Value::Array(items) = aka else {
            return invalid("alsoKnownAs must be a list");
        };
        if !items.iter().all(Value::is_string) {
            return invalid("alsoKnownAs must list URIs");
        }
    }
    if let Some(methods) = doc.get("verificationMethod") {
        let Value::Array(methods) = methods else {
            return invalid("verificationMethod must be a list");
        };
        for m in methods {
            check_method(m)?;
        }
    }
    for relationship in RELATIONSHIPS {
        let Some(value) = doc.get(*relationship) else {
            continue;
        };
        let Value::Array(items) = value else {
            return invalid(format!("{relationship} must be a list"));
        };
        for item in items {
            match item {
                Value::String(reference) => check_did_url(reference, relationship)?,
                other => check_method(other)?,
            }
        }
    }
    if let Some(services) = doc.get("service") {
        let Value::Array(services) = services else {
            return invalid("service must be a list");
        };
        for s in services {
            check_service(s)?;
        }
    }

    // The triples, read with the DID Core context and any further (Solid)
    // context as an empty one. Relative DID URLs (`#key-1`) resolve against
    // the DID (DID Core §3.2.2).
    let mut known: Vec<(&str, &str)> = vec![
        (DID_CONTEXT, DID_CONTEXT_DOCUMENT),
        (DID_CONTEXT_ALIAS, DID_CONTEXT_DOCUMENT),
    ];
    for extra in contexts.iter().skip(1) {
        known.push((extra, "{\"@context\": {}}"));
    }
    let rdf = bolid_rdf::parse_with_contexts(body, Format::JsonLd, id, &known)
        .map_err(|e| DidError::Syntax(e.to_string()))?;
    Ok(DidDocument {
        id: id.clone(),
        rdf,
    })
}

/// `@context` must be the DID Core context, or a list starting with it
/// whose other entries are URLs. Returns the list.
fn check_context(doc: &Map<String, Value>) -> Result<Vec<String>, DidError> {
    let contexts = match doc.get("@context") {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| match v {
                Value::String(s) => Ok(s.clone()),
                _ => invalid("@context entries must be URLs"),
            })
            .collect::<Result<_, _>>()?,
        _ => return invalid("a DID document needs an @context"),
    };
    match contexts.first().map(String::as_str) {
        Some(DID_CONTEXT | DID_CONTEXT_ALIAS) => Ok(contexts),
        _ => invalid(format!("the first @context must be {DID_CONTEXT}")),
    }
}

fn strings_or_list<'a>(value: &'a Value, name: &str) -> Result<Vec<&'a str>, DidError> {
    match value {
        Value::String(s) => Ok(vec![s]),
        Value::Array(items) => items
            .iter()
            .map(|v| v.as_str().ok_or(()))
            .collect::<Result<_, _>>()
            .or_else(|()| invalid(format!("{name} must be DIDs"))),
        _ => invalid(format!("{name} must be a DID or a list of DIDs")),
    }
}

/// A DID URL (`did:<method>:...`, maybe with fragment) or a relative
/// fragment reference.
fn check_did_url(value: &str, name: &str) -> Result<(), DidError> {
    if value.starts_with('#') {
        return Ok(());
    }
    let mut parts = value.splitn(3, ':');
    let ok = parts.next() == Some("did")
        && parts.next().is_some_and(|m| {
            !m.is_empty()
                && m.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
        && parts.next().is_some_and(|rest| !rest.is_empty());
    if ok {
        Ok(())
    } else {
        invalid(format!("{name}: {value} is not a DID URL"))
    }
}

fn check_object<'a>(
    value: &'a Value,
    what: &str,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>, DidError> {
    let Value::Object(o) = value else {
        return invalid(format!("a {what} must be an object"));
    };
    for key in o.keys() {
        if !allowed.contains(&key.as_str()) {
            return invalid(format!("{key} is not a property of a {what}"));
        }
    }
    for key in ["id", "type"] {
        if !matches!(o.get(key), Some(Value::String(_))) {
            return invalid(format!("a {what} needs a string {key}"));
        }
    }
    Ok(o)
}

/// A verification method: id, type and controller, plus at most one of
/// the key representations.
fn check_method(value: &Value) -> Result<(), DidError> {
    let o = check_object(value, "verification method", METHOD_PROPERTIES)?;
    check_did_url(
        o["id"].as_str().unwrap_or_default(),
        "verification method id",
    )?;
    match o.get("controller") {
        Some(Value::String(c)) => check_did_url(c, "verification method controller")?,
        _ => return invalid("a verification method needs a controller"),
    }
    if o.contains_key("publicKeyJwk") && o.contains_key("publicKeyMultibase") {
        return invalid("a verification method has one key representation");
    }
    if o.get("publicKeyJwk").is_some_and(|k| !k.is_object()) {
        return invalid("publicKeyJwk must be a JSON Web Key");
    }
    if let Some(Value::Object(jwk)) = o.get("publicKeyJwk") {
        if jwk.contains_key("d") {
            return invalid("publicKeyJwk must not contain private key material");
        }
    }
    Ok(())
}

/// A service: id, type and serviceEndpoint (a URI, a map or a list).
fn check_service(value: &Value) -> Result<(), DidError> {
    let o = check_object(value, "service", SERVICE_PROPERTIES)?;
    match o.get("serviceEndpoint") {
        Some(Value::String(_) | Value::Object(_) | Value::Array(_)) => Ok(()),
        _ => invalid("a service needs a serviceEndpoint"),
    }
}

#[cfg(test)]
mod tests;

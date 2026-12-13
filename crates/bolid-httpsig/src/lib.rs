//! HttpSig authentication for Solid (<https://solid.github.io/httpsig/>).
//!
//! A client authenticates with `Authorization: HttpSig proof=<label>` and an
//! HTTP Message Signature (RFC 9421) named `<label>` in the
//! `Signature-Input` and `Signature` headers. HttpSig reads the signature's
//! `keyid` as a URL: the server fetches it, takes the public key
//! (`publicKeyJwk`) and its `controller`, and checks the signature.
//!
//! The controller is the agent's WebID. It is trusted only when the WebID
//! vouches for the key: the key is described in the WebID's own profile
//! document, or the profile links the WebID to the key IRI with
//! `cert:key`, `sec:verificationMethod`, `sec:authentication` or
//! `sec:assertionMethod`. Otherwise anyone could publish a key document
//! naming someone else's WebID as its controller.
//!
//! The signature must cover `@method`, the target (`@target-uri`, or
//! `@authority` with `@path` or `@request-target`) and the `Authorization`
//! header, and carry `created` (at most [`Settings::max_age`] old) and
//! `keyid`.

mod sf;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bolid_auth::{Fetch, Fetched};
use bolid_rdf::Format;
use bolid_vocab::{cert, sec};
use http::HeaderMap;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk};
use jsonwebtoken::{Algorithm, DecodingKey};
use oxiri::{Iri, IriRef};
use oxrdf::{NamedNodeRef, NamedOrBlankNodeRef, TermRef};
use serde_json::Value;

use sf::{Item, Member, Params};

/// The `WWW-Authenticate` scheme and `Authorization` method.
pub const SCHEME: &str = "HttpSig";

/// What a signature must cover, as an `Accept-Signature` value (RFC 9421
/// §5.1) sent with challenges.
pub const ACCEPT_SIGNATURE: &str =
    "sig1=(\"@method\" \"@target-uri\" \"authorization\");created;keyid";

/// Profile predicates by which a WebID vouches for a key.
const KEY_LINKS: [NamedNodeRef<'static>; 4] = [
    cert::KEY,
    sec::VERIFICATION_METHOD,
    sec::AUTHENTICATION,
    sec::ASSERTION_METHOD,
];

const RDF_ACCEPT: &str = "application/ld+json, text/turtle;q=0.9, application/json;q=0.8";

#[derive(Debug, Clone)]
pub struct Settings {
    /// How old `created` may be.
    pub max_age: Duration,
    /// How far in the future `created` may be (clock skew).
    pub skew: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(300),
            skew: Duration::from_secs(60),
        }
    }
}

/// A verified request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The key's controller, vouched for by its profile.
    pub webid: String,
    /// The key that signed the request.
    pub keyid: String,
}

/// The request being verified.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a str,
    /// The absolute request URL, as the client addressed it.
    pub target_uri: &'a str,
    pub headers: &'a HeaderMap,
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum HttpSigError {
    /// The request does not carry a usable signature.
    #[error("invalid HttpSig request: {0}")]
    InvalidRequest(String),
    /// The signature does not verify, or its key is not trusted.
    #[error("HttpSig signature rejected: {0}")]
    Rejected(String),
    /// A key or profile document could not be fetched or read.
    #[error("cannot check the HttpSig key: {0}")]
    Unavailable(String),
}

impl HttpSigError {
    /// The `error` parameter of the challenge.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "invalid_request",
            Self::Rejected(_) | Self::Unavailable(_) => "invalid_signature",
        }
    }
}

fn invalid(m: impl Into<String>) -> HttpSigError {
    HttpSigError::InvalidRequest(m.into())
}

fn rejected(m: impl Into<String>) -> HttpSigError {
    HttpSigError::Rejected(m.into())
}

/// Whether an `Authorization` value uses the HttpSig method.
pub fn is_httpsig(authorization: &str) -> bool {
    authorization
        .split_once(' ')
        .map_or(authorization, |(scheme, _)| scheme)
        .eq_ignore_ascii_case(SCHEME)
}

/// Verifies HttpSig requests.
pub struct HttpSig {
    fetch: Arc<dyn Fetch>,
    settings: Settings,
}

impl std::fmt::Debug for HttpSig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpSig")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl HttpSig {
    pub fn new(fetch: Arc<dyn Fetch>, settings: Settings) -> Self {
        Self { fetch, settings }
    }

    /// Verifies the request's HttpSig credentials.
    pub async fn verify(&self, request: Request<'_>) -> Result<Verified, HttpSigError> {
        self.verify_at(request, SystemTime::now()).await
    }

    async fn verify_at(
        &self,
        request: Request<'_>,
        now: SystemTime,
    ) -> Result<Verified, HttpSigError> {
        let signature = Signature::from_request(&request)?;
        signature.check_coverage()?;
        signature.check_time(now, &self.settings)?;
        let keyid = resolve(request.target_uri, &signature.keyid)
            .ok_or_else(|| invalid(format!("keyid {} is not a URL", signature.keyid)))?;
        let base = signature.base(&request)?;

        let fetched = self
            .fetch
            .get(document_of(&keyid), RDF_ACCEPT)
            .await
            .map_err(|e| HttpSigError::Unavailable(format!("{keyid}: {e}")))?;
        let key = read_key(&fetched, &keyid)?;
        let algorithm = algorithm(signature.alg.as_deref(), &key.jwk)?;
        let decoding = DecodingKey::from_jwk(&key.jwk)
            .map_err(|e| rejected(format!("unusable key {keyid}: {e}")))?;
        let valid = jsonwebtoken::crypto::verify(
            &URL_SAFE_NO_PAD.encode(&signature.bytes),
            base.as_bytes(),
            &decoding,
            algorithm,
        )
        .map_err(|e| rejected(format!("cannot verify with {keyid}: {e}")))?;
        if !valid {
            return Err(rejected("the signature does not match"));
        }
        self.check_controller(&key.controller, &keyid, &fetched)
            .await?;
        Ok(Verified {
            webid: key.controller,
            keyid,
        })
    }

    /// The WebID must vouch for the key.
    async fn check_controller(
        &self,
        webid: &str,
        keyid: &str,
        key_document: &Fetched,
    ) -> Result<(), HttpSigError> {
        let profile_url = document_of(webid);
        // The key is described in the profile itself.
        if document_of(&key_document.url) == profile_url && document_of(keyid) == profile_url {
            return Ok(());
        }
        let fetched = self
            .fetch
            .get(profile_url, RDF_ACCEPT)
            .await
            .map_err(|e| HttpSigError::Unavailable(format!("WebID {webid}: {e}")))?;
        let format = Format::from_media_type(&fetched.content_type).ok_or_else(|| {
            HttpSigError::Unavailable(format!(
                "WebID {webid}: unsupported profile type {}",
                fetched.content_type
            ))
        })?;
        let profile = bolid_rdf::parse(&fetched.body, format, &fetched.url)
            .map_err(|e| HttpSigError::Unavailable(format!("WebID {webid}: {e}")))?;
        let vouches = profile.quads.iter().any(|q| {
            q.graph_name.is_default_graph()
                && matches!(q.subject.as_ref(), NamedOrBlankNodeRef::NamedNode(s) if s.as_str() == webid)
                && KEY_LINKS.contains(&q.predicate.as_ref())
                && matches!(q.object.as_ref(), TermRef::NamedNode(o) if o.as_str() == keyid)
        });
        if vouches {
            Ok(())
        } else {
            Err(rejected(format!(
                "the WebID {webid} does not list the key {keyid}"
            )))
        }
    }
}

/// `reference` resolved against `base`.
fn resolve(base: &str, reference: &str) -> Option<String> {
    let reference = IriRef::parse(reference).ok()?;
    Some(
        Iri::parse(base)
            .ok()?
            .resolve(&reference)
            .ok()?
            .into_inner(),
    )
}

/// A URL without its fragment.
fn document_of(url: &str) -> &str {
    url.split('#').next().unwrap_or(url)
}

/// The signature the `Authorization` header names.
#[derive(Debug)]
struct Signature {
    components: Vec<(String, Params)>,
    items: Vec<(Item, Params)>,
    params: Params,
    keyid: String,
    created: i64,
    expires: Option<i64>,
    alg: Option<String>,
    bytes: Vec<u8>,
}

impl Signature {
    fn from_request(request: &Request<'_>) -> Result<Self, HttpSigError> {
        let header = |name: &str| -> Result<&str, HttpSigError> {
            request
                .headers
                .get(name)
                .ok_or_else(|| invalid(format!("missing {name} header")))?
                .to_str()
                .map_err(|_| invalid(format!("{name} is not ASCII")))
        };
        let label = proof_label(header("authorization")?)?;
        let inputs = sf::dictionary(header("signature-input")?)
            .ok_or_else(|| invalid("malformed Signature-Input"))?;
        let signatures =
            sf::dictionary(header("signature")?).ok_or_else(|| invalid("malformed Signature"))?;
        let Some((_, Member::InnerList(items, params))) =
            inputs.into_iter().find(|(k, _)| *k == label)
        else {
            return Err(invalid(format!("Signature-Input has no {label} list")));
        };
        let Some((_, Member::Item(Item::Bytes(bytes), _))) =
            signatures.into_iter().find(|(k, _)| *k == label)
        else {
            return Err(invalid(format!("Signature has no {label} byte sequence")));
        };
        let mut components = Vec::new();
        for (item, p) in &items {
            let Item::String(name) = item else {
                return Err(invalid("component identifiers must be strings"));
            };
            components.push((name.clone(), p.clone()));
        }
        let param = |name: &str| params.iter().find(|(k, _)| k == name).map(|(_, v)| v);
        let keyid = match param("keyid") {
            Some(Item::String(k)) => k.clone(),
            _ => return Err(invalid("the signature has no keyid")),
        };
        let created = match param("created") {
            Some(Item::Integer(c)) => *c,
            _ => return Err(invalid("the signature has no created time")),
        };
        let expires = match param("expires") {
            Some(Item::Integer(e)) => Some(*e),
            None => None,
            Some(_) => return Err(invalid("expires must be an integer")),
        };
        let alg = match param("alg") {
            Some(Item::String(a)) => Some(a.clone()),
            None => None,
            Some(_) => return Err(invalid("alg must be a string")),
        };
        Ok(Self {
            components,
            items,
            params,
            keyid,
            created,
            expires,
            alg,
            bytes,
        })
    }

    fn covers(&self, name: &str) -> bool {
        self.components
            .iter()
            .any(|(c, p)| c == name && p.is_empty())
    }

    fn check_coverage(&self) -> Result<(), HttpSigError> {
        let target = self.covers("@target-uri")
            || (self.covers("@authority")
                && (self.covers("@path") || self.covers("@request-target")));
        if !self.covers("@method") || !target || !self.covers("authorization") {
            return Err(invalid(
                "the signature must cover @method, @target-uri and authorization",
            ));
        }
        Ok(())
    }

    fn check_time(&self, now: SystemTime, settings: &Settings) -> Result<(), HttpSigError> {
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let secs = |d: Duration| i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
        if self.created > now.saturating_add(secs(settings.skew)) {
            return Err(rejected("the signature was created in the future"));
        }
        if now.saturating_sub(self.created) > secs(settings.max_age) {
            return Err(rejected("the signature is too old"));
        }
        if self.expires.is_some_and(|e| e <= now) {
            return Err(rejected("the signature has expired"));
        }
        Ok(())
    }

    /// The signature base (RFC 9421 §2.5).
    fn base(&self, request: &Request<'_>) -> Result<String, HttpSigError> {
        let mut base = String::new();
        for (name, params) in &self.components {
            if !params.is_empty() {
                return Err(invalid(format!(
                    "component parameters are not supported ({name})"
                )));
            }
            let value = component(request, name)?;
            base.push_str(&format!("\"{name}\": {value}\n"));
        }
        base.push_str(&format!(
            "\"@signature-params\": {}",
            sf::serialize_inner_list(&self.items, &self.params)
        ));
        Ok(base)
    }
}

/// The `proof` parameter of `Authorization: HttpSig proof=<label>`.
fn proof_label(authorization: &str) -> Result<String, HttpSigError> {
    let (scheme, rest) = authorization.split_once(' ').unwrap_or((authorization, ""));
    if !scheme.eq_ignore_ascii_case(SCHEME) {
        return Err(invalid("not an HttpSig authorization"));
    }
    rest.split(',')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("proof"))
        .map(|(_, v)| v.trim().trim_matches('"').to_owned())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| invalid("Authorization: HttpSig needs proof=<signature label>"))
}

/// A component value (RFC 9421 §2.1, §2.2).
fn component(request: &Request<'_>, name: &str) -> Result<String, HttpSigError> {
    let url =
        Iri::parse(request.target_uri).map_err(|e| invalid(format!("invalid target URI: {e}")))?;
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    Ok(match name {
        "@method" => request.method.to_owned(),
        "@target-uri" => request.target_uri.to_owned(),
        "@authority" => url.authority().unwrap_or_default().to_ascii_lowercase(),
        "@scheme" => url.scheme().to_ascii_lowercase(),
        "@path" => path.to_owned(),
        "@query" => format!("?{}", url.query().unwrap_or_default()),
        "@request-target" => match url.query() {
            Some(q) => format!("{path}?{q}"),
            None => path.to_owned(),
        },
        n if n.starts_with('@') => {
            return Err(invalid(format!("unsupported derived component {n}")));
        }
        field => {
            let values: Vec<&str> = request
                .headers
                .get_all(field)
                .iter()
                .map(|v| v.to_str().map(str::trim))
                .collect::<Result<_, _>>()
                .map_err(|_| invalid(format!("{field} is not ASCII")))?;
            if values.is_empty() {
                return Err(invalid(format!("the signed field {field} is missing")));
            }
            values.join(", ")
        }
    })
}

/// A key read from a key document.
struct Key {
    jwk: Jwk,
    controller: String,
}

/// Finds `keyid` in a JSON(-LD) or RDF document.
fn read_key(fetched: &Fetched, keyid: &str) -> Result<Key, HttpSigError> {
    let media = fetched
        .content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let (jwk, controller) = if media == "application/json" || media == "application/ld+json" {
        read_json_key(fetched, keyid)?
    } else {
        read_rdf_key(fetched, keyid)?
    };
    let jwk: Jwk = serde_json::from_value(jwk)
        .map_err(|e| rejected(format!("{keyid} is not a usable JWK: {e}")))?;
    if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) {
        return Err(rejected("symmetric keys cannot identify an agent"));
    }
    Ok(Key { jwk, controller })
}

/// JSON documents are read as plain JSON with `id`, `controller` and
/// `publicKeyJwk` members (JsonWebKey2020 / controller documents), resolving
/// relative IRIs against the document URL. Remote contexts are never fetched.
fn read_json_key(fetched: &Fetched, keyid: &str) -> Result<(Value, String), HttpSigError> {
    let value: Value = serde_json::from_slice(&fetched.body)
        .map_err(|e| HttpSigError::Unavailable(format!("{keyid}: invalid JSON: {e}")))?;
    let resolve = |v: &Value| resolve(&fetched.url, v.as_str()?);
    let mut candidates = vec![&value];
    for key in ["verificationMethod", "@graph"] {
        if let Some(Value::Array(items)) = value.get(key) {
            candidates.extend(items);
        }
    }
    let node = candidates
        .into_iter()
        .find(|n| {
            n.get("id")
                .or_else(|| n.get("@id"))
                .and_then(resolve)
                .is_some_and(|id| id == keyid)
        })
        .ok_or_else(|| rejected(format!("{} does not describe {keyid}", fetched.url)))?;
    let jwk = node
        .get("publicKeyJwk")
        .cloned()
        .ok_or_else(|| rejected(format!("{keyid} has no publicKeyJwk")))?;
    let controller = node
        .get("controller")
        .or_else(|| value.get("controller"))
        .and_then(resolve)
        .ok_or_else(|| rejected(format!("{keyid} has no controller")))?;
    Ok((jwk, controller))
}

/// RDF documents use `sec:publicKeyJwk` (a JSON literal) and
/// `sec:controller`.
fn read_rdf_key(fetched: &Fetched, keyid: &str) -> Result<(Value, String), HttpSigError> {
    let format = Format::from_media_type(&fetched.content_type).ok_or_else(|| {
        HttpSigError::Unavailable(format!(
            "{keyid}: unsupported key document type {}",
            fetched.content_type
        ))
    })?;
    let document = bolid_rdf::parse(&fetched.body, format, &fetched.url)
        .map_err(|e| HttpSigError::Unavailable(format!("{keyid}: {e}")))?;
    let mut jwk = None;
    let mut controller = None;
    for q in document
        .quads
        .iter()
        .filter(|q| q.graph_name.is_default_graph())
    {
        if !matches!(q.subject.as_ref(), NamedOrBlankNodeRef::NamedNode(s) if s.as_str() == keyid) {
            continue;
        }
        match q.object.as_ref() {
            TermRef::Literal(l) if q.predicate.as_ref() == sec::PUBLIC_KEY_JWK => {
                jwk = serde_json::from_str(l.value()).ok();
            }
            TermRef::NamedNode(n) if q.predicate.as_ref() == sec::CONTROLLER => {
                controller = Some(n.as_str().to_owned());
            }
            _ => {}
        }
    }
    let jwk = jwk.ok_or_else(|| rejected(format!("{keyid} has no sec:publicKeyJwk")))?;
    let controller =
        controller.ok_or_else(|| rejected(format!("{keyid} has no sec:controller")))?;
    Ok((jwk, controller))
}

/// The JWS algorithm for an RFC 9421 `alg` parameter, or else for the key.
fn algorithm(alg: Option<&str>, jwk: &Jwk) -> Result<Algorithm, HttpSigError> {
    let from_alg = |a: &str| match a {
        "rsa-pss-sha512" => Some(Algorithm::PS512),
        "rsa-v1_5-sha256" => Some(Algorithm::RS256),
        "ecdsa-p256-sha256" => Some(Algorithm::ES256),
        "ecdsa-p384-sha384" => Some(Algorithm::ES384),
        "ed25519" => Some(Algorithm::EdDSA),
        _ => None,
    };
    let algorithm = match alg {
        Some(a) => from_alg(a).ok_or_else(|| rejected(format!("unsupported alg {a}")))?,
        None => match (&jwk.common.key_algorithm, &jwk.algorithm) {
            (Some(a), _) => a
                .to_string()
                .parse()
                .map_err(|_| rejected(format!("unsupported key algorithm {a}")))?,
            (None, AlgorithmParameters::EllipticCurve(p)) => match p.curve {
                EllipticCurve::P256 => Algorithm::ES256,
                EllipticCurve::P384 => Algorithm::ES384,
                _ => return Err(rejected("unsupported curve")),
            },
            (None, AlgorithmParameters::OctetKeyPair(_)) => Algorithm::EdDSA,
            (None, AlgorithmParameters::RSA(_)) => Algorithm::PS512,
            (None, _) => return Err(rejected("cannot tell the key's algorithm")),
        },
    };
    if matches!(
        algorithm,
        Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512
    ) {
        return Err(rejected("symmetric algorithms cannot identify an agent"));
    }
    Ok(algorithm)
}

#[cfg(test)]
mod tests;

//! Access token and DPoP proof verification.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{JwkSet, ThumbprintHash};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{AuthError, RequestInfo, Settings};

pub(crate) fn now() -> u64 {
    jsonwebtoken::get_current_timestamp()
}

fn payload<T: for<'de> Deserialize<'de>>(token: &str) -> Option<T> {
    let mut parts = token.split('.');
    let (_, body, _) = (parts.next()?, parts.next()?, parts.next()?);
    let bytes = URL_SAFE_NO_PAD.decode(body).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The `iss` claim, read before the signature is checked so that the right
/// keys can be fetched. Nothing else is trusted until verification.
pub(crate) fn unverified_issuer(token: &str) -> Result<String, AuthError> {
    #[derive(Deserialize)]
    struct Iss {
        iss: String,
    }
    payload::<Iss>(token)
        .map(|c| c.iss)
        .ok_or_else(|| AuthError::InvalidToken("not a JWT with an iss claim".into()))
}

pub(crate) fn key_id(token: &str) -> Result<Option<String>, AuthError> {
    decode_header(token)
        .map(|h| h.kid)
        .map_err(|e| AuthError::InvalidToken(e.to_string()))
}

/// Algorithms with a public key: shared-secret (HS*) tokens are refused.
fn asymmetric(alg: Algorithm) -> bool {
    !matches!(alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512)
}

/// What the server keeps from a verified access token.
pub(crate) struct AccessClaims {
    pub webid: String,
    pub client_id: Option<String>,
    /// Thumbprint of the DPoP key the token is bound to.
    pub jkt: String,
}

#[derive(Deserialize)]
struct RawAccessClaims {
    webid: Option<String>,
    sub: Option<String>,
    client_id: Option<String>,
    azp: Option<String>,
    cnf: Option<Confirmation>,
}

#[derive(Deserialize)]
struct Confirmation {
    jkt: Option<String>,
}

/// Verifies a Solid-OIDC access token (Solid-OIDC §8.3): signature by one of
/// the issuer's keys, `iss`, audience `solid`, `exp`/`iat`, a DPoP binding
/// and a WebID.
pub(crate) fn verify_access_token(
    token: &str,
    keys: &JwkSet,
    issuer: &str,
    settings: &Settings,
) -> Result<AccessClaims, AuthError> {
    let invalid = |m: String| AuthError::InvalidToken(m);
    let header = decode_header(token).map_err(|e| invalid(e.to_string()))?;
    if !asymmetric(header.alg) {
        return Err(invalid(format!("{:?} tokens are not accepted", header.alg)));
    }
    let jwk = match &header.kid {
        Some(kid) => keys.find(kid),
        None if keys.keys.len() == 1 => keys.keys.first(),
        None => None,
    }
    .ok_or_else(|| invalid("signed with a key the issuer does not publish".into()))?;
    let key = DecodingKey::from_jwk(jwk).map_err(|e| invalid(e.to_string()))?;

    let mut validation = Validation::new(header.alg);
    validation.leeway = settings.leeway.as_secs();
    validation.set_audience(&["solid"]);
    validation.set_issuer(&[issuer]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    let claims = decode::<RawAccessClaims>(token, &key, &validation)
        .map_err(|e| invalid(e.to_string()))?
        .claims;

    let webid = claims
        .webid
        .or_else(|| {
            claims
                .sub
                .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
        })
        .ok_or_else(|| invalid("no webid claim".into()))?;
    let jkt = claims
        .cnf
        .and_then(|c| c.jkt)
        .ok_or_else(|| invalid("not bound to a DPoP key (no cnf.jkt)".into()))?;
    Ok(AccessClaims {
        webid,
        client_id: claims.client_id.or(claims.azp),
        jkt,
    })
}

pub(crate) struct ProofClaims {
    pub jti: String,
    pub iat: u64,
}

#[derive(Deserialize)]
struct RawProofClaims {
    jti: String,
    htm: String,
    htu: String,
    iat: u64,
    ath: Option<String>,
}

/// Verifies a DPoP proof (RFC 9449 §4.3) for this request and token.
pub(crate) fn verify_proof(
    proof: &str,
    token: &str,
    jkt: &str,
    request: RequestInfo<'_>,
    settings: &Settings,
) -> Result<ProofClaims, AuthError> {
    let invalid = |m: String| AuthError::InvalidProof(m);
    let header = decode_header(proof).map_err(|e| invalid(e.to_string()))?;
    if header.typ.as_deref() != Some("dpop+jwt") {
        return Err(invalid("typ must be dpop+jwt".into()));
    }
    if !asymmetric(header.alg) {
        return Err(invalid(format!("{:?} proofs are not accepted", header.alg)));
    }
    let jwk = header
        .jwk
        .ok_or_else(|| invalid("no jwk in the header".into()))?;
    if jwk.thumbprint(ThumbprintHash::SHA256) != jkt {
        return Err(invalid(
            "signed with a key the token is not bound to".into(),
        ));
    }
    let key = DecodingKey::from_jwk(&jwk).map_err(|e| invalid(e.to_string()))?;
    let mut validation = Validation::new(header.alg);
    validation.validate_exp = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    let claims = decode::<RawProofClaims>(proof, &key, &validation)
        .map_err(|e| invalid(e.to_string()))?
        .claims;

    if !claims.htm.eq_ignore_ascii_case(request.method) {
        return Err(invalid(format!(
            "htm is {}, not {}",
            claims.htm, request.method
        )));
    }
    if strip_query(&claims.htu) != strip_query(request.url) {
        return Err(invalid(format!(
            "htu is {}, not {}",
            claims.htu, request.url
        )));
    }
    let now = now();
    let window = settings.leeway.as_secs();
    if claims.iat + window < now || claims.iat > now + window {
        return Err(invalid("iat is outside the accepted window".into()));
    }
    if let Some(ath) = &claims.ath {
        if *ath != URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes())) {
            return Err(invalid("ath does not match the access token".into()));
        }
    }
    Ok(ProofClaims {
        jti: claims.jti,
        iat: claims.iat,
    })
}

/// `htu` is compared without query and fragment (RFC 9449 §4.3).
fn strip_query(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or_default()
}

//! Reading `solid:oidcIssuer` from a WebID profile (Solid-OIDC §5,
//! WebID Profile §3).

use bolid_rdf::Format;
use bolid_vocab::solid;
use oxrdf::{NamedOrBlankNode, Term};

use crate::{AuthError, Fetch};

const ACCEPT: &str = "text/turtle, application/ld+json;q=0.9, application/n-triples;q=0.8, \
     application/rdf+xml;q=0.7";

/// The issuers a WebID's profile document trusts.
pub(crate) async fn oidc_issuers(fetch: &dyn Fetch, webid: &str) -> Result<Vec<String>, AuthError> {
    let document = webid.split('#').next().unwrap_or_default();
    let unavailable = |e: String| AuthError::Unavailable(format!("WebID {webid}: {e}"));
    let fetched = fetch
        .get(document, ACCEPT)
        .await
        .map_err(|e| unavailable(e.0))?;
    let format = Format::from_media_type(&fetched.content_type)
        .ok_or_else(|| unavailable(format!("unsupported profile type {}", fetched.content_type)))?;
    let parsed = bolid_rdf::parse(&fetched.body, format, &fetched.url)
        .map_err(|e| unavailable(e.to_string()))?;
    Ok(parsed
        .quads
        .iter()
        .filter(|q| q.graph_name.is_default_graph())
        .filter(|q| matches!(&q.subject, NamedOrBlankNode::NamedNode(s) if s.as_str() == webid))
        .filter(|q| q.predicate.as_ref() == solid::OIDC_ISSUER)
        .filter_map(|q| match &q.object {
            Term::NamedNode(n) => Some(n.as_str().to_owned()),
            _ => None,
        })
        .collect())
}

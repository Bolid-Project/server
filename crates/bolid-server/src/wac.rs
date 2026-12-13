//! Web Access Control glue: reads ACL documents from the store, turns
//! credentials into a [`Requester`], and bootstraps the root ACL.

use axum::body::Bytes;
use axum::http::{HeaderMap, header};
use bolid_auth::Credentials;
use bolid_ldp::{AuxiliaryKind, ResourcePath};
use bolid_rdf::Format;
use bolid_storage::{Entry, FsStore};
use bolid_wac::{AclStore, Requester, WacError};
use oxrdf::{Graph, GraphNameRef};

/// Reads ACL and group documents from the pod's own store.
pub struct StoreAcls<'a> {
    pub store: &'a FsStore,
    pub base_url: &'a str,
}

impl AclStore for StoreAcls<'_> {
    async fn graph(&self, path: &ResourcePath) -> Result<Option<Graph>, WacError> {
        let fail = |message: String| WacError {
            path: path.to_string(),
            message,
        };
        let Some(Entry::Document(meta)) = self
            .store
            .get(path)
            .await
            .map_err(|e| fail(e.to_string()))?
        else {
            return Ok(None);
        };
        // ACL resources are always RDF (writes are checked); a group IRI
        // pointing at anything else simply has no members.
        let Some(format) = Format::from_media_type(&meta.content_type) else {
            return Ok(None);
        };
        let Some(bytes) = self
            .store
            .read(path)
            .await
            .map_err(|e| fail(e.to_string()))?
        else {
            return Ok(None);
        };
        let document = bolid_rdf::parse(&bytes, format, &path.to_iri(self.base_url))
            .map_err(|e| fail(e.to_string()))?;
        Ok(Some(default_graph(&document)))
    }
}

/// The default graph of a parsed document.
pub fn default_graph(document: &bolid_rdf::Document) -> Graph {
    document
        .quads
        .iter()
        .filter(|q| q.graph_name.as_ref() == GraphNameRef::DefaultGraph)
        .map(|q| oxrdf::TripleRef::new(&q.subject, &q.predicate, &q.object))
        .collect()
}

/// Who is asking, from the authentication result and the `Origin` header.
pub fn requester<'a>(credentials: &'a Credentials, headers: &'a HeaderMap) -> Requester<'a> {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .filter(|o| *o != "null");
    match credentials {
        Credentials::Anonymous => Requester::public(origin),
        Credentials::Agent(agent) => Requester {
            webid: Some(&agent.webid),
            client_id: agent.client_id.as_deref(),
            issuer: agent.issuer.as_deref(),
            origin,
        },
    }
}

/// Writes the root container's ACL (or ACR, with ACP) if there is none:
/// Read, Write and Control for `owner` on everything
/// (server-root-container-acl). Without an
/// owner nothing is written, and the pod denies every request until someone
/// writes `/.acl` on disk.
pub async fn bootstrap(
    store: &FsStore,
    access: &crate::access::Authorizer,
    owner: Option<&str>,
) -> anyhow::Result<()> {
    let root_acl = ResourcePath::root()
        .auxiliary(AuxiliaryKind::Acl)
        .expect("the root is not auxiliary");
    if store.get(&root_acl).await?.is_some() {
        return Ok(());
    }
    let Some(owner) = owner else {
        tracing::warn!(
            "the pod has no root ACL and no owner is configured: every request will be denied. \
             Set --owner (BOLID_OWNER) to the WebID that should control the pod"
        );
        return Ok(());
    };
    let acl = access
        .owner_document(owner)
        .ok_or_else(|| anyhow::anyhow!("the owner {owner:?} is not a valid IRI"))?;
    store
        .put_document(&root_acl, Format::Turtle.media_type(), Bytes::from(acl))
        .await?;
    tracing::info!(%owner, system = ?access.system(), "created the root ACL: the owner controls the pod");
    Ok(())
}

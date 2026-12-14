//! Writes the owner's WebID profile, preferences file and Type Indexes on
//! first start, when the owner's WebID is a resource of this pod.
//!
//! The documents follow the WebID Profile and Type Indexes specs, laid out
//! like other Solid servers so that existing apps find them:
//!
//! - the profile document (the WebID without its fragment), readable by
//!   everyone: `foaf:PersonalProfileDocument` whose primary topic is the
//!   owner, with `solid:oidcIssuer`, `pim:storage`, `solid:publicTypeIndex`
//!   and `pim:preferencesFile`;
//! - `/settings/` (owner only), holding `prefs.ttl` (with
//!   `solid:privateTypeIndex`), `privateTypeIndex.ttl` and
//!   `publicTypeIndex.ttl`, the latter readable by everyone.
//!
//! The profile is written last, so its existence means the bootstrap is
//! done; a document that already exists is never overwritten.

use axum::body::Bytes;
use bolid_ldp::{AuxiliaryKind, ResourcePath};
use bolid_rdf::{Document, Format};
use bolid_storage::FsStore;
use bolid_vocab::{foaf, pim, rdf, solid};
use oxrdf::{NamedNode, NamedNodeRef, Triple};

use crate::access::Authorizer;

/// What the bootstrap needs to know about the owner.
pub struct Owner<'a> {
    /// The owner's WebID.
    pub webid: &'a str,
    /// The Solid-OIDC issuer the owner signs in with.
    pub issuer: Option<&'a str>,
}

/// Writes the profile, preferences and Type Indexes of `owner` if the
/// WebID is on this pod (under `base_url`) and its document is missing.
pub async fn bootstrap(
    store: &FsStore,
    access: &Authorizer,
    base_url: &str,
    owner: &Owner<'_>,
) -> anyhow::Result<()> {
    let Some((card_iri, card)) = local_document(base_url, owner.webid) else {
        tracing::debug!(webid = owner.webid, "the owner's WebID is not on this pod");
        return Ok(());
    };
    if store.get(&card).await?.is_some() {
        return Ok(());
    }
    let Some(issuer) = owner.issuer else {
        tracing::warn!(
            webid = owner.webid,
            "the owner's profile document is missing; set --owner-issuer (BOLID_OWNER_ISSUER) \
             to the owner's Solid-OIDC issuer to have it created"
        );
        return Ok(());
    };
    let webid = NamedNode::new(owner.webid)
        .map_err(|e| anyhow::anyhow!("the owner {:?} is not a valid IRI: {e}", owner.webid))?;
    let issuer = NamedNode::new(issuer)
        .map_err(|e| anyhow::anyhow!("the owner issuer {issuer:?} is not a valid IRI: {e}"))?;

    let settings = ResourcePath::root().child("settings", true);
    let prefs = settings.child("prefs.ttl", false);
    let public = settings.child("publicTypeIndex.ttl", false);
    let private = settings.child("privateTypeIndex.ttl", false);
    let iri = |path: &ResourcePath| NamedNode::new_unchecked(path.to_iri(base_url));
    let (storage, prefs_iri, public_iri, private_iri) = (
        iri(&ResourcePath::root()),
        iri(&prefs),
        iri(&public),
        iri(&private),
    );
    let card_iri = NamedNode::new(card_iri)?;

    store.create_container(&settings).await?;
    let owner_only = access
        .owner_document(webid.as_str())
        .ok_or_else(|| anyhow::anyhow!("the configured access system is not available"))?;
    put_missing(store, &acl(&settings), owner_only.into_bytes()).await?;

    let index = |subject: &NamedNode, kind: NamedNodeRef<'_>| {
        vec![
            triple(subject, rdf::TYPE, solid::TYPE_INDEX),
            triple(subject, rdf::TYPE, kind),
        ]
    };
    put_missing(
        store,
        &private,
        turtle(index(&private_iri, solid::UNLISTED_DOCUMENT))?,
    )
    .await?;
    put_missing(
        store,
        &public,
        turtle(index(&public_iri, solid::LISTED_DOCUMENT))?,
    )
    .await?;
    put_missing(
        store,
        &prefs,
        turtle(vec![
            triple(&prefs_iri, rdf::TYPE, pim::CONFIGURATION_FILE),
            triple(&webid, solid::PRIVATE_TYPE_INDEX, &private_iri),
            triple(&webid, solid::PUBLIC_TYPE_INDEX, &public_iri),
        ])?,
    )
    .await?;
    let public_read = |resource: &NamedNode| {
        access
            .public_read_document(webid.as_str(), resource.as_str())
            .ok_or_else(|| anyhow::anyhow!("the configured access system is not available"))
    };
    put_missing(store, &acl(&public), public_read(&public_iri)?.into_bytes()).await?;
    put_missing(store, &acl(&card), public_read(&card_iri)?.into_bytes()).await?;

    put_missing(
        store,
        &card,
        turtle(vec![
            triple(&card_iri, rdf::TYPE, foaf::PERSONAL_PROFILE_DOCUMENT),
            triple(&card_iri, foaf::MAKER, &webid),
            triple(&card_iri, foaf::PRIMARY_TOPIC, &webid),
            triple(&webid, rdf::TYPE, foaf::PERSON),
            triple(&webid, solid::OIDC_ISSUER, &issuer),
            triple(&webid, pim::STORAGE_PROP, &storage),
            triple(&webid, solid::PUBLIC_TYPE_INDEX, &public_iri),
            triple(&webid, pim::PREFERENCES_FILE, &prefs_iri),
        ])?,
    )
    .await?;
    tracing::info!(webid = %webid.as_str(), "created the owner's profile and Type Indexes");
    Ok(())
}

/// The profile document of `webid` (its IRI and path) if it is a document
/// of the pod at `base_url`.
fn local_document(base_url: &str, webid: &str) -> Option<(String, ResourcePath)> {
    let document = webid.split('#').next()?;
    let rest = document.strip_prefix(base_url)?;
    if rest.is_empty() || rest.contains('?') {
        return None;
    }
    let path = ResourcePath::parse(&format!("/{rest}")).ok()?;
    if path.is_container() || path.auxiliary_kind().is_some() {
        return None;
    }
    Some((document.to_owned(), path))
}

fn acl(path: &ResourcePath) -> ResourcePath {
    path.auxiliary(AuxiliaryKind::Acl)
        .expect("bootstrap documents are not auxiliary")
}

fn triple<'a>(
    subject: &NamedNode,
    predicate: NamedNodeRef<'_>,
    object: impl Into<NamedNodeRef<'a>>,
) -> Triple {
    Triple::new(subject.clone(), predicate, object.into().into_owned())
}

fn turtle(triples: Vec<Triple>) -> anyhow::Result<Vec<u8>> {
    let document = Document::from_triples(triples)
        .with_prefix("foaf", foaf::NS)
        .with_prefix("pim", pim::NS)
        .with_prefix("solid", solid::NS);
    Ok(bolid_rdf::serialize(&document, Format::Turtle)?)
}

/// Writes a Turtle document unless something is already at `path`.
async fn put_missing(store: &FsStore, path: &ResourcePath, body: Vec<u8>) -> anyhow::Result<()> {
    if store.get(path).await?.is_none() {
        store
            .put_document(path, Format::Turtle.media_type(), Bytes::from(body))
            .await?;
    }
    Ok(())
}

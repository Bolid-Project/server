//! Web Access Control ([WAC](https://solidproject.org/TR/wac)).
//!
//! Given a resource and who is asking, [`Wac::access`] finds the effective
//! ACL resource (WAC §5.1), matches its Authorizations against the requester
//! (§5.3) and returns the access modes granted, both to the requester and to
//! the public (for the `WAC-Allow` header).
//!
//! - An ACL resource `X.acl` (or `C/.acl`) governs its subject with
//!   `acl:accessTo`. A resource without one inherits the `acl:default`
//!   Authorizations of the nearest container that has one. No ACL up to the
//!   root grants nothing.
//! - Reading or writing an ACL resource needs `acl:Control` on its subject;
//!   a description resource (`.meta`) has its subject's modes.
//! - Subjects: `acl:agent`, `acl:agentClass` (`foaf:Agent`,
//!   `acl:AuthenticatedAgent`), and `acl:agentGroup` for groups stored on this
//!   server. Groups elsewhere are never fetched, so they match no one.
//! - Conditions (§4.4): `acl:ClientCondition` and `acl:IssuerCondition` are
//!   supported and must all hold; other condition types are ignored, as the
//!   spec asks for types the server does not signal.
//! - `acl:origin` (§5.3.3) restricts requests that carry an `Origin` header
//!   only in strict mode (see [`Settings::strict_origin`]).
//!
//! The crate does not know about HTTP or storage: it reads ACL and group
//! documents through [`AclStore`].

mod modes;

use std::collections::HashMap;
use std::future::Future;

use bolid_ldp::{AuxiliaryKind, ResourcePath};
use bolid_vocab::{acl, foaf, rdf, vcard};
use oxrdf::{Graph, NamedNode, NamedNodeRef, NamedOrBlankNodeRef, TermRef};

pub use modes::Modes;

/// Condition types this implementation evaluates, to be advertised on ACL
/// resources with `Link: <type>; rel="http://www.w3.org/ns/auth/acl#condition"`
/// (server-link-condition).
pub const SUPPORTED_CONDITIONS: [NamedNodeRef<'static>; 2] =
    [acl::CLIENT_CONDITION, acl::ISSUER_CONDITION];

/// Reads ACL and group documents.
pub trait AclStore {
    /// The default graph of the RDF document at `path`, or `None` if there is
    /// no such document.
    fn graph(
        &self,
        path: &ResourcePath,
    ) -> impl Future<Output = Result<Option<Graph>, WacError>> + Send;
}

/// An ACL or group document that exists but cannot be used.
#[derive(Debug, thiserror::Error)]
#[error("cannot load {path}: {message}")]
pub struct WacError {
    pub path: String,
    pub message: String,
}

/// Who is asking.
#[derive(Debug, Clone, Copy, Default)]
pub struct Requester<'a> {
    /// The authenticated agent's WebID; `None` for anonymous requests.
    pub webid: Option<&'a str>,
    /// The client the agent uses (Solid-OIDC `client_id`).
    pub client_id: Option<&'a str>,
    /// The identity provider that issued the agent's token.
    pub issuer: Option<&'a str>,
    /// The request's `Origin` header.
    pub origin: Option<&'a str>,
}

impl<'a> Requester<'a> {
    /// An anonymous request from `origin`.
    pub fn public(origin: Option<&'a str>) -> Self {
        Self {
            origin,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// Apply WAC §5.3.3 (Web Origin Authorization): a request carrying an
    /// `Origin` header other than the server's own only gets the modes that
    /// an Authorization grants to that origin (`acl:origin`) or to everyone.
    /// Off by default, because it locks out every browser app whose origin
    /// is not listed in each ACL; Solid-OIDC clients can be restricted with
    /// `acl:ClientCondition` instead.
    pub strict_origin: bool,
}

/// Modes granted on a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Access {
    /// To the requester.
    pub user: Modes,
    /// To everyone (`foaf:Agent`), for `WAC-Allow`'s `public` group.
    pub public: Modes,
}

impl Access {
    /// The `WAC-Allow` header value (WAC §6.1).
    pub fn header_value(&self) -> String {
        format!("user=\"{}\",public=\"{}\"", self.user, self.public)
    }
}

/// The ACL resource whose Authorizations apply to a resource (WAC §5.1).
#[derive(Debug, Clone)]
pub struct EffectiveAcl {
    /// The ACL resource.
    pub acl: ResourcePath,
    /// The resource it belongs to: the target itself, or the container the
    /// target inherits from.
    pub subject: ResourcePath,
    /// Whether the target inherits (`acl:default`) rather than being named
    /// directly (`acl:accessTo`).
    pub inherited: bool,
    pub graph: Graph,
}

/// Access decisions for one server.
#[derive(Debug)]
pub struct Wac<'a, S> {
    store: &'a S,
    base_url: &'a str,
    settings: &'a Settings,
}

impl<'a, S: AclStore + Sync> Wac<'a, S> {
    /// `base_url` is the server's base URL, ending with `/`.
    pub fn new(store: &'a S, base_url: &'a str, settings: &'a Settings) -> Self {
        Self {
            store,
            base_url,
            settings,
        }
    }

    /// Modes granted on `path` to `who` and to the public.
    pub async fn access(
        &self,
        path: &ResourcePath,
        who: &Requester<'_>,
    ) -> Result<Access, WacError> {
        match (path.auxiliary_kind(), path.subject_of_auxiliary()) {
            // server-control-operation: an ACL resource is read and written
            // with Control on the resource it belongs to.
            (Some(AuxiliaryKind::Acl), Some(subject)) => {
                let access = self.resource_access(&subject, who).await?;
                let all_if_control = |m: Modes| {
                    if m.contains(Modes::CONTROL) {
                        Modes::ALL
                    } else {
                        Modes::NONE
                    }
                };
                Ok(Access {
                    user: all_if_control(access.user),
                    public: all_if_control(access.public),
                })
            }
            (Some(AuxiliaryKind::Description | AuxiliaryKind::ShapeTree), Some(subject)) => {
                self.resource_access(&subject, who).await
            }
            _ => self.resource_access(path, who).await,
        }
    }

    /// The ACL resource that governs `path`: its own if it has one, else the
    /// nearest ancestor container's.
    pub async fn effective_acl(
        &self,
        path: &ResourcePath,
    ) -> Result<Option<EffectiveAcl>, WacError> {
        let candidates = std::iter::once(path.clone()).chain(path.ancestors().into_iter().rev());
        for candidate in candidates {
            let Some(acl) = candidate.auxiliary(AuxiliaryKind::Acl) else {
                continue;
            };
            if let Some(graph) = self.store.graph(&acl).await? {
                return Ok(Some(EffectiveAcl {
                    inherited: &candidate != path,
                    acl,
                    subject: candidate,
                    graph,
                }));
            }
        }
        Ok(None)
    }

    async fn resource_access(
        &self,
        path: &ResourcePath,
        who: &Requester<'_>,
    ) -> Result<Access, WacError> {
        let Some(effective) = self.effective_acl(path).await? else {
            return Ok(Access::default());
        };
        let subject = effective.subject.to_iri(self.base_url);
        let authorizations = authorizations(&effective.graph, &subject, effective.inherited);
        let mut groups = Groups::default();
        let public_who = Requester::public(who.origin);
        let (public, _) = self
            .evaluate(&authorizations, &public_who, &mut groups)
            .await?;
        let (mut user, origin_modes) = self.evaluate(&authorizations, who, &mut groups).await?;
        if self.settings.strict_origin {
            if let Some(origin) = who.origin {
                if origin.trim_end_matches('/') != self.base_url.trim_end_matches('/') {
                    user = user & (origin_modes | public);
                }
            }
        }
        Ok(Access { user, public })
    }

    /// Modes granted to `who` by matching Authorizations, and modes granted
    /// to `who`'s origin by `acl:origin`.
    async fn evaluate(
        &self,
        authorizations: &[Authorization],
        who: &Requester<'_>,
        groups: &mut Groups,
    ) -> Result<(Modes, Modes), WacError> {
        let mut agent = Modes::NONE;
        let mut origin = Modes::NONE;
        for auth in authorizations {
            if who
                .origin
                .is_some_and(|o| auth.origins.iter().any(|a| same_origin(a, o)))
            {
                origin |= auth.modes;
            }
            if agent.contains(auth.modes) {
                continue;
            }
            if self.subject_matches(auth, who, groups).await?
                && self.conditions_hold(auth, who, groups).await?
            {
                agent |= auth.modes;
            }
        }
        Ok((agent, origin))
    }

    async fn subject_matches(
        &self,
        auth: &Authorization,
        who: &Requester<'_>,
        groups: &mut Groups,
    ) -> Result<bool, WacError> {
        if auth.classes.iter().any(|c| c == foaf::AGENT.as_str()) {
            return Ok(true);
        }
        let Some(webid) = who.webid else {
            return Ok(false);
        };
        if auth.agents.iter().any(|a| a == webid)
            || auth
                .classes
                .iter()
                .any(|c| c == acl::AUTHENTICATED_AGENT.as_str())
        {
            return Ok(true);
        }
        self.in_any_group(&auth.groups, webid, groups).await
    }

    async fn conditions_hold(
        &self,
        auth: &Authorization,
        who: &Requester<'_>,
        groups: &mut Groups,
    ) -> Result<bool, WacError> {
        for condition in &auth.conditions {
            let holds = match condition {
                Condition::Client {
                    clients,
                    groups: client_groups,
                    any,
                } => {
                    *any || match who.client_id {
                        None => false,
                        Some(client) => {
                            clients.iter().any(|c| c == client)
                                || self.in_any_group(client_groups, client, groups).await?
                        }
                    }
                }
                Condition::Issuer {
                    issuers,
                    groups: issuer_groups,
                } => match who.issuer {
                    None => false,
                    Some(issuer) => {
                        issuers.iter().any(|i| same_origin(i, issuer))
                            || self.in_any_group(issuer_groups, issuer, groups).await?
                    }
                },
            };
            if !holds {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether `member` is a `vcard:hasMember` of one of `group_iris`.
    /// Only groups stored on this server are read.
    async fn in_any_group(
        &self,
        group_iris: &[String],
        member: &str,
        cache: &mut Groups,
    ) -> Result<bool, WacError> {
        let Ok(member) = NamedNode::new(member) else {
            return Ok(false);
        };
        for group in group_iris {
            let Some(path) = self.local_document(group) else {
                continue;
            };
            if !cache.0.contains_key(&path) {
                let graph = self.store.graph(&path).await?;
                cache.0.insert(path.clone(), graph);
            }
            let Some(Some(graph)) = cache.0.get(&path) else {
                continue;
            };
            let group = NamedNode::new_unchecked(group.clone());
            if graph.contains(oxrdf::TripleRef::new(&group, vcard::HAS_MEMBER, &member)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The path of the document holding `iri`, if it is on this server.
    fn local_document(&self, iri: &str) -> Option<ResourcePath> {
        let document = iri.split('#').next()?;
        let rest = document.strip_prefix(self.base_url)?;
        ResourcePath::parse(&format!("/{rest}")).ok()
    }
}

/// Group documents read during one decision.
#[derive(Default)]
struct Groups(HashMap<ResourcePath, Option<Graph>>);

/// An Authorization that applies to the target, reduced to what matching
/// needs.
#[derive(Debug, Default)]
struct Authorization {
    modes: Modes,
    agents: Vec<String>,
    classes: Vec<String>,
    groups: Vec<String>,
    origins: Vec<String>,
    conditions: Vec<Condition>,
}

#[derive(Debug)]
enum Condition {
    Client {
        clients: Vec<String>,
        groups: Vec<String>,
        /// `acl:clientClass foaf:Agent`: any client.
        any: bool,
    },
    Issuer {
        issuers: Vec<String>,
        groups: Vec<String>,
    },
}

/// The Authorizations in `graph` that apply to `subject`: through
/// `acl:accessTo`, or through `acl:default` when inherited.
fn authorizations(graph: &Graph, subject: &str, inherited: bool) -> Vec<Authorization> {
    let predicates: &[NamedNodeRef<'_>] = if inherited {
        &[acl::DEFAULT, acl::DEFAULT_FOR_NEW]
    } else {
        &[acl::ACCESS_TO]
    };
    let iris = |node, predicate| -> Vec<String> {
        graph
            .objects_for_subject_predicate(node, predicate)
            .filter_map(|o| match o {
                TermRef::NamedNode(n) => Some(n.as_str().to_owned()),
                _ => None,
            })
            .collect()
    };
    let mut out = Vec::new();
    for node in graph.subjects_for_predicate_object(rdf::TYPE, acl::AUTHORIZATION) {
        let applies = predicates
            .iter()
            .any(|p| iris(node, *p).iter().any(|t| t == subject));
        if !applies {
            continue;
        }
        let modes = graph
            .objects_for_subject_predicate(node, acl::MODE)
            .filter_map(|o| match o {
                TermRef::NamedNode(n) => Modes::from_iri(n),
                _ => None,
            })
            .fold(Modes::NONE, |a, b| a | b);
        out.push(Authorization {
            modes,
            agents: iris(node, acl::AGENT),
            classes: iris(node, acl::AGENT_CLASS),
            groups: iris(node, acl::AGENT_GROUP),
            origins: iris(node, acl::ORIGIN),
            conditions: conditions(graph, node),
        });
    }
    out
}

/// The supported conditions of an Authorization. Conditions of other types
/// are not used (server-condition-evaluation).
fn conditions(graph: &Graph, auth: NamedOrBlankNodeRef<'_>) -> Vec<Condition> {
    let mut out = Vec::new();
    for object in graph.objects_for_subject_predicate(auth, acl::CONDITION) {
        let node: NamedOrBlankNodeRef<'_> = match object {
            TermRef::NamedNode(n) => n.into(),
            TermRef::BlankNode(b) => b.into(),
            _ => continue,
        };
        let iris = |predicate| -> Vec<String> {
            graph
                .objects_for_subject_predicate(node, predicate)
                .filter_map(|o| match o {
                    TermRef::NamedNode(n) => Some(n.as_str().to_owned()),
                    _ => None,
                })
                .collect()
        };
        let is_a = |class| {
            graph.contains(oxrdf::TripleRef::new(
                node,
                rdf::TYPE,
                TermRef::NamedNode(class),
            ))
        };
        if is_a(acl::CLIENT_CONDITION) {
            out.push(Condition::Client {
                clients: iris(acl::CLIENT),
                groups: iris(acl::CLIENT_GROUP),
                any: iris(acl::CLIENT_CLASS)
                    .iter()
                    .any(|c| c == foaf::AGENT.as_str()),
            });
        }
        if is_a(acl::ISSUER_CONDITION) {
            out.push(Condition::Issuer {
                issuers: iris(acl::ISSUER),
                groups: iris(acl::ISSUER_GROUP),
            });
        }
    }
    out
}

/// Compares origins and issuer IRIs, ignoring a trailing slash.
fn same_origin(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// Whether `graph` (an ACL resource of `subject`) has an Authorization
/// granting `acl:Control` on `subject` to someone
/// (server-root-container-acl-authorization-control).
pub fn grants_control(graph: &Graph, subject: &str) -> bool {
    authorizations(graph, subject, false).iter().any(|a| {
        a.modes.contains(Modes::CONTROL)
            && !(a.agents.is_empty() && a.classes.is_empty() && a.groups.is_empty())
    })
}

/// A Turtle ACL document giving `owner` Read, Write and Control on the
/// container it belongs to and everything below (WAC §4). `None` if `owner`
/// is not an IRI.
pub fn owner_acl(owner: &str) -> Option<String> {
    let owner = NamedNode::new(owner).ok()?;
    Some(format!(
        "@prefix acl: <{}>.\n\n\
         <#owner>\n    a acl:Authorization;\n    acl:agent {owner};\n    \
         acl:accessTo <./>;\n    acl:default <./>;\n    \
         acl:mode acl:Read, acl:Write, acl:Control.\n",
        acl::NS
    ))
}

/// A Turtle ACL document for the single document `resource` giving `owner`
/// Read, Write and Control and everyone (`foaf:Agent`) Read, as used for a
/// WebID profile or a public Type Index. `None` if either is not an IRI.
pub fn public_read_acl(owner: &str, resource: &str) -> Option<String> {
    let owner = NamedNode::new(owner).ok()?;
    let resource = NamedNode::new(resource).ok()?;
    Some(format!(
        "@prefix acl: <{}>.\n@prefix foaf: <{}>.\n\n\
         <#owner>\n    a acl:Authorization;\n    acl:agent {owner};\n    \
         acl:accessTo {resource};\n    acl:mode acl:Read, acl:Write, acl:Control.\n\n\
         <#public>\n    a acl:Authorization;\n    acl:agentClass foaf:Agent;\n    \
         acl:accessTo {resource};\n    acl:mode acl:Read.\n",
        acl::NS,
        foaf::NS
    ))
}

#[cfg(test)]
mod tests;

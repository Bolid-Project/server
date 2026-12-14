//! Access Control Policy (ACP), the second Solid authorization system.
//!
//! Every resource may have an Access Control Resource (ACR) linked with
//! `rel="acl"`. An ACR connects the resource to Access Controls
//! (`acp:accessControl`), which apply Policies to the resource itself, and
//! to member Access Controls (`acp:memberAccessControl`), which apply to
//! every resource below it. A Policy allows or denies access modes when its
//! Matchers (`acp:allOf`, `acp:anyOf`, `acp:noneOf`) are satisfied by the
//! Context of the request: its agent, client and issuer.
//!
//! [`Acp::access`] implements the resolution algorithm of ACP §6: the
//! effective Policies are those applied by the resource's own ACR and the
//! member Access Controls of its ancestors' ACRs; a mode is granted when a
//! satisfied Policy allows it and none denies it.
//!
//! The ACR of a resource lives at the same auxiliary path as a WAC ACL
//! (`<resource>.acl`); reading or writing it needs `acl:Control` on the
//! resource, as in WAC. Documents are read through
//! [`bolid_wac::AclStore`], and results use WAC's [`Modes`] and [`Access`]
//! so the server can treat both systems alike.

use std::collections::HashSet;

use bolid_ldp::{AuxiliaryKind, ResourcePath};
use bolid_vocab::{acl, acp};
use bolid_wac::{Access, AclStore, Modes, Requester, WacError};
use oxrdf::{Graph, NamedNode, NamedNodeRef, NamedOrBlankNodeRef, TermRef};

/// Access modes an ACR can grant (`rel="http://www.w3.org/ns/solid/acp#grant"`
/// on OPTIONS, ACP §7.2).
pub const SUPPORTED_MODES: [NamedNodeRef<'static>; 4] =
    [acl::READ, acl::APPEND, acl::WRITE, acl::CONTROL];

/// Context attributes the engine matches
/// (`rel="http://www.w3.org/ns/solid/acp#attribute"` on OPTIONS, ACP §7.2).
/// Verifiable Credentials are not supported: matchers using `acp:vc` are
/// never satisfied.
pub const SUPPORTED_ATTRIBUTES: [NamedNodeRef<'static>; 4] =
    [acp::TARGET, acp::AGENT, acp::CLIENT, acp::ISSUER];

/// Facts about the requested resource that matchers can use.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// WebIDs owning every resource of the pod (`acp:OwnerAgent`).
    pub owners: Vec<String>,
}

/// The request context (ACP §3.1), as matchers see it.
#[derive(Debug, Clone, Copy)]
struct Context<'a> {
    agent: Option<&'a str>,
    client: Option<&'a str>,
    issuer: Option<&'a str>,
    owners: &'a [String],
}

/// Access decisions for one server.
#[derive(Debug)]
pub struct Acp<'a, S> {
    store: &'a S,
    base_url: &'a str,
    settings: &'a Settings,
}

impl<'a, S: AclStore + Sync> Acp<'a, S> {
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
            // An ACR is read and written with Control on its resource.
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

    async fn resource_access(
        &self,
        path: &ResourcePath,
        who: &Requester<'_>,
    ) -> Result<Access, WacError> {
        let policies = self.effective_policies(path).await?;
        let context = |agent, client, issuer| Context {
            agent,
            client,
            issuer,
            owners: &self.settings.owners,
        };
        Ok(Access {
            user: grant(&policies, &context(who.webid, who.client_id, who.issuer)),
            public: grant(&policies, &context(None, None, None)),
        })
    }

    /// Policies applied by the resource's own ACR, and by the member Access
    /// Controls of its ancestors' ACRs (ACP §6.2).
    async fn effective_policies(&self, path: &ResourcePath) -> Result<Vec<Policy>, WacError> {
        let mut policies = Vec::new();
        if let Some(acr) = path.auxiliary(AuxiliaryKind::Acl) {
            if let Some(graph) = self.store.graph(&acr).await? {
                let resource = path.to_iri(self.base_url);
                policies.extend(applied_policies(
                    &graph,
                    &resource,
                    acp::ACCESS_CONTROL_PROP,
                ));
            }
        }
        for ancestor in path.ancestors() {
            let Some(acr) = ancestor.auxiliary(AuxiliaryKind::Acl) else {
                continue;
            };
            if let Some(graph) = self.store.graph(&acr).await? {
                let resource = ancestor.to_iri(self.base_url);
                policies.extend(applied_policies(
                    &graph,
                    &resource,
                    acp::MEMBER_ACCESS_CONTROL,
                ));
            }
        }
        Ok(policies)
    }
}

/// A Policy, read from an ACR.
#[derive(Debug, Clone, Default)]
struct Policy {
    allow: HashSet<String>,
    deny: HashSet<String>,
    all_of: Vec<Matcher>,
    any_of: Vec<Matcher>,
    none_of: Vec<Matcher>,
}

/// A Matcher's attributes. An empty set means the attribute is not defined.
#[derive(Debug, Clone, Default)]
struct Matcher {
    agents: Vec<String>,
    clients: Vec<String>,
    issuers: Vec<String>,
    vcs: Vec<String>,
}

/// The ACR nodes of `graph` controlling `resource`: those naming it with
/// `acp:resource`, and those naming no resource at all (the ACR is linked
/// from the resource, so the link says what it controls).
fn acr_nodes<'g>(graph: &'g Graph, resource: &str) -> Vec<NamedOrBlankNodeRef<'g>> {
    let mut nodes = Vec::new();
    for link in [acp::ACCESS_CONTROL_PROP, acp::MEMBER_ACCESS_CONTROL] {
        for t in graph.triples_for_predicate(link) {
            if nodes.contains(&t.subject) {
                continue;
            }
            let mut resources = graph.objects_for_subject_predicate(t.subject, acp::RESOURCE);
            let first = resources.next();
            let controls = match first {
                None => true,
                Some(r) => std::iter::once(r)
                    .chain(resources)
                    .any(|r| matches!(r, TermRef::NamedNode(n) if n.as_str() == resource)),
            };
            if controls {
                nodes.push(t.subject);
            }
        }
    }
    nodes
}

/// Policies applied through `link` (`acp:accessControl` or
/// `acp:memberAccessControl`) by the ACR of `resource`.
fn applied_policies(graph: &Graph, resource: &str, link: NamedNodeRef<'_>) -> Vec<Policy> {
    let mut policies = Vec::new();
    for acr in acr_nodes(graph, resource) {
        for control in graph.objects_for_subject_predicate(acr, link) {
            let Some(control) = subject(control) else {
                continue;
            };
            for policy in graph.objects_for_subject_predicate(control, acp::APPLY) {
                if let Some(policy) = subject(policy) {
                    policies.push(read_policy(graph, policy));
                }
            }
        }
    }
    policies
}

fn subject(term: TermRef<'_>) -> Option<NamedOrBlankNodeRef<'_>> {
    match term {
        TermRef::NamedNode(n) => Some(n.into()),
        TermRef::BlankNode(b) => Some(b.into()),
        _ => None,
    }
}

fn iris(graph: &Graph, node: NamedOrBlankNodeRef<'_>, predicate: NamedNodeRef<'_>) -> Vec<String> {
    graph
        .objects_for_subject_predicate(node, predicate)
        .filter_map(|o| match o {
            TermRef::NamedNode(n) => Some(n.as_str().to_owned()),
            _ => None,
        })
        .collect()
}

fn read_policy(graph: &Graph, node: NamedOrBlankNodeRef<'_>) -> Policy {
    let matchers = |predicate| {
        graph
            .objects_for_subject_predicate(node, predicate)
            .filter_map(subject)
            .map(|m| Matcher {
                agents: iris(graph, m, acp::AGENT),
                clients: iris(graph, m, acp::CLIENT),
                issuers: iris(graph, m, acp::ISSUER),
                vcs: iris(graph, m, acp::VC),
            })
            .collect()
    };
    Policy {
        allow: iris(graph, node, acp::ALLOW).into_iter().collect(),
        deny: iris(graph, node, acp::DENY).into_iter().collect(),
        all_of: matchers(acp::ALL_OF),
        any_of: matchers(acp::ANY_OF),
        none_of: matchers(acp::NONE_OF),
    }
}

/// The modes granted by `policies` in `context` (ACP §6.3): allowed by a
/// satisfied Policy and denied by none.
fn grant(policies: &[Policy], context: &Context<'_>) -> Modes {
    let mut allowed = HashSet::new();
    let mut denied = HashSet::new();
    for policy in policies.iter().filter(|p| policy_satisfied(p, context)) {
        allowed.extend(policy.allow.iter().map(String::as_str));
        denied.extend(policy.deny.iter().map(String::as_str));
    }
    let granted =
        |mode: NamedNodeRef<'_>| allowed.contains(mode.as_str()) && !denied.contains(mode.as_str());
    let mut modes = Modes::NONE;
    if granted(acl::READ) {
        modes |= Modes::READ;
    }
    if granted(acl::APPEND) {
        modes |= Modes::APPEND;
    }
    // Writing appends too, so a denied Append also rules Write out.
    if granted(acl::WRITE) && !denied.contains(acl::APPEND.as_str()) {
        modes |= Modes::WRITE;
    }
    if granted(acl::CONTROL) {
        modes |= Modes::CONTROL;
    }
    modes
}

/// ACP §6.4.
fn policy_satisfied(policy: &Policy, context: &Context<'_>) -> bool {
    if policy.none_of.iter().any(|m| matcher_satisfied(m, context)) {
        return false;
    }
    if !policy.all_of.iter().all(|m| matcher_satisfied(m, context)) {
        return false;
    }
    if policy.any_of.iter().any(|m| matcher_satisfied(m, context)) {
        return true;
    }
    !policy.all_of.is_empty() && policy.any_of.is_empty()
}

/// Whether one attribute value matches the context.
type ValueTest<'a> = dyn Fn(&str) -> bool + 'a;

/// ACP §6.5: at least one attribute is defined, and for each defined
/// attribute at least one value matches.
fn matcher_satisfied(matcher: &Matcher, context: &Context<'_>) -> bool {
    let attributes: [(&[String], &ValueTest<'_>); 4] = [
        (&matcher.agents, &|a| agent_matches(a, context)),
        (&matcher.clients, &|c| {
            value_matches(
                c,
                context.client,
                acp::PUBLIC_CLIENT,
                acp::AUTHENTICATED_CLIENT,
            )
        }),
        (&matcher.issuers, &|i| {
            value_matches(
                i,
                context.issuer,
                acp::PUBLIC_ISSUER,
                acp::AUTHENTICATED_ISSUER,
            )
        }),
        // No Verifiable Credential is ever part of the context.
        (&matcher.vcs, &|_| false),
    ];
    let mut defined = false;
    for (values, matches) in attributes {
        if values.is_empty() {
            continue;
        }
        defined = true;
        if !values.iter().any(|v| matches(v)) {
            return false;
        }
    }
    defined
}

fn agent_matches(agent: &str, context: &Context<'_>) -> bool {
    if agent == acp::PUBLIC_AGENT.as_str() {
        return true;
    }
    let Some(requester) = context.agent else {
        return false;
    };
    agent == acp::AUTHENTICATED_AGENT.as_str()
        || (agent == acp::OWNER_AGENT.as_str() && context.owners.iter().any(|o| o == requester))
        || agent == requester
}

fn value_matches(
    value: &str,
    actual: Option<&str>,
    public: NamedNodeRef<'_>,
    authenticated: NamedNodeRef<'_>,
) -> bool {
    value == public.as_str()
        || actual.is_some_and(|a| value == authenticated.as_str() || value == a)
}

/// Whether `graph` (the ACR of `resource`) applies, to the resource itself,
/// a Policy that allows `acl:Control` to someone: without one, nobody could
/// ever change the ACR again.
pub fn grants_control(graph: &Graph, resource: &str) -> bool {
    applied_policies(graph, resource, acp::ACCESS_CONTROL_PROP)
        .iter()
        .any(|p| {
            p.allow.contains(acl::CONTROL.as_str())
                && !p.deny.contains(acl::CONTROL.as_str())
                && !(p.all_of.is_empty() && p.any_of.is_empty())
        })
}

/// A Turtle ACR giving `owner` Read, Write and Control on the container it
/// belongs to and, through a member Access Control, on everything below.
/// `None` if `owner` is not an IRI.
pub fn owner_acr(owner: &str) -> Option<String> {
    let owner = NamedNode::new(owner).ok()?;
    Some(format!(
        "@prefix acp: <{}>.\n@prefix acl: <{}>.\n\n\
         <#root>\n    a acp:AccessControlResource;\n    acp:resource <./>;\n    \
         acp:accessControl <#owner>;\n    acp:memberAccessControl <#owner>.\n\n\
         <#owner>\n    a acp:AccessControl;\n    acp:apply <#ownerPolicy>.\n\n\
         <#ownerPolicy>\n    a acp:Policy;\n    acp:allow acl:Read, acl:Write, acl:Control;\n    \
         acp:allOf <#ownerMatcher>.\n\n\
         <#ownerMatcher>\n    a acp:Matcher;\n    acp:agent {owner}.\n",
        acp::NS,
        acl::NS
    ))
}

/// A Turtle ACR for the single document `resource` giving `owner` Read,
/// Write and Control and everyone (`acp:PublicAgent`) Read, as used for a
/// WebID profile or a public Type Index. `None` if either is not an IRI.
pub fn public_read_acr(owner: &str, resource: &str) -> Option<String> {
    let owner = NamedNode::new(owner).ok()?;
    let resource = NamedNode::new(resource).ok()?;
    Some(format!(
        "@prefix acp: <{}>.\n@prefix acl: <{}>.\n\n\
         <#acr>\n    a acp:AccessControlResource;\n    acp:resource {resource};\n    \
         acp:accessControl <#owner>, <#public>.\n\n\
         <#owner>\n    a acp:AccessControl;\n    acp:apply <#ownerPolicy>.\n\n\
         <#ownerPolicy>\n    a acp:Policy;\n    acp:allow acl:Read, acl:Write, acl:Control;\n    \
         acp:allOf <#ownerMatcher>.\n\n\
         <#ownerMatcher>\n    a acp:Matcher;\n    acp:agent {owner}.\n\n\
         <#public>\n    a acp:AccessControl;\n    acp:apply <#publicPolicy>.\n\n\
         <#publicPolicy>\n    a acp:Policy;\n    acp:allow acl:Read;\n    \
         acp:allOf <#publicMatcher>.\n\n\
         <#publicMatcher>\n    a acp:Matcher;\n    acp:agent acp:PublicAgent.\n",
        acp::NS,
        acl::NS
    ))
}

#[cfg(test)]
mod tests;

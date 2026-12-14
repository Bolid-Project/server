//! Shape Trees on the server (feature `shapetrees`).
//!
//! Every resource's shape tree manager is its `.shapetree` auxiliary
//! resource, advertised with `st:managedBy` (and `st:manages` back).
//!
//! - Writing a manager plants the root assignments it adds (validating the
//!   resource, and its members recursively when the shape tree
//!   `st:contains` others) and unplants those it removes (Shape Trees
//!   §4.2, §4.3). Assignments planted from a parent cannot be edited there.
//! - Creating a resource in a managed container runs *Validate Contained
//!   Resource* with the `TargetShapeTree` and `FocusNode` request links and
//!   assigns the result (§4.4); updating a managed resource validates it
//!   against every assignment (§4.5). Failures are 422.
//! - Containers a write creates implicitly inside a managed hierarchy are
//!   validated and assigned like explicitly created ones.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode, header};
use bolid_auth::Fetch;
use bolid_ldp::{AuxiliaryKind, ResourcePath, headers as ldp_headers};
use bolid_rdf::Format;
use bolid_shapetrees::{
    Assignment, BoxFuture, Candidate, Documents, Loaded, Manager, Resolver, ResourceType,
    ShapeTreeError,
};
use bolid_storage::{Entry, FsStore};
use bolid_vocab::shape_trees as st;
use oxrdf::Graph;

use crate::AppState;
use crate::ldp::{Failure, generated_container_document};
use crate::wac::default_graph;

/// What shape tree processing needs beyond the store.
pub(crate) struct ShapeTrees {
    /// Loads shape trees and schemas hosted elsewhere.
    fetch: Arc<dyn Fetch>,
}

impl std::fmt::Debug for ShapeTrees {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShapeTrees").finish_non_exhaustive()
    }
}

impl ShapeTrees {
    pub(crate) fn new(fetch: Arc<dyn Fetch>) -> Self {
        Self { fetch }
    }
}

const ACCEPT: &str = "text/turtle, application/ld+json;q=0.9, text/shex;q=0.8, */*;q=0.1";

/// Loads documents of this pod from the store and others through `Fetch`.
struct Loader<'a> {
    store: &'a FsStore,
    base_url: &'a str,
    fetch: &'a dyn Fetch,
}

impl Documents for Loader<'_> {
    fn load<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Loaded, String>> {
        Box::pin(async move {
            let base = self.base_url.strip_suffix('/').unwrap_or(self.base_url);
            if let Some(local) = url.strip_prefix(base).filter(|p| p.starts_with('/')) {
                let path = ResourcePath::parse(local).map_err(|e| e.to_string())?;
                let Some(Entry::Document(meta)) =
                    self.store.get(&path).await.map_err(|e| e.to_string())?
                else {
                    return Err("not found".to_owned());
                };
                let body = self
                    .store
                    .read(&path)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or("not found")?;
                return Ok(Loaded {
                    content_type: meta.content_type,
                    body: body.to_vec(),
                    url: url.to_owned(),
                });
            }
            let fetched = self
                .fetch
                .get(url, ACCEPT)
                .await
                .map_err(|e| e.to_string())?;
            Ok(Loaded {
                content_type: fetched.content_type,
                body: fetched.body,
                url: fetched.url,
            })
        })
    }
}

fn loader(state: &AppState) -> Loader<'_> {
    Loader {
        store: &state.store,
        base_url: &state.base_url,
        fetch: state.shapetrees.fetch.as_ref(),
    }
}

/// `Link` headers about shape trees: a resource is `st:managedBy` its
/// `.shapetree` auxiliary resource, which `st:manages` it.
pub(crate) fn links(base_url: &str, path: &ResourcePath) -> Vec<String> {
    match path.auxiliary_kind() {
        None => path
            .auxiliary(AuxiliaryKind::ShapeTree)
            .map(|m| {
                format!(
                    "<{}>; rel=\"{}\"",
                    m.to_iri(base_url),
                    st::MANAGED_BY.as_str()
                )
            })
            .into_iter()
            .collect(),
        Some(AuxiliaryKind::ShapeTree) => path
            .subject_of_auxiliary()
            .map(|s| format!("<{}>; rel=\"{}\"", s.to_iri(base_url), st::MANAGES.as_str()))
            .into_iter()
            .collect(),
        Some(_) => Vec::new(),
    }
}

/// The proposed state of a resource being written.
pub(crate) enum New {
    Container,
    Document {
        /// The default graph, for RDF documents.
        graph: Option<Box<Graph>>,
    },
}

impl New {
    /// A document with this media type and body.
    pub(crate) fn document(content_type: &str, body: &[u8], iri: &str) -> Self {
        let graph = Format::from_media_type(content_type)
            .and_then(|f| bolid_rdf::parse(body, f, iri).ok())
            .map(|d| Box::new(default_graph(&d)));
        Self::Document { graph }
    }

    pub(crate) fn graph(graph: Graph) -> Self {
        Self::Document {
            graph: Some(Box::new(graph)),
        }
    }
}

/// A resource as shape trees see it.
struct Content {
    resource_type: ResourceType,
    graph: Option<Graph>,
}

impl Content {
    fn candidate<'a>(&'a self, path: &'a ResourcePath) -> Candidate<'a> {
        Candidate {
            name: path.name().unwrap_or(""),
            resource_type: self.resource_type,
            graph: self.graph.as_ref(),
        }
    }

    /// A container's content is its description.
    async fn container(state: &AppState, path: &ResourcePath) -> Result<Self, Failure> {
        let doc = generated_container_document(&state.store, &state.base_url, path).await?;
        Ok(Self {
            resource_type: ResourceType::Container,
            graph: Some(default_graph(&doc)),
        })
    }

    async fn new(state: &AppState, path: &ResourcePath, new: New) -> Result<Self, Failure> {
        match new {
            New::Container => Self::container(state, path).await,
            New::Document { graph: None } => Ok(Self {
                resource_type: ResourceType::NonRdf,
                graph: None,
            }),
            New::Document { graph } => Ok(Self {
                resource_type: ResourceType::Rdf,
                graph: graph.map(|g| *g),
            }),
        }
    }

    /// The stored resource at `path`.
    async fn stored(state: &AppState, path: &ResourcePath) -> Result<Self, Failure> {
        match state.store.get(path).await? {
            None | Some(Entry::Container(_)) => Self::container(state, path).await,
            Some(Entry::Document(meta)) => {
                let bytes = state.store.read(path).await?.unwrap_or_default();
                let new = New::document(&meta.content_type, &bytes, &path.to_iri(&state.base_url));
                Self::new(state, path, new).await
            }
        }
    }
}

fn rejected(status: StatusCode, message: impl Into<String>) -> Failure {
    Failure::Rejected(status, message.into())
}

/// Validation failures and unusable shape trees are both 422: the request
/// cannot be processed as it stands.
fn reject(e: ShapeTreeError) -> Failure {
    match e {
        ShapeTreeError::Invalid(m) => rejected(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("shape tree validation failed: {m}"),
        ),
        ShapeTreeError::Unavailable(m) => rejected(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("shape tree unavailable: {m}"),
        ),
    }
}

/// The stored manager of `subject`, if any.
async fn stored_manager(
    state: &AppState,
    subject: &ResourcePath,
) -> Result<Option<Manager>, Failure> {
    let Some(path) = subject.auxiliary(AuxiliaryKind::ShapeTree) else {
        return Ok(None);
    };
    let Some(Entry::Document(meta)) = state.store.get(&path).await? else {
        return Ok(None);
    };
    let Some(bytes) = state.store.read(&path).await? else {
        return Ok(None);
    };
    let iri = path.to_iri(&state.base_url);
    let format = Format::from_media_type(&meta.content_type).ok_or_else(|| {
        rejected(
            StatusCode::CONFLICT,
            format!("the shape tree manager {iri} is not RDF"),
        )
    })?;
    let document =
        bolid_rdf::parse(&bytes, format, &iri).map_err(|e| Failure::Rdf(path.to_string(), e))?;
    let manager = Manager::from_graph(
        &default_graph(&document),
        &iri,
        &subject.to_iri(&state.base_url),
    )
    .map_err(|e| rejected(StatusCode::CONFLICT, format!("stored manager: {e}")))?;
    Ok(Some(manager))
}

/// Manager documents to write (or delete, when they have no assignment
/// left) once the request's own write succeeded, keyed by managed resource.
#[derive(Default)]
pub(crate) struct Pending {
    managers: BTreeMap<ResourcePath, Manager>,
}

impl Pending {
    /// The manager of `subject` as it will be.
    async fn manager(&self, state: &AppState, subject: &ResourcePath) -> Result<Manager, Failure> {
        if let Some(m) = self.managers.get(subject) {
            return Ok(m.clone());
        }
        Ok(stored_manager(state, subject).await?.unwrap_or_default())
    }

    pub(crate) async fn apply(self, state: &AppState) -> Result<(), Failure> {
        for (subject, manager) in self.managers {
            let Some(path) = subject.auxiliary(AuxiliaryKind::ShapeTree) else {
                continue;
            };
            if manager.assignments.is_empty() {
                state.store.delete(&path).await?;
            } else {
                state
                    .store
                    .put_document(
                        &path,
                        Format::Turtle.media_type(),
                        Bytes::from(manager.to_turtle()),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}

/// Checks a write of `new` to `path` (which `exists` or not) against the
/// shape trees managing it, and returns the manager changes it implies.
pub(crate) async fn before_write(
    state: &AppState,
    path: &ResourcePath,
    new: New,
    request: &HeaderMap,
    exists: bool,
) -> Result<Pending, Failure> {
    match path.auxiliary_kind() {
        Some(AuxiliaryKind::ShapeTree) => manager_write(state, path, new).await,
        Some(_) => Ok(Pending::default()),
        None if exists => {
            update(state, path, new).await?;
            Ok(Pending::default())
        }
        None => create(state, path, new, request).await,
    }
}

/// Update Managed Instance: the new content must still satisfy every
/// assignment.
async fn update(state: &AppState, path: &ResourcePath, new: New) -> Result<(), Failure> {
    let Some(manager) = stored_manager(state, path).await? else {
        return Ok(());
    };
    let content = Content::new(state, path, new).await?;
    let loader = loader(state);
    let mut resolver = Resolver::new(&loader);
    for a in &manager.assignments {
        resolver
            .validate(&a.assigns, content.candidate(path), a.focus.as_deref())
            .await
            .map_err(reject)?;
    }
    Ok(())
}

/// Create Managed Instance: a new member of a managed container must
/// conform to one of the shape trees it `st:contains`. Containers the
/// write creates implicitly are validated (and assigned) the same way, from
/// the nearest existing ancestor down.
async fn create(
    state: &AppState,
    path: &ResourcePath,
    new: New,
    request: &HeaderMap,
) -> Result<Pending, Failure> {
    let mut pending = Pending::default();
    let ancestors = path.ancestors();
    // The containers to create, nearest the root first.
    let mut missing = Vec::new();
    let mut existing = None;
    for ancestor in ancestors.iter().rev() {
        if state.store.get(ancestor).await?.is_some() {
            existing = Some(ancestor);
            break;
        }
        missing.push(ancestor.clone());
    }
    let Some(existing) = existing else {
        return Ok(pending);
    };
    let Some(mut parent) = stored_manager(state, existing).await? else {
        return Ok(pending);
    };
    missing.reverse();

    let links: Vec<&str> = request
        .get_all(header::LINK)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let target = ldp_headers::link_targets(&links, st::TARGET_SHAPE_TREE.as_str()).next();
    let focus = ldp_headers::link_targets(&links, st::FOCUS_NODE_LINK.as_str()).next();
    let loader = loader(state);
    let mut resolver = Resolver::new(&loader);

    let mut new = Some(new);
    let steps = missing.into_iter().chain(std::iter::once(path.clone()));
    for step in steps {
        let last = step == *path;
        let content = match new.take() {
            Some(new) if last => Content::new(state, &step, new).await?,
            other => {
                new = other;
                Content::container(state, &step).await?
            }
        };
        let (target, focus) = if last { (target, focus) } else { (None, None) };
        let manager_iri = manager_iri(state, &step);
        let mut manager = Manager::default();
        for a in &parent.assignments {
            if let Some(v) = resolver
                .validate_contained(&a.assigns, content.candidate(&step), target, focus)
                .await
                .map_err(reject)?
            {
                manager.assignments.push(Assignment {
                    iri: manager.new_assignment_iri(&manager_iri),
                    assigns: v.tree,
                    manages: step.to_iri(&state.base_url),
                    root: a.root.clone(),
                    focus: v.focus,
                    shape: v.shape,
                });
            }
        }
        if manager.assignments.is_empty() {
            // Below here nothing is managed.
            break;
        }
        pending.managers.insert(step, manager.clone());
        parent = manager;
    }
    Ok(pending)
}

fn manager_iri(state: &AppState, subject: &ResourcePath) -> String {
    subject
        .auxiliary(AuxiliaryKind::ShapeTree)
        .expect("non-auxiliary resources have a manager")
        .to_iri(&state.base_url)
}

fn is_root(a: &Assignment) -> bool {
    a.root == a.iri
}

/// Plant and unplant: a manager write adds and removes root assignments.
async fn manager_write(
    state: &AppState,
    path: &ResourcePath,
    new: New,
) -> Result<Pending, Failure> {
    let New::Document { graph: Some(graph) } = new else {
        return Err(rejected(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "a shape tree manager must be an RDF document",
        ));
    };
    let subject = path
        .subject_of_auxiliary()
        .expect("auxiliary resources have a subject");
    if state.store.get(&subject).await?.is_none() {
        return Err(rejected(
            StatusCode::NOT_FOUND,
            "the resource this manager would belong to does not exist",
        ));
    }
    let new = Manager::from_graph(
        graph.as_ref(),
        &path.to_iri(&state.base_url),
        &subject.to_iri(&state.base_url),
    )
    .map_err(|e| rejected(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let old = stored_manager(state, &subject).await?.unwrap_or_default();

    let planted = |m: &Manager| -> Vec<Assignment> {
        let mut v: Vec<Assignment> = m
            .assignments
            .iter()
            .filter(|a| !is_root(a))
            .cloned()
            .collect();
        v.sort_by(|a, b| a.iri.cmp(&b.iri));
        v
    };
    if planted(&old) != planted(&new) {
        return Err(rejected(
            StatusCode::UNPROCESSABLE_ENTITY,
            "assignments planted on a parent container cannot be changed here",
        ));
    }

    let mut pending = Pending::default();
    for removed in old
        .assignments
        .iter()
        .filter(|a| is_root(a) && !new.assignments.contains(a))
    {
        unplant(state, &subject, &removed.iri, &mut pending).await?;
    }
    let added: Vec<&Assignment> = new
        .assignments
        .iter()
        .filter(|a| is_root(a) && !old.assignments.contains(a))
        .collect();
    if added.is_empty() {
        return Ok(pending);
    }
    let content = Content::stored(state, &subject).await?;
    let loader = loader(state);
    let mut resolver = Resolver::new(&loader);
    for a in added {
        let v = resolver
            .validate(&a.assigns, content.candidate(&subject), a.focus.as_deref())
            .await
            .map_err(reject)?;
        if subject.is_container() {
            plant_members(
                state,
                &mut resolver,
                &subject,
                &v.tree,
                &a.iri,
                &mut pending,
            )
            .await?;
        }
    }
    Ok(pending)
}

/// Assigns the members of `container` (managed by `tree`), recursively,
/// for the root assignment `root`.
async fn plant_members(
    state: &AppState,
    resolver: &mut Resolver<'_>,
    container: &ResourcePath,
    tree: &str,
    root: &str,
    pending: &mut Pending,
) -> Result<(), Failure> {
    let mut work = vec![(container.clone(), tree.to_owned())];
    while let Some((container, tree)) = work.pop() {
        for member in state.store.members(&container).await? {
            let content = Content::stored(state, &member).await?;
            let Some(v) = resolver
                .validate_contained(&tree, content.candidate(&member), None, None)
                .await
                .map_err(reject)?
            else {
                break;
            };
            let mut manager = pending.manager(state, &member).await?;
            manager.assignments.push(Assignment {
                iri: manager.new_assignment_iri(&manager_iri(state, &member)),
                assigns: v.tree.clone(),
                manages: member.to_iri(&state.base_url),
                root: root.to_owned(),
                focus: v.focus,
                shape: v.shape,
            });
            pending.managers.insert(member.clone(), manager);
            if member.is_container() {
                work.push((member, v.tree));
            }
        }
    }
    Ok(())
}

/// Removes the assignments that the root assignment `root` planted below
/// `subject`.
async fn unplant(
    state: &AppState,
    subject: &ResourcePath,
    root: &str,
    pending: &mut Pending,
) -> Result<(), Failure> {
    let mut work = vec![subject.clone()];
    while let Some(container) = work.pop() {
        if !container.is_container() {
            continue;
        }
        for member in state.store.members(&container).await? {
            let mut manager = pending.manager(state, &member).await?;
            let before = manager.assignments.len();
            manager.assignments.retain(|a| a.root != root);
            if manager.assignments.len() != before {
                pending.managers.insert(member.clone(), manager);
            }
            work.push(member);
        }
    }
    Ok(())
}

/// Deleting a manager unplants its root assignments. A manager holding
/// assignments planted on a parent stays until that tree is unplanted.
pub(crate) async fn before_delete(
    state: &AppState,
    path: &ResourcePath,
) -> Result<Pending, Failure> {
    let mut pending = Pending::default();
    if path.auxiliary_kind() != Some(AuxiliaryKind::ShapeTree) {
        return Ok(pending);
    }
    let subject = path
        .subject_of_auxiliary()
        .expect("auxiliary resources have a subject");
    let Some(manager) = stored_manager(state, &subject).await? else {
        return Ok(pending);
    };
    if manager.assignments.iter().any(|a| !is_root(a)) {
        return Err(rejected(
            StatusCode::CONFLICT,
            "this manager holds assignments planted on a parent container: unplant that shape tree instead",
        ));
    }
    for a in &manager.assignments {
        unplant(state, &subject, &a.iri, &mut pending).await?;
    }
    Ok(pending)
}

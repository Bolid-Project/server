//! Changes made by write operations, published to notification channels
//! and Solid-PREP responses (with the `notifications` feature; otherwise
//! they are dropped).

use axum::http::Method;
use bolid_ldp::ResourcePath;

use crate::AppState;

/// What a write did to a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Created,
    Updated,
    Deleted,
}

impl From<&bolid_storage::WriteOutcome> for Change {
    fn from(outcome: &bolid_storage::WriteOutcome) -> Self {
        match outcome {
            bolid_storage::WriteOutcome::Created => Self::Created,
            bolid_storage::WriteOutcome::Replaced => Self::Updated,
        }
    }
}

/// Publishes a change to `path` with its new entity tag.
#[cfg(feature = "notifications")]
pub fn publish(
    state: &AppState,
    method: &Method,
    change: Change,
    path: &ResourcePath,
    etag: Option<&str>,
) {
    use bolid_notifications::{Activity, Event};
    let object = path.to_iri(&state.base_url);
    let published = std::time::SystemTime::now();
    let event = |activity, target: Option<String>, state: Option<String>| Event {
        activity,
        object: object.clone(),
        target,
        state,
        method: method.as_str().to_owned(),
        published,
    };
    let mut events = vec![event(
        match change {
            Change::Created => Activity::Create,
            Change::Updated => Activity::Update,
            Change::Deleted => Activity::Delete,
        },
        None,
        etag.map(str::to_owned),
    )];
    // Auxiliary resources are not members of the container.
    if path.auxiliary_kind().is_none() {
        if let Some(parent) = path.parent() {
            let membership = match change {
                Change::Created => Some(Activity::Add),
                Change::Deleted => Some(Activity::Remove),
                Change::Updated => None,
            };
            if let Some(activity) = membership {
                events.push(event(activity, Some(parent.to_iri(&state.base_url)), None));
            }
        }
    }
    state.notifications.publish(events);
}

#[cfg(not(feature = "notifications"))]
pub fn publish(_: &AppState, _: &Method, _: Change, _: &ResourcePath, _: Option<&str>) {}

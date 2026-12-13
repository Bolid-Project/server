//! Data models of the Solid Notifications Protocol (§ Data Model): channel
//! types, subscription requests, notification channels and messages.
//!
//! Bodies are compacted JSON-LD with a known context. Requests are read as
//! plain JSON after checking that every context is one we know: remote
//! contexts are never fetched, and an unknown one is a 422 (spec:
//! subscription-server-subscription-request-unprocessable-entity).

use std::time::{Duration, SystemTime};

use bolid_vocab::notify;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::duration;

/// JSON-LD context of the channel specifications (`notification/v1`).
pub const CONTEXT: &str = "https://www.w3.org/ns/solid/notification/v1";
/// Context name used by the protocol's editor's draft.
pub const CONTEXT_ALT: &str = "https://www.w3.org/ns/solid/notifications-context/v1";
/// Activity Streams 2.0 context.
pub const ACTIVITY_STREAMS: &str = "https://www.w3.org/ns/activitystreams";

/// The notification channel types (one per channel specification).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelType {
    WebSocket,
    StreamingHttp,
    EventSource,
    Webhook,
    Ldn,
}

impl ChannelType {
    pub const ALL: [ChannelType; 5] = [
        ChannelType::WebSocket,
        ChannelType::StreamingHttp,
        ChannelType::EventSource,
        ChannelType::Webhook,
        ChannelType::Ldn,
    ];

    /// The compact name, e.g. `WebSocketChannel2023`.
    pub fn name(self) -> &'static str {
        let iri = self.iri();
        &iri[notify::NS.len()..]
    }

    /// The full IRI in the notifications vocabulary.
    pub fn iri(self) -> &'static str {
        match self {
            ChannelType::WebSocket => notify::WEB_SOCKET_CHANNEL_2023.as_str(),
            ChannelType::StreamingHttp => notify::STREAMING_HTTP_CHANNEL_2023.as_str(),
            ChannelType::EventSource => notify::EVENT_SOURCE_CHANNEL_2023.as_str(),
            ChannelType::Webhook => notify::WEBHOOK_CHANNEL_2023.as_str(),
            ChannelType::Ldn => notify::LDN_CHANNEL_2023.as_str(),
        }
    }

    /// Reads a `type` value: compact name, `notify:` CURIE or full IRI.
    pub fn parse(value: &str) -> Option<Self> {
        let name = value
            .strip_prefix(notify::NS)
            .or_else(|| value.strip_prefix("notify:"))
            .unwrap_or(value);
        Self::ALL.into_iter().find(|t| t.name() == name)
    }

    /// Whether the server pushes to the subscriber's `sendTo` (webhook,
    /// LDN) rather than the subscriber connecting to `receiveFrom`.
    pub fn pushes(self) -> bool {
        matches!(self, ChannelType::Webhook | ChannelType::Ldn)
    }

    /// Features the subscription service supports for this type.
    pub fn features(self) -> &'static [&'static str] {
        &["accept", "endAt", "rate", "startAt", "state"]
    }
}

/// What happened to a resource (Activity Streams activity types).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    Create,
    Update,
    Delete,
    /// A member was added to the container `target`.
    Add,
    /// A member was removed from the container `target`.
    Remove,
}

impl Activity {
    pub fn name(self) -> &'static str {
        match self {
            Activity::Create => "Create",
            Activity::Update => "Update",
            Activity::Delete => "Delete",
            Activity::Add => "Add",
            Activity::Remove => "Remove",
        }
    }
}

/// A change to a resource, as published by the server after a write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub activity: Activity,
    /// The resource that changed.
    pub object: String,
    /// The container, for `Add` and `Remove`.
    pub target: Option<String>,
    /// The resource's new entity tag, if it still exists.
    pub state: Option<String>,
    /// The HTTP method that made the change (for Solid-PREP).
    pub method: String,
    pub published: SystemTime,
}

impl Event {
    /// The topic whose subscribers get this event: the container for
    /// membership changes, else the resource itself.
    pub fn topic(&self) -> &str {
        match (self.activity, &self.target) {
            (Activity::Add | Activity::Remove, Some(target)) => target,
            _ => &self.object,
        }
    }

    /// The notification message (§ Notification Message data model).
    pub fn to_json(&self) -> Value {
        let mut message = json!({
            "@context": [ACTIVITY_STREAMS, CONTEXT],
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": self.activity.name(),
            "object": self.object,
            "published": timestamp(self.published),
        });
        if let Some(target) = &self.target {
            message["target"] = json!(target);
        }
        if let Some(state) = &self.state {
            message["state"] = json!(state);
        }
        message
    }
}

/// An RFC 3339 / `xsd:dateTime` timestamp in UTC.
pub fn timestamp(t: SystemTime) -> String {
    OffsetDateTime::from(t)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// A subscription request, validated (§ Subscription).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionRequest {
    pub channel_type: ChannelType,
    pub topics: Vec<String>,
    pub send_to: Option<String>,
    pub start_at: Option<SystemTime>,
    pub end_at: Option<SystemTime>,
    pub rate: Option<Duration>,
    pub state: Option<String>,
    pub accept: Option<String>,
}

/// Why a subscription request was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RequestError {
    /// Not JSON-LD, or a JSON-LD profile we do not process (415).
    #[error("unsupported media type: {0}")]
    UnsupportedMediaType(String),
    /// Well-formed but not processable (422).
    #[error("cannot process the subscription request: {0}")]
    Unprocessable(String),
}

/// Checks the `Content-Type` of a subscription request
/// (subscription-server-subscription-request-content-type,
/// subscription-server-subscription-request-profile-unrecognised).
pub fn check_content_type(content_type: Option<&str>) -> Result<(), RequestError> {
    let value = content_type.unwrap_or_default();
    let mut parts = value.split(';');
    let essence = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
    if essence != "application/ld+json" {
        return Err(RequestError::UnsupportedMediaType(format!(
            "{value:?}; subscription requests are application/ld+json"
        )));
    }
    for param in parts {
        let Some((name, profile)) = param.split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("profile") {
            continue;
        }
        let supported = profile
            .trim()
            .trim_matches('"')
            .split_whitespace()
            .all(|p| p == "http://www.w3.org/ns/json-ld#compacted");
        if !supported {
            return Err(RequestError::UnsupportedMediaType(format!(
                "JSON-LD profile {profile}; only compacted JSON-LD is processed"
            )));
        }
    }
    Ok(())
}

impl SubscriptionRequest {
    /// Parses a request body sent to the subscription service of
    /// `expected`. Topics must be absolute IRIs on this server
    /// (`base_url`); `sendTo` is required for push channel types.
    pub fn parse(body: &[u8], expected: ChannelType, base_url: &str) -> Result<Self, RequestError> {
        let unprocessable = |m: String| RequestError::Unprocessable(m);
        let value: Value = serde_json::from_slice(body)
            .map_err(|e| unprocessable(format!("invalid JSON: {e}")))?;
        let Value::Object(object) = value else {
            return Err(unprocessable("the request must be a JSON object".into()));
        };
        check_context(object.get("@context"))?;

        let channel_type = match string(&object, "type").or_else(|| string(&object, "@type")) {
            None => return Err(unprocessable("missing type".into())),
            Some(t) => ChannelType::parse(t)
                .ok_or_else(|| unprocessable(format!("unknown channel type {t}")))?,
        };
        if channel_type != expected {
            return Err(unprocessable(format!(
                "this subscription service creates {} channels, not {}",
                expected.name(),
                channel_type.name()
            )));
        }

        let topics: Vec<String> = match object.get("topic") {
            Some(Value::String(t)) => vec![t.clone()],
            Some(Value::Array(items)) => items
                .iter()
                .map(|t| t.as_str().map(str::to_owned))
                .collect::<Option<_>>()
                .ok_or_else(|| unprocessable("topic must be an IRI or a list of IRIs".into()))?,
            _ => return Err(unprocessable("missing topic".into())),
        };
        if topics.is_empty() {
            return Err(unprocessable("at least one topic is needed".into()));
        }
        if let Some(t) = topics.iter().find(|t| !t.starts_with(base_url)) {
            return Err(unprocessable(format!("topic {t} is not on this server")));
        }

        let send_to = string(&object, "sendTo").map(str::to_owned);
        if channel_type.pushes() && send_to.is_none() {
            return Err(unprocessable(format!(
                "{} channels need sendTo",
                channel_type.name()
            )));
        }
        let time_of = |key: &str| -> Result<Option<SystemTime>, RequestError> {
            string(&object, key)
                .map(|v| {
                    OffsetDateTime::parse(v, &Rfc3339)
                        .map(SystemTime::from)
                        .map_err(|_| unprocessable(format!("{key} must be an xsd:dateTime")))
                })
                .transpose()
        };
        let rate = string(&object, "rate")
            .map(|v| {
                duration::parse(v)
                    .ok_or_else(|| unprocessable("rate must be an xsd:duration".into()))
            })
            .transpose()?;
        let accept = string(&object, "accept").map(str::to_owned);
        if let Some(accept) = &accept {
            if !accepts_json_ld(accept) {
                return Err(unprocessable(format!(
                    "notifications are only sent as application/ld+json, not {accept}"
                )));
            }
        }
        Ok(Self {
            channel_type,
            topics,
            send_to,
            start_at: time_of("startAt")?,
            end_at: time_of("endAt")?,
            rate,
            state: string(&object, "state").map(str::to_owned),
            accept,
        })
    }
}

fn string<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

/// Every context must be one we know; we never fetch remote contexts.
fn check_context(context: Option<&Value>) -> Result<(), RequestError> {
    let known = |v: &Value| {
        v.as_str()
            .is_some_and(|c| [CONTEXT, CONTEXT_ALT, ACTIVITY_STREAMS].contains(&c))
    };
    let ok = match context {
        Some(Value::Array(items)) => !items.is_empty() && items.iter().all(known),
        Some(v) => known(v),
        None => false,
    };
    if ok {
        Ok(())
    } else {
        Err(RequestError::Unprocessable(format!(
            "unrecognised JSON-LD context; use {CONTEXT}"
        )))
    }
}

/// Whether an `Accept`-style value admits `application/ld+json`.
pub fn accepts_json_ld(accept: &str) -> bool {
    accept.split(',').any(|range| {
        let mut parts = range.split(';');
        let media = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
        let refused = parts.any(|p| {
            p.split_once('=')
                .is_some_and(|(k, v)| k.trim() == "q" && v.trim().parse::<f32>().ok() == Some(0.0))
        });
        !refused && ["application/ld+json", "application/*", "*/*"].contains(&media.as_str())
    })
}

/// The description of a subscription service (§ Subscription Service).
pub fn subscription_service(id: &str, channel_type: ChannelType) -> Value {
    json!({
        "@context": [CONTEXT],
        "id": id,
        "channelType": channel_type.name(),
        "feature": channel_type.features(),
    })
}

/// A storage description resource advertising one subscription service
/// per channel type (§ Description Resource). `services` maps each type to
/// its subscription service IRI.
pub fn storage_description(id: &str, storage: &str, services: &[(ChannelType, String)]) -> Value {
    let subscriptions: Vec<Value> = services
        .iter()
        .map(|(t, service)| {
            let mut s = subscription_service(service, *t);
            if let Some(o) = s.as_object_mut() {
                o.remove("@context");
            }
            s
        })
        .collect();
    json!({
        "@context": [CONTEXT, {"pim": "http://www.w3.org/ns/pim/space#"}],
        "id": id,
        "@type": "pim:Storage",
        "pim:storage": storage,
        "subscription": subscriptions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "https://pod.example/";

    fn parse(body: Value, t: ChannelType) -> Result<SubscriptionRequest, RequestError> {
        SubscriptionRequest::parse(body.to_string().as_bytes(), t, BASE)
    }

    #[test]
    fn channel_types_round_trip() {
        for t in ChannelType::ALL {
            assert_eq!(ChannelType::parse(t.name()), Some(t));
            assert_eq!(ChannelType::parse(t.iri()), Some(t));
            assert_eq!(ChannelType::parse(&format!("notify:{}", t.name())), Some(t));
        }
        assert_eq!(ChannelType::WebSocket.name(), "WebSocketChannel2023");
        assert_eq!(ChannelType::parse("Other"), None);
        assert!(ChannelType::Ldn.pushes() && !ChannelType::EventSource.pushes());
    }

    #[test]
    fn minimal_request_needs_type_and_topic() {
        let r = parse(
            json!({"@context": [CONTEXT], "type": "WebSocketChannel2023", "topic": "https://pod.example/a"}),
            ChannelType::WebSocket,
        )
        .unwrap();
        assert_eq!(r.topics, ["https://pod.example/a"]);
        assert_eq!(r.rate, None);
    }

    #[test]
    fn features_are_read() {
        let r = parse(
            json!({
                "@context": CONTEXT_ALT, "type": "notify:WebhookChannel2023",
                "topic": ["https://pod.example/a", "https://pod.example/b/"],
                "sendTo": "https://hook.example/x", "state": "abc", "rate": "PT10S",
                "endAt": "2030-01-01T00:00:00Z", "startAt": "2029-01-01T00:00:00.5+01:00",
                "accept": "application/ld+json"
            }),
            ChannelType::Webhook,
        )
        .unwrap();
        assert_eq!(r.topics.len(), 2);
        assert_eq!(r.rate, Some(Duration::from_secs(10)));
        assert_eq!(r.state.as_deref(), Some("abc"));
        assert!(r.end_at.unwrap() > r.start_at.unwrap());
    }

    #[test]
    fn bad_requests_are_unprocessable() {
        let cases = [
            json!({"type": "WebSocketChannel2023", "topic": "https://pod.example/a"}),
            json!({"@context": "https://evil.example/ctx", "type": "WebSocketChannel2023", "topic": "https://pod.example/a"}),
            json!({"@context": CONTEXT, "topic": "https://pod.example/a"}),
            json!({"@context": CONTEXT, "type": "EventSourceChannel2023", "topic": "https://pod.example/a"}),
            json!({"@context": CONTEXT, "type": "WebSocketChannel2023"}),
            json!({"@context": CONTEXT, "type": "WebSocketChannel2023", "topic": []}),
            json!({"@context": CONTEXT, "type": "WebSocketChannel2023", "topic": [1]}),
            json!({"@context": CONTEXT, "type": "WebSocketChannel2023", "topic": "https://other.example/a"}),
            json!({"@context": CONTEXT, "type": "WebSocketChannel2023", "topic": "https://pod.example/a", "rate": "soon"}),
            json!({"@context": CONTEXT, "type": "WebSocketChannel2023", "topic": "https://pod.example/a", "endAt": "tomorrow"}),
            json!({"@context": CONTEXT, "type": "WebSocketChannel2023", "topic": "https://pod.example/a", "accept": "text/turtle"}),
            json!(["not", "an", "object"]),
        ];
        for case in cases {
            assert!(
                matches!(
                    parse(case.clone(), ChannelType::WebSocket),
                    Err(RequestError::Unprocessable(_))
                ),
                "{case}"
            );
        }
        assert!(matches!(
            parse(
                json!({"@context": CONTEXT, "type": "WebhookChannel2023", "topic": "https://pod.example/a"}),
                ChannelType::Webhook
            ),
            Err(RequestError::Unprocessable(_))
        ));
        assert!(SubscriptionRequest::parse(b"{", ChannelType::WebSocket, BASE).is_err());
    }

    #[test]
    fn content_type_must_be_compacted_json_ld() {
        assert!(check_content_type(Some("application/ld+json")).is_ok());
        assert!(check_content_type(Some("application/ld+json; charset=utf-8")).is_ok());
        assert!(
            check_content_type(Some(
                "application/ld+json; profile=\"http://www.w3.org/ns/json-ld#compacted\""
            ))
            .is_ok()
        );
        for bad in [
            Some("application/json"),
            None,
            Some("application/ld+json; profile=\"http://www.w3.org/ns/json-ld#expanded\""),
        ] {
            assert!(matches!(
                check_content_type(bad),
                Err(RequestError::UnsupportedMediaType(_))
            ));
        }
    }

    #[test]
    fn notification_messages_follow_the_data_model() {
        let e = Event {
            activity: Activity::Add,
            object: "https://pod.example/c/x".into(),
            target: Some("https://pod.example/c/".into()),
            state: Some("\"1\"".into()),
            method: "PUT".into(),
            published: SystemTime::UNIX_EPOCH + Duration::from_millis(1_500),
        };
        assert_eq!(e.topic(), "https://pod.example/c/");
        let m = e.to_json();
        assert_eq!(m["type"], "Add");
        assert_eq!(m["target"], "https://pod.example/c/");
        assert_eq!(m["published"], "1970-01-01T00:00:01.5Z");
        assert!(m["id"].as_str().unwrap().starts_with("urn:uuid:"));
        let u = Event {
            activity: Activity::Update,
            target: None,
            state: None,
            ..e
        };
        assert_eq!(u.topic(), "https://pod.example/c/x");
        assert!(u.to_json().get("state").is_none());
        for a in [Activity::Create, Activity::Delete, Activity::Remove] {
            assert!(!a.name().is_empty());
        }
    }

    #[test]
    fn descriptions_list_services() {
        let d = storage_description(
            "https://pod.example/.well-known/solid",
            "https://pod.example/",
            &[(
                ChannelType::WebSocket,
                "https://pod.example/.notifications/WebSocketChannel2023/".into(),
            )],
        );
        assert_eq!(d["subscription"][0]["channelType"], "WebSocketChannel2023");
        assert!(d["subscription"][0]["feature"].as_array().unwrap().len() >= 4);
    }

    #[test]
    fn accept_values() {
        assert!(accepts_json_ld("application/ld+json"));
        assert!(accepts_json_ld("text/turtle, */*;q=0.1"));
        assert!(!accepts_json_ld("text/turtle"));
        assert!(!accepts_json_ld("application/ld+json;q=0"));
    }
}

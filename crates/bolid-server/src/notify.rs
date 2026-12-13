//! Solid Notifications Protocol endpoints and Solid-PREP responses.
//!
//! - `/.well-known/solid` is the storage description resource, advertised
//!   on every resource with `rel="http://www.w3.org/ns/solid/terms#storageDescription"`.
//!   It lists one subscription service per channel type.
//! - `/.notifications/<ChannelType>/` is a subscription service: GET
//!   describes it, POST creates a channel.
//! - `/.notifications/<ChannelType>/<token>` is a channel: GET opens a
//!   WebSocket, Streaming HTTP or EventSource stream (the URL is the
//!   capability), DELETE unsubscribes (any type).

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Extension;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bolid_auth::Credentials;
use bolid_ldp::ResourcePath;
use bolid_notifications::prep::{self, Negotiation};
use bolid_notifications::{
    BoxFuture, ChannelType, Deliver, Notifications, RequestError, Settings, SubscribeError,
    Subscriber, SubscriptionRequest, Topics,
};
use bolid_storage::FsStore;
use bolid_wac::{Modes, Requester, Wac};
use futures_util::StreamExt;
use serde_json::Value;

use crate::AppState;
use crate::config::NotificationsConfig;
use crate::wac::StoreAcls;

const JSON_LD: &str = "application/ld+json";
pub const STORAGE_DESCRIPTION: &str = ".well-known/solid";
const PREFIX: &str = ".notifications/";

/// The hub for a server.
pub fn hub(
    base_url: &str,
    store: Arc<FsStore>,
    wac: Arc<bolid_wac::Settings>,
    config: &NotificationsConfig,
) -> Arc<Notifications> {
    let mut settings = Settings::new(format!("{base_url}{PREFIX}#sender"));
    settings.max_lifetime = Duration::from_secs(config.max_channel_lifetime);
    let topics = StoreTopics {
        store,
        base_url: base_url.to_owned(),
        wac,
    };
    Notifications::new(Arc::new(topics), Arc::new(HttpDeliver::new()), settings)
}

/// Routes for the storage description, subscription services and channels.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(&format!("/{STORAGE_DESCRIPTION}"), get(storage_description))
        .route(
            &format!("/{PREFIX}{{channel_type}}/"),
            get(service).post(subscribe).options(options),
        )
        .route(
            &format!("/{PREFIX}{{channel_type}}/{{token}}"),
            get(open).delete(unsubscribe).options(options),
        )
}

/// The `Link` to the storage description, for every resource.
pub fn storage_description_link(base_url: &str) -> String {
    format!(
        "<{base_url}{STORAGE_DESCRIPTION}>; rel=\"{}\"",
        bolid_vocab::solid::STORAGE_DESCRIPTION.as_str()
    )
}

fn service_iri(base_url: &str, t: ChannelType) -> String {
    format!("{base_url}{PREFIX}{}/", t.name())
}

fn json_ld(status: StatusCode, value: &Value) -> Response {
    let mut r = (status, value.to_string()).into_response();
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(JSON_LD));
    r
}

fn problem(status: StatusCode, message: &str) -> Response {
    let mut r = (status, format!("{message}\n")).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// resource-server-description-resource-accept/-response
async fn storage_description(State(state): State<AppState>) -> Response {
    let services: Vec<(ChannelType, String)> = ChannelType::ALL
        .into_iter()
        .map(|t| (t, service_iri(&state.base_url, t)))
        .collect();
    let description = bolid_notifications::storage_description(
        &format!("{}{STORAGE_DESCRIPTION}", state.base_url),
        &state.base_url,
        &services,
    );
    json_ld(StatusCode::OK, &description)
}

fn channel_type(name: &str) -> Result<ChannelType, Response> {
    ChannelType::parse(name)
        .filter(|t| t.name() == name)
        .ok_or_else(|| problem(StatusCode::NOT_FOUND, "no such subscription service"))
}

/// subscription-server-subscription-request-methods: GET, HEAD, OPTIONS, POST.
async fn service(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    match channel_type(&name) {
        Ok(t) => json_ld(
            StatusCode::OK,
            &bolid_notifications::subscription_service(&service_iri(&state.base_url, t), t),
        ),
        Err(r) => r,
    }
}

async fn options() -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut().insert(
        header::ALLOW,
        HeaderValue::from_static("GET, HEAD, OPTIONS, POST, DELETE"),
    );
    r
}

fn subscriber(credentials: &Credentials, headers: &HeaderMap) -> Subscriber {
    subscriber_of(&crate::wac::requester(credentials, headers))
}

/// The subscriber a WAC requester stands for.
pub fn subscriber_of(r: &Requester<'_>) -> Subscriber {
    Subscriber {
        webid: r.webid.map(str::to_owned),
        client_id: r.client_id.map(str::to_owned),
        issuer: r.issuer.map(str::to_owned),
        origin: r.origin.map(str::to_owned),
    }
}

fn credentials(c: Option<Extension<Credentials>>) -> Credentials {
    c.map_or(Credentials::Anonymous, |Extension(c)| c)
}

async fn subscribe(
    State(state): State<AppState>,
    Path(name): Path<String>,
    creds: Option<Extension<Credentials>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let t = match channel_type(&name) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let request = bolid_notifications::check_content_type(content_type)
        .and_then(|()| SubscriptionRequest::parse(&body, t, &state.base_url));
    let request = match request {
        Ok(r) => r,
        Err(e @ RequestError::UnsupportedMediaType(_)) => {
            return problem(StatusCode::UNSUPPORTED_MEDIA_TYPE, &e.to_string());
        }
        Err(e @ RequestError::Unprocessable(_)) => {
            return problem(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string());
        }
    };
    let creds = credentials(creds);
    let who = subscriber(&creds, &headers);
    let allow_http = state.notifications_config.allow_http_send_to;
    let send_to_allowed =
        |url: &str| url.starts_with("https://") || (allow_http && url.starts_with("http://"));
    let id_base = service_iri(&state.base_url, t);
    match state
        .notifications
        .subscribe(request, who.clone(), &id_base, send_to_allowed)
        .await
    {
        Ok(channel) => {
            let receive_from = match t {
                ChannelType::WebSocket => Some(websocket_url(&channel.id)),
                ChannelType::StreamingHttp | ChannelType::EventSource => Some(channel.id.clone()),
                ChannelType::Webhook | ChannelType::Ldn => None,
            };
            let sender = t
                .pushes()
                .then(|| state.notifications.settings().sender.clone());
            let mut r = json_ld(
                StatusCode::OK,
                &channel.to_json(receive_from.as_deref(), sender.as_deref()),
            );
            if t == ChannelType::Ldn {
                // LDN: the subscription is a resource of its own.
                *r.status_mut() = StatusCode::CREATED;
                if let Ok(v) = HeaderValue::from_str(&channel.id) {
                    r.headers_mut().insert(header::LOCATION, v);
                }
            }
            r
        }
        Err(SubscribeError::Forbidden(topic)) if who.webid.is_none() => {
            let _ = topic;
            crate::auth::challenge(&state.base_url, None)
        }
        Err(e @ SubscribeError::Forbidden(_)) => problem(StatusCode::FORBIDDEN, &e.to_string()),
        Err(e @ SubscribeError::BadSendTo(_)) => {
            problem(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string())
        }
    }
}

fn websocket_url(id: &str) -> String {
    if let Some(rest) = id.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = id.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        id.to_owned()
    }
}

/// An optional WebSocket upgrade: present only on upgrade requests.
struct MaybeUpgrade(Option<WebSocketUpgrade>);

impl<S: Send + Sync> FromRequestParts<S> for MaybeUpgrade {
    type Rejection = Infallible;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            WebSocketUpgrade::from_request_parts(parts, state)
                .await
                .ok(),
        ))
    }
}

/// Opens a receive channel at its capability URL.
async fn open(
    State(state): State<AppState>,
    Path((name, token)): Path<(String, String)>,
    upgrade: MaybeUpgrade,
) -> Response {
    let t = match channel_type(&name) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let hub = &state.notifications;
    let Some(channel) = hub.channel(&token).filter(|c| c.channel_type == t) else {
        return problem(StatusCode::NOT_FOUND, "no such notification channel");
    };
    let stream = hub.stream(channel.clone());
    match t {
        ChannelType::WebSocket => match upgrade.0 {
            Some(ws) => ws
                .protocols([t.iri(), "solid-0.1"])
                .on_upgrade(move |socket| forward(socket, stream)),
            None => problem(
                StatusCode::UPGRADE_REQUIRED,
                "open this channel with a WebSocket",
            ),
        },
        ChannelType::StreamingHttp => {
            let body = stream.map(|m| Ok::<_, Infallible>(Bytes::from(format!("{m}\n"))));
            let mut r = Body::from_stream(body).into_response();
            r.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(JSON_LD));
            r
        }
        ChannelType::EventSource => {
            let body = stream.map(|m| Ok::<_, Infallible>(Bytes::from(format!("data: {m}\n\n"))));
            let mut r = Body::from_stream(body).into_response();
            let h = r.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            );
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            r
        }
        // Push channels have no stream; their id describes them.
        ChannelType::Webhook | ChannelType::Ldn => json_ld(
            StatusCode::OK,
            &channel.to_json(None, Some(&hub.settings().sender)),
        ),
    }
}

async fn forward(mut socket: WebSocket, stream: impl futures_util::Stream<Item = Value> + Send) {
    let mut stream = std::pin::pin!(stream);
    loop {
        tokio::select! {
            message = stream.next() => match message {
                Some(m) => {
                    if socket.send(Message::Text(m.to_string().into())).await.is_err() {
                        return;
                    }
                }
                None => {
                    let _ = socket.send(Message::Close(None)).await;
                    return;
                }
            },
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                Some(Ok(_)) => {}
            },
        }
    }
}

async fn unsubscribe(
    State(state): State<AppState>,
    Path((name, token)): Path<(String, String)>,
    creds: Option<Extension<Credentials>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = channel_type(&name) {
        return r;
    }
    let creds = credentials(creds);
    let who = subscriber(&creds, &headers);
    match state.notifications.remove(&token, &who) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(bolid_notifications::RemoveError::NotFound) => {
            problem(StatusCode::NOT_FOUND, "no such notification channel")
        }
        Err(_) if who.webid.is_none() => crate::auth::challenge(&state.base_url, None),
        Err(e) => problem(StatusCode::FORBIDDEN, &e.to_string()),
    }
}

/// Topics are resources of this pod, read under WAC.
struct StoreTopics {
    store: Arc<FsStore>,
    base_url: String,
    wac: Arc<bolid_wac::Settings>,
}

impl StoreTopics {
    fn path(&self, topic: &str) -> Option<ResourcePath> {
        let rest = topic.strip_prefix(&self.base_url)?;
        ResourcePath::parse(&format!("/{rest}")).ok()
    }
}

impl Topics for StoreTopics {
    fn can_read<'a>(&'a self, topic: &'a str, who: &'a Subscriber) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Some(path) = self.path(topic) else {
                return false;
            };
            let requester = Requester {
                webid: who.webid.as_deref(),
                client_id: who.client_id.as_deref(),
                issuer: who.issuer.as_deref(),
                origin: who.origin.as_deref(),
            };
            let acls = StoreAcls {
                store: &self.store,
                base_url: &self.base_url,
            };
            Wac::new(&acls, &self.base_url, &self.wac)
                .access(&path, &requester)
                .await
                .is_ok_and(|a| a.user.contains(Modes::READ))
        })
    }

    fn state<'a>(&'a self, topic: &'a str) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move {
            let path = self.path(topic)?;
            crate::ldp::default_etag(&self.store, &self.base_url, &path).await
        })
    }
}

/// POSTs notifications as JSON-LD (webhook and LDN channels).
struct HttpDeliver {
    client: reqwest::Client,
}

impl HttpDeliver {
    fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self { client }
    }
}

impl Deliver for HttpDeliver {
    fn post<'a>(&'a self, url: &'a str, message: String) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let response = self
                .client
                .post(url)
                .header(header::CONTENT_TYPE, JSON_LD)
                .body(message)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if response.status().is_success() {
                Ok(())
            } else {
                Err(format!("{url} answered {}", response.status()))
            }
        })
    }
}

/// Turns a successful GET into a Solid-PREP response when the request asks
/// for one (`Accept-Events: "prep"`), and advertises PREP otherwise.
pub async fn prep(
    state: &AppState,
    method: &Method,
    path: &ResourcePath,
    who: Subscriber,
    request: &HeaderMap,
    mut response: Response,
) -> Response {
    let ok = response.status() == StatusCode::OK;
    let h = response.headers_mut();
    h.insert(
        "accept-events",
        HeaderValue::from_static(prep::ADVERTISEMENT),
    );
    if *method != Method::GET {
        return response;
    }
    h.append(header::VARY, HeaderValue::from_static("Accept-Events"));
    let asked = request.get("accept-events").and_then(|v| v.to_str().ok());
    let format = match prep::negotiate(asked) {
        Negotiation::NotRequested => return response,
        Negotiation::Unsupported => {
            set_events(h, &prep::events_header(406, None));
            return response;
        }
        Negotiation::Prep(_) if !ok => {
            set_events(h, &prep::events_header(412, None));
            return response;
        }
        Negotiation::Prep(format) => format,
    };

    let topic = path.to_iri(&state.base_url);
    let lifetime = state.notifications_config.prep_lifetime;
    let events = state.notifications.listen();
    let (mut parts, body) = response.into_parts();
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let Ok(bytes) = axum::body::to_bytes(body, usize::MAX).await else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot read the representation",
        );
    };
    let h = &mut parts.headers;
    h.remove(header::CONTENT_LENGTH);
    set_events(h, &prep::events_header(200, Some(lifetime)));
    if let Ok(v) = HeaderValue::from_str(&prep::content_type()) {
        h.insert(header::CONTENT_TYPE, v);
    }

    let head = prep::head(content_type.as_deref(), &bytes);
    let topics = state.notifications.clone();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(lifetime);
    let notifications =
        futures_util::stream::unfold(Some((events, topics, who, topic)), move |s| async move {
            let (mut events, hub, who, topic) = s?;
            loop {
                let received = tokio::select! {
                    r = events.recv() => r,
                    () = tokio::time::sleep_until(deadline) => return Some((prep::tail(), None)),
                };
                match received {
                    Ok(event) if event.topic() == topic => {
                        if !hub.can_read(&topic, &who).await {
                            continue;
                        }
                        let mut part = prep::part(format, &event, &topic);
                        if prep::ends_stream(&event, &topic) {
                            part.extend(prep::tail());
                            return Some((part, None));
                        }
                        return Some((part, Some((events, hub, who, topic))));
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        return Some((prep::tail(), None));
                    }
                }
            }
        });
    let body = futures_util::stream::once(async move { head })
        .chain(notifications)
        .map(|b| Ok::<_, Infallible>(Bytes::from(b)));
    Response::from_parts(parts, Body::from_stream(body))
}

fn set_events(h: &mut HeaderMap, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        h.insert("events", v);
    }
}

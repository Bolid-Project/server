//! [Solid Notifications Protocol](https://solidproject.org/TR/notifications-protocol)
//! and its five 2023 channel types, plus [Solid-PREP](https://solid.github.io/solid-prep/protocol/)
//! framing.
//!
//! The server publishes an [`Event`] after every write. [`Notifications`]
//! keeps the notification channels created through subscription requests
//! and turns events into notification messages for each channel:
//!
//! - receive channels (WebSocket, Streaming HTTP, EventSource) are read with
//!   [`Notifications::stream`] by whoever opens the channel's capability URL;
//! - push channels (Webhook, LDN) get a task that POSTs each message to
//!   the subscriber's `sendTo` through [`Deliver`].
//!
//! Every message is checked against the subscriber's current access to the
//! topic ([`Topics::can_read`]) before it is sent, so revoking Read stops
//! notifications. Channels live in memory and end at `endAt` (capped by
//! [`Settings::max_lifetime`]), when unsubscribed, or on restart.

mod duration;
mod model;
pub mod prep;

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use futures_util::Stream;
use serde_json::{Value, json};
use tokio::sync::{broadcast, watch};
use tokio::time::Instant;

pub use model::{
    ACTIVITY_STREAMS, Activity, CONTEXT, ChannelType, Event, RequestError, SubscriptionRequest,
    accepts_json_ld, check_content_type, storage_description, subscription_service, timestamp,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Who created a channel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Subscriber {
    pub webid: Option<String>,
    pub client_id: Option<String>,
    pub issuer: Option<String>,
    pub origin: Option<String>,
}

/// What the server knows about topics: access and current state.
pub trait Topics: Send + Sync {
    /// Whether `who` may currently read `topic`.
    fn can_read<'a>(&'a self, topic: &'a str, who: &'a Subscriber) -> BoxFuture<'a, bool>;
    /// The topic's current entity tag, `None` if it does not exist.
    fn state<'a>(&'a self, topic: &'a str) -> BoxFuture<'a, Option<String>>;
}

/// Sends a notification to a push channel's `sendTo`.
pub trait Deliver: Send + Sync {
    fn post<'a>(&'a self, url: &'a str, message: String) -> BoxFuture<'a, Result<(), String>>;
}

#[derive(Debug, Clone)]
pub struct Settings {
    /// Longest life of a channel; also its life when `endAt` is not given.
    pub max_lifetime: Duration,
    /// The `sender` IRI announced for push channels.
    pub sender: String,
    /// Consecutive delivery failures after which a push channel is closed.
    pub max_failures: u32,
}

impl Settings {
    pub fn new(sender: impl Into<String>) -> Self {
        Self {
            max_lifetime: Duration::from_secs(24 * 3600),
            sender: sender.into(),
            max_failures: 5,
        }
    }
}

/// A notification channel (§ Notification Channel data model).
#[derive(Debug)]
pub struct Channel {
    /// The channel IRI.
    pub id: String,
    /// Unguessable part of the channel's URLs.
    pub token: String,
    pub channel_type: ChannelType,
    pub topics: Vec<String>,
    pub subscriber: Subscriber,
    pub send_to: Option<String>,
    pub start_at: Option<SystemTime>,
    pub end_at: SystemTime,
    pub rate: Option<Duration>,
    pub state: Option<String>,
    closed: watch::Sender<bool>,
}

impl Channel {
    /// The subscription response content. `receive_from` is the URL a
    /// receive channel is read from.
    pub fn to_json(&self, receive_from: Option<&str>, sender: Option<&str>) -> Value {
        let topic = match self.topics.as_slice() {
            [one] => json!(one),
            many => json!(many),
        };
        let mut v = json!({
            "@context": [CONTEXT],
            "id": self.id,
            "type": self.channel_type.name(),
            "topic": topic,
            "endAt": timestamp(self.end_at),
        });
        if let Some(r) = receive_from {
            v["receiveFrom"] = json!(r);
        }
        if let Some(s) = &self.send_to {
            v["sendTo"] = json!(s);
        }
        if let Some(s) = sender {
            v["sender"] = json!(s);
        }
        if let Some(t) = self.start_at {
            v["startAt"] = json!(timestamp(t));
        }
        if let Some(r) = self.rate {
            v["rate"] = json!(format!("PT{}S", r.as_secs_f64()));
        }
        if let Some(s) = &self.state {
            v["state"] = json!(s);
        }
        v
    }

    fn expired(&self) -> bool {
        SystemTime::now() >= self.end_at || *self.closed.borrow()
    }
}

/// Why a subscription was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SubscribeError {
    /// The subscriber may not read this topic.
    #[error("no read access to {0}")]
    Forbidden(String),
    #[error("{0} is not an allowed sendTo URL")]
    BadSendTo(String),
}

/// Why a channel could not be removed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RemoveError {
    #[error("no such channel")]
    NotFound,
    #[error("only the subscriber can remove a channel")]
    Forbidden,
}

/// The notification hub of one server.
pub struct Notifications {
    events: broadcast::Sender<Arc<Event>>,
    channels: Mutex<HashMap<String, Arc<Channel>>>,
    topics: Arc<dyn Topics>,
    deliver: Arc<dyn Deliver>,
    settings: Settings,
}

impl std::fmt::Debug for Notifications {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifications")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl Notifications {
    pub fn new(
        topics: Arc<dyn Topics>,
        deliver: Arc<dyn Deliver>,
        settings: Settings,
    ) -> Arc<Self> {
        let (events, _) = broadcast::channel(1024);
        Arc::new(Self {
            events,
            channels: Mutex::default(),
            topics,
            deliver,
            settings,
        })
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Whether `who` may read `topic` now.
    pub async fn can_read(&self, topic: &str, who: &Subscriber) -> bool {
        self.topics.can_read(topic, who).await
    }

    /// Publishes changes. Call only once the response that made them is
    /// final (Solid-PREP §4: never before the change).
    pub fn publish(&self, events: impl IntoIterator<Item = Event>) {
        for event in events {
            // No receivers is fine.
            let _ = self.events.send(Arc::new(event));
        }
    }

    /// Every event from now on (for Solid-PREP responses).
    pub fn listen(&self) -> broadcast::Receiver<Arc<Event>> {
        self.events.subscribe()
    }

    /// Creates a channel for a validated request. `id_base` is the prefix
    /// of channel IRIs (the token is appended). `send_to_allowed` vets a
    /// push channel's `sendTo`.
    pub async fn subscribe(
        self: &Arc<Self>,
        request: SubscriptionRequest,
        subscriber: Subscriber,
        id_base: &str,
        send_to_allowed: impl Fn(&str) -> bool,
    ) -> Result<Arc<Channel>, SubscribeError> {
        for topic in &request.topics {
            if !self.topics.can_read(topic, &subscriber).await {
                return Err(SubscribeError::Forbidden(topic.clone()));
            }
        }
        if let Some(url) = &request.send_to {
            if !send_to_allowed(url) {
                return Err(SubscribeError::BadSendTo(url.clone()));
            }
        }
        let latest = SystemTime::now() + self.settings.max_lifetime;
        let end_at = request.end_at.map_or(latest, |t| t.min(latest));
        let token = uuid::Uuid::new_v4().simple().to_string();
        let channel = Arc::new(Channel {
            id: format!("{id_base}{token}"),
            token: token.clone(),
            channel_type: request.channel_type,
            topics: request.topics,
            subscriber,
            send_to: request.send_to,
            start_at: request.start_at,
            end_at,
            rate: request.rate,
            state: request.state,
            closed: watch::channel(false).0,
        });
        {
            let mut channels = self.channels.lock().expect("poisoned");
            channels.retain(|_, c| !c.expired());
            channels.insert(token, channel.clone());
        }
        if channel.channel_type.pushes() {
            self.spawn_delivery(channel.clone());
        }
        Ok(channel)
    }

    /// A live channel by token.
    pub fn channel(&self, token: &str) -> Option<Arc<Channel>> {
        let channels = self.channels.lock().expect("poisoned");
        channels.get(token).filter(|c| !c.expired()).cloned()
    }

    /// Removes a channel. A channel an agent made only that agent may
    /// remove; an anonymous one, whoever holds its URL (the unguessable
    /// token is the capability).
    pub fn remove(&self, token: &str, who: &Subscriber) -> Result<(), RemoveError> {
        let mut channels = self.channels.lock().expect("poisoned");
        let channel = channels.get(token).ok_or(RemoveError::NotFound)?;
        if channel.subscriber.webid.is_some() && channel.subscriber.webid != who.webid {
            return Err(RemoveError::Forbidden);
        }
        if let Some(c) = channels.remove(token) {
            c.closed.send_replace(true);
        }
        Ok(())
    }

    fn close(&self, token: &str) {
        if let Some(c) = self.channels.lock().expect("poisoned").remove(token) {
            c.closed.send_replace(true);
        }
    }

    fn spawn_delivery(self: &Arc<Self>, channel: Arc<Channel>) {
        let hub = self.clone();
        tokio::spawn(async move {
            use futures_util::StreamExt;
            let url = channel.send_to.clone().unwrap_or_default();
            let mut failures = 0;
            let mut stream = std::pin::pin!(hub.stream(channel.clone()));
            while let Some(message) = stream.next().await {
                match hub.deliver.post(&url, message.to_string()).await {
                    Ok(()) => failures = 0,
                    Err(e) => {
                        failures += 1;
                        tracing::warn!(channel = %channel.id, error = %e, "notification delivery failed");
                        if failures >= hub.settings.max_failures {
                            break;
                        }
                    }
                }
            }
            hub.close(&channel.token);
        });
    }

    /// The notification messages of a channel, until it ends. Messages
    /// honour `startAt`, `rate` (the latest change in a window is sent when
    /// it closes) and `state` (a differing state is reported at once).
    pub fn stream(
        self: &Arc<Self>,
        channel: Arc<Channel>,
    ) -> impl Stream<Item = Value> + Send + 'static {
        let state = StreamState {
            rx: self.events.subscribe(),
            closed: channel.closed.subscribe(),
            hub: self.clone(),
            channel,
            started: false,
            ready: VecDeque::new(),
            pending: None,
            last_sent: None,
        };
        futures_util::stream::unfold(state, |mut s| async move {
            let message = s.next().await?;
            Some((message, s))
        })
    }
}

struct StreamState {
    hub: Arc<Notifications>,
    channel: Arc<Channel>,
    rx: broadcast::Receiver<Arc<Event>>,
    closed: watch::Receiver<bool>,
    started: bool,
    ready: VecDeque<Value>,
    pending: Option<Arc<Event>>,
    last_sent: Option<Instant>,
}

impl StreamState {
    async fn next(&mut self) -> Option<Value> {
        if !self.started {
            self.started = true;
            self.initial_state().await;
        }
        if let Some(v) = self.ready.pop_front() {
            return Some(v);
        }
        loop {
            if self.channel.expired() {
                return None;
            }
            let until_end = self
                .channel
                .end_at
                .duration_since(SystemTime::now())
                .unwrap_or_default();
            let flush_at = match (&self.pending, self.last_sent, self.channel.rate) {
                (Some(_), Some(last), Some(rate)) => Some(last + rate),
                _ => None,
            };
            tokio::select! {
                biased;
                _ = self.closed.changed() => return None,
                () = tokio::time::sleep(until_end) => return None,
                () = sleep_until(flush_at), if flush_at.is_some() => {
                    if let Some(event) = self.pending.take() {
                        if let Some(v) = self.admit(&event).await {
                            return Some(v);
                        }
                    }
                }
                received = self.rx.recv() => match received {
                    Ok(event) => {
                        if !self.relevant(&event) {
                            continue;
                        }
                        if let (Some(rate), Some(last)) = (self.channel.rate, self.last_sent) {
                            if last.elapsed() < rate {
                                self.pending = Some(event);
                                continue;
                            }
                        }
                        if let Some(v) = self.admit(&event).await {
                            return Some(v);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(channel = %self.channel.id, missed = n, "notification channel lagged");
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                },
            }
        }
    }

    fn relevant(&self, event: &Event) -> bool {
        self.channel.topics.iter().any(|t| t == event.topic())
            && self.channel.start_at.is_none_or(|t| event.published >= t)
    }

    /// The message for `event` if the subscriber may still read its topic.
    async fn admit(&mut self, event: &Event) -> Option<Value> {
        let allowed = self
            .hub
            .topics
            .can_read(event.topic(), &self.channel.subscriber)
            .await;
        allowed.then(|| {
            self.last_sent = Some(Instant::now());
            event.to_json()
        })
    }

    /// The `state` feature: report topics whose state differs from the one
    /// the subscriber knows.
    async fn initial_state(&mut self) {
        let Some(known) = self.channel.state.clone() else {
            return;
        };
        for topic in self.channel.topics.clone() {
            let current = self.hub.topics.state(&topic).await;
            if current.as_deref() == Some(known.as_str()) {
                continue;
            }
            let event = Event {
                activity: if current.is_some() {
                    Activity::Update
                } else {
                    Activity::Delete
                },
                object: topic,
                target: None,
                state: current,
                method: "GET".into(),
                published: SystemTime::now(),
            };
            if let Some(v) = self.admit(&event).await {
                self.ready.push_back(v);
            }
        }
    }
}

async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests;

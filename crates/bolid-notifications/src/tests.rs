use std::collections::HashSet;
use std::sync::Mutex;

use futures_util::StreamExt;

use super::*;

const BASE: &str = "https://pod.example/";
const DOC: &str = "https://pod.example/doc";

#[derive(Default)]
struct FakeTopics {
    /// Topics nobody may read.
    hidden: Mutex<HashSet<String>>,
    state: Mutex<HashMap<String, String>>,
}

impl Topics for FakeTopics {
    fn can_read<'a>(&'a self, topic: &'a str, _who: &'a Subscriber) -> BoxFuture<'a, bool> {
        let hidden = self.hidden.lock().unwrap().contains(topic);
        Box::pin(async move { !hidden })
    }
    fn state<'a>(&'a self, topic: &'a str) -> BoxFuture<'a, Option<String>> {
        let s = self.state.lock().unwrap().get(topic).cloned();
        Box::pin(async move { s })
    }
}

#[derive(Default)]
struct FakeDeliver {
    sent: Mutex<Vec<(String, String)>>,
    fail: bool,
}

impl Deliver for FakeDeliver {
    fn post<'a>(&'a self, url: &'a str, message: String) -> BoxFuture<'a, Result<(), String>> {
        self.sent.lock().unwrap().push((url.to_owned(), message));
        let fail = self.fail;
        Box::pin(async move { if fail { Err("refused".into()) } else { Ok(()) } })
    }
}

fn hub(topics: Arc<FakeTopics>, deliver: Arc<FakeDeliver>) -> Arc<Notifications> {
    Notifications::new(
        topics,
        deliver,
        Settings::new("https://pod.example/#sender"),
    )
}

fn request(t: ChannelType, extra: Value) -> SubscriptionRequest {
    let mut body = json!({"@context": CONTEXT, "type": t.name(), "topic": DOC});
    if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
        b.extend(e.clone());
    }
    SubscriptionRequest::parse(body.to_string().as_bytes(), t, BASE).unwrap()
}

fn alice() -> Subscriber {
    Subscriber {
        webid: Some("https://alice.example/#me".into()),
        ..Subscriber::default()
    }
}

fn update(object: &str) -> Event {
    Event {
        activity: Activity::Update,
        object: object.into(),
        target: None,
        state: Some("\"2\"".into()),
        method: "PUT".into(),
        published: SystemTime::now(),
    }
}

async fn subscribe(hub: &Arc<Notifications>, r: SubscriptionRequest) -> Arc<Channel> {
    hub.subscribe(
        r,
        alice(),
        "https://pod.example/.notifications/channels/",
        |_| true,
    )
    .await
    .unwrap()
}

/// Polls the stream once, publishing `events` after it starts waiting.
async fn next_after(
    hub: &Arc<Notifications>,
    stream: &mut (impl Stream<Item = Value> + Unpin),
    events: Vec<Event>,
) -> Option<Value> {
    let hub = hub.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        hub.publish(events);
    });
    tokio::time::timeout(Duration::from_secs(60), stream.next())
        .await
        .ok()
        .flatten()
}

#[tokio::test]
async fn receive_channels_stream_matching_events() {
    let hub = hub(Arc::default(), Arc::default());
    let channel = subscribe(&hub, request(ChannelType::WebSocket, json!({}))).await;
    assert!(channel.id.ends_with(&channel.token));
    let description = channel.to_json(Some("wss://pod.example/x"), None);
    assert_eq!(description["type"], "WebSocketChannel2023");
    assert_eq!(description["topic"], DOC);
    assert_eq!(description["receiveFrom"], "wss://pod.example/x");

    let mut stream = Box::pin(hub.stream(hub.channel(&channel.token).unwrap()));
    let m = next_after(
        &hub,
        &mut stream,
        vec![update("https://pod.example/other"), update(DOC)],
    )
    .await
    .unwrap();
    assert_eq!(m["object"], DOC);
    assert_eq!(m["state"], "\"2\"");
}

#[tokio::test]
async fn subscribing_needs_read_on_every_topic() {
    let topics = Arc::new(FakeTopics::default());
    topics.hidden.lock().unwrap().insert(DOC.into());
    let hub = hub(topics, Arc::default());
    let err = hub
        .subscribe(
            request(ChannelType::EventSource, json!({})),
            alice(),
            "x",
            |_| true,
        )
        .await
        .unwrap_err();
    assert_eq!(err, SubscribeError::Forbidden(DOC.into()));
}

#[tokio::test]
async fn losing_read_access_silences_the_channel() {
    let topics = Arc::new(FakeTopics::default());
    let hub = hub(topics.clone(), Arc::default());
    let channel = subscribe(&hub, request(ChannelType::StreamingHttp, json!({}))).await;
    let mut stream = Box::pin(hub.stream(channel));
    topics.hidden.lock().unwrap().insert(DOC.into());
    let hub2 = hub.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        hub2.publish([update(DOC)]);
    });
    let got = tokio::time::timeout(Duration::from_millis(200), stream.next()).await;
    assert!(got.is_err(), "no message once Read is gone");
}

#[tokio::test]
async fn state_feature_reports_a_stale_state_at_once() {
    let topics = Arc::new(FakeTopics::default());
    topics
        .state
        .lock()
        .unwrap()
        .insert(DOC.into(), "\"new\"".into());
    let hub = hub(topics, Arc::default());
    let stale = subscribe(
        &hub,
        request(ChannelType::WebSocket, json!({"state": "\"old\""})),
    )
    .await;
    let m = Box::pin(hub.stream(stale)).next().await.unwrap();
    assert_eq!(m["type"], "Update");
    assert_eq!(m["state"], "\"new\"");

    let gone = subscribe(
        &hub,
        request(
            ChannelType::WebSocket,
            json!({"state": "x", "topic": "https://pod.example/gone"}),
        ),
    )
    .await;
    let m = Box::pin(hub.stream(gone)).next().await.unwrap();
    assert_eq!(m["type"], "Delete");

    let current = subscribe(
        &hub,
        request(ChannelType::WebSocket, json!({"state": "\"new\""})),
    )
    .await;
    let mut stream = Box::pin(hub.stream(current));
    let m = next_after(&hub, &mut stream, vec![update(DOC)])
        .await
        .unwrap();
    assert_eq!(m["state"], "\"2\"", "up to date: only real changes");
}

#[tokio::test(start_paused = true)]
async fn rate_keeps_the_latest_change_of_a_window() {
    let hub = hub(Arc::default(), Arc::default());
    let channel = subscribe(
        &hub,
        request(ChannelType::WebSocket, json!({"rate": "PT10S"})),
    )
    .await;
    assert_eq!(channel.to_json(None, None)["rate"], "PT10S");
    let mut stream = Box::pin(hub.stream(channel));
    let first = next_after(&hub, &mut stream, vec![update(DOC)])
        .await
        .unwrap();
    assert_eq!(first["type"], "Update");
    let mut later = update(DOC);
    later.state = Some("\"3\"".into());
    let mut latest = update(DOC);
    latest.state = Some("\"4\"".into());
    let start = Instant::now();
    let second = next_after(&hub, &mut stream, vec![later, latest])
        .await
        .unwrap();
    assert_eq!(second["state"], "\"4\"");
    assert!(start.elapsed() >= Duration::from_secs(9));
}

#[tokio::test]
async fn start_at_and_end_at() {
    let hub = hub(Arc::default(), Arc::default());
    let future = request(
        ChannelType::WebSocket,
        json!({"startAt": "2999-01-01T00:00:00Z"}),
    );
    let channel = subscribe(&hub, future).await;
    assert!(channel.to_json(None, None)["startAt"].is_string());
    let mut stream = Box::pin(hub.stream(channel));
    let hub2 = hub.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        hub2.publish([update(DOC)]);
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(200), stream.next())
            .await
            .is_err()
    );

    let ended = request(
        ChannelType::WebSocket,
        json!({"endAt": "2000-01-01T00:00:00Z"}),
    );
    let channel = subscribe(&hub, ended).await;
    assert!(hub.channel(&channel.token).is_none(), "already over");
    assert!(Box::pin(hub.stream(channel)).next().await.is_none());

    // endAt is capped by the server's maximum lifetime.
    let far = subscribe(
        &hub,
        request(
            ChannelType::WebSocket,
            json!({"endAt": "2999-01-01T00:00:00Z"}),
        ),
    )
    .await;
    assert!(far.end_at <= SystemTime::now() + hub.settings().max_lifetime);
}

#[tokio::test]
async fn only_the_subscriber_removes_a_channel_and_streams_end() {
    let hub = hub(Arc::default(), Arc::default());
    let channel = subscribe(&hub, request(ChannelType::EventSource, json!({}))).await;
    let mut stream = Box::pin(hub.stream(channel.clone()));
    assert_eq!(
        hub.remove(&channel.token, &Subscriber::default()),
        Err(RemoveError::Forbidden)
    );
    assert_eq!(hub.remove("nope", &alice()), Err(RemoveError::NotFound));
    hub.remove(&channel.token, &alice()).unwrap();
    assert!(hub.channel(&channel.token).is_none());
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn push_channels_post_to_send_to() {
    let deliver = Arc::new(FakeDeliver::default());
    let hub = hub(Arc::default(), deliver.clone());
    let r = request(
        ChannelType::Webhook,
        json!({"sendTo": "https://hook.example/in"}),
    );
    let refused = hub
        .subscribe(r.clone(), alice(), "x", |url| url.starts_with("https://ok"))
        .await;
    assert_eq!(
        refused.unwrap_err(),
        SubscribeError::BadSendTo("https://hook.example/in".into())
    );
    let channel = subscribe(&hub, r).await;
    let description = channel.to_json(None, Some(&hub.settings().sender));
    assert_eq!(description["sendTo"], "https://hook.example/in");
    assert_eq!(description["sender"], "https://pod.example/#sender");
    tokio::time::sleep(Duration::from_millis(20)).await;
    hub.publish([update(DOC)]);
    for _ in 0..100 {
        if !deliver.sent.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let sent = deliver.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, "https://hook.example/in");
    assert!(sent[0].1.contains("\"Update\""));
}

#[tokio::test]
async fn failing_push_channels_are_closed() {
    let deliver = Arc::new(FakeDeliver {
        fail: true,
        ..FakeDeliver::default()
    });
    let mut settings = Settings::new("s");
    settings.max_failures = 2;
    let hub = Notifications::new(Arc::new(FakeTopics::default()), deliver, settings);
    let r = request(
        ChannelType::Ldn,
        json!({"sendTo": "https://inbox.example/"}),
    );
    let channel = subscribe(&hub, r).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    for _ in 0..2 {
        hub.publish([update(DOC)]);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for _ in 0..100 {
        if hub.channel(&channel.token).is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the channel stayed open");
}

#[tokio::test]
async fn multiple_topics_and_listen() {
    let hub = hub(Arc::default(), Arc::default());
    let mut rx = hub.listen();
    let channel = subscribe(
        &hub,
        request(
            ChannelType::WebSocket,
            json!({"topic": [DOC, "https://pod.example/c/"]}),
        ),
    )
    .await;
    assert!(channel.to_json(None, None)["topic"].is_array());
    let add = Event {
        activity: Activity::Add,
        object: "https://pod.example/c/x".into(),
        target: Some("https://pod.example/c/".into()),
        state: None,
        method: "POST".into(),
        published: SystemTime::now(),
    };
    let mut stream = Box::pin(hub.stream(channel));
    let m = next_after(&hub, &mut stream, vec![add]).await.unwrap();
    assert_eq!(m["type"], "Add");
    assert_eq!(rx.recv().await.unwrap().activity, Activity::Add);
    assert!(format!("{hub:?}").contains("Notifications"));
}

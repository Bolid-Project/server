//! The owner's WebID profile and Type Indexes, written on first start when
//! the owner's WebID is on the pod (WebID Profile, Type Indexes).

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use bolid_auth::testing::TestIdp;
use bolid_ldp::ResourcePath;
use bolid_server::{Config, app_with_fetch, open_store};
use bolid_storage::FsStore;
use http_body_util::BodyExt;
use tower::ServiceExt;

const BASE: &str = "http://localhost:3000/";
const OWNER: &str = "http://localhost:3000/profile/card#me";
const BOB: &str = "https://bob.example/profile/card#me";
const IDP: &str = "https://idp.example/";

struct Pod {
    _dir: tempfile::TempDir,
    config: Config,
    store: std::sync::Arc<FsStore>,
}

impl Pod {
    async fn new(config: Config) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config;
        config.storage.root = dir.path().to_owned();
        let store = open_store(&config).await.unwrap();
        Self {
            _dir: dir,
            config,
            store,
        }
    }

    async fn bootstrap(&self) -> anyhow::Result<()> {
        bolid_server::bootstrap(&self.config, &self.store).await
    }

    async fn read(&self, path: &str) -> Option<String> {
        let path = ResourcePath::parse(path).unwrap();
        let bytes = self.store.read(&path).await.unwrap()?;
        Some(String::from_utf8(bytes.to_vec()).unwrap())
    }

    fn client(&self) -> Client {
        let idp = TestIdp::new(IDP);
        let fetch = idp.fetch(OWNER);
        fetch.serve(
            "https://bob.example/profile/card",
            "text/turtle",
            &format!("<{BOB}> <http://www.w3.org/ns/solid/terms#oidcIssuer> <{IDP}> ."),
        );
        Client {
            app: app_with_fetch(&self.config, self.store.clone(), std::sync::Arc::new(fetch)),
            idp,
        }
    }
}

struct Client {
    app: Router,
    idp: TestIdp,
}

impl Client {
    async fn req(&self, webid: Option<&str>, method: Method, path: &str, body: &str) -> Response {
        let mut request = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::CONTENT_TYPE, "text/turtle");
        if let Some(webid) = webid {
            let token = self.idp.token(webid);
            let proof = self
                .idp
                .proof(method.as_str(), &format!("{BASE}{}", &path[1..]), &token);
            request = request
                .header(header::AUTHORIZATION, format!("DPoP {token}"))
                .header("dpop", proof);
        }
        let request = request.body(Body::from(body.to_owned())).unwrap();
        self.app.clone().oneshot(request).await.unwrap()
    }

    async fn get(&self, webid: Option<&str>, path: &str) -> StatusCode {
        self.req(webid, Method::GET, path, "").await.status()
    }
}

async fn text(r: Response) -> String {
    String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

fn owned(config: Config) -> Config {
    let mut config = config;
    config.access.owner = Some(OWNER.to_owned());
    config.access.owner_issuer = Some(IDP.to_owned());
    config
}

async fn check_profile_and_indexes(config: Config) {
    let pod = Pod::new(owned(config)).await;
    pod.bootstrap().await.unwrap();
    let client = pod.client();

    // WebID Profile: the profile document is public and names the issuer,
    // the storage, the public Type Index and the preferences file.
    let r = client.req(None, Method::GET, "/profile/card", "").await;
    assert_eq!(r.status(), StatusCode::OK);
    let card = text(r).await;
    for expected in [
        "oidcIssuer",
        IDP,
        "storage",
        "http://localhost:3000/settings/publicTypeIndex.ttl",
        "http://localhost:3000/settings/prefs.ttl",
        "PersonalProfileDocument",
    ] {
        assert!(card.contains(expected), "{expected} missing from {card}");
    }
    assert!(!card.contains("privateTypeIndex"), "{card}");

    // Type Indexes: the public one is listed and readable by anyone, the
    // private one and the preferences file are the owner's only.
    let r = client
        .req(None, Method::GET, "/settings/publicTypeIndex.ttl", "")
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(text(r).await.contains("ListedDocument"));
    for private in [
        "/settings/prefs.ttl",
        "/settings/privateTypeIndex.ttl",
        "/settings/",
    ] {
        assert_eq!(
            client.get(None, private).await,
            StatusCode::UNAUTHORIZED,
            "{private}"
        );
        assert_eq!(
            client.get(Some(BOB), private).await,
            StatusCode::FORBIDDEN,
            "{private}"
        );
        assert_eq!(
            client.get(Some(OWNER), private).await,
            StatusCode::OK,
            "{private}"
        );
    }
    let prefs = pod.read("/settings/prefs.ttl").await.unwrap();
    assert!(
        prefs.contains("privateTypeIndex.ttl") && prefs.contains(OWNER),
        "{prefs}"
    );
    assert!(
        pod.read("/settings/privateTypeIndex.ttl")
            .await
            .unwrap()
            .contains("UnlistedDocument")
    );

    // Only the owner may change the profile.
    assert_eq!(client.get(Some(BOB), "/profile/card").await, StatusCode::OK);
    let edit = format!("{card}\n<#me> <http://xmlns.com/foaf/0.1/name> \"Owner\".");
    let r = client
        .req(Some(BOB), Method::PUT, "/profile/card", &edit)
        .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = client
        .req(Some(OWNER), Method::PUT, "/profile/card", &edit)
        .await;
    assert!(r.status().is_success(), "{}", r.status());
    assert_eq!(
        client.get(Some(OWNER), "/profile/card.acl").await,
        StatusCode::OK
    );
    assert_eq!(
        client.get(Some(BOB), "/profile/card.acl").await,
        StatusCode::FORBIDDEN
    );

    // A later start leaves the documents alone.
    let before = pod.read("/profile/card").await.unwrap();
    pod.bootstrap().await.unwrap();
    assert_eq!(pod.read("/profile/card").await.unwrap(), before);
    assert!(before.contains("\"Owner\""));
}

#[tokio::test]
async fn bootstrap_writes_the_profile_and_type_indexes_under_wac() {
    check_profile_and_indexes(Config::default()).await;
}

#[cfg(feature = "acp")]
#[tokio::test]
async fn bootstrap_writes_the_profile_and_type_indexes_under_acp() {
    let mut config = Config::default();
    config.access.system = bolid_server::config::AccessSystem::Acp;
    check_profile_and_indexes(config).await;
}

#[tokio::test]
async fn bootstrap_keeps_existing_settings() {
    let pod = Pod::new(owned(Config::default())).await;
    let prefs = ResourcePath::parse("/settings/prefs.ttl").unwrap();
    pod.store
        .put_document(&prefs, "text/turtle", "<#mine> <#is> <#here>.".into())
        .await
        .unwrap();
    pod.bootstrap().await.unwrap();
    assert_eq!(
        pod.read("/settings/prefs.ttl").await.unwrap(),
        "<#mine> <#is> <#here>."
    );
    assert!(pod.read("/profile/card").await.is_some());
}

#[tokio::test]
async fn bootstrap_skips_a_webid_hosted_elsewhere() {
    let mut config = owned(Config::default());
    config.access.owner = Some(BOB.to_owned());
    let pod = Pod::new(config).await;
    pod.bootstrap().await.unwrap();
    assert!(pod.read("/.acl").await.is_some());
    assert!(pod.read("/profile/card").await.is_none());
    assert!(pod.read("/settings/prefs.ttl").await.is_none());
}

#[tokio::test]
async fn bootstrap_skips_webids_that_are_not_documents() {
    for webid in [
        "http://localhost:3000/#me",
        "http://localhost:3000/people/#me",
        "http://localhost:3000/card.acl#me",
        "http://localhost:3000/card?x#me",
    ] {
        let mut config = owned(Config::default());
        config.access.owner = Some(webid.to_owned());
        let pod = Pod::new(config).await;
        pod.bootstrap().await.unwrap();
        assert!(pod.read("/settings/prefs.ttl").await.is_none(), "{webid}");
    }
}

#[tokio::test]
async fn bootstrap_needs_the_owner_issuer() {
    let mut config = owned(Config::default());
    config.access.owner_issuer = None;
    let pod = Pod::new(config).await;
    pod.bootstrap().await.unwrap();
    assert!(pod.read("/.acl").await.is_some());
    assert!(pod.read("/profile/card").await.is_none());

    let mut config = owned(Config::default());
    config.access.owner_issuer = Some("not an IRI".to_owned());
    let pod = Pod::new(config).await;
    assert!(pod.bootstrap().await.is_err());
    assert!(pod.read("/profile/card").await.is_none());
}

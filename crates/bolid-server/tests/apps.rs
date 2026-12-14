//! App-level fixtures (`fixtures/apps/`): the flows of the Solid Chat and
//! Solid ERP specs, with their shape trees planted.
#![cfg(feature = "shapetrees")]

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::response::Response;
use bolid_server::{Config, app_with_fetch, open_store};
use http_body_util::BodyExt;
use tower::ServiceExt;

const BASE: &str = "http://localhost:3000/";

const PUBLIC_ROOT_ACL: &str = "@prefix acl: <http://www.w3.org/ns/auth/acl#>.
<#public> a acl:Authorization;
    acl:agentClass <http://xmlns.com/foaf/0.1/Agent>;
    acl:accessTo <./>; acl:default <./>;
    acl:mode acl:Read, acl:Write, acl:Control.
";

const CHAT_TREES: &str = include_str!("../../../fixtures/apps/chat/shapetrees.ttl");
const CHAT_SHEX: &str = include_str!("../../../fixtures/apps/chat/chat.shex");
const ERP_TREES: &str = include_str!("../../../fixtures/apps/erp/shapetrees.ttl");
const ERP_SHEX: &str = include_str!("../../../fixtures/apps/erp/erp.shex");

struct Pod {
    _dir: tempfile::TempDir,
    app: Router,
}

impl Pod {
    /// A public pod with the app fixtures under `/apps/`.
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.storage.root = dir.path().to_owned();
        let store = open_store(&config).await.unwrap();
        store
            .put_document(
                &bolid_ldp::ResourcePath::parse("/.acl").unwrap(),
                "text/turtle",
                PUBLIC_ROOT_ACL.to_owned().into(),
            )
            .await
            .unwrap();
        let fetch = bolid_auth::testing::StubFetch::default();
        let pod = Self {
            app: app_with_fetch(&config, store, std::sync::Arc::new(fetch)),
            _dir: dir,
        };
        for (path, content_type, body) in [
            ("/apps/chat/shapetrees.ttl", "text/turtle", CHAT_TREES),
            ("/apps/chat/chat.shex", "text/shex", CHAT_SHEX),
            ("/apps/erp/shapetrees.ttl", "text/turtle", ERP_TREES),
            ("/apps/erp/erp.shex", "text/shex", ERP_SHEX),
        ] {
            let r = pod.put(path, content_type, body).await;
            assert_eq!(r.status(), StatusCode::CREATED, "{path}");
        }
        pod
    }

    async fn req(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Response {
        let mut builder = Request::builder().method(method).uri(path);
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let request = builder.body(Body::from(body.to_owned())).unwrap();
        self.app.clone().oneshot(request).await.unwrap()
    }

    async fn put(&self, path: &str, content_type: &str, body: &str) -> Response {
        self.req(Method::PUT, path, &[("content-type", content_type)], body)
            .await
    }

    async fn get(&self, path: &str, accept: &str) -> Response {
        self.req(Method::GET, path, &[("accept", accept)], "").await
    }

    async fn patch(&self, path: &str, body: &str) -> Response {
        self.req(Method::PATCH, path, &[("content-type", "text/n3")], body)
            .await
    }

    /// Creates `container` and plants the fixture tree `tree` on it.
    async fn plant(&self, container: &str, tree: &str) {
        assert_eq!(
            self.put(container, "text/turtle", "").await.status(),
            StatusCode::CREATED
        );
        let manager = format!(
            "@prefix st: <https://w3id.org/shapetrees#>.
<> a st:Manager; st:hasAssignment <#app>.
<#app> st:assigns <{BASE}apps/{tree}>; st:manages <{container}>; st:hasRootAssignment <#app>."
        );
        let r = self
            .put(&format!("{container}.shapetree"), "text/turtle", &manager)
            .await;
        assert_eq!(r.status(), StatusCode::CREATED, "{}", text(r).await);
    }
}

async fn text(response: Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

const CHAT_PREFIXES: &str = "@prefix solid: <http://www.w3.org/ns/solid/terms#>.
@prefix meeting: <http://www.w3.org/ns/pim/meeting#>.
@prefix dct: <http://purl.org/dc/terms/>.
@prefix sioc: <http://rdfs.org/sioc/ns#>.
@prefix foaf: <http://xmlns.com/foaf/0.1/>.
@prefix schema: <http://schema.org/>.
@prefix xsd: <http://www.w3.org/2001/XMLSchema#>.
";

fn message(id: &str, content: &str) -> String {
    format!(
        "<../../../index.ttl#this> meeting:message <#{id}>.
<#{id}> dct:created \"2023-02-20T21:36:09Z\"^^xsd:dateTime;
    sioc:content \"{content}\";
    foaf:maker <https://alice.example/profile/card#me>."
    )
}

fn insert(triples: &str) -> String {
    format!("{CHAT_PREFIXES}_:p a solid:InsertDeletePatch; solid:inserts {{ {triples} }}.")
}

// Solid Chat: Chat Channel, Chat Message, and writing messages with PATCH
// into YYYY/MM/DD day files.
#[tokio::test]
async fn chat_channel_flow() {
    let pod = Pod::new().await;
    pod.plant("/chat/", "chat/shapetrees.ttl#chat").await;

    let r = pod
        .put(
            "/chat/index.ttl",
            "text/turtle",
            "@prefix dc: <http://purl.org/dc/elements/1.1/>.
@prefix meeting: <http://www.w3.org/ns/pim/meeting#>.
<#this> a meeting:LongChat; dc:title \"Chat about this example\".",
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED, "{}", text(r).await);
    let r = pod
        .put("/chat/notes.ttl", "text/turtle", "<#a> <#b> <#c>.")
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // The first message of the day creates the day file and its folders.
    let day = "/chat/2023/02/20/chat.ttl";
    let r = pod
        .patch(day, &insert(&message("m1", "Hello world!")))
        .await;
    assert_eq!(r.status(), StatusCode::CREATED, "{}", text(r).await);
    for (path, tree) in [
        ("/chat/2023/.shapetree", "#year"),
        ("/chat/2023/02/.shapetree", "#month"),
        ("/chat/2023/02/20/.shapetree", "#day"),
        ("/chat/2023/02/20/chat.ttl.shapetree", "#dayFile"),
    ] {
        let manager = text(pod.get(path, "text/turtle").await).await;
        assert!(manager.contains(tree), "{path}: {manager}");
    }
    let manager = text(
        pod.get("/chat/2023/02/20/chat.ttl.shapetree", "text/turtle")
            .await,
    )
    .await;
    assert!(
        manager.contains(&format!("{BASE}chat/index.ttl#this")),
        "{manager}"
    );

    // A message needs one creator.
    let anonymous = "<../../../index.ttl#this> meeting:message <#m2>.
<#m2> dct:created \"2023-02-20T21:40:00Z\"^^xsd:dateTime; sioc:content \"Who am I?\".";
    let r = pod.patch(day, &insert(anonymous)).await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // Its creation date is an xsd:dateTime.
    let r = pod
        .patch(
            day,
            &insert(&message("m3", "Hi").replace("^^xsd:dateTime", "")),
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Editing replaces a message; deleting marks it.
    let edit = format!(
        "{} <#m1> dct:isReplacedBy <#m4>.",
        message("m4", "Hello, world!")
    );
    assert_eq!(
        pod.patch(day, &insert(&edit)).await.status(),
        StatusCode::NO_CONTENT
    );
    let delete = "<#m4> schema:dateDeleted \"2023-02-20T22:00:00Z\"^^xsd:dateTime.";
    assert_eq!(
        pod.patch(day, &insert(delete)).await.status(),
        StatusCode::NO_CONTENT
    );
    // Only one replacement.
    let again = "<#m1> dct:isReplacedBy <#m5>.";
    assert_eq!(
        pod.patch(day, &insert(again)).await.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Day folders hold only day files.
    let r = pod
        .put(
            "/chat/2023/02/20/other.ttl",
            "text/turtle",
            &format!("{CHAT_PREFIXES}{}", message("x", "x")),
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Readers get the day in any RDF format.
    let r = pod.get(day, "application/ld+json").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(text(r).await.contains("Hello, world!"));
}

const ENTERPRISE: &str = "@prefix dfc-b: <https://github.com/datafoodconsortium/ontology/releases/latest/download/DFC_BusinessOntology.owl#>.
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#>.
<#this> a dfc-b:Enterprise; rdfs:seeAlso <index-private>.";

// Solid ERP: a Goods/Services Provider folder, its public index, private
// index with its own access rights, and its discovery through a type index.
#[tokio::test]
async fn erp_goods_services_provider_flow() {
    let pod = Pod::new().await;
    pod.plant("/business/", "erp/shapetrees.ttl#gsp").await;

    let r = pod
        .put(
            "/business/index",
            "text/turtle",
            "<#this> a <http://xmlns.com/foaf/0.1/Organization>.",
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = pod.put("/business/index", "text/turtle", ENTERPRISE).await;
    assert_eq!(r.status(), StatusCode::CREATED, "{}", text(r).await);
    let r = pod
        .put(
            "/business/index-private",
            "text/turtle",
            "<#this> <#iban> \"FR76\".",
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let r = pod
        .put("/business/notes", "text/turtle", "<#a> <#b> <#c>.")
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);

    for folder in ["supplied-products", "catalogs", "third-parties", "orders"] {
        let r = pod
            .req(
                Method::POST,
                "/business/",
                &[
                    ("content-type", "text/turtle"),
                    ("slug", folder),
                    (
                        "link",
                        "<http://www.w3.org/ns/ldp#BasicContainer>; rel=\"type\"",
                    ),
                ],
                "",
            )
            .await;
        assert_eq!(r.status(), StatusCode::CREATED, "{folder}");
    }
    let r = pod
        .put(
            "/business/orders/o1.ttl",
            "text/turtle",
            "<#o1> a <#Order>.",
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let r = pod.put("/business/invoices/", "text/turtle", "").await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Private properties stay private once the GSP is public.
    let r = pod
        .put(
            "/business/index-private.acl",
            "text/turtle",
            "@prefix acl: <http://www.w3.org/ns/auth/acl#>.
<#owner> a acl:Authorization; acl:agent <https://alice.example/profile/card#me>;
    acl:accessTo <index-private>; acl:mode acl:Read, acl:Write, acl:Control.",
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(
        pod.get("/business/index-private", "text/turtle")
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        pod.get("/business/index", "text/turtle").await.status(),
        StatusCode::OK
    );

    // Discovery: the GSP is registered for dfc-b:Enterprise.
    let r = pod
        .put(
            "/settings/publicTypeIndex.ttl",
            "text/turtle",
            "@prefix solid: <http://www.w3.org/ns/solid/terms#>.
@prefix dfc-b: <https://github.com/datafoodconsortium/ontology/releases/latest/download/DFC_BusinessOntology.owl#>.
<> a solid:TypeIndex, solid:ListedDocument.
<#gsp> a solid:TypeRegistration; solid:forClass dfc-b:Enterprise;
    solid:instance </business/index#this>.",
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let index = text(
        pod.get("/settings/publicTypeIndex.ttl", "application/n-triples")
            .await,
    )
    .await;
    assert!(
        index.contains(&format!("<{BASE}business/index#this>")),
        "{index}"
    );
}

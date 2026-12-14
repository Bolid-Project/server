//! The Solid DID method over HTTP (feature `did`): DID method operations
//! of <https://solid.github.io/did-method-solid/>.
#![cfg(feature = "did")]

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use bolid_server::{Config, app_with_fetch, open_store};
use http_body_util::BodyExt;
use tower::ServiceExt;

const DID_TYPE: &str = "application/did+ld+json";

const PUBLIC_ROOT_ACL: &str = "@prefix acl: <http://www.w3.org/ns/auth/acl#>.
<#public> a acl:Authorization;
    acl:agentClass <http://xmlns.com/foaf/0.1/Agent>;
    acl:accessTo <./>; acl:default <./>;
    acl:mode acl:Read, acl:Write, acl:Control.
";

struct Pod {
    _dir: tempfile::TempDir,
    app: Router,
}

impl Pod {
    /// A public pod served at `https://pod.example/`, so that its URLs map
    /// to `did:solid:pod.example:...`.
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.storage.root = dir.path().to_owned();
        config.server.base_url = "https://pod.example/".to_owned();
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
        Self {
            app: app_with_fetch(&config, store, std::sync::Arc::new(fetch)),
            _dir: dir,
        }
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

    async fn put(&self, path: &str, body: &str) -> Response {
        self.req(Method::PUT, path, &[("content-type", DID_TYPE)], body)
            .await
    }
}

async fn text(response: Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn did_document(did: &str, key: &str) -> String {
    format!(
        r##"{{
  "@context": ["https://www.w3.org/ns/did/v1", "https://solid.example/context"],
  "id": "{did}",
  "verificationMethod": [{{
    "id": "#{key}", "type": "JsonWebKey2020", "controller": "{did}",
    "publicKeyJwk": {{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}
  }}],
  "authentication": ["#{key}"]
}}"##
    )
}

const DID: &str = "did:solid:pod.example:alice:did";

// Create, Read, Update and Deactivate.
#[tokio::test]
async fn did_method_operations() {
    let pod = Pod::new().await;
    let r = pod.put("/alice/did", &did_document(DID, "key-1")).await;
    assert_eq!(r.status(), StatusCode::CREATED, "{}", text(r).await);

    let r = pod
        .req(Method::GET, "/alice/did", &[("accept", DID_TYPE)], "")
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::CONTENT_TYPE], DID_TYPE);
    assert!(text(r).await.contains("#key-1"));

    let r = pod.put("/alice/did", &did_document(DID, "key-2")).await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let r = pod
        .req(Method::GET, "/alice/did", &[("accept", DID_TYPE)], "")
        .await;
    assert!(text(r).await.contains("#key-2"));

    // Updates replace the whole document.
    let r = pod
        .req(
            Method::PATCH,
            "/alice/did",
            &[("content-type", "text/n3")],
            "@prefix solid: <http://www.w3.org/ns/solid/terms#>. _:p a solid:InsertDeletePatch; solid:inserts { <#a> <#b> <#c> }.",
        )
        .await;
    assert_eq!(r.status(), StatusCode::CONFLICT);

    let r = pod.req(Method::DELETE, "/alice/did", &[], "").await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let r = pod
        .req(Method::GET, "/alice/did", &[("accept", DID_TYPE)], "")
        .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn invalid_did_documents_are_refused() {
    let pod = Pod::new().await;
    // The document must describe the DID of its URL.
    let r = pod
        .put(
            "/alice/did",
            &did_document("did:solid:pod.example:bob:did", "k"),
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text(r).await.contains(DID));
    let r = pod
        .put(
            "/alice/did",
            r#"{"@context": "https://example.org/ctx", "id": "did:solid:pod.example:alice:did"}"#,
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = pod.put("/alice/did", "{").await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        pod.req(Method::GET, "/alice/did", &[], "").await.status(),
        StatusCode::NOT_FOUND
    );

    // POST validates against the URL the server picks.
    let r = pod
        .req(
            Method::POST,
            "/",
            &[("content-type", DID_TYPE), ("slug", "carol")],
            &did_document("did:solid:pod.example:carol", "k"),
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let r = pod
        .req(
            Method::POST,
            "/",
            &[("content-type", DID_TYPE), ("slug", "carol")],
            &did_document("did:solid:pod.example:carol", "k"),
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

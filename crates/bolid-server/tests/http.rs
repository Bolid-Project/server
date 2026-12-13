//! HTTP behaviour, tested in-process. Each test names the Solid Protocol
//! requirement it covers where there is one.

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::Response;
use bolid_rdf::Format;
use bolid_server::{Config, app_with_auth, open_store};
use http_body_util::BodyExt;
use tower::ServiceExt;

const BASE: &str = "http://localhost:3000/";

struct Pod {
    _dir: tempfile::TempDir,
    app: Router,
}

/// Root ACL of the test pods that predate access control: everyone may do
/// everything.
const PUBLIC_ROOT_ACL: &str = "@prefix acl: <http://www.w3.org/ns/auth/acl#>.
<#public> a acl:Authorization;
    acl:agentClass <http://xmlns.com/foaf/0.1/Agent>;
    acl:accessTo <./>; acl:default <./>;
    acl:mode acl:Read, acl:Write, acl:Control.
";

impl Pod {
    /// A pod anyone can read and write.
    async fn new() -> Self {
        Self::open(
            bolid_auth::testing::StubFetch::default(),
            Some(PUBLIC_ROOT_ACL),
        )
        .await
    }

    /// A pod that trusts a fake identity provider (see `bolid_auth::testing`)
    /// and that anyone can read and write.
    async fn with_auth(fetch: bolid_auth::testing::StubFetch) -> Self {
        Self::open(fetch, Some(PUBLIC_ROOT_ACL)).await
    }

    /// A pod that trusts a fake identity provider, with the given root ACL
    /// (Turtle) or none.
    async fn open(fetch: bolid_auth::testing::StubFetch, root_acl: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.storage.root = dir.path().to_owned();
        let store = open_store(&config).await.unwrap();
        if let Some(acl) = root_acl {
            store
                .put_document(
                    &bolid_ldp::ResourcePath::parse("/.acl").unwrap(),
                    "text/turtle",
                    acl.to_owned().into(),
                )
                .await
                .unwrap();
        }
        let auth = bolid_auth::Authenticator::new(
            std::sync::Arc::new(fetch),
            bolid_auth::Settings::default(),
        );
        Self {
            app: app_with_auth(&config, store, std::sync::Arc::new(auth)),
            _dir: dir,
        }
    }

    async fn send(&self, request: Request<Body>) -> Response {
        self.app.clone().oneshot(request).await.unwrap()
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
        self.send(builder.body(Body::from(body.to_owned())).unwrap())
            .await
    }

    async fn put(&self, path: &str, content_type: &str, body: &str) -> Response {
        self.req(Method::PUT, path, &[("content-type", content_type)], body)
            .await
    }

    async fn get(&self, path: &str) -> Response {
        self.req(Method::GET, path, &[], "").await
    }
}

async fn text(response: Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn header_values(headers: &HeaderMap, name: header::HeaderName) -> Vec<String> {
    headers
        .get_all(name)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

fn links(r: &Response) -> Vec<String> {
    header_values(r.headers(), header::LINK)
}

// --- Reading --------------------------------------------------------------

#[tokio::test]
async fn root_is_a_storage_container() {
    // server-storage: the root container is typed pim:Storage.
    let pod = Pod::new().await;
    let r = pod.get("/").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(links(&r).iter().any(|l| l.contains("pim/space#Storage")));
    assert!(
        r.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/turtle")
    );
    let body = text(r).await;
    assert!(body.contains("pim:Storage"), "{body}");
}

#[tokio::test]
async fn get_and_head_return_allow_and_etag() {
    // server-allow-methods / server-method-get / server-method-head
    let pod = Pod::new().await;
    pod.put("/doc.txt", "text/plain", "hello").await;

    let r = pod.get("/doc.txt").await;
    assert_eq!(r.status(), StatusCode::OK);
    let allow = r.headers()[header::ALLOW].to_str().unwrap().to_owned();
    assert!(allow.contains("GET") && allow.contains("HEAD"));
    assert_eq!(r.headers()[header::CONTENT_TYPE], "text/plain");
    assert!(r.headers().contains_key(header::ETAG));
    assert!(r.headers().contains_key(header::LAST_MODIFIED));
    assert_eq!(text(r).await, "hello");

    let r = pod.req(Method::HEAD, "/doc.txt", &[], "").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::CONTENT_LENGTH], "5");
    assert!(text(r).await.is_empty());
}

#[tokio::test]
async fn missing_resource_is_404() {
    let pod = Pod::new().await;
    assert_eq!(pod.get("/nope").await.status(), StatusCode::NOT_FOUND);
    assert_eq!(pod.get("/nope/").await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn resources_link_to_their_acl() {
    // server-link-acl (WAC): every resource advertises its ACL resource.
    let pod = Pod::new().await;
    pod.put("/a/doc.txt", "text/plain", "x").await;
    assert!(links(&pod.get("/a/").await).contains(&format!("<{BASE}a/.acl>; rel=\"acl\"")));
    assert!(
        links(&pod.get("/a/doc.txt").await)
            .contains(&format!("<{BASE}a/doc.txt.acl>; rel=\"acl\""))
    );
}

#[tokio::test]
async fn if_none_match_on_get_returns_304() {
    let pod = Pod::new().await;
    let etag = pod.put("/doc.txt", "text/plain", "x").await.headers()[header::ETAG].clone();
    let r = pod
        .req(
            Method::GET,
            "/doc.txt",
            &[("if-none-match", etag.to_str().unwrap())],
            "",
        )
        .await;
    assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
}

// --- Writing --------------------------------------------------------------

#[tokio::test]
async fn put_creates_then_replaces() {
    // server-put-create / server-uri-assignment
    let pod = Pod::new().await;
    let r = pod
        .put("/put-dahut", "text/turtle", "<> a <#Dahut> .")
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let r = pod
        .put("/put-dahut", "text/turtle", "<> a <#Other> .")
        .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(text(pod.get("/put-dahut").await).await, "<> a <#Other> .");
}

#[tokio::test]
async fn put_creates_intermediate_containers() {
    // server-put-patch-intermediate-containers
    let pod = Pod::new().await;
    assert_eq!(
        pod.put("/a/b/c.txt", "text/plain", "x").await.status(),
        StatusCode::CREATED
    );
    let root = text(pod.get("/").await).await;
    assert!(root.contains(&format!("<{BASE}a/>")), "{root}");
    let a = text(pod.get("/a/").await).await;
    assert!(a.contains(&format!("ldp:contains <{BASE}a/b/>")), "{a}");
    let b = text(pod.get("/a/b/").await).await;
    assert!(b.contains(&format!("<{BASE}a/b/c.txt>")), "{b}");
}

#[tokio::test]
async fn writes_without_content_type_are_rejected() {
    // server-content-type: requests with a body and no Content-Type → 400.
    let pod = Pod::new().await;
    pod.put("/c/x.ttl", "text/turtle", "").await;
    assert_eq!(
        pod.req(Method::PUT, "/c/y.ttl", &[], "<> a <#S> .")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        pod.req(Method::POST, "/c/", &[], "<> a <#S> .")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        pod.req(Method::PATCH, "/c/x.ttl", &[], "x").await.status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn if_none_match_star_prevents_overwrite() {
    // server-conditional-requests
    let pod = Pod::new().await;
    pod.put("/r.ttl", "text/turtle", "<#a> <#b> <#c> .").await;
    let h = [("content-type", "text/turtle"), ("if-none-match", "*")];
    assert_eq!(
        pod.req(Method::PUT, "/r.ttl", &h, "<#d> <#e> <#f> .")
            .await
            .status(),
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(text(pod.get("/r.ttl").await).await, "<#a> <#b> <#c> .");
    assert_eq!(
        pod.req(Method::PUT, "/fresh.ttl", &h, "<#d> <#e> <#f> .")
            .await
            .status(),
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn if_match_guards_updates() {
    let pod = Pod::new().await;
    let etag = pod.put("/r.txt", "text/plain", "1").await.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_owned();
    let stale = [("content-type", "text/plain"), ("if-match", "\"stale\"")];
    assert_eq!(
        pod.req(Method::PUT, "/r.txt", &stale, "2").await.status(),
        StatusCode::PRECONDITION_FAILED
    );
    let fresh = [("content-type", "text/plain"), ("if-match", etag.as_str())];
    assert_eq!(
        pod.req(Method::PUT, "/r.txt", &fresh, "2").await.status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn slash_semantics_prevent_twins() {
    // server-slash-semantics-exclude
    let pod = Pod::new().await;
    let container = [("content-type", "text/turtle")];
    assert_eq!(
        pod.req(Method::PUT, "/foo/", &container, "").await.status(),
        StatusCode::CREATED
    );
    assert_eq!(pod.get("/foo").await.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        pod.put("/foo", "text/plain", "x").await.status(),
        StatusCode::CONFLICT
    );

    assert_eq!(
        pod.put("/bar", "text/plain", "x").await.status(),
        StatusCode::CREATED
    );
    assert_eq!(pod.get("/bar/").await.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        pod.req(Method::PUT, "/bar/", &container, "").await.status(),
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn documents_cannot_contain_resources() {
    let pod = Pod::new().await;
    pod.put("/dahut", "text/turtle", "<> a <#Dahut> .").await;
    assert_eq!(
        pod.put("/dahut/bar.txt", "text/plain", "x").await.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        pod.put("/dahut/foo/bar.txt", "text/plain", "x")
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let r = pod
        .req(
            Method::POST,
            "/dahut/foo/",
            &[("content-type", "text/turtle")],
            "",
        )
        .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn post_creates_members() {
    // server-post-uri-assignment / server-slug-uri-assignment
    let pod = Pod::new().await;
    pod.req(Method::PUT, "/c/", &[("content-type", "text/turtle")], "")
        .await;

    let r = pod
        .req(
            Method::POST,
            "/c/",
            &[("content-type", "text/turtle"), ("slug", "foobar")],
            "<> a <#S> .",
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(r.headers()[header::LOCATION], format!("{BASE}c/foobar"));

    // Same slug again gets a different name.
    let r = pod
        .req(
            Method::POST,
            "/c/",
            &[("content-type", "text/turtle"), ("slug", "foobar")],
            "<> a <#T> .",
        )
        .await;
    let location = r.headers()[header::LOCATION].to_str().unwrap().to_owned();
    assert_ne!(location, format!("{BASE}c/foobar"));
    assert!(location.starts_with(&format!("{BASE}c/foobar-")));

    // Without a slug the server picks a name.
    let r = pod
        .req(Method::POST, "/c/", &[("content-type", "text/plain")], "x")
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn post_with_container_link_creates_container() {
    let pod = Pod::new().await;
    let h = [
        ("content-type", "text/turtle"),
        (
            "link",
            "<http://www.w3.org/ns/ldp#BasicContainer>; rel=\"type\"",
        ),
        ("slug", "sub"),
    ];
    let r = pod.req(Method::POST, "/", &h, "").await;
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(r.headers()[header::LOCATION], format!("{BASE}sub/"));
    assert_eq!(pod.get("/sub/").await.status(), StatusCode::OK);
}

#[tokio::test]
async fn post_to_missing_or_document_target_fails() {
    // server-post-target-not-found
    let pod = Pod::new().await;
    let h = [("content-type", "text/turtle")];
    assert_eq!(
        pod.req(Method::POST, "/missing/", &h, "x").await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        pod.req(Method::POST, "/missing.ttl", &h, "x")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    pod.put("/doc.ttl", "text/turtle", "").await;
    assert_eq!(
        pod.req(Method::POST, "/doc.ttl", &h, "x").await.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
}

// --- Deleting -------------------------------------------------------------

#[tokio::test]
async fn delete_removes_containment() {
    // server-delete-remove-containment
    let pod = Pod::new().await;
    pod.put("/c/x.txt", "text/plain", "x").await;
    assert_eq!(
        pod.req(Method::DELETE, "/c/x.txt", &[], "").await.status(),
        StatusCode::NO_CONTENT
    );
    assert!(!text(pod.get("/c/").await).await.contains("x.txt"));
    assert_eq!(pod.get("/c/x.txt").await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn non_empty_container_cannot_be_deleted() {
    // server-delete-protect-nonempty-container
    let pod = Pod::new().await;
    pod.put("/c/x.txt", "text/plain", "x").await;
    assert_eq!(
        pod.req(Method::DELETE, "/c/", &[], "").await.status(),
        StatusCode::CONFLICT
    );
    pod.req(Method::DELETE, "/c/x.txt", &[], "").await;
    assert_eq!(
        pod.req(Method::DELETE, "/c/", &[], "").await.status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn root_cannot_be_deleted() {
    // server-delete-protect-root-container
    let pod = Pod::new().await;
    assert_eq!(
        pod.req(Method::DELETE, "/", &[], "").await.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
}

// --- Other methods and errors -----------------------------------------------

#[tokio::test]
async fn options_describes_the_resource() {
    let pod = Pod::new().await;
    let r = pod.req(Method::OPTIONS, "/", &[], "").await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert!(
        r.headers()[header::ALLOW]
            .to_str()
            .unwrap()
            .contains("POST")
    );
    assert_eq!(r.headers()["accept-post"], "*/*");
}

#[tokio::test]
async fn unsupported_method_is_405() {
    // server-method-not-allowed
    let pod = Pod::new().await;
    let r = pod.req(Method::TRACE, "/", &[], "").await;
    assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(r.headers().contains_key(header::ALLOW));
}

#[tokio::test]
async fn traversal_is_rejected() {
    let pod = Pod::new().await;
    assert_eq!(
        pod.get("/a/%2e%2e/b").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(pod.get("/a//b").await.status(), StatusCode::BAD_REQUEST);
}

// --- CORS -----------------------------------------------------------------

#[tokio::test]
async fn cors_preflight_mirrors_origin_and_headers() {
    // server-cors-preflight
    let pod = Pod::new().await;
    let r = pod
        .req(
            Method::OPTIONS,
            "/",
            &[
                ("origin", "https://app.example"),
                ("access-control-request-method", "PUT"),
                ("access-control-request-headers", "X-CUSTOM, Content-Type"),
            ],
            "",
        )
        .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let h = r.headers();
    assert_eq!(
        h[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        "https://app.example"
    );
    assert!(
        h[header::ACCESS_CONTROL_ALLOW_METHODS]
            .to_str()
            .unwrap()
            .contains("PUT")
    );
    assert_eq!(
        h[header::ACCESS_CONTROL_ALLOW_HEADERS],
        "X-CUSTOM, Content-Type"
    );
    assert_ne!(h[header::ACCESS_CONTROL_EXPOSE_HEADERS], "*");
}

#[tokio::test]
async fn cors_simple_request_exposes_headers_and_varies() {
    // server-cors / server-cors-access-control-headers
    let pod = Pod::new().await;
    let r = pod
        .req(Method::GET, "/", &[("origin", "https://app.example")], "")
        .await;
    let h = r.headers();
    assert_eq!(
        h[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        "https://app.example"
    );
    let expose = h[header::ACCESS_CONTROL_EXPOSE_HEADERS].to_str().unwrap();
    assert!(expose.contains("Link") && expose.contains("ETag") && expose != "*");
    // One Vary line naming both, for clients that read only the first.
    assert_eq!(
        header_values(h, header::VARY),
        vec!["Accept, Origin".to_owned()]
    );
}

#[tokio::test]
async fn cors_preflight_still_describes_the_resource() {
    let pod = Pod::new().await;
    let r = pod
        .req(
            Method::OPTIONS,
            "/",
            &[
                ("origin", "https://app.example"),
                ("access-control-request-method", "POST"),
            ],
            "",
        )
        .await;
    assert!(r.headers().contains_key(header::ALLOW));
    assert_eq!(r.headers()["accept-post"], "*/*");
    assert!(!links(&r).is_empty());
}

#[tokio::test]
async fn error_responses_carry_resource_headers() {
    let pod = Pod::new().await;
    for r in [
        pod.get("/missing.txt").await,
        pod.req(Method::DELETE, "/missing.txt", &[], "").await,
    ] {
        assert!(r.headers().contains_key(header::ALLOW), "{:?}", r.status());
        assert!(links(&r).iter().any(|l| l.contains("rel=\"acl\"")));
    }
}

#[tokio::test]
async fn head_reports_document_length_without_body() {
    let pod = Pod::new().await;
    pod.put("/big.txt", "text/plain", &"x".repeat(1000)).await;
    let r = pod.req(Method::HEAD, "/big.txt", &[], "").await;
    assert_eq!(r.headers()[header::CONTENT_LENGTH], "1000");
    assert!(text(r).await.is_empty());
}

#[tokio::test]
async fn concurrent_posts_with_same_slug_get_distinct_names() {
    let pod = Pod::new().await;
    pod.req(Method::PUT, "/c/", &[("content-type", "text/turtle")], "")
        .await;
    let posts = (0..8).map(|i| {
        let app = pod.app.clone();
        tokio::spawn(async move {
            let req = Request::post("/c/")
                .header("content-type", "text/plain")
                .header("slug", "same")
                .body(Body::from(format!("body {i}")))
                .unwrap();
            app.oneshot(req).await.unwrap().headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .to_owned()
        })
    });
    let mut locations = Vec::new();
    for p in posts {
        locations.push(p.await.unwrap());
    }
    locations.sort();
    locations.dedup();
    assert_eq!(locations.len(), 8, "{locations:?}");
}

#[tokio::test]
async fn overlong_names_are_414_and_write_nothing() {
    let pod = Pod::new().await;
    let path = format!("/{}", "a".repeat(300));
    let r = pod.put(&path, "text/plain", "x").await;
    assert_eq!(r.status(), StatusCode::URI_TOO_LONG);
    assert_eq!(pod.get(&path).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn container_preconditions_use_the_representation_etag() {
    // server-conditional-requests: the tag checked on a write to a container
    // is the one GET returns.
    let pod = Pod::new().await;
    pod.put("/c/a.txt", "text/plain", "1").await;
    let etag = pod.get("/c/").await.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_owned();
    let stale = [("content-type", "text/plain"), ("if-match", "\"stale\"")];
    assert_eq!(
        pod.req(Method::POST, "/c/", &stale, "2").await.status(),
        StatusCode::PRECONDITION_FAILED
    );
    let fresh = [("content-type", "text/plain"), ("if-match", etag.as_str())];
    assert_eq!(
        pod.req(Method::POST, "/c/", &fresh, "2").await.status(),
        StatusCode::CREATED
    );
    let star = [("content-type", "text/plain"), ("if-none-match", "*")];
    assert_eq!(
        pod.req(Method::POST, "/c/", &star, "3").await.status(),
        StatusCode::PRECONDITION_FAILED
    );
}

// --- Phase 2: RDF formats and content negotiation ---------------------------

const TTL: &str =
    "@prefix schema: <http://schema.org/> .\n<#it> a schema:Thing ; schema:name \"Bolid\" .";

fn quads(body: &str, format: Format, iri: &str) -> Vec<String> {
    let mut q: Vec<String> = bolid_rdf::parse(body.as_bytes(), format, iri)
        .unwrap_or_else(|e| panic!("{e}\n{body}"))
        .quads
        .iter()
        .map(ToString::to_string)
        .collect();
    q.sort();
    q
}

async fn get_as(pod: &Pod, path: &str, accept: &str) -> Response {
    pod.req(Method::GET, path, &[("accept", accept)], "").await
}

fn content_type_of(r: &Response) -> String {
    r.headers()[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn turtle_is_served_in_every_rdf_format() {
    // server-representation-turtle-jsonld, and the other formats besides.
    let pod = Pod::new().await;
    pod.put("/doc", "text/turtle", TTL).await;
    let iri = format!("{BASE}doc");
    let expected = quads(TTL, Format::Turtle, &iri);
    for format in Format::ALL {
        let r = get_as(&pod, "/doc", format.media_type()).await;
        assert_eq!(r.status(), StatusCode::OK, "{format}");
        assert!(content_type_of(&r).starts_with(format.media_type()));
        assert!(
            r.headers()[header::VARY]
                .to_str()
                .unwrap()
                .contains("Accept")
        );
        assert_eq!(quads(&text(r).await, format, &iri), expected, "{format}");
    }
}

#[tokio::test]
async fn json_ld_is_served_as_turtle_and_as_written() {
    // server-representation-turtle-jsonld (content-negotiation-jsonld)
    let json = r#"{
      "@context": {"name": "http://store.example.com/name", "Store": "http://store.example.com/Store"},
      "@id": "http://store.example.com/", "@type": "Store", "name": "Links Bike Shop"
    }"#;
    let pod = Pod::new().await;
    assert_eq!(
        pod.put("/shop.json", "application/ld+json", json)
            .await
            .status(),
        StatusCode::CREATED
    );
    let iri = format!("{BASE}shop.json");
    let expected = quads(json, Format::JsonLd, &iri);

    let r = pod.get("/shop.json").await;
    assert_eq!(content_type_of(&r), "application/ld+json");
    assert_eq!(text(r).await, json, "stored bytes are served unchanged");

    let r = get_as(&pod, "/shop.json", "text/turtle").await;
    assert_eq!(content_type_of(&r), "text/turtle");
    assert_eq!(quads(&text(r).await, Format::Turtle, &iri), expected);
}

#[tokio::test]
async fn named_graphs_are_kept() {
    // content-negotiation-named-graphs
    let json = r#"{
      "@context": {"ex": "http://example.org/ns/"},
      "@id": "ex:test", "@type": "ex:Graph",
      "@graph": {"@id": "ex:naughty", "@type": "ex:Trial"}
    }"#;
    let pod = Pod::new().await;
    pod.put("/g.json", "application/ld+json", json).await;
    let iri = format!("{BASE}g.json");
    let expected = quads(json, Format::JsonLd, &iri);
    let r = get_as(&pod, "/g.json", "application/trig").await;
    assert_eq!(quads(&text(r).await, Format::TriG, &iri), expected);
}

#[tokio::test]
async fn unacceptable_rdf_is_406_but_other_documents_ignore_accept() {
    let pod = Pod::new().await;
    pod.put("/doc", "text/turtle", TTL).await;
    let r = get_as(&pod, "/doc", "text/html").await;
    assert_eq!(r.status(), StatusCode::NOT_ACCEPTABLE);
    assert_eq!(
        get_as(&pod, "/", "image/png").await.status(),
        StatusCode::NOT_ACCEPTABLE
    );

    pod.put("/note.txt", "text/plain", "hello").await;
    let r = get_as(&pod, "/note.txt", "text/turtle").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(text(r).await, "hello");
}

#[tokio::test]
async fn invalid_rdf_is_rejected_and_not_stored() {
    let pod = Pod::new().await;
    let r = pod.put("/bad.ttl", "text/turtle", "<a> <b> .").await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(text(r).await.starts_with("invalid Turtle"));
    assert_eq!(pod.get("/bad.ttl").await.status(), StatusCode::NOT_FOUND);

    pod.req(Method::PUT, "/c/", &[("content-type", "text/turtle")], "")
        .await;
    let r = pod
        .req(
            Method::POST,
            "/c/",
            &[("content-type", "application/ld+json")],
            "{\"@id\": ",
        )
        .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let listing = text(get_as(&pod, "/c/", "application/n-triples").await).await;
    assert!(!listing.contains("contains"), "{listing}");

    // application/json is not an RDF media type: stored as is.
    let r = pod
        .put("/data.json", "application/json", "{not json-ld")
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn relative_iris_resolve_against_the_resource() {
    let pod = Pod::new().await;
    pod.req(Method::PUT, "/c/", &[("content-type", "text/turtle")], "")
        .await;
    let r = pod
        .req(
            Method::POST,
            "/c/",
            &[("content-type", "text/turtle"), ("slug", "x")],
            "<#me> <#knows> <../other> .",
        )
        .await;
    let location = r.headers()[header::LOCATION].to_str().unwrap().to_owned();
    let nt = text(get_as(&pod, "/c/x", "application/n-triples").await).await;
    assert!(nt.contains(&format!("<{location}#me>")), "{nt}");
    assert!(nt.contains(&format!("<{BASE}other>")), "{nt}");
}

#[tokio::test]
async fn containers_are_negotiated() {
    let pod = Pod::new().await;
    pod.put("/c/a.txt", "text/plain", "1").await;
    let r = get_as(&pod, "/c/", "application/ld+json").await;
    assert_eq!(content_type_of(&r), "application/ld+json");
    let iri = format!("{BASE}c/");
    let q = quads(&text(r).await, Format::JsonLd, &iri);
    let contains = format!("<{iri}> <http://www.w3.org/ns/ldp#contains> <{iri}a.txt>");
    assert!(q.iter().any(|t| t.starts_with(&contains)), "{q:?}");
    assert_eq!(content_type_of(&pod.get("/c/").await), "text/turtle");
}

#[tokio::test]
async fn representations_have_their_own_etags() {
    let pod = Pod::new().await;
    pod.put("/doc", "text/turtle", TTL).await;
    let etag = |r: &Response| r.headers()[header::ETAG].to_str().unwrap().to_owned();
    let turtle = etag(&pod.get("/doc").await);
    let json = get_as(&pod, "/doc", "application/ld+json").await;
    let json_tag = etag(&json);
    assert_ne!(turtle, json_tag);
    let json_len = text(json).await.len();

    // HEAD reports the converted length.
    let r = pod
        .req(
            Method::HEAD,
            "/doc",
            &[("accept", "application/ld+json")],
            "",
        )
        .await;
    assert_eq!(
        r.headers()[header::CONTENT_LENGTH],
        json_len.to_string().as_str()
    );

    // A cached JSON-LD copy revalidates against its own tag.
    let h = [
        ("accept", "application/ld+json"),
        ("if-none-match", json_tag.as_str()),
    ];
    let r = pod.req(Method::GET, "/doc", &h, "").await;
    assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
    let h = [
        ("accept", "text/turtle"),
        ("if-none-match", json_tag.as_str()),
    ];
    assert_eq!(
        pod.req(Method::GET, "/doc", &h, "").await.status(),
        StatusCode::OK
    );

    // A client that read JSON-LD can still update with If-Match.
    let h = [
        ("content-type", "text/turtle"),
        ("if-match", json_tag.as_str()),
    ];
    assert_eq!(
        pod.req(Method::PUT, "/doc", &h, "<#a> <#b> <#c> .")
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        pod.req(Method::PUT, "/doc", &h, "<#a> <#b> <#c> .")
            .await
            .status(),
        StatusCode::PRECONDITION_FAILED
    );
}

#[tokio::test]
async fn accept_put_is_advertised() {
    // server-accept-headers (Accept-Put; Accept-Patch comes with phase 3)
    let pod = Pod::new().await;
    pod.put("/doc", "text/turtle", TTL).await;
    for path in ["/", "/doc"] {
        let r = pod.req(Method::OPTIONS, path, &[], "").await;
        assert_eq!(r.headers()["accept-put"], "*/*", "{path}");
    }
}

// --- Phase 3: PATCH ---------------------------------------------------------

const N3_PREFIXES: &str =
    "@prefix solid: <http://www.w3.org/ns/solid/terms#>. @prefix ex: <http://example.org/>.\n";

async fn patch_n3(pod: &Pod, path: &str, body: &str) -> Response {
    pod.req(
        Method::PATCH,
        path,
        &[("content-type", "text/n3")],
        &format!("{N3_PREFIXES}{body}"),
    )
    .await
}

async fn sparql(pod: &Pod, path: &str, body: &str) -> Response {
    pod.req(
        Method::PATCH,
        path,
        &[("content-type", "application/sparql-update")],
        body,
    )
    .await
}

async fn ntriples(pod: &Pod, path: &str) -> Vec<String> {
    let body = text(get_as(pod, path, "application/n-triples").await).await;
    let mut lines: Vec<String> = body.lines().map(str::to_owned).collect();
    lines.sort();
    lines
}

#[tokio::test]
async fn n3_patch_creates_a_missing_document_and_its_containers() {
    // server-patch-n3-accept, server-put-patch-intermediate-containers
    let pod = Pod::new().await;
    let r = patch_n3(
        &pod,
        "/a/b/doc",
        "_:p a solid:InsertDeletePatch; solid:inserts { <> ex:title \"Hello\" }.",
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(
        r.headers()[header::LOCATION],
        format!("{BASE}a/b/doc").as_str()
    );
    let r = pod.get("/a/b/doc").await;
    assert_eq!(content_type_of(&r), "text/turtle");
    assert_eq!(
        ntriples(&pod, "/a/b/doc").await,
        [format!(
            "<{BASE}a/b/doc> <http://example.org/title> \"Hello\" ."
        )]
    );
    let listing = text(get_as(&pod, "/a/", "application/n-triples").await).await;
    assert!(listing.contains(&format!("<{BASE}a/b/>")), "{listing}");
}

#[tokio::test]
async fn n3_patch_updates_through_where() {
    // server-patch-n3-semantics
    let pod = Pod::new().await;
    pod.put(
        "/doc",
        "text/turtle",
        "@prefix ex: <http://example.org/>. <#it> ex:count 1; ex:name \"x\".",
    )
    .await;
    let r = patch_n3(
        &pod,
        "/doc",
        "_:p a solid:InsertDeletePatch;
           solid:where { ?it ex:count ?n };
           solid:deletes { ?it ex:count ?n };
           solid:inserts { ?it ex:count 2 }.",
    )
    .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let triples = ntriples(&pod, "/doc").await;
    assert!(triples.iter().any(|t| t.contains("\"2\"^^")), "{triples:?}");
    assert!(
        !triples.iter().any(|t| t.contains("\"1\"^^")),
        "{triples:?}"
    );
    // The stored format and prefixes are kept.
    let r = pod.get("/doc").await;
    assert_eq!(content_type_of(&r), "text/turtle");
    assert!(text(r).await.contains("ex:name"));
}

#[tokio::test]
async fn n3_patch_conflicts_are_409() {
    // server-patch-n3-semantics-no-mapping, ...-deletions-non-empty-all-triples
    let pod = Pod::new().await;
    pod.put("/doc", "text/turtle", "<#a> <#b> \"1\", \"2\".")
        .await;
    let r = patch_n3(
        &pod,
        "/doc",
        "_:p solid:where { ?s ?p \"3\" }; solid:inserts { ?s ?p \"4\" }.",
    )
    .await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let r = patch_n3(
        &pod,
        "/doc",
        "_:p solid:where { ?s ?p ?o }; solid:inserts { ?s ?p \"4\" }.",
    )
    .await;
    assert_eq!(r.status(), StatusCode::CONFLICT, "two mappings");
    let r = patch_n3(&pod, "/doc", "_:p solid:deletes { <#a> <#b> \"9\" }.").await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert_eq!(ntriples(&pod, "/doc").await.len(), 2, "nothing changed");
}

#[tokio::test]
async fn invalid_n3_patches_are_422_and_bad_syntax_400() {
    // server-patch-n3-invalid
    let pod = Pod::new().await;
    for body in [
        "ex:a ex:b ex:c.",
        "_:p solid:inserts { _:b ex:b \"1\" }.",
        "_:p solid:inserts { ?x ex:b \"1\" }.",
        "_:p solid:inserts { ex:a ex:b \"1\" }. _:q solid:deletes { ex:a ex:b \"1\" }.",
    ] {
        assert_eq!(
            patch_n3(&pod, "/doc", body).await.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}"
        );
    }
    assert_eq!(
        patch_n3(&pod, "/doc", "_:p solid:inserts {").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(pod.get("/doc").await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn sparql_update_patches_documents() {
    // containment.feature uses SPARQL Update to create a grandchild.
    let pod = Pod::new().await;
    let r = sparql(
        &pod,
        "/x/y/doc.ttl",
        "INSERT DATA { <#hello> <#linked> <#world> . }",
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let r = sparql(
        &pod,
        "/x/y/doc.ttl",
        "DELETE { ?s <#linked> ?o } INSERT { ?s <#linked> <#moon> } WHERE { ?s <#linked> ?o }",
    )
    .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let doc = format!("{BASE}x/y/doc.ttl");
    assert_eq!(
        ntriples(&pod, "/x/y/doc.ttl").await,
        [format!("<{doc}#hello> <{doc}#linked> <{doc}#moon> .")]
    );
    assert_eq!(
        sparql(&pod, "/x/y/doc.ttl", "LOAD <http://example.org/>")
            .await
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        sparql(&pod, "/x/y/doc.ttl", "INSERT NOPE").await.status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn patch_cannot_turn_a_document_into_a_container() {
    // containment.feature: PATCH conflicts when creating under a document
    let pod = Pod::new().await;
    pod.put(
        "/dahut2",
        "text/turtle",
        "<> a <http://example.org/Dahut> .",
    )
    .await;
    for path in ["/dahut2/bar.ttl", "/dahut2/foo/bar.ttl"] {
        let r = sparql(&pod, path, "INSERT DATA { <#hello> <#linked> <#world> . }").await;
        assert_eq!(r.status(), StatusCode::CONFLICT, "{path}");
    }
}

#[tokio::test]
async fn patch_targets_must_be_rdf_documents() {
    // server-protect-containment
    let pod = Pod::new().await;
    let r = sparql(&pod, "/", "INSERT DATA { <> <#a> <#b> }").await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    pod.put("/note.txt", "text/plain", "hi").await;
    let r = sparql(&pod, "/note.txt", "INSERT DATA { <> <#a> <#b> }").await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let r = pod
        .req(
            Method::PATCH,
            "/doc",
            &[("content-type", "text/turtle")],
            "<> <#a> <#b> .",
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn patch_keeps_named_graphs_out_of_graph_formats() {
    let pod = Pod::new().await;
    pod.put("/doc", "text/turtle", "<#a> <#b> <#c> .").await;
    let r = sparql(
        &pod,
        "/doc",
        "INSERT DATA { GRAPH <#g> { <#a> <#b> <#d> } }",
    )
    .await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    pod.put("/data.trig", "application/trig", "<#a> <#b> <#c> .")
        .await;
    let r = sparql(
        &pod,
        "/data.trig",
        "INSERT DATA { GRAPH <#g> { <#a> <#b> <#d> } }",
    )
    .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn patch_honours_preconditions() {
    // server-conditional-requests
    let pod = Pod::new().await;
    pod.put("/doc", "text/turtle", "<#a> <#b> <#c> .").await;
    let h = [
        ("content-type", "application/sparql-update"),
        ("if-match", "\"stale\""),
    ];
    let r = pod
        .req(Method::PATCH, "/doc", &h, "INSERT DATA { <#a> <#b> <#d> }")
        .await;
    assert_eq!(r.status(), StatusCode::PRECONDITION_FAILED);
    let h = [
        ("content-type", "application/sparql-update"),
        ("if-none-match", "*"),
    ];
    let r = pod
        .req(Method::PATCH, "/doc", &h, "INSERT DATA { <#a> <#b> <#d> }")
        .await;
    assert_eq!(r.status(), StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn accept_patch_is_advertised_on_documents() {
    // server-patch-n3-advertise, server-accept-headers
    let pod = Pod::new().await;
    pod.put("/doc", "text/turtle", "<#a> <#b> <#c> .").await;
    let r = pod.req(Method::OPTIONS, "/doc", &[], "").await;
    let accept_patch = r.headers()["accept-patch"].to_str().unwrap();
    assert!(accept_patch.contains("text/n3"), "{accept_patch}");
    assert!(accept_patch.contains("application/sparql-update"));
    assert!(
        r.headers()[header::ALLOW]
            .to_str()
            .unwrap()
            .contains("PATCH")
    );
    let r = pod.req(Method::OPTIONS, "/", &[], "").await;
    assert!(r.headers().get("accept-patch").is_none());
}

// --- Phase 4: Solid-OIDC authentication --------------------------------------

const IDP: &str = "https://idp.example/";
const ALICE: &str = "https://alice.example/profile/card#me";

#[tokio::test]
async fn dpop_bound_tokens_authenticate() {
    let idp = bolid_auth::testing::TestIdp::new(IDP);
    let pod = Pod::with_auth(idp.fetch(ALICE)).await;
    let token = idp.token(ALICE);
    let authorization = format!("DPoP {token}");
    let proof = idp.proof("PUT", &format!("{BASE}doc"), &token);
    let h = [
        ("content-type", "text/turtle"),
        ("authorization", authorization.as_str()),
        ("dpop", proof.as_str()),
    ];
    let r = pod.req(Method::PUT, "/doc", &h, "<#a> <#b> <#c> .").await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // The same proof cannot be replayed.
    let r = pod.req(Method::PUT, "/doc", &h, "<#a> <#b> <#c> .").await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn invalid_credentials_get_a_dpop_challenge() {
    // RFC 9449 §7.1; CORS exposes WWW-Authenticate so apps can read it.
    let idp = bolid_auth::testing::TestIdp::new(IDP);
    let pod = Pod::with_auth(idp.fetch(ALICE)).await;
    let token = idp.token(ALICE);
    let authorization = format!("DPoP {token}");
    let wrong_url = idp.proof("GET", &format!("{BASE}other"), &token);
    for h in [
        vec![
            ("authorization", authorization.as_str()),
            ("dpop", wrong_url.as_str()),
        ],
        vec![("authorization", authorization.as_str())],
        vec![("authorization", "Bearer abc")],
    ] {
        let mut h = h;
        h.push(("origin", "https://app.example"));
        let r = pod.req(Method::GET, "/", &h, "").await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{h:?}");
        let challenge = r.headers()[header::WWW_AUTHENTICATE].to_str().unwrap();
        assert!(challenge.starts_with("DPoP realm="), "{challenge}");
        assert!(challenge.contains("algs=\"ES256"), "{challenge}");
        assert!(challenge.contains("error=\"invalid_"), "{challenge}");
        assert_eq!(
            r.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example"
        );
        let exposed = r.headers()[header::ACCESS_CONTROL_EXPOSE_HEADERS]
            .to_str()
            .unwrap();
        assert!(exposed.contains("WWW-Authenticate"));
    }
}

#[tokio::test]
async fn anonymous_requests_work_when_the_acl_allows_the_public() {
    let idp = bolid_auth::testing::TestIdp::new(IDP);
    let fetch = idp.fetch(ALICE);
    let pod = Pod::with_auth(fetch).await;
    assert_eq!(pod.get("/").await.status(), StatusCode::OK);
}

// --- Phase 5: Web Access Control ---------------------------------------------

const BOB: &str = "https://bob.example/profile/card#me";

/// A pod owned by Alice, where Bob can also authenticate.
struct WacPod {
    pod: Pod,
    idp: bolid_auth::testing::TestIdp,
}

impl WacPod {
    async fn new() -> Self {
        let idp = bolid_auth::testing::TestIdp::new(IDP);
        let fetch = idp.fetch(ALICE);
        fetch.serve(
            "https://bob.example/profile/card",
            "text/turtle",
            &format!("<{BOB}> <http://www.w3.org/ns/solid/terms#oidcIssuer> <{IDP}> ."),
        );
        let root = bolid_wac::owner_acl(ALICE).unwrap();
        Self {
            pod: Pod::open(fetch, Some(&root)).await,
            idp,
        }
    }

    /// A request as `webid`, or anonymous when `webid` is `None`.
    async fn req(
        &self,
        webid: Option<&str>,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Response {
        let mut h: Vec<(&str, String)> =
            headers.iter().map(|(k, v)| (*k, (*v).to_owned())).collect();
        if let Some(webid) = webid {
            let token = self.idp.token(webid);
            let proof = self
                .idp
                .proof(method.as_str(), &format!("{BASE}{}", &path[1..]), &token);
            h.push(("authorization", format!("DPoP {token}")));
            h.push(("dpop", proof));
        }
        let h: Vec<(&str, &str)> = h.iter().map(|(k, v)| (*k, v.as_str())).collect();
        self.pod.req(method, path, &h, body).await
    }

    async fn put(
        &self,
        webid: Option<&str>,
        path: &str,
        content_type: &str,
        body: &str,
    ) -> Response {
        self.req(
            webid,
            Method::PUT,
            path,
            &[("content-type", content_type)],
            body,
        )
        .await
    }

    async fn get(&self, webid: Option<&str>, path: &str) -> Response {
        self.req(webid, Method::GET, path, &[], "").await
    }

    /// Alice writes the ACL of `path`.
    async fn set_acl(&self, path: &str, turtle: &str) {
        let acl = format!("@prefix acl: <http://www.w3.org/ns/auth/acl#>.\n{turtle}");
        let r = self.put(Some(ALICE), path, "text/turtle", &acl).await;
        assert!(r.status().is_success(), "{} {}", r.status(), text(r).await);
    }
}

fn grant(who: &str, modes: &str, target: &str, inherit: bool) -> String {
    let default = if inherit {
        format!("acl:default <{target}>;")
    } else {
        String::new()
    };
    format!("[] a acl:Authorization; {who}; acl:accessTo <{target}>; {default} acl:mode {modes}.\n")
}

fn wac_allow(r: &Response) -> &str {
    r.headers()["wac-allow"].to_str().unwrap()
}

#[tokio::test]
async fn without_a_root_acl_everything_is_denied() {
    // WAC §5.1: no effective ACL resource means no access.
    let idp = bolid_auth::testing::TestIdp::new(IDP);
    let pod = Pod::open(idp.fetch(ALICE), None).await;
    let r = pod.get("/").await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let challenge = r.headers()[header::WWW_AUTHENTICATE].to_str().unwrap();
    assert!(
        challenge.starts_with("DPoP realm=\"http://localhost:3000/\""),
        "{challenge}"
    );
    assert!(!challenge.contains("error="), "{challenge}");
}

#[tokio::test]
async fn owner_has_full_access_and_others_are_refused() {
    // server-read-operation, server-wac-allow, server-root-container-acl
    let pod = WacPod::new().await;
    let r = pod
        .put(Some(ALICE), "/doc.ttl", "text/turtle", "<#a> <#b> <#c> .")
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    let r = pod.get(Some(ALICE), "/doc.ttl").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        wac_allow(&r),
        "user=\"read write append control\",public=\"\""
    );
    let r = pod.req(Some(ALICE), Method::HEAD, "/", &[], "").await;
    assert!(r.headers().contains_key("wac-allow"));

    // Authenticated but not allowed: 403. Anonymous: 401 with a challenge.
    assert_eq!(
        pod.get(Some(BOB), "/doc.ttl").await.status(),
        StatusCode::FORBIDDEN
    );
    let r = pod.get(None, "/doc.ttl").await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(r.headers().contains_key(header::WWW_AUTHENTICATE));
    let r = pod.put(None, "/x.ttl", "text/turtle", "").await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // The root ACL has a representation (server-root-container-acl).
    let r = pod.get(Some(ALICE), "/.acl").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(text(r).await.contains(ALICE));
}

#[tokio::test]
async fn public_and_inherited_access() {
    // WAC §5.1: resources inherit acl:default from the nearest container
    // with an ACL; acl:accessTo applies to the container itself only.
    let pod = WacPod::new().await;
    pod.put(Some(ALICE), "/pub/doc.txt", "text/plain", "hi")
        .await;
    pod.set_acl(
        "/pub/.acl",
        &(grant(&format!("acl:agent <{ALICE}>"), "acl:Read, acl:Write, acl:Control", "./", true)
            + &grant("acl:agentClass <http://xmlns.com/foaf/0.1/Agent>", "acl:Read", "./", false)
            + "[] a acl:Authorization; acl:agentClass <http://xmlns.com/foaf/0.1/Agent>; acl:default <./>; acl:mode acl:Read, acl:Append.\n"),
    )
    .await;

    let r = pod.get(None, "/pub/").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(wac_allow(&r), "user=\"read\",public=\"read\"");
    let r = pod.get(Some(BOB), "/pub/doc.txt").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(wac_allow(&r), "user=\"read append\",public=\"read append\"");
    assert_eq!(text(r).await, "hi");
    // Append does not allow replacing.
    let r = pod
        .put(Some(BOB), "/pub/doc.txt", "text/plain", "bye")
        .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    // ...but allows creating (server-create-operation) and POSTing to a
    // container that inherits it.
    let r = pod
        .put(Some(BOB), "/pub/new.txt", "text/plain", "new")
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let r = pod
        .req(
            None,
            Method::POST,
            "/pub/",
            &[("content-type", "text/plain")],
            "x",
        )
        .await;
    assert_eq!(
        r.status(),
        StatusCode::UNAUTHORIZED,
        "the container itself only grants Read"
    );
    pod.put(Some(ALICE), "/pub/inbox/", "text/turtle", "").await;
    let r = pod
        .req(
            None,
            Method::POST,
            "/pub/inbox/",
            &[("content-type", "text/plain")],
            "x",
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn acl_resources_need_control() {
    // server-control-operation, server-link-acl, server-link-condition,
    // server-get-acl-without-representation
    let pod = WacPod::new().await;
    pod.put(Some(ALICE), "/c/x.ttl", "text/turtle", "<#a> <#b> <#c> .")
        .await;
    pod.set_acl(
        "/c/.acl",
        &(grant(&format!("acl:agent <{ALICE}>"), "acl:Control", "./", true)
            + &grant(
                &format!("acl:agent <{BOB}>"),
                "acl:Read, acl:Write",
                "./",
                true,
            )),
    )
    .await;

    let r = pod.get(Some(BOB), "/c/x.ttl").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(links(&r).contains(&format!("<{BASE}c/x.ttl.acl>; rel=\"acl\"")));
    assert_eq!(
        pod.get(Some(BOB), "/c/.acl").await.status(),
        StatusCode::FORBIDDEN
    );
    let r = pod.put(Some(BOB), "/c/x.ttl.acl", "text/turtle", "").await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let r = pod.get(Some(ALICE), "/c/.acl").await;
    assert_eq!(r.status(), StatusCode::OK);
    let l = links(&r);
    assert!(
        l.iter().any(|l| l.contains("acl#ClientCondition")
            && l.contains("rel=\"http://www.w3.org/ns/auth/acl#condition\"")),
        "{l:?}"
    );
    // Control alone does not give Alice the resources themselves.
    assert_eq!(
        pod.get(Some(ALICE), "/c/x.ttl").await.status(),
        StatusCode::FORBIDDEN
    );
    // A missing ACL resource is a 404 for someone with Control.
    assert_eq!(
        pod.get(Some(ALICE), "/c/x.ttl.acl").await.status(),
        StatusCode::NOT_FOUND
    );
    // ACL resources are RDF and belong to an existing resource.
    let r = pod
        .put(Some(ALICE), "/c/x.ttl.acl", "text/plain", "hello")
        .await;
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let r = pod.put(Some(ALICE), "/c/nope.acl", "text/turtle", "").await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    // Alice gives up Control: the ACL replaces the inherited one for x.ttl.
    pod.set_acl(
        "/c/x.ttl.acl",
        &grant(&format!("acl:agent <{BOB}>"), "acl:Read", "x.ttl", false),
    )
    .await;
    assert_eq!(
        pod.get(Some(ALICE), "/c/x.ttl.acl").await.status(),
        StatusCode::FORBIDDEN
    );
    let r = pod.get(Some(BOB), "/c/x.ttl").await;
    assert_eq!(wac_allow(&r), "user=\"read\",public=\"\"");
}

#[tokio::test]
async fn missing_resources_are_hidden_without_read() {
    let pod = WacPod::new().await;
    pod.put(Some(ALICE), "/w/", "text/turtle", "").await;
    pod.set_acl(
        "/w/.acl",
        &(grant(
            &format!("acl:agent <{ALICE}>"),
            "acl:Read, acl:Write, acl:Control",
            "./",
            true,
        ) + &grant(&format!("acl:agent <{BOB}>"), "acl:Write", "./", true)),
    )
    .await;
    assert_eq!(
        pod.get(Some(BOB), "/w/missing").await.status(),
        StatusCode::FORBIDDEN
    );
    let r = pod
        .req(Some(BOB), Method::DELETE, "/w/missing", &[], "")
        .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = pod
        .req(
            Some(BOB),
            Method::POST,
            "/w/missing/",
            &[("content-type", "text/plain")],
            "",
        )
        .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = pod
        .req(Some(ALICE), Method::DELETE, "/w/missing", &[], "")
        .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // Bob can write without reading, and the response does not leak data.
    let r = pod
        .put(Some(BOB), "/w/doc.txt", "text/plain", "Bob's text")
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    assert!(!text(r).await.contains("Bob's text"));
    assert_eq!(
        pod.get(Some(BOB), "/w/doc.txt").await.status(),
        StatusCode::FORBIDDEN
    );
    let r = pod
        .req(Some(BOB), Method::DELETE, "/w/doc.txt", &[], "")
        .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn delete_needs_write_on_the_container_too() {
    // server-delete-operation
    let pod = WacPod::new().await;
    pod.put(Some(ALICE), "/d/doc.txt", "text/plain", "x").await;
    pod.set_acl(
        "/d/doc.txt.acl",
        &(grant(
            &format!("acl:agent <{ALICE}>"),
            "acl:Read, acl:Write, acl:Control",
            "doc.txt",
            false,
        ) + &grant(
            &format!("acl:agent <{BOB}>"),
            "acl:Read, acl:Write",
            "doc.txt",
            false,
        )),
    )
    .await;
    let r = pod
        .req(Some(BOB), Method::DELETE, "/d/doc.txt", &[], "")
        .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = pod
        .req(Some(ALICE), Method::DELETE, "/d/doc.txt", &[], "")
        .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn deleting_a_container_needs_read_on_it() {
    // A 409 for a non-empty container would tell a writer what it holds.
    let pod = WacPod::new().await;
    pod.put(Some(ALICE), "/e/sub/", "text/turtle", "").await;
    pod.set_acl(
        "/e/.acl",
        &(grant(
            &format!("acl:agent <{ALICE}>"),
            "acl:Read, acl:Write, acl:Control",
            "./",
            true,
        ) + &grant(&format!("acl:agent <{BOB}>"), "acl:Write", "./", true)),
    )
    .await;
    let r = pod.req(Some(BOB), Method::DELETE, "/e/sub/", &[], "").await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    // Access is checked before the container is refused as a PATCH target.
    let r = pod
        .req(
            None,
            Method::PATCH,
            "/e/sub/",
            &[("content-type", "application/sparql-update")],
            "INSERT DATA { <a> <b> <c> }",
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = pod
        .req(Some(ALICE), Method::DELETE, "/e/sub/", &[], "")
        .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn patch_needs_the_modes_its_operations_use() {
    // Solid Protocol §5.3.1 with WAC: inserts need Append, deletes need
    // Read and Write.
    let pod = WacPod::new().await;
    pod.put(Some(ALICE), "/p/doc.ttl", "text/turtle", "<#a> <#b> <#c> .")
        .await;
    pod.set_acl(
        "/p/.acl",
        &(grant(
            &format!("acl:agent <{ALICE}>"),
            "acl:Read, acl:Write, acl:Control",
            "./",
            true,
        ) + &grant(&format!("acl:agent <{BOB}>"), "acl:Append", "./", true)),
    )
    .await;
    let n3 = |op: &str| {
        format!(
            "@prefix solid: <http://www.w3.org/ns/solid/terms#>. _:p a solid:InsertDeletePatch; solid:{op} {{ <#a> <#b> <#c> }}."
        )
    };
    let patch = |who, path, body: String| {
        let pod = &pod;
        async move {
            pod.req(
                Some(who),
                Method::PATCH,
                path,
                &[("content-type", "text/n3")],
                &body,
            )
            .await
            .status()
        }
    };
    assert_eq!(
        patch(BOB, "/p/doc.ttl", n3("inserts")).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        patch(BOB, "/p/new.ttl", n3("inserts")).await,
        StatusCode::CREATED
    );
    assert_eq!(
        patch(BOB, "/p/doc.ttl", n3("deletes")).await,
        StatusCode::FORBIDDEN
    );
    let sparql = |body: &str| {
        let pod = &pod;
        let body = body.to_owned();
        async move {
            pod.req(
                Some(BOB),
                Method::PATCH,
                "/p/doc.ttl",
                &[("content-type", "application/sparql-update")],
                &body,
            )
            .await
            .status()
        }
    };
    assert_eq!(
        sparql("INSERT DATA { <#x> <#y> <#z> }").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        sparql("DELETE { ?s ?p ?o } WHERE { ?s ?p ?o }").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        patch(ALICE, "/p/doc.ttl", n3("deletes")).await,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn the_root_acl_cannot_lock_the_pod() {
    // server-root-container-acl-authorization-control
    let pod = WacPod::new().await;
    let r = pod.req(Some(ALICE), Method::DELETE, "/.acl", &[], "").await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let r = pod
        .put(
            Some(ALICE),
            "/.acl",
            "text/turtle",
            &format!(
                "@prefix acl: <http://www.w3.org/ns/auth/acl#>.\n{}",
                grant(&format!("acl:agent <{ALICE}>"), "acl:Read", "./", true)
            ),
        )
        .await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let r = pod
        .req(
            Some(ALICE),
            Method::PATCH,
            "/.acl",
            &[("content-type", "application/sparql-update")],
            "DELETE WHERE { ?s <http://www.w3.org/ns/auth/acl#mode> ?m }",
        )
        .await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    // Handing Control to Bob is fine.
    pod.set_acl(
        "/.acl",
        &grant(&format!("acl:agent <{BOB}>"), "acl:Control", "./", true),
    )
    .await;
    assert_eq!(pod.get(Some(BOB), "/.acl").await.status(), StatusCode::OK);
    assert_eq!(
        pod.get(Some(ALICE), "/.acl").await.status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn groups_on_the_pod_grant_access_to_their_members() {
    let pod = WacPod::new().await;
    pod.put(
        Some(ALICE),
        "/groups.ttl",
        "text/turtle",
        &format!("<#friends> <http://www.w3.org/2006/vcard/ns#hasMember> <{BOB}> ."),
    )
    .await;
    pod.put(Some(ALICE), "/shared.txt", "text/plain", "for friends")
        .await;
    pod.set_acl(
        "/shared.txt.acl",
        &grant(
            &format!("acl:agentGroup <{BASE}groups.ttl#friends>"),
            "acl:Read",
            "shared.txt",
            false,
        ),
    )
    .await;
    assert_eq!(
        pod.get(Some(BOB), "/shared.txt").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        pod.get(None, "/shared.txt").await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn type_indexes_follow_their_access_rules() {
    // Type Indexes §3: the public index is readable by anyone, the private
    // one only by its owner. They are plain RDF documents under WAC.
    let pod = WacPod::new().await;
    let public = "@prefix solid: <http://www.w3.org/ns/solid/terms#>.
        <> a solid:TypeIndex, solid:ListedDocument.
        <#bookmarks> a solid:TypeRegistration;
            solid:forClass <http://www.w3.org/2002/01/bookmark#Bookmark>;
            solid:instanceContainer </bookmarks/>.";
    let private = "@prefix solid: <http://www.w3.org/ns/solid/terms#>.
        <> a solid:TypeIndex, solid:UnlistedDocument.";
    for (path, body) in [
        ("/settings/publicTypeIndex.ttl", public),
        ("/settings/privateTypeIndex.ttl", private),
    ] {
        let r = pod.put(Some(ALICE), path, "text/turtle", body).await;
        assert_eq!(r.status(), StatusCode::CREATED);
    }
    pod.set_acl(
        "/settings/publicTypeIndex.ttl.acl",
        &(grant(
            &format!("acl:agent <{ALICE}>"),
            "acl:Read, acl:Write, acl:Control",
            "publicTypeIndex.ttl",
            false,
        ) + &grant(
            "acl:agentClass <http://xmlns.com/foaf/0.1/Agent>",
            "acl:Read",
            "publicTypeIndex.ttl",
            false,
        )),
    )
    .await;
    let r = pod
        .req(
            None,
            Method::GET,
            "/settings/publicTypeIndex.ttl",
            &[("accept", "application/ld+json")],
            "",
        )
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(text(r).await.contains("instanceContainer"));
    let r = pod.get(None, "/settings/privateTypeIndex.ttl").await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        pod.get(Some(ALICE), "/settings/privateTypeIndex.ttl")
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn bootstrap_writes_the_owner_acl_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.storage.root = dir.path().to_owned();
    let store = open_store(&config).await.unwrap();
    let acl = bolid_ldp::ResourcePath::parse("/.acl").unwrap();

    bolid_server::bootstrap(&config, &store).await.unwrap();
    assert!(store.get(&acl).await.unwrap().is_none(), "no owner, no ACL");

    config.access.owner = Some("not an IRI".into());
    assert!(bolid_server::bootstrap(&config, &store).await.is_err());

    config.access.owner = Some(ALICE.into());
    bolid_server::bootstrap(&config, &store).await.unwrap();
    let written = store.read(&acl).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&written).contains(ALICE));

    // An existing root ACL is left alone.
    config.access.owner = Some(BOB.into());
    bolid_server::bootstrap(&config, &store).await.unwrap();
    assert_eq!(store.read(&acl).await.unwrap().unwrap(), written);
}

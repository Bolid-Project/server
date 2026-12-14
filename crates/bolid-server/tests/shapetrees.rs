//! Shape Trees over HTTP (feature `shapetrees`), following the operations
//! of the Shape Trees specification §4.
#![cfg(feature = "shapetrees")]

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use bolid_server::{Config, app_with_fetch, open_store};
use http_body_util::BodyExt;
use tower::ServiceExt;

const BASE: &str = "http://localhost:3000/";
const ST: &str = "https://w3id.org/shapetrees#";

const PUBLIC_ROOT_ACL: &str = "@prefix acl: <http://www.w3.org/ns/auth/acl#>.
<#public> a acl:Authorization;
    acl:agentClass <http://xmlns.com/foaf/0.1/Agent>;
    acl:accessTo <./>; acl:default <./>;
    acl:mode acl:Read, acl:Write, acl:Control.
";

const TREES: &str = "@prefix st: <https://w3id.org/shapetrees#>.
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#>.
<#projects> a st:ShapeTree; st:expectsType st:Container; st:contains <#project>, <#attachment>, <#folder>.
<#project> a st:ShapeTree; st:expectsType st:Resource; st:shape <schema.shex#Project>.
<#attachment> a st:ShapeTree; st:expectsType st:NonRDFResource.
<#folder> a st:ShapeTree; st:expectsType st:Container; rdfs:label \"files\"; st:contains <#attachment>.
<#remote> a st:ShapeTree; st:expectsType st:Container; st:contains <https://trees.example/notes#note>.
";

const SCHEMA: &str = "PREFIX ex: <http://example.org/>
<#Project> { ex:name LITERAL ; ex:status [ex:Active ex:Done] ? }
";

const PROJECT: &str = "<#it> <http://example.org/name> \"Bolid\".";
const NOT_A_PROJECT: &str = "<#it> <http://example.org/title> \"Bolid\".";

struct Pod {
    _dir: tempfile::TempDir,
    app: Router,
}

impl Pod {
    async fn new() -> Self {
        let fetch = bolid_auth::testing::StubFetch::default();
        fetch.serve(
            "https://trees.example/notes",
            "text/turtle",
            "@prefix st: <https://w3id.org/shapetrees#>.
<#note> a st:ShapeTree; st:expectsType st:NonRDFResource.",
        );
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
        let pod = Self {
            app: app_with_fetch(&config, store, std::sync::Arc::new(fetch)),
            _dir: dir,
        };
        assert_eq!(
            pod.put("/trees/projects.ttl", "text/turtle", TREES)
                .await
                .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            pod.put("/trees/schema.shex", "text/shex", SCHEMA)
                .await
                .status(),
            StatusCode::CREATED
        );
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

    async fn get(&self, path: &str) -> Response {
        self.req(Method::GET, path, &[("accept", "text/turtle")], "")
            .await
    }

    async fn post(&self, container: &str, slug: &str, content_type: &str, body: &str) -> Response {
        self.req(
            Method::POST,
            container,
            &[("content-type", content_type), ("slug", slug)],
            body,
        )
        .await
    }

    /// Plants `tree` (a fragment of the test shape trees) on `container`.
    async fn plant(&self, container: &str, tree: &str) -> Response {
        self.put(
            &format!("{container}.shapetree"),
            "text/turtle",
            &root_manager(container, tree),
        )
        .await
    }
}

fn root_manager(container: &str, tree: &str) -> String {
    format!(
        "@prefix st: <{ST}>.
<> a st:Manager; st:hasAssignment <#ln1>.
<#ln1> a st:Assignment; st:assigns <{BASE}trees/projects.ttl#{tree}>;
    st:manages <{container}>; st:hasRootAssignment <#ln1>."
    )
}

async fn text(response: Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn links(r: &Response) -> Vec<String> {
    r.headers()
        .get_all(header::LINK)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

// Shape Trees §3.3: resources link to their manager, managers to their
// resource.
#[tokio::test]
async fn resources_advertise_their_manager() {
    let pod = Pod::new().await;
    let r = pod.get("/trees/").await;
    assert!(
        links(&r).contains(&format!("<{BASE}trees/.shapetree>; rel=\"{ST}managedBy\"")),
        "{:?}",
        links(&r)
    );
    let r = pod.get("/trees/projects.ttl").await;
    assert!(links(&r).contains(&format!(
        "<{BASE}trees/projects.ttl.shapetree>; rel=\"{ST}managedBy\""
    )));
    let r = pod
        .req(Method::HEAD, "/trees/projects.ttl.shapetree", &[], "")
        .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert!(links(&r).contains(&format!("<{BASE}trees/projects.ttl>; rel=\"{ST}manages\"")));
    let r = pod.get("/.acl").await;
    assert!(!links(&r).iter().any(|l| l.contains("managedBy")));
}

// Plant Shape Tree (§4.2) on a container whose members conform: each one
// gets an assignment rooted at the planted one.
#[tokio::test]
async fn planting_assigns_existing_members() {
    let pod = Pod::new().await;
    pod.put("/projects/", "text/turtle", "").await;
    pod.put("/projects/bolid.ttl", "text/turtle", PROJECT).await;
    pod.put("/projects/logo.png", "image/png", "png").await;
    pod.put("/projects/files/", "text/turtle", "").await;
    pod.put("/projects/files/spec.pdf", "application/pdf", "pdf")
        .await;

    let r = pod.plant("/projects/", "projects").await;
    assert_eq!(r.status(), StatusCode::CREATED, "{}", text(r).await);

    let r = pod.get("/projects/.shapetree").await;
    assert!(links(&r).contains(&format!("<{BASE}projects/>; rel=\"{ST}manages\"")));

    let manager = text(pod.get("/projects/bolid.ttl.shapetree").await).await;
    assert!(
        manager.contains(&format!("{BASE}trees/projects.ttl#project")),
        "{manager}"
    );
    assert!(manager.contains(&format!("{BASE}projects/.shapetree#ln1")));
    assert!(
        manager.contains(&format!("{BASE}projects/bolid.ttl#it")),
        "{manager}"
    );
    assert!(manager.contains(&format!("{BASE}trees/schema.shex#Project")));
    let manager = text(pod.get("/projects/logo.png.shapetree").await).await;
    assert!(manager.contains("#attachment"), "{manager}");
    let manager = text(pod.get("/projects/files/.shapetree").await).await;
    assert!(manager.contains("#folder"), "{manager}");
    let manager = text(pod.get("/projects/files/spec.pdf.shapetree").await).await;
    assert!(manager.contains("#attachment"), "{manager}");
    assert!(manager.contains(&format!("{BASE}projects/.shapetree#ln1")));
}

#[tokio::test]
async fn planting_fails_when_a_member_does_not_conform() {
    let pod = Pod::new().await;
    pod.put("/projects/", "text/turtle", "").await;
    pod.put("/projects/odd.ttl", "text/turtle", NOT_A_PROJECT)
        .await;
    let r = pod.plant("/projects/", "projects").await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text(r).await.contains("validation failed"));
    assert_eq!(
        pod.get("/projects/.shapetree").await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        pod.get("/projects/odd.ttl.shapetree").await.status(),
        StatusCode::NOT_FOUND
    );

    // The planted resource itself must conform too.
    pod.put("/doc.ttl", "text/turtle", PROJECT).await;
    let r = pod.plant("/doc.ttl", "projects").await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

// Create Managed Instance (§4.4).
#[tokio::test]
async fn members_of_managed_containers_are_validated() {
    let pod = Pod::new().await;
    pod.put("/projects/", "text/turtle", "").await;
    assert_eq!(
        pod.plant("/projects/", "projects").await.status(),
        StatusCode::CREATED
    );

    let r = pod
        .post("/projects/", "bolid.ttl", "text/turtle", PROJECT)
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let manager = text(pod.get("/projects/bolid.ttl.shapetree").await).await;
    assert!(manager.contains("#project"), "{manager}");

    let r = pod
        .post("/projects/", "odd.ttl", "text/turtle", NOT_A_PROJECT)
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        pod.get("/projects/odd.ttl").await.status(),
        StatusCode::NOT_FOUND
    );

    // A non-RDF document matches the attachment tree.
    let r = pod.put("/projects/notes.txt", "text/plain", "hi").await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let manager = text(pod.get("/projects/notes.txt.shapetree").await).await;
    assert!(manager.contains("#attachment"));

    // A container must be named as the folder tree's label says.
    let r = pod.put("/projects/stuff/", "text/turtle", "").await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = pod
        .req(
            Method::POST,
            "/projects/",
            &[
                ("content-type", "text/turtle"),
                ("slug", "files"),
                (
                    "link",
                    "<http://www.w3.org/ns/ldp#BasicContainer>; rel=\"type\"",
                ),
            ],
            "",
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let r = pod.put("/projects/files/a.png", "image/png", "png").await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let manager = text(pod.get("/projects/files/a.png.shapetree").await).await;
    assert!(manager.contains(&format!("{BASE}projects/.shapetree#ln1")));

    // Intermediate containers are validated too.
    let r = pod
        .put("/projects/new/deep.ttl", "text/turtle", PROJECT)
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        pod.get("/projects/new/").await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn implicit_intermediate_containers_are_assigned() {
    let pod = Pod::new().await;
    pod.put("/projects/", "text/turtle", "").await;
    pod.plant("/projects/", "projects").await;
    let r = pod
        .put("/projects/files/spec.pdf", "application/pdf", "pdf")
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let manager = text(pod.get("/projects/files/.shapetree").await).await;
    assert!(manager.contains("#folder"), "{manager}");
    let manager = text(pod.get("/projects/files/spec.pdf.shapetree").await).await;
    assert!(manager.contains("#attachment"), "{manager}");
    // A PDF where only containers fit.
    let r = pod
        .put("/projects/files/x/y.pdf", "application/pdf", "pdf")
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Below an unmanaged level nothing is checked.
    pod.put("/free/", "text/turtle", "").await;
    let r = pod.put("/free/a/b.ttl", "text/turtle", NOT_A_PROJECT).await;
    assert_eq!(r.status(), StatusCode::CREATED);
}

// The TargetShapeTree and FocusNode links narrow validation.
#[tokio::test]
async fn target_shape_tree_and_focus_node_links() {
    let pod = Pod::new().await;
    pod.put("/projects/", "text/turtle", "").await;
    pod.plant("/projects/", "projects").await;

    let target =
        |tree: &str| format!("<{BASE}trees/projects.ttl#{tree}>; rel=\"{ST}TargetShapeTree\"");
    let r = pod
        .req(
            Method::PUT,
            "/projects/a.ttl",
            &[
                ("content-type", "text/turtle"),
                ("link", &target("attachment")),
            ],
            PROJECT,
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let r = pod
        .req(
            Method::PUT,
            "/projects/a.ttl",
            &[("content-type", "text/turtle"), ("link", &target("remote"))],
            PROJECT,
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text(r).await.contains("does not contain"));

    let focus = format!("<{BASE}projects/a.ttl#other>; rel=\"{ST}FocusNode\"");
    let r = pod
        .req(
            Method::PUT,
            "/projects/a.ttl",
            &[
                ("content-type", "text/turtle"),
                ("link", &target("project")),
                ("link", &focus),
            ],
            PROJECT,
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let focus = format!("<{BASE}projects/a.ttl#it>; rel=\"{ST}FocusNode\"");
    let r = pod
        .req(
            Method::PUT,
            "/projects/a.ttl",
            &[
                ("content-type", "text/turtle"),
                ("link", &target("project")),
                ("link", &focus),
            ],
            PROJECT,
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
}

// Update Managed Instance (§4.5): PUT and PATCH must keep conforming.
#[tokio::test]
async fn updates_of_managed_resources_are_validated() {
    let pod = Pod::new().await;
    pod.put("/projects/", "text/turtle", "").await;
    pod.plant("/projects/", "projects").await;
    pod.put("/projects/bolid.ttl", "text/turtle", PROJECT).await;

    let r = pod
        .put("/projects/bolid.ttl", "text/turtle", NOT_A_PROJECT)
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = pod
        .put(
            "/projects/bolid.ttl",
            "text/turtle",
            "<#it> <http://example.org/name> \"Bolid 2\"; <http://example.org/status> <http://example.org/Done>.",
        )
        .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);

    let patch = |body: &str| {
        format!(
            "@prefix solid: <http://www.w3.org/ns/solid/terms#>.
@prefix ex: <http://example.org/>.
_:p a solid:InsertDeletePatch; {body}."
        )
    };
    let r = pod
        .req(
            Method::PATCH,
            "/projects/bolid.ttl",
            &[("content-type", "text/n3")],
            &patch("solid:inserts { <#it> ex:status ex:Lost }"),
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = pod
        .req(
            Method::PATCH,
            "/projects/bolid.ttl",
            &[("content-type", "text/n3")],
            &patch("solid:deletes { <#it> ex:status ex:Done }"),
        )
        .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);

    // Unmanaged resources are not validated.
    let r = pod.put("/free.ttl", "text/turtle", NOT_A_PROJECT).await;
    assert_eq!(r.status(), StatusCode::CREATED);
}

// Unplant Shape Tree (§4.3).
#[tokio::test]
async fn unplanting_removes_member_assignments() {
    let pod = Pod::new().await;
    pod.put("/projects/", "text/turtle", "").await;
    pod.put("/projects/bolid.ttl", "text/turtle", PROJECT).await;
    pod.plant("/projects/", "projects").await;
    assert_eq!(
        pod.get("/projects/bolid.ttl.shapetree").await.status(),
        StatusCode::OK
    );

    // Its planted assignment cannot be edited or deleted on the member.
    let r = pod
        .put(
            "/projects/bolid.ttl.shapetree",
            "text/turtle",
            "@prefix st: <https://w3id.org/shapetrees#>. <> a st:Manager.",
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = pod
        .req(Method::DELETE, "/projects/bolid.ttl.shapetree", &[], "")
        .await;
    assert_eq!(r.status(), StatusCode::CONFLICT);

    let r = pod
        .req(Method::DELETE, "/projects/.shapetree", &[], "")
        .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        pod.get("/projects/bolid.ttl.shapetree").await.status(),
        StatusCode::NOT_FOUND
    );
    let r = pod
        .put("/projects/odd.ttl", "text/turtle", NOT_A_PROJECT)
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);
}

// Replacing a manager unplants what it drops and plants what it adds.
#[tokio::test]
async fn replacing_a_manager_replants() {
    let pod = Pod::new().await;
    pod.put("/projects/", "text/turtle", "").await;
    pod.put("/projects/notes.txt", "text/plain", "hi").await;
    pod.plant("/projects/", "projects").await;
    let manager = text(pod.get("/projects/notes.txt.shapetree").await).await;
    assert!(manager.contains("#attachment"));

    let r = pod
        .put(
            "/projects/.shapetree",
            "text/turtle",
            &root_manager("/projects/", "remote").replace("#ln1", "#ln2"),
        )
        .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT, "{}", text(r).await);
    let manager = text(pod.get("/projects/notes.txt.shapetree").await).await;
    assert!(
        manager.contains("https://trees.example/notes#note"),
        "{manager}"
    );
    assert!(!manager.contains("#attachment"), "{manager}");
}

#[tokio::test]
async fn managers_must_be_rdf_about_existing_resources() {
    let pod = Pod::new().await;
    let r = pod
        .put(
            "/missing/.shapetree",
            "text/turtle",
            &root_manager("/missing/", "projects"),
        )
        .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    pod.put("/projects/", "text/turtle", "").await;
    let r = pod
        .put("/projects/.shapetree", "text/plain", "plant it")
        .await;
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // Assignments must manage the manager's resource.
    let r = pod
        .put(
            "/projects/.shapetree",
            "text/turtle",
            &root_manager("/other/", "projects"),
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // Unknown shape trees cannot be planted.
    let r = pod
        .put(
            "/projects/.shapetree",
            "text/turtle",
            &root_manager("/projects/", "nope"),
        )
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text(r).await.contains("unavailable"));
    // Deleting a manager that does not exist.
    let r = pod
        .req(Method::DELETE, "/projects/.shapetree", &[], "")
        .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

// Managers can be patched like any RDF document.
#[tokio::test]
async fn patching_a_manager_plants() {
    let pod = Pod::new().await;
    pod.put("/projects/", "text/turtle", "").await;
    pod.put("/projects/notes.txt", "text/plain", "hi").await;
    let body = format!(
        "@prefix solid: <http://www.w3.org/ns/solid/terms#>.
@prefix st: <{ST}>.
_:p a solid:InsertDeletePatch; solid:inserts {{
<> a st:Manager; st:hasAssignment <#ln1>.
<#ln1> st:assigns <{BASE}trees/projects.ttl#projects>;
    st:manages <{BASE}projects/>; st:hasRootAssignment <#ln1>.
}}."
    );
    let r = pod
        .req(
            Method::PATCH,
            "/projects/.shapetree",
            &[("content-type", "text/n3")],
            &body,
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED, "{}", text(r).await);
    let manager = text(pod.get("/projects/notes.txt.shapetree").await).await;
    assert!(manager.contains("#attachment"));

    // Deleting the managed container's last member, then the container,
    // takes the managers along.
    let r = pod
        .req(Method::DELETE, "/projects/notes.txt", &[], "")
        .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        pod.get("/projects/notes.txt.shapetree").await.status(),
        StatusCode::NOT_FOUND
    );
}

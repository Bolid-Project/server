use std::collections::HashMap;

use super::*;

const BASE: &str = "https://pod.example/";
const ALICE: &str = "https://alice.example/profile#me";
const BOB: &str = "https://bob.example/profile#me";
const PREFIXES: &str = "@prefix acl: <http://www.w3.org/ns/auth/acl#>.\n\
                        @prefix foaf: <http://xmlns.com/foaf/0.1/>.\n\
                        @prefix vcard: <http://www.w3.org/2006/vcard/ns#>.\n";

/// Turtle documents by path.
#[derive(Default)]
struct Docs(HashMap<ResourcePath, String>);

impl Docs {
    fn with(mut self, path: &str, turtle: &str) -> Self {
        self.0.insert(p(path), format!("{PREFIXES}{turtle}"));
        self
    }
}

impl AclStore for Docs {
    async fn graph(&self, path: &ResourcePath) -> Result<Option<Graph>, WacError> {
        let Some(text) = self.0.get(path) else {
            return Ok(None);
        };
        let parser = oxttl::TurtleParser::new()
            .with_base_iri(path.to_iri(BASE))
            .unwrap();
        let mut graph = Graph::new();
        for triple in parser.for_slice(text.as_bytes()) {
            let triple = triple.map_err(|e| WacError {
                path: path.to_string(),
                message: e.to_string(),
            })?;
            graph.insert(&triple);
        }
        Ok(Some(graph))
    }
}

fn p(s: &str) -> ResourcePath {
    ResourcePath::parse(s).unwrap()
}

fn alice() -> Requester<'static> {
    Requester {
        webid: Some(ALICE),
        client_id: Some("https://app.example/id"),
        issuer: Some("https://idp.example/"),
        origin: None,
    }
}

fn bob() -> Requester<'static> {
    Requester {
        webid: Some(BOB),
        ..Requester::default()
    }
}

async fn access(docs: &Docs, path: &str, who: Requester<'_>) -> Access {
    access_with(docs, path, who, &Settings::default()).await
}

async fn access_with(docs: &Docs, path: &str, who: Requester<'_>, settings: &Settings) -> Access {
    Wac::new(docs, BASE, settings)
        .access(&p(path), &who)
        .await
        .unwrap()
}

fn owner_root() -> Docs {
    Docs::default().with("/.acl", &owner_acl(ALICE).unwrap())
}

#[tokio::test]
async fn no_acl_anywhere_grants_nothing() {
    let docs = Docs::default();
    assert_eq!(access(&docs, "/x", alice()).await, Access::default());
}

#[tokio::test]
async fn owner_acl_grants_everything_by_inheritance() {
    let docs = owner_root();
    let a = access(&docs, "/a/b/c.ttl", alice()).await;
    assert_eq!(a.user, Modes::ALL);
    assert_eq!(a.public, Modes::NONE);
    assert_eq!(access(&docs, "/", alice()).await.user, Modes::ALL);
    assert_eq!(access(&docs, "/x", bob()).await.user, Modes::NONE);
}

#[tokio::test]
async fn access_to_does_not_inherit_and_default_does_not_apply_to_itself() {
    let docs = Docs::default().with(
        "/c/.acl",
        "[] a acl:Authorization; acl:agent <https://alice.example/profile#me>;
             acl:accessTo <./>; acl:mode acl:Read.
         [] a acl:Authorization; acl:agent <https://alice.example/profile#me>;
             acl:default <./>; acl:mode acl:Write.",
    );
    assert_eq!(access(&docs, "/c/", alice()).await.user, Modes::READ);
    assert_eq!(access(&docs, "/c/x", alice()).await.user, Modes::WRITE);
    // A nested container inherits default only.
    assert_eq!(access(&docs, "/c/d/", alice()).await.user, Modes::WRITE);
}

#[tokio::test]
async fn own_acl_replaces_inherited_one() {
    let docs = owner_root().with(
        "/doc.acl",
        "[] a acl:Authorization; acl:agentClass foaf:Agent;
             acl:accessTo <doc>; acl:mode acl:Read.",
    );
    let a = access(&docs, "/doc", alice()).await;
    assert_eq!(a.user, Modes::READ);
    assert_eq!(a.public, Modes::READ);
}

#[tokio::test]
async fn authorizations_need_the_authorization_type() {
    let docs = Docs::default().with(
        "/doc.acl",
        "[] acl:agentClass foaf:Agent; acl:accessTo <doc>; acl:mode acl:Read.",
    );
    assert_eq!(access(&docs, "/doc", alice()).await.user, Modes::NONE);
}

#[tokio::test]
async fn agent_classes() {
    let docs = Docs::default().with(
        "/doc.acl",
        "[] a acl:Authorization; acl:agentClass acl:AuthenticatedAgent;
             acl:accessTo <doc>; acl:mode acl:Append.
         [] a acl:Authorization; acl:agentClass foaf:Agent;
             acl:accessTo <doc>; acl:mode acl:Read.",
    );
    let a = access(&docs, "/doc", bob()).await;
    assert_eq!(a.user, Modes::READ | Modes::APPEND);
    assert_eq!(a.public, Modes::READ);
    let anon = access(&docs, "/doc", Requester::default()).await;
    assert_eq!(anon.user, Modes::READ);
    assert_eq!(anon.header_value(), "user=\"read\",public=\"read\"");
}

#[tokio::test]
async fn local_groups_match_their_members_only() {
    let docs = Docs::default()
        .with(
            "/doc.acl",
            "[] a acl:Authorization; acl:agentGroup </groups#team>, <https://elsewhere.example/g#x>;
                 acl:accessTo <doc>; acl:mode acl:Write.",
        )
        .with(
            "/groups",
            "<#team> a vcard:Group; vcard:hasMember <https://bob.example/profile#me>.",
        );
    assert_eq!(access(&docs, "/doc", bob()).await.user, Modes::WRITE);
    assert_eq!(access(&docs, "/doc", alice()).await.user, Modes::NONE);
    assert_eq!(
        access(&docs, "/doc", Requester::default()).await.user,
        Modes::NONE
    );
}

#[tokio::test]
async fn acl_resources_need_control_on_their_subject() {
    let docs = Docs::default().with(
        "/c/.acl",
        "[] a acl:Authorization; acl:agent <https://alice.example/profile#me>;
             acl:accessTo <./>; acl:default <./>; acl:mode acl:Control.
         [] a acl:Authorization; acl:agent <https://bob.example/profile#me>;
             acl:accessTo <./>; acl:default <./>; acl:mode acl:Read, acl:Write.",
    );
    assert_eq!(access(&docs, "/c/.acl", alice()).await.user, Modes::ALL);
    assert_eq!(access(&docs, "/c/.acl", bob()).await.user, Modes::NONE);
    assert_eq!(access(&docs, "/c/x.acl", alice()).await.user, Modes::ALL);
    // A description resource has its subject's modes.
    assert_eq!(
        access(&docs, "/c/x.meta", bob()).await.user,
        Modes::WRITE | Modes::READ
    );
}

#[tokio::test]
async fn client_and_issuer_conditions_must_all_hold() {
    let docs = Docs::default().with(
        "/doc.acl",
        "[] a acl:Authorization; acl:agent <https://alice.example/profile#me>;
             acl:accessTo <doc>; acl:mode acl:Read;
             acl:condition [ a acl:ClientCondition; acl:client <https://app.example/id> ],
                           [ a acl:IssuerCondition; acl:issuer <https://idp.example> ].
         [] a acl:Authorization; acl:agent <https://alice.example/profile#me>;
             acl:accessTo <doc>; acl:mode acl:Write;
             acl:condition [ a acl:ClientCondition; acl:client <https://other.example/id> ].
         [] a acl:Authorization; acl:agentClass foaf:Agent;
             acl:accessTo <doc>; acl:mode acl:Append;
             acl:condition [ a acl:ClientCondition; acl:clientClass foaf:Agent ],
                           [ a <https://example.org/UnknownCondition> ].",
    );
    let a = access(&docs, "/doc", alice()).await;
    assert_eq!(a.user, Modes::READ | Modes::APPEND);
    assert_eq!(a.public, Modes::APPEND);
    let other_issuer = Requester {
        issuer: Some("https://evil.example/"),
        ..alice()
    };
    assert_eq!(
        access(&docs, "/doc", other_issuer).await.user,
        Modes::APPEND
    );
}

#[tokio::test]
async fn client_groups_are_read_locally() {
    let docs = Docs::default()
        .with(
            "/doc.acl",
            "[] a acl:Authorization; acl:agentClass acl:AuthenticatedAgent;
                 acl:accessTo <doc>; acl:mode acl:Read;
                 acl:condition [ a acl:ClientCondition; acl:clientGroup </apps#ok> ].",
        )
        .with("/apps", "<#ok> vcard:hasMember <https://app.example/id>.");
    assert_eq!(access(&docs, "/doc", alice()).await.user, Modes::READ);
    assert_eq!(access(&docs, "/doc", bob()).await.user, Modes::NONE);
}

#[tokio::test]
async fn origins_restrict_only_in_strict_mode() {
    let docs = Docs::default().with(
        "/doc.acl",
        "[] a acl:Authorization; acl:agent <https://alice.example/profile#me>;
             acl:accessTo <doc>; acl:mode acl:Read, acl:Write.
         [] a acl:Authorization; acl:origin <https://app.example>;
             acl:accessTo <doc>; acl:mode acl:Read.",
    );
    let from = |origin| Requester {
        origin: Some(origin),
        ..alice()
    };
    let lax = Settings::default();
    let strict = Settings {
        strict_origin: true,
    };
    let rw = Modes::READ | Modes::WRITE;
    assert_eq!(
        access_with(&docs, "/doc", from("https://evil.example"), &lax)
            .await
            .user,
        rw
    );
    assert_eq!(
        access_with(&docs, "/doc", from("https://evil.example"), &strict)
            .await
            .user,
        Modes::NONE
    );
    assert_eq!(
        access_with(&docs, "/doc", from("https://app.example"), &strict)
            .await
            .user,
        Modes::READ
    );
    // The server's own origin and requests without Origin are not restricted.
    assert_eq!(
        access_with(&docs, "/doc", from("https://pod.example"), &strict)
            .await
            .user,
        rw
    );
    assert_eq!(access_with(&docs, "/doc", alice(), &strict).await.user, rw);
}

#[tokio::test]
async fn effective_acl_reports_where_it_was_found() {
    let docs = owner_root();
    let settings = Settings::default();
    let wac = Wac::new(&docs, BASE, &settings);
    let e = wac.effective_acl(&p("/a/b")).await.unwrap().unwrap();
    assert_eq!(e.acl, p("/.acl"));
    assert_eq!(e.subject, p("/"));
    assert!(e.inherited);
    let root = wac.effective_acl(&p("/")).await.unwrap().unwrap();
    assert!(!root.inherited);
}

#[tokio::test]
async fn unreadable_acl_is_an_error() {
    let docs = Docs::default().with("/doc.acl", "this is not turtle");
    let settings = Settings::default();
    let err = Wac::new(&docs, BASE, &settings)
        .access(&p("/doc"), &alice())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("/doc.acl"));
}

#[tokio::test]
async fn root_acl_must_grant_control_to_someone() {
    let docs = owner_root()
        .with(
            "/a/.acl",
            "[] a acl:Authorization; acl:accessTo <./>; acl:mode acl:Control.",
        )
        .with(
            "/b/.acl",
            "[] a acl:Authorization; acl:agentClass foaf:Agent; acl:accessTo <./>; acl:mode acl:Read.",
        );
    let docs = &docs;
    let graph = |path: &'static str| async move { docs.graph(&p(path)).await.unwrap().unwrap() };
    assert!(grants_control(&graph("/.acl").await, BASE));
    assert!(!grants_control(
        &graph("/a/.acl").await,
        "https://pod.example/a/"
    ));
    assert!(!grants_control(
        &graph("/b/.acl").await,
        "https://pod.example/b/"
    ));
}

#[test]
fn owner_acl_rejects_non_iris() {
    assert!(owner_acl("not an iri").is_none());
    assert!(owner_acl("https://a.example/#me> <x").is_none());
}

#[tokio::test]
async fn public_read_acl_lets_everyone_read_one_document() {
    let card = format!("{BASE}profile/card");
    let docs = owner_root().with("/profile/card.acl", &public_read_acl(ALICE, &card).unwrap());
    let a = access(&docs, "/profile/card", bob()).await;
    assert_eq!(a.user, Modes::READ);
    assert_eq!(a.public, Modes::READ);
    assert_eq!(
        access(&docs, "/profile/card", alice()).await.user,
        Modes::ALL
    );
    // Nothing else in the container is opened.
    assert_eq!(
        access(&docs, "/profile/other", bob()).await.user,
        Modes::NONE
    );
    assert!(public_read_acl("not an iri", &card).is_none());
    assert!(public_read_acl(ALICE, "card").is_none());
}

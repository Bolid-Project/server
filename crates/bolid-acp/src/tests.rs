use std::collections::HashMap;

use super::*;

const BASE: &str = "https://pod.example/";
const ALICE: &str = "https://alice.example/profile#me";
const BOB: &str = "https://bob.example/profile#me";
const APP: &str = "https://app.example/id";
const IDP: &str = "https://idp.example/";
const PREFIXES: &str = "@prefix acp: <http://www.w3.org/ns/solid/acp#>.\n\
                        @prefix acl: <http://www.w3.org/ns/auth/acl#>.\n\
                        @prefix ex: <https://example.org/>.\n";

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
            graph.insert(&triple.unwrap());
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
        client_id: Some(APP),
        issuer: Some(IDP),
        origin: None,
    }
}

fn bob() -> Requester<'static> {
    Requester {
        webid: Some(BOB),
        ..Requester::default()
    }
}

fn anonymous() -> Requester<'static> {
    Requester::default()
}

async fn access_with(docs: &Docs, settings: &Settings, path: &str, who: Requester<'_>) -> Access {
    Acp::new(docs, BASE, settings)
        .access(&p(path), &who)
        .await
        .unwrap()
}

async fn access(docs: &Docs, path: &str, who: Requester<'_>) -> Modes {
    access_with(docs, &Settings::default(), path, who)
        .await
        .user
}

/// An ACR whose single Access Control applies `policy` to the resource and,
/// with `member`, to its members.
fn acr(policy: &str, member: bool) -> String {
    let link = if member {
        "acp:accessControl <#c>; acp:memberAccessControl <#c>"
    } else {
        "acp:accessControl <#c>"
    };
    format!("<#acr> a acp:AccessControlResource; {link}.\n<#c> acp:apply <#p>.\n<#p> {policy}.\n")
}

#[tokio::test]
async fn owner_acr_gives_the_owner_everything_below() {
    let mut docs = Docs::default();
    docs.0.insert(p("/.acl"), owner_acr(ALICE).unwrap());
    assert_eq!(
        access(&docs, "/", alice()).await,
        Modes::READ | Modes::WRITE | Modes::CONTROL
    );
    assert_eq!(
        access(&docs, "/a/b.txt", alice()).await,
        Modes::READ | Modes::WRITE | Modes::CONTROL
    );
    assert_eq!(access(&docs, "/a/b.txt", bob()).await, Modes::NONE);
    // The ACR itself needs Control on its resource.
    assert_eq!(access(&docs, "/.acl", alice()).await, Modes::ALL);
    assert_eq!(access(&docs, "/.acl", bob()).await, Modes::NONE);
    assert!(owner_acr("not an iri").is_none());
}

#[tokio::test]
async fn no_acr_means_no_access() {
    assert_eq!(access(&Docs::default(), "/x", alice()).await, Modes::NONE);
}

#[tokio::test]
async fn member_access_controls_apply_to_members_only() {
    let docs = Docs::default().with(
        "/c/.acl",
        "<#acr> acp:memberAccessControl <#m>.\n<#m> acp:apply [ acp:allow acl:Read; acp:anyOf [ acp:agent acp:PublicAgent ] ].\n",
    );
    assert_eq!(access(&docs, "/c/", anonymous()).await, Modes::NONE);
    assert_eq!(access(&docs, "/c/x", anonymous()).await, Modes::READ);
    assert_eq!(access(&docs, "/c/d/y", anonymous()).await, Modes::READ);
}

#[tokio::test]
async fn own_and_inherited_policies_combine_and_deny_wins() {
    let docs = Docs::default()
        .with(
            "/.acl",
            &acr("acp:allow acl:Read, acl:Write; acp:allOf [ acp:agent ex:nobody, acp:AuthenticatedAgent ]", true),
        )
        .with(
            "/doc.acl",
            &acr(&format!("acp:deny acl:Write; acp:anyOf [ acp:agent <{BOB}> ]"), false),
        );
    assert_eq!(
        access(&docs, "/doc", alice()).await,
        Modes::READ | Modes::WRITE
    );
    // Write was denied, and Append was never allowed on its own.
    assert_eq!(access(&docs, "/doc", bob()).await, Modes::READ);
    assert_eq!(access(&docs, "/doc", anonymous()).await, Modes::NONE);
}

#[tokio::test]
async fn denying_append_rules_write_out() {
    let docs = Docs::default().with(
        "/doc.acl",
        &format!(
            "{}<#q> acp:deny acl:Append; acp:allOf [ acp:agent <{ALICE}> ].\n<#c> acp:apply <#q>.\n",
            acr("acp:allow acl:Read, acl:Write; acp:allOf [ acp:agent acp:PublicAgent ]", false)
        ),
    );
    assert_eq!(access(&docs, "/doc", alice()).await, Modes::READ);
    assert_eq!(
        access(&docs, "/doc", bob()).await,
        Modes::READ | Modes::WRITE
    );
}

#[tokio::test]
async fn policy_satisfaction_follows_all_any_none() {
    // allOf + anyOf + noneOf, ACP §6.4.
    let policy = format!(
        "acp:allow acl:Read; acp:allOf [ acp:agent acp:AuthenticatedAgent ]; \
         acp:anyOf [ acp:client <{APP}> ], [ acp:issuer ex:other ]; \
         acp:noneOf [ acp:agent <{BOB}> ]"
    );
    let docs = Docs::default().with("/doc.acl", &acr(&policy, false));
    assert_eq!(access(&docs, "/doc", alice()).await, Modes::READ);
    // Bob matches noneOf.
    let bob_with_app = Requester {
        client_id: Some(APP),
        ..bob()
    };
    assert_eq!(access(&docs, "/doc", bob_with_app).await, Modes::NONE);
    // No anyOf matcher satisfied.
    let carol = Requester {
        webid: Some("https://carol.example/#me"),
        ..Requester::default()
    };
    assert_eq!(access(&docs, "/doc", carol).await, Modes::NONE);
}

#[tokio::test]
async fn policies_without_all_or_any_are_never_satisfied() {
    let docs = Docs::default().with(
        "/doc.acl",
        &acr(
            "acp:allow acl:Read; acp:noneOf [ acp:agent ex:nobody ]",
            false,
        ),
    );
    assert_eq!(access(&docs, "/doc", alice()).await, Modes::NONE);
}

#[tokio::test]
async fn matchers_need_every_defined_attribute() {
    let both = format!("acp:allow acl:Read; acp:allOf [ acp:agent <{ALICE}>; acp:issuer <{IDP}> ]");
    let docs = Docs::default().with("/doc.acl", &acr(&both, false));
    assert_eq!(access(&docs, "/doc", alice()).await, Modes::READ);
    let other_issuer = Requester {
        issuer: Some("https://evil.example/"),
        ..alice()
    };
    assert_eq!(access(&docs, "/doc", other_issuer).await, Modes::NONE);

    // An empty matcher and a VC matcher are never satisfied.
    for matcher in ["[ ]", "[ acp:vc ex:Credential ]", "[ a acp:Matcher ]"] {
        let docs = Docs::default().with(
            "/doc.acl",
            &acr(&format!("acp:allow acl:Read; acp:allOf {matcher}"), false),
        );
        assert_eq!(
            access(&docs, "/doc", alice()).await,
            Modes::NONE,
            "{matcher}"
        );
    }
}

#[tokio::test]
async fn named_individuals_match_as_specified() {
    let cases = [
        ("acp:client acp:PublicClient", anonymous(), true),
        ("acp:client acp:AuthenticatedClient", anonymous(), false),
        ("acp:client acp:AuthenticatedClient", alice(), true),
        ("acp:issuer acp:PublicIssuer", anonymous(), true),
        ("acp:issuer acp:AuthenticatedIssuer", bob(), false),
        ("acp:issuer acp:AuthenticatedIssuer", alice(), true),
        ("acp:agent acp:AuthenticatedAgent", anonymous(), false),
        ("acp:agent acp:OwnerAgent", alice(), true),
        ("acp:agent acp:OwnerAgent", bob(), false),
        ("acp:agent acp:OwnerAgent", anonymous(), false),
        ("acp:agent acp:CreatorAgent", alice(), false),
    ];
    let settings = Settings {
        owners: vec![ALICE.to_owned()],
    };
    for (matcher, who, expected) in cases {
        let docs = Docs::default().with(
            "/doc.acl",
            &acr(
                &format!("acp:allow acl:Read; acp:allOf [ {matcher} ]"),
                false,
            ),
        );
        let got = access_with(&docs, &settings, "/doc", who).await.user;
        assert_eq!(
            got.contains(Modes::READ),
            expected,
            "{matcher} for {:?}",
            who.webid
        );
    }
}

#[tokio::test]
async fn public_access_is_computed_without_credentials() {
    let docs = Docs::default().with(
        "/doc.acl",
        &format!(
            "<#acr> acp:accessControl <#c>.\n<#c> acp:apply <#p>, <#q>.\n\
             <#p> acp:allow acl:Read; acp:anyOf [ acp:agent acp:PublicAgent ].\n\
             <#q> acp:allow acl:Write; acp:anyOf [ acp:agent <{ALICE}> ].\n"
        ),
    );
    let a = access_with(&docs, &Settings::default(), "/doc", alice()).await;
    assert_eq!(a.user, Modes::READ | Modes::WRITE);
    assert_eq!(a.public, Modes::READ);
    // Descriptions follow their resource.
    assert_eq!(
        access(&docs, "/doc.meta", alice()).await,
        Modes::READ | Modes::WRITE
    );
}

#[tokio::test]
async fn acr_nodes_naming_another_resource_are_ignored() {
    let docs = Docs::default().with(
        "/doc.acl",
        "<#acr> acp:resource <other>; acp:accessControl <#c>.\n\
         <#c> acp:apply [ acp:allow acl:Read; acp:anyOf [ acp:agent acp:PublicAgent ] ].\n",
    );
    assert_eq!(access(&docs, "/doc", anonymous()).await, Modes::NONE);
    let docs = Docs::default().with(
        "/doc.acl",
        "<#acr> acp:resource <doc>; acp:accessControl <#c>.\n\
         <#c> acp:apply [ acp:allow acl:Read; acp:anyOf [ acp:agent acp:PublicAgent ] ].\n",
    );
    assert_eq!(access(&docs, "/doc", anonymous()).await, Modes::READ);
}

#[test]
fn control_must_stay_granted() {
    let graph = |turtle: &str| {
        let mut g = Graph::new();
        let parser = oxttl::TurtleParser::new()
            .with_base_iri("https://pod.example/.acl")
            .unwrap();
        for t in parser.for_slice(format!("{PREFIXES}{turtle}").as_bytes()) {
            g.insert(&t.unwrap());
        }
        g
    };
    let root = "https://pod.example/";
    assert!(grants_control(&graph(&owner_acr(ALICE).unwrap()), root));
    assert!(!grants_control(
        &graph(&acr(
            "acp:allow acl:Read; acp:allOf [ acp:agent acp:PublicAgent ]",
            true
        )),
        root
    ));
    // Control with no matcher can never be satisfied.
    assert!(!grants_control(
        &graph(&acr("acp:allow acl:Control", true)),
        root
    ));
    // Only as a member Access Control: the root itself is not controlled.
    assert!(!grants_control(
        &graph(
            "<#acr> acp:memberAccessControl <#c>.\n<#c> acp:apply [ acp:allow acl:Control; acp:allOf [ acp:agent acp:PublicAgent ] ].\n"
        ),
        root
    ));
}

#[tokio::test]
async fn public_read_acr_lets_everyone_read_one_document() {
    let card = format!("{BASE}profile/card");
    let mut docs = Docs::default();
    docs.0.insert(p("/.acl"), owner_acr(ALICE).unwrap());
    docs.0.insert(
        p("/profile/card.acl"),
        public_read_acr(ALICE, &card).unwrap(),
    );
    assert_eq!(
        access(&docs, "/profile/card", anonymous()).await,
        Modes::READ
    );
    assert_eq!(access(&docs, "/profile/card", bob()).await, Modes::READ);
    assert_eq!(
        access(&docs, "/profile/card", alice()).await,
        Modes::READ | Modes::WRITE | Modes::CONTROL
    );
    assert_eq!(access(&docs, "/profile/other", bob()).await, Modes::NONE);
    assert!(public_read_acr("not an iri", &card).is_none());
    assert!(public_read_acr(ALICE, "card").is_none());
}

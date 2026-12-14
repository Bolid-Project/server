//! IRI constants for the RDF vocabularies used across the Solid specifications.
//!
//! Each module exposes `NS` (the namespace IRI as a `&str`) and one
//! [`NamedNodeRef`] constant per term. Using these constants instead of string
//! literals turns a typo in an IRI into a compile error.
//!
//! The term lists currently cover what the server needs for its first phases.
//! They will be generated from the published vocabulary documents once the
//! vocabulary tooling lands; until then, add terms here as features need them.

pub use oxrdf::NamedNodeRef;

/// Declares a vocabulary module with its namespace and terms.
///
/// `term_name => "localName"` lets a Rust identifier differ from the IRI's
/// local name (needed for names such as `type` or ones starting with a digit).
macro_rules! vocab {
    (
        $(#[$meta:meta])*
        $module:ident, $ns:literal, { $($ident:ident => $local:literal),* $(,)? }
    ) => {
        $(#[$meta])*
        pub mod $module {
            use super::NamedNodeRef;

            /// Namespace IRI of this vocabulary.
            pub const NS: &str = $ns;

            $(
                #[doc = concat!("`", $ns, $local, "`")]
                pub const $ident: NamedNodeRef<'static> =
                    NamedNodeRef::new_unchecked(concat!($ns, $local));
            )*

            /// Every term declared in this module.
            pub const ALL: &[NamedNodeRef<'static>] = &[$($ident),*];
        }
    };
}

vocab!(
    /// RDF syntax vocabulary.
    rdf, "http://www.w3.org/1999/02/22-rdf-syntax-ns#", {
        TYPE => "type",
        HTML => "HTML",
        LANG_STRING => "langString",
    }
);

vocab!(
    /// RDF Schema.
    rdfs, "http://www.w3.org/2000/01/rdf-schema#", {
        LABEL => "label",
        COMMENT => "comment",
        SEE_ALSO => "seeAlso",
    }
);

vocab!(
    /// XML Schema datatypes.
    xsd, "http://www.w3.org/2001/XMLSchema#", {
        STRING => "string",
        BOOLEAN => "boolean",
        INTEGER => "integer",
        DATE_TIME => "dateTime",
    }
);

vocab!(
    /// Linked Data Platform.
    ldp, "http://www.w3.org/ns/ldp#", {
        RESOURCE => "Resource",
        RDF_SOURCE => "RDFSource",
        NON_RDF_SOURCE => "NonRDFSource",
        CONTAINER => "Container",
        BASIC_CONTAINER => "BasicContainer",
        CONTAINS => "contains",
        INBOX => "inbox",
    }
);

vocab!(
    /// Solid terms.
    solid, "http://www.w3.org/ns/solid/terms#", {
        OIDC_ISSUER => "oidcIssuer",
        STORAGE_DESCRIPTION => "storageDescription",
        OWNER => "owner",
        PATCH => "Patch",
        INSERT_DELETE_PATCH => "InsertDeletePatch",
        WHERE => "where",
        INSERTS => "inserts",
        DELETES => "deletes",
        PUBLIC_TYPE_INDEX => "publicTypeIndex",
        PRIVATE_TYPE_INDEX => "privateTypeIndex",
        TYPE_INDEX => "TypeIndex",
        LISTED_DOCUMENT => "ListedDocument",
        UNLISTED_DOCUMENT => "UnlistedDocument",
        TYPE_REGISTRATION => "TypeRegistration",
        FOR_CLASS => "forClass",
        INSTANCE => "instance",
        INSTANCE_CONTAINER => "instanceContainer",
        COMMUNITY => "community",
    }
);

vocab!(
    /// Workspace (storage) vocabulary.
    pim, "http://www.w3.org/ns/pim/space#", {
        STORAGE => "Storage",
        STORAGE_PROP => "storage",
        PREFERENCES_FILE => "preferencesFile",
        CONFIGURATION_FILE => "ConfigurationFile",
    }
);

vocab!(
    /// Web Access Control.
    acl, "http://www.w3.org/ns/auth/acl#", {
        AUTHORIZATION => "Authorization",
        ACCESS_TO => "accessTo",
        DEFAULT => "default",
        AGENT => "agent",
        AGENT_CLASS => "agentClass",
        AGENT_GROUP => "agentGroup",
        AUTHENTICATED_AGENT => "AuthenticatedAgent",
        ORIGIN => "origin",
        DEFAULT_FOR_NEW => "defaultForNew",
        CONDITION => "condition",
        CLIENT_CONDITION => "ClientCondition",
        ISSUER_CONDITION => "IssuerCondition",
        CLIENT => "client",
        CLIENT_GROUP => "clientGroup",
        CLIENT_CLASS => "clientClass",
        ISSUER => "issuer",
        ISSUER_GROUP => "issuerGroup",
        MODE => "mode",
        READ => "Read",
        WRITE => "Write",
        APPEND => "Append",
        CONTROL => "Control",
    }
);

vocab!(
    /// Access Control Policy.
    acp, "http://www.w3.org/ns/solid/acp#", {
        ACCESS_CONTROL_RESOURCE => "AccessControlResource",
        ACCESS_CONTROL => "AccessControl",
        POLICY => "Policy",
        MATCHER => "Matcher",
        RESOURCE => "resource",
        ACCESS_CONTROL_PROP => "accessControl",
        MEMBER_ACCESS_CONTROL => "memberAccessControl",
        APPLY => "apply",
        ALLOW => "allow",
        DENY => "deny",
        ALL_OF => "allOf",
        ANY_OF => "anyOf",
        NONE_OF => "noneOf",
        AGENT => "agent",
        CLIENT => "client",
        ISSUER => "issuer",
        VC => "vc",
        PUBLIC_AGENT => "PublicAgent",
        AUTHENTICATED_AGENT => "AuthenticatedAgent",
        CREATOR_AGENT => "CreatorAgent",
        OWNER_AGENT => "OwnerAgent",
        PUBLIC_CLIENT => "PublicClient",
        AUTHENTICATED_CLIENT => "AuthenticatedClient",
        PUBLIC_ISSUER => "PublicIssuer",
        AUTHENTICATED_ISSUER => "AuthenticatedIssuer",
        ALWAYS_SATISFIED_RESTRICTION => "AlwaysSatisfiedRestriction",
        CONTEXT => "Context",
        ATTRIBUTE => "attribute",
        TARGET => "target",
        CREATOR => "creator",
        OWNER => "owner",
        GRANT => "grant",
        ACCESS_GRANT => "AccessGrant",
        ACCESS_MODE => "AccessMode",
        ACCESS_CONTROL_RESOURCE_PROP => "accessControlResource",
    }
);

vocab!(
    /// Solid Notifications.
    notify, "http://www.w3.org/ns/solid/notifications#", {
        SUBSCRIPTION => "subscription",
        CHANNEL => "channel",
        CHANNEL_TYPE => "channelType",
        WEB_SOCKET_CHANNEL_2023 => "WebSocketChannel2023",
        WEBHOOK_CHANNEL_2023 => "WebhookChannel2023",
        STREAMING_HTTP_CHANNEL_2023 => "StreamingHTTPChannel2023",
        EVENT_SOURCE_CHANNEL_2023 => "EventSourceChannel2023",
        LDN_CHANNEL_2023 => "LDNChannel2023",
        TOPIC => "topic",
        RECEIVE_FROM => "receiveFrom",
        SEND_TO => "sendTo",
        SENDER => "sender",
        FEATURE => "feature",
        STATE => "state",
        RATE => "rate",
        START_AT => "startAt",
        END_AT => "endAt",
        ACCEPT => "accept",
    }
);

vocab!(
    /// FOAF.
    foaf, "http://xmlns.com/foaf/0.1/", {
        AGENT => "Agent",
        PERSON => "Person",
        PERSONAL_PROFILE_DOCUMENT => "PersonalProfileDocument",
        NAME => "name",
        MAKER => "maker",
        PRIMARY_TOPIC => "primaryTopic",
        IS_PRIMARY_TOPIC_OF => "isPrimaryTopicOf",
    }
);

vocab!(
    /// vCard.
    vcard, "http://www.w3.org/2006/vcard/ns#", {
        GROUP => "Group",
        HAS_MEMBER => "hasMember",
        FN => "fn",
    }
);

vocab!(
    /// Activity Streams 2.0 (used for notification payloads).
    activity_streams, "https://www.w3.org/ns/activitystreams#", {
        ADD => "Add",
        CREATE => "Create",
        DELETE => "Delete",
        REMOVE => "Remove",
        UPDATE => "Update",
        OBJECT => "object",
        TARGET => "target",
        PUBLISHED => "published",
    }
);

vocab!(
    /// Dublin Core terms.
    dct, "http://purl.org/dc/terms/", {
        MODIFIED => "modified",
        CREATED => "created",
        TITLE => "title",
    }
);

vocab!(
    /// Solid Application Interoperability.
    interop, "http://www.w3.org/ns/solid/interop#", {
        AGENT_REGISTRY => "AgentRegistry",
        DATA_REGISTRY => "DataRegistry",
        ACCESS_GRANT => "AccessGrant",
        DATA_GRANT => "DataGrant",
        HAS_AUTHORIZATION_AGENT => "hasAuthorizationAgent",
        HAS_REGISTRY_SET => "hasRegistrySet",
    }
);

vocab!(
    /// Shape Trees.
    shape_trees, "https://w3id.org/shapetrees#", {
        SHAPE_TREE => "ShapeTree",
        MANAGER => "Manager",
        ASSIGNMENT => "Assignment",
        EXPECTS_TYPE => "expectsType",
        SHAPE => "shape",
        CONTAINS => "contains",
        REFERENCES => "references",
        REFERENCES_SHAPE_TREE => "referencesShapeTree",
        VIA_SHAPE_PATH => "viaShapePath",
        VIA_PREDICATE => "viaPredicate",
        RESOURCE => "Resource",
        CONTAINER => "Container",
        NON_RDF_RESOURCE => "NonRDFResource",
        HAS_ASSIGNMENT => "hasAssignment",
        ASSIGNS => "assigns",
        MANAGES => "manages",
        MANAGED_BY => "managedBy",
        HAS_ROOT_ASSIGNMENT => "hasRootAssignment",
        FOCUS_NODE => "focusNode",
        TARGET_SHAPE_TREE => "TargetShapeTree",
        FOCUS_NODE_LINK => "FocusNode",
    }
);

vocab!(
    /// W3C specification vocabulary, used by Solid specs to publish requirements.
    spec, "http://www.w3.org/ns/spec#", {
        REQUIREMENT => "requirement",
        REQUIREMENT_SUBJECT => "requirementSubject",
        REQUIREMENT_LEVEL => "requirementLevel",
        REQUIREMENT_REFERENCE => "requirementReference",
        STATEMENT => "statement",
        MUST => "MUST",
        MUST_NOT => "MUSTNOT",
        SHOULD => "SHOULD",
        SHOULD_NOT => "SHOULDNOT",
        MAY => "MAY",
        TEST_CASE => "testCase",
        TEST_SUITE => "testSuite",
    }
);

vocab!(
    /// W3C test description vocabulary.
    td, "http://www.w3.org/2006/03/test-description#", {
        TEST_CASE => "TestCase",
        EXPECTED_RESULTS => "expectedResults",
        REVIEW_STATUS => "reviewStatus",
    }
);

vocab!(
    /// Security Vocabulary (keys referenced by HttpSig `keyid`s).
    sec, "https://w3id.org/security#", {
        CONTROLLER => "controller",
        PUBLIC_KEY_JWK => "publicKeyJwk",
        JSON_WEB_KEY_2020 => "JsonWebKey2020",
        JSON_WEB_KEY => "JsonWebKey",
        MULTIKEY => "Multikey",
        VERIFICATION_METHOD => "verificationMethod",
        AUTHENTICATION => "authentication",
        ASSERTION_METHOD => "assertionMethod",
    }
);

vocab!(
    /// Cert ontology (WebID public keys).
    cert, "http://www.w3.org/ns/auth/cert#", {
        KEY => "key",
    }
);

vocab!(
    /// Evaluation and Report Language.
    earl, "http://www.w3.org/ns/earl#", {
        ASSERTION => "Assertion",
        TEST_RESULT => "TestResult",
        TEST => "test",
        RESULT => "result",
        OUTCOME => "outcome",
        SUBJECT => "subject",
        PASSED => "passed",
        FAILED => "failed",
        CANT_TELL => "cantTell",
        INAPPLICABLE => "inapplicable",
        UNTESTED => "untested",
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    fn modules() -> Vec<(&'static str, &'static [NamedNodeRef<'static>])> {
        vec![
            (rdf::NS, rdf::ALL),
            (rdfs::NS, rdfs::ALL),
            (xsd::NS, xsd::ALL),
            (ldp::NS, ldp::ALL),
            (solid::NS, solid::ALL),
            (pim::NS, pim::ALL),
            (acl::NS, acl::ALL),
            (acp::NS, acp::ALL),
            (sec::NS, sec::ALL),
            (cert::NS, cert::ALL),
            (notify::NS, notify::ALL),
            (foaf::NS, foaf::ALL),
            (vcard::NS, vcard::ALL),
            (activity_streams::NS, activity_streams::ALL),
            (dct::NS, dct::ALL),
            (interop::NS, interop::ALL),
            (shape_trees::NS, shape_trees::ALL),
            (spec::NS, spec::ALL),
            (td::NS, td::ALL),
            (earl::NS, earl::ALL),
        ]
    }

    #[test]
    fn every_term_is_a_valid_iri_in_its_namespace() {
        for (ns, terms) in modules() {
            assert!(!terms.is_empty(), "{ns} declares no terms");
            for term in terms {
                oxrdf::NamedNode::new(term.as_str())
                    .unwrap_or_else(|e| panic!("{term} is not a valid IRI: {e}"));
                assert!(term.as_str().starts_with(ns));
                assert!(term.as_str().len() > ns.len(), "{term} has no local name");
            }
        }
    }

    #[test]
    fn terms_expand_as_expected() {
        assert_eq!(ldp::CONTAINS.as_str(), "http://www.w3.org/ns/ldp#contains");
        assert_eq!(
            rdf::TYPE.as_str(),
            "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
        );
        assert_eq!(spec::MUST_NOT.as_str(), "http://www.w3.org/ns/spec#MUSTNOT");
    }
}

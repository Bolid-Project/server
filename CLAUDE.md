# CLAUDE.md

Guidance for Claude (and other agents) working in this repository.

## Goal

Bolid is a [Solid](https://solidproject.org/) pod server in Rust. The target is
**every specification listed on [solidproject.org/TR](https://solidproject.org/TR/)**
plus the RDF formats and vocabularies those specs use. Specs are implemented in
phases, but a spec that isn't implemented yet still has a place in the design,
a status in `spec/status.ttl`, and its tests reported as failing rather than
ignored.

Three rules hold for every change:

1. **Every normative requirement is tracked.** Requirements are extracted from
   the specs' RDFa into `spec/requirements/`, and `spec/status.ttl` records
   which ones we meet.
2. **Every RDF format and vocabulary the specs use is supported** at the
   parse/serialize level from phase 2, even before the feature that needs it.
3. **The official test suites run in CI on every commit.** A phase is done only
   when its suites pass. Never skip, disable or weaken a conformance check to
   get green.

The full phased plan lives at <https://claude.ai/artifact/1bMrAZrY5SD8gkGyJDwV77>.
In short:

| Phase | Scope |
| --- | --- |
| 0 | Workspace, HTTP skeleton, CI, conformance rig, `bolid-spec`, `bolid-vocab` |
| 1 | Plain LDP over files: GET/HEAD/PUT/POST/DELETE, containers, `Link`, ETags, conditional requests, OPTIONS |
| 2 | RDF parsing on write, content negotiation over Turtle, JSON-LD, N-Triples, N-Quads, TriG, N3, RDF/XML |
| 3 | PATCH: N3 Patch, then SPARQL Update |
| 4 | Solid-OIDC resource-server side (DPoP-bound tokens), WebID profile |
| 5 | WAC authorization, Type Indexes |
| 6 | Notifications Protocol and all channels, Solid-PREP |
| 7 | ACP (second authorization engine), HTTPSig authentication |
| 8 | Shape Trees, SAI |
| 9 | Solid DID method, app-level fixtures (Chat, ERP) |

Phases 6 to 9 each land as a separate crate behind a Cargo feature.

## Layout

| Path | What it is |
| --- | --- |
| `crates/bolid-server` | The `bolid` binary: axum app (`lib.rs`), LDP handlers (`ldp.rs`), authorization dispatch between WAC and ACP (`access.rs`), owner profile and Type Index bootstrap (`profile.rs`), CORS middleware (`cors.rs`), config (`config.rs`), entry point (`main.rs`), change events (`changes.rs`), notification endpoints and Solid-PREP (`notify.rs`, feature `notifications`), shape tree managers and validation (`shapetrees.rs`, feature `shapetrees`), HTTP tests in `tests/` |
| `crates/bolid-vocab` | IRI constants (`NamedNodeRef`) for the RDF vocabularies the specs use, declared with the `vocab!` macro |
| `crates/bolid-ldp` | Solid/LDP semantics independent of HTTP framework and storage: `ResourcePath` (slash semantics, auxiliary `.acl`/`.meta`/`.shapetree` paths), `Link`/`Allow` headers, conditional requests, `Accept` negotiation (`accept::choose`), `Slug` sanitising, container triples |
| `crates/bolid-rdf` | `Format` (the seven RDF syntaxes, strict media-type mapping) and `parse`/`serialize` of a `Document` (quads + prefixes) via `oxrdfio`. JSON-LD remote contexts are never fetched; `parse_with_contexts` takes contexts known in advance |
| `crates/bolid-auth` | `Authenticator::authenticate` turns `Authorization: DPoP` + `DPoP` headers into `Credentials` (`Anonymous` or `Agent { webid, client_id, issuer }`). Verifies the token (issuer keys via OpenID discovery, `aud` solid, `exp`, `cnf.jkt`, `webid`), the DPoP proof (key thumbprint, `htm`, `htu`, `iat` window, `ath` when present, `jti` replay) and the WebID's `solid:oidcIssuer`. Fetches go through the `Fetch` trait: `HttpFetch` allows https, or http on loopback only. Feature `testing` has a fake provider (`TestIdp`, `StubFetch`) |
| `crates/bolid-wac` | `Wac::access(path, Requester)` returns the modes granted to the requester and to the public (`Access`, rendered as `WAC-Allow`). Finds the effective ACL (own `.acl`, else nearest ancestor's `acl:default`), matches `acl:agent`/`agentClass`/local `agentGroup`, `acl:ClientCondition`/`IssuerCondition`, and `acl:origin` in strict mode only. ACL resources need Control on their subject. Reads documents through the `AclStore` trait; `owner_acl` and `grants_control` serve the root ACL |
| `crates/bolid-acp` | Access Control Policy (feature `acp`): `Acp::access(path, Requester)` gathers the effective Policies (own ACR's `acp:accessControl`, ancestors' `acp:memberAccessControl`), evaluates `allOf`/`anyOf`/`noneOf` Matchers on agent, client and issuer (`PublicAgent`, `AuthenticatedAgent`, `OwnerAgent`, ...; `acp:vc` never matches) and returns WAC's `Access`. `owner_acr` and `grants_control` serve the root ACR |
| `crates/bolid-httpsig` | HttpSig authentication (feature `httpsig`): `HttpSig::verify` checks an RFC 9421 signature named by `Authorization: HttpSig proof=<label>` (must cover `@method`, the target URI and `authorization`; `created` at most 5 min old), fetches the `keyid` URL (JSON `publicKeyJwk` + `controller`, or RDF `sec:` terms) and requires the controller WebID's profile to vouch for the key. Feature `testing` has `TestKey` |
| `crates/bolid-shapetrees` | Shape Trees (feature `shapetrees`): `ShapeTree::from_graph`, `Manager`/`Assignment` (read from a graph, written as Turtle), `Resolver` (loads trees and ShEx through the `Documents` trait; `validate`, `validate_contained`) and `shex`, a ShExC subset (`Schema::parse`, `conforms`) that refuses what it does not support |
| `crates/bolid-did` | The Solid DID method (feature `did`): `SolidDid` (`parse`, `url`, `from_url`: `did:solid:host:path` to `https://host/path` and back) and `validate(body, url)` of a DID document (DID Core context first, bundled as `DID_CONTEXT_DOCUMENT`; only DID Core properties; `id` is the DID of the URL, or has its path on plain-HTTP or ported dev pods). `DidError::Syntax` is 400, `Invalid` 422 |
| `crates/bolid-patch` | `Patch::parse` (by media type: `text/n3`, `application/sparql-update`), `Patch::effects` (reads/inserts/deletes, for WAC) and `Patch::apply` to an `oxrdf::Dataset`. `PatchError` maps to 415/400/422/409. N3 Patch `where` is evaluated as a SPARQL BGP with `spareval`; SPARQL LOAD/CLEAR/CREATE/DROP are refused (422) |
| `crates/bolid-notifications` | Solid Notifications and Solid-PREP independent of HTTP: `ChannelType` (the five 2023 channel types), `SubscriptionRequest::parse` (415/422 rules), `Event` (Activity Streams messages), the `Notifications` hub (`publish`, `subscribe`, `stream`, `remove`; channels in memory, push channels delivered by a task), and `prep` (Accept-Events negotiation, multipart framing). Reads topics through the `Topics` trait (WAC Read, current ETag) and pushes through `Deliver` |
| `crates/bolid-storage` | `FsStore`: containers are directories, documents are files; names are percent-encoded and metadata sits in `!meta` sidecars (`!` never appears in an encoded name); atomic writes |
| `crates/bolid-spec` | CLI that extracts spec requirements from RDFa and checks harness EARL reports against them |
| `justfile` | The development commands below as [`just`](https://just.systems/) recipes |
| `fixtures/apps/` | Shape trees and ShEx for the client-client specs (Solid Chat, Solid ERP), exercised by `crates/bolid-server/tests/apps.rs` |
| `spec/specs.txt` | The specs we track, one `<name> <IRI>` per line |
| `spec/requirements/` | Extracted requirement snapshots (generated, committed) |
| `spec/status.ttl` | Our status per requirement: `bolid:Implemented` / `bolid:NotApplicable` (default is planned) |
| `conformance/` | Scripts and config for the Solid Conformance Test Harness (CTH) |
| `conformance/expected-pass.txt` | CTH test cases that pass and must keep passing |
| `bolid.example.toml` | Example configuration file |
| `shell.nix` | Pinned Nix dev shell: Rust toolchain plus just, curl, jq and the Docker CLI |

Keep spec logic in library crates and keep `bolid-server` a thin HTTP layer.

## Commands

With Nix, run `nix-shell` first (or `nix-shell --run '<cmd>'`) to get the
pinned toolchain and script dependencies. To bump it, update the nixpkgs `rev`
and `sha256` in `shell.nix`.

The commands are [`just`](https://just.systems/) recipes in `justfile`
(`just` lists them). Keep the justfile and this section in sync.

Run these before every commit (`just fmt check`); CI runs the same ones with
`RUSTFLAGS=-D warnings`.

```sh
just fmt        # cargo fmt --all
just clippy     # workspace, then bolid-server with no optional feature and with each one alone
just test       # cargo test --workspace (or cargo test <args>: just test -p bolid-wac)
```

Coverage (the CI `Code coverage` job fails under 80% line coverage; never
lower the threshold, add tests instead):

```sh
just coverage   # needs cargo-llvm-cov + llvm-tools-preview
```

Run the server:

```sh
just run '<your WebID>'         # http://localhost:3000/, storage in ./data
just bootstrap '<your WebID>'   # writes bolid.toml from bolid.example.toml if missing, then runs with --config bolid.toml
```

Config precedence: defaults, then the TOML file from `--config`, then flags or
`BOLID_*` environment variables.

Conformance (needs Docker, `curl`, `jq`): `just conformance` builds a release
server, starts it with Alice as owner and `/test/` created, runs
`conformance/run.sh` and checks the report with `bolid-spec check`.

Refresh spec requirements (commit the diff, which means a spec changed):
`just requirements`.

## Conventions

- **Rust**: edition 2024, MSRV 1.85. `unsafe` is forbidden workspace-wide.
  Clippy `all` is on and warnings fail CI.
- **Dependencies** go in `[workspace.dependencies]` in the root `Cargo.toml`;
  member crates use `foo.workspace = true`. Every crate sets `[lints] workspace = true`.
- **Errors**: `thiserror` in library code, `anyhow` in binaries and tools.
- **Logging**: `tracing`, never `println!` in the server.
- **RDF documents** are stored as written. GET negotiates among all formats
  (stored format wins ties) and converts on the fly; converted
  representations get the stored ETag with a `-<format>` suffix, and write
  preconditions accept any representation's tag. RDF bodies that don't parse
  are rejected with 400; non-RDF media types (including `application/json`)
  are stored as opaque bytes.
- **PATCH** works on RDF documents only (409 otherwise) and on no container
  (409: containment is server-managed). A missing target is created as
  Turtle; an existing one keeps its stored format, and a patch that would add
  named graphs to a graph-only format is a 409.
- **Authentication** runs as middleware before every handler
  (`bolid-server/src/auth.rs`); handlers read the `Credentials` request
  extension. No `Authorization` header means anonymous. Invalid credentials
  are a 401 with
  `WWW-Authenticate: DPoP realm=..., algs=..., error=...`. `jsonwebtoken` is
  pinned to `~10.3` because later versions need Rust 1.88 (MSRV is 1.85).
- **Authorization** (WAC, or ACP with `[access] system = "acp"` /
  `--access-system acp`) runs in the handlers in `ldp.rs` through
  `access::Authorizer`, under the same
  lock as the operation: GET/HEAD need Read; PUT needs Write to replace and
  Append to create; POST needs Append on the container; PATCH needs Append
  to insert, Read for conditions and deletes, Write to delete; DELETE needs
  Write on the resource and its container. Denied: 401 with a DPoP challenge
  when anonymous, 403 otherwise. A missing target is a 404 only for callers
  with Read. ACL resources must be RDF and belong to an existing resource;
  the root ACL cannot be deleted and must keep granting Control. No root ACL
  means everything is denied: `--owner` writes one at startup. Tests build
  pods with a public root ACL (`Pod::new`) or Alice's (`WacPod`;
  `WacPod::open` takes a config, e.g. ACP with `bolid_acp::owner_acr`).
  When the owner's WebID is on the pod and `owner_issuer` is set, startup
  (`profile.rs`) also writes the WebID profile (public), `/settings/` (owner
  only: `prefs.ttl`, `privateTypeIndex.ttl`) and the public Type Index, never
  overwriting a document; their ACLs or ACRs come from
  `Authorizer::public_read_document` / `owner_document`. Under
  ACP the `.acl` auxiliary resources are Access Control Resources: they get
  `rel="type"` `acp:AccessControlResource` plus `acp:grant` and
  `acp:attribute` links instead of WAC's condition links. Tests build apps
  with `app_with_fetch`, which serves Solid-OIDC and HttpSig documents from a
  `StubFetch`.
- **RDF**: use the oxigraph family (`oxrdf`, `oxrdfio` over `oxttl`/`oxjsonld`/`oxrdfxml`,
  `spargebra`, `spareval`). Refer to IRIs through `bolid-vocab` constants, not
  string literals; add terms there when a feature needs them.
- **Tests**: HTTP behaviour is tested in-process with
  `tower::ServiceExt::oneshot` against `bolid_server::app` (see
  `crates/bolid-server/tests/http.rs`). Write tests from the spec text, and name
  the spec requirement they cover where there is one.
- **CORS** stays open (mirrored origin). Solid apps run on other origins and
  carry credentials in `Authorization`/`DPoP` headers, not cookies. Expose the
  headers clients need (`Link`, `ETag`, `WAC-Allow`, ...).

- **Notifications** (feature `notifications`, default on): every successful
  write calls `changes::publish` after the store changed (Create/Update/Delete
  on the resource, plus Add/Remove with the container as `target` for
  members). `/.well-known/solid` is the storage description;
  `/.notifications/<ChannelType>/` are the subscription services and
  `/.notifications/<ChannelType>/<token>` the channels (the token is the
  capability; DELETE unsubscribes). Subscribing and every delivered message
  need WAC Read on the topic. GET/HEAD responses advertise
  `Accept-Events: "prep"`; a GET asking for it streams `multipart/mixed`.
  Build with `--no-default-features` to check the server without it.

- **Shape Trees** (feature `shapetrees`, default on): a resource's manager
  is its `.shapetree` auxiliary resource (`AuxiliaryKind::ShapeTree`, same
  access as its subject), linked with `st:managedBy`/`st:manages`. Handlers
  call `shapetrees::before_write` (or `before_delete`) before touching the
  store and apply the returned `Pending` manager changes after it. Writing a
  manager plants added root assignments (validating the resource and its
  members recursively) and unplants removed ones; assignments planted from
  a parent cannot be edited or deleted on the member. Creating in a managed
  container runs Validate Contained Resource with the `TargetShapeTree` and
  `FocusNode` request links; failures are 422. Containers a write creates
  implicitly are validated and assigned too, from the nearest existing
  ancestor down (Chat clients PATCH day files into new `YYYY/MM/DD/`). Shape trees and schemas of
  this pod are read from the store, others through `Fetch`.

- **DID documents** (feature `did`, default on): a PUT or POST with
  `Content-Type: application/did+ld+json` is validated by
  `bolid_did::validate` in `check_rdf` (400/422), then stored as written and
  served as is: it is not converted to other RDF formats, and PATCH is a 409
  (did:solid updates replace the whole document). The DID of a pod resource
  comes from the base URL, so only an HTTPS base URL without port gives real
  `did:solid` DIDs.

### When a feature lands

1. Mark the requirements it satisfies `bolid:Implemented` in `spec/status.ttl`.
   From then on any failing CTH test referencing them breaks the build.
2. Add newly passing CTH test cases (CI lists them) to
   `conformance/expected-pass.txt`.
3. Update this file and `README.md` if the layout or commands changed.

## Conformance harness gotchas

- The CTH uses a Community Solid Server container as the IdP for the `alice`
  and `bob` test users (`conformance/create-users.sh`).
- The reports directory must be world-writable (`run.sh` handles it).
- Alice must own the pod (`--owner http://localhost:3001/alice/profile/card#me`)
  and `/test/` must exist before the run: CI creates it with `mkdir` in the
  storage root, since anonymous requests can no longer write.
- WAC tests use `retry until` on the expected status, so every failing one
  retries 3 times (~3 s) before failing.

# Bolid

A [Solid](https://solidproject.org/) pod server written in Rust.

The goal is to cover every specification on [solidproject.org/TR](https://solidproject.org/TR/),
delivered in phases, with the official conformance tests running on every commit.
This is **phase 9**, the last of the plan: LDP over the filesystem with RDF content negotiation,
PATCH, Solid-OIDC and HttpSig authentication, Web Access Control or Access
Control Policy, notifications, Shape Trees and the Solid DID method. You can create, read, replace and delete
resources and containers. RDF documents (Turtle, JSON-LD, N-Triples, N-Quads,
TriG, N3, RDF/XML) are checked for syntax on write, can be read back in any of
those formats through `Accept`, and can be patched with N3 Patch or SPARQL
Update. Clients presenting DPoP-bound Solid-OIDC tokens are identified by their
WebID, and invalid credentials get a 401. Every request is authorized with
[Web Access Control](https://solidproject.org/TR/wac): ACL resources (`.acl`)
grant modes to agents, groups and agent classes, resources inherit
`acl:default` Authorizations from their containers, and responses carry
`WAC-Allow`. Start the server with `--owner <your WebID>` the first time: it
writes a root ACL giving that WebID full control. Without a root ACL every
request is refused.

The owner's WebID can live on the pod itself. With `--owner
'<base URL>profile/card#me' --owner-issuer <your Solid-OIDC issuer>`, the
first start writes a public [WebID profile](https://solidproject.org/TR/webid-profile)
at `/profile/card` (naming the issuer, the storage, the public Type Index and
the preferences file) and the [Type Indexes](https://solidproject.org/TR/type-indexes)
under `/settings/`: `publicTypeIndex.ttl` readable by anyone,
`privateTypeIndex.ttl` and `prefs.ttl` for the owner only. Documents that
already exist are left alone.

Instead of WAC, a pod can use [Access Control Policy](https://solidproject.org/TR/acp)
(`--access-system acp`, feature `acp`): its `.acl` resources are then Access
Control Resources, and `--owner` writes a root ACR. Agents can also sign
requests with [HttpSig](https://solid.github.io/httpsig/) (feature `httpsig`):
an HTTP Message Signature whose `keyid` is the URL of a key that the agent's
WebID profile lists.

Clients can follow changes with the
[Solid Notifications Protocol](https://solidproject.org/TR/notifications-protocol):
`/.well-known/solid` (linked from every resource) lists one subscription
service per channel type (WebSocket, Streaming HTTP, EventSource, Webhook and
LDN), and subscribing needs Read on the topic. A GET with
`Accept-Events: "prep"` gets a [Solid-PREP](https://solid.github.io/solid-prep/protocol/)
response: the representation followed by notifications as they happen.
Notifications live behind the `notifications` Cargo feature, on by default;
channels are kept in memory and end when the server restarts.

[Shape Trees](https://shapetrees.org/TR/specification/) (feature
`shapetrees`, on by default) constrain a hierarchy of resources: every
resource links (`rel="https://w3id.org/shapetrees#managedBy"`) to its
`.shapetree` manager, and writing a root assignment there plants a shape tree
on the resource and its members. From then on new members must match a shape
tree the container's tree `st:contains` (expected type, label and ShEx shape),
and updates must keep matching, or the server answers 422. The ShEx support
covers the common ShExC subset (triple constraints, cardinalities, value sets,
node kinds, datatypes, `CLOSED`/`EXTRA`, shape references); schemas using
anything else are refused. This is the server side of
[SAI](https://solidproject.org/TR/sai), whose Authorization Agent runs
elsewhere.

Pods also host [`did:solid`](https://solid.github.io/did-method-solid/) DID
documents (feature `did`, on by default): a PUT of an
`application/did+ld+json` body to `https://pod.example/alice/did` must describe
`did:solid:pod.example:alice:did`, start its `@context` with the DID Core
context and use DID Core properties only; it is then served back as written,
replaced by the next PUT and deactivated by DELETE.

[`fixtures/apps/`](fixtures/apps/) holds shape trees for the app-level specs
([Solid Chat](https://solid.github.io/chat/) and
[Solid ERP](https://solid.github.io/erp/)): plant one on an app's folder and
the pod keeps the app's data in the shape the spec describes.

## Layout

| Path | What it is |
| --- | --- |
| `crates/bolid-server` | The `bolid` binary: axum app, configuration, logging |
| `crates/bolid-vocab` | IRI constants for the RDF vocabularies the Solid specs use |
| `crates/bolid-ldp` | Solid/LDP semantics: paths and slash rules, `Link` headers, preconditions, `Accept` negotiation, `Slug` |
| `crates/bolid-auth` | Solid-OIDC authentication: DPoP-bound access tokens, DPoP proofs, WebID issuer checks |
| `crates/bolid-acp` | Access Control Policy: effective policies, matchers, granted modes |
| `crates/bolid-httpsig` | HttpSig authentication: HTTP Message Signatures with `keyid` URLs |
| `crates/bolid-did` | The Solid DID method: `did:solid` identifiers, URL mapping and DID document validation |
| `crates/bolid-shapetrees` | Shape Trees: shape tree documents, managers, a ShExC subset and the validation algorithms |
| `crates/bolid-wac` | Web Access Control: effective ACL, Authorization matching, access modes |
| `crates/bolid-notifications` | Notification channels, subscription requests, the event hub and Solid-PREP framing |
| `crates/bolid-patch` | N3 Patch and SPARQL Update applied to an RDF dataset |
| `crates/bolid-rdf` | Parsing and serialization of every RDF format the Solid specs use |
| `crates/bolid-storage` | Filesystem storage for resources and their metadata |
| `crates/bolid-spec` | Extracts spec requirements from RDFa and checks harness results against them |
| `spec/` | Spec list, extracted requirements, and our implementation status per requirement |
| `conformance/` | Scripts and config to run the Solid Conformance Test Harness |

## Development environment

With Nix, `nix-shell` gives you the pinned Rust toolchain (cargo, rustc,
rustfmt, clippy, rust-analyzer) plus [`just`](https://just.systems/), curl, jq
and the Docker CLI used by the conformance scripts. Conformance runs still need
a Docker daemon on the host.

Common commands are `just` recipes (run `just` to list them): `just check`
runs formatting, clippy and the tests like CI, `just run '<WebID>'` starts a
server, `just bootstrap '<WebID>'` writes a local `bolid.toml` from
`bolid.example.toml` and starts the server with it, `just coverage` and `just conformance` run the CI's other jobs.

## Running the server

```sh
cargo run -p bolid-server -- --bind 127.0.0.1:3000 --base-url http://localhost:3000/ \
  --storage-root ./data --owner 'https://you.example/profile/card#me'
```

Configuration comes from defaults, then an optional TOML file (`--config`, see
[`bolid.example.toml`](bolid.example.toml)), then flags or `BOLID_*` environment variables.

## Testing

```sh
cargo test --workspace
```

### Coverage

CI measures line coverage with [`cargo-llvm-cov`](https://github.com/taiki-e/cargo-llvm-cov),
keeps the HTML, LCOV and Cobertura reports as the `coverage` artifact and shows a
summary on the job page. The job fails under 80% line coverage, and pull requests
need it to pass. To check locally:

```sh
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov --locked
cargo llvm-cov --workspace --html --open
```

### Conformance

CI runs the [Solid Conformance Test Harness](https://github.com/solid-contrib/conformance-test-harness)
against the built server. A Community Solid Server container acts as the identity provider
for the test users `alice` and `bob`. To run it locally you need Docker, `curl` and `jq`:

```sh
cargo build --release -p bolid-server -p bolid-spec
mkdir -p data/test   # the harness works in /test/
target/release/bolid --storage-root data --owner 'http://localhost:3001/alice/profile/card#me' &
conformance/run.sh
target/release/bolid-spec check --requirements spec/requirements/*.ttl --report reports/report.ttl
```

`bolid-spec check` fails the build when:

- a test listed in `conformance/expected-pass.txt` no longer passes, or
- a requirement marked `bolid:Implemented` in `spec/status.ttl` has a failing test.

When tests start passing, CI lists them; add them to `conformance/expected-pass.txt`
so they are protected from regressions.

The harness user `alice` must own the pod (`--owner` above), and `/test/`
must exist before the run, since only alice may create it.

### Spec requirements

Solid specs publish their requirements as RDFa (`spec:requirement`, see
[Solid QA](https://solidproject.org/ED/qa)). `spec/update-requirements.sh` fetches every
spec in `spec/specs.txt` and writes its requirements to `spec/requirements/<name>.ttl`.
CI regenerates them and warns when they differ from the committed copy, which means a
spec changed.

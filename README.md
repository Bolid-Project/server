# Bolid

A [Solid](https://solidproject.org/) pod server written in Rust.

The goal is to cover every specification on [solidproject.org/TR](https://solidproject.org/TR/),
delivered in phases, with the official conformance tests running on every commit.
This is **phase 0**: the workspace, an HTTP skeleton and the test rig. The server
does not store data or authenticate anyone yet.

## Layout

| Path | What it is |
| --- | --- |
| `crates/bolid-server` | The `bolid` binary: axum app, configuration, logging |
| `crates/bolid-vocab` | IRI constants for the RDF vocabularies the Solid specs use |
| `crates/bolid-spec` | Extracts spec requirements from RDFa and checks harness results against them |
| `spec/` | Spec list, extracted requirements, and our implementation status per requirement |
| `conformance/` | Scripts and config to run the Solid Conformance Test Harness |

## Development environment

With Nix, `nix-shell` gives you the pinned Rust toolchain (cargo, rustc,
rustfmt, clippy, rust-analyzer) plus curl, jq and the Docker CLI used by the
conformance scripts. Conformance runs still need a Docker daemon on the host.

## Running the server

```sh
cargo run -p bolid-server -- --bind 127.0.0.1:3000 --base-url http://localhost:3000/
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
target/release/bolid &
conformance/run.sh
target/release/bolid-spec check --requirements spec/requirements/*.ttl --report reports/report.ttl
```

`bolid-spec check` fails the build when:

- a test listed in `conformance/expected-pass.txt` no longer passes, or
- a requirement marked `bolid:Implemented` in `spec/status.ttl` has a failing test.

When tests start passing, CI lists them; add them to `conformance/expected-pass.txt`
so they are protected from regressions.

Until phase 1 lands, the harness stops while preparing the server (it needs ACL
discovery on the test container), so it produces no report yet. That is expected.

### Spec requirements

Solid specs publish their requirements as RDFa (`spec:requirement`, see
[Solid QA](https://solidproject.org/ED/qa)). `spec/update-requirements.sh` fetches every
spec in `spec/specs.txt` and writes its requirements to `spec/requirements/<name>.ttl`.
CI regenerates them and warns when they differ from the committed copy, which means a
spec changed.

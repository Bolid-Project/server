# Bolid's development commands. Run `just` to list them.
# With Nix, `nix-shell` provides `just` and everything the recipes call.

# Owner of the pod the conformance harness tests (a CSS test user).
conformance_owner := "http://localhost:3001/alice/profile/card#me"

# List the recipes.
default:
    @just --list

# Everything CI checks before a commit: formatting, lints, tests.
check: fmt-check clippy test

# Format the code.
fmt:
    cargo fmt --all

# Check formatting without changing files.
fmt-check:
    cargo fmt --all --check

# Clippy on the workspace, and on bolid-server with each optional feature alone.
clippy:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy -p bolid-server --all-targets --no-default-features -- -D warnings
    features=$(cargo metadata --no-deps --format-version 1 \
        | jq -r '.packages[] | select(.name == "bolid-server") | .features | keys[] | select(. != "default")')
    for feature in $features; do
        echo "clippy: bolid-server --features $feature"
        cargo clippy -p bolid-server --all-targets --no-default-features --features "$feature" -- -D warnings
    done

# Run the workspace tests, or `cargo test` with the given arguments (e.g. `just test -p bolid-wac`).
test *args:
    cargo test {{ if args == "" { "--workspace" } else { args } }}

# Line coverage; CI fails under 80%.
coverage:
    cargo llvm-cov --workspace --summary-only --fail-under-lines 80

# Write bolid.toml from bolid.example.toml with the given owner (if missing), create the storage dir, start the server.
bootstrap owner storage="data":
    #!/usr/bin/env bash
    set -euo pipefail
    if [ ! -f bolid.toml ]; then
        sed -e 's|^# owner = .*|owner = "{{owner}}"|' \
            -e 's|^root = .*|root = "{{storage}}"|' \
            bolid.example.toml > bolid.toml
        echo "wrote bolid.toml (owner: {{owner}})"
    else
        echo "bolid.toml already exists, keeping it"
    fi
    mkdir -p "{{storage}}"
    cargo run -p bolid-server -- --config bolid.toml

# Run the server on http://localhost:3000/ for the given owner WebID.
run owner storage="./data" *args:
    cargo run -p bolid-server -- --bind 127.0.0.1:3000 --base-url http://localhost:3000/ --storage-root {{storage}} --owner '{{owner}}' {{args}}

# Run the Solid Conformance Test Harness against a release build (needs Docker).
conformance storage="./data":
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --release -p bolid-server -p bolid-spec
    mkdir -p "{{storage}}/test"
    target/release/bolid --storage-root "{{storage}}" --owner '{{conformance_owner}}' &
    bolid=$!
    trap 'kill $bolid' EXIT
    conformance/run.sh
    target/release/bolid-spec check --requirements spec/requirements/*.ttl --report reports/report.ttl

# Refresh the requirements extracted from the specs (commit the diff).
requirements:
    cargo build -p bolid-spec
    spec/update-requirements.sh target/debug/bolid-spec

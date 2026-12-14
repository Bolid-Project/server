# Development environment for Bolid.
#
#   nix-shell            # enter the shell
#   nix-shell --run 'cargo test --workspace'
#
# Gives you everything CI uses: the Rust toolchain (cargo, rustc, rustfmt,
# clippy, rust-analyzer), `just` for the justfile recipes, and the tools the
# conformance and spec scripts call (bash, curl, jq, docker CLI). Conformance runs also need a Docker daemon,
# which Nix cannot provide: run it from your system.
#
# nixpkgs is pinned so everyone gets the same toolchain. To bump it, pick a
# newer nixos-* commit and update `rev` and `sha256` (run
# `nix-prefetch-url --unpack <url>` to get the hash).
{
  pkgs ? import (fetchTarball {
    # nixos-26.05, 2026-12-11
    url = "https://github.com/NixOS/nixpkgs/archive/d80303f81960ce9fb2a936d5346dc2d84b847b6f.tar.gz";
    sha256 = "0szvswr9q98a1ia1nsjb7jwxlh6bq5r05qc2x9mvjx6hp8swm9x8";
  }) { },
}:

pkgs.mkShell {
  packages = with pkgs; [
    # Rust: build, lint, test (Cargo.toml needs rustc >= 1.85, edition 2024)
    cargo
    rustc
    rustfmt
    clippy
    rust-analyzer

    # justfile recipes
    just

    # conformance/run.sh, conformance/create-users.sh, spec/update-requirements.sh
    bashInteractive
    curl
    jq
    docker-client
  ];

  # Lets rust-analyzer jump into the standard library sources.
  RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
}

#!/bin/bash
# Rebuild static/wasm/pow.wasm, the proof-of-work solver the browser runs.
#
# The result is committed. The production container builds the server with a plain
# `cargo build --release` and has no WebAssembly toolchain, so the module has to be in
# the repository rather than produced at deploy time. Run this, and commit the result,
# whenever pow/core or pow/wasm changes; `cargo test` runs the committed module against
# the server's verifier and fails if the two have drifted apart.
#
# Needs the wasm32 target once:  rustup target add wasm32-unknown-unknown
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# No target features are enabled beyond the toolchain's defaults. In particular not
# simd128: it was measured to make no difference to this code, and requiring it would
# lock out browsers that lack it for nothing.
cargo build \
    --manifest-path "$repo_root/pow/wasm/Cargo.toml" \
    --target wasm32-unknown-unknown \
    --release \
    --locked

mkdir -p "$repo_root/static/wasm"
cp "$repo_root/pow/wasm/target/wasm32-unknown-unknown/release/crackstation_pow_wasm.wasm" \
    "$repo_root/static/wasm/pow.wasm"

ls -l "$repo_root/static/wasm/pow.wasm"

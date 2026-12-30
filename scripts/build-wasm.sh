#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

CARGO_HOME_EFF="${CARGO_HOME:-$HOME/.cargo}"
TARGET_DIR_EFF="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
mkdir -p "$TARGET_DIR_EFF"
TARGET_DIR_EFF="$(cd "$TARGET_DIR_EFF" && pwd)"
export CARGO_TARGET_DIR="$TARGET_DIR_EFF"
export CARGO_NET_OFFLINE=true

RUSTFLAGS="-C link-arg=--stack-first -C link-arg=-z -C link-arg=stack-size=4194304 -C link-arg=--initial-memory=62914560 -C link-arg=--max-memory=67108864 --remap-path-prefix=$REPO_ROOT=. --remap-path-prefix=$TARGET_DIR_EFF=/target --remap-path-prefix=$CARGO_HOME_EFF=/cargo --remap-path-prefix=$HOME=/user" \
  cargo build --package tricolor-wasm --target wasm32-unknown-unknown --release --offline --locked

mkdir -p "$REPO_ROOT/web/public"
cp "$TARGET_DIR_EFF/wasm32-unknown-unknown/release/tricolor_wasm.wasm" "$REPO_ROOT/web/public/tricolor_wasm.wasm"

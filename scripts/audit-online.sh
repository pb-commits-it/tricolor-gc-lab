#!/usr/bin/env bash
# Opt-in networked supply-chain advisory check (kept strictly separate from offline verify.sh).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if command -v cargo-deny >/dev/null 2>&1; then
  cargo deny check advisories bans licenses sources
else
  echo "note: cargo-deny is not installed; skipping Rust advisory check" >&2
fi

npm --prefix "$REPO_ROOT/web" audit

#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLONE_TMP="$(mktemp -d "${TMPDIR:-/tmp}/tricolor-clean-clone.XXXXXX")"

cleanup() {
  rm -rf "$CLONE_TMP"
}
trap cleanup EXIT

git clone --no-hardlinks "$REPO_ROOT" "$CLONE_TMP/tricolor-gc-lab"

if [ -z "${CARGO_TARGET_DIR:-}" ]; then
  export CARGO_TARGET_DIR="$CLONE_TMP/target"
fi

"$CLONE_TMP/tricolor-gc-lab/scripts/verify.sh"

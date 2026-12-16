#!/usr/bin/env bash
# massa_core has no CI yet: this is the reference set of checks.
#   tools/check.sh quick   fmt + clippy
#   tools/check.sh         everything below
set -euo pipefail
cd "$(dirname "$0")/.."
export RUSTFLAGS="--deny warnings" # as massa's CI does, for every command
run() { echo; echo "== $*"; "$@"; }

run cargo fmt --all --check
run cargo clippy --no-deps --all-targets
[ "${1:-}" = quick ] && { echo; echo "quick checks passed"; exit 0; }
run cargo test --workspace --all-features
run cargo doc --no-deps
echo; echo "all checks passed on $(git rev-parse --short HEAD)"

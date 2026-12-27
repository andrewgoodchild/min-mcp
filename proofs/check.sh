#!/usr/bin/env bash
# Translates each proved Rust file to Lean again, checks that the result is what is
# committed, and checks every proof. Run setup.sh once before.
# usage: check.sh [name ...], where a name is a folder here, such as `scopes`.
set -euo pipefail
cd "$(dirname "$0")"
. ./env.sh
[ $# -gt 0 ] || set -- $(for f in */Cargo.toml; do dirname "$f"; done)
stale=0
for name in "$@"; do
  sum() { cat "$name"/proofs/lean/*/Extraction/*.lean | shasum -a 256; }
  before=$(sum)
  (cd "$name" && cargo-hax hax into lean)
  [ "$before" = "$(sum)" ] || { stale=1; echo "NOTE: the Rust behind $name has changed since it was last translated; commit the new translation."; }
  (cd "$name/proofs/lean" && lake build)
  ./fresh.sh --record "$name"
done
echo "All theorems checked."
[ -z "${CI:-}" ] || exit $stale

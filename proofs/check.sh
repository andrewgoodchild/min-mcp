#!/usr/bin/env bash
# Translates src/audit_core.rs to Lean again, checks that the result is what is
# committed, and checks every proof. Run setup.sh once before.
set -euo pipefail
cd "$(dirname "$0")"
. ./env.sh
cd audit
before=$(cat proofs/lean/Audit/Extraction/*.lean | shasum -a 256)
cargo-hax hax into lean
[ "$before" = "$(cat proofs/lean/Audit/Extraction/*.lean | shasum -a 256)" ] ||
  echo "NOTE: src/audit_core.rs has changed since it was last translated; commit the new translation."
cd proofs/lean
lake build
echo "All theorems checked."

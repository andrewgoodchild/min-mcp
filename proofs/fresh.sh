#!/usr/bin/env bash
# Fails if anything a proof rests on has changed since check.sh last passed: the
# Rust, its translation, or the proofs. Needs none of the proof tools, so CI runs
# it on every change. It doesn't check the proofs; check.sh does, and then records
# what it checked.
# usage: fresh.sh [--record name ...]
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
sums() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
core() { sed -n 's|^path = "../../\(src/.*_core\.rs\)"|\1|p' "proofs/$1/Cargo.toml"; }
inputs() {
  { core "$1"; echo proofs/setup.sh; git ls-files -co --exclude-standard "proofs/$1" proofs/common; } |
    grep -v '/checked\.sha256$' | sort -u | while read -r f; do [ ! -e "$f" ] || sums "$f"; done
}
if [ "${1:-}" = --record ]; then
  shift
  for name in "$@"; do inputs "$name" > "proofs/$name/checked.sha256"; done
  exit
fi
bad=0 proved=""
for toml in proofs/*/Cargo.toml; do
  name=$(basename "$(dirname "$toml")")
  proved="$proved $(core "$name")"
  if ! changed=$(diff "proofs/$name/checked.sha256" <(inputs "$name") 2>&1); then
    bad=1
    echo "$name: changed since its proofs were last checked:"
    echo "$changed" | sed -n 's/^[<>] [0-9a-f]*  /  /p' | sort -u
  fi
done
for f in src/*_core.rs; do
  case " $proved " in *" $f "*) ;; *) bad=1; echo "$f has no proof under proofs/" ;; esac
done
[ $bad = 0 ] || { echo "Run proofs/check.sh and commit what it writes."; exit 1; }
echo "Nothing has changed since the proofs were last checked."

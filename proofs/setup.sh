#!/usr/bin/env bash
# Installs the proof tools into proofs/.tools: about 15 GB with Lean's library,
# and nothing outside this folder. Needs rustup, elan, git and curl.
set -euo pipefail
cd "$(dirname "$0")"
. ./env.sh
VERSION=0.5.1
case "$(uname -sm)" in
  "Darwin arm64") P=aarch64-apple-darwin SHA=fd7716eb410bcdf67b63e54da6857ba523f303c26c5f8fa9f8dcf0c06f91f9f1 ;;
  "Linux aarch64") P=aarch64-unknown-linux-gnu SHA=618e430d96a855bfa2fca1a68354c343e9931c5b9d623e29167ccdcb048ac8e3 ;;
  "Linux x86_64") P=x86_64-unknown-linux-gnu SHA=5ac30d212d682b9e4f83ae7de3611b03a9e1eb716a7c308909c166418e3941a9 ;;
  *) echo "hax has no build for $(uname -sm)" >&2; exit 1 ;;
esac
mkdir -p "$T/packages" "$T/bin" "$T/dl" "$RUSTUP_HOME" "$CARGO_HOME" "$ELAN_HOME"
if [ ! -x "$T/bin/cargo-hax" ]; then
  F="$T/dl/cargo-hax-$P.tar.zst"
  curl -fsSL -o "$F" "https://github.com/pereq-dev/hax/releases/download/cargo-hax-v$VERSION/cargo-hax-$P.tar.zst"
  [ "$( (shasum -a 256 "$F" 2>/dev/null || sha256sum "$F") | cut -d' ' -f1)" = "$SHA" ] || { echo "checksum mismatch: $F" >&2; exit 1; }
  tar -xf "$F" -C "$T/dl"
  find "$T/dl" -name cargo-hax -type f -exec cp {} "$T/bin/" \;
fi
rustup toolchain install stable --profile minimal --no-self-update
rustup default stable
(cd audit && cargo-hax hax tools install)
(cd audit/proofs/lean && lake exe cache get)

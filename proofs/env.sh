# Source this: keeps the proof tools and all they download inside proofs/.tools.
T="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)/.tools"
export XDG_CACHE_HOME="$T/cache" ELAN_HOME="$T/elan" RUSTUP_HOME="$T/rustup" CARGO_HOME="$T/cargo" MATHLIB_CACHE_DIR="$T/cache/mathlib"
export PATH="$T/bin:$PATH"

#!/bin/sh
# Translates crates/ome-arith to Lean with Charon and Aeneas.
#
#   tools/aeneas/translate.sh <directory that holds the charon and aeneas programs> [--check]
#
# With `--check` nothing in lean/ is touched: the crate is translated into
# target/tmp/aeneas-check and compared with lean/OmeArith. The script fails if
# they differ, that is, if the Rust source was changed without translating it
# again (the proofs in lean/OmeVerified would then be about old code).
#
# <directory> is either `<work>/aeneas/charon/bin` plus `<work>/aeneas/bin` put
# together by build-from-source.sh (pass `<work>/aeneas` and the script finds
# both), or an unpacked official release archive (charon, charon-driver and
# aeneas side by side).
#
# Output: lean/OmeArith/Types.lean and lean/OmeArith/Funs.lean (generated; do
# not edit by hand). The crate is translated WITHOUT its `k256` feature, so
# Charon sees a crate with no dependencies and the `Field` trait stays abstract.
#
# `-loops-to-rec` turns each Rust loop into a recursive Lean function, the form
# the Aeneas documentation recommends when proofs are to be written.
set -eu

TOOLS="${1:?usage: translate.sh <tools directory> [--check]}"
MODE="${2:-write}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

if [ -x "$TOOLS/charon/bin/charon" ]; then
  CHARON="$TOOLS/charon/bin/charon"
  AENEAS="$TOOLS/bin/aeneas"
else
  CHARON="$TOOLS/charon"
  AENEAS="$TOOLS/aeneas"
fi

if [ "$MODE" = "--check" ]; then
  rm -rf "$ROOT/target/tmp/aeneas-check"
  OUT="$ROOT/target/tmp/aeneas-check/OmeArith"
else
  OUT="$ROOT/lean/OmeArith"
fi
LLBC="$ROOT/target/tmp/ome_arith.llbc"
mkdir -p "$OUT" "$ROOT/target/tmp"

# 1. Rust -> LLBC (Charon runs cargo with its own compiler driver).
(cd "$ROOT/crates/ome-arith" && "$CHARON" cargo --preset=aeneas --dest-file "$LLBC")

# 2. LLBC -> Lean.
"$AENEAS" -backend lean -split-files -loops-to-rec -dest "$OUT" "$LLBC"

if [ "$MODE" = "--check" ]; then
  if diff -r "$OUT" "$ROOT/lean/OmeArith"; then
    echo "OK: lean/OmeArith is the translation of the current Rust source."
  else
    echo "STALE: lean/OmeArith differs from the translation of the current Rust source." >&2
    exit 1
  fi
else
  ls -la "$OUT"
fi

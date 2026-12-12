#!/bin/sh
# Line coverage of ome-core and ome-arith reached by the corpus of the given
# targets together (needs the rustup component llvm-tools). Every input of each
# corpus is run once, so the two ECDSA key generation session targets take
# several minutes each.
#
#   ./coverage.sh net_eddsa_sign raw_eddsa_sign ...
set -eu
cd "$(dirname "$0")"
toolchain="nightly-2026-11-25"
host="$(rustc +$toolchain -vV | sed -n 's/^host: //p')"
tools="$(rustc +$toolchain --print sysroot)/lib/rustlib/$host/bin"
bins="target/$host/coverage/$host/release"
objects=""
profiles=""
for target in "$@"; do
    echo "coverage run: $target" >&2
    cargo +$toolchain fuzz coverage -s none "$target" >/dev/null 2>&1
    objects="$objects -object $bins/$target"
    profiles="$profiles coverage/$target/coverage.profdata"
done
# shellcheck disable=SC2086
"$tools/llvm-profdata" merge -sparse $profiles -o coverage/merged.profdata
# shellcheck disable=SC2086
"$tools/llvm-cov" report $objects -instr-profile=coverage/merged.profdata \
    --ignore-filename-regex='(/\.cargo/|/rustc/|/fuzz/|/library/)'

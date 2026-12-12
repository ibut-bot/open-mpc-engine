#!/bin/sh
# Runs one fuzz target for a number of seconds with the options this project
# uses for it. See README.md.
#
#   ./run.sh <target> <seconds> [asan|none]
#
# Environment: OME_FUZZ_LOGS (folder for the log, default: a temporary folder),
# OME_FUZZ_STRICT (see README.md, "Documented limits"), OME_FUZZ_REAL_BASE_OT
# (ECDSA key generation targets without the test hook, about 100 times slower).
set -eu
target="$1"
seconds="$2"
sanitizer="${3:-none}"
toolchain="+nightly-2026-11-25"
cd "$(dirname "$0")"

# Longest useful input, and how long one input may take before it counts as a hang.
case "$target" in
    codec_reader)      opts="-max_len=512 -timeout=5 -malloc_limit_mb=256" ;;
    envelope)          opts="-max_len=4096 -timeout=5 -malloc_limit_mb=256" ;;
    arith)             opts="-max_len=4096 -timeout=5 -malloc_limit_mb=256" ;;
    setup)             opts="-max_len=2048 -timeout=20 -malloc_limit_mb=512" ;;
    keyshare_ecdsa)    opts="-max_len=60000 -timeout=20 -malloc_limit_mb=512" ;;
    keyshare_eddsa)    opts="-max_len=2048 -timeout=20 -malloc_limit_mb=512" ;;
    primitives)        opts="-max_len=64 -timeout=20" ;;
    raw_ecdsa_keygen)  opts="-max_len=200000 -timeout=60" ;;
    raw_ecdsa_sign)    opts="-max_len=170000 -timeout=30" ;;
    # The bound targets: one of their variants is bound to a real ECDSA key, which
    # the first input that asks for it has to generate (seconds; much longer
    # under a sanitizer). Hence the long time limit.
    raw_eddsa_keygen_bound) opts="-max_len=4096 -timeout=120 -malloc_limit_mb=512" ;;
    raw_eddsa_*)       opts="-max_len=4096 -timeout=10 -malloc_limit_mb=512" ;;
    net_ecdsa_keygen|seat_ecdsa_keygen) opts="-max_len=388 -timeout=120" ;;
    net_eddsa_keygen_bound|seat_eddsa_keygen_bound) opts="-max_len=388 -timeout=120" ;;
    net_*|seat_*)      opts="-max_len=388 -timeout=30" ;;
    *) echo "unknown target $target" >&2; exit 2 ;;
esac

if [ "$sanitizer" = asan ]; then
    build="-s address --target-dir target/asan"
else
    build="-s none"
fi
logs="${OME_FUZZ_LOGS:-${TMPDIR:-/tmp}/ome-fuzz-logs}"
mkdir -p "$logs"
log="$logs/$target-$sanitizer-$(date +%H%M%S).log"
echo "$target: $seconds s, sanitizer $sanitizer, log $log"
# shellcheck disable=SC2086
cargo $toolchain fuzz run $build "$target" -- $opts -max_total_time="$seconds" -print_final_stats=1 >"$log" 2>&1 || {
    echo "$target: stopped with a finding, see $log" >&2
    exit 1
}

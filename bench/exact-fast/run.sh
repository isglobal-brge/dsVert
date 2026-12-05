#!/usr/bin/env bash
set -euo pipefail

# Linux runner. Every executable invocation has a deadline below 30 minutes.
dsvert_repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
dsvert_go=${DSVERT_GO:-/workspace/dsvert-perf/astra/toolchain/go/bin/go}
dsvert_out=${1:?usage: run.sh OUTPUT_DIRECTORY [kernel|protocol]}
dsvert_mode=${2:-kernel}
mkdir -p -- "$dsvert_out"
dsvert_out=$(cd -- "$dsvert_out" && pwd)
export GOTOOLCHAIN=local
test "$($dsvert_go env GOVERSION)" = go1.26.4
cd -- "$dsvert_repo/inst/dsvert-mpc"
timeout 300 "$dsvert_go" test -c -o "$dsvert_out/exact-fast.test" .
case "$dsvert_mode" in
  kernel)
    timeout 300 "$dsvert_out/exact-fast.test" \
      -test.run 'TestExactFast|TestIKNP|TestGF128' -test.timeout=4m \
      > "$dsvert_out/correctness.txt" 2>&1
    timeout 300 "$dsvert_out/exact-fast.test" -test.run '^$' \
      -test.bench '^BenchmarkExactFastArithmetic$' -test.benchtime=1x \
      -test.count=3 -test.benchmem -test.timeout=4m \
      > "$dsvert_out/arithmetic.txt" 2>&1
    timeout 300 "$dsvert_out/exact-fast.test" -test.run '^$' \
      -test.bench '^BenchmarkExactFast(Conversion|CiphertextCodec|KOSField|Pad|Chi)$' \
      -test.benchtime=300ms -test.count=3 -test.benchmem -test.timeout=4m \
      > "$dsvert_out/kernels.txt" 2>&1
    ;;
  protocol)
    # This is two-role integer multiplication, NOT a regression fit. Use
    # n={1000,10000,100000}, p={5,20} to sweep shapes in separate invocations.
    export DSVERT_BENCH_OT=1
    export DSVERT_BENCH_N=${DSVERT_BENCH_N:-1000}
    export DSVERT_BENCH_P=${DSVERT_BENCH_P:-5}
    for dsvert_variant in before after; do
      export DSVERT_BENCH_MODE=$dsvert_variant
      timeout 1500 "$dsvert_out/exact-fast.test" \
        -test.run '^TestExactFastProtocolBenchmark$' -test.v -test.timeout=24m \
        -test.cpuprofile="$dsvert_out/ot-$dsvert_variant.cpu" \
        -test.memprofile="$dsvert_out/ot-$dsvert_variant.mem" \
        > "$dsvert_out/ot-$dsvert_variant.txt" 2>&1
      "$dsvert_go" tool pprof -top -nodecount=25 "$dsvert_out/exact-fast.test" \
        "$dsvert_out/ot-$dsvert_variant.cpu" > "$dsvert_out/ot-$dsvert_variant-top.txt"
      "$dsvert_go" tool pprof -top -alloc_space -nodecount=25 "$dsvert_out/exact-fast.test" \
        "$dsvert_out/ot-$dsvert_variant.mem" > "$dsvert_out/ot-$dsvert_variant-alloc.txt"
    done
    ;;
  *) printf '%s\n' 'mode must be kernel or protocol' >&2; exit 2 ;;
esac

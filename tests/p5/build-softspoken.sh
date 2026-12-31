#!/usr/bin/env bash
# Usage: tests/p5/build-softspoken.sh LIBOTE_SOURCE OUTPUT_TEST_BINARY
# Build libOTe first, following p5-preprocessing.md. No dependency is installed
# into either R package, and ordinary Go builds retain the existing extension.
set -euo pipefail
libote=$(realpath "$1")
output=$(realpath -m "$2")
revision=fe6b2ff82a976a5332b3a2efe325831588b1324a
test "$(git -C "$libote" rev-parse HEAD)" = "$revision"
build="$libote/out/build/linux"
export CGO_CXXFLAGS_ALLOW=-mpclmul
export CGO_CXXFLAGS="${CGO_CXXFLAGS:-} -I$libote -I$build -I$libote/cryptoTools -I$build/cryptoTools -I$libote/out/coproto -I$build/coproto -I$libote/out/macoro -I$build/macoro -I$libote/out/install/linux/include"
export CGO_LDFLAGS="${CGO_LDFLAGS:-} $build/libOTe/liblibOTe.a $build/cryptoTools/cryptoTools/libcryptoTools.a $build/coproto/coproto/libcoproto.a $build/macoro/macoro/libmacoro.a -lpthread"
cd "$(dirname "$0")/../../inst/dsvert-mpc"
go test -c -tags dsvert_p5_test,dsvert_p5_softspoken -o "$output" ./internal/mpc

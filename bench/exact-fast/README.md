# Exact-fast measurement harness

This development harness measures arithmetic, serialization and two-role IKNP
cross products. **It does not benchmark fitted models or three data owners.**
The requested final-only model protocol is unfinished. See the client companion
`bench/exact-fast/reference.R` for plaintext reference fixtures.

Use Go 1.26.4 with `GOTOOLCHAIN=local`. In this workspace it is pinned under
`/workspace/dsvert-perf/astra/toolchain/go`. The official linux-amd64 archive has
SHA256 `1153d3d50e0ac764b447adfe05c2bcf08e889d42a02e0fe0259bd47f6733ad7f`.
The release Makefile checks the exact version and rebuilds all four artifacts.

```bash
timeout 1500 bash bench/exact-fast/run.sh /tmp/exact-fast-kernels kernel
DSVERT_BENCH_N=10000 DSVERT_BENCH_P=5 \
  timeout 1500 bash bench/exact-fast/run.sh /tmp/exact-fast-ot protocol
```

Each kernel run includes before/after implementations in the same binary and
three repetitions. Arithmetic shapes are n=1k/10k/100k, p=5/20; n×p is the
number of products, not a model design. The codec uses 1k/10k/100k OT labels.
Cryptographic randomness remains from `crypto/rand`; synthetic arithmetic inputs
use a fixed seed. No production option can select the test baseline or skip KOS.

The protocol harness uses real P-256 base OTs, IKNP extension, mandatory KOS,
arithmetic masking, both wire directions and the actual local-state codec. Every
integer product must match exactly modulo 2^127. Two compute roles run in one
process; there is no socket or DataSHIELD latency in these figures. Online byte
counts include U, the KOS opener and ciphertexts, excluding base-OT messages,
JSON field names and authenticated outer transport. Each 10k-product batch has
two one-way online flights; a three-message base-OT setup is timed separately.
The base setup is reused under distinct batch domains; triples are not pooled.

For CPU/allocation profiles, `protocol` saves pprof files and text reports.
Use one shape per invocation; the largest baseline may reach the deadline and
must be recorded as incomplete, never extrapolated as a measured fit.

For the actual R/private-file/Go call boundary, after building the runtime:

```bash
timeout 1500 Rscript bench/exact-fast/r-boundary.R \
  "$PWD" "$PWD/inst/bin/linux-amd64/dsvert-mpc" /tmp/exact-fast-r
```

This requires `pkgload` and the package's dependencies. It records Rprof,
elapsed time and serialized sizes for the same n/p grid, using synthetic values
and a fresh private state directory. It does not change or bypass pinning.

Arithmetic and hash compatibility require zero bit differences; field tests
cover all basis pairs and 100k random pairs. This is separate from the pending
fit tolerance contract (suggested targets: absolute/relative 1e-6 coefficients,
1e-4 standard errors, assessed per family). No model tolerance has been
validated by this harness.

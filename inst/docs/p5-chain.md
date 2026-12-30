# Phase 5 chain pieces C and B

All code remains unregistered and tests-only, pending the outside review of
chain specification draft 1. Production chain-to-MPC entry is unavailable.
Piece A is not implemented. The earlier quadratic algebra oracle remains
historical test coverage; it is not a release route or a dependency of C.

## Piece C

`internal/cross/sharing.go` uses Lattigo v6.2 `mpbgv.EncToShareProtocol`
(Mouchet et al., PoPETs 2021). `GenShare` applies separately to each named
linear key part after fresh row zeros; `GetShare` runs at the last owner.
Owners retain only plan-selected slots, separately for main and twin.
Conversion IDs are single use. Native share handles redact formatting, reject
JSON and erase their buffers at close.

Lattigo takes Gaussian flooding. The adapter retains the existing 64-bit
ratio, requests sigma at least the existing radius, and checks its six-sigma
support against ciphertext capacity. `SharingProfile` reserves capacity
through the existing parameter selector and checks the actual workload.
This is a functional capacity check, not an assessment of this composition.

The C3-C5 driver in `sharing_products_fixture.go` is available only with the
explicit `dsvert_p5_test` build tag. It reuses existing owner keys. Main and
first-factor twin become ordinary independently checked cross-sum uploads,
reused across products. For each uploading owner, cross terms and its local
diagonal are accumulated; fresh pairwise-seed zero-sum pads are added before
the client decodes that subtotal. Ordinary checks and probes precede the C4
aggregate twin check and signed CRT bound. Individual cross products and
cluster scores are not decoded. Lane arithmetic permits individual wrap.

`tests/p5/test-chain-shares.R` checks an independence GEE sandwich at plain-R
linear-fit coefficients and Breslow score/information moments at fixed
coefficients, for two and three owners. Cluster scores are sums of separately
owned monomials. Cox risk masks and death multiplicities are last-owner
factors. Reciprocals and final means are reference fixtures in this kernel
test; its native timings and serialized-payload counts are not full-fit or
DSI prices. The underfilled slots and setup costs are fully charged.

## Piece B

`Session.ExitIntegers` derives k from each declared absolute wire bound and
requires `k + MaskBits + ceil(log2 owners) + 2 <= floor(log2 p)` before
preprocessing. Field sizing includes this condition. Each owner draws its own
uniform integer mask, inputs it through the same SPDZ input implementation,
and the owners open `x + sum(mask) + 2^k`. Echo, MAC check and journal completion
precede access to any integer factor. Owner 1 subtracts its mask and offset;
others negate their masks. Integer shares add exactly, including at negative
endpoints. A wire exits once; opaque native handles provide reusable copies
and expire at session close. Formatting and serialization do not expose them.
The older `Exit` returns field residues, not integer-chain factors.

Two-/three-owner tests cover signed endpoints, zero, reuse, teardown,
serialization refusal and the exact B1 capacity boundary.

## Synthetic Cox fit

`internal/mpc/cox_engine_test.go` and `tests/p5/test-cox-engine.R` exercise
C, B and the authenticated online engine end to end with two owners. The
explicit test tag permits a trusted dealer to reconstruct C1 risk totals and
final first moments inside the fixture and supply authenticated entries. It
also supplies preprocessing. This is not a production entry implementation,
a real-MASCOT fitted-model price, or a registered analysis.

The fixture supports two integer covariates bounded by one, unit weights,
zero offsets, a declared local-predictor band of one, Breslow ties and strata.
It uses f=80 and a 256-bit field, score-only damped BFGS, live-session warm
Newton reciprocals, E*p protected final means, E protected logs, and one final
information pass. The beta-zero reciprocal is an owner input based on known
risk counts; no cold reciprocal is evaluated. G/H carry death multiplicities
before C1. B exits provide reusable reciprocal/mean/log integer factors.
C3 releases only the synthetic global score, information and log-likelihood.

The numerical certificate charges local exponential enclosures, quantized
chain entry, reciprocal and truncation errors, exact CRT arithmetic, the
existing Breslow whole-ball conditioning/SE/objective bound, and exact
binary64/square-root residuals. Every required coverage category receives the
full propagated bound, conservatively overcounting it seven times. Plain-R
`coxph` comparisons remain separate from that certificate.

The fixtures have no production admission or protected influence-guard
integration. That work, production entry, family-scale packed traffic,
complete DSI fit prices and outside review still prevent phase-5 registration.
The cost ledger uses C for both owner rosters: zero sandwich engine products,
and E*p protected Cox final-mean products. Unknown costs remain unknown.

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

## Step F numerical fixtures (unregistered)

The test worker selects edaBits for the completed two-owner f=40 profiles with
at least 1,024 requests (152-bit truncation or 128-bit comparison). Other
profiles retain arithmetic bits. This native measurement choice is not a DSI
price or a production registration. Native batch records retain CPU allocation,
whole-process CPU/RSS and deadline censors separately.

Three-owner native batches of 1,024 requests now complete on four CPUs:
comparison 722.68 s, 21.825 MB/request, 63,610 rounds; truncation 859.59 s,
27.685 MB/request, 42,313 rounds. Whole-process CPU is 1566.83/1834.28 s and
peak RSS 649.79/934.15 MB respectively. These are multi-CPU observations;
the one-CPU deadline remains unmet. Native traffic excludes DSI encoding.
The subsequent COPE implementation runs independent sending directions with
at most two kernels per owner, retaining each direction's byte stream and
counter order. Scalar stream and two-/three-owner race regressions pass.

C1 conversions pack independent summands into ciphertext slots. Each owner
then adds its own main/twin slot shares locally. Completed upload caches are
released between passes. Both changes preserve the existing conversion and
cross-sum operations; neither opens another intermediate.

Cox defaults to real MASCOT preprocessing, retaining the step-11 dealer. Public
damping establishes a denominator ratio bound of 4/3 for fixed positive risk
weights; five live Newton iterations at f=64 use the compiled range-sized
field. Both 24-row Breslow fixtures complete with real MASCOT on two CPUs,
including final means and logs: tied/stratified native serialized totals are
15.174/22.312 GB, process-tree times 603.28/759.50 s, CPU 831.98/1091.50 s, and
peak RSS 476.71/519.63 MB. Both have nine score passes, one final information
pass and no cold reciprocal. The full numerical certificates and coxph errors
are in `p5-fit-engine.json`. Earlier one-CPU attempts remain censored, not priced.

Later fixtures predeclare one- through five-step Newton schedules. The exact
change in the public coefficient vector, an upward exponential bound and the
risk-entry error select a schedule before each pass. The plan retains the
same continuation bound and all alternatives; no plan mutation is needed.
The tied/stratified dealer regressions use 26/23 total Newton steps instead of
40 and retain passing coxph comparisons and numerical certificates. The real
MASCOT one-CPU tied/stratified fits now complete at 11.737/16.042 GB,
71,314/101,892 rounds and 596.48/790.76 seconds. Whole-tree CPU totals are
571.94/761.78 seconds and peak RSS 473.47/524.09 MB. Their coefficient/SE
certificate bounds are at most 1.53e-11/6.40e-10.

Efron uses positive integer-scaled risk weights and one reciprocal per death.
Start-stop masks require start < event <= stop. Exact ties implement the
specified elementary-symmetric and first/second derivative recurrences in the
engine, with shifted nonnegative columns and second derivatives only at the
end. Its 24-row fixture has tie groups of size two.
The optimized recurrence retains scale k*owners*f at order k and rescales only
completed moments. Degree one is a local linear recurrence, and public
coefficient changes select one through six Newton steps. Current f=72
two-owner fixtures select a 376-bit field; the range bound grows with row
count. The earlier f=80/408-bit and f=128/521-bit observations are retained by
binary hash. The original 24-row exact fixture still passes its certificate
at f=72 (SE bound 7.16e-9); additional 16-row Efron/exact fixtures have four
strata of four rows, tie size two and nonzero fitted coefficients. Both
four-stratum MASCOT variants reach the native deadline and remain unpriced.
Paired-death 16-row fixtures with two strata exercise the same tie methods.
The exact optimizer now initializes its score metric from the public tie
schedule; the paired dealer regression uses ten score passes instead of
thirteen, with its certificate and coxph comparison still passing. The paired
Efron MASCOT fit completes in 515.60 s on two CPUs: 12.637 GB, 75,233 native
rounds, 692.85 CPU seconds and 497.59 MB peak RSS. Its coefficient/SE
certificate bounds are 1.42e-11/4.92e-10; coxph discrepancies are below
1.45e-13/8.11e-15. The paired exact MASCOT fit completes in 695.76 s
on two CPUs: 30.364 GB, 86,894 rounds, 980.95 CPU seconds and 494.74 MB peak
RSS. Its coefficient/SE certificate bounds are 8.02e-12/1.22e-9, with
coxph discrepancies below 1.95e-16/1e-16. Exact rational interval arithmetic follows every
local factor, product and cut;
the likelihood certificate uses the distribution over subset covariate sums.
Efron, exact and start-stop dealer fixtures match coxph with certificates.
Their dealer prices are distinct from the completed MASCOT Breslow prices.
Three-owner Breslow through C passes with dealer preprocessing on the
24-row fixture. The 16-row paired fixture completes with real MASCOT on four
CPUs: 31.710 GB, 49,671 rounds, 564.84 s, 1037.06 CPU seconds and 1131.11 MB
peak RSS. Its coefficient/SE certificate bounds are 1.88e-11/5.64e-10; coxph
discrepancies are below 2.05e-12/1.66e-13.
The start-stop fixture also completes with MASCOT: 20.344 GB, 115,303 native
rounds, 762.92 s on two CPUs, 1060.21 CPU seconds and 494.31 MB peak RSS.
Its coefficient/SE errors against coxph are 9.87e-12/2.55e-13, with certified
bounds 8.84e-11/2.03e-9. The earlier 24-row f=80 real exact-tie trial reaches four score passes
before its 870-second native timeout and has no completed fit price.

Canonical binomial and Poisson independence GEE use separable link factors,
score-only iterations, one final information pass and the piece-C sandwich.
The current numerical fixture uses two integer covariates, 96 rows, 24 public
clusters and f=72. Binomial uses 16 geometric terms and a public predictor band
of 1/8; Poisson uses 1/16. Whole-fit bounds charge link tails, local factors,
conditioning, sandwich propagation and output rounding. Both owner rosters
match geeglm. No cluster score is reconstructed. The released bulk polynomials
need no engine product. Other working correlations are not covered here.

The guard enters three information and five fourth moments through the test
dealer, computes M in the engine, contracts S, and supports the protected
largest-k-1 fallback with k=5 and tau=1/2. Upward error margins precede every
comparison. Only one combined pass bit is released per guard; S, h, M, ranks
and selected indices are not released. Sufficient, fallback and refusal
regressions pass for both rosters. Guard arithmetic uses f=48 and a range-sized
280-bit field with unchanged masking/check parameters.

GEE checks the stronger S predicate before the first score, covers subsequent
iterates by public weight ratios (15/14 for binomial, 256/225 for Poisson), and
requires that predicate again at current weights before final output. These
public aggregate-only schedules omit unused fallback work; the standalone
fallback remains tested. Weight-square tails, entry rounding, determinant,
reciprocal, cofactor and contraction errors are charged. MASCOT is now the
GEE guard default; explicit dealer trials remain separate. Completed/censored
MASCOT fit status is recorded in the JSON observations. The two-owner binomial
and Poisson fits, including both real guards, complete at 5.908/5.761 GB native
serialized traffic and 259.82/247.82 s on one CPU. Three-owner fits complete at
26.291/24.741 GB, 610.73/477.50 s on two CPUs, 918.29/746.68 CPU seconds and
1205.00/1215.82 MB peak RSS. The largest certified coefficient/SE errors are
1.46e-13/3.63e-11; maximum geeglm discrepancies are 2.09e-14/1.12e-16.
A 1400 MiB Go heap
soft target leaves room for R; the 2 GB RSS watchdog remains authoritative.

`p5-fit-engine.json` records numerical prices, reference errors, certificates
and censored attempts. A complete row requires both the watchdog and the R
harness to finish. Censored rows have no fit or amortized price, including any
native output written after an older watchdog stopped its parent. These are
native test fixtures, not production admission/entry or DSI prices. Piece A
remains deferred. No accepted production case is added.

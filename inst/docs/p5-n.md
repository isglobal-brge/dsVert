# Phase 5 N: historical exact guard component evidence

Superseded by `p5-o.md`. The three-owner fold described in this historical
record was rejected and has been removed from executable tests. These past
measurements do not qualify a three-owner layer-two guard. The specification
gaps below describe the state at step N, not current implementation status.

Draft 2 replaces the step-M bound as the intended layer-two method. This step
does **not** implement the complete protected guard. Everything added is
tests-only, unregistered, and excluded from the ordinary native build. No
model release or accepted coalition case changes. There is no two-stage mode.
The step-M hidden-count work is unaffected; its joint-guard evidence is retained
as superseded evidence, not used as the current guard price or acceptance rule.

## Implementation boundary

H6 is an executable component: 17-bit additive inputs, running compare-and-swap
for the largest k-1 values, a widened sum, a strict rational threshold at
tau=9/10, and the two H3 comparisons, combined into one output bit. There are
no per-person or intermediate decoded outputs. The pinned markkurossi/mpc
implementation supplies half-gates; each AND has exactly two 128-bit labels.
The existing internal/ot API supplies Chou-Orlandi base OTs and the checked
extension, including its 192 discarded padding rows. H7's final third-owner
share split is executed with fresh independent masks. No engine or entry
dealer is used by this component. Its input sharing belongs to the synthetic
test observer, not to an H3-H5 implementation.

The component tests include strict threshold equality, ties, different k,
rho=4, failed residual/inverse checks, modular input shares and simultaneous
sessions. Circuit outputs are compared with an independent integer sort and
sum. The native driver reports only the bit and public workload/cost metadata.
This in-memory harness is not a network endpoint or a production release adapter.

Protected Newton-Schulz, reused encrypted leverage uploads, per-slot
encryption-to-shares masks and flooding have **not** been implemented. They
are neither simulated as encrypted messages nor included in measured costs.
Two specification details remain unresolved:

* The local truncation cited by H3 is the two-share operation of
  [SecureML, Theorem 1](https://eprint.iacr.org/2017/396.pdf).
  H7 requests three additive shares throughout H3-H5 but does not state the
  corresponding three-owner truncation procedure. Its final fold before H6
  does not specify those earlier steps. No extra folding, replicated sharing,
  or different protocol has been substituted.
* The supplied numerical script sets delta=2^-12. It does not provide the
  whole-computation allowance or the share-domain/intermediate magnitude
  budget needed to select the local-truncation failure margin for all 40
  iterations and H4-H6. The draft identifies that budget as pending. Numerical
  agreement alone does not supply it.

These are implementation/specification boundaries, not a cryptographic
assessment. No protocol composition or new security argument is proposed.

## Numerical study

`tests/p5/exact-guard-refusals.R` uses exactly step M's generators, seeds,
partitioning, size grid and 200 replicates: 12,600 designs per roster and
25,200 evaluations at rho=1/4. The importer checks every pooled-QR denominator
and layer-one refusal count against step M. This is a plain-R study only.

The reference rounds whitened columns to 30 bits and runs all 40 Newton-Schulz
steps. Each matrix product is rounded to 40 bits. Per-person values are rounded
up to 16 bits before selecting the largest k-1. Unlike the supplied short
script, the reference rounds both matrix products in every step. This models
deterministic arithmetic, not the random error of local share truncation.
Delta=2^-12 is retained solely as the supplied illustrative allowance and is
never labelled a certified shared-arithmetic bound.

Conservative interpretation of H3: a residual below r=2^-20 and
`||X||_F < 2^16*(1-r)/(sqrt(m)+sqrt(n*p)*2^-31)^2` imply the stated
condition-number limit using the local QR operator bound and input perturbation
allowance. This is stricter than checking `||X||_F < 2^16` alone. H6 compares
upward-encoded squared residual and inverse norm against public integer
limits. The two conditions remain inside that component circuit.

`tests/p5/test-exact-guard.R` supplies 11 observer-generated H6 fixtures per
roster, including all eight authorized cancellation constructions across the
two rosters, private eligibility, no intercept, k=5, rho=4 and two near-duplicate
noise levels. It checks both the numerical reference and the actual circuit.
This does not mean that H3-H5 ran on shares.

Both rosters gave the following conditional false-refusal counts, with safe
defined by pooled QR at the same rho. There were no unexpected passes in the
50,400 band evaluations. All eight false refusals across both rosters came
from rounding/allowance; none came from H3 in this family grid.

| n | rho | Layer one false/safe | Numerical draft 2 false/safe |
| ---: | ---: | ---: | ---: |
| 300 | 1 | 0/3668 | 2/3668 (0.0545%) |
| 300 | 4 | 0/962 | 0/962 |
| 1000 | 1 | 0/4028 | 0/4028 |
| 1000 | 4 | 0/2075 | 2/2075 (0.0964%) |
| 10000 | 1 | 0/4178 | 0/4178 |
| 10000 | 4 | 0/3512 | 0/3512 |

The rho factor itself removes 5,325 of the 11,874 designs that pooled QR admits
at rho=1, per roster. Those are specified band refusals, not numerical false
refusals. Outside the family grid, both 1e-5 near-duplicate fixtures fail H3
despite ordinary pooled leverage; both 5% noise fixtures pass.

## Measurement and reproduction

`p5-n-results.json` separates numerical results, H6 fixtures and H6-only
prices. Complete guard costs are explicitly null. Native bytes count the
component's message payloads, including base/extended OTs, garbler labels,
half-gate tables, final share folding and the bit. They exclude authenticated
envelopes, client relay duplication, and all H3-H5 ciphertext work. An H6 price
cannot validate the design's approximate 1 GB estimate for the full guard.

The materialized circuit has a conservative allocation preflight, evaluated
before allocating the large circuit. The execution watchdog independently
limits every command to 885 seconds, one CPU, nice 10 and 2 GB sampled
process-tree RSS. The largest admitted component shape is not the largest
feasible complete-guard shape. A streaming circuit is not implemented here.

Measured H6-only costs, k=3, with synthetic leverages corresponding to a
rank-20 workload (p does not otherwise enter H6):

| Owners | n | Native payload MB | Component seconds | Peak process-tree RSS GB |
| ---: | ---: | ---: | ---: | ---: |
| 2 | 10000 | 37.790 | 1.329 | 0.608 |
| 3 | 10000 | 37.850 | 1.335 | 0.609 |
| 2 | 30560 | 115.424 | 5.692 | 1.840 |
| 3 | 30560 | 115.608 | 5.850 | 1.840 |

The allocation preflight admits at most n=30,560 for this k and rejects
30,561 and 100,000 before constructing the large circuit. This is a tested
component envelope, not a physical maximum or a complete-guard maximum.
Gate counts imply about 377.63 MB of native H6 payload at n=100,000 (derived,
not executed); relay duplication would approximately double that payload.
The absent arithmetic prevents a comparison of complete guard cost with
the design's 1 GB estimate. Two earlier probes were stopped by the 2 GB watchdog;
exact gate preallocation and discarding the garbler's interior labels before
allocating evaluator wires corrected the measured footprint. Those censored
runs remain diagnostic evidence. The final largest passing run used 1.841 GB,
and the longest qualified command was the three-owner numerical grid at
256.9 seconds. All scratch, including retained older phase-5 artifacts, was
below 1 GB.

Build the component with `go test -tags dsvert_p5_test -c ./internal/guard`
from the native module. Run `TestExactGuardCircuit` and
`TestExactGuardCircuitConcurrent` for functional checks. The R drivers state
their arguments. `TestExactGuardCircuitPrice` takes public fixture dimensions
from `DSVERT_GUARD_N` and `DSVERT_GUARD_OWNERS`. Import results with the client's
`tests/p5-n-evidence.py`; it rejects changed denominators or scope claims.
The old production table gate, ordinary native build and tagged vet are
checked separately. Source and binary hashes accompany the evidence.

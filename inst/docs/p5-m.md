# Phase 5 M: hidden counts and the joint guard

This is an unregistered synthetic composition for two and three owners. No
production R method, native command, registration or admission gate changes.
The cross-owner table refusal stays active. Production admission still uses
the previously accepted owner-visible counts until the coordinator approves
the protected path. Entry uses the existing step-11 test dealer; piece A is
deferred. No new cryptographic protocol or security assessment is supplied.

## Hidden counts

The existing keyed-chain fixture multiplies every owner's eligibility into
each cell or level indicator. Its condensed totals enter authenticated shares
through the test dealer. For a nonnegative integer count c, the engine tests
`c * (nfilter.tab - c) < 1`. This is exactly `c == 0 || c >= nfilter.tab`: one
protected product and one Catrina–de Hoogh comparison per count. No equality
test or per-cell bit is opened. All count predicates and the protected cohort
checks are combined into one bit, checked and opened to every owner. Effective
thresholds preserve every owner's settings, including strictest saturation.

Only after that bit passes can the session-bound test adapter send table
shares to the synthetic client. Owners do not reconstruct the cells, whether
admitted or refused. Admission uses the same predicate for joint levels;
its later synthetic result can release N only, never the level counts.
`nfilter.subset` equality and `p <= nfilter.glm * N` use inclusive integer
comparisons. The plan includes thresholds, shape, roster and source revisions.

`tests/p5-hidden-counts.R` in the client repository runs the supplied dsBase
`tableDS` source with fixture settings, and the unchanged `glmDS1` saturation
predicate. It compares released tables and the existing chi-squared, Fisher
and Mantel–Haenszel result constructors with R. Cases include rectangular and
stratified tables, zero cells, empty levels/strata, private missingness and
subsets, strict owner settings, rare levels and saturation boundaries.
Inference variants include continuity correction, alternatives, confidence
levels, exact Mantel–Haenszel and seeded Fisher simulation. R errors for an
admitted but statistically undefined table are preserved too.

## Joint guard (superseded by draft 2)

This section and its numerical/native evidence record the historical bound
implementation. Draft 2 is now the intended layer two; see `p5-n.md` for its
implemented H6 component and unresolved protected arithmetic. Neither the old
engine price nor the new component price is a complete draft-2 guard price.

The test producer uses the existing layer-one rank/alias computation on each
frozen local block. The first block carries the intercept; other blocks are
centred locally. Without an intercept the guard does not centre. Each local
QR basis is rounded to 20 fractional bits. The chain forms every triangular
entry of C on the joint cohort, including diagonal blocks under private
eligibility. Each local top-(k−1) sum enters with SPDZ owner input. The engine
computes E², E⁴ and the squared Frobenius norm of E⁴, then the G5 predicate
with tau=9/10. Only the combined checked bit reaches the owners.

Conservative reading of G9: use the existing authenticated engine's products
and comparisons, as required by the later MPC specification. Its step 10
leaves integer products untruncated. The degree-eight polynomial therefore
runs exactly at the scale inherited from C (40 fractional bits), with field
capacity selected from all intermediate bounds and the existing mask budget.
It introduces no 16-bit intermediate rounding. This is the same predicate,
with a deterministic allowance for the prescribed 20-bit input rounding.

If delta=2^-21 and n bounds the aligned rows, the input-entry error is at most
`e = 4*ceil(sqrt(n))*delta + n*delta^2` because each local basis column has
norm at most 2. Thus `d = p*e` bounds the perturbation in Frobenius and Schatten
8 norm. Upward integer rounding of d and local leverage sums reserves that
allowance by testing `trace(E_rounded^8) < (1-s-d)^8` and `1-s-d > 0`.
The norm triangle inequality implies the unrounded G5 predicate. The numerical
oracle checks both that predicate and pooled QR leverage independently.

The G6 final-band check blocks the representative model total if rho grew;
a separate fixture reruns the guard at the larger declared band. This is a
test adapter and representative total from the same frozen design, not an
integration into every production fit family. Refusals cover cross-owner
one-/two-person cancellation, near isolation and perturbations below R's
aliasing tolerance. Three-owner cancellation includes a column formed from
two other owners' columns. These are the requested functional fixtures only.

## Evidence and limits

`p5-m-results.json` records actual native bytes, rounds, field widths, hashes,
wall/CPU time and sampled process-tree peak memory. Native tests use dealer
preprocessing and the in-memory owner relay; costs exclude real preprocessing,
DSI transport and a production entry protocol. No production readiness or
accepted-case claim follows from these tests.

`tests/p5/joint-guard-refusals.R` reuses exactly the seven layer-one design
generators: normal, skewed, heavy, extreme, interactions, factors and cohort.
For each roster it draws 200 designs per family at n=300/1,000/10,000 and
total predictor p=5/10/20, partitioned across owners, at rho=1 and 4; k=3 and
tau=.9. Both rosters use matching draws. False refusal means that the
composed test refuses while pooled top-(k−1) QR leverage at the same rho is
below tau. The ledger also records layer-one refusals, added refusals and
rounding-only refusals. These are plain-R measurements, separately labelled
from native functional fixtures, which include all seven families and a
1,000-row, 20-predictor case crossing several internal C tiles.

Run the opt-in Go tests with `-tags dsvert_p5_test`; both new Go files are also
`_test.go`. The R drivers document their arguments. The existing
`tests/p5-run.py` bounds each command to 885 seconds, one CPU, nice 10 and
2 GB sampled RSS. `tests/p5-m-evidence.py` imports completed evidence without
changing any gate. `tests/p5-m-isolation.R` exercises the unchanged production
table refusal before any count producer is reached. The native boundary and
concurrent-session tests also retain the production `ErrEntry` refusal.

Measured conditional false-refusal percentages, pooled across the size grid:

| Family | Two owners, rho=1 | Three owners, rho=1 | Two owners, rho=4 | Three owners, rho=4 |
| --- | ---: | ---: | ---: | ---: |
| normal | 0.00% | 4.72% | 23.90% | 36.17% |
| skewed | 14.34% | 23.27% | 30.43% | 37.36% |
| heavy | 37.41% | 50.81% | 45.10% | 52.94% |
| extreme | 23.34% | 41.72% | 4.53% | 6.09% |
| interactions | 97.84% | 99.11% | 100.00% | 100.00% |
| factors | 11.11% | 11.11% | 22.75% | 23.47% |
| cohort | 22.49% | 12.86% | 31.72% | 28.40% |

Denominators exclude designs refused by the pooled QR comparator and therefore
differ across rho. These rates are measured sufficient-test conservatism, not
a reason to change tau or skip layer two. There were no unexpected passes in
the measured grid. Of the 50,400 band evaluations, 29 additional refusals came
from the explicit rounding allowance. Full counts and denominators are in the ledger.

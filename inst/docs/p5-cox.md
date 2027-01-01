# Phase 5 Cox share route — tests only, incomplete

No function or worker endpoint is registered. Production routes, the ordinary
engine implementation, and accepted cases are unchanged. S3 remains for the
outside reviewer; this document is implementation and numerical evidence, not
a security assessment. The step-B gap routes are implemented in additional opt-in Cox files; their validation and prices are recorded below.

## Computation

The new `internal/cross/cox_*_test.go` files reuse Q's `ScaleFixture`, encrypted
products, masked/flooded returns, checked truncations, total exits, local
exponentials, and exact rational certificates. Existing Q functions are not
modified. All native code requires `dsvert_p5_test`.

Routing follows Mohassel–Sadeghian, [How to Hide Circuits in MPC, EUROCRYPT
2013](https://eprint.iacr.org/2013/137): Waksman permutations, adjacent
duplication switches, and an output permutation. There is one padded, checked
extension OT per binary switch, using the existing base-OT library. General
selection/replication uses the two-permutation construction; declared
permutations use one. Distinct block starts can use a permutation with public
zero inputs. Wire corrections are two field elements per branch. Every
invocation refreshes wire masks and the extension domain. Three-owner routing
runs separately against each other holder; it never folds three shares into
two. Neither routing plans nor share vectors are checkpointed or released.

The time owner sorts locally. Share suffix sums form risk sums; private
selection produces public event slots, with zero padding for unused slots.
Shared prefix sums and private replication return cumulative hazards to
people. The score is a condensed sum against the person residual. Final
information uses the same person weights and event means. Efron subtracts the
tied-event contribution in each slot and its person correction. Start-stop
subtracts the entry-order suffix and the entry prefix. Strata subtract closing
suffixes and opening prefixes. Separately owned status uses all n slots and
shared block event counts; status never compacts that layout.

Score columns and final matrix rows use Q's batched condensed products, so
each uploaded tile serves all factors in that batch. The two information
contributions and the likelihood's numerator/denominator are combined as
shares before their total exit. A continuation forms only the moment columns
needed by its requested matrix rows. Exact information retains its public
score probes; their openings are counted explicitly by the aggregate-exit test.

Exact ties use power sums, Newton identities and the person-form derivative
through the public cap. Final exact information uses score differences with
an analytic third-derivative remainder, not a sampled discrepancy. Above-cap
ties return the retained-engine selector without identifying a block. This
test selector does not itself execute a complete arbitrary engine fit.

Reciprocal and logarithm schedules carry the propagated Cox input-error
enclosure. Local log-size calculations charge a public error envelope. The
whole-fit bound uses `fixed.BreslowCertificate`, including subset covariate
bounds for exact ties, covariance transport, and binary64 conversion. A failed
certificate increases fractional precision and tightens the optimizer's
stopping tolerance. Neither R estimates nor R information seed the optimizer.
The initial candidate is 80 + 2*bitlength(n) fractional bits, with the exact
method's additional cancellation/differencing allowance. A measured 48-bit
seed required another 32-bit step. The final gate requires an absolute
likelihood enclosure below 1e-8 as well as the package's whole-fit certificate.

## Scenarios and limits

| Scenario | Implemented behavior | Check |
| --- | --- | --- |
| Breslow, ties, padding | Share suffix/prefix person form | `TestCoxScaleTotals`, `cox-scale.R` |
| Efron | Replicated event slots and person correction | `TestCoxScaleTotals` |
| Strata at time owner | Closing/opening share differences | `TestCoxScaleTotals` |
| Entry and stop at time owner | Both private orders; strict entry < event <= stop | `TestCoxScaleTotals` |
| Status at another owner, Breslow | n slots; shared counts; no sort | `TestCoxScaleTotals` |
| Exact ties through cap | Newton identities; certified final differences | `TestCoxScaleTotals` |
| Exact ties above cap | Retain engine selector | `TestCoxNamedRefusals` |
| Split entry/stop owners, Breslow | Independent private endpoint shuffles; opened distinct-key comparisons; shared tie boundaries and segmented scans | `TestCoxGapTotals`, `cox-gaps.R` |
| Separately owned strata, Breslow | One indicator-masked pass per stratum; all time blocks remain padded | `TestCoxGapTotals`, `cox-gaps.R` |
| Status elsewhere, Efron/exact through cap | Shared count indicators; all time blocks; exact Newton identities | `TestCoxGapBits`, `TestCoxGapTotals`, `cox-gaps.R` |
| Status elsewhere, Efron/exact ties above cap | One aggregate cap decision; retain engine selector | `TestCoxGapCapRoutes` |
| Combined split/non-Breslow or separate-strata/non-Breslow | Retain existing engine selector; these combinations are not new share features | `TestCoxScaleRefusals` |
| Rare public event count (<5) | Refuse before fit arithmetic | `TestCoxNamedRefusals` |
| Six events among 600 people | Additional whole-fit fixture | `cox-scale.R`, variant `rare` |
| Four events tied at one time | Cap-four recurrence and whole-fit fixture | `TestCoxExactCapFour`; `cox-scale.R`, variant `exact4` |
| Invalid status/owner/interval, nonfinite or out-of-box design, inconsistent E | Refuse | `TestCoxScaleRefusals` |
| Singular final information | Refuse certificate | `TestCoxNamedRefusals` |
| Changed continuation input or binary | Refuse; no cryptographic state resumes | `TestCoxNamedRefusals` |

The synthetic frame has unit weights, no offsets, complete eligibility,
bounded numeric design columns, and public coefficient band sum(abs(beta))
< 1/2. Unknown request fields are rejected. Formula expansion, weights,
offsets, private eligibility, robust/cluster errors, arbitrary ranges and
production binding retain existing routes; they are not new share features.
The routing layout and owner columns are held in memory; ciphertext tiles
and upload caching reuse Q's bounds. Automatic whole-model memory planning
is unfinished. The measurement watchdog stops above 2 GB.

The R harness uses the same frozen design for the initial and final exact
joint guards. Both run with rho=4; the final coefficient enclosure must stay
inside the declared predictor band. This is H8/G15 fixed-design coverage.
Risk-set influence and exact per-person weighted leverage are not claimed.
Refused guards never produce a completed guarded-fit record.

## Reproduction and prices

Build the `internal/cross` and `internal/guard` test binaries with
`go test -tags dsvert_p5_test -c`. From the client checkout run:

```
python3 tests/p5-cox-run.py SERVER CROSS_BINARY GUARD_BINARY RESULTS OWNERS N P VARIANT
```

Repeat until `comparison.json` exists. Supported fixture variants are
`breslow`, `efron`, `strata`, `start-stop`, `status`, `exact`, and `split`
(the step-A binary retains the engine selector for split). `rare` and `exact4` are additional numerical fixtures.
Set the R library environment to installed dependencies.
`p5-cox-grid-b.py SERVER OLD_NATIVE NEW_NATIVE GUARD OLD_RESULTS NEW_RESULTS OWNERS`
advances the step-B grid for one roster, with pinned inherited identities. Its
new exact price fixture uses four-way ties at cap four; new split prices use
the implemented sort. Both use `cox-price.R` in a separate result directory.
Score batches target seven minutes under the unchanged watchdog. They use the
last three completed commands, charging the slowest individual pass plus
command overhead once. Once a multi-pass command is observed, later live
passes use their slowest measured increment plus 25%; refined stages retain
the conservative repeated-setup allowance. New cases require two completed
score commands before enlarging their small initial batches. This schedules measured
work only; it does not estimate missing prices.
New commands also record their requested pass/row budgets and public
checkpoint positions in `cox-budget.json` beside the watchdog resources.
No protocol state is added to those records.
Exact final information starts with one probe column. Within the same
precision stage, measured single-column and score timings can then select up
to four columns, again targeting seven minutes. Analytic information rows
retain their separate budgets because their cost grows with the row index.
`--list` lists pending points. The step-A
`p5-cox-grid.py SERVER CROSS_BINARY GUARD_BINARY RESULTS` chooses one runnable
grid continuation per invocation; `--list` lists its pending points. It skips
recorded failures/censoring and cases already running. A completed result is
rechecked against the absolute 1e-8 coefficient, SE and likelihood thresholds
and the exact rational likelihood enclosure before the runner accepts it.
Final native evaluations and the final exact guard now use separate commands.
`cox-native-stage.R` evaluates the unchanged original harness preflight, including
its deterministic inputs and all identity checks, requires the initial guard,
and pins its own source hash separately. Native completion remains unguarded.
The ordinary original harness must subsequently run the final guard and R
comparison before any completed-fit record is accepted. This preserves the
inherited harness and binary identities while keeping each stage bounded.
The small `b-stage-test` collection checks this boundary end to end.
Each ended command archives its synthetic inputs losslessly with SHA-256 manifests;
the deterministic R harness regenerates them before the next identity check. Archiving is
post-command housekeeping and is outside the watchdog's fit CPU/elapsed totals.
`DSVERT_COX_PASSES` bounds score passes; `DSVERT_COX_FINAL_ROWS` bounds final
matrix rows (exact method: probe columns). Only public iterates, condensed
totals, numerical enclosures and cumulative measurements are persisted.
Input, executable, R harness and guard fingerprints must match. Every native
continuation creates fresh keys, masks and shares. Each final candidate
evaluates its likelihood and each requested matrix entry/probe once. A failed
certificate repeats the final evaluation at higher precision; both attempts
remain in its cost and information-evaluation count.

`p5-cox-evidence.py RESULTS OUTPUT_JSON` produces the 1,000/10,000/100,000,
p=20, E=n/10, two/three-owner grid. Missing or retained-engine cases are
explicitly unmeasured; components and unfinished continuations never become
complete-fit prices. Native payload bytes and scheduled rounds include
continuation overhead and both guards, excluding alignment and relay
envelopes. Each invocation has the existing one-core, 885-second, 2-GB
watchdog. The host is shared, so CPU and elapsed time are recorded separately.

The design's n=100,000 two-owner forecasts are 20/25/22/35/35/60 GB for
Breslow/Efron/strata/start-stop/separate status/split entry-stop, and 60–80 GB
for exact cap four. Three-owner forecasts are 3–4 times those amounts. The
price collector compares completed matching-scale points only; it performs
no extrapolation from small fits.
The 42-cell grid preserves those seven fixture variants: strata and tie status
are at the time owner unless the variant explicitly separates them. Separate
strata and private-status Efron/exact are additional small validation cases.
E is the public event-slot budget, with tied pairs in the established price
fixtures and tied fours in the new exact fixture.

## Whole-fit measurements

`p5-cox-results.json` is the current collected snapshot. Each completed row
requires the numerical certificate, both guards, the independent R comparison,
an absolute likelihood enclosure below 1e-8, and resource accounting that explicitly flags any lost historical records.
Missing grid points remain explicitly unmeasured.
`p5-cox-b-validation.json` records the gap equation, normalization and named
refusal checks; `p5-cox-validation.json` records the step-A kernel's three-owner independent
aggregate-oracle checks, including the permitted total-exit counts.

Fourteen small whole fits completed: Breslow, Efron, strata, start-stop,
separate status and exact cap-four ties at n=120, p=3, plus six events among
600 people at p=3, each with two and three owners. Every owner holds design
columns. All passed the whole-fit certificate and both exact guards without
precision refinement. Maximum coefficient / SE / likelihood discrepancies
against `survival::coxph` were 1.13e-14 / 1.12e-15 / 1.43e-14.

| Variant | Owners | n / E / p | Native GB | Rounds | CPU seconds | Peak RSS MB |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Breslow | 2 | 1,000 / 100 / 20 | 9.316 | 3,088 | 597.28 | 813.71 |
| Efron | 2 | 1,000 / 100 / 20 | 11.517 | 4,771 | 778.37 | 842.81 |
| Start-stop | 2 | 1,000 / 100 / 20 | 10.626 | 4,181 | 785.04 | 803.57 |
| Strata | 2 | 1,000 / 100 / 20 | 9.718 | 3,624 | 446.98 | 827.70 |
| Separate status | 2 | 1,000 / 100 / 20 | 8.342 | 2,923 | — | — |
| Exact cap four | 2 | 1,000 / 100 / 20 | 69.259 | 10,009 | 2,663.98 | 804.65 |
| Breslow | 3 | 1,000 / 100 / 20 | 26.296 | 8,244 | — | — |
| Efron | 3 | 1,000 / 100 / 20 | 21.729 | 8,203 | 993.19 | 400.01 |
| Strata | 3 | 1,000 / 100 / 20 | 19.181 | 7,066 | 1,053.54 | 407.14 |
| Start-stop | 3 | 1,000 / 100 / 20 | 25.843 | 8,799 | 1,262.30 | 402.55 |
| Breslow | 2 | 10,000 / 1,000 / 20 | 27.475 | 11,600 | — | — |

Dashes identify lost historical watchdog records. Their complete native
payload counters are retained; observed partial CPU/elapsed/RSS values remain
in the JSON and are not represented as full measurements here. Batch and
continuation counts differ between these actual runs and are included in each
price, so the table is not a controlled comparison of variant overhead alone.

All listed points used one final-information evaluation and no precision
refinement. The artifact records their score passes, continuation counts,
elapsed times and independent R errors. The design's matching n=100,000 forecast
is not established by these n=1,000 measurements. Superseded precision trials
and benchmark continuations are retained separately from these complete prices.
The earlier 103.799 GB engine calibration has two predictors and 100 distinct
event times (`test-cox-engine.R`, `scale-E100`). These share prices have twenty
predictors and 100 events in tied pairs, so they are not a paired speedup test.

## Measured routing components

`p5-cox-routing.json` records actual checked-OT messages, not a formula applied
to a smaller run. Decimal MB below are routing payloads only; key setup and
input entry are separate fields in the artifact. There is one vector per
measurement, with 48 fractional bits and the section 1.5 field budget.

| Rows | Two owners: permutation / general routing MB | Three owners: permutation / general routing MB |
| --- | ---: | ---: |
| 1,000 | 1.031 / 2.131 | 2.213 / 4.578 |
| 10,000 | 23.433 / 48.241 | 50.339 / 103.625 |
| 100,000 | 238.441 / 488.422 | 493.922 / 1,011.710 |

At 100,000 rows the padded permutation has 2,097,153 switches; the general
construction has 4,325,377. With two owners these are 1.40 and 2.87 times N2's
170 MB estimate respectively. These measurements do not establish any full-fit
forecast. All twelve measurements together used 199.60 CPU seconds, 781.92
elapsed seconds on the contended CPU, and 512.60 MB peak RSS under the watchdog.

## Step B implementation notes

The new adapters copy the guard's two-owner half-gate and three-holder GMW
primitives into Cox test files; Q's and the guard's functions are unchanged.
Count predicates remain XOR shares and use the specified Gilboa conversion
into arithmetic shares. Count selectors are batched; three-owner predicate
batches have at most 1,024 lanes. Count predicates open only the aggregate cap decision. Split interval admission opens one all-valid bit; sort comparisons and aggregate decisions have separate public counters.

The split route represents each person's stop and entry as signed endpoints.
Every owner applies an independent private permutation to shared keys made
distinct by a shared index. Sort-only keys use the guard-style unsigned word representation, without a model fixed-point fraction. Batched quicksort opens only the permitted order
comparisons. Adjacent primary-key equality stays shared. Segmented scans copy
the risk sum from the start of a tie block and the cumulative hazard from its
end, implementing entry < event <= stop without opening the blocks. Risk
counts use shared power-of-two normalization; private stratum membership uses
the same normalization after indicator masking. Public schedules and rational
error propagation cover these operations. The normalization circuit reconstructs
the field sum once and keeps its highest-set-bit indicators shared. Raw
additive bit shares and Q's existing public integer scaling produce the
rounded coefficients without fractional truncation. Coefficient rounding and
local log error enter the enclosure. Processing uses at most 1,024 inputs per
normalization batch. `TestCoxRiskBuckets` and `TestCoxRiskScale` check the
boundaries and resulting enclosures with both owner counts.

Sorts, count indicators and normalization shares are reused inside the live
fixture. The conservative continuation rule remains: no permutations, routing
plans, keys, masks or slot shares are saved. A fresh continuation therefore
repeats its setup and sort, and charges that cost. This is once per live
session, not a claim of one sort across an interrupted fit.

Breslow and Efron gap information uses person weights and event means once,
with the complete information entry combined before its total exit. Exact
retains its certified score probes. The initial gap precision adds 32 bits to
the existing planner; the whole-fit certificate still decides whether another
precision step is needed. The additional harness is `tests/p5/cox-gaps.R`;
select it with `DSVERT_COX_HARNESS` in the client continuation runner. Its new
variants are `split`, `strata-owner`, `efron-status`, and `exact-status`.

The Cox runner serializes admission into two command slots across result
folders, checks real R process arguments for inherited jobs, and cleans up
separate process groups on launcher loss. Its lifecycle fixture is
`p5-cox-supervision-test.py`. The evidence collector accepts additional result
folders. Complete native payload prices with lost historical watchdog records
are labelled explicitly; their CPU, elapsed and RSS fields are observed
partial records, never reconstructed full measurements.

All eight gap whole fits have completed at n=120, p=3: split entry/stop,
separate strata, private-status Efron and private-status exact cap four,
each with two and three owners. Each passed both guards, the whole-fit
certificate, and absolute 1e-8 comparisons with coxph. Maximum coefficient,
SE and likelihood discrepancies are 2.33e-15, 1.12e-15 and 7.11e-15.
The first two-owner split used the field-key sort;
the three-owner split used word keys. Binary fingerprints distinguish these
measurements from later normalization checks. The word-key three-owner equation check also passes;
its observed CPU time is 302.98 seconds versus 687.92 for the field-key
version on the same small fixture. These are component checks, not fit prices.
Further whole-fit and grid rows remain pending until collected evidence says
otherwise.

The final normalization also passes an additional two-owner split whole fit
against coxph, with one live native session, one aggregate interval decision
and 1,989 sort comparisons. The evidence snapshot keeps its binary identity
separate from the earlier split measurements. Checkpointed payloads are
labelled completed work only, exclude guards and unsaved work, and are never
full-fit prices. The inherited n=100,000 two-owner Breslow checkpoint already
exceeds the 20 GB forecast. Its thirteen score passes have converged and final
information has six saved rows; the whole fit remains pending. The price
queues resume the remaining smaller cases first and retain this checkpoint
for the n=100,000 stage. Its saved share traffic alone is 71.429 GB, excluding
guards and any work after the checkpoint.

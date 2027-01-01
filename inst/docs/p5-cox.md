# Phase 5 Cox share route — tests only, incomplete

No function or worker endpoint is registered. Production routes, the ordinary
engine implementation, and accepted cases are unchanged. S3 remains for the
outside reviewer; this document is implementation and numerical evidence, not
a security assessment. The split-entry/stop share sort is not implemented.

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
| Split entry/stop owners | Retain engine selector; requested shuffle/compare route pending | `TestCoxScaleRefusals` |
| Separately owned strata; private-status Efron/exact | Retain engine selector; share implementations pending | `TestCoxScaleRefusals` / route preflight |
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
`breslow`, `efron`, `strata`, `start-stop`, `status`, `exact`, and the retained
`split` selector. `rare` and `exact4` are additional numerical fixtures.
Set the R library environment to installed dependencies.
`p5-cox-grid.py SERVER CROSS_BINARY GUARD_BINARY RESULTS` chooses one runnable
grid continuation per invocation; `--list` lists its pending points. It skips
recorded failures/censoring and cases already running. A completed result is
rechecked against the absolute 1e-8 coefficient, SE and likelihood thresholds
and the exact rational likelihood enclosure before the runner accepts it.
Completed synthetic inputs are archived losslessly with SHA-256 manifests;
unfinished inputs stay available for their next continuation. Archiving is
post-fit housekeeping and is outside the watchdog's fit CPU/elapsed totals.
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

Fable's n=100,000 two-owner forecasts are 20/25/22/35/35/60 GB for
Breslow/Efron/strata/start-stop/separate status/split entry-stop, and 60–80 GB
for exact cap four. Three-owner forecasts are 3–4 times those amounts. The
price collector compares completed matching-scale points only; it performs
no extrapolation from small fits.

## Whole-fit measurements

`p5-cox-results.json` is the current collected snapshot. Each completed row
requires the numerical certificate, both guards, the independent R comparison,
an absolute likelihood enclosure below 1e-8, and completed resource records.
Missing grid points remain explicitly unmeasured.
`p5-cox-validation.json` records the current kernel's three-owner independent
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

Both points used 25 score passes, four final-information continuations,
and no precision refinement. Maximum coefficient / SE / likelihood errors
across them were 4.10e-17 / 3.06e-16 / 2.28e-13. Their total elapsed times were
644.20 and 901.13 seconds respectively;
every individual command remained below the 885-second watchdog limit.
Fable's matching n=100,000 fit forecast is not established by this n=1,000
measurement. Superseded precision trials and benchmark continuations are
retained separately and are not mixed into this snapshot's complete-fit prices.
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

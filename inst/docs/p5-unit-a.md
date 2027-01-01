# Unit A: test-only share product and live fits

This changes the S1/S2 fixture used by GEE, multinomial and Cox, behind
`dsvert_p5_test`. It adds no registered endpoint. The coordinator's acceptance
and the outside cryptographer's outstanding checks are recorded in
`scenarios.md`; these measurements are functional checks, not a security
assessment.

Seeded secret-key uploads serialize c0 plus a fresh seed. S2 combines the
two cross terms of each unordered owner pair into one return. Return
serialization rounds after the existing masks, fresh public-key zero and
Gaussian flood. Exact CRT conversion uses Lattigo. Uniform flooding and the
scratch prototype's faster RNS rounding have not been adopted.
Return widths start at the plan's nominal high-bit width and retain more
bits when required by the unchanged seven-sigma correctness bound. This
uses only the public profile and can fall back to the full-modulus codec.

Condensed products sum tiles before replying, repack complete sums with
Lattigo, and carry terminal public fractions in the complete opening's
rational scale. Oversized public layouts use bounded accumulations before
one aggregate cut; an out-of-field public numerator takes the original
bounded rounding path. Packed-key public c0 shares are retained, while only
one lane's c1/evaluator is expanded at a time.

The upload LRU reserves complete owner vectors by serialized size, with a
128 MiB budget, and charges each recipient's first delivery. Expanded
in-memory ciphertexts occupy more than their wire size. Cache hits reuse
immutable uploads; replies still draw fresh randomness. It is not a cache
of every static expression across passes or separate fits.
Profiles wider than 600 bits use a 64 MiB upload budget and retain public
packing-key c0 values as their existing exact wire bytes. Lattigo's key-set
interface loads one expanded key at a time from those same bytes and its
original public seed; no key is regenerated or charged twice.
`TestUnitCompactPacking` checks both rosters, signed products, partial tiles
and byte-identical key reloads after eviction without another key upload.
Numerical precision is unchanged.
Before generating packing keys, the fixture counts their original public
wire bytes for every lane and owner. Above a 768 MiB retained-key budget,
totals use the existing one-output scalar reply instead of repacking.
Each output still accumulates tiles before one aggregate cut; the public
profile, precision and flooding parameters remain unchanged. The wide
three-owner binomial fixture forecasts 1,114,787,520 key bytes and takes
this path. Requested p=20 price profiles stay below the budget.
`TestUnitScalarTotalFallback` checks signed and partial-tile totals for both
rosters without packing keys; the compact-cache test matches the footprint
forecast to the actual serialized keys. Allocation-only profiling found the
retained public key bytes responsible for the wide fixture's memory stop.
Large Cox fits reserve 64 MiB instead, leaving room for continuous local
columns and risk-set scans; the R harness collects temporary allocations
before running the native worker. The actual cache budget is measured.
The client also gives large Cox workers a 900 MiB Go heap budget. R prepares
and guards the input, then exits before native work begins. Subsequent native
commands restore the hashed input archive and resume the same resident worker;
R returns for the final guard and comparison after native exit. The process-tree
watchdog remains at 2 GB; a Go heap budget is a runtime target, not a hard RSS cap.
Large Cox condensed products retain at most four rounded factor columns
at a time. Every column still accumulates all tiles before one aggregate
cut and opening. Uploads are reused between these public column batches;
exact owner-local conversion can repeat, but protected products do not.
`TestUnitOwnerFactorBatches` checks signed and continuous columns, partial
tiles, both rosters, and one cut per output.

For vectors of at least 32,768 rows, bounded owner-local pools reuse exact,
immutable rational and quantized representations. Each pool retains at most
256 values; continuous columns beyond that capacity continue normally. This
changes allocation only. `TestUnitLargeLocalColumns` checks repeated and
continuous values and their condensed products. Smaller observations use the
same path as the build preceding this allocation fix.

The client test controller keeps one native process per fit. Checkpoints
suspend that process; resuming does not recreate keys or repeat a completed
score or information row. Public progress, input/binary/controller hashes
and process identity are the only checkpoint files. A lost process or changed
identity refuses continuation. Each active or idle interval has an 850-second
native deadline, with a whole-command watchdog below 15 minutes. Thus a fit
may outlive one command, but no continuation runs unbounded. Owner state is
never serialized. Final process exit is recorded explicitly.

The numerical precision planner, Broyden updates, damping and reciprocal
starts are unchanged. GEE tries the final certificate earlier, with a
conservative 80-bit candidate, subject to the old
precision limits. The existing whole-fit 1e-8 certificate still decides
acceptance. This is not a claim of the earliest certifiable iterate;
multinomial's lower precision-dependent candidate and Cox's existing seed
remain. Five-lane planning and the remaining optimizer specification are
deferred.

## Reproduction

Build the cross and guard test executables from `inst/dsvert-mpc`, using
`go test -c -tags dsvert_p5_test ./internal/cross` and the corresponding
`./internal/guard` command. Run normal and tagged `go vet ./...`.
The client supplies `tests/p5-unit-native.py` (controller),
`tests/p5-unit-run.py` (one bounded R command),
`tests/test-p5-unit-native.py` (lifecycle regression) and
`tests/p5-unit-evidence.py` (completed-fit collector). Their module
docstrings describe positional arguments. Use one CPU per observation and
at most two concurrent price commands. R needs geepack, VGAM, survival,
jsonlite and digest. The runner archives deterministic synthetic inputs
losslessly after each command and retains their hashes.

Only completed commands, complete passing certificates, admitted final
guards, passing R comparisons and observed native exits qualify for a fit
price. Native payload counts include model, admission and exact joint guards;
two relay legs double those bytes before envelopes. Federation and alignment
are excluded. Wall time sums bounded commands; CPU adds the resident worker
once to R/guard/controller CPU; sampled RSS covers the process tree and
resident worker. Offline evidence archiving and idle time between commands
are excluded. Partial checkpoints never become full-fit estimates.

## Unit observation

At n=100,000, the cold product plus share cut used ten lanes:

| Owners | Bytes/person | Product seconds | Baseline bytes/person | Five-lane plan |
| --- | ---: | ---: | ---: | ---: |
| 2 | 629.49 | 7.21 | 1,740 | 331 |
| 3 | 1,972.51 | 25.34 | about 5,900 | about 1,050 |

The measured unit includes tile padding, but excludes keys, input sharing
and total opening. Its bytes are about 2.8–3.0 times smaller than the old
unit. The five-lane forecast is a different precision configuration. The
retained Gaussian flood and exact CRT path also differ from the faster
prototype's time forecast.

## Completed p=20 prices

All eight requested prices include admission and exact joint guards. Each
completed with one information evaluation, no precision refinement, a passing
whole-fit certificate and R comparison at 1e-8, and observed native exit.
Every observation uses one core; the two-command concurrency limit remains.

| Model | Owners | n | Native GB | Rounds | Wall / CPU s | Peak RSS GB | Previous GB / byte reduction |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Gaussian exchangeable GEE | 2 | 10,000 | 3.426 | 2,499 | 1564 / 1532 | 1.491 | 18.591 / 5.43× |
| Gaussian exchangeable GEE | 2 | 100,000 | 10.043 | 2,407 | 3988 / 3927 | 1.970 | 131.883 / 13.13× |
| Gaussian exchangeable GEE | 3 | 10,000 | 9.746 | 7,164 | 3454 / 3404 | 1.506 | 50.604 / 5.19× |
| Multinomial K=4 | 2 | 10,000 | 4.621 | 4,212 | 2520 / 2456 | 1.476 | 24.201 / 5.24× |
| Multinomial K=4 | 2 | 100,000 | 19.860 | 3,768 | 7718 / 7612 | 1.712 | no complete baseline |
| Multinomial K=4 | 3 | 10,000 | 14.058 | 10,262 | 4148 / 4069 | 1.469 | 66.865 / 4.76× |
| Cox Breslow | 2 | 10,000 | 9.026 | 4,861 | 1259 / 1233 | 1.640 | 27.475 / 3.04× |
| Cox Breslow | 2 | 100,000 | 58.225 | 26,495 | 8602 / 8457 | 1.858 | no complete baseline |

Q2 supplies the GEE and multinomial baselines; Cox step B supplies the
completed n=10,000 baseline. Cox B at n=100,000 stopped after 71.429 GB of
partial share work, so it supplies no complete-fit ratio or CPU comparison.
The unit plan’s roughly 400 GB multinomial and 150 GB Cox figures at
n=100,000 are projections, not measured baselines.

Large GEE uses 10.043 GB versus 131.883 GB in Q2, a 13.13-fold reduction;
CPU falls from 11,157 to 3,927 seconds. Small two-owner GEE/multinomial and
three-owner GEE consume more CPU than Q2; three-owner multinomial uses
4,069 versus 5,073 seconds. Cox B has no complete CPU resource record.

These observations retain their executable hashes. Later changes outside a
recorded workload’s path do not relabel an old executable as a new build.
The large Cox price uses the four-column factor workspace and separate R/native
phases. Its maximum command was 409 seconds, across 57 bounded commands and
53 live checkpoints. The 54-case small validation grid is still in progress.

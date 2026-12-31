# Step F: shared work, certified inference and dead-code cleanup

The server started from `82922c6` and the client from `5cc9c78`, after merging
`nodp/exact-fast` into `row3-speed` without rebasing.

## Measurement method

Every timed invocation pins the R process and all native descendants to one
logical CPU, with one BLAS/OpenMP/Go thread. The ledger records the selected
CPU for each invocation. Sampling runs on a separate CPU. Both direct
competition and work on an SMT sibling occurred; sampled process CPU time
does not measure the throughput lost to sharing a physical core.
Host load, CPU/I/O/memory pressure, process-tree CPU, peak RSS and total
scratch use are sampled. These fixtures run through DSLite's registered
aggregate boundary and the production native engine. They do not measure
remote network latency. Bytes count both serialized relay legs; calls count
actual aggregate requests.

A continuation replays only exactly matching, fully completed public totals.
It repeats owner preparation and disclosure admission. Synthetic data and
installed-build digests bind every checkpoint; the synthetic fixture replaces
random per-login revision labels only after that check. Production moment
reuse retains the actual revisions. No reference coefficient initializes the
optimizer, and no interrupted native state is reused. Each matching, setup,
recovery and cleanup invocation contributes its complete elapsed time.

An external 840-second deadline bounds every benchmark invocation. The final
large runner starts score or information passes only before 240 seconds;
within an information pass it starts requests through 420 seconds, and it
starts objectives through 600 seconds. It checkpoints complete
information requests within one middle-owner product family. Requests use
at most 24 outputs; the second candidate temporarily subdivided to 12 after
its scratch interruptions. Completed prefixes retain their exact binding. A persistent
plan fixes every later subdivision. It assembles the actual error
enclosures from those requests. Final production information groups use at most 24
outputs in one product family and six combination/recipient pairs
for at least 8,192 aligned rows, including
private cohorts with fewer admitted rows. Smaller cohorts retain 48-output
groups. Weighted moment groups use 24, after larger groups exceeded the
scratch watchdog. The watchdog stops at 600 MB to leave headroom below the
700 MB scratch allowance. Interrupted runs are included in the development
ledger, with incomplete traffic marked as a lower bound.

## Why step E exceeded step D

The supplied large timings were 136.31 minutes in E and 86.073 minutes in D.
E's first information tolerance was 1.307082e-11, compared with 3.753145e-10
in D: about 28.7 times tighter. Fractional precision rose from 90 to 102 bits;
the corresponding information relay volume rose from 17.633 to 23.359 GB.
E's unique information work took 3493.265 seconds, versus 637.121 for scores
and 106.369 for the objective. Its charged continuation chain also included
an 840.03-second interruption, 296.08-second fresh matching and repeated
admission. Sampled CPU time was 7735.95 of 8178.34 elapsed seconds (94.59%).

Thus stricter certificate proposals and repeated work are directly visible.
Host contention is recorded, but changing builds and host conditions prevent
a controlled estimate of its causal contribution. F preserves the coefficient, SE and deviance limits, explicitly checks
reported covariance against 1e-8 for both owner counts, and carries Gram
and shared-score structure through the
inference certificate; work-budget proposals remain subject to refinement.
The derivations are in the client's `inst/docs/logistic-optimizer.md`.

A precise three-owner logistic fit can propose a Newton correction using its
already verified score and information. The uniform derivative bound
`abs(mu'') < 1/10` encloses the score remainder by `r^2/20` and the
information drift by `r/10`, where `r` bounds the predictor displacement.
Shared Gram structure, quantization boxes and floating-point evaluation
allowances propagate through the correction. The original final certificate
decides acceptance, including the normalized propensity goal of `3e-12` and
reported coefficient, SE and covariance limits of `1e-8`. A rejected
correction restores the original point and strict stopping goal. Two-owner
and ordinary non-precise fits retain their existing optimization path.

## Cleanup scope

The server's old standardised Gram path remains live through two-owner IPW
stacked inference (`.vert_logistic_passes`). Exported lasso entry points,
registered S3 methods and helpers used by remaining tests also remain.
Undispatched k2/exact-GC code and its private implementation/test closure,
and unreachable legacy R cleanup code, were removed. The still-used `min`
and `ellipticP256` helpers moved unchanged. Current native protocols,
parameters and admission checks were not changed.

## Evidence

The [invocation ledger](row3-f/development-ledger.csv) includes successful,
failed, interrupted and discarded measured work. Its `completed` field means
a completed benchmark fit; validation rows report their process exit status
and have separate assertion totals. The [R comparisons](row3-f/comparisons.csv)
keep rejected enclosures as rejected rows. [Build fingerprints](row3-f/final-build.json),
[validation results](row3-f/validation.csv), [reference package versions](row3-f/reference-packages.csv)
and the [111-file removal inventory](row3-f/removed-files.txt) are retained here.

A component experiment changed only the weighted information order after
fresh admission and reuse of exactly matching completed public totals.
Putting the smallest local column block in the middle and the largest at the
input owner reduced that stage from 1,470,667,304 to 1,168,700,365 relay bytes
and from 1,254 to 955 calls. Both full result enclosures passed; the reordered
covariance bound was 9.446084e-9. Elapsed stage times were 130.349 and 139.262
seconds under changing SMT contention, with profiling enabled in the latter.
This is a work reduction, not a measured full-fit speedup.

The latter profile contains 129.94 seconds of sampled R execution. Parsing
accounts for 22.53 seconds of self time (17.34%); regular expressions, string
assembly and slicing add substantial cost. Native descendants run outside
that R profile. The profile does not justify bypassing the registered-method
parser or admission boundary.

The first fresh native fit with certified corrections (Q) completed in
604.670943 seconds, including matching and cleanup: 10.077849 minutes, so it
missed the target. It used five propensity scores and four outcome scores,
one information pass each. Fit work relayed 7,931,397,466 bytes in 7,116 calls;
matching added 69,003,872 bytes and 251 calls. The largest R discrepancy was
4.852130e-11; all eight comparison enclosures passed. Reported covariance
bounds were 3.485924e-9 and 5.616146e-9. Its process tree peaked at
1,440,272,384 bytes RSS and total scratch at 549,187,584 bytes.

The final uncentred n=300, p=5 IPW fixture (R) completed in **545.874020
seconds, or 9.097900 minutes**, including matching and cleanup. It relayed
**8,035,594,809 bytes in 7,356 aggregate calls**, with five propensity scores,
four outcome scores and one information pass for each model. All eight R
comparisons are enclosed and below `1e-8`; the largest discrepancy is
4.861545e-11. Propensity/outcome covariance bounds are 3.475691e-9 and
5.616147e-9. Peak process-tree RSS was 1,450,070,016 bytes and total scratch
539,975,680 bytes. The initial precise three-owner score proposal is `1e-5`.
R's relay volume is 0.44% above Q's, with eleven fewer aggregate calls.
Changing host contention prevents attributing their timing difference to
that initial proposal alone; both complete measurements are retained.

The full current R suites pass: server 2,738 assertions without skips; client
5,470 assertions with four expected missing-connector skips; neither has a
failure or warning. All five Go packages pass against the unchanged native
sources. The final server rerun uses the exact configure build flags and
records its earlier scratch-limited build attempts separately.

The earlier large chain used a frozen pre-correction client library and is
retained as development work: 2,129.065145 seconds (35.484419 minutes), with
36 of 231 information outputs complete. Its interruption, fresh matching,
two repeated moment computations after recovery, and a post-cleanup runner
parse error are all charged. A competing process was pinned to CPU 0; at
425 seconds of F5 the entire benchmark tree was paused for 0.001 seconds and
moved together to CPU 1. No elapsed time is subtracted.

Each revised large build starts from fresh identities and matching with the
production grouping above. Each runner is snapshotted before execution.
Synthetic moment replay now binds a verified public entry to the current
signature only after fresh admission and exact fixture/build/request,
coordinate, column, cohort and precision checks. This benchmark-only recovery
does not change production cache rules. No native state or private key is
replayed. Build fingerprints distinguish all libraries, and no completed
total crosses a build boundary. The n=300 IPW scheduling path is unchanged
by the later large-cohort grouping.

The second candidate's third fitting invocation stopped at the scratch watchdog
after 282.482604 seconds, with a measured peak of 622,305,280 bytes. Its first
24-output information request completed and verified; the second did not.
Interrupted service state and its alignment ticket were quarantined, followed
by fresh identities and matching. All elapsed time remains charged, while
the interrupted invocation's recorded traffic is a lower bound.

Recovery preparation repacked the older evidence archives, retaining every
member. Gzip-compressed RDS files became their exact uncompressed R
serialization streams inside the solid compressed archive. Every payload
digest was checked before replacing either archive; other files remained
byte-identical. This freed 68,472,452 bytes without dropping evidence. Both
repacking invocations and the initial failed writer invocation are charged
to that candidate's chain. The scratch watchdog remains 600 MB.

The fifth fitting invocation hit that watchdog at 600,420,352 bytes after
151.876583 seconds. Its fifth information batch did not complete. The four
completed batches (96 outputs) remain intact. Fresh identities and matching
are charged again; new uncompleted requests are subdivided to at most 12
outputs, retaining the numerical implementation and every existing output
binding. The abandoned 24-output plan had no completed children. The
continuation assembly tests and generated-wrapper parse checks pass. A closed
installation log was also losslessly compressed; its small elapsed cost is
charged even though it overlapped the fifth invocation on the same core.

That candidate was stopped at a completed checkpoint after 3,186.093510
seconds (53.101558 minutes), with 195 of 231 information outputs verified.
Six information groups and the objective remained; the first of those
six-output groups took 100.003 seconds. Its complete cost remains development
work, rather than a completed fit or a successful timing.

The final production change groups totals with the same first-owner
pre-product and recipient before forming bounded information requests.
Those totals share a forwarded protected row. On this fixture, 15 requests
use 28 forwarded combination/recipient pairs, compared with 73 in the prior
production schedule. Each request caps combination/recipient pairs at six
independently of the 24-output cap. This uses only public ownership and symbolic column indices;
every original matrix total still appears once. Its actual enclosure is
reassembled at the original position, and function bounds take the maximum
over requests. A fresh installed build and fresh matching price this change;
no public total from either prior candidate enters it.

A discarded scheduling prototype counted distinct input-owner column
products, which are evaluated locally at the recipient rather than uploaded
as separate inputs. Its 99-to-74 count was therefore not a traffic saving.
The final test evaluates the actual producer graphs, confirms the 28
forwarded pairs, and encloses all 231 reconstructed totals within `1e-8`.

The final centred n=10,000, p=20 logistic fit completed in **3359.947439
seconds, or 55.999124 minutes**, across fresh matching and seven fitting
invocations. Every continuation, repeated admission and cleanup is charged.
The chain relayed **28,072,012,507 bytes in 24,281 aggregate calls**. It used
four score evaluations, one information pass containing 15 complete requests,
and one objective pass. All four R comparisons passed:

| Metric | R discrepancy | Certificate bound |
|---|---:|---:|
| Coefficients | 1.321000e-10 | 6.829748e-10 |
| Standard errors | 2.228322e-13 | 8.578462e-10 |
| Covariance | 1.393480e-14 | 2.279702e-10 |
| Relative deviance | 4.158907e-16 | 5.085855e-10 |

Peak process-tree RSS was 1,719,484,416 bytes and total scratch was
521,658,368 bytes. Sampled process CPU time was 2750.52 seconds, or 81.86%
of elapsed time. External native tests competed directly with the third
fitting invocation on CPU 1. At about 538 seconds its whole process tree
was stopped for 0.001467 seconds and moved together to CPU 3. Subsequent
external tests occupied CPUs 0 through 3, including CPU 3. The fit always
used one logical CPU; all contended and paused time remains charged.
Occupancy cannot quantify the additional throughput lost to SMT contention.

The [complete price summary](row3-f/final-prices.json) records both successful
targets and both incomplete large candidates. The ledger contains 83 measured
invocations totaling 356.438435 minutes, including validation and discarded
work; this sum is not calendar duration. The largest measured development
scratch peak was 699,187,200 bytes. No final-chain invocation was interrupted,
and its traffic totals are complete.
The inherited certificate scope limitation remains: local floating-point and
library arithmetic is not completely certified end to end.

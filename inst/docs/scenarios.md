# Scenarios tracked during steps 2c–2f

| Scenario | Current behavior | Evidence |
| --- | --- | --- |
| Three-owner skeleton nodes packed into one row | Keep node positions independent of output indexing; each node/inner-term pair contributes once and has its own cohort magnitude band | `test-model-row3.R` at n=200/1000; client `test-row3-error.R`; native `TestProtectedRowGraphThree` across two ring blocks |
| Wide separate-key chains | Check primes exceed 2^40 and stay below 2^53; full-width modular products, unchanged 2^64 flooding and `CheckStandard`; search forward moduli before enlarging the ring | `TestChainBudgetProfiles`, `TestChainFloorAndCachedCapacity`, `TestSeparateKeyForwardArithmetic`, authenticated three-/five-owner and repeated-owner chains |
| Small input blocks and many totals | Fill ciphertexts with a column-major stream; choose exact strided replies or Galois packing by complete polynomial cost within a resident-polynomial target, preserving a full-polynomial probe | Native `TestPackedColumnStream`, `TestPackedNormBoundary`, `TestStridedReplies`, `TestPackingCost`; `TestPackingUsesConstructedCapacity`, three-owner Gram and joint Gaussian fixtures |
| Complete, aligned Gaussian models | Protected pairwise Gram totals, exact verified CRT, adaptive quantization; arbitrary complete-cohort owner rosters | Client `step2c-stage.R`, `step2c-benchmark.R`, two-/three-owner grid and five-/ten-owner `step2d-gram.R` |
| Factors, local transforms, cross-owner Gaussian interactions | Expanded local bases; cross-owner interactions currently require two owners | Weighted factor/interaction fixture in `step2c-stage.R`; private-cohort `step2c-joint.R` |
| Weights and offsets | Two-owner positive-weight joint cohort; resident likelihood constants use that same cohort | `step2c-stage.R`, `step2c-joint.R`, `step2c-joint-poisson.R`, `step2c-joint-logistic.R` |
| Gaussian AIC with filtered weights | Standard AIC unavailable; `cohort.aic` labels the admitted positive-weight result. Base R's pre-weight frame needs another protected operation | `step2c-joint.R`; design-note specification question |
| Correlation, PCA, ridge and Gaussian lasso | Reuse immutable moments; cor and PCA compute the Gaussian fit's moments (exact local coordinates, restored to original units), so a reuse equals a fresh computation at the same precision, values and error bounds alike; cached moments are keyed on their coordinates (normalisation and centring), so a model without an intercept computes its own and local coordinates are never served as original units; several column sets of the same rows stay cached; complete-case cor/PCA support local subsets; no training scores. A fresh correlation costs what the fit's moments cost: n=3,000, six columns, two owners 8.0 s and 62 MB (4.7 s and 29 MB with the earlier standardised columns); three owners at n=600 run the keyed chain, 37 s and 268 MB (5.2 s and 23 MB). Private-cohort correlations of columns near 1e4 were off by 5e-6, now 1e-12 | `step2c-stage.R`, `step2c-joint.R`, `step2c-reuse.R` (two and three owners: no protected work, bounds cover the exact pooled moments, identical to a fresh computation), `step2d-gram.R`, `test-core-gram.R` |
| Saved fit reused after source change | Source revisions invalidate fresh-fit caches; saved released moments remain immutable snapshots | `step2c-cache.R` |
| Missing values, subsets, zero weights | Two-owner joint admission supports na.omit/na.exclude and conjunctions of local predicates; excluded rows contribute zero | `step2c-joint.R` and `step2c-joint-poisson.R`, `step2c-joint-logistic.R` |
| Numeric or derived columns becoming binary after a private filter | Reuse authorized counts where possible; prove nonbinary from local frequencies where possible; logistic products of two local binary indicators (a binary response or factor levels, such as y times a rare level) are counted jointly at admission and every cell is checked against nfilter.tab; other ambiguous cases remain closed pending the specified operation | Server `test-model-admission.R` (cross cells admitted and refused below nfilter.tab); installed IPW propensity with a rare factor on a private cohort; design-note specification question |
| Empty and rare factor levels | Drop absent levels; refuse present levels below either owner's tab threshold before statistical shares | `step2c-joint-factors.R`; native joint admission functional test |
| Joint level counts seen by the owners during admission | Every owner learns N and every level count of the joint cohort (factor levels, binary columns, logistic cells), small ones included, before refusing below nfilter.tab: two owners through the masked joint counts (core specification, draft 4, step 16), three or more through the multi-owner admission chains (steps 6-7). Accepted for now as a stage: the counts are aggregates and never reach the client before admission. Step M now tests the protected comparison for two and three owners, one comparison per count and only one aggregate pass bit to owners. Production adoption still waits for reviewed entry and coordinator approval | Native `TestJointAdmissionCountsAndDecision`, `TestMultiOwnerAdmission`; tests-only: `TestHiddenCountsFile`, client `p5-hidden-counts.R`, `p5-m-results.json`; production entry remains pending (`dsvert-mpc-spec.md`, step 11) |
| Contrasts | Pin local default settings; preserve supplied factor contrasts and unnamed matrix columns unless absent levels are dropped | Server `test-model-admission.R`; protected joint and staged `step2c-contrasts.R`; full public contrasts argument remains unfinished |
| Aliased or ill-scaled columns | Scale adaptively; singular Gaussian designs are currently refused, unlike R's aliased result. Formula-based ridge inherits this limitation | `test-core-gram.R`; alias parity remains required |
| Poisson | Resident score-only BFGS; final information; weights, offsets and private cohorts | `step2c-poisson.R`; joint fixture; six-size benchmark |
| Logistic and non-convergence | Binary responses and integer weights; analytic link and coefficient-residual bounds; non-convergence refuses | `step2c-logistic.R`, `step2c-logistic-offset.R`, joint fixture |
| Resident packed replies | Accumulate in final coefficient positions; retain ceil(outputs/stride) ciphertexts plus the separate probe, reuse encoding/multiply-add buffers, and release large temporary allocations between CRT lanes | `TestStridedReplies`, exact-integer and authenticated packing tests; step-2e RSS attempts retain initial failures and subsequent reruns |
| Large resident score products | Generate row-block products from resident basis/link factors instead of storing every information vector | Server `test-model-score.R`; installed federation tests and RSS harness |
| Process-tree memory budget | Step-2e Gaussian grid passes a 2 GiB watchdog; the 384 MiB policy completes Poisson n=100,000/p=20 at 1.400 GB and logistic n=1,000/p=20 at 1.257 GB on the 384 MiB policy and n=10,000/p=20 at 1.967 GB on the earlier 512 MiB policy. These are separate snapshots, not a general memory guarantee | `scratch/step2e/budget-grid`, `release/poisson-large`, `release/logistic`, `budget/logistic-medium`; manifests and resource records |
| GLM reference stopping | Completed iterative fixtures agree within 1e-8 with tightly converged R. Default-stopping R's stored SEs differ by up to 8.03e-8 for Poisson and 1.50e-8 for logistic; default-R parity at that tolerance is not claimed | Both reference errors retained in `step2c-iterative-benchmark.R` output and `scratch/step2e/measurements.csv` |
| Binary relay and local numeric representation | Versioned fields preserve the authenticated envelope and exact local binary64 values; all servers require runtime API 4.3.0 | Native packet/cross-structure round trips, `test-model-binary.R`, installed `step2c-admission.R` |
| Interrupted verification | Persistent pending record; administrator reviews and clears locally | `TestCrossCompletionNeedsBothAcknowledgements` |
| Concurrent analysts | Two independent analyst processes share the same two service roots and complete on one CPU; step-2e memory-aware snapshot: 22.40 seconds and 686 MB combined peak RSS | Client `step2c-concurrent.R`; scratch `step2e/budget-concurrent/summary.json`; native completion test |
| Replaced or lost worker | Restart the fit; no cryptographic session secrets are saved | Step-1 worker lifecycle tests |
| Partial overlap and duplicate IDs | Retain step-1 alignment behavior | `step1-alignment.R`, `step1-inputs.R` |
| Repeat fits on the same aligned cohort | A later `ds.vert.align()` on the same servers, tables and identifier columns in the analyst's R session sends each server its own sealed row order from the last alignment: no matching, a fresh federation with fresh session keys, no session randomness or preprocessing reused (tickets hold rows, alignment id, roster and the identifier fingerprint only). The alignment's source revision is its identifier column: a server whose identifiers changed refuses its part and people are matched again; another roster has no cached part. Other columns may change, as the saved alignment allows | Client `alignment-reuse.R`: n=10,000, two owners: matching 8.5 s, 7.3 MB, 86 calls; reuse 1.4 s, 0.48 MB, 16 calls in the same login, 1.7 s after a new login; three owners: 15.8 s, 15.7 MB, 170 calls against 1.4 s, 0.73 MB, 24 calls (2.0 s after a new login); a changed identifier and a two-owner roster of the three match again; every fit within 1e-13 of R. Two consecutive fits at n=100,000: two owners 79.8 s, 73 MB against 9.3 s, 5.6 MB; three owners 147.6 s, 157 MB against 12.2 s, 8.4 MB |
| Other R options | na.fail/pass/custom actions, pairwise correlation, nonseparable cross-owner subsets, grouped binomial outcomes and cross-owner iterative interactions remain unfinished | Explicit producer refusals; not represented as supported |
| Three or more owners with filters or joint products | Gaussian and Poisson models (and correlation, PCA, ridge and lasso on them) admit a private cohort (subsets, missing values, zero weights at any owner) by the multi-owner joint admission, then run every total through every owner on the keyed chain; when every owner states a complete cohort, step 17 runs without admission. Three-owner logistic, NB, ordinal, survival, binomial lasso and Gaussian/binomial IPW use the same joint admission and multiply every owner's eligibility into their protected factors; local-total shortcuts require the complete cohort | Native `TestMultiOwnerAdmission`; client `multi-owner-admission.R` and `catalogue-row3-private.R` (see "Three owners: joint admission") |
| Wider scope | Multi-owner iterative models, Cox ties/strata/start-stop and general grouped designs remain unfinished | No parity claim |

Benchmark files identify installed-source snapshots, CPU affinity, peak process-tree
RSS and all measured traffic. Functional tests do not approve the candidate
cryptographic profile. Quantization, analytic-link and optimizer certificates
are not yet a whole-fit floating-point proof. Fixed output-total capacity still
requires automatic tiling; the unrestricted-size goal is unfinished.

For `n=100000, p=20`, the original step-2c Poisson fit peaked at
2,084,159,488 bytes of process-tree RSS, including the analyst and both
simulated services. Its benchmark also retained two full plaintext GLM fits
and pooled simulation objects. Two decimal 2 GB watchdog runs with these
objects retained were stopped at 2,009,755,648 and 2,020,274,176 bytes and
produced no fit. Both used Go's 256 MiB soft memory limit; the second also
used `R_GC_MEM_GROW=0`.

The iterative benchmark now retains only reference coefficients, standard
errors and deviance, and releases unused client benchmark objects before
protected fitting. With the same installed model code and Go's original
384 MiB soft limit, the Poisson rerun passed the decimal 2 GB watchdog at
1,969,205,248 bytes peak RSS and 1,088.212 fit seconds. All attempts remain
under `scratch/step2c/measure-physical-*`, with frozen fixtures,
installed-code hashes, commands and resource records. The original largest
logistic run exceeded its 2 GiB watchdog at 2,149,797,888 bytes after
12,913.9 seconds and produced no fit; this historical failure is retained alongside the later step-2f measurements.

| Step-2d addition | Behavior and evidence |
| --- | --- |
| Local multiple imputation | Original local numeric/categorical draw procedures; protected analysis fits and Rubin pooling; temporary tables removed after every round. Numeric plain-R parity on two and three owners: `step2d-mi.R`. Non-permissive data creation is refused. This does not claim pooled-data MICE. |
| Gaussian mixed models | Complete-cohort grouped moments for one grouping term and numeric random slopes; random columns must remain local with more than two owners. ML/REML random-intercept and numeric random-slope parity on two and three owners: `step2d-lmer.R`. Every fit is certified (score over curvature of the profiled criterion, `.vert_lmm_certificate`; moments at 52 fractional bits, refined to 58 and 64 when the bound fails): n=300, 6 groups, bounds at most 1.1e-11 (coefficients) and 1.5e-12 (SEs), 14-35 s; the slope references (lme4 refined by numerical scores) differ by up to 4.5e-10 in SEs, while a Newton-polished optimum of the exact moments matches the fit to 4e-16. Nested/crossed terms, random factor contrasts and other lmer options remain unfinished. |
| Larger local transfer frames | Strict DSLite requests remain below its one-million-character lexer boundary; final opaque fragments are consumed by their named phase. Native checks are unchanged. `step2d-gram.R`, `step2d-mi.R`, and the repeated joint Gaussian fixture. |


Step-2d installed-code measurements cover n=1,000/10,000/100,000, p=5/20,
and two/three owners for the implemented Gram families, five-group
random-intercept ML/REML and local MI with m=2. The largest two lmer fixtures
initially failed against a finite-difference lme4 reference. Independent
plaintext row-whitening/QR scores resolved its numerical instability; fresh
protected reruns meet the unchanged 1e-8 thresholds. The original failures
remain in scratch/step2d/attempts.csv. The maximum measured process-tree RSS
in the passing grouped grid was 1.896 GB. These checks do not establish a
general memory bound or whole-fit floating-point certificate.

The native binary64 quantizer is compared with an exact rational oracle.
Invalid mixed-model controls and exhausted variance searches refuse rather
than claim convergence (`test-protected-lmer.R`). Five- and ten-owner Gram
fixtures include owners without selected model columns (`step2d-gram.R`).
The separate-key row chain, Gaussian GEE, negative binomial and ordinal
remain unimplemented; their grid entries are marked unavailable, not passed.


| Step-2f addition | Behavior and evidence |
| --- | --- |
| Wider plaintext CRT fields | Keep the same ciphertext parameters and flooding inequality; choose a fitting plaintext width per committed tile. Exact signed boundary reconstruction and full-width scalar products: `TestProfileCapacity`, `TestWideScalarProducts`. Installed model measurements remain separate from this functional parameter check. |
| Polynomial wire encoding | Word encoding is byte-identical to the bit-by-bit oracle; reject noncanonical coefficients. `TestPolynomialWireCompatibility`; unchanged signed totals through direct, strided and Galois releases. |
| Smaller logistic ranks | Drop a component only after a directed MPFR residual test on the full rectangle. The receiving owner independently verifies the same factors: `test-logistic-series.R`. |
| Actual-capacity layout selection | The 143-input/176-total information shape at n=10,000/fraction=44 uses three lanes and stride two (350 uploads, 331.9 MB working-state estimate), rather than the old conservative stride four. n=100,000/fraction=44 correctly retains four lanes and stride four. `TestPackingUsesConstructedCapacity`; installed step2f manifests and grid results. |
| Sparse information multipliers | Empty planned multipliers remain zero; every statistical output still receives its independent final zero and the full probe remains active. All-zero outputs and cross-column boundaries: `TestPackedColumnStream`. Construction benchmark: 14.8 MB/38 ms to 0.32 MB/0.96 ms. |
| Design-row range bands | Dyadic local design bounds include the intercept and guard rounding just above powers of two; repeating rows does not enlarge the bound. `test-design-radius.R` (30 expectations); installed logistic reference fit. |
| Logistic information perturbation | Complete unweighted local Gram blocks bound a uniform link-error matrix in operator norm; entrywise quantization and generic weighted/joint fallback remain. `test-information-bound.R` (22 expectations), installed reference fit. This does not complete the missing local floating-point certificate. |

Step-2f measurement conventions and all intermediate/superseded snapshots are in
`scratch/step2f/MEASUREMENTS.md`. The freshly instrumented step-2e n=10,000/p=20
logistic baseline uses the pushed 384 MiB policy and measures 3,389.164 seconds,
15.616 GB and 1.343 GB peak RSS; it is not the earlier 512 MiB result. The first
combined wider-lane/rank candidate measures 1,168.808 seconds, 5.468 GB and
1.051 GB peak RSS on that fixture. Later installed snapshots have their own
source hashes and measurements. The keyed chain, session-wide encrypted-column
reuse, negative binomial, ordinal and Gaussian GEE remain absent.

The final step-2f arithmetic snapshot (`9284714` server, `63fc3d6` client)
passes all 12 two-/three-owner Gaussian cases and all six two-owner Poisson
cases at n=1,000/10,000/100,000 and p=5/20. The largest Poisson fit measures
617.336 seconds and 3.482 GB. Current logistic n=10,000/p=20 measures
796.315 seconds, 3.933 GB and 1.497 GB peak RSS; n=100,000/p=5 measures
2,613.469 seconds, 13.026 GB and 0.892 GB peak RSS. The small wide logistic
case regresses versus the earlier 44-bit candidate because its 40-bit start
still needs refinement; it measures 597.999 seconds and 2.259 GB. The
committed client `step2f-breakdown.R` and `step2f-results.py` reconstruct
accounting and distinguish completed, failed, pending and unavailable cases.

An isolated smaller-modulus byte screen keeps the same functional flooding
inequality. Three nominal 50-bit Q primes need at least five plaintext CRT
lanes for the tested information shapes, even when each lane is optimistically
granted an upper capacity without requiring distinct available primes.
The resulting raw polynomial byte floor is 24.6% above the four-prime layout.
This rejected screen changes no installed parameters and is not a security
assessment or approved smaller-Q profile. Its failed narrow-prime enumeration
and final capacity relaxation remain in `scratch/step2f/parameter-cost` and
`scratch/step2f/logs`.

The required logistic n=100,000/p=20 fit completes on that same installed
snapshot: 5,291.527 seconds, 24,459,201,398 DSI bytes and 29,486 calls. Its
maximum coefficient/SE errors against tightly converged R are
6.50e-14/1.29e-12. Final information uses rank 11, 11+121 input vectors,
three CRT lanes and strides one/two. Peak process-tree RSS is 2,083,454,976
bytes: below the 2 GiB watchdog, above decimal 2 GB. All 24 supported grid
cells pass; the 48 cells requiring three-owner iterative models or
NB/ordinal/Gaussian GEE remain unavailable. This is a complete measurement
of the existing producer, not completion of step 2f or the performance target.
The exact reconciliation is produced by `dsVertClient/tests/step2f-breakdown.R`.
and `scratch/step2f/inference-large/binomial-100000-20-2`.

## Step 2g: client overhead and native scheduling; row producer still pending

| Scenario | Behaviour | Evidence |
| --- | --- | --- |
| Large authenticated relay fragments | Quote directly only after a complete safe-ASCII check; use R's own literal encoder for every other string. A final newline is excluded by an absolute end anchor. Server parsing is unchanged. | Client `tests/testthat/test-call-text.R`: 267 installed assertions, including every non-NUL ASCII byte, Unicode, escaping and large fragments. |
| Small containers or explicit CPU limits | Keep one worker for a one-/two-CPU default budget; otherwise use at most two, at most half Go's default affinity/container budget, and no more than a smaller explicit limit. Keep low process priority. | Native `TestNativeBudget`; installed one-core grid and separate bonus measurements in `scratch/step2g`. |
| Current medium logistic fit | Coefficient-total arithmetic, accuracy checks and polynomial traffic are unchanged. Client remainder falls from 175.252 to 75.862 seconds; full fit changes from 797.726 to 748.390 seconds on the shared host. Both use 3.933 GB DSI traffic and pass tight-R comparisons. | Current installed `n=10000, p=20` baseline/current fixtures; exact reconciliation from client `tests/step2f-breakdown.R`. |
| Optional native scheduling capacity | A separate two-worker Poisson `n=1000, p=5` run takes 59.084 seconds versus 55.674 for an adjacent one-core control; both use 0.359 GB and 850 DSI calls. This measurement establishes no speed bonus. | Installed paired runs in `scratch/step2g/bonus-control` and `scratch/step2g/bonus-poisson`, with recorded CPU affinity and worker limits. |
| Two analysts sharing service roots | Independent simultaneous fits both agree with pooled R; combined peak process-tree RSS is 613,367,808 bytes. | Installed concurrent-analyst fixture and resource record in `scratch/step2g/concurrent`. |
| Three-owner Poisson/logistic and missing families | These remain unavailable. No prototype is exposed as a model endpoint, and an unavailable grid cell is never recorded as a passing fit. | Installed client availability checks and explicit grid coverage under `scratch/step2g`. |

The installed step-2g runtime (`53ef18f` server, `cc3a91d` client) passes
all 24 supported one-core grid cases: two-/three-owner Gaussian and
two-owner Poisson/logistic, at n=1,000/10,000/100,000 and p=5/20. The other
48 requested grid cells remain unavailable. All completed cases stay below
decimal 2 GB in sampled process-tree RSS; the watchdog uses 2 GiB.

The largest logistic fit takes 4,561.379 seconds, 24,459,201,490 DSI bytes
and 29,486 calls. Its maximum coefficient/SE errors against tightly converged
R are 6.49e-14/1.29e-12, and sampled peak RSS is 1,913,700,352 bytes.
Its client remainder is 695.256 seconds. Both medium and large logistic
accounting reconcile every measured byte and elapsed second. The existing
coefficient-total producer and its conditional traffic floor are unchanged;
these results establish no protected-row floor or whole-fit error proof.

No parallel HE evaluator, new chain profile or hardness assessment is included.
The requested separate-key chain still requires its authenticated release graph,
streaming implementation, functional scale/noise accounting and multivariate
numerical certificate. The row specification requests an external parameter
assessment; a supplied profile would not by itself complete these engineering
dependencies. Session-wide protected-column/key reuse and the missing-family
producers also remain unfinished. These are outstanding requirements, not
retired features.


## Step 2h: published parameters and the separate-key Poisson chain

This section supersedes the step-2g parameter blocker above. The supplied
2018 published rule is implemented; no estimator assessment is required here.
The chain composition remains on the outside cryptographer's review list.

| Scenario | Behaviour | Evidence |
| --- | --- | --- |
| Published parameter rule | Enforce actual QP, the three listed dimensions, dense uniform ternary secrets and Lattigo default errors. Record the rule and exact public moduli in returned profiles. | `TestPublishedDimensions`, `TestPublishedProfile`, `TestChainBudgetProfiles`; `inst/docs/parameters.md`. |
| Smaller admissible chain dimension | Size the release modulus beyond coarse 50-bit limbs; the 30-term/123-block three-owner fixture fits N=8192, log2(QP) below 214. | `TestChainBudgetProfiles`; exact integer budget at every release. |
| Authorized separate-key routes | Bind model, alignment, route, factors, outputs and parameters. Require verification before forwarding; release final totals only after all blocks. Returning to an earlier holder keeps its part separate. | `TestAuthenticatedChain`: three/five owners and repeated earlier holders; exact arithmetic also covers ten owners. |
| Interrupted release | Persist pending incidents, clear rows and job keys, invalidate cached federation keys, and require a fresh live federation after clearance. | `TestChainInterruptedRelease`; existing incident lifecycle. |
| Repeated admitted chain jobs | Reuse exact-profile keys within the live federation. Exchange generation references, and combine fresh owner-contributed domains for every job, including repeated job names. Retain at most one idle profile; changing profiles can require another transfer. | `TestChainKeysReusedAcrossJobs`, `TestChainKeysEvictInactiveProfile`; cached-key totals equal exact integers. |
| Large chain messages | Binary polynomial framing; bounded transfer buffers, row blocks and at most eight output columns per R group. | `TestChainWorkerRetainsOutgoingKeyFrame`, `TestChainOutputMemoryCheckedBeforeKeys`; installed strict-DSLite fits. Output and packet budgets are checked before keys/uploads. This is not a proof of bounded whole-worker memory for every input size. |
| Poisson with three or more complete-cohort owners and locally held design columns | Local exponentials, weights and plaintext column products feed the keyed chain. Account for quantization after public dyadic normalization; the final certificate controls refinement. | Installed three-owner fits agree with tight R. `test-model-chain.R` checks weighted offsets, score, information and constants with three/five/ten owners. |
| Protected-row logistic and other families | Logistic row production, multivariate certified link composition, negative binomial, ordinal and Gaussian GEE remain unimplemented in this core. No new producer is selected without a fit measurement. | Availability remains explicit in the coverage table. |
| Reuse across models | Live chain keys are reused within a fit, subject to bounded-cache eviction. Static encrypted columns and keys across R model federations are not yet reused. | Current lifecycle documented in `inst/docs/parameters.md`. |

Step-2h installed manifests, completed fits, superseded attempts and component
accounting accompany the external step-2h report. The measurement collector accepts
an explicit `--chain-families poisson` capability for this snapshot; historical
step-2f/2g defaults still report their missing chain rather than inventing fits.
The whole-fit local floating-point certificate, arbitrary-size memory proof,
packed chain replies and real Opal/Rock/Armadillo boundary validation remain
outstanding requirements.

All 30 supported step-2h grid cells pass on their recorded installed snapshots:
two-/three-owner Gaussian and Poisson, and two-owner logistic, at
n=1,000/10,000/100,000 and p=5/20. The other 42 cells remain unavailable.
Three-owner Poisson at n=100,000/p=20 takes 5,475.967 seconds, sends
33,749,567,601 DSI bytes in 69,448 calls, and peaks at 1,415,528,448 bytes of
sampled process-tree RSS. Its coefficient/SE errors against tightly converged
R are below 2.4e-13/2.7e-14. This is measured support for the complete-cohort
producer, not completion of the other requested families or proof obligations.

The first n=1,000/10,000, p=20 chain attempts exceeded the 2 GiB watchdog.
Completed output tiles retained their parameter tables until the pass closed.
Clearing those tables and transfer buffers reduces replacement peaks to
1.124/1.289 GB; all three replacement wide cases finish below the watchdog.
Later cleanup also drops completed base cross-sum state, compacts temporary
chain heaps, and removes unused coefficient-product workspaces from chain keys.
The idle cache retains one profile and negotiates fresh keys after eviction.
These later changes have separate native and installed tests; the entire grid
has not been rebenchmarked after each memory change. Arithmetic and parameter
selection remain unchanged.

Supplementary five-owner n=100/p=5 full-fit attempts exceeded the same
2 GiB watchdog at 2,167,140,352, 2,150,912,000 and 2,156,593,152 bytes.
The last reached score evaluation 8. Subsequent cleanup also reclaims
temporary heaps after key/release operations and during chunk transfer.
Native arithmetic and installed individual passes do not establish that a
complete five-owner optimizer fit meets the process-tree memory limit.

## Step 2i: two-owner logistic information

The all-row score producer was tested and rejected: the completed n=10,000,
p=20 fit took 1,069.701 seconds and 4.022 GB. Coefficient score passes remain
selected. The information pass uses owner-local plaintext columns and the
separate-key row graph for at least 8,192 rows and 128 information entries;
smaller passes retain coefficient totals. These are producer-selection rules,
not limits on supported analyses.

| Scenario | Behaviour | Evidence |
| --- | --- | --- |
| Two-owner protected information | Upload each certified factor once per row block; combine at the other owner and return only the planned protected rows. Cross-owner entries use local column branches. Reused basis factors upload once, with every certified term included in the integer and functional budgets. | `test-model-row.R` covers weights, offsets, masks and repeated factors; `TestProtectedRowGraph` checks exact totals and term bounds across two blocks. |
| Packed replies | Pack the evaluator with more information entries; keep the smaller output set direct and send only required Galois keys. Keep each key part separate. | Direct, packed and mixed `TestProtectedRowGraph` cases; public parameter and functional budgets remain checked. |
| Bounded accumulator tiles | Keep encrypted tiles in private temporary storage, then pack once after the complete cohort. Retain c0 locally; write no key, decoded row or release share. | Completion checks in `TestProtectedRowGraph`, cancellation in `TestRowSpoolFederationCleanup`; worker shutdown uses the same cleanup. |
| Model expressions | Call heads remain plain allowed names, evaluated only with data columns and allowed functions. | All 13 installed model-expression checks pass. |
| Inference accuracy | Preserve the analytic function certificate, quantization accounting, final coefficient/SE acceptance and automatic refinement. | Installed encrypted n=10,000/p=20 fit: coefficient/SE errors below 5.1e-13/2.1e-12 against tightly converged R. The inherited local floating-point limitation remains explicit. |

The selected n=10,000/p=20 fit measures 647.831 seconds, 3,495,519,116 DSI
bytes and 4,074 calls, with 1,218,465,792 bytes peak process-tree RSS. A fresh
pre-change control measures 727.514 seconds and 3,932,666,054 bytes. The
information phase itself changes from 253.788 seconds / 1,565,295,996 bytes
to 236.692 seconds / 1,128,149,362 bytes. Timing differences in the unchanged
score phase are run variation, not an arithmetic improvement. Both are pinned
to one CPU, with strict DSLite, the same heap target and a 2 GiB watchdog.
`tests/step2i-breakdown.R` reconciles byte categories and elapsed time.

The requested 240-second / 1.5-GB target is not met. Three-owner logistic has
not been started in this step because the two-owner objective remains incomplete.

Step 2k logistic optimizer: full admitted Gram initialization, gradient-only
trial passes and final objective/information passes retain the final numerical
acceptance gate. The correlated 0.7 cross-owner fixture with a 10% outcome is
covered by the client optimizer test and installed benchmark fixture. Offset
null models keep their separate likelihood evaluation. See the client
`inst/docs/logistic-optimizer.md` for the convex slope argument and numerical
scope; no cryptographic parameters or checks change.

## Catalogue A (two owners)

| Family | Chosen behavior | Comparison evidence and status |
| --- | --- | --- |
| Negative binomial | Joint beta/log-theta likelihood; expected beta covariance and conditional observed SE.theta; weights, offsets and joint row admission; protected row information for wide fits | `test-model-nb.R`, client `test-nb-score.R`; installed `catalogue-a.R nb` passes n=1,000/p=5 correlated and rare-factor/missing/subset cases. Other grid cells pending. Measurements: `catalogue-a-results.csv` (for lasso rows the deviance column holds the dev.ratio difference). R theta information uses tight theta.ml tolerance (see `catalogue-a.md`). |
| Ordinal proportional odds | Estimate all slopes and cutpoints jointly; drop absent response levels; retain category disclosure checks and R ordering | `test-model-ordinal.R` checks both transfer paths and admitted cutpoint counts; client `test-ordinal-score.R` compares slopes, every cutpoint and inference with polr. Protected comparison pending. |
| IPW | Propensity logistic fit, then ATE, ATT, ATC or stabilized ATE weights as at most three separable owner factors and the weighted gaussian, binomial or Poisson outcome on one cohort admitted for both formulas; glm's model-based SEs; propagated propensity error in the outcome bounds, with a tighter propensity refit when it limits them; binomial AIC NA (R rounds non-integer weights); two-owner weighted scores use the factor producer and three-owner binomial weights use the protected-row graph. Analyst-chosen coefficients give no capability beyond a local weight expression; the local leverage check covers both designs, the joint influence guard remains future work | `test-model-ipw.R` (every estimand, weighted moments, scores, log-weights, refusals); client `test-ipw-score.R` (WLS and GLM perturbation bounds, sharper score shift, input checks); installed `catalogue-ipw.R` against `glm(T ~ X)` and `glm(outcome, weights = w)`: n=1,000/p=5 pass for gaussian ATE (607 s), binomial ATE (613 s), Poisson ATT with an offset (546 s) and stabilized gaussian ATE with a rare propensity factor, missing values at both owners and a subset (621 s): outcome coefficient/SE errors at most 1.4e-11/7.6e-14, propensity at most 7.6e-14/1.4e-15, deviance and AIC within 4e-14 relative (SEs compared at R's returned coefficients, since glm stores the covariance of its previous IRLS iterate, 3.1e-9 off in the small propensity). A likelihood outcome with that rare-factor propensity needs two precise propensity rounds and exceeds the 15-minute test cap at n=1,000; binomial ATE passes at n=200 (245 s). Propensity with 20 covariates, gaussian ATE: pass (469 s, 2.16 GB, 1.24 GB peak RSS). |
| Binomial lasso | glmnet's objective with weighted population SDs and an unpenalized intercept; proximal Newton on protected scores and information; a certified minimum-norm subgradient bounds each lambda within 1e-8; weights, offsets (null deviance refitted with the offset), subsets and missing values; `lambda` required | Client `test-lasso-score.R` against tightly converged glmnet with weights and offsets, plus a pooled KKT check; installed `catalogue-lasso.R binomial`: n=1,000/p=5, two lambdas, weights and an offset: coefficients within 5.5e-10 of glmnet, dev.ratio 3.5e-11, nulldev 2.2e-16, identical df (183 s, 19 protected passes); n=200 also passes. n=1,000/p=20: within 7.3e-11 of glmnet (443 s, 3.13 GB, 17 passes, 1.20 GB peak RSS). |
| Poisson lasso | As binomial, with exact exponential factors | Same unit test; installed `catalogue-lasso.R poisson`: n=200/p=3 within 3.2e-10 of glmnet (66 s). n=1,000/p=5 with missing values at both owners, a subset, weights and an offset (911 rows): within 5.5e-10 of glmnet, nulldev refitted with the offset within 1.5e-14 (69 s). |
| Discrete-time survival | `glm(event ~ factor(period) + terms, binomial)` on survSplit rows without forming them; time and event at one owner; people at risk, events and survivors per period checked against nfilter.tab; trailing empty periods dropped, a period without events or survivors refused; intercept and period contrasts (or one effect per period); glm's null deviance with offsets | `test-model-survival.R` (both producers against person-period totals, admission counts and refusals); client `test-survival-score.R` against glm on survSplit with weights, offsets, with and without intercept; installed `catalogue-survival.R`: n=1,000/p=5, five periods, weights and an offset: coefficient/SE errors 1.5e-14/2.1e-16, deviance, null deviance and AIC within 2.2e-16, person-period df exact (841 s, 3.63 GB). A rare factor, missing values at both owners and a subset pass with three periods (366 s, errors at most 2.0e-12/3.3e-14). With five periods that fixture, and p=20 with three periods (its first certificate needed a second precision round), exceeded the 15-minute test cap; they are pending, not passed. |
| Tables across owners | Refused before any count is formed: joint admission would show both owners every cell count, small ones included, and the requirements keep small cells hidden from the other hospital. Tables across hospitals wait for the protected comparison; one-owner tables are unchanged | Server `test-model-admission.R` (a level request is refused and forms no category); installed `catalogue-tables.R` (one-owner table equal to R, cross-owner refusal) |
| Inference on released fits | anova.glm-shaped analysis of deviance for nested fits on one cohort; Wald intervals, tests and contrasts from released coefficients and covariance; no server call | Installed `catalogue-inference.R` n=500, nested gaussian, Poisson and logistic fits: anova, confint.default, Wald and contrasts within 1.1e-10 relative of R (395 s) |
| Gaussian GEE | Independence and exchangeable working correlation, geepack's scale and correlation estimators and robust SEs from the Gram, cluster sums and per-cluster scores (response offset by each owner's partial predictor); clusters at one owner refused below the disclosure thresholds; complete aligned cohort; certified: the exchangeable alpha as a fixed point of the scalar map (sign change of the exact T(a)-a on a small interval), beta by one linear solve, the sandwich from the released cluster scores; moments at 52 fractional bits, refined to 58 and 64 when the bound fails; a negative correlation works | Client `test-gee-gaussian.R` against geepack, the certificate refusing a tighter tolerance and 1e-8 moments; installed `catalogue-gee.R`: n=500/20 clusters and n=1,000/40 clusters, coefficients, SEs, scale and alpha within 2.6e-14 of geepack (104 s and 259 s, 2.19 GB); with the certificate, n=300/20 clusters within 1.0e-15 of geepack, bounds (coefficients/SEs) 1.5e-13/2.4e-12 (independence) and 1.8e-12/8.6e-10 (exchangeable), no refinement, 173 s, 0.71 GB (n=200/20 clusters exceeds nfilter.glm); three owners, `catalogue-three.R gee 200` (8 clusters, p=5): within 2.2e-16 of geepack, bounds 6.4e-14/2.4e-11 and 2.1e-12/1.9e-9, 866 s on one core with all three owners' workers, 6.7 GB (n=300 exceeds the 15-minute cap) |
| Lasso path and cross-validation | glmnet's default lambda sequence and stopping rules; cv.glmnet's grouped deviance cross-validation with folds from a variable at one owner, fold-own paths interpolated at the full-data lambdas, held-out deviances as protected sums; binomial deviance unclipped (flagged when bands allow \|eta\| > 11.5) | Client `test-lasso-score.R` (paths and cv.glmnet with fold-aware mocks, path interpolation); installed `catalogue-lasso-cv.R poisson` n=500/p=5, 3 folds, 8 lambdas: lambdas 1.1e-13, coefficients 2.6e-11, cvm 9.2e-12 and cvsd 1.0e-10 relative, lambda.min and lambda.1se exact (558 s, 197 passes). A whole binomial cross-validation exceeds the 15-minute cap even at n=200; `catalogue-lasso-cv-fold.R` checks each fold (n=200/p=2, 3 folds, 3 lambdas: training paths within 4.0e-10 of glmnet, held-out deviances within 3.1e-12 relative, 506-672 s each) and `catalogue-lasso-cv-assemble.R` matches cv.glmnet (cvm 1.2e-12, cvsd 2.6e-11). In `catalogue-a-results.csv` the deviance column of these rows holds the cvm or held-out deviance relative error |
| IPW weights and robust SEs | Integer user weights in both models (`glm(T ~ X, weights = w)`, `glm(outcome, weights = w * ipw)`), Gaussian AIC with `sum(log w)`; HC0 sandwich of Gaussian and Poisson outcomes from one released Gram of local-product columns `w r x_j`; binary outcomes: certified HC0 from one meat pass (`(y - mu)^2 = y + (1-2y) mu - mu(1-mu)`), and stacked (propensity-aware, M-estimation) standard errors for unstabilized ATE weights from the propensity meat and the stacked cross derivatives with their first-derivative tensors | Client `test-ipw-robust.R` (every estimand, weighted and unweighted, factor propensity: meat columns reproduce R's HC0 within 1e-10); installed `catalogue-ipw.R ... weights`: Gaussian ATE n=500 coefficients 4.8e-14, SEs 2.2e-15, AIC 1.5e-14, robust SEs 1.4e-13 relative (607 s); Poisson ATT with an offset n=200 (n=500 needed a propensity refit and exceeded the cap): coefficients 3.7e-13, SEs 7.5e-15, AIC 8.5e-15, robust SEs 2.7e-13 (276 s); binomial ATE n=200: coefficients 4.8e-11, SEs 4.9e-13 (592 s). Binary robust and stacked: server `test-model-ipw.R` (meat and stack passes against plain R for every estimand, user weights); client `test-ipw-robust.R` (HC0 within its bound, stacked against a plain-R `A^-1 B A^-T` whose cross derivative is checked numerically, refusals of tighter tolerances); installed `catalogue-ipw.R binomial 200 3`: HC0 SEs 1.6e-14 from the plain-R sandwich (bound 1.1e-9), stacked SEs 1.8e-14 from the plain-R stacked reference (bound 2.6e-9), coefficients 5.2e-13; 470 s, 1.54 GB, 2,806 calls |
| Discrete-time survival, cloglog link (two and three owners) | `ds.vert.survglm(link = "cloglog")`: glm's binomial("cloglog") on survSplit rows; exact exponentials for at-risk rows without an event, certified series of u/expm1(u), u^2/expm1(u) and -log(1-exp(-u)) (magnitude bounds on the interpolation ellipses in `src/series.c`), Fisher information as glm for the SEs and its absolute drift bound; the coefficient radius uses the observed information (exact rows without the event, a fourth series for event rows, slope 0.43 certified by MPFR intervals); three owners use the same certified links on the protected-row graph, including private admission and the observed Jacobian | Native series against direct evaluation (radii up to (6,4): certified 1e-11, observed 3e-13); `test-model-survival.R` (both two-owner producers against person-period totals); installed `catalogue-survival.R 300 3 ... correlated 1,2.5 cloglog`, weights and an offset, 3 periods, 509 person-periods: one precision round, SE 2.7e-11, deviance 1.2e-16, null deviance and AIC 2.2e-16, df exact; coefficients 4.0e-12 from glm continued past its deviance stop (glm at epsilon 1e-15 stops 2.3e-9 away, with score 7e-7; Fisher scoring converges linearly for this link); 806 s, 2.47 GB, 3,918 calls. Observed-information certificate, `catalogue-survival.R 200 2 ... correlated 1,2.5 cloglog`, 333 person-periods: bounds 3.9e-12 (coefficients) and 1.2e-9 (SEs), within 4.8e-14 of a Newton-polished optimum (3.1e-10 from the continued glm), SE 9.3e-12, no precision round, 524-529 s (479 s with the Fisher radius), 1.28 GB, 2,190 calls; `test-logistic-series.R` certifies the slopes 1/2, 0.63 and 0.43 |
| Three owners: products on the keyed chain | Complete aligned cohort; weighted, offset, interaction and total products as single-vector chains (one local factor per owner, evaluator chosen by factor variety), single-owner totals as local sums; lmer, Gaussian and Poisson GLMs, inference, Gaussian GEE; one-owner tables (cross-owner tables refused) | Client `catalogue-three.R` at n=500/p=5 (y at A, x over A, B, C): lmer 2.6e-13 (9 s), weighted Gaussian 4.4e-16 (107 s), weighted Poisson with offset 3.1e-13 (703 s), anova/confint/Wald 1.0e-10 relative (642 s), GEE 1.7e-15 (774 s), tables exact with three-owner strata refused (69 s); Poisson lasso at n=200, one lambda, within 3.1e-11 of glmnet (573 s; a default path exceeds the cap). A chain group costs about 10-15 s and 200 relay calls whatever n |
| Three owners: remaining refusals | Tables spanning owners, until the protected cell comparison (multi-owner specification, step 12); Poisson IPW and robust/stacked IPW until their three-owner producers are implemented | Refusal messages in `tables.R` and client `ipw.R` |
| Three owners: joint admission (multi-owner specification, draft 1, steps 1-9) | One keyed chain per owner with counts, ending at it; the plan's first owner also counts N; at most 16 counts per chain. Key holders multiply their eligibility into the main lane and a fresh secret beta times it into their own lane; lanes share each row's slots, with a final slot of ones through which the counting owner adds one independent fresh mask per lane and count. Two plaintext lanes at least (a changed count passes a key holder below 2^-40). The client decrypts masked values only and relays each key holder its lane; masks follow that holder's acknowledgement; every owner requires every key holder's counts to agree; a failed check or a disagreement locks the chain's owners. Every owner applies nfilter.subset to N, nfilter.tab to every level count and nfilter.glm before any model share; model chains then need the grant, N and the agreed parameter count. Every owner learns the level counts of the joint cohort, small ones included, as in the two-owner admission. Not built: reusing one upload across chains that start at the same owner | Native `TestMultiOwnerAdmission` (three owners at 48 and 3,000 rows, every rule and the grant; five owners), `TestMultiOwnerAdmissionRefusesRatioForgery`; server `test-model-chain.R` (layout, private counts, masked chain factors). Installed `multi-owner-admission.R` at n=300/p=5, subsets, missing values and zero weights at the three owners: gaussian with a factor, coefficient/SE errors 1.9e-15/2.2e-16 (187 s, 1.17 GB, 2,599 calls); poisson with an offset, 3.5e-12/6.1e-14 (805 s, 4.35 GB, 9,762 calls, 16 score passes); a level of five people with two in the joint cohort refused with nfilter.tab, the model without it admitted (2.8e-15); a client adding one to a masked count refused by the first key holder, chain locked (11 s, 26 MB: about one admission chain at n=300) |
| Three owners: separable links (logistic) | Three-owner protected-row graph (route C, B, A, separate key parts, probes at B and A) with the certified two-level decomposition; inner terms packed in a person's slots, node groups per forwarded row; logistic passes routed to it | Native `TestProtectedRowGraphThree` (exact totals over two blocks); installed `catalogue-row3-pass.R` at n=200-300: score totals within 1.6e-8 of exact with bounds 4e-7, information entries within 1e-10. The step-C ordinary `catalogue-three.R binomial` fit at n=200/p=5 passed against R with its certificate in 475.978 seconds, eight score evaluations and one information pass; the five-minute target was unmet in step C; the step-D result is below |
| Three owners: precision and adaptive row layout (step B) | Information approximation and quantization budgets selected before the native pass from SE sensitivity; the score schedule and 1e-8 acceptance limits stay. Variance displacement uses a Loewner bound. Large cohorts contract inner groups at B; wide information packs extra nodes to reduce resident branches. Relay envelopes retain the named R interface and existing operation checks | `test-model-row3.R` checks every score/information term, magnitude bands and the n=10,000/p=20 information layout; client `test-information-bound.R` and `test-row3-error.R` check the bounds. `catalogue-row3-family.R ipw 200` confirms the disputed B-A entry at 6.502709, score error 1.35e-13 and information error 1.51e-11, both within their bounds. The ordinary n=200/p=5 fit has coefficient/SE errors 6.78e-11/1.63e-12, below certificate bounds 2.44e-9/4.33e-9, with one information pass and no refinement. At n=10,000/p=20 a coarse gradient takes 350.9 seconds plus 102.5 setup, 1.533 GB and 1,358 calls; the bounded full fit times out during its second score. Packed-release key costs exceeded the measured saving, so that experiment is not enabled |
| Three owners: NB and ordinal factors | Derived links apply the response multiplier only at its owner; rank-one local terms and offsets across all three owners; A holds ordinal cutpoint deviations while C carries their public midpoint and B stays unchanged, all cutpoints share a containing rectangle, and summed cutpoint information remains protected. Every owner's local eligibility multiplies every protected factor for private cohorts | `test-model-row3-family.R` checks weighted graph algebra with the response at A, B and C, an offset at C, and every score/information term; client `catalogue-row3-count.R` checks native passes at R's solution and full fits separately. Ordinary n=200/p=2 fits pass with every compared field inside its returned bound: NB including theta and SE.theta in 722.031 seconds; ordinal including all cutpoints in 661.829 seconds. The declared certificate scope still excludes complete certification of every local floating-point/library operation |
| Three owners: bounded information outputs | Large binomial information requests select at most 32 complete-cohort entries at a time, retaining the full predictor and admission plan. Identical local link factors are reused within the admitted model. Native output tiles subdivide before uploads when the existing resource budgets require it; the client checks owner agreement and the original total order | `TestAdaptiveRowOutputPlan`, `test-model-row3.R`, `test-model-row3-family.R`, and client `test-row3-error.R`. The n=10,000/p=20 ordinary-start fit now completes through bounded continuation with its coefficient, SE and deviance certificate. All 231 native information entries also agree with R inside their component bounds; maximum error is 2.28e-12. The inherited local floating-point limitation remains explicit |


| Step-D scenario | Behavior | Evidence |
| --- | --- | --- |
| Three owners: private separable links (step D) | Joint admission for logistic, NB, ordinal, binomial lasso, logit/cloglog survival, and Gaussian/binomial IPW; local subset and missing-value masks at every owner stay in protected products. Direct local-total shortcuts apply only to complete cohorts. IPW admits both formulas together and protects its Gaussian log-weight totals | `test-model-row3-family.R` covers every response owner, private masks and ATE/ATT/ATC graph algebra; `test-model-survival-three.R` checks private score, objective, Fisher and observed totals; `catalogue-row3-private.R` runs ordinary-start fits with subsets and missing observations at all three owners against pooled R |
| Three owners: predictor bands and roles (step D) | Quarter-step dyadic containing bands have adjacent ratios 8/7–5/4, coarser than the permitted 5% range disclosure. Certified argument-rounding bounds cover non-power-of-two endpoints. Logistic may swap the first two roles while retaining the input owner; all plan keys and relay recipients follow the same permutation | `test-row3-order.R` verifies containing boundaries, private graph totals and role consistency. Final coefficient/SE acceptance limits, cryptographic checks and parameter-selection rules are unchanged |
| Three owners: logistic optimizer proposals (step D) | On a complete cohort with an intercept and no offset or IPW, released means and covariances propose a discriminant start and a Gaussian working metric. A protected score must improve before the start is accepted. Unsuitable moment matrices fall back. Distributional assumptions affect only the proposal; protected scores and the unchanged coefficient/SE certificate authorize the fit. The complete-cohort information proposal reserves over half the SE goal for the coefficient ball and uncertainty in its working metric; the final deviance has its own proposed precision and retries at the original accuracy at the same coefficients when its bound requires it | Client `test-binomial-proposal.R`, `test-logistic-certification-stop.R` for two/three owners and `test-information-bound.R`; installed ordinary n=200/p=5 fit: five gradients, one information and one objective pass; fit 287.201 s, whole process 299.275 s including 11.128 s matching, 1.128 GiB process-tree RSS. Fit traffic is 2.887 GB and 2,727 calls; matching adds 48.587 MB and 231 calls. Coefficient/SE errors 1.16e-10/3.77e-12 are inside bounds 1.54e-9/3.24e-9; relative deviance error is 1.27e-13. This observed one-core run meets the five-minute target. Earlier attempts and host contention remain recorded; timing differences are not controlled attributions |

Three-owner DSLite row relays use 960 KiB incoming fragments, with the existing
8 MiB outgoing blocks and one opaque literal per call. Remote frames retain
their established size. The complete expression stays below the strict lexer
boundary; the parser and all message checks remain in use. Client
`test-model-envelope.R` passes through the real DSLite parser; native
`TestChainWorkerRetainsOutgoingKeyFrame` checks the matching receive cap and
cleanup.

Two final-build n=200/p=5 repeats also pass the same coefficient, SE and
deviance checks, with five gradients, one information pass, one objective,
2.887 GB and 2,727 fit calls. They take 357.363 / 375.718 and
310.365 / 324.081 seconds (fit / whole process). Thus the five-minute target
was observed in the earlier 287.201-second fit but is not consistent across
these loaded-host repeats; the recorded timings do not establish controlled
attribution. Every attempt remains in the benchmark ledger.

Complete three-owner logistic fits on the ordinary moment path, without an
offset or IPW, can also accept a trial when its upper bound on the fixed
scaled score norm is at most half the current lower bound. This certified
contraction applies at any score magnitude; other paths retain their existing
near-root threshold. It avoids halving a useful step that slightly crosses the
optimum. The gradient error intervals enter both bounds, and the final fit
certificate still decides acceptance. Client `test-score-optimizer.R` checks
the useful overshoot and refuses unresolved contraction; the method is
described in the client's `inst/docs/logistic-optimizer.md`.

Native private-cohort validation uses `catalogue-row3-private.R`: n=240,
p=2, with subsets and missing observations at every owner and 195 admitted
people. Every comparison is within 1e-8 and its returned bound. Process seconds
include all continuations of the reported validation path and repeated admission;
fit traffic excludes matching. Interrupted traffic is a lower bound (marked >=).
Earlier attempts remain in the benchmark ledger.

| Family | Coefficient error | SE error | Process seconds | Fit GB | Fit calls |
| --- | ---: | ---: | ---: | ---: | ---: |
| Logistic | 1.05e-10 | 2.16e-12 | 290.657 | 2.509 | 2,986 |
| Negative binomial | 1.08e-11 | 4.71e-13 | 2,005.089 | 15.744 | 17,623 |
| Ordinal | 2.39e-10 | 1.20e-10 | 750.744 | 5.757 | 6,569 |
| Logit survival | 9.55e-14 | 1.68e-14 | 434.482 | 3.672 | 4,626 |
| Cloglog survival | 6.66e-16 | 5.55e-17 | 1,984.158 | >=15.495 | >=18,891 |
| Gaussian IPW outcome | 3.39e-14 | 4.29e-15 | 957.540 | 6.798 | 8,563 |
| Binomial IPW outcome | 1.20e-12 | 3.89e-15 | 1,498.551 | 12.941 | 15,906 |
| Binomial lasso | 1.13e-12 | — | 382.317 | 2.840 | 3,019 |

NB also checks theta and SE.theta; ordinal checks every cutpoint (maximum error
3.65e-10); survival checks the exact person-period count. IPW checks the propensity
coefficients, SEs and deviance as well as the outcome, and Gaussian outcome AIC.
Three-owner IPW currently supports model-based Gaussian and binomial outcomes;
Poisson outcomes and robust/stacked inference remain unavailable at three owners.
The independent MASS references continue past objective stopping when needed;
`catalogue-reference.R` records those refinements.

For lasso, the unpenalized deviance displacement includes the penalty norm as
well as the penalized score residual: convexity bounds the change in the
penalized objective, and the penalty's Lipschitz bound covers removing it.
Infinite-penalty coordinates are fixed at zero. `test-lasso-score.R` includes a
quadratic counterexample to a residual-only bound; the fresh native fit has
relative deviance error 2.04e-13 inside the corrected 4.22e-11 bound.

The completed step-D ordinary-start n=10,000/p=20 fit uses four gradients,
one information pass in 13 batches and one objective pass, without refinement.
Coefficient/SE errors are 1.198e-10 / 1.905e-13, within bounds
2.106e-9 / 2.493e-9; relative deviance error is 8.734e-15 within its
5.115e-10 bound. `catalogue-row3-information-check.R` independently checks
all 231 native information entries at exactly the public coefficient vector:
maximum error 4.775e-11, every entry inside its component bound (maximum
error/bound ratio 6.054e-5).

Its 12 final-build continuation invocations total 4,738.434 process seconds,
28.474 GB and 24,621 calls, including repeated admission and alignment reuse.
Adding the original matching gives 5,164.359 seconds (86.1 minutes),
30.255 GB and 26,866 calls. Completed native pass work alone is 3,617.684
seconds, 23.077 GB and 18,387 calls. Peak process-tree RSS on the final path
is 1.713 GB. Counting every step-D large-fit invocation, including the
discarded baseline and fourteen-gradient trajectory, gives 9,849.217 seconds
(164.2 minutes), 58.324 GB and 51,355 recorded calls. A benchmark-runner
edit caused a trailing parse failure after a verified checkpoint; that
invocation's full cost is included. Numerical caches were archived on the
build change; only alignment was retained. These are sums of bounded
continuations, including their repeated setup, not an uninterrupted fit or
the last invocation's duration. Host contention is recorded; elapsed-time
differences are not controlled attributions.

The completed step-C large three-owner fit has coefficient/SE errors
1.393e-10 / 7.131e-13, below returned bounds 2.806e-9 / 2.513e-9;
relative deviance error is 5.55e-15, below its 1.529e-11 bound. It uses
six gradient passes, one information pass assembled from 13 output batches,
and one final objective pass. Completed native pass work totals 7,916.290
seconds, 49.364 GB and 44,882 calls. The sum of recorded process durations
is 10,500.916 seconds, including repeated admission and two capped attempts;
recorded cumulative traffic is at least 60.245 GB and 56,400 calls. These
are checkpointed measurements, not an uninterrupted fit or the final
invocation's time. Peak process-tree RSS is 1.935 GiB. Every invocation uses
one logical CPU and a deadline below 15 minutes; contention and the CPU
affinity change were recorded. Only verified public results for matching
data and numerical requests were retained. No plaintext R coefficient
entered optimization. The client benchmark continuation runner documents
how to repeat this validation with a fixed build.

The step-C n=200/p=5 three-owner check uses 4.898 GB and 5,023 calls,
with 1.413 GiB peak process-tree RSS. Coefficient/SE errors are
2.105e-12 / 5.915e-14, inside bounds 3.055e-10 / 5.522e-10; relative
deviance error is 2.85e-15. Score passes take 27.8–41.6 seconds, information
126.210 seconds, and the objective 29.354 seconds. The earlier completed
step-C check took 776.413 seconds before the frame-copy change; contention
differed, so this is not a controlled attribution of the timing difference.

| Phase 5 milestone 2 | Behavior and evidence |
| --- | --- |
| Large-group GLMM totals and modes | Test-only simulation of step 23; Poisson/binomial conditional random-intercept and slope modes, weighted offsets, two/three owners and empty-column third owner. `tests/p5/test-glmm.R` compares tightly converged pooled R modes and Laplace totals, records default stopping separately. This is not a full glmer fit or a release authorization. |
| Eligible Cox first pass | Test-only beta-zero Breslow score/information/likelihood, streamed outcome-side risk masks; pooled `coxph` parity with strata, ties and delayed entry, every outcome owner. Remote weights/offsets and nonzero beta are ineligible. `tests/p5/test-cox.R`. |
| Reused-upload Gaussian guard total | Test-only S=sum(h^2), immutable revision-bound uploads shared with fit; weighted/aliased designs, tau=.5 sufficient/fallback/high-leverage fixtures, cancellation and separate analysts. No guard bit or model release. `tests/p5/test-guard.R`. |

These reference fixtures are outside installed R code and native dispatch. They
simulate condensed totals in plaintext and prove neither a cryptographic property
nor a complete numerical certificate. Group release approval and family
sensitivity bounds remain pending; draft 2 supplies the guard definition. Run each fixture from
the server package root with `Rscript tests/p5/test-<family>.R`.

| Phase 5 milestone 3a foundation | Behavior and evidence |
| --- | --- |
| OT extraction | Existing IKNP/KOS kernels and GF helpers moved to internal/ot without transcript changes. Checked sender API requires the opener; retained field/hash/arithmetic tests and portable build pass. No MASCOT claim follows from label generation. |
| Shared relay and incidents | Client model_relay.R preserves numbered get/put fragments and one consuming action; cross-session incident writes use verification_log.go with the same files, fsync and clearance path. Interrupted-check and complete-roster acknowledgement regression tests pass. |
| Exact field and opaque session | internal/mpc tests signed boundaries, exact codecs, rational quantization/conversion errors, 64-bit margin, two/three-owner authenticated linear identities, frozen plans, foreign/closed handles and cleanup. The 3b online engine now implements input/multiplication/check/release behind an unregistered adapter; production entry remains unavailable. |
| Dealer isolation and preprocessing lifetime | Dealer functions occur only in test files, compiled into the Go test executable. No registered/native endpoint selects them. Named MASCOT queues consume material once in the live session and wipe at close. The unused generic queue prototype was removed when the generator took ownership. |
| Installed relay regression | Fresh strict-DSLite two/three-owner Poisson fixtures, including an empty-column third owner, pass R parity on one CPU within the decimal 2 GB watchdog. Client tests/p5-chain.R and tests/p5-run.py retain serialized request/reply bytes and censored statuses. These are existing-chain regression measurements, not MPC unit prices. |

| Phase 5 step B: 3b implementation | Behavior and evidence |
| --- | --- |
| Independent workers and dealer | Two/three owner processes use separate service roots and real federation envelopes through strict DSLite. A separate test dealer preloads only the corresponding owner's material before relay; it exits before online work. Only poll/put/feed/abort is registered in the test server. `mpc_worker_test.go`, client `tests/p5-engine.R`. Production binary excludes dealer/worker test symbols. |
| Provisional release schedule | **Provisional, for the outside reviewer:** batch openings, every-value echo to every owner, ESORICS-2013 random-combination MAC check with commit/open, owner acknowledgements, then named release/exit. `mpc_session_test.go` covers release, internal exit, no unchecked release, durable incidents/restart and administrator clearance for two/three owners. No automatic retry. |
| MASCOT preprocessing | Published protocols 1–5 with checked OT, authenticated input masks, random combining and sacrifice. `internal/mpc/mascot_test.go` checks usable triple/MAC identities, fixed invalid sacrifice fixture, one-use queues and bounded generation tiles at two/three owners. Generation and stored queues have separate memory charges; whole-runtime memory remains an empirical watchdog, not a proved preflight bound. |
| Arithmetic bits and signed operations | Catrina–de Hoogh PRandBit and PRandM, signed TruncPr, LTZ and EQZ pass exact-reference and signed-boundary fixtures at two/three owners. These fixtures use arithmetic bits; the separate step-C Tinier/edaBit implementation is recorded below. `internal/mpc/integer_test.go`. |
| Cold and warm reciprocals | Goldschmidt and Newton use fixed public schedules, certified positive intervals and public damping. Two/three-owner dealer fixtures include a single denominator band spanning 2^-8 to 2^8 and adaptive field/fraction precision. Changed-denominator bands 1/4 select 11/19 Newton steps at f=64, checked in both directions. Independent worker fixtures retain cold/warm stage accounting and public schedules. Warm shares remain in the live session. `internal/mpc/reciprocal.go`, `integer_test.go`, `mpc_numeric_worker_test.go`. |
| Independent numerical products | Carry-tree levels and independent reciprocal products request triples together; every generated triple still passes sacrifice. Exact integer/MAC checks and targeted race tests pass for two/three owners. Baseline and batched DSI observations are distinguished by compiled-fixture hash. `TestMASCOTNumericProductBatch`. |
| MASCOT reciprocal across batches | A tagged native three-owner fixture uses MASCOT alone for a cold reciprocal, a checked release, a retained live seed and one warm Newton step in a new batch. A second release requires its own check; both outputs meet the exact rational tolerance. `TestMASCOTColdAndWarmReciprocalThreeOwners` with `-tags=p5integration` passes. It is a functional integration test, not a DSI unit price. |
| DSI accounting and speed levers | Client `mpc-costs.json` separates inclusive independent-worker measurements, component bytes/owner CPU, native OT kernels and failures/censors by binary hash and relay profile. One/two/four-CPU product trials, in-session prefill, signed primitives and reciprocal fixtures are recorded. Four CPUs overlap the client and three single-thread owners; they do not increase the native worker cap. Unknown flattened prices and entry/edaBit prices remain null. Native, stale, censored or inclusive observations cannot masquerade as full fit estimates. |
| Cost preflight and gate | Client prints public admission-based estimates before model uploads and also for cached fits. Cost-only stops there; installed tests retain R parity on the ordinary path. `mpc-ledger.json` covers 40 workloads, four row sizes and two owner counts. Literal final outer-product traffic floors establish workload-specific no-go; other rows are undecided. No family is removed. |
| Draft-2 guard with private M | Test-only fourth-moment totals have C(p+3,4) entries independent of n; owners' total-building helper never receives M. Engine-reference contraction, (k−1)S, weight-ratio coverage, strict threshold and top-(k−1) decision agree with row references at two/three owners. Same immutable uploads are reused. `tests/p5/test-guard.R`. No information matrix or protected guard bit is released. |

| Phase 5 step B: milestone 4 foundation | Behavior and evidence |
| --- | --- |
| Exact bounds and planner | Exact rational ranges and worst-case errors cover quantization, addition, multiplication, signed rescaling and binary64 conversion. Integer products retain their enlarged scale. Planner raises f, reciprocal steps and configured prime capacity without lowering mask/check parameters. Low-precision Newton contraction requests refinement; field sizing includes outputs even when a builder lists intermediates separately. `internal/fixed/bounds_test.go`. |
| Normalized transcendental kernels | Exact rational Taylor remainders and Bernstein enclosures prove whole-interval errors of the authors' corrected Aly–Smart exponential kernel and printed logarithm rational kernel. Tests retain the printed exponential-table discrepancy and the logarithm approximation floor. Step C adds secret range reduction/full exp/log and public coefficient refinement, recorded below. `internal/fixed/transcendental_test.go`. |
| Conditioning and certificate coverage | Exact inverse-residual bounds cover a synthetic linear solve, covariance and SE. A partial component budget cannot pass. Relative objective tolerance uses a lower magnitude from the error interval; an overestimated objective cannot enlarge its own tolerance. This is not a nonlinear family certificate; local floating-point, chain, family sensitivity, solver and complete release error work remains. M stays private in actual plans. `internal/fixed/certificate_test.go`. |

Milestones 3b and 4 remain incomplete. Production entry is explicitly unpublished;
Chain exit representation and group release contracts remain dependencies.
Complete edaBit calibration, family graphs,
complete numerical certificates, full-fit costs and owner memory preflight are
not established by the synthetic primitive/reference measurements. No phase-5
registered method or accepted coalition case has been added or widened.

| Three or more owners: people matching (multi-owner specification, draft 2, steps 13-17) | PSImple (Ben-Efraim, Nissenbaum, Omri, Paskin-Cherniavsky, AsiaCCS 2022), its Figure 5 with the approximate random OT of Figures 4 and 10, replaces the collecting ring, which is refused with three or more owners; two owners keep the P-256 ring unchanged. Each owner refuses duplicates, declares its eligible count to the others and takes the paper's Section 4 parameters (statistical 40, computational 128 bits) for the largest. Every owner leads one run, one after another with fresh randomness: a coin toss (commit, open with an echo of the commitments) seeds the filter hashes; the leader and each other owner run the approximate OT in both roles (KOS-checked random OTs at 128 bits, cut-and-choose with "continue", permutation); non-leaders exchange zero-share seeds, re-randomise their filters over their own items and send them, masked, to the leader, which keeps its items whose codeword vanishes. Owners learn every declared count; the client relays sealed packets in order, learns their lengths (they follow from the largest count) and the number in common. Rows follow SHA-256 of each identifier salted with the federation context; the existing receipts confirm count and alignment id (step 17); fewer than nfilter.subset in common stop the alignment. A packet that does not open (changed, replayed, misdelivered), malformed authenticated content or a failed check locks the pair as an incident. State is bounded whatever the number of owners or people: every owner treats the filter in chunks of at most 4,194,304 positions in lockstep with the leader (permutations, then filters on the leader's request) and keeps one codeword per own item, the codeword being linear in the filter; a receiver draws pi chunk by chunk, each draw uniform among the unopened unused OTs of the needed choice, so pi is uniform among Figure 4's injections; senders keep their strings while the leader's (m - 1)·16·N_OT bytes fit 1 GiB, otherwise receivers send pi in OT order with their committed rows again and senders recompute their strings, checking secret GF(2^128) fingerprints of the indices and rows (a changed row passes below N_OT/2^128); re-randomisation keeps one final share per own item. Message lengths depend on the parameters only, and messages are produced tile by tile on demand. Modelled largest owner state: n = 10,000: 122-375 MB for 3 to 10 owners; n = 100,000: 0.77 GB with 3, 1.10 GB with 4 (strings kept), 0.17-0.24 GB with 5 to 10 (rows sent again); n = 1,000,000: 0.40-1.14 GB; checked against 1.25 GiB before the first run, the worker heap held below 1.5 GiB while matching. The sealed alignment is reused across fits as with two owners | Native `TestPSImpleParametersReproduceTable4` (k, N_BF, N_OT, Ncc, Nmaxones of Table 4 at 2^8-2^14 and 2^20), `TestPSImpleParametersAgreeWithExhaustiveSearch`, `TestPSImpleThreeAndFourOwners` (partial and pairwise overlaps, unequal sizes, same order, receipts), `TestPSImpleEmptyIntersectionStops`, `TestPSImpleOldRingRefusedForThreeOwners`, `TestPSImpleTranscriptShowsNoPairwiseOverlap`, `TestPSImpleChangedOrReplayedPacketIsAnIncident`, `TestPSImpleChecksRefuseInconsistentContent`, `TestPSImpleMemoryBudget`. Installed (DSLite, one core per process) `multi-owner-matching.R`: three owners, the largest owner holding n people, a missing identifier and pairwise overlaps: every server holds exactly the common people in the same order, no relayed value contains an identifier, the client keeps the count and sealed parts; n=10,000: 385 s (439 s on a busier machine), 1.78 GB relayed (the byte model's 1.78 GB: 0.67 GB between servers), 14,621-14,657 calls, native work 133 s of CPU across the three workers, leader worker peak 297-305 MB (the three workers 794-841 MB together, the R process with the client and three servers 377-405 MB), a Gaussian fit after it within 6.3e-14 of R, reuse 1.0-1.2 s; n=1,000: 42.8 s, 202 MB, 1,738 calls; four owners at n=2,000: 207 s, 767 MB, 6,570 calls, worker CPU 61 s, fit within 2.2e-13, reuse 0.8 s; bounded state, four owners at n=10,000 (strings kept, one chunk): 798 s, 3.56 GB relayed (the byte model's 3.56 GB: 1.33 GB between servers), 4,854 calls with DSLite's 768 kB and 8 MB frames, native CPU 347 s across the four workers, leader worker peak 369 MB (the four workers 1.32 GB together, the R process 446 MB); in-process (all owners in one process, one core): 380 s, 1.33 GB between servers, 411 MB heap for all four owners together; three owners in-process at n=10,000: strings kept with two chunks 196 s (an extra chunk costs about a third more native work, the same bytes), rows sent again 297 s and 1.12 GB between servers (1.68 times the bytes, about twice the native work); a forced four-chunk run with rows sent again and four owners exceeded the 15-minute cap (every chunk regenerates every OT tile with the bit-wise transposition kernel); three owners at n=1,000 after the change: 50.7 s, 201 MB, 396 calls; four owners at n=300: fit within 6.1e-13; `multi-owner-incident.R`: a changed and a replayed packet each lock the pair, a fresh login is refused until the incident is cleared, then people match again; `alignment-reuse.R 3 1000`: match 62.9 s, 202 MB, 1,736 calls, reuse 0.4 s (0.8 s after a new login), a changed identifier matches again, the two-owner roster uses the ring (0.9 s); every fit within 3e-13 of R. Extrapolated to n = 100,000 with three owners: 16.9 GB relayed (6.35 GB between servers, 63.5 kB per person), about 139,000 calls and about 61-70 minutes through DSLite, of which about 21 minutes of native work on one core (bytes and work grow by 9.4-9.5); with four owners (strings kept): 33.7 GB relayed (12.6 GB between servers), about 46,000 calls, about 2.1 hours through DSLite, of which about 55 minutes of native work summed over the four owners, the leader's modelled state 1.10 GB; from five owners rows are sent again (about 1.7 times the bytes and twice the native work of kept strings) and the state falls to 0.17-0.24 GB. Through DSLite most of the time is its expression parser and the relay in R; the OT kernels (bit-wise transposition, SHA-256 pads) are the engine's share |
| PSImple: readings for the outside cryptographer | (1) Figure 6 read as its text says (all k in [128, 256] and N_BF in [nk, 3nk], fewest random OTs), not as its step order (which would keep the first admissible N_BF for each k); the integer constraints are those of Claim C.1 as written (floor on Nmaxones; ceilings on N1, N, N_delta, Nmaxhonest; N1OT = ceil(alpha N_OT)). Table 4 lists N1OT one below that ceiling everywhere and, at 2^16 and 2^18, tuples that need four more opened OTs under the written roundings: the tuples used differ there by one OT. Sizes below two people are raised. (2) Figure 10's defaults for a malformed challenge or permutation are replaced by an abort; the receiver sends its permutation only after the sender's "continue". (3) Order: in every run the coin toss completes before the OTs and zero shares; an owner starts its online steps once all of its own offline steps are complete (no global barrier); runs follow one another, separated by the leader's end message. (4) Zero shares travel as fresh 128-bit AES-CTR seeds per ordered pair (the paper's own implementation, after Araki et al.), not as N_BF strings. (5) Filter hashes: SHAKE256 of the coin-tossed seed and the length-prefixed identifier, read as 64-bit words with rejection (exactly uniform), instead of fixed-key AES modulo N_BF; dummy items are 32 random bytes behind a prefix that no identifier has. (6) Coin toss: SHA-256 commitments to 32 random bytes bound to context, run and owner; each opening carries a digest of all commitments its sender received; the declared counts and parameters ride on the commitment. (7) Random OTs: dsVert's IKNP extension with the KOS check per tile of 65,536 OTs under one Delta, the challenge by Fiat-Shamir from the tile's matrix, 192 random rows per tile (kappa + 64) checked and dropped so that the openers hide the choice bits, strings H(t_j, j, c_j); Chou-Orlandi base OTs fresh for every execution. (8) The client learns packet lengths, hence the parameters of the largest declared count; owners learn all declared counts. (9) An incident locks the pair with the claimed sender, or with every peer when the sender is unreadable. (10) pi is drawn position by position, each draw uniform among the unopened, unused OTs of the needed choice (equal in distribution to Figure 4's uniform injection), and travels in position order, or in OT order with its positions when rows are sent again. (11) Rows sent again are bound by the sender's secret fingerprints, sum of beta^j over indices and sum of alpha^j u_j over rows (alpha, beta uniform, never sent), checked after the last chunk; the sender uses the rows before that check, but no message depending on them leaves before it. (12) Re-randomisation draws its random fills from a freshly keyed AES PRF (computational) instead of fresh randomness. (13) Filters are requested chunk by chunk with fixed-size messages that depend on nothing. Also open: specification items [C] 1-6 (the composed functionality of m runs plus step 17, the relay, the OT extension as the proof's random OT across runs, the coin toss through the relay, parameters outside Table 4 and the cut-and-choose slack, dummy items) | Reproduction and exhaustive-search tests above; `psimple_params.go`, `psimple_ot.go`, `psimple_gbf.go`, `psimple.go` |


| Phase 5 step C | Behavior and evidence |
| --- | --- |
| Range-sized fields | The selector includes every explicit wire, integer mask and hidden reciprocal/transcendental intermediate. It refuses an unenumerated composite. Product fixtures select 128 bits; the signed truncation selects 152. Full family graphs have no assumed 128-bit eligibility. `TestSizedFieldIncludesIntegerMasks`, `TestSecretTranscendentalGraphs`; client cost tests retain literal and minimum-field floors. |
| Authenticated binary backend | Tinier uses XOR bit shares and GF(2^128) MAC shares. Published authentication, triple sacrifice and combining are retained, with 1,024 outputs at the recorded 40-bit profile. The implementation/source binding is in `p5-binary.md`. `TestTinierTwoAndThreeOwners` and explicit native measurements cover both rosters. |
| daBits and edaBits | Escudero Figures 3–5 and Appendix A, including the fixed minimum batch, checked cross-domain conversion and one-use pools. Full daBit tests pass for two/three owners; a complete two-owner edaBit batch passes. Both-roster composition and integer-path tests explicitly use the test dealer for their conversion masks. Cold real preprocessing remains separately timed/censored; no dealer price replaces it. |
| Secret exp/log and scalar certificates | Public graphs implement Aly–Smart sign/integer/fraction reduction and secret leading-bit normalization, the corrected exp2 polynomial and published log2 rational kernel, with Goldschmidt denominators. Every intermediate and mask is checked before preprocessing; independent products share a level. Precision/iteration planning and exact rational reference tests pass for two/three owners. Public series coefficients now refine beyond the printed-table floor. Input uncertainty and owner quantization are propagated across normalization boundaries. A conditional nonlinear root/inverse/SE certificate requires a whole-ball Jacobian enclosure; real family builders and entry/release components remain incomplete. `TestSecretTranscendentalGraphs`, `TestTranscendentalSchedule`, `TestTranscendentalInputUncertainty`, `TestNonlinearRootCertificate`. |
| Shared OT padding | `internal/ot` adds 192 random rows per checked extension, includes them in the consistency check, clears the extra labels and returns only real rows with capacity restricted to their count. MASCOT, PSImple and retained native handlers use this API. PSImple retains an opaque tile only to regenerate that same execution's rows; its inputs and domain are bound. `TestCheckedExtensionPadding` covers byte and chunk boundaries, checked correlations and discarded padding; MASCOT two/three-owner products and PSImple three/four-owner kept/resend/chunk paths pass. Earlier MASCOT measurements used the unpadded implementation and remain historical observations, not current prices. |

| Phase 5 step D | Behavior and evidence |
| --- | --- |
| Two-owner released quadratic totals | Lattigo linear slot combinations and one same-key degree-two product have a separate type, no relinearisation key and no registered release. Synthetic cluster GEE and Cox event-mask/outer-product identities pass. Degree-two flooding/check composition and field-to-integer exit remain unspecified; no linear release budget is reused. `TestQuadraticGEESandwichClusterLayout`, `TestQuadraticCoxScoreAndFinalOuterProducts`, `p5-chain.md`. |
| Breslow, ties and strata | The score-only plaintext chain oracle matches `coxph` at n=60, with weights and offsets, then ties and strata. It explicitly returns no certificate and no production release. The separate exact rational family enclosure covers whole balls, not samples; the protected fit still needs all evaluation errors and the guard. `tests/p5/test-cox-chain.R`, `TestBreslowWholeBallCertificate`. |

| Phase 5 step F, unregistered numerical fixtures | Behavior and evidence |
| --- | --- |
| Measured bit backend | Two-owner f=40 batches of at least 1,024 requests select edaBits for the measured 152-bit truncation and 128-bit comparison profiles. Other profiles retain arithmetic bits. `TestMeasuredBackendSelection`; native observations retain incomplete batches without a unit price. |
| Cox preprocessing and owner roster | MASCOT is the default except for the expressly retained step-11 entry dealer. Two-owner 24-row Breslow/tied and stratified fixtures match `coxph` with complete numerical certificates and measured MASCOT prices. Three-owner Breslow uses the same B/C path and has a completed 16-row MASCOT fixture; its 24-row dealer observation remains separate. `tests/p5/test-cox-engine.R`, `p5-fit-engine.json`. |
| Cox Efron, exact ties and delayed entry | Efron uses positive integer risk weights; start-stop uses start < event <= stop. Exact tie groups of size one or two use elementary-symmetric and derivative recurrences, with second derivatives computed only at the final pass. Two-stratum 16-row Efron/exact and 24-row start-stop MASCOT fits complete; larger tie variants retain their timeout records. Every completed fixture must pass its whole-fit certificate and the `coxph` comparison. `cox_engine_test.go`, `cox_exact_test.go`. |
| Nonlinear independence GEE | Binomial and Poisson fixtures use the piece-C cluster sandwich with two and three owners. Cluster scores remain shared. Link tails, local factors, conditioning and sandwich propagation are charged before comparison with `geeglm`. Public predictor bands and two integer covariates define the synthetic fixtures; other working correlations and production admission remain pending. `tests/p5/test-gee-engine.R`. |
| Protected influence guard | The weighted compiler contracts fourth moments with M inside the engine, with k=5 and tau=1/2. Unit-weight sufficient, largest-k-1 fallback and refusal cases pass for both rosters. GEE checks a stronger aggregate predicate before its first score, covers its public coefficient band, and checks current weights before final output. Each guard releases only one bit. `guard_engine_test.go`, `gee_guard_test.go`, `p5-guard-engine.json`. |
| Measurement deadlines | The runner snapshots R harnesses, accounts for the complete process tree and reaps descendants even when R creates another process group. Only watchdog completion plus the R reference and certificate result earns a fit price. Native numerical prices exclude DSI encoding and production admission/entry. No phase-5 registration or production accepted case changes. |

| Uncentred columns | Behavior and evidence |
| --- | --- |
| Local affine coordinates | Exact dyadic shifts/scales follow local summary and model disclosure checks; the client maps coefficients, full covariance and inference bounds back to original units. Group indicators keep their meaning. `uncentred.md`, server and client `test-coordinates.R`, and client `tests/uncentred.R`. |
| Local cancellation and refinement | Exact product accumulation replaces the fixed local sum allowance; directed MPFR Poisson constants refine with precision. Three-owner link reconstruction uses an independently checked MPFR residual. All fit refinements have finite caps and actionable errors. `test-exact-totals.R`, `test-logistic-series.R`, `test-model-row3.R`, client refinement tests. |
| IPW with three owners | Logistic weight components are combined within the row graph; Poisson components are repeated internal chain rows, with the expanded quantization count and the original disclosure cohort. Only combined planned totals leave the computation. `test-model-chain.R`, `test-model-row3.R`, `test-model-ipw.R`. |

| Nonlinear speed, step E | Behaviour and evidence |
| --- | --- |
| Shifted local series | Try an enclosed extended-precision Clenshaw recurrence after the existing MPFR normalization. Charge argument conversion with the Chebyshev derivative bound and fall back to MPFR unless the same factor allowance is met. Independent 256-bit checks include cancellation, boundaries and extreme scales: `test-series-values-fast.R`. |
| Repeated three-owner proposals | Cache an identical kind, rectangle and tolerance; each owner still verifies the received proposal independently, including the zero-radius case. Changed inputs invalidate the entry: `test-model-row3.R`. |
| Cloglog scores and constants | Sum signed slope contributions across periods while protected, and return period scores separately. Complete-cohort local constants retain the existing disclosure checks; private cohorts retain all owners. `test-model-survival-three.R`, `test-model-chain.R`; client `test-survival-score.R` also covers offsets and null models with two and three owners. |
| Starts and early precision | Released moments propose logistic/IPW and negative-binomial starts. Adaptive early quantization is charged by the existing factor bounds; final inference budgets are unchanged. Score contraction can accept a proposal at any magnitude, but only the final certificate authorizes a result. Client proposal, optimizer and family score tests. |
| Bounded information outputs | Retain at most 16 survival/ordinal totals, 24 NB totals or 32 logistic totals per batch; fill logistic batches across shared branch families. NB separates its two function families and reuses intercept identities across batches, including their component errors. Reassemble the original total sequence before inference. Client `test-row3-error.R`; server `test-model-survival-three.R` covers observed cloglog on private cohorts with every event owner. |
| Cloglog Fisher certificate | The observed Jacobian is globally at least half the Fisher matrix. A whole-ball relative Fisher bound can certify the root and reported SEs with one matrix; the observed certificate remains the fallback. Algebra and scope in `row3-speed.md`; client `test-survival-score.R` checks MPFR inequalities, coordinate transforms, a complete Fisher-only fit and fallback. |
| NB first precision proposal | Start accurate three-owner passes at 50 bits and a 1e-12 series proposal. Every coefficient, theta, SE and statistic bound still has to pass; a rejection restores the former 56-bit/1e-14 sequence and all its refinement attempts. The null fit keeps its former precision. Client `test-nb-score.R` forces and checks that fallback. |
| NB dispersion drift | Intersect the joint root ball with certified component radii. Admitted response/design squares and an existing mean-link total sharpen derivative bounds without another release; missing moments retain the prior fallback. Client `test-nb-score.R` covers weighted joint-ball perturbations and perturbed moment enclosures. |
| Affine logistic error propagation | Full admitted Gram enclosures bound shared link-score errors and information perturbations. Partial score-base matrices retain their fallback; uncertain weights retain the existing weighted score certificate. Client `test-link-score-bound.R` and `test-information-bound.R` cover uncentred and perturbed moments. |
| IPW identity factors | Omit only public factors of one from the nonexponential three-owner moment term. Every private-cohort eligibility factor remains. Server `test-model-ipw.R` checks ATE, stabilized ATE, ATT, ATC and private masks. |
| Compact chain envelopes | Existing moment-chain operations use the same opaque single-literal header as row operations. Payloads, routing and native checks are unchanged. Server/client `test-model-envelope.R` check equivalent arguments and real DSLite parsing. |
| Timing and R comparisons | Client `tests/nonlinear-speed.R` and `tests/nonlinear-profile.R` record native, relay, series and R costs, full covariance comparisons and the reported coefficient, SE and statistic bounds. Two/three owners and uncentred/private variants are explicit. Continuations replay only exactly matching verified public totals; all invocations, repeated admission and failed attempts count. Existing local floating-point limitations of the fit certificates remain. |

## Three-owner repeated score moments

| Scenario | Behaviour and evidence |
| --- | --- |
| Repeated binomial/IPW moments | Reuse public moments only after fresh admission and an exact revision, alignment, plan, coordinate, cohort and precision match; `dsVertClient/tests/row3-moment-reuse.R` and `test-score-moment-cache.R` |
| Complete or private cohort, ATE/stabilized/ATT/ATC weights | Share admitted factors on the existing row graph; retain each owner's mask, original local releases and output ordering; `test-model-ipw.R` |
| Reordered three-owner IPW score | Swapping the first two owners preserves weighted values and private masks; `test-row3-order.R` |
| External weights or composite columns | Keep the original chain path; no supported formula is retired by the moment optimization |
| Uncentred binomial inference with two or three owners | Check coefficient, SE, full covariance and deviance errors against R and their enclosures; `dsVertClient/tests/nonlinear-speed.R` |
| Only the covariance enclosure exceeds 1e-8 | Refine information before returning, even when coefficients and SEs pass; `dsVertClient/tests/testthat/test-logistic-certification-stop.R` |
| Unequal local-column blocks in IPW information | Put the smallest block in the middle and the largest at the input owner; all owners verify the order, graph and series; `dsVertClient/tests/testthat/test-ipw-information-order.R` and the step F native component comparison |
| A precise three-owner logistic score is already close to its root | Propose one Newton correction from the verified score and information; enclose the Taylor remainder and information drift, then rerun the original coefficient, SE and covariance certificate. A rejected correction restores the original point and strict stopping goal; `dsVertClient/tests/testthat/test-binomial-polish.R` covers private weights, uncentred coordinates, the accepted correction and fallback |
| Information continuation after a smaller completed request | Persist the subdivision, preserve the completed prefix and bind every new child to the same parent request. New requests contain at most 24 outputs in one middle-owner product family; `dsVertClient/tests/testthat/test-row3-piece-merge.R` |
| Large aligned cohorts, including smaller private subsets | At 8,192 aligned rows or more, production logistic information uses at most 24 outputs, one middle-owner product family and six combination/recipient pairs per request. Totals with the same first-owner pre-product and recipient share a forwarded protected row. Preserve every triangular total and its actual enclosure; `dsVertClient/tests/testthat/test-row3-error.R` and `test-information-row-sharing.R` |
| Synthetic benchmark recovery changes service identities | Fresh admission plus exact fixture/build/request, coordinate, column, cohort and precision checks can rebind already verified public moments to the current cache signature. Production cache identity binding remains unchanged; `dsVertClient/tests/testthat/test-row3-piece-merge.R` |

## Phase 5 step G: family kernels and scale calibration

Everything below remains opt-in, unregistered and synthetic. Entry retains the
test dealer and piece A stays deferred. These observations add no production
accepted case. Full records, including failed and censored trials, are in
`p5-g-engine.json`; the client cost ledger retains historical step-F records.

| Scenario | Behaviour | Evidence |
| --- | --- | --- |
| Small binomial/Poisson random-intercept groups | Chain group sums enter the engine; eight fixed Newton steps, exp, reciprocals and log determinants produce one aggregate conditional likelihood. Supplied beta and variance; no fitted coefficient/SE claim. | `tests/p5/test-glmm-engine.R`: four groups of three people, both owner rosters, conditional `glmer(nAGQ=1)` comparisons and whole-domain likelihood bounds. |
| Full Laplace GLMM, PQL and crossed effects | Still pending, including outer variance optimization and complete fitted-model certificates. No production method or uncertified fit is released. | Conditional kernel results explicitly set `whole_fit_certificate=false`; no PQL/crossed completion record. |
| Three-class multinomial | Certified 120-term two-dimensional tensor on the declared predictor box; owner-local slope sums enter the existing keyed chain. Score-only optimization, information once. | `TestMultinomialTensorEnclosure`, `tests/p5/test-multinom-engine.R`: 60 rows, two columns, both owner rosters, `nnet::multinom` and whole-fit certificates. |
| More multinomial classes | Per-person class exponentials and one engine reciprocal per person/pass. The current four-class fixture has intercepts only and dealer preprocessing; general designs and the integrated guard remain pending. | The same R harness: four classes, 24 people, two/three owners; six passes and 144 reciprocals. Both complete fits and earlier reference-tolerance failures remain separate. |
| Larger GEE moments | Normalize weights by a public power of two, propagate the scaled errors, increase precision and enumerate reciprocal bounds. Guard thresholds and statistics are unchanged. | `test-gee-engine.R` with 200 clusters/800 rows: two owners, one CPU, real MASCOT, both guards, `geeglm` comparison and numerical certificate. |
| Larger Cox event schedule | Cache identical public composite-graph bounds during field sizing; no arithmetic or field-selection criterion changes. The 1,000-row/100-event fit exceeds its deadline. | `TestSizedFieldRepeatedCompositeDescriptors`; `test-cox-engine.R` case `scale-E100`; censored-time record has no fit price. |
| Three-owner edaBits on one core | The complete comparison batch remains time-censored. Preserve the published batch/check schedules and existing backend defaults; no completed unit price from partial work. | `TestIntegerBatchMeasurement`, 1,024 requests, three owners, one CPU; profile and resource records retained. Step-F multi-CPU prices are not relabelled. |
| Cost gate after scale trials | All n=100,000 decisions remain undecided. Native numerical fits, conditional kernels and diagnostics have distinct scopes; failures and late outputs cannot earn prices. | Client `tests/p5-g-prices.py`, `tests/test-p5-g-prices.py`, `inst/docs/p5-go-no-go.md`. |

## Phase 5 step H: outer fitting and preprocessing measurements

Step H remains incomplete. The new paths are unregistered numerical fixtures;
entry retains the test dealer and piece A stays deferred. There is no new or
wider production accepted case. `p5-h-engine.json` and the client ledger retain
completed, failed, cancelled and censored attempts separately.

| Scenario | Behaviour | Evidence |
| --- | --- | --- |
| Interior random-intercept outer fit | Fit beta and variance jointly; differentiate protected modes and release only aggregate objective/score/information. Certify the interior root, variance and both SEs inside the declared box. Engine preprocessing is a dealer. | `TestGLMMFitFile`, `tests/p5/test-glmm-fit.R`, `p5-numerics.md`: binomial/Poisson, four groups of 64, two/three owners. |
| R reference precision | Preserve raw glmer discrepancies; compare additionally with three independent Richardson Newton refinements of glmer's own nAGQ=1 deviance and its Richardson covariance. | The R harness records both comparisons. An unrefined-glmer SE disagreement is not relabelled as a pass. |
| Balanced binomial PQL | Four equally sized, symmetric groups give an exact ML working-fit solution, including estimated residual dispersion and nlme's adjusted fixed-effect SE. Rational intervals certify the finite glmmPQL iteration sequence and each stopping decision. Entry and preprocessing use test dealers. | `test-pql-fit.R`: two and three owners, three fits, variance/SE discrepancies below 1e-8 against `MASS::glmmPQL`. |
| General PQL and crossed effects | A general working-model solver and crossed effects remain unimplemented; the balanced fixture does not establish either. No production release is claimed. | PQL result scope explicitly names its symmetry conditions and absent admission/guard. No crossed-effect completion record. |
| Multinomial covariates at multiple owners | The existing three-class tensor accepts owner-assigned columns and sums cross-owner row products on the keyed chain. A sole varying owner still reduces locally. | `test-multinom-engine.R` case `covariates`: 120 rows, three columns; the original three-owner local-reduction fixture is also rerun. |
| General private multinomial | Admission, the integrated protected guard, arbitrary covariate ranges and four-or-more-class covariate designs remain pending. A numerical certificate alone does not authorize them. | Each numerical result explicitly reports its limited scope and absent guard; the production gate remains closed. |
| Published OT integration | Optional test build calls pinned MP-SPDZ libOTe malicious SoftSpoken k=2, with its complete checks. Normal builds retain the original backend. | `p5-preprocessing.md`, `TestPreprocessingCostFile`; complete triples and daBits, including final functional correspondence checks. |
| Batching and rounds | Full-demand daBit batching wins; pooled PRandBit reduces rounds but loses CPU/bytes and stays unselected. No checks are dropped. | Matched 1,024-daBit trials with call sizes 256/1,024, plus the 256-daBit pooling comparison. |
| Larger Cox and three-owner edaBits | SoftSpoken Cox with arithmetic masks and with edaBits both time out; the three-owner comparison batch also times out. | No completed price or extrapolation from those trials. The 1,024-output published profile remains unchanged. |
| Contention and priorities | Every trial uses one CPU. Default nice 10 is retained; explicit nice-0 correctness reruns record their priority. Superseded attempts stay unpriced. | Watchdog priority smoke check; ledger `nice` field and gate column. This is not a protocol performance lever. |

## Phase 5 I: additional tests-only numerical scenarios

| Scenario | Behaviour and evidence |
| --- | --- |
| Four daBit withdrawals of 256 | One normal pure-Go refill of 1,024; same checks; functional correspondence of all outputs in `TestPreprocessingCostFile` |
| Unequal PQL groups and a fitted covariate | Protected group modes and global ML working moments; finite-iteration enclosure and refined glmmPQL comparison in `test-pql-general.R`; arbitrary designs and variance boundaries remain pending |
| Two crossed Gaussian factors | Exact interior REML from admitted linear moments for a complete balanced crossing; `test-crossed-fit.R`; small/unbalanced cells remain pending |
| Signed binomial random slope | Exact owner-separated response reflection, H's unchanged box/certificate and original-design glmer reference in `test-glmm-fit.R ... slope`; general slopes remain pending |
| Long Cox preprocessing | The two-owner n=1,000/E=100 MASCOT/edaBit fit with optional SoftSpoken completes in eight resident segments, longest 540.992 s, with its R comparison and certificate; 103.799 GB and 1,188,419 rounds. No private state is saved; `p5-segment.py` sums active wall/CPU and charges final traffic once. See `p5-i-numerics.md` for exclusions and the unpriced earlier failures |
| Numerical graph with distinct private inputs | Independent inputs and input-share retention checked for two/three owners by `TestNumericGraphMultipleInputs` |
| Private intercept-only multinomial | Owner-local eligibility intersection, protected class admission, start/final guard and whole-fit certificate in `test-multinom-private.R`, two/three owners; varying-covariate private guard composition remains pending |
| Private multinomial cohort at N=64 or with a rare class | Only a refusal bit; no coefficient, SE, likelihood or inverse information; `test-multinom-private.R ... refuse` and `... rare` |

## Phase 5 J: general designs, partial family coverage

Everything below remains tests-only and unregistered. Entry keeps the test
dealer where needed; piece A remains deferred. `p5-j-designs.json` records
completed comparisons and interrupted attempts without scale extrapolation.

| Scenario | Behaviour and evidence |
| --- | --- |
| General Gaussian fixed design and correlated random intercept/slope | Numeric and factor columns at several owners, unequal groups, exact owner-local factors and admitted linear Gram moments. General Woodbury REML with analytic interval derivatives and a whole-ball root certificate. `test-mixed-design.R ... slope`, both owner rosters; independently refined lmer and raw discrepancies retained |
| Unbalanced complete and incomplete Gaussian crossings | The same solver handles nonorthogonal fixed designs and missing cells. Every nonempty cell passes the existing subset rule. `test-mixed-design.R ... unbalanced` and `... crossed`, both rosters; no balanced-eigenspace identity |
| Insufficient Gaussian groups/cells | Stop before any Gram total is formed, with no fitted output. `test-mixed-design.R ... refuse`; numeric and binary/factor subset checks remain conservative. Small-cell protected fitting remains pending |
| General nonlinear GLMM | Pending: arbitrary numeric/factor designs, correlated intercept/slopes, Poisson slopes and nonlinear unbalanced/incomplete crossings. Gaussian evidence above does not complete these. Step-I signed binomial slopes and restricted intercept fits remain the existing evidence |
| Arbitrary PQL designs | Pending. Step-I unequal groups with paired signed strata remain the only covariate fitting evidence; no general nonlinear working-group moments are released |
| Private multinomial covariates and guard, three/four classes | Pending as a combined fit. The private intercept fixture and separate covariate fixtures are not interchangeable evidence; four-class varying covariates explicitly refuse |
| Arbitrary Cox covariates and integrated guard | Pending. The existing two-column certified Cox tests do not establish this composition |
| Nonlinear exchangeable, AR1 and unstructured GEE | Pending. The conservative first target is public cluster/wave structure under steps 31–33; private permutations also remain pending. Only independence currently has a complete fit certificate |
| Unsupported numerical fixture requests | Unknown design/correlation fields and extra GEE columns refuse instead of silently using an older fixture. `TestNumericalFixtureDesignRequests`; no new production method or accepted case |
| Missing R component or incomplete numerical proof | Cannot complete the J ledger. `test-p5-j-designs.py` requires coefficient, variance, SE and likelihood comparisons, passing bounds, a root enclosure and explicit qualified-reference metadata |

## Influence guard, layer one: the local own-block check

| Scenario | Behaviour | Evidence |
| --- | --- | --- |
| A column that isolates people at one server | At the plan, before any cross sum of the fit, each owner computes the leverages of its own design columns with the intercept over the rows it admits (prior weights at their owner scale its rows) and refuses when the k - 1 largest sum to tau or more, k = nfilter.subset: "Joint model refused: nfilter.subset leverage". Nothing is released. It runs after the nfilter.tab checks on the two-owner, product and keyed-chain plan paths, so every family that plans a model (Gaussian, Poisson, logistic, NB, ordinal, survival, lasso, IPW with its propensity design, GEE, lmer, correlation and PCA) is covered with two and three owners; tables have no plan. tau = `.dsvert_leverage_tau` = 0.9; the refusal suggests a log or another transform, since a heavy-tailed or extreme column can cause it | `test-model-leverage.R`; installed `guard-leverage.R 2` and `3`: one large value with noise and a real column plus one person are refused on the joint and complete paths, with only closing after the plan |
| A real column plus one person below lm()'s aliasing tolerance | An aliased column must add nothing. A relation with few-bit coefficients (copies, power-of-two scalings, sums of counts or levels) must hold exactly at every row: one that holds at some rows only leaves an exact difference, which the released totals of a masked cohort or the keyed chain keep, so it is refused however small. A relation with real coefficients (a fitted value as a factor, as in the IPW robust meat) must hold within four rounding units of every row; its own rounding at the other rows hides a difference below that | `test-model-leverage.R` (copies and halves plus 2^-50 or 1e-9 at one person, two half-cohort copies, a third plus 1e-12, accepted counts, scalings and fitted factors); `bench/leverage/refusals.R` (age plus 1e-9) |
| Factors, interactions, groups and absent levels | Own factors enter by every level but the first present one, for every subset of a term's own factors: the span of any contrast or full coding with its margins, without aliasing. groups() columns are left out (groups() checks every group and per-group moments follow the per-group rule), so a group slope enters as its plain column. Rows of a level absent from the joint cohort are outside it | `test-model-leverage.R` against `model.matrix` for four codings; `step2d-lmer.R`, `catalogue-gee.R`, `catalogue-three.R lmer` |
| Genuine models refused | Measured at tau = 0.5, 0.75 and 0.9 (table below); 0.9 is the choice: above 2/3, so a level of 3 people, which nfilter.tab admits, never fails alone (a level of m people gives each at least 1/m), isolating columns were refused at every tau, and it refuses the fewest genuine models. At 0.9: normal and factor designs none; moderately skewed and cohort-like designs at most 2% (n = 300); rare extreme values 20% at n = 300, p = 20, none from n = 1,000; interactions up to 63% at n = 300 and 14% at n = 1,000; heavy-tailed costs and doses 18-88% at n = 300, 4-44% at n = 1,000 and 0-9% at n = 10,000. The IPW robust meat multiplies exp(±eta) weights, residuals and columns: in `catalogue-ipw.R` its blocks' two largest leverages sum to 1.7-1.9 at n = 300, 0.61-0.64 at n = 1,000 and 0.36-0.52 at n = 10,000, so robust IPW standard errors are refused at n = 300 and pass from n = 1,000 | `bench/leverage/refusals.R` (200 designs per cell); installed `catalogue-ipw.R gaussian 300 3` |
| Not covered by layer one | Isolation that needs two owners' columns or rows that another owner excludes; a cheating owner's own column; IRLS and IPW weights (rho); leverage inside a random-effect group | Layer two (joint check with shares) |

Percent of genuine designs refused at tau = 0.5/0.75/0.9: one owner's block, k = nfilter.subset = 3, 200 designs per cell that pass
nfilter.tab (`bench/leverage/refusals.R`). Skewed: log-normal sdlog 0.5-0.75, gamma(2), chi-square(4); heavy: log-normal sdlog 1-1.5,
gamma(0.5), zero-inflated gamma, exponential; extreme: 0.2% of values at 5-15 SD; interactions: half squares and products; factors:
levels down to 2%; cohort: age, sex, BMI, blood pressure, CRP, income, alcohol, smoking, education, region, squares, age by sex.
Isolating columns added to cohort designs (one or two people, one value at 10 sqrt(n) SD or 1e6 with noise elsewhere, age plus 1 or
plus 1e-9 at one person) were refused at every tau in all 54 cells.

| Design | n=300 p=5 | n=300 p=10 | n=300 p=20 | n=1,000 p=5 | n=1,000 p=10 | n=1,000 p=20 | n=10,000 p=5 | n=10,000 p=10 | n=10,000 p=20 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| normal | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 |
| skewed | 6/0/0 | 24/4/0 | 80/10/2 | 0/0/0 | 0/0/0 | 5/0/0 | 0/0/0 | 0/0/0 | 0/0/0 |
| heavy | 70/30/18 | 97/72/50 | 100/98/88 | 39/12/4 | 71/29/17 | 95/64/44 | 10/2/0 | 21/6/2 | 42/16/9 |
| extreme | 56/6/0 | 95/40/0 | 100/82/20 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 |
| interactions | 21/2/0 | 94/44/20 | 100/90/63 | 0/0/0 | 45/10/4 | 80/36/14 | 0/0/0 | 4/0/0 | 12/2/0 |
| factors | 0/0/0 | 0/0/0 | 52/4/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 |
| cohort | 0/0/0 | 22/2/2 | 46/8/2 | 0/0/0 | 4/0/0 | 4/0/0 | 0/0/0 | 0/0/0 | 0/0/0 |

## Phase 5 K: nonlinear general designs, partial

This is the step-K snapshot; the current outer-fit state is recorded in step L below.

`p5-k-designs.json` records actual completed, failed and cancelled trials; a kernel is not a fitted model.
All additions remain unregistered and tests-only. Entry keeps the dealer; piece A remains deferred.

| Family | State and evidence |
| --- | --- |
| GLMM | all 12 conditional binomial/Poisson working-design cases complete; outer Laplace fitting and conditional-mode certificates pending. `tests/p5/test-general-working.R`; completed coverage is in the ledger |
| PQL | all 12 conditional binomial/Poisson working-design cases complete; estimated covariance, finite PQL sequence and whole-fit certificate pending. `tests/p5/test-general-working.R`; completed coverage is in the ledger |
| Multinomial | small private-cohort covariate fits with per-iterate person guard, three/four classes and both rosters complete. `tests/p5/test-general-multinom.R`; completed coverage is in the ledger |
| Cox | small general-covariate fits with the specified per-iterate weighted-row guard complete for both rosters; production admission and further tie/entry cases pending. `tests/p5/test-general-cox.R`; completed coverage is in the ledger |
| Nonlinear GEE | all 12 public-structure conditional GEE cases complete; fitted correlation and whole-fit certificate pending. `tests/p5/test-general-gee.R`; completed coverage is in the ledger |
| Protected dense inverse and guard fallback | `TestGeneralMatrixInverse` and `TestGeneralGuardInverse` check rational enclosures; `TestGeneralPersonGuardBoundary` checks ordinary values, strict threshold equality and rare-class refusal for both rosters, with no fitted output on refusal |
| Mislabelled evidence | `test-p5-k-designs.py` rejects kernel-to-fit promotion, missing R comparisons, incomplete bounds and missing per-iterate private multinomial guards |

## Phase 5 L: outer nonlinear fits

All additions remain unregistered and tests-only. Entry keeps the test dealer; piece A remains deferred.
No production accepted case changes. All 320 workload decisions remain undecided.
Conditional convergence work has no full-fit price. Only a passing complete certificate and independent R comparison count.
GLMM uses refined glmer deviance; PQL uses the independently refined glmmPQL/nlme ML sequence. Unrefined discrepancies remain in the ledger.

| Family | State |
| --- | --- |
| GLMM | 8/8 small certified R comparisons complete; both rosters complete in the recorded numerical scope |
| PQL | 8/8 small certified R comparisons complete; both rosters complete in the recorded numerical scope |
| Nonlinear GEE | 12/12 small certified R comparisons complete; both rosters complete in the recorded numerical scope |

`p5-l-fits.json` records completed and failed trials, exact coverage, reference errors and certificates.
`tests/p5/test-fitted-gee.R` checks fitted correlation and scale against geeglm, plus robust coefficient SEs.
`tests/p5/test-outer-fit.R` separates conditional-only checks, Laplace fits and the complete PQL sequence.
`tests/test-p5-l-fits.py` rejects incomplete, mislabelled or out-of-tolerance evidence.

## Phase 5 M: hidden small cells and superseded joint-guard evidence

All additions remain unregistered and tests-only, for two and three owners.
The production table gate and staged admission are unchanged. Entry retains
its test dealer; piece A remains deferred. No production accepted case changes.
`p5-m.md` describes the composition, numerical allowance and measured limits;
`p5-m-results.json` records actual results and resource/provenance evidence.

| Scenario | Behaviour and evidence |
| --- | --- |
| Table cells and joint admission levels | 36 native fixtures; one protected comparison per count, zero allowed, one checked aggregate bit to owners; admitted table cells go only to the client. Private eligibility, empty/rare levels, strict settings, saturation: `TestHiddenCountsFile`, client `p5-hidden-counts.R` |
| R inference on admitted tables | 170 exact comparisons including table shape, chisq.test, fisher.test, mantelhaen.test, option variants and matching undefined-table errors. dsBase tableDS and its glmDS1 saturation predicate supply disclosure references |
| Historical engine guard (superseded) | All eight two-/three-owner isolating, two-person, near-isolating and tiny-perturbation constructions pass layer one and fail the old bound at tau=.9. The 40 historical native fixtures and costs remain in `p5-m-results.json`; they do not qualify draft 2. Current layer-two status is in the step-N register below |
| Historical guard private cohorts and final bands (superseded) | The engine fixture included private diagonal blocks, a frozen model total and final-band refusal. Draft 2's production enforcement and protected arithmetic remain unimplemented; this earlier evidence does not establish them |
| Strict boundaries and concurrent analysts | 48 count-boundary and 12 guard-boundary cases; four concurrent analyst cases isolate an admitted session from a refused session. `TestHiddenCountPredicate`, `TestJointGuardStrictBoundaries`, `TestHiddenCountsConcurrent` |
| Historical bound's false refusals (superseded) | Plain-R grid: the same seven layer-one families, 200 replicates, n=300/1000/10000, total p=5/10/20 split across owners, rho=1/4, k=3. The old high conservatism remains recorded with denominators in `p5-m-results.json`; current numerical comparisons are in `p5-n-results.json` |
| Production isolation | Client `p5-m-isolation.R` exercises the unchanged cross-owner table refusal before a count producer. New Go compositions require the test build tag and test executable; production Entry still returns ErrEntry |

## Phase 5 N: historical draft-2 exact joint guard evidence

Step N is superseded by step O below. Its numerical study and measurements
remain historical evidence only. The rejected three-owner fold has been removed
from executable H6 fixtures. No production accepted case changes.

| Scenario | Behaviour and evidence |
| --- | --- |
| Exact top-(k-1) decision | Actual half-gates circuit adds 17-bit shares, selects the largest values, uses a wide sum and rational tau=.9 comparison, ANDs two shared H3 checks, and decodes one bit. Existing padded checked OT is reused. `TestExactGuardCircuit` |
| Rejected three-owner final fold | Historical measurements do not qualify any three-owner guard. Folding code is removed; all two-party circuit entry paths require exactly two owners. `TestTwoPartyBackendRoster` |
| Step N arithmetic gap (historical) | Then pending. The supplied two-share local truncation does not specify the three-owner step; the full rounding and failure budget is also pending. No masked/flooded encrypted leverage pipeline or full-guard price is claimed |
| Refusals and near duplicates | Same 12,600 numerical designs per roster and eight authorized isolation fixtures; fixed 40-step numerical reference and upward 16-bit leverage rounding. Near-duplicate columns with noise 1e-5 fail H3; 5% noise passes the fixture. Illustrative delta is not a certified protocol allowance. `tests/p5/exact-guard-refusals.R`, `tests/p5/test-exact-guard.R` |
| Resource and session boundary | H6-only prices have allocation preflight and the one-core/2 GB/885-second watchdog. Two concurrent component sessions remain separate. Full guard maximum n and costs are unknown. `TestExactGuardCircuitPrice`, `TestExactGuardCircuitConcurrent` |


## Phase 5 O: historical draft-3 protected guard; suite incomplete

Superseded by Step P (`p5-p.md`). The following records Step O's implementation and evidence.

Two-owner H3-H6 arithmetic is implemented in opt-in native fixtures. The full
12,600-design protected suite is **not complete**: 21 designs and 42 band decisions
completed, with no disagreements against pooled QR in that sample. Current coverage and measured
prices are recorded without extrapolated test counts in `p5-o-results.json`;
`p5-o.md` explains scope and conservative interpretations. Nothing is registered
or released. Three-owner layer two stays refused pending its three-party design.

| Scenario | Behaviour and evidence |
| --- | --- |
| Layer one precedes uploads | A failed local predicate produces no keys, uploads or H6 evaluation. `TestGuardLayerOneFirst` |
| Two-owner protected arithmetic | Four CRT lanes above 2^50; exact C as shares; 40 Newton-Schulz steps from I/4; Mohassel-Zhang local truncation; final residual from exact C. H4-H5 reuse the original encrypted columns; every return masks every slot, adds an encryption of zero, and floods using the existing budget. `TestGuardHEProduct`, `TestGuardArithmeticIdentity`, `TestGuardProtectedFile` |
| Certificate and rounding | X and residual checked entry by entry inside half-gates; signed leverage domain [-1,2], exact top k-1, two upward units, and public J5-J9 bounds. Rational arithmetic and upward dyadic square roots decide precision and threshold. J10 observer assertions never feed circuit inputs. `TestGuardBudget`, `TestGuardCertificate` |
| Three-owner truncation only | Each owner draws both masks; two directed masked-share messages go only to the first owner; all three output shares remain. The first owner subtracts its own high mask. Positive masked sums above P/2 are decoded correctly. `TestGuardThreeTruncation`; 400 functional cases |
| Three-owner guard | Refused before arithmetic or a two-party circuit; no final fold exists. `TestTwoPartyBackendRoster` |
| Named functional refusals | The four two-owner isolation constructions and the 1e-5 near duplicate refuse; ordinary, no-intercept, k=5 and 5% duplicate fixtures pass. Both rho=1 and rho=4; protected execution, not oracle-supplied h |
| Suite coverage | Bounded batches preserve Step M's draw order. Only completed, unique designs count; the importer rejects incompatible binaries, unexpected passes and inflated coverage. 21/12,600 designs completed; 12,579 remain unexecuted |
| Cost and memory | Complete cryptographic payload at n=10,000 and the preflight maximum n=11,361, p=20 split 10+10. Four-lane serialization and circuit cost included. n=100,000 is a derived wire/gate count, not an executed price. `TestGuardPreflight`, `TestGuardCostModel` |
| Concurrent analysts and production isolation | Two independent complete small guard sessions, one passing and one refusing; unchanged production refusal and ordinary build. `TestGuardProtectedConcurrent`, client `p5-m-isolation.R` |


## Phase 5 P: protected joint guard for two and three owners

Drafts 3 and 4 now compose in the test executable. The production boundary and
accepted cases remain unchanged; outside review is still required. Current
measurements and provenance are in `p5-p-results.json`, with implementation and
reproduction details in `p5-p.md`. Historical Step O limits above do not apply
to the streamed implementation.

| Scenario | Behaviour and evidence |
| --- | --- |
| Three-owner arithmetic and selection | J3 cuts keep all three shares; K1-K8 use XOR-share GMW over the existing checked OT extension, with no fold. Entrywise X/residual checks and top k-1 feed one root bit. `TestGMWGateAndTournament`, `TestGMWCertificate`, `TestGuardProtectedFile` |
| Strict threshold and signed domains | J9 equality refuses for both rosters, rho=1/4 and k=3/5; negative modular shares are included. `TestGuardJ9Boundary`, `TestGuardCertificate` |
| Bounded circuit memory | Half-gate chunks carry selected labels across 1,024-row boundaries; GMW vectors use 32,768-OT tiles. Only the final decision is decoded. `TestStreamCarry` and the complete 100,000-row prices |
| Buffered OS reads | The existing Lattigo flood sampler receives full reads from the same OS source; boundary-spanning reads preserve every byte. `TestGuardRandomFullRead`, `TestGuardArithmeticCorrelated`, `TestGuardProtectedConcurrent` |
| Condensed masked products | C sums row blocks before sending its scalar reply; all slots remain freshly masked. Matrix products reduce lane residues before CRT; a signed 21-column fixture crosses the packed-tile boundary. `TestGuardCondensed`, `TestGuardThreeMatrixProduct` |
| Functional isolation fixtures | The nine Step O fixtures run for both rosters at both bands; the four isolating constructions and 1e-5 duplicate refuse, while ordinary, no-intercept, k=5 and 5% duplicate pass. `tests/p5/protected-guard-fixtures.R` |
| Fixed protected sample | First original replicate, all seven Step M families, every n=300/1,000/10,000 and raw p=5/10/20 stratum, both rosters. Both bands are compared with Step N; locally refused bands do not evaluate a circuit. `tests/p5/protected-guard-sample.R` |
| Complete evidence | Client continuation checkpoints preserve source, binary and input hashes. Its importer requires all strata, named fixtures and both complete prices, counts superseded sample work, and rejects mismatches. `tests/p5-p-continue.py`, `tests/p5-p-evidence.py` |
| Concurrent analysts and production isolation | Client `p5-p-concurrent.py` runs two overlapping complete native guards, one passing and one refusing, on one core for each roster. Circuit-session checks also cover both backends. Ordinary builds omit the harness; the production cross-owner table gate still refuses. `TestGuardProtectedConcurrent`, `TestProtectedGuardConcurrent`, client `p5-m-isolation.R` |

## Phase 5 Q: share-layer total kernels, incomplete

All Q additions are opt-in tests. No production registration or release gate changes.

| Scenario | Behavior and evidence |
| --- | --- |
| Two/three-owner signed slot products | Guard masks/floods and S3/J3 reused; `TestScaleProducts` checks exact rational enclosures for slot and condensed exits. |
| Zero/fractional public factors | Integer scaling is exact; fractional factors use a masked return before the cut; `TestScalePublicFactors`. |
| Whole declared reciprocal box | Public M2 schedule and propagated error; `TestScaleNewton`, including endpoints. |
| Unequal exchangeable clusters | Exact degree-T A4 interpolation and shared eligibility; `TestScaleExchangePolynomial` and `test-scale-totals.R`. |
| Private cluster/visit patterns | Retain engine routing; `TestScaleGEERoutes`. |
| AR1 fitted correlation | Retain engine: A3 lag-one totals do not replace the existing all-lag geeglm equation. Supplied-correlation totals are checked separately. |
| Factors without intercept | Model-matrix factor columns in the pooled-equation totals comparison, both rosters. |
| Any-K multinomial arithmetic | M1-M4 total evaluator; K=2,4,5 fixtures, both rosters. Whole-fit and rare-class admission checks remain pending. |
| Invalid owner box, cut budget, magnitude or duplicate visit | Named functional refusal subprocesses in `TestScaleRefusals`. |
| Whole-fit certification and final-weight guard | Incomplete; every Q kernel labels both false. No coefficient or model release claim. See `p5-q.md`. |

## Phase 5 Q2: whole share-layer fixtures

All Q2 work is tests-only and unregistered. Current measurements and completion
status are in `p5-q2-results.json`; component and superseded observations are
not complete-fit prices. `p5-q2.md` describes the numerical domains and bounds.

| Scenario | Behaviour and evidence |
| --- | --- |
| Score-only whole fits | Public Broyden steps, final information once, whole-model precision planning and a final contraction/sandwich certificate; `TestScaleFitFile` and pooled `test-scale-fit.R`. |
| Public complete Gaussian frame | Clear owner factors and, for equal exchangeable sizes, an exact Jacobian recovered from permitted score totals; `TestScaleGaussianJacobian`, public-complete pooled totals and whole fits. |
| Fitted AR1 | One aggregate per lag over all clusters; solve geeglm's all-lag equation. The Step Q lag-one limitation is superseded for the tests-only fit route. |
| Final H8 coverage | Exact initial guard before totals; final enclosure and every recorded iterate must remain in the declared band/rho. Reuse follows G6; expansion refuses. No per-person weighted leverage substitute. |
| Rare classes and cohort size | Protected conjunction only, including another owner's eligibility mask reducing a class to four; client `p5-q2-refusals.py` and `TestScaleRareClass`. |
| Named isolation and conditioning refusals | Existing nine H8 designs run for both rosters; no new attack construction. |
| Nonconvergence, separation band and conditioning | Iteration cap, out-of-band coefficients, singular information and failed contraction refuse; `TestScaleWholeRefusals`. |
| Correlation certificate domain | The additional n=300 Gaussian unstructured case exceeds the declared conservative spectral enclosure and refuses after precision retries; it is not promoted to a complete fit. |
| Final multinomial chunks | Preserve the terminating score; each information entry and likelihood occurs once. `TestScaleWholeFinalChunks` checks analytic covariance and exactly 55 complete-cohort total openings for a balanced nine-parameter fit, both rosters. |
| Multinomial score continuations | Public coefficient blocks retain complete-cohort totals at one iterate; Broyden waits for the full score. The nine-parameter continuation test also covers class-pair information blocks and a separate likelihood command. |
| Gaussian final memory | Four-column row-product batches and separate bread/meat commands preserve exact totals. `TestScaleGaussianFinalBatch` and `TestScaleWholeGaussianStages`; supplied-parameter n=100,000 component measurements remain distinct from complete prices. |
| Restart and changed input | Public continuation state is bound to the executable and frozen input; fresh keys and shares on every command. Changed identity refuses; `TestScaleWholeContinuation` and `TestScaleWholeRefusals`. |
| Concurrent analysts | Distinct analytic roots from two overlapping native processes, both rosters; client `p5-q2-concurrent.py`. |
| Bounded measurement | Each command has the existing 885-second/2-GB watchdog; incomplete work is retained without extrapolation by `p5-q2-evidence.py`. |

Cox share-route scenarios, remaining engine cases, and evidence: [p5-cox.md](p5-cox.md) (tests only; outside review pending).

## Unit plan A: tests-only share product

The coordinator accepts the seeded upload, folded pair return and post-flood
high-bit serialization as implementations of S1/S2. The outside cryptographer
still checks the rounding and two-term fold, the seeded secret-key upload's
noise-budget premise, and their composition. This entry records that review
request, not a security assessment or approval. No accepted case is widened.
The public profile retains extra return bits when the nominal unit width
would exceed the existing seven-sigma correctness allowance. It falls back
to the full modulus if needed; the allowance and flood are unchanged.
`TestUnitRoundingMargin` covers the three-owner multinomial profile that
requires this adjustment, for slots and packed totals. The outside rounding
review includes this public choice of retained width.

`internal/cross/unit_fixture.go` uses Lattigo for seeded encryption and exact
CRT conversion. The original fresh masks, public-key zero and Gaussian flood
remain. `TestUnitFoldedSlots` checks every synthetic slot, including a partial
tile, for two and three owners. The share API and numerical precision planner
remain unchanged. The cache reserves complete vectors by wire size, at most
128 MiB; expanded ciphertext storage is larger. It is live-session memory only.
For large Cox fits the budget is 64 MiB, to leave room for continuous columns
and risk-set scans within the same process-tree memory limit.
Its rounded factor workspace uses public batches of at most four columns;
each output still sums all tiles and receives one aggregate cut and opening.
`TestUnitOwnerFactorBatches` covers both rosters and a partial tile. The
general outside packing-composition check includes these public batch sizes.

Condensed totals accumulate tiles within the existing public workload budget,
then repack complete sums with Lattigo. Larger public layouts use bounded
accumulations whose shares are added locally before the single aggregate cut.
`TestUnitPackedTotals` covers signed totals across a partial tile for both
rosters. Packing keys use the chain's existing seeded base-2^32 format; only
one lane's evaluator is expanded at a time. The outside reviewer also checks
that these total openings and the packing composition preserve the accepted
view. No new release or registered endpoint is introduced.
When the public packing-key wire footprint exceeds 768 MiB, the existing
single-output scalar-total branch is used for each output. Tiles are still
summed before one cut per output, with the same profile and flood parameters.
This memory choice adds no message type; `TestUnitScalarTotalFallback` checks
both rosters and partial tiles. The packing-composition review includes this
public batch size of one.

Public fractions in terminal linear combinations are carried in the complete
S4 opening's rational scale. No component is opened separately. An exact
numerator that cannot fit the selected field uses the previous bounded
rounded path. `TestUnitFractionalTotals` checks both paths for both rosters.

Live whole-fit checkpoints suspend the same native call stack, including
owner shares and upload caches. Only public progress and process identity are
written to disk. A changed input, executable or controller, or a lost native
process, refuses continuation without replaying work. Work and idle timers
bound each continuation; the controller records native exit. The client
`tests/test-p5-unit-native.py` checks resume, changed input and process loss.

The final whole-fit certificate remains mandatory at 1e-8. GEE now tries its
final certificate at a conservative earlier candidate (80 residual bits,
subject to the existing
precision limits). This removes the unconditional 96-bit candidate without
changing the certificate's derivative envelopes. It does not claim to find
the earliest certifiable iterate. Multinomial's lower precision-dependent
threshold and Cox's existing stopping seed are retained. Precision planning,
warm starts and other optimizer changes await their specification.

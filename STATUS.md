# Stable working-branch checkpoint — 2026-12-06

Work is paused at the owner's request on `nodp/exact-fast`, version 1.4.2.9002.
The previous removal/migration checkpoint is retained; this phase adds transport
infrastructure and a limited Gaussian migration. Nothing was pushed or tagged.
Use matching client/server checkpoints. This branch is not release-ready.

## What the server delivers

- Versioned binary R/Go frames with packed numeric, byte and UTF8 vectors;
  existing administrator CLI JSON compatibility remains.
- Authenticated, analysis-scoped worker handles, a bounded immutable byte store,
  binary encrypted Gram bundles, explicit wiping and fail-closed worker loss.
  Gaussian normal-equation and isolated pair-Gram sessions keep columns,
  masked products, private OT state and triple shares in Go. Grouped consumers
  that need generic products retain their existing representation.
- Designated arithmetic pair binding preserves the full federation manifest and
  peer pins, fixing a concrete three-owner nonlinear setup conflict.
- No new party, dealer, cryptographic primitive or arithmetic approximation.
  Aggregate release at client-chosen coefficients remains the contract.

Resident store buffers are overwritten at analysis/channel close. Worker loss
requires a fresh login and restarted analysis. This does not promise erasure
of OS dumps/swap or every intermediate immutable Go encoding. Private exact
circuit spools remain an unfinished migration.

Design references: [release contract](inst/docs/release-rules.md),
[disclosure rules](DISCLOSURE_CONTROL.md),
[local transport and lifecycle](inst/dsvert-mpc/SESSION_TRANSPORT.md),
[grouped arithmetic boundary](CLAUSE5_ARITHMETIC_GROUPED.md).
Sanitized matrix evidence is in the matching client repository at
`bench/federation/results/transport-phase1`. The full workspace report is
`/workspace/dsvert-perf/astra-report-3.md`; raw check logs are under
`/workspace/dsvert-perf/astra/results-3`.

## Verification and measurements

Final verification covers server implementation `1455bd7` and client implementation
`162646e`; the subsequent evidence/status commits change no executable code.

| Check | Result |
|---|---|
| Go `test ./...` and `vet ./...` | Both pass; test command 121.893 seconds, vet 1.242 seconds |
| Full server R suite | 3,328 assertions / 314 cases; 141.2 seconds |
| Full client R suite | 3,309 assertions / 341 cases; 87.8 seconds |
| Server `R CMD check --as-cran` | 0 errors / 0 warnings; 4 NOTEs; 360.1 seconds including build |
| Client `R CMD check --as-cran` | 0 errors / 0 warnings; 3 NOTEs; 340.6 seconds including build |

Both full R suites have zero failures, errors, warnings or skips. An initial
status-document wording failure was corrected without changing the source-hygiene
guard, then the full server suite was repeated successfully. Check notes concern
submission/development metadata, server installed size, clock verification and
optional V8 math rendering. Raw final logs: `results-3/pause-go-test.log`,
`pause-go-vet.log`, `pause-server-final`, `pause-suites` (client), and `pause-check`.
Every R test chunk is capped at 1,200 seconds; each package check at 1,440 seconds.

R 4.4.3 and Go 1.26.4 were used. All timings are from a shared machine.
The baseline is server `85aa1b0` / client `437e8c3`; the 24-case after matrix
uses the separately frozen transport checkpoint, before the final Gram migration.

- Matrix: binomial, Poisson and Gaussian; n=1,000/10,000, p=5/20, two/three
  owners; 120-second cap per case. Before: 20 timeouts and four three-owner
  nonlinear binding failures. After: 24 timeouts, no setup failures. Neither
  matrix completes a fit; these are censored diagnostics, not throughput ratios.
- Local 20-addition Ring127 experiment: all 12 aggregate byte comparisons pass.
  At n=10,000/p=20, JSON takes 15.937 seconds, binary with original slots 22.528,
  resident handles 4.072. Request/reply bytes fall from 176,085,178/89,600,449
  to 1,610,456/3,520 with handles. This is not a full-fit speedup.
- Packed 65,536-string codec probe: strings identical; 2,949,134 bytes versus
  previous binary 3,211,274. Median encode/decode 0.050/0.122 seconds versus
  3.599/3.762. This is not an end-to-end alignment measurement.
- Frozen transport Gaussian fits match plaintext R at n=1,000/p=5/two owners
  (242.692 seconds, coefficient/SE errors 2.80e-9/2.18e-11) and n=96/p=3/three
  owners (50.741 seconds, 2.62e-7/5.20e-9), tolerance 1e-6.
- Final resident Gaussian: n=24/p=2/two owners passes in 30.485 seconds
  (coefficient/SE errors 1.27e-8/1.87e-10); n=1,000/p=5/two owners passes in
  178.126 seconds (2.77e-9/2.49e-11). All use tolerance 1e-6. The larger run
  uses 569 aggregate cycles/702 site calls and 75,116,726/74,174,636 worker
  request/reply bytes. Earlier transport used 568/700 cycles/sites and
  112,928,785/110,289,158 worker bytes; no pass-batching gain is established.
- Final resident three-owner Gaussian n=96/p=3 passes in 48.279 seconds,
  coefficient/SE errors 1.92e-7/5.72e-9, within 1e-6. All three final selected
  Gaussian fixtures converge. The initial OT setup encoding failure was fixed
  in server `1455bd7`; its failed run is retained separately.
- A genuine two-owner rare-predictor refusal fixture passes all 13 family paths;
  it does not establish a complete provenance audit.

Worker counters are exact framed R/Go bytes. DataSHIELD request bytes are a
conservative expression-size bound and replies are R serialized sizes, not
network-wire bytes. Cycles count aggregate invocations and exclude assignment,
login and logout. Nested phase times overlap. DSLite uses real registered
methods and independently provisioned identities; no Opal/Rock deployment was
available to measure network concurrency.

## Incomplete or known broken

This is a working branch, not a release candidate. No roadmap issue is claimed
complete solely from infrastructure tests. #28/#29/#30 remain partial: nonlinear
and grouped-model share slots and interactive circuit spools are not migrated;
products/chunks still require separate exchanges; inner text/base64 remains in
some peer payloads. #33 is not implemented in this job.

The original Gaussian n=1,000/p=5 baseline failed the positive-definite
information guard after 288.469 seconds despite a well-conditioned plaintext
design. A documented rare local-share truncation wrap is a candidate cause,
not a confirmed diagnosis. Later successful randomized runs do not close this
correctness risk. No disclosure guard was weakened.

Fresh full-fit validation is missing for binomial, Poisson, negative binomial,
ordinal, multinomial, GLMM, Cox, automatic shared-weight IPW and remaining
penalised routes. GLMM is currently a PQL working-model estimator; Laplace
parity with lme4 is not established. Three-owner multinomial covariance is open.
Prior LMM/GEE/imputation and Gaussian-lasso fixtures in report-2 are historical
evidence, not fresh validation of all changed transport paths.

Share-slot, mask/support provenance and multi-owner design binding remain
release blockers. In particular, vector length in `k2BeaverSumShareDS`,
`dsvertNBSumShareDS` and `.dsvert_guard_share_aggregate` does not prove a safe
contributing cohort after composition; `k2BeaverExtractColumnDS` accepts caller
dimensions. The designated-pair binding fix does not complete this audit.

## Ordered remaining work and acceptance criteria

1. **#27:** finish the bounded matrix at meaningful caps, preserve censored
   observations, and report phase time, bytes and aggregate cycles for every
   shape. Acceptance: complete-fit parity where a run finishes, explicit timeout
   status otherwise, and a provisioned deployment before claiming network gains.
2. **#28, #29, #30:** finish resident migration, temporary-state reclamation,
   one exchange per pass per pair and parallel fan-out, then binary peer payloads
   with base64 only at the DataSHIELD boundary. Acceptance: identical arithmetic
   bytes for fixed operands/randomness; full-fit parity; authenticated scope,
   close/crash/refusal tests; no row values released; measured matrix changes.
3. **#33:** analytic Hessian/information and sandwich covariance for every
   family, with Newton/IRLS for small p. Acceptance: coefficients, objective,
   convergence and covariance agree with independently specified R estimators,
   including weights, offsets and singularity/refusal cases.
4. **#36 / release correctness:** reproduce and fix the intermittent Gaussian
   guard failure; complete genuine Poisson, negative-binomial, ordinal,
   multinomial, GLMM, Cox, automatic shared-weight IPW and penalised fits.
   Acceptance: declared estimator/tolerances, two/three-owner comparisons,
   complete multinomial covariance, and either lme4 Laplace parity or an explicit
   validated GLMM estimator. Include affected LMM/GEE/imputation regressions.
5. **#36 / release boundary:** complete the entry-point and provenance audit.
   Acceptance: every derived slot binds design, dimensions, ring/scale, masks,
   contributing support, owner identities and session; forged/reused/composed
   slots fail; nfilter.glm/tab/subset apply at all admission/release points;
   row-level values stay at their owner or in the shared domain.
6. Repeat full R suites, Go tests/vet and both `R CMD check --as-cran` checks
   (zero errors/warnings) at the release candidate after those changes.

**Deferred:** no #31 cross-product primitive or #32 RLWE work was started.
Their future designs must preserve the same two-server semi-honest,
non-colluding model, with no dealer or third party, and the aggregate release
contract. #34/#35 algorithm substitutions were not undertaken.

Roadmap: [#36](https://github.com/isglobal-brge/dsVert/issues/36), with linked
[#27](https://github.com/isglobal-brge/dsVert/issues/27),
[#28](https://github.com/isglobal-brge/dsVert/issues/28),
[#29](https://github.com/isglobal-brge/dsVert/issues/29),
[#30](https://github.com/isglobal-brge/dsVert/issues/30),
[#33](https://github.com/isglobal-brge/dsVert/issues/33).

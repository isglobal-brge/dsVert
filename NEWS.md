# dsVert 2 dependencies (development)

- Lattigo 6.3.0 (was 6.2.0), with golang.org/x/crypto 0.57.0, x/sys 0.48.0 and x/text 0.42.0.

# dsVert 2 exact joint guard components (tests only)

- Draft 2 supersedes the engine bound in the scenario register. The full protected guard remains incomplete: H6 half-gates/checked-OT fixtures and the 12,600-design numerical study per roster are available; H3-H5 and their complete cost are pending. Nothing is registered or enabled in production. See `inst/docs/p5-n.md` and `p5-n-results.json` for scope, specification gaps and retained superseded evidence.

# dsVert 2 influence guard, layer one (development)

- Before any cross sum of a fit leaves, each owner computes the leverages of its own design columns with the intercept, over the rows it admits, and refuses the plan when its k - 1 largest leverages sum to tau or more, k = nfilter.subset: "Joint model refused: nfilter.subset leverage". Nothing is released. It stops a column that isolates people at one server whatever its type (an indicator, one large value, a real column plus one person). Factors enter by every level but the first, for every subset of a term's own factors (the span of any coding with its margins); random-effect groups are left out (groups() checks them) and their slopes enter as plain columns; prior weights at their owner scale its rows; an IPW model's propensity design is checked too. A column that lm() would alias must add nothing: a relation with few-bit coefficients (copies, power-of-two scalings, sums of counts or levels) must hold exactly at every row, and one with real coefficients (a fitted value as a factor) within its rounding; a difference that holds at a few rows only, however small, is refused, since released totals keep it exactly. It runs after the nfilter.tab checks on every plan path, for two owners and for the keyed chain. tau = 0.9 (`.dsvert_leverage_tau`), chosen from the refusal rates of `bench/leverage/refusals.R`: above 2/3, so a level of 3 people, which nfilter.tab admits, never fails alone; isolating columns were refused at every measured tau; 0.9 refuses the fewest genuine models. The refusal suggests a log or another transform, since a heavy-tailed or extreme column can cause it. There is no new option.
- A new plan voids the completion of an earlier one, so a refused plan leaves no state that a score pass could use.

# dsVert 2 IPW sandwiches for binary outcomes (development)

- New pass kinds of precise two-owner logistic models: `meat` (sum W^2 (y - mu)^2 x x' from the certified mean and information series, W the prior weight times any IPW weight, with the weighted squares that bound its errors) and, for ATE-weighted outcomes, `stack` (the outcome score's derivatives in the propensity coefficients and the |dv/deta|-weighted squares), for robust and stacked standard errors.

# dsVert 2 legacy clean-up (development)

- Retired, with their tests, the code that only the old core used: the k2/Ring63/Ring127 share protocols (Beaver, DCF, IKNP glue, wide splines and the cluster, LMM Gram, NB, ordinal, multinomial, Cox, GEE AR1, GLMM offset, group-sum, weight and offset endpoints), the exact-GC exchange, the typed-blob transport, the legacy blob and key store, the DSI relay substrate, session leases and the custodian numeric policy (40 files and the legacy parts of 10 more). None was registered, the engine has no command for any of them (it dispatches service-key, trust, federation, alignment, cross, chain and runtime-capabilities), and nothing that stays refers to them. The tests of the padded matching, identity seed and size probe removed earlier go too.
- THIRD_PARTY_NOTICES.md names every module linked into the engine, with the texts of Lattigo (Apache-2.0 and its NOTICE), ALTree/bigfloat, go-cmp, testify, go-spew, go-difflib and yaml.v3; a test checks the list against `go version -m`.
- filelock and fs are no longer imported.

# dsVert 2 certificates: cloglog observed information (development)

- A fourth certified series for the complementary log-log link, u((u-1)e^u+1)/expm1(u)^2 of u = exp(t), the event rows' observed information (magnitude at most 10.56 on the interpolation ellipses, since it equals i - m + m^2 with m = u/expm1(u) and i = u^2/expm1(u)). Two-owner cloglog survival gains an `observed` pass: Fisher's totals, then the observed information from exact exponential sums on at-risk rows without the event and the new series on event rows.
- `dsvert_cloglog_slope`, a directed-rounding MPFR routine, bounds the slopes in t of u/expm1(u), u^2/expm1(u) and the new function on log-spaced cells with hand-proved tails; the tests certify 1/2, 0.63 and 0.43 (suprema 0.41253, 0.62350 and 0.42605).
- Tests: fractional Poisson and negative binomial responses are refused on the complete-cohort and joint-admission paths.

# dsVert 2 three-owner survival and binomial lasso, cloglog survival (development)

- Discrete-time survival runs on the three-owner protected-row graph: labelled functions with their own series kind, local predictor and multiplier at the time owner, inputs and branches of equal series shared by the periods, the slope information summed over periods at the time owner, and constants as content-named chain products. Every owner multiplies its eligibility into its row factors, so survival (which always admits its period counts) also runs on private cohorts. Binomial offset constants across three owners are chain products.
- New certified series kinds for the complementary log-log link (u/expm1(u), u^2/expm1(u) and -log(1-exp(-u)) of u = exp(t)), with magnitude bounds on the interpolation ellipses; two-owner survival passes with `link = "cloglog"` use exact exponentials for at-risk rows without an event.

# dsVert 2 multi-owner people matching (development)

- With three or more owners, people are matched with PSImple (Ben-Efraim, Nissenbaum, Omri, Paskin-Cherniavsky, AsiaCCS 2022; multi-owner specification draft 2, steps 13-17) instead of the collecting P-256 ring, which is now refused there because its collector saw overlaps between other hospitals. Every owner leads one run of the paper's Figure 5 and learns the people held by all owners and nothing about smaller overlaps; parameters follow the paper's Section 4 at 40 statistical and 128 computational bits (Table 4 reproduced); random OTs use dsVert's OT extension with its KOS check. The client relays sealed packets in order and learns the number in common. A changed, replayed or misdelivered packet, or a failed OT, cut-and-choose or coin check, locks the pair as a consistency incident. Two owners keep the P-256 ring unchanged. New alignment actions `multi` and `relay`; their packets travel as one base64url stream in the alignment blocks, and a block may arrive as one opaque literal. Runtime API 4.13.0: every server upgrades together.
- Matching state is bounded whatever the number of owners or people: the filter is treated in chunks of at most 4,194,304 positions with one codeword per own item, the permutation is drawn chunk by chunk, senders keep their random strings while the leader's fit 1 GiB and otherwise receive the receivers' committed rows again, bound by secret fingerprints. The four-owner limit near 85,000 people is gone: the modelled largest state is 1.10 GB with four owners at n = 100,000 and 0.17-0.24 GB from five owners (rows sent again); the worker heap is held below 1.5 GiB while matching. Four owners at n = 10,000 took 798 s and 3.56 GB relayed through DSLite. The alignment relay uses DSLite's larger frames (768 kB requests, 8 MB replies), as the model relay does.
- Retired with the tests that still used the retired `dsvert.mpc_binary` option or the legacy dispatch (`test-mpc-bridge.R`, `test-exact-gc-transport.R`, `test-psi-padded-e2e.R`, three engine tests): the exact-GC exchange with its spool, envelopes and offsets (`exactGCExchangeDS`), `exactGCChisqProductPrepareDS`, `exactGCGLMSoftplusPrepareDS`, the per-call bridge's private invocation directories, and the engine's `session-share` and `session-exact-gc-start` handlers. Nothing that stays refers to them.

# dsVert 2 multi-owner joint admission (development)

- With three or more owners, joint admission runs on the keyed chain (multi-owner specification, draft 1, steps 1-9): one chain per owner with counts ends at that owner, every other owner a key holder with its own admission lane (a fresh secret beta times its eligibility). The counting owner masks every lane of every count independently through a slot of ones, the client decrypts masked values only, each key holder verifies its lane after the masks arrive (two plaintext lanes, below 2^-40 for a changed count), and every owner requires every key holder to report the same counts; a failure locks the chain's owners as a consistency incident. Each owner then applies nfilter.subset to N, nfilter.tab to every level count and nfilter.glm to the parameters, and any refusal ends the plan.
- Gaussian and Poisson products and passes of an admitted private cohort run every total through every owner, each multiplying in its own eligibility; their model chains require the admission grant, N and the agreed parameter count (new native chain fields `Admission` and `Root`). Runtime API 4.12.0: every server upgrades together. Tables spanning three owners stay refused until the protected cell comparison exists.

# dsVert 2 tables across owners gated (development)

- A table whose variables span owners is refused before any count is formed (both owners would otherwise see every cell count, small ones included, through admission); tables across hospitals wait for the protected comparison that keeps small cells hidden. One-owner tables are unchanged.
- SystemRequirements: Go (>= 1.26), as in go.mod.

# dsVert 2 catalogue A, phases 2 to 4 (development)

- Contingency tables across owners: at admission, a `table` request turns the counted owner's level combinations into joint categories and restricts the level owner's eligibility to one combination; every cell is a masked joint count checked by both owners against nfilter.tab (cohort against nfilter.subset) before the new `table` action releases the counts and the labels of present levels. No native change.

# dsVert 2 catalogue A (development)

- Inverse-probability weights for ATE, ATT, ATC and stabilized ATE as at most three owner products, `c0(T) + c1(T) exp(-eta) + c2(T) exp(eta)`, with `eta` the propensity predictor at public coefficients. Moment, score and likelihood-constant factors are multiplied by each owner's local weight factors; a log-weight pass releases only `sum(log w)`. The treatment is checked as binary at admission, weighted outcomes release row-norm bands, and the protected-row producer is refused for weighted scores.
- Discrete-time survival: periods follow `survival::survSplit` intervals from public breaks. Joint admission counts the people at risk, events and survivors of every period against nfilter.tab; trailing empty periods are dropped and a period without events or survivors is refused. Each period shifts the certified logistic factors by its public effect, with at-risk and event indicators kept at the owner of the time and event; one constants pass releases events, weighted people at risk and person-periods.

# dsVert 2 noise bound (development)

- Bound cross-sum and chain noise per released coefficient (plaintext-product carry N·t, no sum over separately released
  totals, no extra factor N after repacking) and flood every released value at 2^64 times that bound, stronger than the
  previous 2^40 ratio. Tests check the bound against measured noise for direct, strided, repacked and chain plans.
- Add wide plaintext lanes (ciphertext primes just above 2^53, log2 Q 212, within the 128-bit standard bound for N = 8192)
  where they make a value's polynomials smaller: two 53-bit lanes instead of three 41-bit lanes at the logistic profile.
- Send check multipliers to the client as decimal text (R could print about one in a million in scientific notation).
- Runtime API 4.11.0: every server must upgrade together, because peers derive the same lanes and flood radius.

# dsVert 2 step 2g (development; incomplete)

- Cap scheduling in each native process at two workers, half Go's container/affinity-aware default budget, and any smaller explicit worker limit. Keep one worker for one-/two-CPU budgets and low process priority. Arithmetic loops remain serial.
- The separate-key chain, protected-row logistic, session-wide encrypted-column/key reuse, negative binomial, ordinal and Gaussian GEE remain unavailable. No new cryptographic profile or security assessment is supplied by this change.

# dsVert 2 step 2f (development; incomplete)

- Skip multiplier arrays that the committed information layout declares inactive; retain the full probe and independent final zeros. In the 176-total construction benchmark, allocation falls from 14.8 MB to 0.32 MB per upload.
- Return a conservative dyadic bound on each owner's design-row norm beside the predictor range band. It is independent of the number of repeated rows and includes a check for logarithmic rounding at powers of two.

- Trim logistic factor proposals only when the directed MPFR coefficient residual still certifies the full approximation rectangle. Receivers verify the reduced factors independently.
- Select wider plaintext CRT primes using the unchanged functional noise/flooding inequality; retain N and the four ciphertext-modulus primes. Use full-width scalar products for the wider fields. Both peers must use this profile-selection code.
- Encode polynomial coefficients with word operations while preserving the previous wire bytes and canonical decoding checks. The measured codec microbenchmark is about 18 times faster; whole-fit timing is reported separately.
- The default keyed chain and session-wide encrypted-column reuse remain absent. The functional profile still requires outside review.

- Bind the selected N/Q/plaintext lanes into the native plan hash. Runtime API 4.3.0 also selects the packing layout from the actual lane capacity and complete polynomial traffic under the existing memory target; participating services must upgrade together.


# dsVert 2 step 2e (development; incomplete, outside review pending)

- Pack column blocks into each input polynomial, including blocks crossing column boundaries. Check integer and norm bounds on each original column.
- Select strided coefficient replies or Galois packing by measured serialized polynomial cost, including keys and both lanes, subject to a 384 MiB resident-polynomial target. Very wide CRT profiles still require streaming to guarantee total memory bounds. Keep the full-polynomial probe separate for strided replies and preserve independent zeros and flooding for every original total.
- Accumulate strided totals directly into their packed positions and encode one multiplier at a time, reducing resident ciphertext and plaintext memory without changing the release or noise bound.
- Reuse the plaintext encoding buffer and Lattigo multiply-add operation; collect large temporary allocations between CRT lanes and discard completed evaluation buffers before reply serialization. Keep verification and incident state until acknowledgement.
- Require runtime API 4.1.0 for the committed packing layout. Participating services must upgrade together.
- The separate-key chain, session-wide encrypted-column reuse, negative binomial, ordinal and Gaussian GEE are still unimplemented. Packing reduces traffic but does not meet the bytes-per-value target or establish a general memory bound.

# dsVert 2 step 2d (development; incomplete)

- Extend complete-cohort Gram models to any owner roster through protected owner pairs. Joint filters and iterative products with three or more owners still require the separate-key chain.
- Reduce local relay framing calls, fan out common phases and replace rational allocation in the exact binary64 quantizer. These changes do not yet meet the cold-fit speed targets or provide encrypted-column reuse.
- Restore `ds.vert.mi` with the original local draw procedures, protected analysis fits and Rubin pooling. Its assign-only server operation respects the privacy level and removes temporary tables after each round. It does not implement pooled-data MICE.

- Add `ds.vert.lmer` for complete-cohort ML/REML with one grouping term and numeric random slopes; compare two and three owners with a tightly optimized lme4 reference. Other lmer options remain unfinished.

| Previous function | Current function |
| --- | --- |
| `ds.vertMI` | `ds.vert.mi`; model controls use `control` |
| `ds.vertLMM`, `ds.vertLMM.k3`, `ds.vert.lmm` | `ds.vert.lmer`; random effects use the formula |

# dsVert 2 step 2c (development; outside review pending)

- Connect Gaussian GLM, correlation, PCA, ridge and Gaussian lasso to protected Gram moments; add resident score-only Poisson and binary logistic fits with final information.
- Add masked native joint counts, bilateral disclosure decisions and grants checked before model shares. Keep counts server-side and bind expressions, roles, weights, subsets and missing-value action to the plan.
- Support joint complete cases, local subset conjunctions, factor-level dropping and zero weights in the implemented producers. Likelihood constants inherit the resident cohort.
- Keep immutable released-moment reuse, streamed keys, cost-selected reply packing, exact norm checks, exact CRT decoding and full binary64 coefficient transport.
- Derive score/information products by row block from resident bases and link factors. Refine logistic factor proposals with MPFR residual corrections under the unchanged uniform acceptance test.
- Remove repeated base64 encoding of large relay payloads and transport local binary64 vectors without decimal conversion. Runtime API 4.0.0 requires upgrading all participating servers together; authenticated fields, numerical inputs and protocol checks are unchanged.
- Record traffic and installed-code benchmark/reference results. Analytic logistic and protected-arithmetic bounds do not yet constitute a whole-fit floating-point proof.
- Joint numeric-to-binary classification and base-R Gaussian AIC with zero weights need further protocol specification. Grouped binomial responses, cross-owner iterative interactions, full R option parity and output tiling remain unfinished. See inst/docs/scenarios.md in dsVert and the step-2c report.

# dsVert 2 step 1 (development)

- Service-native lazy keys; only public keys reach R and the analyst.
- `dsvert.trusted` is a decoded, session-pinned local list. Every server decides for itself.
- Signed fresh hellos and plan-bound authenticated messages precede unpadded matching.
- `ds.vert.align(data, id)` returns sealed row orders for saveRDS/readRDS reuse.
- Padded matching, its journal, source-registration policy and size probes are removed.
- Old fitting transport is unavailable pending the new core. Descriptive and same-owner table statistics use the new alignment.
- Client export migration: see NEWS-step1-migration.md in dsVertClient.

# dsVert 1.4.2.9002 (development; migration in progress)

- Use a versioned binary value codec on the local persistent runtime channel,
  including packed double and UTF8 string arrays and malformed-frame checks.
- Add internal analysis-bound resident share handles, with explicit wiping and
  refusal after worker loss. Existing family share slots still need migration.
- Keep Gaussian Gram vectors, masked products and OT preprocessing state in
  the worker when the client requests the resident route; transfer Gram bundles
  as encrypted binary frames and wipe temporary handles after consumption.
- Preserve the complete typed transport manifest when a designated pair starts
  exact arithmetic inside a larger federation; bind that manifest into the pair
  context and reject changed keys or pair membership.
- Use dsBase disclosure settings for aggregate releases: `nfilter.tab`,
  `nfilter.glm`, `nfilter.subset` and their `default.nfilter.*` fallbacks.
- The former statistical-protection options no longer exist. Historical
  service state is deleted at package startup. Installation and package loading
  do not generate persistent secrets; custodians provision signing identities.
- Restore client-driven fitting with guarded sufficient statistics, scores,
  information matrices and deviance. Row-level values remain server-side.
- Add a persistent, authenticated runtime channel with bounded binary frames.
  Upgrade client, server and all peer runtimes together; runtime API is 2.0.0.
- Add analytic expected-information computation for canonical two-party GLMs
  and joint beta/dispersion updates for negative-binomial regression.
- Optimizers stop at convergence; fixed iteration schedule options no longer exist.
- This development snapshot has incomplete family and release-boundary
  validation. Consult the implementation report before deployment.

<!-- historical-release-notes -->

# dsVert 1.4.2.9001 (development; migration incomplete)

- Replace allocating Ring127 multiplication/conversion with bit-identical
  fixed-width arithmetic. Add independent big-integer and rounding-boundary tests.
- Use versioned binary IKNP ciphertext framing. Runtime API is now 1.3.0;
  upgrade all peer runtimes together. The decoder accepts existing ciphertext
  frames; the new encoder requires the new runtime on the receiving peer.
- Accelerate the unchanged KOS field check with feature-detected PCLMULQDQ and
  a portable fallback; remove per-hash allocations without changing transcripts.
- Central model guards now use dsBase's `nfilter.glm=0.33`, `nfilter.tab=3`,
  and `nfilter.subset=3` defaults and their `default.nfilter.*` fallbacks.
  Remove diagnostic/high-dimensional and reserved-binary-column bypasses from
  these guards. Joint authenticated model-plan integration remains pending.
- Add an internal final-result schema, primitive benchmark/profile runners and
  reference tests. These do not implement a public final-only model fit.
- Pin release builds to Go 1.26.4 and update package/runtime version agreement.

Migration status: the intended major release will delete DP policies, ledgers,
capsules, grids, bounds, samplers and epsilon/delta APIs. Those removals and the
replacement exact fitting protocol are **not implemented in this development
version**. Existing route quarantine remains necessary. See the benchmark README
for measured scope; no full-family MPC speed or parity claim is made.

# dsVert 1.4.2

* Coordinate the client cross-owner correlation/PCA release using the existing
  signed Gaussian Synopsis; document fixed public anchor registration, full-set
  complete cases and unchanged two-authority privacy/provenance contracts.
* Correct descriptive promotion metadata for NB, LASSO, multinomial and ordinal
  grids. Their authenticated release routes and fail-closed descriptor stubs
  are unchanged; no new protocol, endpoint or sampler is introduced.
* Repair the Gaussian alignment materializer test fixture with isolated peer
  identities/pins and current provenance expectations. Retain the negative
  immutable-value-seal check and all production integrity checks.
* Keep native runtime bytes, capability objects (including provenance version
  1.4.1), signed artifact coordinates and sticky identity domains unchanged.
* Document the client correction for the cross-owner Gaussian Synopsis path
  affected in 1.4.1: its dedicated computation session must authenticate through
  the existing PREPARE endpoint before exact-MPC binding. The defect was a client
  lifecycle omission; server pin, signature and provenance guards are unchanged.
  The client also restores the signed dependency closure while reconstructing
  current Gaussian Synopsis certificates; the existing server epoch checks and
  signed certificate contents remain unchanged.

* Targeted server verification passes 6,382 assertions in 11 files. See the
  [client validation record](https://github.com/isglobal-brge/dsVertClient/blob/main/inst/validation/v1.4.2/RESULTS.md)
  for current separate-process federation outcomes and timings. No protocol
  checks are relaxed to obtain connector evidence.

# dsVert 1.4.1

* Address isglobal-brge/dsVert#25 for Count, Frequency and Synopsis with durable
  authenticated authorization epochs, complete signed PSI dependency vectors,
  provenance-only artifact commitments, and private full-value integrity seals.
* Each explicit authorization, including unchanged bytes, allocates a fresh
  epoch; retries reuse it. Registered sources remain frozen across in-place
  changes and restarts. Samplers, backend choice and calibration are unchanged.
* **Migration:** legacy generic aligned imports must be authorized once with
  `dsVert::dsvertAuthorizeSource(aligned, getOption("dsvert.dp.datasets")$aligned,
  event_id="migration-1.4.1", kind="dataset", patient_column="id")` in the
  custodian session. Before migration all such imports fail closed independently
  of intersection changes. See PROVENANCE_EPOCHS.md for fallback PSI inputs.
* Require dsVertClient 1.4.1 and reject incompatible protocol capabilities before
  private source materialization. Analyst arguments remain unchanged. Retain
  the documented PSI, publication-schedule, storage and integrity-failure limits.

# dsVert 1.4.0

* Activate the exact discrete-Laplace fallback for both independent noise
  peers. Arbitrary-precision draws are reduced modulo Ring128 before the
  existing signed decoding and fixed public clamp. The v4 plan, sampler,
  backend and stream domains distinguish new releases from v3 artifacts.
* Accept zero mechanism delta for this fallback with
  `guarantee = "pure-dp-under-ideal-bits"` and
  `randomness = "keyed-stream-computational"`. Enforce the public admitted
  epsilon, sensitivity, dimension and ring ranges before sampling. Gaussian
  and legacy finite samplers retain their declared positive delta.
* Replace the exact fallback's deterministic no-wrap assertion with certified
  positive utility bounds. Individual-draw representability and full noisy-sum
  wrap bounds remain distinct from mechanism delta.
* Add production-route, modular-reduction, certificate, admission and replay
  tests alongside exact-core known-answer vectors. The statistical battery
  exercises the production sampler and retains an explicit ideal mode.
* Add complete recomputation records for future synthetic grid evaluations.
  Existing v1.3.0 validation records remain unchanged.

# dsVert 1.3.0

* Provide cross-owner finite signed-grid DP release paths for Gaussian linear
  (`gaussian`), logistic (`binomial`) and Poisson GLMs, and the ten extension
  families: `nb`, `lasso`, `multinomial`, `ordinal`, `lmm`, `binomial_glmm`,
  `poisson_glmm`, `binomial_gee`, `poisson_gee` and `cox`. The GEE fixed-rho
  lane uses signed analyst-specified working correlation; Cox retains its
  admitted Breslow scope.

* Combine two-authority joint DP noise with a deterministic discrete-Laplace
  fallback when the certified discrete-Gaussian support does not admit the
  public plan. Signed bounds, integer arithmetic and privacy parameters bind
  the complete release workload.

* Preserve sticky byte-identical replay and restart/resume replay identity
  through authenticated durable release state and family-bound transport.

* Include oracle-bitwise validation against the independent Go oracle, with
  cold replay, interruption/recovery and tamper checks for the signed release
  paths.


* Correct the same-owner NB2 grid loss and re-derive its signed row caps and
  sensitivity. The new spec/artifact semantics are v2; defective v1 is sealed
  and rejected. Custodians must sign a new v2 workload, with a new sticky
  identity and privacy accounting. See `inst/docs/negative_binomial_grid_v2.md`.

# dsVert 1.2.0

### Security hardening

* Promoted the seven-endpoint stateless sticky Frequency server lifecycle:
  signed source Claim, K-wide signed Compile receipts, two server-selected
  execution-authority authorizations, fixed-window encrypted Source/Finalize,
  signed Replay and authenticated idempotent Cleanup. The K-2 witnesses retain
  no authorization, typed-transfer, execution or resource state. The route
  uses the existing fixed-domain Frequency v1 wire contracts and semantic v2
  artifact, has no generic typed read endpoint, and creates no local release
  database or lifetime ledger.

* Promoted only the public-data-free Frequency backend selector in the new
  bilateral runtime API 1.2 manifest as
  `joint_dp_frequency_backend_selection_v1`. The advertised command
  `joint-dp-frequency-backend-select-v1` chooses between two certified public
  planner results without consulting source material, private randomness or
  runtime failure. The packaged MPC runtime is 1.2.0; API 1.1 peers
  fail closed instead of silently accepting the enlarged exact manifest. All
  four packaged runtimes and `SHA256SUMS` were rebuilt reproducibly with the
  Makefile-enforced Go 1.25.7 toolchain. That selector was the data-free
  prerequisite for the Frequency lifecycle now promoted above.

* Persistent peer identity is now unambiguously runtime-owned: production
  rejects a literal `dsvert.identity_seed` supplied by an image or service
  profile, while tests may still inject deterministic entropy internally.
  `configure`, installation and `.onLoad()` remain state-free. The first
  protected service boundary creates `identity.seed` from the OS CSPRNG, using
  `DSVERT_STATE_DIR` when configured and otherwise `ROCK_HOME/.dsvert` before
  the container `HOME` fallback.

* `dsvertTransportProbeDS()` retains its exact three-argument v1 request
  acknowledgement and adds an optional, stateless response-padding probe. The
  extension returns only bounded public `R` padding and its digest, has an
  independent 8 MiB server hard cap, and never opens protected data, MPC state
  or a privacy ledger. Capsule-source scalar bundle/envelope limits remain
  768 KiB/1 MiB for byte-identical compatibility, while attested outer source
  and recipient windows are separately bounded at 8 MiB; every inner envelope
  and acknowledgement retains its existing signature and hash. The existing
  `byte-window-v1` negotiation now continues to enforce exactly 768 KiB/1 MiB;
  only the new, fully attested `adaptive-window-v2` contract selects 8 MiB.
  Within one synchronously deployed DSV1 client/server generation, omitted
  adaptive framing arguments retain v1, so adaptive v1 and v2 peers can
  coexist. DSV1 itself is a deliberate lockstep wire change: client and server
  packages must be upgraded together, and a mixed package generation fails at
  the first framed, data-free manifest phase before protected data access. A
  safe staged rollout is server-first with release traffic paused: deploy,
  reconcile and attest every server, verify the data-free framing boundary,
  and only then deploy the paired client. The intermediate mixed state is
  deliberate fail-closed downtime, not backward compatibility.

* `dsvertSecurityProfileDS()` now reports deployment-surface readiness only
  when the connector-neutral, custodian-owned attestation matches the
  deterministic alias-free contract computed from the installed
  `DESCRIPTION`. Opal may persist the token in its dedicated server profile;
  Armadillo/Rock may provision the same token only in the server/container
  environment after native admin tooling verifies the effective inventory.
  Missing, malformed, conflicting or mismatched attestations make
  `formal_dp_claim_eligible` false. The response explicitly records that this
  is an administrative assertion which becomes stale after any later surface
  mutation; it is not presented as live connector introspection and is never
  generated automatically or supplied by the client. Schema v4 adds a
  typed route map: the compatibility field is scoped only to biomedical
  joint-DP profile/surface eligibility, runtime consortium readiness requires
  the client handshake, and formal GLM/Cox remain explicitly not ready.

* Exact-GC setup now derives its two accepted computation peers exclusively
  from the server's joint-DP policy, including for K=3--5 consortia. Its
  canonical session binding commits the complete pinset hash, designated pair,
  signed identities, ephemeral transport keys, capability and session; relay
  omission, injection, relabelling, key swaps and payload tampering fail closed.
  All authenticated full-peer, typed-blob, exact-GC and padded-PSI binds now
  require a persistent server-authoritative `dsvert.peer_name`. Public identity
  discovery and transport bootstrap remain available for provisioning, but a
  relay-supplied connection name is never trusted as the local role.

* Replaced the selectable `strict_dp` / `legacy_exact_mpc` profiles with one
  immutable `disclosure_safe` profile. No environment variable, R option or
  installed test-mode switch can enable retained exact/adaptive endpoints.
  The central deny gate remains in place while each public family is migrated
  to a purpose-bound DP/MPC contract.

* Removed the production DP enable switch and the legacy decay/partition
  selectors. The v9 server policy always uses fixed per-capsule epsilon/delta
  and adds the custodian-owned
  `dsvert.dp.lifetime_max_distinct_capsules` bound (default `1`). Exact-decimal
  policy validation requires `N * epsilon <= 8` and `N * delta < 1`. A local
  allocator commit consumes one durable unit before protected-source access or
  sampling, including when the later protocol is abandoned; it is never
  refunded. The fixed, detail-free
  `[dsvert_dp_lifetime_budget_exhausted:v1]` condition is an opaque terminal
  union: either global `N` is exhausted, or the requested capsule is already
  irrevocably bound to its claimed/published release instance and that exact
  instance cannot safely continue or replay. It therefore does not imply
  `remaining_distinct_capsules == 0`; separate tokens would expose state.
  This is a privacy-loss/publication-safety gate, not a request counter:
  byte-identical replay of the same
  capsule/release instance and all of its post-processing remain unlimited and
  do not reduce accuracy. The retired geometric per-query allocator and its
  bare SQLite ledger are no longer present; `dsvert.dp.ledger_path` remains
  only the namespace prefix for promoted stores. Joint-DP capsule status v5
  scopes the bound to
  `at_most_N_immutable_snapshot_workload_capsules_per_stable_privacy_accountant_namespace`.
  It binds both the requirement that at least one non-colluding designated peer
  `retains_and_uses_complete_authenticated_monotonic_history` and one stable,
  unique privacy accountant namespace across domain, cohort, policy, pinset and ledger
  reconfiguration for each protected privacy universe. Namespace continuity is
  currently a custodial deployment assumption, not package enforcement or
  automatic counter migration. Status explicitly declines protection against
  simultaneous rollback of both designated histories without an external
  linearizable CAS.

* Added a server-authoritative primitive workload scope for the reusable DP
  capsule. The compatibility default `all_schema` preserves every bounded
  univariate and same-owner pair. The recommended `catalog_v1` includes only
  custodian-declared primitives plus deduplicated describe, Gaussian, survival,
  and vertical-cross dependencies, eliminating implicit quadratic pair cost
  for large schemas. The manifest certifies the normalized scope, projected
  coordinates and sensitivity; it is bound into capsule identity, source
  context, authenticated cache and signed peer builds, and cannot be expanded
  by an analyst query. Scope mismatch fails before protected snapshot access.

* Froze the pre-release biomedical vector ABI at PREPARE v6;
  START/RESULT/RELEASE/ACK v5; STORE v6; claim row
  `dsvert-joint-dp-vector-instance-claim-v1`; authenticated claim-set state
  `dsvert-joint-dp-vector-instance-claim-state-v1`; and replay v4.
  Every public phase receipt
  is signed, and every signed receipt plus replay attests exactly
  `history_gate=TRUE`, `request_limit=FALSE`, and `operation_limit=TRUE`.
  STORE v6 makes both HMAC-authenticated per-capsule claim artifacts required
  durable invariants. There is no automatic
  migration or re-signing of earlier v4/v5 stores: rollout requires empty DP
  capsule state or a future audited offline migration, and legacy state fails
  closed. Earlier Opal deployments had `POLICY_READY=FALSE` and published no DP
  capsules; their local K-site state was ephemeral.
  Exact COMMIT/RELEASE replay and sticky replay within a live session are O(1).
  End-to-end cold reconstruction after restart instead returns through
  AllocationProof, which audits the complete O(N) allocator journal before
  returning the proof; it still burns no unit, draws no noise and reads no
  protected source.
  The same clean baseline fixes the control protocol at
  `dsvert-joint-dp-control-v3` and canonical capsule identity at
  `dsvert-joint-dp-capsule-identity-v3`; both bind the lifetime fields and
  biomedical workload v7. Their v2 artifacts are legacy and fail closed. They
  are neither migrated nor re-signed automatically, so rollout likewise
  requires empty DP capsule state or a future audited offline migration.

* Versioned the biomedical workload as v7 and replaced its obsolete
  `local_materializer_only_not_end_to_end` assertion with an exact registered
  release-lifecycle contract. Every declared coordinate is now bound to the
  materializer, encrypted two-recipient source, joint sampler, confidential
  finalizer and durable replay path; raw source intermediates remain
  non-releasable. Package integration is distinguished from live connector
  execution, which still requires the runtime preflight. The manifest cache
  and public authority are versioned so earlier releases remain immutable
  replay records while a v7 capsule must first reserve one authenticated
  lifetime unit. Manifest/plan/source phase-local responses retain
  `request_limit = FALSE` and their non-admission flags; the allocator commit is
  the single lifetime boundary.

* Joint-DP vector releases now bind both designated peers' sticky noise-root
  descriptors to independent, automatically generated public release domains.
  PREPARE persists a candidate but does not claim the capsule, so sibling
  candidates can coexist until the first valid START at a designated peer
  atomically and irrevocably claims one release instance before local staged
  source access or sampling. Source material may already have been staged by
  the preceding encrypted source phase, but no noised share or public output
  exists at this boundary. Split sibling claims cannot form the matching
  bilateral receipts required for finalization. Ordinary retries and restarts
  continue the claimed instance. If an
  authenticated publication survives but its vector state is irrecoverably
  missing, the server restores and replays that exact release or fails closed;
  it cannot rotate the domain and resample the published capsule. Domain
  rotation can select another candidate only before the first valid START
  claims the capsule.
  Missing/corrupt domain metadata is restored from authenticated release
  evidence when possible; contradictory or insufficient post-publication
  evidence fails before replacement. Every capsule has at most one public
  `release_instance` for its lifetime.

* Vector-release composition now uses authenticated state v2 with exact
  canonical-decimal `contract x release-count` totals and an outward-rounded
  numeric display. Existing v1 state is migrated atomically only after a full
  authenticated legacy audit; read-only recovery computes the exact total in
  memory. The reservation registry counts every allocator-commit burn, while
  the release ledger separately counts publications and rejects more than one
  public instance per capsule. A process-local cross-audit cache is reused only
  while every ledger and capsule row is unchanged, and is not an external
  monotonic rollback anchor. The authenticated history can deny a new capsule,
  but `request_limit` remains false and exact replay is free.

* Hard-deleted the provisional R Phase-1.9 schedule adapter and its
  `formal-glm-phase19-v1` private state/output store. The retained Phase-1.9
  component evidence is Go-only and remains internal and unregistered.

* Added an internal, unregistered Phase20a handoff from the protected formal
  GLM Phase19 worker to the existing one-draw and full-release backends. Each
  peer durably seals only its own Ring128 share with authenticated encryption,
  CAS/restart checks and bounded stale-temporary cleanup; no command, R export,
  DataSHIELD method or advertised capability was added. At this stage the
  source-bound hidden-validity release, registered R/DSI lifecycle and
  checkpoint-root rotation continuity still required completion; Phase21
  below closes only the first of those internal component gaps.

* Added internal, unregistered Phase21 runners for both the one-draw and
  independently sampled full backends. Neither accepts a caller-provided
  source share or local source binding: each derives them from the
  authenticated Phase20 slot immediately before exact-GC execution. The full
  path binds its exact pre-noise range gate and signed noised peer share to
  that same source. Both paths durably memoize a false hidden all-K predicate
  as a no-release and permit source cleanup only after validating the
  two-peer signed certified release. Binomial and Poisson tests cover K=2,
  K=3 and K=5, exact restart replay, a genuinely signed lower-layer source
  substitution, certificate tamper, authenticated cleanup and hidden-invalid
  terminal replay. No command, capability, R export or DataSHIELD method was
  added; formal GLM remains unavailable before DSI while the registered
  lifecycle, checkpoint-root rotation continuity and deployment
  scalability/timing evidence remain incomplete.

* The local capsule materializer now discards redundant finite-value,
  presence and bounds views after producing each column's moments and all
  declared histograms. Same-owner pairs and Gaussian designs retain only the
  per-unit bounded values and validity mask. Regression tests prove the full
  coordinates and commitments are byte-identical; the change reduces live
  heap pressure without changing the `all_schema` quadratic pair workload.

* Gaussian sufficient-statistic assembly now preallocates its canonical
  lower-triangular coordinate vector instead of repeatedly appending to it.
  The serialized coordinates remain byte-identical, while cumulative copying
  falls from quartic to linear in the number of emitted coordinates; the
  underlying Gram computation remains quadratic in predictor count.

* Capsule-source transport now supports an authenticated, byte-bounded
  consecutive window through the existing ticket, chunk and acceptance
  methods. The outer chunk and acknowledgement framing is not independently
  signed; every inner ticket/summary wrapper, ciphertext envelope and
  acknowledgement retains its existing signature and complete binding. The
  scalar ticket, bundle, ciphertext envelopes and acknowledgements remain
  byte-identical. Both designated recipients and every declared source owner
  attest the versioned capability before a window is used; unsupported peers
  retain the scalar path. The per-message byte/window caps provide
  backpressure only and are not request or history quotas.

* Capsule-source durable inbound accounting now reserves receipt storage for
  every declared source-by-chunk pair, rather than a source-independent
  estimate. Recipient tickets also reserve their authenticated key row before
  insertion; replay is idempotent, historical v3 rows migrate under lock, and
  compaction releases the reservation. K=2 through K=5 and large synthetic
  source sets exercise exact byte-bound admission, restart reconciliation and
  release; this is storage backpressure, not a limit on queries, sessions or
  release history.

* Cross-owner fixed-domain categorical tables now stay private through one
  capacity-padded Ring128 exact-GC multiplication and enter only the sticky
  joint-DP capsule vector. A cross-signed two-peer allocation is verified
  before source keys, raw source materialization, or private categorical
  input binding; no exact cell, marginal, alignment hash, or share is returned
  to the analyst relay. The allocator commit is the durable lifetime
  reservation and is never refunded; it is operation accounting, not a request
  quota.

* A valid surviving DP noise-root receipt no longer blocks startup when the
  root, recovery envelope and epoch journal were lost before any release
  ledger or rollback anchor existed. dsVert preserves that receipt as an
  unreleased first epoch and performs one identity-authenticated, restart-safe
  rotation automatically. Malformed receipts, surviving ledger/anchor state,
  authenticated-history contradictions and rollback still fail closed.

* Completed automatic recovery from simultaneous loss of both reciprocal
  cryptographic roots. Identity-HMAC local/joint ledgers and capsule stores are
  locked, preserved byte-for-byte in an owner-only retired-state archive, and
  removed from the active paths before a replacement identity and independent
  DP root are minted. The fresh ledger no longer fails on the old `secret_id`;
  peer rotation still requires out-of-band verification and produces the typed
  `peer_not_recognized` instructions, with no autoaccept or rotation quota.
  Surviving external anchors are not modified, and the retired archive is
  explicitly labelled unauthenticated after total reciprocal-root loss.

* Replaced exact-GC's cumulative `inbound.bin` / `outbound.bin` transcripts
  with v3 immutable, hash-addressed ciphertext segments and durable absolute
  byte bases. Consumed inbound and acknowledged outbound prefixes are reclaimed
  without renaming a file open in the other process. Exact retries remain
  byte-identical, conflicting overlaps and offset rollback fail closed, and the
  byte ceiling now applies backpressure until an ACK releases capacity instead
  of acting as a cumulative-operation limit or request quota. Cursor reads and
  segment hashing are bound to coherent open-file snapshots, closing rename /
  immediate-reclamation races under high-throughput Ring512+ transcripts.

* Multipart legacy compatibility blobs now keep purpose-bound chunks and their
  hashes in an environment with an incremental byte/count accumulator. Exact
  retries are O(1), a generic/PSI purpose switch fails closed, and finalization
  performs one ordered assembly instead of rescanning and rehashing every prior
  frame after each append. The path remains legacy and O(payload); active typed
  transport continues to use private disk spooling and signed receipts.

* Corrected approximate-Gaussian privacy accounting: the implementation now
  reserves `(1 + exp(epsilon)) * d * 2^-40` delta for transferring the ideal
  Gaussian guarantee across the published vector total-variation bound. The
  mechanism and selector contracts are versioned to v3 so releases produced
  under the former, insufficient reserve cannot be mistaken for corrected
  certificates.
* Hard-deleted the provisional seven-phase generic scalar DSI frontdoor after
  the manifest-bound vector allocation and release routes replaced it. The
  shared canonical receipt codec and allocation phases remain internal solely
  for those product-bound routes.
* Replaced the relay-visible unkeyed result-payload hash with a v2,
  domain-separated HMAC-SHA256 commitment under the persistent private ledger
  key. This removes the offline dictionary oracle for low-entropy result
  domains; legacy v1 result receipts are rejected, and result/delivery
  capability remains disabled pending E2E provenance and delivery tests.
* Versioned DP contingency aggregation as
  `consistent_cell_else_exclude_v1`: duplicate valid cells count once,
  conflicting valid cells contribute zero without a data-dependent error, and
  missing/out-of-domain rows do not create conflicts. The public rule is bound
  into policy and query hashes and returned without an exclusion count.
* Replaced the experimental R inverse-CDF DP sampler with Google Differential
  Privacy Go v4.1.0's `noise.Laplace().AddNoiseInt64` secure granular sampler.
  The server has no production fallback, enforces exact integer/granularity
  bounds before sampling, clips without wrap, and reports upstream marginal
  and union-bound simultaneous confidence radii.
* Raw-share release is bound to the aggregating producer by a content-digest
  provenance stamp; a per-observation share can no longer be laundered into the
  allowlisted release slot (`k2GetStoredShareDS` / `k2StoreSumShareDS`).
* Every transport-sealed share is pinned to an identity-verified peer, and the
  stored peer set contains only Ed25519 + trusted-list verified keys.
* Chi-square DCF comparison keys are generated on the non-computing
  coordinator; a data-owning server can never act as the comparison dealer.
* Cox discrete-time and event-time risk sets below the disclosure floor are
  grouped so no released time bin isolates a single subject.
* Single-observation isolation floor on the share-sum slicing primitives.
* Disclosure controls (small-cell suppression, exact extrema, histogram /
  contingency floors) are server-authoritative and fail closed by default.
* Pinned peers are mandatory and logical-name-bound. The former disable and
  unnamed-pin compatibility selectors are ignored; no option or environment
  variable can reopen a key-only transport handshake.
* Added `k2SeedSingleClusterDS`, seeding a constant cluster so the LMM Gram
  driver serves the gaussian GLM one-shot fast path.
* Retired and removed the obsolete remote primitives
  `dsvertClusterBinomialMomentsDS`, `dsvertLMMExactClusterR2DS`,
  `dsvertLMMXCovarianceWithinDS`, and `dsvertLMMGLSAggregatesDS`; active
  share-domain or stored-session replacements avoid granular/adaptive
  cluster-statistic oracles and client-supplied row membership.

### Beaver preprocessing

* Added `dsvertBeaverPolicyDS()` so DataSHIELD administrators can inspect the
  server-side Beaver preprocessing policy.
* Added relayable semi-honest IKNP OT-extension commands as the strengthened
  Beaver preprocessing backend, with rebuilt `dsvert-mpc` binaries for all
  packaged platforms.
* Domain-separated IKNP extension seeds so client-side orchestrators can reuse
  a base-OT transcript safely across multiple multiplication batches without
  reusing PRG pads.
* Dealer preprocessing has been removed: a participating-party dealer can
  reconstruct peer operands, so IKNP OT-extension is now the sole, dealer-free
  backend. The historical direct-OT helpers are also out of the registered
  `AggregateMethods` surface.

### Cleanup

* Removed archived `inst/k2-mpc-tool` research sources and generated package
  tarballs from version control. The maintained Go runtime is
  `inst/dsvert-mpc`; shipped binaries remain under `inst/bin/`.
* Documented the production DataSHIELD surface as the `AggregateMethods` /
  `AssignMethods` list in `DESCRIPTION`. Disclosive or suboptimal historical
  helpers are removed from the invocable server surface.
* Strengthened the product-surface disclosure test so debug reveal helpers,
  patient-level ordinal/NB legacy helpers, plaintext weight helpers, and Cox
  rank primitives remain out of `AggregateMethods`, out of `NAMESPACE`
  exports, and absent from the package namespace.
* Removed archived server code for debug share reveal, Cox rank/Newton/Path-B,
  plaintext DCF weights, disclosive NB eta transport, and ordinal
  patient-level reconstruction.

## dsVert 1.1.0

Server-side primitives for the v2.0 federated method stack. Companion
release to dsVertClient 1.1.0.

### New aggregate methods

* **Cox K=2** discrete-time non-disclosive primitives — `dsvertCoxDiscreteShareMaskDS`,
  `dsvertCoxDiscreteReceiveSharesDS`, and assign-time
  `dsvertCoxDiscreteExpandXDS` for the Allison 1982 / Andreux 2020
  pooled-logistic equivalence with K=2-safe share-mask gating
  (Aliasgari-Blanton 2013 NDSS).
* **NB regression** — full profile-MLE digamma chain
  (`dsvertNBProfileSumsDS`, `dsvertNBMomentSumsDS`,
  `dsvertNBEtaShareDS`, `dsvertNBEtaTotalReceiveDS`,
  `dsvertNBSumShareDS`, `dsvertNBPsiAggregateDS`) supporting iid-mu,
  Method-of-Moments, and non-disclosive full-regression theta estimators with
  the Ring127 NR-LOG
  share-domain primitive (Goldschmidt 1964 + Pugh 2004).
* **Multinomial joint Newton** — `dsvertPrepareMultinomGradDS`,
  `dsvertSoftmaxDenominatorDS`, `dsvertOneHotDS`,
  `dsvertComputeResidualShareDS` for the K-1 stacked Bohning-bounded
  Newton path (paper §V.A row).
* **Ordinal joint PO Newton** — `dsvertOrdinalShareClassMasksDS`,
  `dsvertOrdinalReceiveClassMaskDS`, and `dsvertOrdinalExtractXColumnDS`
  for strict class-mask/share-domain orchestration without the historical
  patient-level reconstruction path.
* **LMM (random intercept + slopes)** —
  `dsvertCluster{Sizes,Residuals}DS`, `dsvertExpandClusterWeightsDS`,
  `dsvertClusterZtZDS`, `dsvertLMMPeerFittedShareDS`,
  `dsvertLMMCoordResidualShareDS`, `dsvertLMMPeerResidualFinaliseDS`,
  `dsvertLMM{Broadcast,Receive}ClusterIDsDS`,
  `dsvertLMM{Per,Global}SumDS`, `dsvertLMMGLSTransformDS`,
  `dsvertLMMLocalGramDS`, `dsvertLMMReceiveGramSharesDS`,
  `dsvertLMM{R1,R2}DS` for the Laird-Ware GLS closed form with
  Pinheiro-Bates §2.4.2 within-between ANOVA variance components.
* **LMM K=3** — `dsvertLMMVarianceComponentsDS` +
  `dsvertLMMXCovarianceWithinStoredDS` for the K=3 sigma^2 / sigma_b^2
  recovery with Var_within(X β) correction.
* **Beaver vecmul Ring63 / Ring127 stack** —
  `k2BeaverVecmul{GenTriples,ConsumeTriple,R1,R2}DS`,
  `k2Beaver{ShareVector,ReceiveVector,ExtractColumn,SumShare}DS`,
  `k2Ring127{AffineCombine,LocalScale}DS`. Underpins the joint Newton,
  Cox Path B, LMM Gram, and chi-square primitives.
* **Histogram + descriptive aggregates** — `dsvertHistogramDS`,
  `dsvertLocalMomentsDS`, `dsvertContingencyDS` for the v2 descriptive /
  contingency table API.
* **PSI / IPW / chi-sq** — `psi*DS` family extended;
  `dsvertOneHotDS`, `dsvertImputeColumnDS`, `dsvertPearsonR2ColDS`,
  `k2CrossOneHotCountsDS` for two-way contingency Beaver dot products.

### Changes

* Cox now defaults to `ring = 127L` (5/5 STRICT on Pima synthetic at
  ~2× speedup vs Ring63).
* `glmStandardizeDS` gains a `mode = "x_only" | "full"` switch.
* `glmRing63ReorderXFullDS` reorders the fusion party's X to the
  canonical `(coord | fusion | extras)` ordering.
* `mpcStoreTransportKeysDS` and `psiStoreTransportKeysDS` gain
  base64url JSON variants for chunked-blob relay through DataSHIELD.

### Documentation / quality

* Rd warnings cleared: bracket-link traps, loose LaTeX-macro escapes,
  `Lost braces`, `Missing link` cross-refs all eliminated.
* Auto-generated @param entries replaced with descriptive prose
  for 102+ previously-undocumented arguments.
* Non-ASCII characters in R sources replaced with ASCII equivalents
  (R CMD check `code files for non-ASCII characters` clean).
* LICENSE switched to DCF stub; full MIT text retained in `LICENSE.md`.
* `.Rbuildignore` excludes Go-source dirs and vignette caches; the
  per-platform compiled binaries under `inst/bin/{darwin,linux,windows}-*`
  ship intentionally.

### Testing

* 88 server-side `testthat` checks (K-arity guards, contingency,
  histogram, LMM K=2 enforce). All PASS.
* Go tests (`dsvert-mpc`) — full suite passes in ~2 s.

## dsVert 1.0.0

Initial public release: K=2 GLM (Gaussian / Binomial / Poisson),
correlation, and PCA via Ring63 Beaver MPC + DCF wide-spline link
functions, with ECDH-PSI record alignment.

# Nonlinear speed, step E

These measurements use the installed packages, real native workers and DSLite,
with BLAS and Go restricted to one thread and the benchmark process tree pinned
to one logical CPU. Other jobs shared the host. Wall time includes contention;
sampled process-tree CPU is only a lower bound and is not substituted for wall
time. Native-boundary timings include the R wrapper, not just Go execution.
Traffic counts serialized expressions and fetched replies at the DSI boundary;
calls count aggregate/assignment requests. This includes both relay legs, but
is not an HTTP packet capture. Process wall time includes login and cleanup.

## Profile observations

The merged baseline was sampled at pass boundaries. These are incomplete fits,
not prices or controlled speedup comparisons. Nonlinear samples use uncentred
designs: NB and ordinal have n=300, p=3; cloglog has n=300, p=2 and three periods.
The IPW sample covers the propensity stage. Logistic has n=300, p=5 and reached
the 840-second external deadline. Proposal, relay and native intervals overlap.

| Sample | Process seconds | Native boundary | Relay | Series proposals | Verification | Factor evaluation | R parsing/string self time |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| NB | 273.0 | 135.9 | 245.8 | 5.32 | 0.162 | 0.775 | 44.27% |
| Ordinal | 436.1 | 292.5 | 400.4 | 1.84 | 0.008 | 0.020 | 45.11% |
| Cloglog | 525.3 | 261.7 | 491.5 | 6.44 | 0.033 | 0.118 | 48.29% |
| IPW propensity | 289.6 | 130.3 | 202.5 | 1.15 | 0.010 | 0.001 | 44.51% |
| Logistic | 840.0 (capped) | 343.0 | 811.2 | 78.76 | 7.130 | 48.738 | 28.04% |

The last column sums `parse`, `paste0`, `regexpr` and `substring` in Rprof's
self-time sample. Relay includes those operations and the native boundary.
Repeated large-logistic admission alone relayed 2.557 GB in 2,997 calls in one
continuation; continuing a benchmark is not free.
The existing single-literal row envelope now also carries the corresponding
moment-chain operations. Three warmed, interleaved rounds of 15 frames used
786 KiB payloads. Median parser CPU fell from 6.035 to 5.283 seconds; median
elapsed time was 14.179 versus 12.291 seconds under shared-host contention.
Payloads, routing and native checks are unchanged. This parser measurement is
not a full-fit speedup.

## Changes and invariants

* The shifted local Clenshaw path keeps MPFR normalization, encloses conversion
  and recurrence error, and falls back to MPFR when the existing allowance is
  insufficient. A 60,000-evaluation, degree-160 microbenchmark fell from 1.724
  to 0.856 seconds. Maximum difference was 2.22e-16, within the sum of the
  existing bounds (4.08e-15). This is a kernel measurement, not a fit speedup.
* Identical three-owner series proposals and independent owner verification
  are reused only for identical kind, rectangle and tolerance.
* Cloglog slope scores are summed across periods while protected. Complete-
  cohort constants use existing guarded local totals; private cohorts retain
  every owner's eligibility factor.
* Released moments propose logistic/IPW and NB starts. Certified scaled-score
  contraction can accept an early BFGS step. Neither change authorizes a result
  without the final coefficient, SE and statistic checks.
  Logistic and NB share a Gaussian working-information proposal from these
  moments. NB keeps its objective search for the joint beta/dispersion problem;
  the quadrature metric makes no distributional assumption in the fitted model.
* First-pass quantization is chosen against the existing component-error
  budgets. Precise propensity coefficients retain their tighter goal while
  information and deviance proposals use their own reported-error goals.
  Affine and weighted logistic fits use these same first-pass proposals;
  their actual moment, weight and component errors still enter the certificate.
  A failed certificate still refines precision or continues optimization.
* Information output batches bound retained encrypted accumulators. The client
  restores the complete original total sequence and its component bounds before
  inference. No constituent of a summed total is released by splitting batches.
  NB separates information and mean families in batches of at most 24 totals.
  With an intercept, its linear/scalar blocks already occur in the two matrix
  triangles; one verified value and error are reused for each identical entry.
  At p=5 this computes 43 unique totals in two batches and restores all 57 entries.
* NB first tries 50-bit accumulation and a 1e-12 series tolerance, then restores
  its former 56-bit/1e-14 refinement sequence if any final certificate fails.
  The former number of full-precision attempts is retained. The null fit keeps
  its former precision. A tighter score stopping proposal avoids buying a matrix
  before the theta-SE residual is small enough.
* NB dispersion drift intersects the joint root ball with its already certified
  beta and log(theta) component radii. For derivative bounds `B,D`, drift is at
  most `min(r*sqrt(B^2+D^2), B*r_beta+D*r_theta)`. The denominator's relative
  change uses `r_theta`. This strengthens the enclosure without changing its
  1e-8 acceptance threshold; `test-nb-score.R` checks the component bounds.
  For `N=theta^2 I_theta`, write its log-theta derivative as `D'-Y'+T`, where
  `D'` and `Y'` both lie in `[0,(8/27)*sum(w*y)]` and
  `|T|<=theta*sum(w*p)`, `p=mu/(theta+mu)`. Their opposite signs give a maximum
  bound instead of their sum. The already verified mean-link total bounds
  `sum(w*p)` throughout the component ball by multiplying it by
  `exp(B*r_beta+r_theta)`, capped by the admitted mass. Also
  `|dN/deta_i| <= (8/27)*w_i*max(y_i,theta)`, so its beta-gradient norm is at
  most `(8/27)*sqrt((sum(w*y^2)+theta_upper^2*sum(w))*sum(w*||x||^2))`.
  Admitted raw-square enclosures supply both sums; missing full moments retain
  the old worst-row fallback. No additional statistic is released. Weighted
  joint-ball perturbations and perturbed admitted squares check these bounds.
* The existing constant-link NB null fit also accepts affine moments. Their
  mass, first-moment and cross-product enclosures propagate through every
  reused total. Only the server's existing constant-factor/full-cohort gate
  authorizes this path; weighted, offset and private-cohort cases keep their
  existing protected producer. Tests perturb all moment components together.

No protocol, coalition case, disclosure threshold or final acceptance bound was
changed. Existing certificate scope remains explicit: local floating-point and
transcendental arithmetic is not covered by a complete end-to-end proof.

## Cloglog Fisher certificate

Let `u=exp(eta)` and let the Fisher row weight be `f=u^2/expm1(u)`.
The observed/Fisher weight ratio is `expm1(u)/u >= 1` for a non-event,
and `1-1/u+1/expm1(u) >= 1/2` for an event. For the latter inequality,
`a(u)=(u-2)exp(u)+u+2` has `a(0)=a'(0)=0` and `a''(u)=u exp(u)>=0`.
Thus the score Jacobian is at least half the Fisher matrix in Loewner order,
including positive weights and private eligibility factors.

The logarithmic derivative of `f` is `2-u/(1-exp(-u))`. The inequalities
`1 <= u/(1-exp(-u)) <= 1+u` bound its absolute value by `max(1,u)`.
If the public predictor bands give `u<=U` at the candidate and a coefficient
ball of radius `r` moves each predictor by at most `Lr`, set
`K(r)=Lr*max(1,U*exp(Lr))`. Throughout that whole ball, Fisher information is
between `exp(-K(r))*F` and `exp(K(r))*F` in Loewner order.

Let `lambda` be the positive lower eigenvalue bound after charging information
and inverse errors, and let `g` bound the score norm including all charged
errors. The radius `r=4g/lambda` contains a root when `K(r)<=log(2)`: the
observed Jacobian stays above `lambda/4` throughout the ball. Same-point inverse
error and the relative Fisher bounds propagate through the existing coordinate
transform to covariance and SE bounds. Exact exponential score errors are
bounded using `U` and guarded person-period mass, without releasing constituent
score totals. Positive arithmetic receives outward allowances; the existing
local floating-point scope limitation above still applies.

After that ball establishes existence, its uniform observed-curvature lower
bound also sharpens the root distance: with `a` the centre observed lower bound
and `K` the original ball's Fisher exponent, integration along the segment to
the root gives `r_new <= g*exp(K)/a`. The client recomputes Fisher drift on this
smaller established ball. The existing refusal and observed-information fallback
remain when its existence check fails. On a traced uncentred n=100, p=3 native point this changes the reported
SE bound from 1.010e-8 to 5.113e-9, without changing the 1e-8 threshold.
That replay of public certificate inputs is a diagnostic, not a fresh fit price.

The three-owner fit first requests only Fisher information. If this certificate
or its reported-unit bounds fail, it requests the existing observed-information
certificate. Final acceptance remains at 1e-8. A first accurate score can propose
its quantization from the optimizer metric and reported-unit sensitivity; actual
factor errors are always charged, and subsequent scores restore full precision
after a failed certificate. Client `test-survival-score.R` checks the inequalities
at 256-bit precision, perturbed roots, transformed covariance and SE bounds,
the fallback, and a complete one-information-pass fit.

## Reproduction and accounting

For three-owner logistic scores, a uniform row-link error is shared by all
score coordinates. With admitted `G=X'WX`, computed inverse `A`, and
`|delta_i|<=e`, Cauchy--Schwarz gives
`||A X'W delta||_2 <= e sqrt(sum(w)) sqrt(||A G A'||_2)`.
The client reconstructs `G` with its raw-moment enclosure, propagates that
entrywise through `A`, and bounds the symmetric matrix's spectral norm by its
maximum absolute row sum. Quantization, XY and inverse errors remain separate.
After the existing radius-`2d` ball establishes a contraction `K<=1/2`, the
fixed-point remainder bounds the root distance by `d/(1-K)` on that same ball.
Missing moment enclosures retain the former score box. Uncertain IPW weights
retain the former weighted certificate. Tests include shared row errors,
perturbed admitted moments and known roots; no acceptance threshold changes.

Full affine moments also bound information perturbations directly:
`||X' W diag(delta) X||_2 <= max(abs(delta)) * ||G||_2`. The client bounds
`||G||_2` by the maximum row sum of `abs(G_reconstructed)+E_raw`, with outward
arithmetic allowances. Incomplete score-base matrices retain their previous
fallback. On the admitted n=10,000, p=20 fixture this changes the design bound
from 210,000 to 29,441.6, a factor 7.13; component quantization and weight errors
are still charged separately. This permits a cheaper series proposal and a
tighter final enclosure, with the original 1e-8 acceptance threshold.

The first IPW weight term has no exponential. Its public identity factors are
omitted from the three-owner moment layout; the ordinary moment planner then
shares its chains and guarded local totals. This is decided solely by estimand
and stabilization, never by inspecting rows. Every private-cohort product still
traverses every owner and includes that owner's eligibility. ATE, stabilized
ATE, ATT and ATC, including private masks, are checked against weighted moments.
On the n=300, p=5 uncentred IPW fixture, the verified weighted-moment stage's
native envelope relay legs fell from 2,095,135,392 to 1,591,532,572 bytes
(24.0%). The largest normalized scatter difference was 2.84e-14; mass,
centres and scatter differences were within the sum of their enclosures.
These are moment-stage measurements, not a completed IPW fit price.

In dsVertClient, `tests/nonlinear-speed.R FAMILY N OUT P OWNERS` measures a fit;
the optional last argument is `uncentred` or `private`.
`tests/nonlinear-profile.R` adds inclusive boundary timings and Rprof summaries.
The n=300, p=5 fixtures use three ordinal categories and two survival periods.
`tests/catalogue-row3-continue.R` retains the established large-logistic fixture.
The nonlinear runner constructs R references after the protected fit. The large
logistic runner constructs its independent reference first but forbids its
coefficients as an optimizer start. Ordinal references use an analytic pooled
score and Hessian, including weights and offsets.

Every invocation has an external deadline below 15 minutes. Continuations cache
only completed, verified public totals, bound to data, build and exact requests;
they repeat admission. An interrupted native check is not bypassed: fresh service
identities and matching are used. All failed, capped and repeated invocations
remain in the attempt ledger. A final invocation's elapsed time alone is not a
fit price. Traffic from interrupted runs can be a lower bound when the final
counter was not written.

For the large fixture, the default layout has eight logical information
batches. After six were verified, the bounded runner split the remaining
32-output batch into two complete 16-output requests; the last logical batch
has seven outputs. Each subrequest finishes all native checks and closes before
its public result is saved. Its cache signature binds the exact subset and the
parent output order as well as data, build, coefficients and approximation.
Assembly concatenates actual values and component errors, takes the maximum of
the uniform function-error bounds, and sums traffic and preparation costs, as
the production matrix assembly does. Thirteen focused assertions check this
benchmark-only assembly. No partial native check is resumed or skipped.
The resulting price uses nine native information requests for eight logical
batches, and includes every continuation's admission. It is not an uninterrupted
fit timing.

## Result tables

* [Complete fit prices](row3-e-prices.csv) sum every invocation in each listed
  chain, including repeated admission and matching. `target_met` applies only
  to the specified target-size fixtures; other checks have no timing target.
* [R comparisons and bounds](row3-e-comparisons.csv) retain each completed
  candidate's errors and reported inference bounds. Full covariance comparisons
  are additional checks; not every family exposes a full covariance bound.
* [All attempts](row3-e-attempts.csv) retains failed, capped and abandoned runs.
  `traffic_complete=false` identifies a partial traffic counter.
* [Inclusive profiles](row3-e-profiles.csv) separate native, relay, proposal,
  verification and factor boundaries, with sampled R parsing/string self time.
* [Verified pass costs](row3-e-pass-costs.csv) group the small target fixtures'
  unique completed passes by kind. Replayed passes retain their original cost
  once. Admission, matching, cleanup and repeated invocation costs are excluded
  from this breakdown and remain included in the complete fit prices.
* [Large information costs](row3-e-large-information.csv) count each complete
  logical matrix batch once. [Subrequest details](row3-e-large-subrequests.csv)
  are nested within those batch costs; adding both tables would double-count.
* [Validation](row3-e-validation.csv) records the package assertion totals.
  The client CSV was regenerated from the completed suite's saved results after
  its initial list-column CSV export failed; no assertion failed.
* [Fisher point audit](row3-e-fisher-radius-point-audit.csv) compares the new
  root-bound diagnostic with R at an already verified native point. It is not
  a fresh fit price.

Completed n=300, p=5 three-owner candidates are binomial 7.52 minutes (uncentred),
NB 9.54 minutes, cloglog 9.67 minutes and ordinal 8.77 minutes (uncentred).
The NB and cloglog timing fixtures are centred. The n=100, p=3 uncentred cloglog
check before the final root-bound sharpening took 28.68 minutes with its
fallback and precision refinement. These fixture-specific prices do not imply
a universal latency bound.

The final uncentred IPW-binomial n=300, p=5 fit passed its comparisons and
reported bounds in 31.66 minutes, missing the ten-minute target. Its complete
price includes all four invocations, including a 203.19-second bookkeeping
failure after completed native admission. The benchmark compared nested formula
environments; it now compares that formula's exact text while retaining exact
data, build and other request bindings. Nine checks cover both this equality and
changed-request refusals. The stored verified records were not rewritten.

IPW used six propensity scores and five outcome scores, one information pass
for each model, and no precision refinement. Its unique score passes alone cost
804.51 seconds, information 262.24 seconds and objectives 48.11 seconds. Repeated
admission and the failed invocation add to these costs; removing bookkeeping
overhead alone would not meet the target. The unchanged 3e-12 propensity
coefficient goal is in normalized coordinates; its final reported-coordinate
bound is 1.17e-11, below the required 1e-8.

The n=10,000, p=20 centred logistic fit passed with four scores, one information
pass and one objective. Its full charged price is 136.31 minutes, missing the
30-minute target and exceeding the supplied Step-D 86-minute measurement.
It includes the original matching, the 840.03-second interruption, fresh matching
with new identities (296.08 seconds), every repeated admission and cleanup.
The interrupted service state remains quarantined; only its three completed
public scores were reused after fresh admission. Traffic is at least
64,382,680,265 serialized DSI bytes and 64,255 calls, because the interrupted
invocation's last counter is a lower bound. Changing host conditions and builds
preclude a controlled attribution of the time difference.

Large-fit coefficient, SE, full covariance and relative deviance errors are
1.1974e-10, 1.9004e-13, 1.2334e-14 and 1.5942e-14. Their reported bounds are
6.5028e-10, 7.5904e-10, 6.7517e-9 and 5.0859e-10. No information-based precision
refinement was needed. Unique verified score, information and objective work
cost 637.121, 3493.265 and 106.369 seconds respectively, before repeated
admission and recovery. Thus core work also exceeds the target.

All 15 complete fit prices reconcile with every invocation listed in their
chains. Across the completed comparison rows, the largest checked R error is
1.1974e-10 and the largest reported inference bound is 8.2373e-9. The 70 recorded
native benchmark invocations, including failed and discarded candidates, total
32743.585 seconds. Recorded peak process-tree RSS is 1,871,273,984 bytes and
recorded scratch is 974,712,832 bytes; these are sampled peaks. Obsolete installed
copies and regenerable build caches were removed, completed logs were compressed
losslessly, and an unused duplicate binary was restored after benchmarking.
The 2 GB RSS and 800 MiB scratch guards were not raised. Earlier partial runs do
not earn complete fit prices.

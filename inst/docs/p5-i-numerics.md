# Step I numerical fixtures

These are unregistered test compilers, not general production model endpoints.
Entry retains the test dealer where indicated; piece A remains deferred. No
accepted production case changes. All comparisons retain raw R results as well
as any explicitly qualified refinement. A small observed R discrepancy is not
itself a numerical certificate.

## Unequal-group binomial PQL

`TestPQLGeneralFile` fits an intercept, a signed covariate and a random
intercept. The fixture has group sizes 48, 56, 64 and 72, with both covariate
signs represented equally within each group. Both fixed coefficients and the
random-intercept variance are fitted. The compiler handles different sizes;
it does not use H's balanced-variance formula. Arbitrary covariate designs,
additional fixed columns, general random structures and boundary variances
remain outside this fixture.

Each group has protected weighted moments W, X, Z, XZ and ZZ. The working
response is eta+(y-mu)/w, w=mu(1-mu). Woodbury gives the ML working-fit matrix
A, right side b and squared response c by subtracting
`tau/(1+tau*W)` times each group's outer product of `(W,X,Z)`.
Only the global sums of these quantities, their first two tau derivatives,
and the global log-determinant derivatives leave the engine. A 2 by 2 public
solve gives beta; residual scale is `(c-b'A^-1 b)/n`. The variance ratio solves
`n*SSE'/SSE + sum(W/(1+tau*W)) = 0`. Updated group modes remain protected.
The two initial overall response totals are chain releases; group response
counts use C1 and the explicit entry dealer, without group releases.

192-bit graph arithmetic carries outward error bounds through every
exponential, reciprocal, multiplication and truncation. Exact rational
intervals cover public solves, the ML root and the next working fit. For the
root enclosure, take four times the bounded score residual divided by the
positive lower Hessian. The compiled box has `0<tau<=1/9`, group W<=18,
`|beta|_1<=1/8` and group modes in [-3/4,3/4]. Coefficients and the entire root
ball must remain in this box. The scalar Hessian variation is charged using
`2^41*n^6` times the ball radius.

A conservative derivative justification: after eliminating fixed effects,
SSE is a quadratic form in the inverse covariance of residual contrasts.
Its generalized covariance eigenvalues are nonnegative and at most n/4.
Thus `|SSE^(j)|/SSE <= j!*(n/4)^j` for j<=3 on tau>=0. The third derivative
of log(SSE) is at most `14*(n/4)^3`; the log-determinant third derivative is
at most twice the sum of cubed group W. This is below the charged bound.
The same bound covers the second derivatives of the displayed working
moments. The contrast covariance is positive definite; within-stratum binary
variation supplies SSE>=3*n/4. The Gram lower eigenvalue is at least
`n/(6*(1+n/4))`, since each group's two signs have equal counts.

The mode box is invariant. For stratum response proportions in [1/3,2/3]
and |eta|<=7/8, the working mean is in [-1,1]. Its extrema reduce to endpoint
or stationary values; `TestPQLWorkingResponseBox` encloses those values using
certified exponential/logarithm series. The new mode has magnitude at most
`(2/3)*(1+1/8)=3/4`. The fitted-coefficient box is checked before every update.
The sum of squared predictor changes and the `1e-6` relative stopping
criterion are evaluated in the engine and enclosed; an unresolved decision
fails. The certificate covers the finite PQL sequence, not a GLMM likelihood.
As in glmmPQL, likelihood is undefined. SEs include nlme's ML adjustment
`n/(n-p)`.

The reference is MASS::glmmPQL with each nlme ML working fit independently
refined by a Woodbury profile-score root, starting from nlme's own variance
ratio. It uses pooled R data only in the reference. Raw glmmPQL comparisons
remain separate; the protected optimizer never uses R parameters or iterates.

## Crossed Gaussian random effects

`TestCrossedFitFile` uses a complete 4 by 3 crossing, 12 observations per
cell, and a centered signed covariate within every cell. Each cell has at
least five people at each covariate level. This compiler releases admitted
linear Gaussian group moments; nonlinear group releases are not introduced.
Small cells, incomplete/unbalanced crossings and nonlinear crossed effects
remain outside this fixture.

For orthogonal row/column effect spaces, let SA and SB be their sums of
squares, and SE the residual sum after removing the fixed columns. The REML
covariance eigenvalues are exactly `SA/(a-1)`, `SB/(b-1)` and
`SE/(n-a-b)`. Subtracting residual variance and dividing by the marginal
group size gives the two random-effect variances. Fixed-effect covariance
and every variance estimate are rational functions of exact chain totals.
The certificate charges exact binary64 conversion and square-root residuals,
and bounded log series for the REML likelihood including `log|X'X|`.
Only strictly positive interior variance components pass.

The R comparison refines lmer's own REML deviance with Richardson derivatives,
starting from lmer's estimate. Its raw discrepancies are retained separately.

## Signed random-slope binomial Laplace

`TestGLMMFitFile` also fits `y ~ 0+x+(0+x|g)` for x in {-1,1}, with x and y
at different owners. The exact transformation
`y*=(1+x*(2*y-1))/2` turns the likelihood into H's certified random-intercept
likelihood without changing its fitted fixed coefficient, random variance,
SEs or objective. The chain forms the signed product before dealer entry;
no transformed row is released. H's parameter box, inner Newton remainder,
192-bit arithmetic and whole-fit contraction certificate are reused.

The start remains the fixed public `(0,1/64)`. Dyadic damping accepts the
public Newton destination only inside H's existing box. This avoids an
unnecessary small-step cap for the slope fixture. R fits the original signed
response/design with glmer(nAGQ=1), followed by the same independently started
Richardson deviance refinement used in H. Arbitrary slope values, jointly
correlated random intercepts/slopes and Poisson slopes remain pending.

## Cox continuation accounting

The original 64-bit n=1,000/E=100 dealer fit converged, but its final whole-fit
certificate failed; it earns no price. The test compiler now adds two fractional
bits per doubling of the public moment-row bound beyond 64 (72 bits here).
Entry error is linear in that bound, and reciprocal-based score propagation
multiplies it by a second moment bound. This controls the resulting quadratic
roundoff term without opening another quantity. The actual conditioning and
the unchanged whole-fit certificate remain decisive. `TestCoxScalePrecision`
uses an exact, well-conditioned public information matrix: the old precision's
SE bound fails 1e-8, while the automatically selected precision passes.

The score-only BFGS initializer and fallback use the public risk-set count E
instead of the row count n. Only this initial search preconditioner changes;
coefficients still start at zero, the public step cap and reciprocal bands are
unchanged, and the final certificate still decides the result. No additional
count is opened. The public synthetic n=1,000/E=100 trace needs six score
passes with this scaling versus thirteen with the row-count scaling. Protected
trials retain their actual pass counts and must complete before being priced.

Within the existing {-1,0,1} covariate domain, an owner evaluates the certified
exp(-beta), 1 and exp(beta) factors once per pass and selects each local row's
factor. The encoded values are identical to the former per-row evaluations;
the same error budget is charged. At n=1,000/E=100, two completed 72-bit dealer
fits both take six score passes and pass coxph: CPU falls from 512.819 to
170.928 seconds (wall 529.383 to 176.830). This is a local CPU improvement,
not an extrapolation of real preprocessing cost. Public progress markers show
completed risk-set reciprocals and final moment computations.

The resident benchmark driver pauses all owner sessions at common exchange
boundaries. It saves only public segment metadata. Shares, masks, seeds,
session keys and preprocessing queues remain in their original live process;
nothing is checkpointed or replayed. A process loss requires restarting.
This differs from row3's replay of released public totals, while using its
accounting rule: sum active wall/CPU, take maximum RSS, and charge final
cumulative traffic once. Paused residence is recorded separately.

Each command has an 870-second active watchdog and a decimal 2 GB RSS limit.
The R harness defaults to a 1,200 MiB Go runtime soft memory limit as well.
The native pause target is 540 seconds. Pausing inside a refill permits a
published full-size edaBit batch to span commands without reducing it. Final
R comparison and whole-fit certification are mandatory before any price.
Partial/censored segments remain unpriced. These native prices still exclude
production admission, entry and DSI encoding; guard exclusions remain explicit.

The first 72-bit real-preprocessing run converged but stopped at the final log:
its 256 MiB compiler budget could not hold a required edaBit batch. It remains
unpriced. The compiler now reserves all public truncation-width pools at full
capacity plus the largest generation workspace, rounding its budget upward.
For this fixture the per-owner compiler budget is 512 MiB; the largest single
batch needs 349.18 MB with two owners or 407.37 MB with three. The external
2 GB process-tree limit still applies. `TestCoxEdaMemory` checks these public
requirements before a native trial; published batch sizes and checks are
unchanged.

The completed two-owner n=1,000/E=100 trial uses MASCOT, edaBits and the optional
tagged SoftSpoken backend, with 72 fractional bits in a 240-bit field. Six score
passes and one final information pass complete. The certificate passes with
coefficient/SE/objective bounds 2.439e-11/1.001e-10/4.940e-9; coxph discrepancies
are 4.817e-13/2.832e-15/1.433e-11.

| Completed native price | Value |
| --- | ---: |
| Serialized native traffic | 103,798,529,855 bytes |
| Scheduled rounds | 1,188,419 |
| Active continuation segments | 8 |
| Sum of active wall time | 3,957.128 s |
| Sum of process-tree CPU time | 3,679.922 s |
| Maximum process-tree RSS | 1,520.796 MB |
| Longest active segment | 540.992 s |
| Total residence, including idle pauses | 4,053.502 s |

Traffic comprises 2,749,362,220 chain bytes and 101,049,167,635 engine bytes,
charged once. Every segment uses one CPU at nice 10. The full record and
artifact hashes are in `p5-i-engine.json`, trial
`native-i-cox-E100-72-memory-eda-2`. This is a completed native numerical price;
the production entry/admission, integrated guard and DSI exclusions above
remain. The n=100,000 gate remains undecided, without extrapolation.

## Private-cohort intercept-only multinomial

`TestPrivateMultinomialFile` intersects two or three owner-local eligibility
vectors through C1. The outcome owner contributes the class indicators.
Three class counts and the eligible count enter the test dealer and then
remain authenticated shares. The same entered counts drive admission,
both influence checks and the fit. Admission compares each class with
nfilter.tab=5, the cohort with nfilter.subset=5 and nfilter.glm=3 for two
parameters. Only the combined admission/start-guard bit is released first.

For this intercept-only model every eligible person's class-weight block W
is identical. The full information is N*W, so each person's block leverage
trace is 2/N and S=4/N. The existing k=5, tau=1/2 aggregate inequality is
exactly N>64. This is a person-level calculation; classes are never counted
as separate people. The final guard repeats that comparison on the same
immutable entered count before model release. W and its inverse are never
opened. Counts of 21/21/22 demonstrate strict refusal at N=64; a separate
rare-class case fails admission while the size guard would pass.

The protected fit uses the closed-form multinomial MLE: log(c_j/c_0),
variance 1/c_j+1/c_0, and likelihood sum(c_j*log(c_j/N)). Certified log and
reciprocal graphs at 192 bits cover the whole calculation; the final public
square roots and conversions have rational error bounds. The R reference
is nnet::multinom on the pooled eligible rows. Everything remains tests-only.
Private cohorts with varying covariates and a general matrix of class weights
still need their guard compiler; H's covariate-only fixtures do not establish
that composition.

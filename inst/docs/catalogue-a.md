# Catalogue A: two-owner families

## Plan (30 December 2026)

Build in the requirements order: negative binomial, proportional-odds ordinal,
IPW, binomial and Poisson lasso, then discrete-time survival. Each family uses the admitted resident
model, existing separable links and protected sums or row chain, and releases
only model aggregates. Reuse the full design Gram matrix to initialize BFGS;
check the final score and information before returning inference. Preserve
joint admission for subsets, missing values, weights and offsets.

Negative binomial uses the identity
`log(1 + mu/theta) = softplus(eta - log(theta))`. Its score, dispersion score,
and information therefore need the existing logistic factors plus local
count functions. Return theta and its conditional observed-information standard
error as in MASS::glm.nb. Ordinal likelihood differences can likewise be written
as softplus terms and public functions of adjacent cutpoint gaps; optimize all
cutpoints with the slopes. Discrete-time survival uses the binomial likelihood
on the admitted person-period risk set. IPW fits the propensity first and keeps
inverse-probability weights in protected separable form for the outcome fit.
Lasso uses the same protected scores and a KKT stopping check, with an
unpenalized intercept and glmnet-compatible scaling.

For each family first compare a targeted synthetic fit with plain R, then run
the four n/p cells (1,000 and 10,000 rows; 5 and 20 predictors). Include
correlation, rare categories, offsets, weights, missing values and subsets in
targeted cases. Record measured traffic, requests and elapsed time on one core.
No 100,000-row run belongs to this step. A family is complete only after its R
comparison passes; the scenario register distinguishes pending work from passes.

The existing numerical certificate excludes some local floating-point error;
retain that qualification and do not describe it as a whole-fit proof. No
cryptographic parameters or security-session files change in this step.

## Negative binomial reference

The score jointly optimizes slopes and log(theta); final coefficient covariance
uses the expected beta information, while theta's standard error uses conditional
observed information, as in MASS. MASS::theta.ml has its own default epsilon
(.Machine$double.eps^0.25), independent of glm.control, and returns information
from the preceding Newton iterate. The reference comparison therefore reruns
plain R's theta.ml with eps=1e-12 at glm.nb's fitted means. The default SE can
otherwise differ by more than 1e-8 even with tight glm.control.

## Negative-binomial numerical refinement

The dispersion-information error exposed two floors in the first protected
fixtures. Refinement must recompute XY and the Gram at the new accumulation
precision, as well as the score. The previous observed information then supplies
the next BFGS metric. A failed certificate never returns a fit.

Catalogue factors use 128-bit MPFR Clenshaw evaluation before conversion to
binary64. Its recurrence bound uses gamma = 5u/(1-5u), u=2^-127, with the
conversion and local multiplications charged separately. Predictor error is
propagated through the link itself: derivative bounds 1/4 for sigmoid and
information, and 1 for softplus. This avoids multiplying predictor uncertainty
by a particular factorization's conditioning. Existing logistic evaluation and
cryptographic parameters are unchanged.

For NB score columns, Cauchy-Schwarz bounds the approximation error by
`sqrt(sum(w*x^2)) * (sqrt(sum(w*y^2)) + theta*sqrt(sum(w)))`, rather than the
maximum row norm times the response mass. Expected information gives beta
covariance; a scalar error bound covers conditional theta information. Matrix
inverse residuals are included. The initial 52-bit accumulation and 1e-14 link
tolerance are proposals; only final coefficient and SE bounds authorize a fit.
The stated exclusion of other local floating-point arithmetic still applies.

## Ordinal likelihood identity

For ordered levels 1 through K+1, let v[j] = zeta[j] - eta,
A[j] = 1{y=j or y=j+1}, and U[j] = 1{y=j}. The negative log-likelihood is

    sum_j A[j] * softplus(v[j]) - U[j] * v[j]
      - sum_{j=2}^K 1{y=j} * log(1 - exp(-(zeta[j]-zeta[j-1]))).

Category indicators remain at the outcome owner. The final gap terms depend
only on public cutpoints and admitted weighted category totals. This identity
provides all slopes and cutpoints jointly, with MASS::polr's sign convention.
The information matrix is the observed joint information in slope and
cutpoint coordinates. The R reference refines MASS's own analytic score and
uses a smaller finite-difference step for its Hessian; no protected estimate is
used to initialize that reference.

Each cutpoint uses the same certified logistic approximation and high-precision
local evaluation as NB. Public rectangles share polynomial caches. Combined
slope information reuses the cutpoint factors in both transfer paths. The
joint certificate bounds curvature drift within half the smallest cutpoint
gap; precision refines until coefficient and standard-error bounds pass.

## Inverse-probability weights

Unstabilized ATE weights are `1/e` for treated and `1/(1-e)` for controls; ATT
weights `1` and `e/(1-e)`; ATC weights `(1-e)/e` and `1`; stabilized ATE
multiplies by the treated share `s` or `1-s`. With `eta` the propensity
predictor at public coefficients, every case is
`c0(T) + c1(T) exp(-eta) + c2(T) exp(eta)` with coefficients local to the
treatment owner, so moments, scores and likelihood constants gain at most three
separable weight factors. The Gaussian likelihood needs `sum(log w)`, which for
ATE weights is `sum(softplus(eta)) - sum(T*eta)` (ATT and ATC are linear).
The outcome formula's variables join the propensity admission and the
propensity variables join the outcome admission, so both stages use one cohort.

The R reference fits `glm(T ~ X, binomial)` on complete cases of both formulas,
forms the weights from its fitted values and fits `glm(outcome, weights = w)`.
Its standard errors are glm's model-based ones; no sandwich is claimed.

Both stages admit the same rows; a factor in the propensity on a private cohort
needs the joint counts of response-by-level cells, which logistic admission now
computes (each cell zero or at least nfilter.tab).

Our coefficients differ from the exact propensity by a certified radius `r`. By
the mean-value theorem `|log w - log w*| <= tau = R*r + rho`, with `R` the
propensity row bound (its derivative along `eta` lies in [-1, 1]) and `rho` the
local floating and share error, so exact weights are `w*(1+d)`, `|d| <= expm1(tau)`.
The Gaussian bound follows from weighted least squares,
`X'WX(b-b*) = X'W*Dr*`. Likelihood outcomes add the exact-weight score shift
to the certified score and scale the information by `[1/(1+e), 1/(1-e)]`.
For a binary outcome the shift uses `d = s*x'(a-a*) + O(tau^2) + rho` and
Cauchy-Schwarz with the released `sum(w*||x_propensity||^2)`; Poisson adds one
residual pass for `sum(w*(y-mu)^2)`. When only this propagated part blocks the
outcome certificate, the propensity is refitted with a smaller radius target;
the target is soft (the smallest reachable radius is accepted when more
precision stops reducing it) while the 1e-8 certificate stays hard.

## Discrete-time survival

Periods follow `survival::survSplit`: period j is `(b[j-1], b[j]]` and the last
one is open. A person whose time falls in period J contributes
`softplus(alpha_j + eta)` for j <= J, minus the event term in period J, so the
negative log-likelihood is
`sum_j sum_i w_i R_ij softplus(alpha_j + eta_i) - sum_i w_i E_i eta_i - sum_j alpha_j d_j`
with at-risk indicators `R_ij` and events `E_i` at the time owner. Period
effects shift the certified logistic factors at the time owner, like ordinal
cutpoints; on one rectangle for all periods the other owner's score factors are
shared by every period, so score passes send one vector per factor. The
reference is `glm(event ~ factor(period) + terms, binomial)` on survSplit rows;
reported coefficients are its intercept and period contrasts (or one effect per
period without an intercept), bounded through `||t||_1` of the transform.
Curvature drifts at most by `exp(sqrt(R^2+1)*radius)`. glm's null deviance uses
any offset; with an offset it is fitted on the intercept by protected scores.

## Binomial and Poisson lasso

The objective is glmnet's,
`-loglik/sum(w) + lambda*sum_j sd_j |beta_j|`, with weighted population
standard deviations and an unpenalized intercept; on the totals scale the
penalty is `lambda*sqrt(sum(w)*S_jj)`. Proximal Newton steps solve the local
penalized quadratic by coordinate descent; a step is taken whole when the model
decrease is below the objective's resolution. At the returned point the
minimum-norm subgradient is bounded with the gradient and penalty errors; on the
ball where curvature at most halves (`radius*R <= log 2`), strong monotonicity
bounds the distance to the exact minimizer by `2*||s||/lambda_min`, required
below 1e-8. glmnet's null deviance is the intercept-only model (with offset).

Without `lambda`, the path is glmnet's: `lambda_max` is the largest
`|gradient_j|/(sum(w)*sd_j)` at the null fit, `nlambda` values fall
geometrically to `lambda.min.ratio*lambda_max` (1e-4, or 1e-2 with fewer rows
than predictors), and the path stops as glmnet.path does once five values exist:
deviance explained above 0.999, a binomial gain below 1e-5, or a Poisson gain
over the last five values below 1e-4 of the deviance explained. The predicted
decrease of a proximal step sums penalty changes coordinate by coordinate, since
the difference of two penalty totals loses decreases near the solution.

Cross-validation follows `cv.glmnet(type.measure = "deviance", grouped = TRUE)`
with folds from a variable at one owner: every fold's complement is fitted on
its own path (cv.glmnet passes no lambda to the fold fits), the solutions are
interpolated linearly in lambda at the full-data values as predict.glmnet does,
and the held-out deviance at each interpolated point is one protected score
pass on the fold. With fold deviances D_k and weights W_k,
`cvm = sum D_k / sum W_k` and `cvsd^2 = sum W_k (D_k/W_k - cvm)^2 / sum W_k / (K-1)`.
cv.glmnet clips binomial probabilities to [1e-5, 1 - 1e-5]; the protected
deviance is unclipped, which agrees when the released predictor bands keep
every held-out `|eta|` within 11.5.

## Tables across owners (phase 2)

A table is a joint admission whose `table` request turns the counted owner's
level combinations into joint categories (`table:e1=i:e3=j`, the product of
local level indicators and eligibility) while the level owner restricts its
eligibility to one combination of its levels. The masked joint counts of step 14
(independent masks r and r') give every cell to both owners, who check zero or
at least nfilter.tab and the cohort against nfilter.subset; only then does the
`table` action release the counts. One run per level-side combination; strata
may sit at either owner. Tests and measures are R's on the released table.

## Inference on released fits (phase 3)

`anova` reproduces anova.glm's analysis of deviance (chi-squared for binomial and
Poisson, F otherwise) from released deviances and degrees of freedom of nested
fits on one admitted cohort; Wald intervals, tests and contrasts use the released
coefficients and covariance. Nothing new is released.

## Gaussian GEE (phase 4)

With a cluster variable at one owner, `groups(id)` builds one indicator per
cluster (refusing clusters below nfilter.subset and nfilter.tab); its products
with the design and response give cluster sums S_c of x and s_c of y. The
design Gram G, X'y, y'y, S and s determine geepack's estimators: scale
`sum r^2/N`, exchangeable `alpha = (sum_c R_c^2 - sum r^2)/(phi sum n_c(n_c-1))`
with `R_c = s_c - S_c beta`, and the weighted normal equations
`(G - S' diag(w) S) beta = X'y - S' diag(w) s`, `w = alpha/(1+(n_c-1) alpha)`,
iterated locally. The sandwich needs per-cluster scores `X_c' r_c`: one more
moment pass whose response carries each owner's partial predictor as an offset,
so no residual is formed outside its owner. Complete aligned cohort; released
cluster moments count as parameters for nfilter.glm.

The client certifies the fit against the exact moments, each released one known
within an entrywise bound. For a given alpha the equation is linear in beta, so
the only iteration is the scalar map T(alpha) = N Q(beta(alpha))/(K rss),
Q = sum_c R_c^2 - rss, K = sum n_c(n_c - 1). Bounds of the exact T at
alpha +- delta (perturbation of the solve, rss, R and Q) show a sign change of
T(a) - a while A(a) = G - S'W(a)S stays nonsingular and rss positive on the
interval, so a fixed point lies inside. |beta* - beta| <= (d0 + delta a)/
(1 - delta b), with d0 the solve's bound at alpha and a, b from
|dbeta/da| <= ||A^-1|| ||S'W'R||. The sandwich A^-1 M A^-1 (the scale cancels)
moves with the released cluster scores, the alpha interval and
X_c'X_c(beta - beta*), whose sum over clusters is bounded through ||G|| by
Cauchy-Schwarz. Moments start at 52 fractional bits and are repeated at 58 and
64 when the bound fails.

## IPW options

User weights multiply the propensity likelihood (`glm(T ~ X, binomial, weights =
w)`, integer weights as the binomial producer requires) and the outcome (`w *
ipw`), with glm's Gaussian AIC including `sum(log w)`. The HC0 sandwich of a
Gaussian or Poisson outcome, `B M B` with `B = (X'WX)^-1`, needs the meat
`M = sum w_i^2 r_i^2 x_i x_i'`: each column `w r x_j` is a sum of products of one
local expression per owner (weight terms `c_k(T) exp(k eta)` at the public
propensity coefficients, residual parts `y - t_Y`, `t_O` or `exp(t_A) exp(t_B)`
at the released outcome coefficients), so the meat is a linear combination of
one released Gram of those columns (weights squared for user weights).

A binary outcome's meat is one `meat` pass of the precise logistic model:
`sum W^2 (y - mu)^2 x x'` from `(y - mu)^2 = y + (1 - 2y) mu - mu(1 - mu)`, so the
certified mean and information series suffice, the IPW owner terms multiplied
pairwise for `W^2`; the pass also returns `sum W^2 x_a^2`, which bounds the
series error of every entry. The robust standard errors are certified: exact
weights and coefficients scale every meat row by a factor within
`[(1-e)^2 e^-2t, (1+e)^2 e^2t]` and the information within `[(1-e) e^-t, (1+e) e^t]`
(`t` the row bound times the coefficient radius, `e` the weight error), so the
sandwich's diagonal moves by a relative term and a term in
`lambda_max(B M) B_jj`, besides the meat's own errors and the bread's same-point
inversion bound.

Stacked standard errors (`stacked = TRUE`, unstabilized ATE) are the outcome
block of `A^-1 B A^-T` for the propensity score `u (T - e) z` and the weighted
score `u v (y - mu) x`: `B_o [D_1 P M_ps P D_1' - D_1 P D_2' - D_2 P D_1' + M_out] B_o`,
with `D_k = sum u^k (dv/deta)(y - mu) x z'` from a `stack` pass (`dv/deta =
-T e^-eta + (1-T) e^eta` has two owner terms; `v (T - e) = -dv/deta` for ATE
weights) and the propensity meat from a `meat` pass of the propensity model. The
same pass returns the first derivatives of `D_k` in both coefficient vectors as
signed tensors, so the bound follows the coefficient radii to first order with
their cancellations; products move by each factor's error times the norms of the
partial products around it.

## Complementary log-log survival (two owners)

With u = exp(t) and t = alpha_j + eta, a person-period at risk without the
event contributes exp(t) to the negative log-likelihood and the event period
-log(1 - exp(-u)); glm's Fisher information is u^2/expm1(u) at every
person-period at risk. The first term is exactly separable (exp(eta_A)
exp(eta_B), with exp(alpha_j) and the at-risk-without-event indicator at the
time owner), so those rows use exact exponential factors, like Poisson. The
event rows use certified two-owner series of u/expm1(u) (score) and
-log(1 - exp(-u)) (objective), and every at-risk row the series of the
information, per period on one common rectangle as for the logit.

The three functions are analytic for |Im t| < pi/2 (their singularities sit
where u = 2 pi i k, k != 0). On the Bernstein ellipses of the interpolation,
|Im t| <= pi/4, so |arg u| <= pi/4 and Re u >= |u|/sqrt(2): then
|exp(u) - 1| >= exp(Re u) - 1, and for |u| <= 1/2, |exp(u) - 1| >= 2|u| + 1 -
exp(|u|). This bounds |u/expm1(u)| and |u^2/expm1(u)| by 2.4 and
|-log(1 - exp(-u))| by sum sqrt(R^2 + (pi/8)^2) + pi/4 + 2.1 (the derivation
is in `src/series.c`); these magnitudes enter the analytic remainder exactly as
the logit's do. The local predictor error moves the functions by at most 1/2,
1 and 1 times its size.

The link is not canonical, so the score's Jacobian is the observed
information, not Fisher's: weight u on at-risk rows without the event and
g(u) = u((u - 1)e^u + 1)/expm1(u)^2 >= 0 on event rows. The final pass
(`observed`) returns Fisher's totals and then the observed information, whose
rows without the event are exact exponential cross sums and whose event rows
use a fourth certified series (kind 6; g = i - m + m^2 with m = u/expm1(u) and
i = u^2/expm1(u), so its magnitude on the ellipses is at most
2.4 + 2.4 * 3.4 = 10.56). The coefficient radius uses the observed information
O: on a ball of radius r every |dt| <= sqrt(R^2 + 1) r, the exact rows move by
a factor within exp(-|dt|) and g by at most 0.43 |dt|, so O stays above its
certified smallest eigenvalue minus (1 - exp(-L r)) ||O|| - 0.43 L r ||S||
(S the event rows' mass, each person contributing at most one event row);
where that is at least half of it, the score bounds the distance to the
minimiser. Standard errors keep glm's Fisher matrix: it drifts by at most
0.63 |dt| per person-period (1 is used), so the certificate bounds its change
absolutely, by sqrt(R^2 + 1) times the row-summed person-period masses per
unit of coefficient change. The logit's relative bound exp(|dt|) has no
cloglog counterpart: |d log I / dt| reaches u/(1 - exp(-u)) - 2, which grows
like exp(T) over the predictor band.

The slopes in t used above (1/2 for u/expm1(u), whose slope is -g, 0.63 for
u^2/expm1(u) and 0.43 for g) are certified by `dsvert_cloglog_slope`, a
directed-rounding MPFR routine run by `test-logistic-series.R`: each slope is
a ratio of increasing pieces, bounded on log-spaced cells of [e^-3, e^3]
(numerators at the cell's upper end, denominators at its lower end;
2 expm1(u) - u e^u, whose derivative is (1 - u) e^u, at the ends and at
u = 1) and halved until every cell meets the target; the tails are proved by
hand in `src/series.c`. The suprema are 0.41253, 0.62350 and 0.42605. The null
deviance without offsets is the logit's (one constant hazard). Three owners
keep the logit link for now.

## Three owners (task 3)

**Step B: information precision and row layout.** The information pass chooses
its approximation budget from the inverse-covariance/SE sensitivity, using
the final BFGS metric as a conservative starting proposal. After owners return
factor magnitude bands, the client chooses the quantization fraction before
creating the native job. This avoids repeating a protected pass to discover
its quantization cost. The score approximation schedule remains independent;
only the full final certificate can accept a fit.

For the certificate, let `V` be the computed inverse, `v_j=V_jj`, and `d` bound
the same-point inverse error, including the inverse residual and information
error. Canonical logistic and Poisson information on a coefficient ball of
radius `r` obeys `exp(-B*r) H <= H* <= exp(B*r) H`. Consequently every exact
variance is between `exp(-B*r) (v_j-d)` and `exp(B*r) (v_j+d)`. Relative weight
uncertainty `e` multiplies these endpoints by `1-e` and `1+e`, respectively.
Taking square roots gives a sharper SE bound than applying matrix condition
numbers to the coefficient displacement. The existing positivity and radius
checks, inverse residual, quantization bounds and 1e-8 acceptance limits stay.

For large cohorts, group inner terms into separate uploaded inputs and sum
them locally at B with the existing `ForwardTerms` operation. Choose the
number of inner-term slots to fit a cohort in the usual row capacity when
possible; small cohorts retain packed nodes. No row or new statistic is
released. Every factor still appears exactly once in the numerical bound,
and the native graph's existing term counts budget both combination levels.
Owner preparation computes magnitude bands directly from local factor
columns, avoiding repeated scans of the expanded slot layout.
For wide information passes, additional node positions reduce the number of
forwarded branches retained at once (a target of 16 when the number of column
families permits it). This uses more internal cohort blocks, with no row-count
limit and the same graph checks and numerical accounting.

Large relay fragments can use one literal containing a length-prefixed routing
header and the existing opaque payload. It dispatches only argument fragments
and the existing row relay operations, through their usual state checks; the
named R interface is unchanged. This reduces repeated scans by expression
parsers. Local Clenshaw evaluation still uses 128-bit MPFR: coefficients are
converted once and recurrence buffers are swapped, with exact power-of-two
scaling moved outside the loop.

A three-owner packed-release experiment retained both remote key parts and
passed the native multi-block checks. On a fresh 64-output graph, keys plus
release messages increased from 147 MB to 383 MB (one relay leg), and native
time increased from 25 to 125 seconds under contention. It is not enabled;
the experimental patch and measurements remain outside the package. Across
logistic passes the uploaded basis depends on the function, rectangle and
current coefficients, so it is not a static table upload. The existing live
key reuse remains; no upload or one-use randomness is reused across jobs.

Step-B measurements on one pinned core with a 2 GiB process-tree watchdog:
the ordinary `catalogue-three.R binomial 200` fit completed in 703.9 seconds,
4.493 GB and 4,593 calls, using seven scores and one information pass. Errors
against R were 6.78e-11 for coefficients and 1.63e-12 for SEs, below certificate
bounds 2.44e-9 and 4.33e-9. The five-minute target remains unmet. Mean host load
was 6.45 and CPU pressure 9.2%. At n=10,000/p=20, the coarse gradient completed
in 350.9 seconds plus 102.5 seconds setup, with 157.1 seconds preparation,
1.533 GB and 1,358 calls (mean load 5.88, CPU pressure 7.8%). A full fit stopped
at the 890-second command cap during its second score; the completed first
score took 425.3 seconds (191.1 preparation), 1.533 GB and 1,358 calls (mean
load 5.67, CPU pressure 4.6%). A separate 1e-11 gradient also reached the cap:
preparation alone took 682.1 seconds (mean load 5.87, CPU pressure 4.7%). No
large-fit certificate was returned. Local factor preparation at fine accuracy
and repeated row releases remain substantial costs.

**Cost reduction design (row3-speed).** Preserve row spec 2's separate key
parts, probes, authenticated plan-bound messages, check lanes and 2^64 flooding.
First measure a complete small fit and an isolated pass, including calls and
bytes. Optimize public parameter selection using the existing correctness
budget and `CheckStandard`, without changing either test: compare wider lanes
and forward-prime widths by serialized polynomial cost. Keep the integer CRT
bound and the numerical certificate unchanged. Reduce relay fragmentation and
repeated parameter/key work next, retaining bounded buffers and fresh job
domains. Packed releases are useful only if their key cost and memory repay
themselves. Reuse an upload only when its data, factors, parameters and job
authorization are identical; never reuse masks or session randomness. The
R-level pass interfaces stay stable. Measure small cases before the final
n=10,000, p=20 point, on one core, recording incomplete runs explicitly.

**Joint admission (multi-owner specification, draft 1, steps 1-9).** A private
cohort (subsets, missing values, zero weights at any owner) is admitted on the
keyed chain. One chain per owner with counts ends at that owner (the plan's
first owner also counts N); every other owner is a key holder that multiplies
its eligibility into the main lane and beta times it into its own admission
lane. Lanes share each row's slots (`lanes * rows` slots, then one slot of
ones). The counting owner multiplies by its level indicators and adds one
independent fresh mask per lane and count through the slot of ones, so the check
twins follow; the client decrypts M = count + r and M' = beta*count + r' only and
relays each key holder its lane. The counting owner sends (r, r') to a key holder
after its acknowledgement; the key holder checks beta(M - r) = M' - r' on two
plaintext lanes (a changed count passes below 2^-40), and every owner requires
all key holders to report the same counts (otherwise the chain's owners are
locked). Each owner then applies nfilter.subset to N, nfilter.tab to every
level count and nfilter.glm to the parameters; any refusal ends the plan, and
the client learns only the rule's name. After admission, Gaussian and Poisson
products and passes run every total through every owner, each multiplying in
its own eligibility, and their model chains require the grant. When every owner
states a complete cohort, the complete aligned stage (draft-3 step 17) runs
without admission. As in the two-owner admission, every owner learns the level
counts of the joint cohort, small ones included. Logistic and the families
built on it keep the complete aligned cohort until their producer applies every
owner's eligibility. Each chain uploads separately (the specification's reuse of
an upload across chains that start at the same owner is not built).

**Products on the chain.** Every product total of the generic layout (weights,
offsets, cross-owner interactions, totals) is a single-vector chain through all
owners, one local factor per owner and row; totals grouped by the factors of all
but the evaluator, chosen as the active owner with the most distinct factors so
that it applies many totals as weights. Totals held by one owner are local sums.
This serves weighted and offset Gaussian and Poisson GLMs, Gaussian GEE (cluster
sums and per-cluster scores) and inference on their fits. Tables spanning
owners are refused until the protected cell comparison (multi-owner
specification, step 12).

Measured cost: a chain group costs about 10-15 s and 200 relay calls at n=500
whatever the rows, so a three-owner Poisson score pass (three groups) takes
about 35 s; fits with many passes (lasso paths) exceed the 15-minute test cap.

**Separable links (logistic and the families built on it).**
For f(a+b+c), with A, B, C the owners' partial predictors:
1. Interpolative decomposition in a: from the certified two-owner Chebyshev
   coefficients of f(a+s) on radii (R_A, R_B+R_C), choose skeleton nodes a_m
   (m = 1..r) and coefficient polynomials lambda_m(a) with
   f(a+s) ~ sum_m lambda_m(a) F_m(s), F_m the interpolant's row at a_m. The
   residual is certified by the existing `dsvert_series_residual` (factors:
   lambda coefficients and the rows), plus the interpolation remainder.
2. One two-owner certified decomposition f(x+y) ~ sum_l U_l(x) V_l(y) on radii
   (R_B+R_A, R_C) serves every node: f(a_m+b+c) ~ sum_l U_l(a_m+b) V_l(c).
3. Bound: eps_1 + Lambda (eps_rem + eps_2D), with Lambda = max_a sum_m
   |lambda_m(a)| bounded by the absolute lambda coefficients.
No new certified series code is needed. Row graph: C uploads V_l(c) (L inputs)
to B; B probes, forms r branches sum_l U_l(a_m+b) Enc(V_l) (times its pre
columns) and forwards them to A; A probes, forms sum_m lambda_m(a) branch_m
(times its pre columns), evaluates its totals and passes the row on to B and C,
which evaluate theirs (B-C information entries use B's pre columns). The native
row graph (`row_session.go`) implements both combination levels, probes on
forwarded rows and passing a row to both other owners. Inner terms and, when
the cohort is small, multiple skeleton nodes occupy separate slots. NB, ordinal, IPW (propensity), discrete-time
survival and the binomial lasso then reuse it through their factor passes.

**Survival and the binomial lasso on the three-owner graph.** A labelled
function of the graph may have its own series kind, local predictor and local
multiplier at one varying owner; the others' factors of equal series are then
shared. Survival periods are such labels: the time owner shifts its predictor
by alpha_j and applies its at-risk indicators, so with one rectangle for every
period C's inputs and B's branches serve all periods (when the time owner is A)
and only A's combinations differ. The slope information sums the periods at the
time owner (a joint label whose factor there is the sum of the periods'
factors), as the two-owner aliases do. Survival constants and the binomial
lasso's offset constants (sum w y eta_s for every owner s) are content-named
chain products: each total names its factor at every owner by content, so
every owner derives the same chains. Each owner multiplies its eligibility
into its factors of a private cohort, so survival, which always admits its
period counts, also runs on private cohorts. Three owners start survival series
k times tighter than the logistic: the score error sums over a person's k
periods and sets the coefficient radius of the certificate.

**Packed-node quantization bound.** For each node position and inner term,
let a, b, c be the owners' dyadic magnitude bands of the normalized factors;
the final column has magnitude at most one. Let u=2^(-fraction-1) and let
u_a, u_b, u_c equal u, or zero when that factor's band is zero. Telescoping
the product gives the nonnegative bound
`u_a(b+u_b)(c+u_c)(1+u) + a u_b(c+u_c)(1+u) + ab u_c(1+u) + abc u`.
Sum this over node positions and inner terms, multiply by n and the dyadic
reconstruction scale, and add the existing floating-point and certified
function errors. The arithmetic includes a conservative summation guard.
A node band bounds the entire admitted cohort; it is never a person's value.
This replaces repeated group maxima by their individual node bands, without
changing the final fit certificate. Exact rational and local factor tests
cover the bound, including zero factors and unused packed positions.

**Three-owner count and ordinal passes.** NB uses the shifted predictor
`eta - log(theta)`. Multiplying mean, information or softplus by `y + theta`
changes factors only at the response owner. Identical factors at the other
owners share input rows and first-stage branches. Gamma, digamma, trigamma and
saturated-likelihood terms have rank one. When response and weight are local
to the same owner, their requested totals are local sums under the existing
model disclosure guard, as for the local Gram blocks. Other local terms use
the same three-owner row graph. The public pass layout still has two offset
slots: the second sums the remaining owners' contributions while protected.
Public intercept factors are one. Outputs with identical function labels and
the same remaining design factors therefore share one released value and its
error bound; the client restores every original result position. For NB with
two predictors, this removes eight repeated information totals without
changing the requested statistics or exposing any additional sum.

Ordinal puts `cutpoint[j] - eta_A` at A and `-eta_s` at each other owner. A
common radius covers every cutpoint, and every owner certifies that rectangle.
Adjacent-category indicators multiply only the response owner's factors.
Series and unchanged owner factors are reused across cutpoints. Slope
information sums the cutpoint rows before release, so its constituent totals
are not exposed. Branches in one protected sum share the largest required
normalization; the existing per-term quantization bound charges each term.
Complete-cohort preparation retains ordered labels, drops absent response
levels, and uses their numeric codes internally, as joint preparation does.
Neither family admits private three-owner cohorts through this producer.
The ordinal optimizer requests `gradient-sum`: slope contributions across
cutpoints are combined while protected, followed by one scalar for each
cutpoint. The existing per-cutpoint gradient pass is retained unchanged.
The slope error still charges at most two active categories per person.

**Rounding and NB theta inference.** Three-owner predictor arithmetic is a
perturbation of the complete link argument. Its error is therefore charged
once with the global derivative bounds (mean/information 1/4, softplus 1),
while node addition and argument division remain in the factor bounds.
MPFR evaluates the rewriting nodes and certifies each weighted coefficient
residual; its final conversion errors are multiplied by the corresponding
lambda-column norms. Local factor amplitudes use dyadic cohort-wide bands
plus a certified evaluation allowance, never exact extrema. Null functions
allocate only their actual node positions.
Admitted local totals use a directed 128-bit sum enclosing the evaluated
binary64 terms and the final conversion; term-formation errors are separate.
At an unweighted, offset-free NB intercept model, public constant link
factors reuse the admitted first/cross moments; response-local terms still
come from their owner and retain their disclosure checks.

For theta's conditional information, write `I = D - A`, where
`D = sum w (trigamma(theta) - trigamma(y + theta))` and
`A = sum w (y/(theta+mu)^2 + mu^2/(theta*(theta+mu)^2))`.
Both are nonnegative. In a joint coefficient ball of radius r, with design
row norm at most B and log(theta) as the dispersion parameter, D changes
by at most `D * expm1(2*r)` and A by at most
`A * expm1((3+2*B)*r)`. For D this follows term by term from the trigamma
count identity; the two A terms have log derivatives bounded by
`2*max(1,B)` and `3+2*B`. Use upper bounds for D and A from the released
information and its same-point error. Adding that error gives the theta-SE
certificate; the 1e-8 acceptance threshold is unchanged.

**Enclosed fast local factors.** Where `long double` has more precision than
binary64, each Clenshaw step records a conservative bound on its multiplication,
subtraction and addition residuals. A residual in step k contributes `T_k(x)`
to the final polynomial, so their absolute sum encloses the evaluation error
on `[-1,1]`. The accumulator inflates outwards and includes underflow. Accept
the result only if this enclosure plus its binary64 conversion error is at
most one binary64 epsilon times the returned magnitude; otherwise use the
original 128-bit MPFR evaluator. Platforms without extra precision always use
MPFR. The existing four-epsilon factor allowance covers either path. Series
construction and coefficient-residual verification retain MPFR.

For three-owner ordinal models, A holds each cutpoint's deviation from the
public midpoint of the extreme cutpoints; C adds that midpoint and B keeps
its original predictor.
Their sum is the original cutpoint, and their factors remain shared across
cuts. This separates public location from cutpoint spread before selecting
the dyadic radii, while charging the extra additions in the predictor bound.

**NB parameter-wise inference.** After establishing the joint root ball of
radius r, Taylor's formula with the computed inverse V gives the component
bound `abs(V*g) + abs(V)*score_error + ||I-V*H||inf*r +
||V||inf*(information_error*r + L*r^2/2)`, with matrix-product rounding
allowances. Intersect these component bounds with the joint ball. Let rt be
the bound for log(theta), and rb the Euclidean bound for the slopes/intercept.
Then the earlier theta-information envelope becomes
`Dupper*expm1(2*rt) + Aupper*expm1(3*rt + 2*B*rb)`, plus same-point error.
The expected-information drift uses `expm1(rt + B*rb)`. This avoids treating
an uncertainty mostly in dispersion as a worst-case predictor displacement.
The joint root-existence test and all 1e-8 inference thresholds still apply.
The returned coefficient and theta bounds use these respective component
balls; the larger joint ball is retained for root existence and likelihood
drift. Each returned parameter bound is checked separately against 1e-8.
NB deviance also contains a saturated likelihood evaluated at theta. Its
log-theta derivative has magnitude
`theta*(sum_{j=0}^{y-1}1/(theta+j) - log1p(y/theta)) <= y` for integer y.
Thus deviance error adds `2*sum(w*y)*rt`, with the admitted sum's error,
besides the joint-objective drift and same-point evaluation bounds.
The joint information bound is the largest block row sum of its entrywise
errors. Cross entries explicitly charge `theta*error(meanX)` and dispersion
entries charge `2*theta*error(mean)` and `theta^2*error(trigamma difference)`;
unscaled maximum errors alone do not bound these transformations.

Ordinal information is a sum of nonnegative row/cutpoint and adjacent-gap
weights multiplying fixed rank-one matrices. On the certified root ball,
each weight changes by at most `exp(L*r)`, including the gap terms because
the ball stays above half the minimum gap. Apply the GLM's Loewner-order
variance/SE enclosure after bounding same-point inversion error. This avoids
an unnecessary condition-number factor in the coefficient-displacement part
of the SE bound. Random cutpoint/predictor perturbations exercise the bound.

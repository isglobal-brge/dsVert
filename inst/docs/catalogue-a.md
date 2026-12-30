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

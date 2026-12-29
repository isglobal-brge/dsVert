# Catalogue A: two-owner families

## Plan (30 December 2026)

Build in order: negative binomial, proportional-odds ordinal, discrete-time
survival, IPW, binomial and Poisson lasso. Each family uses the admitted resident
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

# Step L outer nonlinear fits

All additions remain unregistered and tests-only. Entry retains the test dealer;
piece A remains deferred. No accepted production case or workload gate changes.
The evidence ledger distinguishes completed R comparisons from conditional work
and unsuccessful trials. Production admission and the integrated influence guard
are excluded from these numerical-fit prices.

## Nonlinear GEE with fitted correlation

The compiler uses K's protected scaled designs and Pearson residual identities:
with `a=exp(eta/2)`, binomial has `xt=a*x/(1+a^2)` and
`rt=y/a+(y-1)*a`; Poisson has `xt=a*x` and `rt=y/a-a`.
The exact dyadic public coefficients enter each owner's local exponential;
C1 and the unchanged test entry supply the protected exponential product.
Covariates, residuals, row products and cluster scores remain protected.
Cluster labels and observed waves have the existing public-structure scope.

The joint unknowns are beta, dispersion phi and correlation parameters alpha.
The equations are the negative usual beta score, `n*phi-sum(rt^2)`, and

```
sum_pairs rho'(alpha) * (pair_count*phi*rho(alpha) - sum(rt_i*rt_j)).
```

Exchangeable uses a common rho; AR1 uses `rho=alpha^distance`; unstructured
uses one parameter for each wave pair. Multiplication by positive phi removes
the denominator in geepack's correlation equation without changing its roots.
This matches the default fitted-scale and correlation equations in
[geepack's implementation](https://github.com/hojsgaard/geepack/blob/master/src/gee2.cc).
It does not replace AR1 fitting with a lag-one moment ratio.

Analytic first derivatives accompany the protected equations. The public
correlation submatrices and their derivatives use interval LDL. Newton starts
at beta=0, phi=1 and alpha=0; no R estimate or iterate initializes it. Only
global equations, their Jacobian, and final bread and sandwich meat leave.
The final sandwich is `bread^-1 * meat * bread^-1`. The inverse of the joint
beta/scale/correlation Jacobian is never substituted for this covariance.

The numerical domain is explicit: `|beta|_1<=1/2`, `|x_j|<=1`, responses in
{0,1} or {0,1,2}, `1/4<=phi<=4`, `|alpha_j|<=1/2`, and every observed
correlation submatrix exceeds `I/4` at the candidate. A root ball must remain
inside these parameter bands. Its correlation perturbation is at most
`8*m*d*r`; requiring this below 1/8 ensures `R>=I/8` throughout the ball.
Here m is the number of possible waves and d the joint parameter dimension.
These are synthetic numerical-domain assertions, not production admission.

An intentionally loose differential bound is `L=2^40*(n*d)^4` for m<=3;
for m>3 multiply L by m^8. To see the bound, scaled rows and their first two
beta derivatives are bounded by 8 on the predictor band. Correlation entries and their first two alpha derivatives are bounded by 8;
the third derivatives are bounded by 64 (including the geometric AR1 powers). In infinity norm, `Q=R^-1` is bounded by 8m,
`Q'=-Q R' Q`, and `Q''=Q R' Q R' Q + Q R' Q R' Q - Q R'' Q` are bounded
by 2^17*m^5. Substituting these into the sums bounds beta-equation second
partials by 2^25*n*m^6. Scale and correlation equations have smaller bounds.
A cluster score is at most 2^7*m^3 and its first derivatives at most
2^13*m^5, so each meat derivative is at most 2^21*n*m^8. Bread derivatives
are smaller. Summing parameter indices and using m<=3, or the extra m^8
factor, gives L for the Jacobian variation and each bread/meat perturbation.

The rational contraction check includes the inverse residual, evaluation errors,
and `L*r` on the entire ball. It certifies a unique joint root within that
ball, not a global correlation search. All bread and meat intervals are enlarged
by L times the certified root distance before interval inversion and sandwich
multiplication. Square-root and binary64 conversion errors are included.
The assembled coefficient bound includes alpha and phi as well as beta.
GEE has no likelihood objective here; its objective slot is explicitly undefined,
with zero numerical objective charge, rather than a fabricated log likelihood.

`test-fitted-gee.R` independently fits geeglm with epsilon=1e-13 and maxit=200.
It checks beta, alpha, phi and robust coefficient SEs. The small test's observed
R discrepancy never substitutes for the whole-fit certificate. Graph reachability
pruning removes only unused numerical nodes; it changes no primitive, range,
error propagation, release rule or production code.

## General mixed conditional-mode work

The new resident test harness retains random modes and numerical intermediate
matrices as live shares. Domain and convergence conditions release only a
combined bit. Conditional convergence, covariance optimization, and full GLMM/PQL
certification remain separate evidence requirements. Their implementations and
trial state are still in progress; this document does not mark them complete.

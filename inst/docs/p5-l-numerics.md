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

Use `L_J=2^25*n*m^6*d^2` and `L_S=2^21*n*m^8*d`, and take
`L=L_J+L_S`. On the predictor band, scaled design entries are at most 2,
Pearson residuals at most 4, and their first two beta derivatives at most 4.
Correlation entries and their first two alpha derivatives are bounded by 8;
the third derivatives are bounded by 64, including arbitrary AR1 lag powers.
With `Q=R^-1`, infinity norms satisfy `||Q||<=8m`,
`||Q_j||<=512m^3` and `||Q_jk||<=2^17*m^5` by the inverse derivative
identities. Substitution in the estimating equations bounds every second
partial by `2^25*n*m^6`; the scale and correlation equations have smaller
bounds. Summing the two parameter indices gives L_J for Jacobian variation.

A cluster score is at most `2^7*m^3` and its first derivatives at most
`2^13*m^5`. Differentiating the outer products therefore bounds each meat
first derivative by `2^21*n*m^8`; bread derivatives are smaller. Summing
parameter indices gives L_S for each bread/meat entry. These explicit envelopes
replace the earlier, larger `2^40*(n*d)^4` envelope in new trials. The solver
tries the complete certificate near convergence and takes another Newton step
if its coefficient or sandwich-SE budget still fails. Historical trials retain
their original certificates and costs.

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

## Mixed-model numerical compilers

These are opt-in test compilers, not registered methods. A declared replication
count permits identical private design rows to share a working evaluation;
response sums and squared-response sums remain protected. The entry asserts the
replication, bounded covariates, response support and design shape. The current
fixtures use two covariate levels, with 450 rows for correlated slopes and 432
for a two-by-two crossing. Earlier diagnostic trials used three covariate levels
and 477/432 rows with three-by-two crossings; input hashes distinguish those
designs. Their parameter bands and every complete-fit requirement are unchanged.
The ordinary rowwise compiler is the replication-one case. These synthetic
assertions do not define production admission or complete the catalogue scope.

The numerical domain has `|beta|_1<1/2` and covariance eigenvalues strictly between
1/64 and 1/2. Existing protected operations retain conditional modes, Hessians,
working moments and intermediate solves as shares. Mode-domain comparisons open
only their conjunction. The current slope check bounds each two-coordinate block
norm by 7/8; crossed coordinates use singleton blocks. A protected squared score
norm is compared at its full product precision, with outward error margins.
Since the conditional negative Hessian is at least `G^-1 >= 2 I`, a squared score
norm below `2^-t` certifies mode error below `2^(-t/2-1)`. Convergence comparisons progress
through public precision stages; no residual or group mode is opened.

For covariance inverses, separate the represented matrix B from its mathematical
enclosure A. If A has eigenvalues at least l and the symmetric perturbation has
norm at most e<l, the resolvent identity gives
`||A^-1-B^-1||_2 <= e/(l*(l-e))`. The existing LDL algebra and published bounded Newton reciprocal arithmetic
compute B's inverse; its outward arithmetic error is added to that perturbation
bound. Log-determinant perturbation is at most `dimension*e/(l-e)`. The scalar
reciprocal uses the same triangle inequality. These are numerical error-accounting
changes around unchanged session operations. Public atanh-series logarithms use
an explicit geometric tail and an outward dyadic range; their tail enters the
objective certificate. No observed R discrepancy substitutes for a bound. Exact dyadic inputs and
constants retain their natural scales, and dot products are accumulated before
one rescale. High-precision polynomials use block Horner evaluation with reused
powers and the same coefficient and tail enclosures. Root-ball radii are rounded
outward to a dyadic grid before interval evaluation. The unchanged graph
field-fit check covers every intermediate. Two-by-two inverses without an
objective use the adjugate formula; likelihood evaluation retains the LDL
log-determinant schedule to avoid a wider logarithm interval. The logarithm
also uses block polynomial evaluation with the same atanh tail. Reciprocal
round counts come from the existing public bounded Newton scheduler near its
rounding floor; its complete residual and arithmetic error are retained.

## Laplace outer fit

The profiled log likelihood is the conditional log joint minus
`(log|G|+log|H|)/2`. With conditional score F=0, implicit differentiation gives
`b_j=H^-1 F_j`. Its second derivative includes the weighted third derivative of
the conditional log likelihood, the covariance-precision derivatives, and the
first mode derivatives. The compiler evaluates these identities directly.
The conditional-score term in the differentiated log joint vanishes at the
certified mode. Log-determinant derivatives use `tr(H^-1 H_j)` and
`tr(H^-1 H_jk-H^-1 H_j H^-1 H_k)`.

Outer Newton steps use only global scores and information. Early steps can use
a looser certified conditional tolerance; the final pass tightens it before the
whole-fit certificate. The protected likelihood value is needed only for final
reporting. The covariance starts at a fixed public diagonal `1/(16*w(0))`,
with zero off-diagonal entries: w(0)=1/4 for binomial and 1 for Poisson. This
working-variance seed uses neither R estimates nor observed response moments.
Earlier diagnostic trials used 1/8 for both links.
A step below its score-evaluation uncertainty can nominate a final candidate;
only the subsequent complete certificate establishes convergence and accuracy.
A separate parameter-ball graph encloses the Jacobian throughout the root ball;
mode uncertainty includes movement over that ball. The point error plus twice
the box error also covers different numerical schedules at the two enclosures.
The rational root contraction, inverse residual, covariance-to-SE conversion and
likelihood enclosure all enter the assembled fit certificate. This certifies an
interior local optimum, not uniqueness of every covariance optimum.

The R comparison starts with `glmer(nAGQ=1)` and independently refines its deviance
with the Richardson procedure used in step H. Both unrefined discrepancies and
the refined comparisons are retained. The comparison includes fixed coefficients,
natural covariance components, their SEs, fixed-effect SEs and log likelihood.

## PQL finite sequence

Each pass retains the working weighted moments, then maximizes the Gaussian ML
profile including its estimated covariance and residual scale. With
`V=W^-1+ZGZ'`, `A=X'V^-1 X`, `v=Z'V^-1(z-X beta)`,
`T=Z'V^-1 Z` and `Pz=T-Z'V^-1 X A^-1 X'V^-1 Z`, the profile uses
`S_j=-v'G_j v`, `S_jk=2 v'G_j Pz G_k v` and the corresponding log-determinant
trace identities. This avoids differentiating a numerical factorization.
The synthetic design assertions include `X'X>n/16 I` and a within-template
response-variance lower bound. They imply the Schur-complement and residual-sum
bounds used by the numerical graph. At each public covariance box, let g bound
`||G||` and p bound `||G^-1||`. The compiler uses `H>=I/g`,
`V<=w_inverse+2*n*g`, and `A>=n/(16*(w_inverse+2*n*g)) I`.
Energy bounds then give `||beta||^2<=z'Wz/lambda_min(A)`,
`||b||^2<=g*z'Wz`, and `||G^-1 b||^2<=p*SSE`; T and Pz are
bounded by p. These replace looser constants on the same validated domain.
For Poisson working responses,
`w*z^2=exp(eta)*(eta-1)^2+2*y*(eta-1)+y^2/exp(eta)`.
On the existing predictor band, the first term's extrema are at the endpoints
and at eta=-1,1, giving an upper bound of 36. The other terms are at most
6 and 64 for responses in [0,2]. Hence `z'Wz<=128*n`, tightening the earlier
`512*n` envelope without changing the domain. The profiled residual sum of
squares is no greater than this working sum.
New coefficient and mode enclosures must
remain in the working-link domain before the next pass.

The initial GLM and every covariance root are certified. Binomial fixtures use
640 initial fraction bits; Poisson slopes start with 768 and Poisson crossings
with 832 for their longer finite sequence and the crossed inverse's wider
arithmetic enclosures. The 768-bit crossing trial failed the final contraction
certificate and is diagnostic only. An earlier slope trial that kept 832 bits
throughout all passes timed out and is also diagnostic only.
Successive passes reduce the arithmetic precision by 128 bits to a floor of
256. Protected retained modes are rescaled with outward rounding error, and
the existing coefficient and mode enclosures continue across that rescaling.
Public interval centers and solver tolerances follow the current precision.
The recorded pass trace includes its fraction bits.
Early covariance optimization uses a protected 256-bit copy of the working
moments. Before any working root, coefficient/mode update or stopping decision
is accepted, it switches back to that pass's original full-precision moments and
re-evaluates the complete certificate. Early iterate errors do not replace
or enter the final point enclosure; all final evaluations charge their own
input and arithmetic errors. Their enclosures flow
through the complete finite PQL sequence. Each stopping interval must lie
strictly on one side of zero for
`sum((eta_new-eta_old)^2)-1e-6*sum(eta_new^2)`; hitting the iteration cap is failure.
The reported ML coefficient covariance includes nlme's final `n/(n-p)` adjustment.
There is no PQL likelihood slot. The R harness follows the MASS glmmPQL sequence,
independently refining each nlme ML covariance fit and checking every pass,
including stopping. Unrefined glmmPQL discrepancies are retained separately.

The evidence ledger, scenario register and gate determine which combinations have
actually completed their native certificate and R comparison. A compiler,
preflight or conditional-only success is never counted as a complete fit.

## Reproducing a recorded check

The R drivers require jsonlite, lme4, numDeriv, MASS, nlme and geepack.
The recorded environment uses Go 1.26.4 (linux/amd64), R 4.4.3,
jsonlite 2.1.0, lme4 2.1.0, numDeriv 2016.8.1.1, MASS 7.3.64,
nlme 3.1.167 and geepack 1.3.13.
From the client repository, with `P5_SCRATCH` set to an absolute writable scratch directory,
build the opt-in binary and run one case per watchdog command:

```sh
GOMAXPROCS=1 CGO_ENABLED=0 go -C ../dsVert/inst/dsvert-mpc test -c \
  -tags dsvert_p5_test -o "$P5_SCRATCH/p5-l.test" ./internal/mpc
python3 tests/p5-run.py "$P5_SCRATCH/l-glmm-binomial-slope-2" -- \
  Rscript ../dsVert/tests/p5/test-outer-fit.R "$P5_SCRATCH/p5-l.test" \
  "$P5_SCRATCH/l-glmm-binomial-slope-2/fixture" glmm binomial 2 slope
```

The mixed-model arguments select `glmm` or `pql`, `binomial` or `poisson`,
two or three owners, and `slope` or `crossed`. For GEE, use
`test-fitted-gee.R BINARY FIXTURE FAMILY OWNERS CORRELATION`, where correlation
is `exchangeable`, `ar1` or `unstructured`. Use a fresh output directory for
each attempt. The watchdog limits the whole R/native tree to one core, low
priority, 2 GB and 885 seconds. The ledger importer qualifies only completed
native certificates with passing R comparisons and the required resource record.

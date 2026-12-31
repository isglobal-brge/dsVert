# Step J: general Gaussian mixed designs

Step J is partial. These additions generalise Gaussian mixed models; they do
not establish general nonlinear GLMM, PQL, private multinomial, guarded Cox,
or correlated nonlinear GEE fits. They remain unregistered test compilers.
The engine entry dealer is unchanged and piece A remains deferred.

`TestMixedDesignFile` accepts a numeric model matrix with an explicit owner
for each column. Factor contrasts are columns of R's model matrix. Random
effects are either correlated intercepts and slopes within groups, or two
crossed random intercepts. Groups may have different sizes, crossings need
not be complete, and fixed columns need not be centered or orthogonal to the
random design. These tests require full-rank fixed columns and an interior
positive definite random covariance; alias handling and variance boundaries
remain pending. No signed-column transformation or balanced-variance identity
is used. The random slope and group indicator may be held by different owners.

The synthetic validator applies the existing Gaussian subset rule to each
group and each nonempty crossing cell: at least `max(5,3*p)` people and at
least five at either value of a two-valued fixed column. Empty cells have no
nonempty subset to admit; their zero linear moments remain in the Gram matrix.
This is input validation in a synthetic harness, not a production
admission protocol. Small cells require the still-pending protected route.

Each binary64 input is represented exactly as a dyadic rational. Owner-local
factors form columns of `[X Z y]`; a slope column includes a group indicator
at the group owner and the numeric slope at its owner. The existing keyed
chain releases the upper triangle of the admitted Gaussian Gram matrix.
Every owner keeps its key in the chain, including owners with no term in a
particular moment. Bounds and integer scales are derived by the test compiler.
No row or nonlinear group quantity is released. Subsequent public optimization
reuses these linear moments and sends no new model traffic.

Write the relative random covariance as `G` and residual variance as `s`.
The covariance of y is `s*(I+Z G Z')`. With `K=G^-1+Z'Z`, Woodbury gives

```
[X y]' V^-1 [X y] = [X y]'[X y] - [X y]'Z K^-1 Z'[X y]
beta = A^-1 b
SSE = c - b' A^-1 b
s = SSE/(n-p)
-2 log L_REML = log|G| + log|K| + log|A|
               + (n-p)*(log(s) + 1 + log(2*pi))
```

Here V denotes `I+Z G Z'`, and A, b, c are the blocks of the displayed
matrix. Correlated slopes use a repeated unrestricted positive definite
2-by-2 G block. Crossings use separate diagonal variances for the two factors.

`mixed_interval_test.go` differentiates these expressions analytically through
second order using rational intervals. Every operation rounds outward to
bounded-size dyadics. LDL inversion has no square roots and checks positive
pivot intervals. Log uses range reduction and 96 odd atanh terms. On
`|z|<=1/3`, its tail is at most
`2*(1/3)^193/(193*(1-1/9))`; rounding errors are also included. Tests check
analytic derivatives and differentiated inverse identities.

Public optimization starts at variance ratios one and covariance zero.
Damped Newton uses interval centers as search approximations. It never uses
an R fit as a start. A small step alone cannot accept a result: a fresh
interval evaluation encloses the complete Hessian on a ball of radius
`2^-90`, and `fixed.NonlinearCertificate` checks the exact inverse residual,
score enclosure, contraction and self-mapping condition. LDL checks strict
positive curvature throughout the same ball. This certifies an interior
stationary solution and local minimum, not a global variance-boundary search.

The beta, variance, covariance and likelihood intervals are then evaluated
over that entire ball. Conversion and square-root residuals bound the final
coefficients, variance components and SEs. Exact inputs and chain arithmetic
introduce no numerical error; the public interval calculation, including
conversion, is charged once under solver-conditioning in the complete budget.
The inverse Hessian in the root proof is not used as the fixed-effect
covariance; the latter comes from `s*A^-1`.

`test-mixed-design.R` uses five fixed columns (two numeric covariates and a
three-level factor), 240 rows for correlated slopes, and small complete or
incomplete unbalanced crossings. Both owner rosters are required. The R
reference independently refines lmer's own REML deviance with Richardson
derivatives, starting only at lmer's estimate. Raw lmer discrepancies remain
separate. A reference discrepancy alone never constitutes a certificate.

Pending work remains explicit: general binomial/Poisson Laplace designs and
correlated slopes; Poisson random slopes; nonlinear crossings; arbitrary PQL
working designs; private multinomial covariates with the person-level guard
for three/four classes; arbitrary guarded Cox designs; nonlinear exchangeable,
AR1 and unstructured GEE. Public cluster/wave structure is the conservative
first GEE target allowed by the specification; private permutations remain
pending too. Gaussian evidence must not mark any of those cases complete.

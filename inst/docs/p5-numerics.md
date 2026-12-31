# Phase 5 numerical certificates

The engine implements secret sign/integer/fraction reduction for exp/exp2 and
leading-bit normalization for log/log2. The public graph carries exact rational
ranges, coefficient and conversion errors, every intermediate integer scale,
and the worst-case error of each truncation. Field sizing traverses that graph.
Only the sign, mantissa and exponent shares determine the answer; they are not
opened to select a schedule.

The corrected Aly–Smart exp table and printed rational log table remain the
first choices. When their proved approximation floors prevent a tighter budget,
the scheduler increases precision and the public Horner degree using the series
in [DLMF 4.2.19](https://dlmf.nist.gov/4.2.E19) and
[4.6.1](https://dlmf.nist.gov/4.6.E1). Whole-interval remainders include dyadic
coefficient rounding. `Wire.Terms` binds the selection in the plan.

An input wire's optional `ErrorBound` measures its distance from the mathematical
input. Bit operations act on the represented integer; a separate mean-value
bound propagates that uncertainty across sign and exponent boundaries. The
scheduler adds half an ulp for nearest owner quantization at the selected scale.
Log uncertainty must remain strictly above zero. If upstream uncertainty alone
exhausts the requested budget, the caller must refine its upstream computation.

`NonlinearCertificate` complements the linear residual certificate. The caller
must prove a Jacobian enclosure throughout a declared ball around the estimate.
For `T(x)=x-B*F(x)`, the library computes a contraction bound `q<1` and a center
residual `eta`. The condition `eta/(1-q)<=radius` proves a unique root within that
distance. A Neumann bound encloses the inverse at the root and its diagonal
square roots. This covariance interpretation applies only when the inverse
Jacobian is the model's covariance; sandwich covariance needs its own graph.
These are public synthetic certificates, not a way to disclose private matrices.
`NonlinearObjectiveError` uses the objective's own gradient and whole-ball
curvature enclosure to bound likelihood/deviance error at that root. An exact
synthetic polynomial test passes the assembled coefficient, SE and objective
budget; its zero chain/input contributions apply only to that analytic fixture.

Whole-fit assembly requires every named error contribution: input quantization,
local factors, chain reduction, MPC arithmetic, approximation, solver conditioning
and release conversion. Missing contributions cannot pass; unrecognized ones
are rejected instead of silently discarded. Binary64 release error is separate.

Milestone 4 remains incomplete for actual protected fits. Family graph builders,
whole-neighborhood conditioning bounds on protected information, and complete
entry/exit and release error accounting have not been supplied. A scalar bound
or a conditional solver theorem does not establish those missing contributions.
# Breslow family enclosure (step D)

`fixed.BreslowCertificate` supplies a whole-ball Jacobian enclosure for fixed
risk sets, including Breslow ties, strata and start-stop intervals. If every
covariate has magnitude at most X, the total weighted event count is at most D,
and the coefficient ball has infinity radius r, its information changes in
infinity norm by at most 8 D p^2 X^3 r. This follows from the third central
moment of each risk-set distribution and |x-E(x)| <= 2X. The likelihood's
entrywise absolute curvature sum is at most 4 D p^2 X^2. No sampled Hessian or
finite-difference evidence replaces these bounds.

The caller must supply proved centre-point information, score and likelihood
evaluation errors. The function transports those errors to the certified root,
inverse, standard errors and objective using the existing rational library.
It does not fill missing entry, exit, local-factor or release contributions,
and does not implement the influence guard or certify the plaintext Cox oracle
as a protected fit. `TestBreslowWholeBallCertificate` covers a tied-event exact
root, an excessive residual and an uncontractive ball.

# Conditional small-group Laplace kernel (step G)

The opt-in native fixture has four groups of three people, a supplied intercept
in [-1/4,1/4], and supplied random-intercept precision 16. Group outcome sums
travel through the chain and the retained entry dealer. Eight fixed Newton
steps, exp, reciprocals and the log determinant run on authenticated shares.
Only the aggregate conditional likelihood leaves the engine. Binomial and
Poisson checks use `glmer(nAGQ=1)`'s conditional deviance function at the same
parameters. This is **not an outer fit or a coefficient/SE certificate**.

On the declared mode interval [-1,1], the conditional Hessian is at least 16
and its derivative has magnitude at most 12. Since |score(0)|<=9, the mode has
magnitude at most 9/16. Newton's error obeys e_next <= 3 e^2 / 8. Its first
iterate has magnitude at most 9/16 + 3(9/16)^2/8 < 1 and later errors decrease,
so all exact iterates stay in the declared interval. Using the weaker initial
error bound one gives (8/3)(3/8)^255 after eight steps. The graph separately propagates
every arithmetic and transcendental error; errors are rounded upwards to dyadic
bounds to keep compiler memory bounded. The likelihood's derivative in the mode
has magnitude at most 40 on this box. The final bound includes that residual,
the Poisson log-factorial total, and release conversion. No group mode, score or
likelihood is released. PQL, crossed effects and complete fitted GLMM certificates
remain pending.
Log graph input ranges include upstream arithmetic uncertainty at both endpoints;
positive lower endpoints are rounded down before conversion to an integer band.

# Multinomial numerical fixtures (step G)

For three classes the log normalizer uses the finite expansion
log(3) - sum(k=1..14) ((2-exp(u)-exp(v))/3)^k/k, expanded as a two-dimensional
tensor. On |u|,|v|<=1/8 its geometric argument has magnitude at most 2/21.
Differentiating its exact rational coefficients supplies the score and final
information. Function, first derivative and second derivative tails are bounded
over the entire box. Local 72-bit factors use a fixed Taylor schedule with an
explicit remainder, and exact lane sums add no numerical reduction error.
The final coefficient ball must remain inside this box.
The intercept factor is constant across people, so the slope owner reduces its
local factors before forwarding the tensor totals on the existing keyed chain.
Only aggregate score, information and likelihood terms are opened. The
three-owner fixture keeps every owner's key in this chain.

The four-class fixture is intercept-only. Each person's class exponentials enter
the engine; one reciprocal per person and pass remains protected until aggregate
probability sums are released. Equal row designs permit information to be formed
from those aggregate sums without further protected products. Final logs run in
the engine. This exercises the fallback schedule, not general covariate support.

Both builders use the existing contraction and objective certificates. The
information variation is bounded by 8 n p^2 r, from bounded third central moments
of one-hot covariates. The certificate includes evaluation errors, inverse and
square-root errors, and final likelihood conversion. The combined perturbation
is charged once in assembly. Entry/engine dealers, absent admission and influence
guards, and reference discrepancies remain explicit in each result. Nothing here
registers or authorizes a production family.

# Scale GEE guard normalization (step G)

For the 800-row, 200-cluster fixture, divide weights by the public power of two
16 before entering the guard. Then I becomes I/16, its inverse M becomes 16 M,
row moments are divided by 16, and fourth moments by 256. Consequently h and S
are identical to their unnormalized values. Weight approximation errors scale
with the same divisors, and entry quantization is charged at the new precision.
The compiler increases f from 48 to 60 for this public row count and includes all
reciprocal intermediate and mask bounds in field sizing. The k=5 and tau=1/2
predicate, determinant band and 18-step reciprocal schedule are unchanged.
This changes only the synthetic guard compiler, not production admission.

# Interior Laplace fitting fixture (step H)

`TestGLMMFitFile` adds outer Newton optimization in `(beta, v)`, where `v` is
the random-intercept variance. The test domain is four groups of 64 people,
`|beta| <= 1/16`, `1/128 <= v <= 1/16`. Binomial group sums are in `[24,40]`;
Poisson sums are in `[52,76]`. These are explicit synthetic test domains, not
new restrictions or accepted cases in the package. Entry and preprocessing
retain the test dealer. Admission, an integrated guard, PQL and crossed effects
are outside this fixture. Only six aggregate objective/score/information
components leave each engine pass; group modes and group contributions do not.
Each pass has its own planned, single-use release names.
Public starts are `(0,1/64)` for binomial and `(-1/128,5/256)` for Poisson.

Write `lambda=1/v`, `eta=beta+b`, and `H=lambda+64*A''(eta)`.
The mode solves `y-64*A'(eta)-lambda*b=0`. Eight Newton steps start at zero.
For binomial responses, `H>=16`, `|H'|<=16`, and the initial mode error is at
most `10/16`. Thus `e_next <= e^2/2`; the root and all exact iterates lie in
`[-1,1]`. The weaker initial bound one gives `e_8 <= 2*2^-256`.
For Poisson responses, the score has opposite signs at `b=+-3/8`: use
`exp(5/16)>4/3`, `exp(-5/16)<3/4`, and `lambda>=16`. The root is therefore
inside that interval. On `|b|<=5/8`, `|eta|<=11/16`, so `1/2<exp(eta)<2`,
`H>=48`, and `|H'|<=128`. The Newton coefficient is at most `4/3` and the
initial error is at most `3/8`. After the first step, the root plus its error
has magnitude at most `3/8+3/16<5/8`. Subsequent errors decrease, and the same
`2*2^-256` bound covers eight steps. Arithmetic errors are propagated separately
through the bounded graph, including every rescaling and public constant.

The 192-bit graph uses degree-64 Taylor exp with remainder
`9*|eta|^65/65!`. Log uses the centered atanh series through power 191,
with tail `2*q^193/(193*(1-q^2))`. Its public center is normalized to
`[1/2,1]` before evaluating the rational log oracle; powers of two use the
existing certified log(2). Nine-step Goldschmidt reciprocals retain their
whole-band bounds. Bounds rounded to 512-bit dyadics are always rounded up.
Field sizing includes residual squares at fraction `4*f`; every compiled
graph must also pass the existing intermediate and integer-mask checks.

The marginal objective per group is
`y*eta-64*A(eta)-lambda*b^2/2+(log(lambda)-log(H))/2`.
Implicit differentiation of the mode supplies its first two derivatives;
the graph evaluates the analytic score and information in `(beta,v)`.
The Poisson log-factorial total and its oracle error are included.
For the enclosure, the following deliberately loose bounds hold throughout
the public box: the first three variance derivatives of lambda are at most
`2^14, 2^22, 2^31`; link derivatives through order four, multiplied by 64,
are at most `2^11`; mode derivatives of orders one, two and three are at most
`2^8, 2^24, 2^42`. The corresponding derivatives of H are at most
`2^20, 2^36, 2^54`. Substitution in the differentiated objective bounds its
third partial derivatives, its curvature sum, and each output's derivative
in the mode by `2^60` per group. Thus mode error contributes at most
`2*2^-196` to each output, and a radius-r two-dimensional ball contributes
at most `4*groups*2^60*r` to the information infinity norm.

At convergence the existing rational nonlinear certificate checks the
inverse residual, score enclosure, contraction, covariance and standard-error
bounds. The ball must stay strictly inside the parameter box. The objective
uses the same root enclosure and its curvature bound. Binary64 conversion and
square-root errors are added explicitly. The result is a certificate for an
interior stationary fit in this ball, not a global variance-boundary search.
Only a completed R comparison and complete passing certificate earn a result
in the measurement ledger; failed and unfinished attempts remain unpriced.

The R comparison uses `glmer(nAGQ=1)` with `tolPwrss=1e-12` and BOBYQA
`rhoend=1e-12`, followed by three Newton refinements of its own deviance using
`numDeriv` Richardson derivatives. Covariance is twice the inverse deviance
Hessian, with the variance-component SE transformed from standard deviation
to variance. The reference never uses the protected estimate as its starting
point. Unrefined glmer discrepancies are retained separately. This follows
[lme4's documented Richardson check](https://lme4.github.io/lme4/reference/convergence.html)
for its finite-difference gradient and Hessian. It is explicitly a refined
glmer-deviance reference, not a claim that the unrefined glmer SE met 1e-8.

# Multinomial covariates across owners (step H)

The same three-class tensor now accepts multiple columns with explicit owner
assignments. Each owner evaluates its local partial predictor for each tensor
term. Derivative covariates multiply only that owner's factor, and products
of varying factors from different owners are summed on the existing keyed
chain. Owner-local reduction remains available when only one owner's factors
vary by row. An owner with no columns contributes integer one and still keeps
its key in the chain; it does not add a rounded exponential factor.

For `a` owners with columns, a tensor term has `a` rounded exponential factors
and one rounded coefficient. If each exact factor is bounded by M and each
factor's absolute error is at most u, the product error is bounded by
`(M+u)^a-M^a`. Coefficient rounding contributes `u*M^a`; coefficient magnitude
times product error is added, with derivative powers for score/information.
The tensor tail and nonlinear root/covariance certificate are unchanged.
Every covariate in these fixtures is in `{-1,0,1}`, and the l1 coefficient
ball for each nonbaseline class must remain inside `1/8`.

The new fixture has 120 rows, an intercept and two varying covariates, with
those covariates at different owners. The three-owner layout has one column
per owner. This is a numerical extension, not completion of general
multinomial support: private cohort admission, the integrated protected guard,
arbitrary covariate ranges and non-intercept designs for four or more classes
remain pending. No new production release is authorized.

# Balanced PQL working fits (step H)

`pql_fit_test.go` and `test-pql-fit.R` cover a separate binomial PQL fixture,
with four groups of 64 people and response proportions `q=1/2 +/- 1/8`,
two groups of each sign. The symmetry and group sizes are explicit synthetic
input conditions, not new production admission rules. This is a complete
finite PQL fit for this design, not a general weighted mixed-model solver.
It follows [MASS's repeated working-lme fits](https://stat.ethz.ch/R-manual/R-devel/library/MASS/html/glmmPQL.html).

Write each protected group predictor as `eta=c*(q-1/2)`. The pooled initial
binomial GLM gives `c=0`. At a working fit, `mu=logistic(eta)`,
`w=mu*(1-mu)` and `z=eta+(q-mu)/w`. Symmetry makes the weights equal and the
group working means opposite, so the fixed intercept is exactly zero.
Let `m2=mean(z^2)` and `zd=mean(z*(q-1/2))`. The exact Gaussian ML solution is

```
sigma2 = 64/63 * mean(q*(1-q)/w)
v = m2 - sigma2/(64*w)
c_next = 64 * zd * v/m2
```

The within-group covariance eigenvalue is `sigma2/w`; the group-mean
covariance is `v+sigma2/(64*w)`. Maximizing in these two positive coordinates
gives the within residual sum of squares divided by `N-G`, and the mean of
the squared group means, respectively. Their transformation gives the displayed
ML solution and BLUP update. The implementation requires the variance interval
to stay positive; it does not substitute these formulas at a boundary.

The fixed-effect variance is `m2/G`. The reported SE additionally includes
the default [nlme summary adjustment](https://stat.ethz.ch/R-manual/R-devel/library/nlme/html/summary.lme.html),
so its squared value is `m2/4 * 256/255`. `glmmPQL` reports no log-likelihood;
the result therefore has `loglik=null` and `objective_defined=false`.

Five global moments leave the protected engine: sums of w, the within residual
dispersion expression, z squared, z times the centered group proportion, and z.
No group predictor, working response, mean or weight is released. The group
response sums enter through the existing keyed chain and explicit test dealer.
Engine preprocessing is also a dealer and is excluded from these prices.

Every exp, reciprocal, multiplication and truncation uses the existing bounded
192-bit graph. The public domain `0<=c<4` gives `|eta|<1/2`,
`1/3<mu<2/3` and `1/5<w<=1/4`; the same series and Goldschmidt enclosures as
the Laplace fixture apply. Error in c from earlier fits is charged as input
uncertainty. Exact rational intervals propagate the five aggregate errors
through the ML formulas. Intervals are compressed outwards to dyadic bounds
before the next pass. Binary64 conversion and square-root errors are included.

The glmmPQL stopping rule reduces exactly to
`(c_next-c)^2 < 1e-6*c_next^2`. Both sides carry their intervals: continue only
if the difference is strictly positive, stop only if strictly negative, and
fail if unresolved. Both rosters stop after three fits. The certificate covers
this finite sequence and its decisions, rather than a putative PQL likelihood
optimum. Against `MASS::glmmPQL`, retaining default niter/stopping and tightening
only nlme optimizer tolerances, discrepancies are at most `6.35e-16` for the
intercept, `2.88e-9` for the two variances, and `1.43e-9` for the adjusted SE.
General PQL covariates, nonsymmetric/unbalanced groups and crossed effects
remain pending, as do production admission and the integrated guard.

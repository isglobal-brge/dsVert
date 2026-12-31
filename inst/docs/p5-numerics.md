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

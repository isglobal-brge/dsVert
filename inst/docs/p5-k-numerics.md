# Step K: general nonlinear numerical work

All code described here is tagged `dsvert_p5_test` or belongs to the standalone
R test harnesses. There is no registered endpoint. Entry retains the explicit
test dealer and piece A remains deferred. No production accepted case changes.
A conditional kernel certificate must never be treated as a whole-fit certificate.

## Shared protected algebra

The step-J owner-local compiler is shared without changing its Gaussian
moment releases. Nonlinear working designs instead use its row factors for C1
and enter the resulting shares through the test dealer. No random-effect block
or nonlinear group quantity is released. General numeric designs retain exact
dyadic encodings and explicit column ownership.

The dense protected inverse uses LDL, with a declared positive spectral band
`lower I < A < upper I`. Every Schur complement and pivot has the same bounds.
From the diagonal identities for `A=L D L'` and `A^-1=L^-T D^-1 L^-1`, entries
of both L and L^-1 are bounded by `sqrt(upper/lower)`. A rational power-of-two
upper bound avoids a rounded square root. Rebounding retains all propagated
arithmetic errors. These public domain declarations are checked on synthetic
inputs; they are not a production admission implementation.

The working solve and guard also have a residual-certified matrix-Newton
inverse. Scale A by a public power of two U; for B=A/U, a=lower/U,
Y starts at I and rho bounds ||I-BY||2. The exact update Y(2I-BY) squares
the residual. With input perturbation dB and matrix-product rounding r,
the implemented update uses the outward bound
`rho_next = rho^2 + ((1+rho)/a)^2*dB + ((1+rho)/a)*r + r`.
Here dB is dimension times the largest entry error and r is dimension squared
times one fixed-point ulp. Thus each inverse entry has error at most rho/lower.
The final inverse is symmetrized with its averaging error retained. This
numerical enclosure permits smaller precision than naive entrywise LDL error
propagation; it changes no protocol, release rule or production parameter.

The numerical graph includes fixed-point multiplication, truncation and the
existing Goldschmidt reciprocal. Its complete intermediate bounds determine
field size. Guard comparison/truncation widths are also charged, including
when a functional test's graph consists only of constants. Native inverse
checks compare with independent rational interval inversion.

The person-level guard implements the specification's top-four fallback at
k=5 and tau=1/2. Leverages, information and its inverse remain protected until the guard decision. Each
leverage receives its numerical upper error and an outward margin on reduction
to 32 fractional bits. The engine selects and sums the largest four and
compares strictly with 1/2. Protected class-count and cohort-count conditions
join the same bit. No fitted quantity is released on refusal. Functional
checks cover ordinary values, equality at the threshold and a rare class,
with two and three owners. This is functional implementation evidence only.

## Conditional mixed working systems

The current general mixed kernel performs one penalized weighted solve at
supplied public covariance and coefficients and supplied protected random
modes. It supports nonorthogonal numeric X, correlated random intercept/slope
blocks, and complete or incomplete unbalanced crossings. It computes the
canonical binomial or Poisson working response through the protected row
predictor, then the joint `[X Z]` weighted normal equations. Only fixed-effect
working coefficients and their conditional covariance diagonal leave.

Exact synthetic design Gram inequalities verify the declared spectral band
for every working weight in its band. Outward graph errors cover exponentials,
reciprocals, products, the dense solve and final conversion. Precision increases by 64 bits when the public graph or output bounds require
it; these checks run before native evaluation.
The exponential term count grows until its Taylor integral remainder is
below 2^-(f+32) at these larger precisions. The original 64-term schedule for existing 192-bit
Laplace fixtures remains unchanged.

These checks do **not** fit the Laplace covariance parameters, certify the
conditional modes, iterate PQL, or certify either complete nonlinear fit.
The R reference is the same conditional penalized weighted normal equation.
General outer GLMM/PQL fitting remains pending.

## General private multinomial

The synthetic compiler accepts general bounded numeric columns, owner mappings,
three or four classes, and a private eligibility vector at each owner. C1
intersects eligibility and forms row class exponentials from owner-local
predictors. The same resulting mask gates every score, information contribution,
class count and person-level leverage. The declared test domain requires the
eligible design Gram to exceed 16I and every class logit to stay in [-1/2,1/2].
For K<=4 this implies W>=I/64, so information exceeds I/4. These are explicit
synthetic numerical-domain assertions, not a production admission protocol.

Each person's information block includes all nonbaseline classes. Its leverage
is `trace(I^-1 I_person)`; classes are not separate people. The protected dense
inverse and top-four comparison run before the first score, on every subsequent
iterate, and before the final release. The combined bit also checks protected
class counts >=5 and cohort size >=max(5,3p(K-1)). Counts and leverages are not
released. The guard does not release its inverse. **After a successful guard,
the numerical fit releases global score and information**, as used by its
public Newton solver; final likelihood is released only on the last pass.
The post-guard information determines the usual fitted covariance. This data
flow is tests-only and must not be described as hiding fitted information from
a successful fit's recipient.

The local exponential uses fixed-size dyadic Taylor arithmetic at f+64 bits:
160 terms contribute at most 320 rounding ulps, plus `3/(2^161*161!)` on the
whole predictor band. Symmetric information products are computed once. The
final log chooses enough odd atanh terms for an explicit 2^-160 tail. All
factor, entry, product, reciprocal, truncation and log errors propagate through
the graph. No likelihood logs are computed during score-only iterations.

The whole-fit contraction certificate uses the final aggregate score and
information, their evaluation bounds, and the categorical third-derivative
bound 8n per coordinate triple on |x_j|<=1. A fixed radius 1e-16 covers the
Jacobian variation and a unique root; the root distance, inverse error, SE
conversion and likelihood error must meet the existing complete budget.
Public Newton stopping is only a candidate, never acceptance by itself.
The graph propagates source errors jointly into score, information and objective.
The assembled budget records their combined effect under solver conditioning;
zero entries in the other accounting slots do not mean transcendental or
fixed-point evaluation was exact.
R starts from nnet::multinom and independently refines the same softmax score;
raw nnet discrepancies are retained.

## General Cox

Numeric columns have explicit owners; risk masks remain with the outcome
owner. C1 supplies protected risk-set zero, first and second moments for
Breslow or Efron, including strata and start-stop representation. The current
numerical harness uses global Newton score/information passes and a final
range-reduced log pass. Coefficients start at zero and never use R iterates.
The same categorical-moment root certificate applies to the partial likelihood.
The current compiler integrates the weighted-row guard of specification
37--39: `w_i = exp(eta_i) sum_e d_e mask_ei/R_e` and
`h_i = w_i x_i' I^-1 x_i`. Efron uses its fractional death masks in the
same expression. The risk masks and local exponentials are the same inputs
used by the likelihood; neither weights nor the guard inverse are released.
The top-four test precedes every score/information release and the final fit.
A refusal releases no fitted values. The test domain asserts that zero-predictor
information exceeds 3I; bounded logits imply information exceeds I throughout
the band, by the variational identity for weighted covariance. This is a
synthetic domain check, not production admission. Earlier unguarded numerical
trials remain labelled as such in the evidence ledger.

## Public-structure nonlinear GEE

At supplied beta and working correlation, the compiler forms protected scaled
designs and Pearson residuals. For binomial, with a=exp(eta/2),
`xt=a*x/(1+a^2)` and `rt=y/a+(y-1)*a`. For Poisson,
`xt=a*x` and `rt=y/a-a`. C1 forms the owner-local exponential product;
reciprocals and remaining row calculations stay protected.

For each public observed-wave pattern, interval LDL inverts its public
correlation submatrix. The engine sums the global estimating equation,
bread, cluster-score outer products, Pearson wave-pair moments and squared
Pearson residuals. No cluster score or row residual is released. Outward
bounds cover these aggregate calculations and conversion. Exchangeable,
AR1 and unstructured matrices use the same path and validate their public
structure. The R reference independently evaluates these equations and the
cluster sandwich. This is a conditional kernel comparison, **not** a geeglm
fit, fitted-correlation certificate or protected private-structure implementation.

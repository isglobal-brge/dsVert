# Aggregate release contract

Custodians apply `nfilter.tab`, `nfilter.glm` and `nfilter.subset` at admission
and release. Before any cross sum of a fit, each custodian also refuses a plan
in which fewer than `nfilter.subset` people would determine a coefficient of
its own columns: the k - 1 largest leverages of its block with the intercept
sum to tau or more. Client preflight checks are advisory. A refusal invalidates the
server session and prevents the partial aggregate from being returned.

Canonical GLMs release aggregate scores and information matrices at client
chosen coefficients. Gaussian and penalised least squares may release X'X
and X'y. Mixed models may release variance components and guarded group sums.
GEE may release sandwich components; survival models may release aggregate
scores, information and likelihood quantities. Weighting and imputation keep
row-level weights and generated records within the federation.

No release endpoint may return a row vector, a raw peer column or random-effect
predictions. Counts and grouped sums require every positive group size to meet
the custodian threshold. Transport encryption is not permission to send a raw
row vector to another custodian.

The development branch still requires complete family-level validation of
this contract. The implementation report lists the outstanding paths.

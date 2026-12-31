# Nonlinear speed, step E

These measurements use the installed packages, real native workers and DSLite,
with BLAS and Go restricted to one thread and the benchmark process tree pinned
to one logical CPU. Other jobs shared the host. Wall time includes contention;
sampled process-tree CPU is only a lower bound and is not substituted for wall
time. Native-boundary timings include the R wrapper, not just Go execution.

## Profile observations

The merged baseline was sampled at pass boundaries. These are incomplete fits,
not prices or controlled speedup comparisons. Nonlinear samples use uncentred
designs: NB and ordinal have n=300, p=3; cloglog has n=300, p=2 and three periods.
The IPW sample covers the propensity stage. Logistic has n=300, p=5 and reached
the 840-second external deadline. Proposal, relay and native intervals overlap.

| Sample | Process seconds | Native boundary | Relay | Series proposals | Verification | Factor evaluation | R parsing/string self time |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| NB | 273.0 | 135.9 | 245.8 | 5.32 | 0.162 | 0.775 | 44.27% |
| Ordinal | 436.1 | 292.5 | 400.4 | 1.84 | 0.008 | 0.020 | 45.11% |
| Cloglog | 525.3 | 261.7 | 491.5 | 6.44 | 0.033 | 0.118 | 48.29% |
| IPW propensity | 289.6 | 130.3 | 202.5 | 1.15 | 0.010 | 0.001 | 44.51% |
| Logistic | 840.0 (capped) | 343.0 | 811.2 | 78.76 | 7.130 | 48.738 | 28.04% |

The last column sums `parse`, `paste0`, `regexpr` and `substring` in Rprof's
self-time sample. Relay includes those operations and the native boundary.
Repeated large-logistic admission alone relayed 2.557 GB in 2,997 calls in one
continuation; continuing a benchmark is not free.

## Changes and invariants

* The shifted local Clenshaw path keeps MPFR normalization, encloses conversion
  and recurrence error, and falls back to MPFR when the existing allowance is
  insufficient. A 60,000-evaluation, degree-160 microbenchmark fell from 1.724
  to 0.856 seconds. Maximum difference was 2.22e-16, within the sum of the
  existing bounds (4.08e-15). This is a kernel measurement, not a fit speedup.
* Identical three-owner series proposals and independent owner verification
  are reused only for identical kind, rectangle and tolerance.
* Cloglog slope scores are summed across periods while protected. Complete-
  cohort constants use existing guarded local totals; private cohorts retain
  every owner's eligibility factor.
* Released moments propose logistic/IPW and NB starts. Certified scaled-score
  contraction can accept an early BFGS step. Neither change authorizes a result
  without the final coefficient, SE and statistic checks.
* First-pass quantization is chosen against the existing component-error
  budgets. Precise propensity coefficients retain their tighter goal while
  information and deviance proposals use their own reported-error goals.
  A failed certificate still refines precision or continues optimization.
* Information output batches bound retained encrypted accumulators. The client
  restores the complete original total sequence and its component bounds before
  inference. No constituent of a summed total is released by splitting batches.

No protocol, coalition case, disclosure threshold or final acceptance bound was
changed. Existing certificate scope remains explicit: local floating-point and
transcendental arithmetic is not covered by a complete end-to-end proof.

## Reproduction and accounting

In dsVertClient, `tests/nonlinear-speed.R FAMILY N OUT P OWNERS` measures a fit;
the optional last argument is `uncentred` or `private`.
`tests/nonlinear-profile.R` adds inclusive boundary timings and Rprof summaries.
The n=300, p=5 fixtures use three ordinal categories and two survival periods.
`tests/catalogue-row3-continue.R` retains the established large-logistic fixture.
All R references and comparisons run after the protected fit. Ordinal references
use an analytic pooled score and Hessian, including weights and offsets.

Every invocation has an external deadline below 15 minutes. Continuations cache
only completed, verified public totals, bound to data, build and exact requests;
they repeat admission. An interrupted native check is not bypassed: fresh service
identities and matching are used. All failed, capped and repeated invocations
remain in the attempt ledger. A final invocation's elapsed time alone is not a
fit price. Traffic from interrupted runs can be a lower bound when the final
counter was not written.

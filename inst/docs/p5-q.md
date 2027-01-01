# Phase 5 Q: share-layer foundation and total kernels (incomplete)

Part 1 is **not complete**. Nothing is registered, no production route changes,
and no fitted-workload gate opens. The added code is compiled only with
`dsvert_p5_test`. The ordinary engine implementations remain available.
This document records implementation and functional checks, not a security
assessment or approval of the share-layer composition.

## Reusable arithmetic

`internal/cross/scale_fixture.go` wraps the guard's existing constructor,
encrypted uploads, masked and flooded returns, canonical ciphertext codec,
CRT reconstruction, two-owner local truncation and three-owner J3. The guard
keeps its previous parameter selection and lane checks. The new caller uses
`SharingProfile` with the section 1.5 public width: `2f + magnitude + 41 +
ceil(log2(cuts))` at two owners, and `2f + magnitude + 66` at three.
Every ordered cross term contributes to a shared product; no three-owner fold
is introduced. Owner-local products use the same masked-return operation.

Every vector carries an ideal interval and an exact rational error bound.
Products propagate both input errors and their cross term. Each cut adds one
ulp at two owners or three at three owners; subsequent cofactors propagate
that charge through the graph. Error bounds are rounded upwards on a public
dyadic grid to keep denominator growth bounded. The public truncation count
cannot be exceeded. Local input boxes and represented product magnitudes are
checked; totals also check centered field capacity. Integer public scaling
preserves precision exactly. Fractional public scaling takes a masked return
before its cut, including zero-containing public visit-pattern vectors.

Only complete vector sums have an opening API. Values reject JSON encoding
and print as a placeholder. Condensed product exits sum before returning and
cut only the aggregate. Ciphertext tiles are bounded by the existing slot
capacity. Whole-model memory planning and automatic fraction refinement remain
unfinished; callers currently declare the public precision and work budget.

The reciprocal follows M2's public Newton schedule. Its analytic residual
squares each step. The numerical recurrence charges denominator uncertainty,
rounded seed, both product cuts and accumulated iterate error. Local
exponentials use a public Taylor schedule with the integral remainder bounded
by `3^B B^L/L!` on `[-B,B]`; local rounded terms are charged separately.
There is no secret comparison, data-dependent reciprocal schedule or row opening.

## Family kernels

GEE has Gaussian, Poisson-log and binomial-logit supplied-parameter evaluators.
It implements the Pearson identities, a finite separable geometric series for
the binomial derivative, synthetic public cluster and visit keys, the exact A4
interpolation polynomial for unequal exchangeable cluster sizes, score, bread,
meat, and correlation/scale totals. Eligibility stays shared. AR1 and
unstructured use the inverse for the complete/public observed visit pattern.
Private clusters and private patterns retain the engine route. The initial
binomial derivative compiler retains the existing narrow predictor domain;
a general range compiler has not been added.

AR1 emits only A3's lag-one correlation products. The existing R-matching
fitted-correlation code uses all pair distances. Consequently **fitted AR1
correlation remains on the engine route**; a lag-one ratio is not substituted
for `geeglm`. The supplied-correlation score and sandwich are separately tested.

The multinomial evaluator accepts any K>=2, forms separable exponentials,
uses the public-box Newton reciprocal, and computes class-major score and
information totals. Two- and three-owner numerical fixtures exercise K=2,4,5.
The current compilers still repeat ciphertext uploads and have excess row
products; these kernels are not the complete A2/A5/M3 upload-reuse schedule.

## Validation and release boundary

`test-scale-totals.R` compares supplied-parameter totals with independently
written pooled R equations. The fixture includes a factor design without an
intercept, unequal cluster sizes and privately omitted visits. These are **not
fits by geeglm or nnet**, and do not establish coefficient, robust-SE,
correlation or scale agreement at a fitted root. Each output explicitly has
`whole_fit_certificate=false`, `guard_integrated=false`, and
`production_release=false`. The client continuation runner checkpoints only
completed comparisons and fingerprints the binary, harness and input. It never
saves random masks, keys or share sessions.

Native tests cover both rosters, signed slot and condensed products, public
zero/fractional factors, reciprocal enclosures, every A4 interpolation point,
engine routing and named owner-box, product-magnitude, cut-budget and duplicate
visit refusals. Rare-class admission, fitted-model refusal fixtures, whole-fit
certificates, general-range adaptation and final guard integration are pending.

The exact guard's H8 specifies the band's rho and explicitly excludes exact
per-person weighted leverage. Q does not invent a replacement. A complete fit
must connect the specified guard coverage at its final parameters before any
model-release claim. The existing guards and engine routes are unchanged.

## Prices and remaining review

`p5-q-results.json` separates measured total evaluations and S2/S3 component
prices from **unmeasured complete fits**. It records unsuccessful diagnostic
attempts as such. Product samples at n=1,000/10,000/100,000 are not multiplied
into completed-fit claims. In particular there is no completed n=100,000,
p=20 GEE or multinomial price, and the design's 2-8/10-15 GB forecasts have not been
confirmed or refuted by these component measurements. The 2 GB and 885-second
watchdog applies separately to every recorded command on one CPU.

The section 1.7 items remain for outside review: lone-server behavior on the
share layer; flooding of masked key-owner returns at scale; Newton input-box
enforcement; correlation-total releases; and public correlation/scale parameters
at each iteration. No accepted case is added or widened. Cox C1-C2 and later
parts of the scale addendum are untouched.

Measured component prices below include fresh keys, synthetic additive input
entry, one S2 vector product, its S3 cut, and a single total opening. MB are
decimal; seconds are elapsed within the native process. These are not fits.

| Slots | Two owners: native MB / s | Three owners: native MB / s |
| --- | ---: | ---: |
| 1,000 | 8.964 / 0.331 | 32.410 / 0.529 |
| 10,000 | 15.281 / 0.590 | 53.434 / 1.352 |
| 100,000 | 84.681 / 3.583 | 283.349 / 9.655 |

At 100,000 slots, the product/cut alone uses 76.735 MB (two owners) or
260.763 MB (three), about 767/2,608 bytes per person-product. This isolated
product does not amortize uploads as the guard's approximately 400-byte
forecast unit does. The six-price process uses 16.143 wall seconds, 15.701 CPU
seconds and 380,203,008 bytes peak RSS. Its exact source is commit f6103df.
The 18 completed total comparisons have maximum pooled-R discrepancy
8.53e-14; this is not a fitted-root certificate. Nine earlier comparisons are retained separately: six predate the corrected
correlation exits and three were repeated to pin archived source provenance. The later
exits open no correlation moments for independence and one combined lag-one
moment for AR1; unstructured retains its named pair totals.

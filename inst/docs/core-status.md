# Step 2c: protected models and joint admission

The draft-3 step-17 path connects Gaussian GLM, correlation, PCA, ridge and
Gaussian lasso to the protected cross sums through DataSHIELD. Both owners
check complete aligned inputs and their local category counts, and bind the
expanded model to the federation. Factors, local transforms, cross-owner
interactions, positive weights and offsets are supported. Missing values and
subsets now use the masked joint-admission phase described below.

`inst/dsvert-mpc/internal/cross` implements per-owner/per-plaintext-lane keys,
CRS-derived public polynomials with private error sampling, seeded coefficient
uploads, independent nonzero check multipliers, full-polynomial probes,
independent zero encryptions, Lattigo reply packing, flooded coefficient
contributions, exact BGV scalar conversion and signed CRT reconstruction.
All polynomial arithmetic uses Lattigo 6.2.0. Scalar and serialization code does
not implement lattice arithmetic. Reconstruction returns no partial totals
when any check, probe, shape or integer-bound check fails.

`cross_session.go` binds this arithmetic to the existing native federation.
Both owners agree on a plan; roles, variables, upload order and target
coefficients are fixed by that plan. A share requires an authenticated message
from its evaluator. The local admission interface checks subset/model/category
thresholds. It expects admission information from a trusted server producer;
joint statistical jobs additionally require a bilateral native admission grant bound to the same federation, root, alignment, physical rows, eligible rows and parameter count.

Actual failed checks create a persistent pair incident record and audit entry.
Fresh federations reject that pair. Each in-progress verification also has a
separate pending record, so concurrent jobs cannot remove each other's records.
New cross-sum work waits for pending verification to be resolved; an interrupted
check requires administrative review. Successful verification requires both
owners' authenticated acknowledgements. These completion rules are conservative
additions requiring outside review, particularly for concurrent jobs and
transport interruptions. Secrets are never in these records.

The local administrator clears an incident or interrupted check with:

```sh
/path/to/dsvert-mpc clear-cross-incident /path/to/private-service-folder PEER_PUBLIC_KEY 'documented review reason'
```

This command is absent from the session-worker dispatch and DataSHIELD method
registry. Clearance retains an audit entry. The administrator must coordinate
clearance with service operation; this is not an analyst configuration option.

The functional profile uses N=8192, four nominal 50-bit Q primes, no auxiliary
P modulus, base-2^20 packing decomposition and adaptive plaintext CRT lanes
chosen between 31 and 49 nominal bits by the functional noise inequality.
The planner rejects candidates that do not fit; it does not change N. It
replaces Q only by the wide profile of parameters.md (53-bit lanes, four Q
primes just above 2^53), and only where that needs fewer lanes.
The native packing planner uses the same scalar lane-selection function as ring
construction, comparing all coefficient strides and the Galois layout under a
384 MiB working-state estimate. This remains a heuristic, not a process-memory
proof. Runtime API 4.3.0 binds the actual N/Q/t parameters into the agreed plan.
Integer-uniform flooding is independently sampled on [-F,F], where
F=2^64 B and B is the implementation's circuit bound on the noise of one
released coefficient, in the units the flood is added in (parameters.md).
That calculation, sampler composition, key/ciphertext acceptance conditions and
all security claims still require outside review. No lattice estimator,
hardness assessment or cryptanalytic testing was performed. The profile is not
approved for real data. Key messages are streamed one plaintext lane at a time. Installed-package
fixtures and benchmark cases record actual traffic and process-tree memory.

Step 2k review queue: the independent logistic reviews disputed the unit
conventions in the coefficient noise bound and the chain flooding budget. By
the maintainer's decision both now follow draft 4, steps 18-21:
a bound per released coefficient in the units the flood is added in, and a
flood of 2^64 times that bound. Package tests compare each bound with the
noise read from the ciphertexts before flooding. Those are functional
measurements, not an outside cryptographic review, which is still required.
Smaller reply moduli, combined batch checks and a single wide plaintext lane
also remain external review items.

## Joint admission and numerical scope

Draft 3 steps 12–16 now run through the native worker and DataSHIELD endpoint.
Eligibility and category indicators remain local. The client verifies ordinary
check/probe lanes, then returns unsigned masked count/tag residues. Native beta
verification precedes authenticated mask and count exchange; fixed-width private
fields avoid decimal-length disclosure. Both owners apply their thresholds and
authenticate the decision. Counts never enter an aggregate reply. Statistical
passes inherit the resulting grant and original eligibility mask.

Numeric expressions that become binary only after the peer's filter require an
operation not specified in the draft; ambiguous cases remain closed. Filtered
weighted Gaussian standard AIC is unavailable pending a reading of R's zero-weight
behavior; its separately labelled admitted-cohort AIC is computable. Other missingness
modes, pairwise correlation, nonlocal subset predicates, grouped binomial outcomes,
cross-owner iterative interactions and aliased-design parity remain unfinished.
The current native output tile also needs automatic orchestration for very wide
models and category sets. These are limitations, not completed versatility.

Immutable released moments can serve later column subsets after local checks
and source-revision validation. Direct replies are selected when their cost
is below cold packing keys; they release only the planned coefficient.
Native exact norm checks across row blocks determine plaintext CRT capacity.
The client rounds the verified CRT integer to binary64 with ties to even.

Reported Gram perturbation bounds cover protected quantization, not all local
floating-point operations or a theorem comparing against R QR. Numerical
parity tests are separate from that certificate and from outside cryptographic
review. The profile remains unapproved for real data.

# Step 2b: native cross-sum candidate; model integration pending

The package now contains a draft-2 native cross-sum candidate and functional
Go tests. It is not connected to a DataSHIELD computation endpoint. Public
model methods remain stopped, and other families retain their existing state.
No protected model fit or production privacy guarantee is claimed.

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
it does not establish a privately filtered joint cohort on its own.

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
below 2^31. Integer-uniform flooding is independently sampled on [-F,F], where
F=2^40 B and B is the implementation's conservative circuit-bound calculation.
That calculation, sampler composition, key/ciphertext acceptance conditions and
all security claims still require outside review. No lattice estimator,
hardness assessment or cryptanalytic testing was performed. The profile is not
approved for real data. Larger circuits and efficient streaming/key transfer
have not been qualified.

## Unresolved model admission

Requirements include private missing-value and subset handling and categorical
support checks on the final joint cohort. Draft 2 section 9 requires each owner
to apply nfilters before any contribution; its reconstruction is client-only.
The supplied protocol does not specify how owners evaluate joint eligible-count
and category-support predicates when each knows only its own row mask. The
alignment count and local eligible counts do not establish these predicates.

A protected joint-admission operation is needed for complete model integration.
Do not replace it by sending row masks to a peer, releasing an unguarded count
to the client, or treating local counts as joint counts. The owner has been
asked to clarify this protocol boundary. No restricted model implementation is
advertised as satisfying all R options while this remains unresolved.

The client Gram solvers remain numerical consumers of already released moments.
There are no new protected-fit timing, byte, call, coefficient, standard-error
or deviance measurements. The earlier plaintext and prototype benchmarks cannot
be relabelled as results of this candidate.

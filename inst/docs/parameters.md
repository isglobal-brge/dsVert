# Published parameter rule

The selected reference is the [Homomorphic Encryption Security Standard,
21 November 2018](https://homomorphicencryption.org/wp-content/uploads/2018/11/HomomorphicEncryptionStandardv1.1.pdf),
128-bit classical table, uniform dense ternary secrets and discrete Gaussian
errors with sigma 3.2. The allowed dimensions and maximum log2(QP) are:

| N | Maximum log2(QP) |
| ---: | ---: |
| 8192 | 218 |
| 16384 | 438 |
| 32768 | 881 |

The native core checks the **actual integer product** of all Q and P primes.
It also requires independent dense ternary sampling (nonzero probability 2/3,
no fixed Hamming weight), Lattigo's default sigma 3.2 and support bound 19.2.
The constructor, key owner and evaluator all enforce the rule. A published
table check is not a new hardness assessment.

The existing two-owner cross sum has N=8192, four nominal 50-bit Q primes and
no P primes. It fits the table and uses the smallest listed N. Its independent
plaintext CRT lanes are selected by signed-integer capacity and the existing
functional noise/flooding inequality. They do not enlarge QP. The exact
moduli, QP size, secret/error distribution and table identifier are carried
in every native public profile and bound into the authenticated model plan.

Lattigo's BGV requires the plaintext modulus below the first Q prime, which
caps those lanes at 49 nominal bits. Where it makes the polynomials of one
value smaller in total, the cross sum instead uses wide lanes of 53 nominal
bits with their own ciphertext modulus: the four NTT-friendly primes just
above 2^53, each above every wide lane, log2(Q) just above 212. That modulus
fits the same table row, with the same N, distributions and inequality; it is
a second profile for the outside review, not a new hardness assessment. Lane
residues stay below 2^53, and the check multipliers travel as decimal text.

The separate-key chain must additionally select a profile from its complete
operation/noise/flooding budget. The table does not supply that budget, or
approve the scratch prototype's depth heuristic. Do not equate compliance
with this table to approval of flooding, check lanes, release authorization
or the chain composition. All remain on the outside cryptographer's list.

## Cross-sum correctness budget

Lattigo keeps a BGV message as T^-1 m, so a decryption polynomial is
T^-1 m + e modulo Q and both floods are added to it directly. In those units
the noise of one released coefficient is at most

    E = 21 N t U + 20 (2N+1) W + S

for U uploads, W totals sharing the released polynomial (1 without strided
replies) and S = 20 d 2^20 N^2 when Galois keys repack the reply with d
decomposition digits (S = 0 for direct replies). Per upload, N t is the carry
of the plaintext product and 20 N t the upload error times the multiplier; the
second term is the fresh zero encryptions. Lattigo's packing multiplies by
N^-1 and then doubles a target coefficient at each of its log2(N) merges: it
returns the first two terms unchanged, never adds totals to each other, and a
merge's switching error is doubled only by the merges after it. Both sides
flood on [-F,F] with F = 2^64 E and require 2((2F+E)t + t) < Q. Package tests
read the noise of the ciphertexts before flooding, for random and extremal
inputs, and require it to stay 16 times below E.

## Linear chain correctness budget

The chain searches forward primes of 20, 25, 30, 40, 50 and 60 nominal
bits, and sizes the release modulus one bit at a time (limbs at most 60 bits).
For each listed N in ascending order, it searches plaintext primes below
2^53 down to 2^41, plus primes just above 2^40. The last candidate keeps the
individual check-lane floor while allowing small one-hop chains at N=8192.
Every plaintext prime exceeds 2^40 and stays below 2^53. Ciphertext primes
are distinct from every plaintext prime, and release primes exceed them.

The selector checks signed CRT capacity and every intermediate/final budget.
It prices one upload polynomial and two release polynomials, choosing smaller
Q on a tie. This accounts for forwarded rows and remote key parts instead
of minimizing upload alone. A single-entry cache keeps only public scalar
choices, indexed by work and integer-bound bit length. Capacity rounds up to
the entire bit-length bucket; the caller's certified bound is unchanged.
Lattigo construction, `CheckStandard` and the correctness budget run on every
constructed lane. Full 128-bit modular products cover check multipliers and
slot-total reconstruction. No noise or flooding inequality changes. This is
a bounded implementation search, not a minimum over all encodings. The old
31-bit selector did not enforce the individual 2^-40 check-lane floor.

For a canonical coefficient embedding, let D bound the infinity norm of an
integer representative of t times the complete decryption polynomial modulo Q.
It includes the message. An upload has D <= 21t. A plaintext product has bound
NtD. A sum of at most R such products has bound RNtD. Switching by q with k
key parts gives ceil(D/q) + t(1+kN): the added term conservatively bounds all
component rounding through dense ternary secrets. A public zero adds at most
Z=20t(2N+1); a forward adds kZ and, for a new owner, 20t.

Accumulating B blocks of R products and rerandomizing each part gives
D_final = BRNtD + kZ. D bounds t times the decryption polynomial, while a
flood is added to the decryption polynomial itself: in the flood's units the
noise of a released coefficient is at most E = ceil((D_final+t)/t). Each of
the k+1 contributions uses independent integer-uniform flooding on [-F,F],
with F = 2^64 E. Require 2(D_final+t(k+1)F) < Q at that level. Intermediate probes use the same
full-modulus plaintext bound; they do not depend on the owner's data values.
The implementation uses integer arithmetic for this calculation. The separate
row-packing extension below covers Galois packing. Neither budget covers
relinearization or ciphertext multiplication.

These are honest-circuit functional bounds using the library's bounded
sampling support. Privacy, check soundness, repeated-release composition and
malicious-key behavior remain external review items. Functional parity does
not establish those claims.

## Packed row replies

A row graph counts the rank in its forwarded combination, then one product per
row block in each final accumulator. Intermediate probes still count every
uploaded factor. This avoids counting the rank a second time at the final sum.
The ordinary linear-chain schedule is unchanged.

The evaluator with more information outputs uses packed remote key parts,
with that holder's Galois keys and Lattigo's coefficient packing. The smaller
output set uses direct replies. Only needed packing keys are generated.
Key switching uses no P primes and base 2^32; each evaluator's own part stays local. The functional budget is per released coefficient. Lattigo's packing
multiplies by N^-1 and then doubles a target coefficient at each of its
log2(N) merges, so the unpacked bound returns unchanged and packed
coefficients are never added to each other. With d decomposition digits, the
switching error of one merge is at most 20 d 2^32 N and is doubled by the
merges after it, so the budget adds 20 d 2^32 N^2 t k B R_final to D_final.
Rerandomization is budgeted for every block. The same 64-bit flooding factor
and published QP test apply.
The computation uses only the authorized complete-cohort totals and their
independent probes; packed coefficients are not individual rows.

Packing keys transfer one plaintext lane at a time. Packed epochs are not
cached; serialized keys are discarded after the handshake. Encrypted output
tiles use private temporary files so packing occurs once after the complete
cohort. Only key parts and the constant coefficient of c0 are stored, never
keys, decoded rows or shares. Normal completion, cancellation, federation
closure and worker shutdown remove this working storage. It is not a recovery
journal. The output-tile bound is not a whole-worker memory proof; measured
fits retain their process-tree memory record.

Three-owner row callers can request automatic subdivision of output tiles.
Before a session is committed or uploads begin, the runtime halves an oversized
tile until each part satisfies the existing resident and transfer budgets.
Every total retains its evaluator, combination and order. The normalized graph
is included in the existing plan agreement and returned to the R scheduler;
the client checks agreement between owners and equality of the flattened total
list before proceeding. This changes neither the requested totals nor the
budgets. Callers that omit the opt-in flag retain their original plan behavior.

Large three-owner binomial information matrices are requested in complete-cohort
batches of at most 32 entries, grouped by the middle owner's pre-column. This
limits retained accumulators between releases; it does not split people or
relax the full model's admission checks. Internal information requests can
select entries from the ordinary lower-triangular output order. Each selection
uses the original coefficient vector and link rectangle. Owners retain one
exact matching set of local link factors inside the admitted model until it
closes or another request replaces it. The client restores the matrix order,
keeps every entry's quantization bound, and takes the largest function bound
over the batches. Complete process-tree and temporary-storage limits still
need measurement; a tile bound alone is not a bound for the whole fit.

## Live chain keys

Chain jobs reuse per-owner keys only in the same live federation and exact
parameter profile. Agreements name each generation and cached generation;
a missing cache triggers a fresh key transfer. Each job combines fresh domains
from all participants before deriving upload and forward streams. Closing a job
clears its rows and counters. Closing the federation clears its private keys;
a failed or interrupted release also invalidates its live key cache.

The cache retains at most one idle parameter profile and accounts for at most
128 MiB of serialized public keys and private coefficient arrays. An incompatible
new profile drops inactive epochs before allocating its keys. Active jobs pin
their epochs and retain their own working buffers; this cache limit is not a
bound for the whole worker. Eviction may require a later transfer. The current R fit creates its own federation, so
this implements reuse across chain passes within a fit, not yet across models
in a DataSHIELD login. Static columns are not cached by this implementation.


The outside review should retain the selected published profile alongside the
composition items: separate-key forwards, intermediate and whole-cohort probes,
flooding across repeated releases, check lanes through modulus switching and
linear sums, returning to a previous key holder, and live key generations with
fresh job domains. No functional or timing result is an approval of those items.

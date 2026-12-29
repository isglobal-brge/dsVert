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

The separate-key chain must additionally select a profile from its complete
operation/noise/flooding budget. The table does not supply that budget, or
approve the scratch prototype's depth heuristic. Do not equate compliance
with this table to approval of flooding, check lanes, release authorization
or the chain composition. All remain on the outside cryptographer's list.

## Linear chain correctness budget

The chain candidate uses 50-bit forward primes. It sizes the release modulus
one bit at a time, splitting it into primes of at most 60 bits. All primes are
chosen downstream of their nominal power of two, and their actual product
is checked against the published allowance. For each listed N in ascending order,
it searches plaintext widths up to 31 bits, checks the complete signed CRT
capacity and every intermediate/final budget, and chooses the smallest total
serialized polynomial size among fitting candidates (then smaller Q on a tie).
This minimizes N within the published candidate family and avoids increasing
N solely because a release modulus was rounded to 50-bit limbs. It is not a
minimum over all possible forward-prime widths or encodings.

For a canonical coefficient embedding, let D bound the infinity norm of an
integer representative of t times the complete decryption polynomial modulo Q.
It includes the message. An upload has D <= 21t. A plaintext product has bound
NtD. A sum of at most R such products has bound RNtD. Switching by q with k
key parts gives ceil(D/q) + t(1+kN): the added term conservatively bounds all
component rounding through dense ternary secrets. A public zero adds at most
Z=20t(2N+1); a forward adds kZ and, for a new owner, 20t.

Accumulating B blocks of R products and rerandomizing each part gives
D_final = BRNtD + kZ. Each of the k+1 contributions uses independent
integer-uniform flooding on [-F,F], with F=2^40(D_final+t). Require
2(D_final+t(k+1)F) < Q at that level. Intermediate probes use the same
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
Key switching uses no P primes and base 2^32; each evaluator's own part stays local. The functional budget includes every source output, key part and
packing automorphism: with W packed coefficients and d decomposition digits,
it bounds switching by 20 d 2^32 N t W (log2(N)+1) k B R_final, adds W times the
unpacked bound, and multiplies by N. Rerandomization is conservatively budgeted
for every block. The same 40-bit flooding factor and published QP test apply.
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

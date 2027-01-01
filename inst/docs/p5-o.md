# Phase 5 O: protected draft-3 guard, tests-only

Historical Step O snapshot; current implementation and measurements are in
`p5-p.md` and `p5-p-results.json`.

Two-owner H3-H6 is implemented and measured in the opt-in native test executable.
The requested 12,600-design protected suite is incomplete: 21 designs and
42 band decisions completed, with no disagreements against pooled QR in that
sample; 12,579 designs remain unexecuted. See
`p5-o-results.json` for actual coverage; the historical full numerical grid is
not counted as protected execution. No registration, worker endpoint, production
release, three-owner fold, or accepted-case change is introduced.

## Arithmetic and decision

Owner-local QR bases are frozen and rounded using J5. Four plaintext CRT lanes
above 2^50 provide a 204-bit modulus in the measured shapes. Exact C remains
shared. Newton-Schulz starts from I/4, runs all 40 steps, and locally truncates
each product to 40 bits using
[SecureML Theorem 1](https://eprint.iacr.org/2017/396.pdf).
The final residual uses exact C, not the C cut used during iteration.

H4-H5 reuse the encrypted column uploads. Evaluated replies have independent
uniform masks in every slot of every lane, a fresh encryption of zero, and a
Lattigo flood charged by the existing SharingProfile/chain budget. The native
fixture contains both owner states for testing; it is not a network service.
No clear inverse, residual or leverage supplies a circuit input. A separate
synthetic observer asserts J10 domains without influencing the decision.

H6 reconstructs X and residual modulo the full CRT modulus inside the circuit,
checks each signed entry against 2^56 and 1023 integer units respectively, and
checks each cut leverage is in [-1,2]. The original 17-bit input alone cannot
express that signed domain. Leverage input words therefore retain the public
J10 width (40 bits at p=20), with 19-bit sorting words after the domain offset.
The J4 truncation failure budget also covers the reduction of the signed final
shares into these words. Only one final bit is decoded per admitted band.
Half-gates and the existing checked OT extension retain the 192 discarded rows.

Public square roots use rational arithmetic and an upward 80-bit dyadic grid.
The exact rational bounds choose the smallest fz meeting d0 <= 2^-14 and the
strict integer threshold. Binary64 numbers in the evidence are display values.
The local QR term is 64*p*machine-epsilon per person, from the existing reference.
The residual allowance uses eps=p*2^-30, including the reserved truncation unit,
rather than the smaller p*eR. This is a conservative reading of J1-J6.

## Three-owner component

J3's printed first-owner expression leaves its own high mask in the result.
The implementation subtracts that mask as well: first output is
floor(c/2^d)-r'_0; other outputs are -r'_i. Only the two other owners send masked
shares to the first owner. The component tests both signs, four cut widths,
and masked sums above half the modulus. Negative c uses only the top 2^L
residues; ordinary centered decoding would incorrectly subtract P from some
positive masked sums at the smallest allowed capacity.

This records a functional interpretation of the supplied protocol, not a
security design or assessment. Three-owner H3-H6 is refused pending a specified
three-party circuit. Step N's folding code is removed.

## Measurement and remaining work

Native payload includes public keys, actual serialized ciphertext uploads and
replies, garbled tables, input labels, base/extended OTs and the decision.
Relay payload counts both legs. Envelopes, platform calls, network latency and
production integration are excluded. The arithmetic has 167 scheduled rounds;
H6 adds six. Local R preparation is measured separately and includes the pooled
QR observer, so its time is not a pure local-QR price.

The measured p=20 shapes use ten whitened columns per owner. The materialized
circuit preflight admits n=11,361, not n=11,362. This is an implementation
allocation boundary under the 2 GB test rule, not a protocol or physical maximum.
At n=100,000 the exact serialization/gate model gives about 5.968 GB native or
11.936 GB over two relay legs; the full guard is not run there. This does not
corroborate the design's 2-3 GB estimate. G8 currently returns masked row products
before local summation; those uncondensed replies and full ciphertext encoding
are included in the observed cost and remain an efficiency limitation.

Reproduce one bounded suite batch with the client's `tests/p5-o-batch.py`
under `tests/p5-run.py`; input arguments name the server checkout, native test
binary, scratch directory, n, first index (or comma-separated indices), and
count. Batch generation replays the original seven generators, 200 replicates,
p=5/10/20 and seed 20261231+n. Those historical p labels count generated
predictors before the intercept; benchmark p=20 counts the final whitened columns.
All 12,600 unique designs and 25,200 band decisions
must complete before the importer marks the suite complete. No full-suite
false-refusal rate is claimed from the partial protected run.

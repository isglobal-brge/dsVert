# Phase 5 P: joint guard with two and three owners

This is a tests-only implementation of the accepted drafts 3 and 4. No worker
endpoint, registration, production gate or accepted coalition case changes.
Outside review remains required. This document describes implementation and
functional measurements; it is not a security assessment of the composition.

## Arithmetic

The four-lane fixture retains exact C, X, residual and leverage shares for every
owner. Every ordered pair contributes its cross term to matrix multiplication;
an owner's encrypted matrix tile is reused by its peers. Three-owner cuts use
J3 throughout, with two directed masked-share messages to the first owner and
three output shares. The first owner subtracts its own high mask, as in Step O.
The common conservative J4 residual-width bound also sizes masks for v and h;
it covers iteration values before the final certificate is tested.

The original column uploads serve C, H4 and H5. Gram products are summed across
row blocks before returning. The existing direct cross-sum representation
retains coefficient zero of c0 and the full c1 polynomial. Lattigo decrypts the
result, and the existing scalar decoder recovers the masked slot sum. All slots
are freshly masked, including padding. Fresh encryptions of zero and the
existing flood budget remain. Slot masks use Lattigo's uniform sampler. The unchanged flood sampler reads
OS random bytes through a 64 KiB buffer with a full-read adapter; byte-order
and boundary tests cover that adapter.

Ciphertexts retain Lattigo metadata and use the package's existing canonical
Q-bit polynomial codec. There is no modulus dropping or new ciphertext/key
compression scheme. Public-key and reusable-upload payloads count every
recipient, including both recipients at three owners. H4 uses Lattigo scalar
multiplication for constant share factors. Matrix products add decoded masked
residues per plaintext lane before CRT reconstruction, preserving the existing
modular sums while avoiding one big-integer reconstruction per term. The
full and partial matrix tiles are checked against signed plaintext products.

## Circuits

Two owners keep the pinned library's half-gates. The library's streaming API
carries labels for the running top k-1 and validity state across 1,024-row
chunks. Only the final decision is decoded. Initial selected state labels are serialized
and counted with the garbler input labels. Both owners construct
the public circuit. A local packetizer removes the library's redundant opcode
and index stream; only the actual serialized half-gate tables cross the wire. Input OTs use
32,768-row tiles with fresh domains; base OTs are established once per run.

Three owners use K1's 12-bit, 10-fractional-bit input words and K2's balanced
selection tournament. For k=3 a merge uses a compare/swap and two maxima;
general k uses a bounded insertion merge. XOR gates are local; each AND uses
two directed bit OTs for each pair, with the existing checked extension and
192 discarded padding rows. Bit ciphertexts are packed. The certificate checks
full-width field shares of every X and residual entry. No shares are folded.
Only the root bit is reconstructed, one per evaluated band.

The rational J5-J9 budget retains Step O's upward square-root grid, QR allowance
and eps=p*2^-30. At three owners J8 contributes one upward unit at 10 bits;
K1's additional (k-1)*2^-10 allowance is also charged. Charging both is the
conservative reading used here. Threshold equality refuses.

GMW evaluates independent gate vectors in bounded OT tiles. Scheduled rounds
refer to the public AND dependency depth, with two extension phases per depth,
three base-OT phases and the output phase. Tile/message counts are reported
separately. This synthetic harness exercises native payloads, not platform
calls or network latency; authenticated relay envelopes are not priced here.

## Measured n=100,000, p=20 prices

One native command includes arithmetic and one rho=1 root decision. Final
whitened column splits are 10+10 and 7+7+6. GB are decimal; wall/CPU/RSS cover the
application process tree, including input loading. Each run uses one core on a shared host.

| Owners | Native GB | Both relay legs GB | Scheduled rounds | Wall s | CPU s | Peak RSS GB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 2.880767 | 5.761534 | 173 | 130.86 | 126.55 | 1.620718 |
| 3 | 6.699246 | 13.398493 | 1772 | 369.40 | 359.63 | 1.611010 |

Two-owner arithmetic contributes 2,016,216,516 bytes and the streamed circuit
864,550,643 bytes across 98 chunks. Three-owner arithmetic contributes
5,573,756,736 bytes and GMW 1,125,489,700 bytes. Its 11,038,882 ANDs use
66,233,292 bit OTs; 629 AND depths give 1,262 circuit rounds. The two circuit
backends count 359 and 31,392 payload messages respectively. These measured
figures replace the unexecuted materialized-circuit plans; the round schedule
is not an observed network-latency measurement. R fixture preparation, including
local QR and the numerical observer, takes another 7.20 s / 3.36 CPU s for two
owners and 3.62 s / 3.45 CPU s for three owners. Summing these separately run
stages gives 138.06 s and 373.01 s respectively, excluding queue delays.

## Evidence and reproduction

The complete fixed sample has 126 encrypted arithmetic executions and 252 band
decisions, all equal to Step N: 186 passes, 52 layer-one refusals and 14
layer-two refusals. It opens 200 circuit root bits. All nine functional
fixtures for each roster also match at both bands (36 decisions).

The final sample, named fixtures, sample preparation and watchdogs use
2.82 CPU hours. Including superseded attempts, the total is 3.23 CPU hours,
13.5 minutes above the nominal three-hour target. The ledger retains those
attempts separately. Every completed command meets its 2 GB/15-minute limits.

The client's `p5-p-concurrent.py` also launches ordinary and isolating fixtures
as two overlapping native processes under the same one-core/2 GB watchdog,
for each roster. This checks complete protected executions with opposite
expected decisions, independently of Go's test-parallelism setting.

`p5-p-results.json` records completed runs, their source and binary hashes,
resource limits and coverage. Prices include key exchange, all encrypted
arithmetic, share messages, masks, floods, certificate and circuit/OT traffic.
Both relay legs cost twice the native payload; envelopes are excluded. Sample and price R
preparation, including the independent numerical observer, is recorded separately.

The fixed sample takes replicate 1 of every original Step M family at each
n=300/1,000/10,000 and p=5/10/20 for both rosters: 126 designs, evaluated at rho=1
and 4. All intervening draws among the original 200 replicates are replayed.
These p labels count predictors before the intercept, as in Steps M and N;
the n=100,000 price uses 20 final whitened columns. The sample is separate from
the nine named functional fixtures per roster. The two-owner nine-fixture
regression predates the final payload optimisations; its original fingerprints
remain in the ledger. Each stratum records its exact source and binary snapshot.
The three-owner n=1,000/10,000 strata and final prices include buffered OS reads;
earlier completed strata retain their original fingerprints. An execution
refused at layer one performs no upload; bands already refused locally do not
evaluate a circuit. Protected decisions are checked against Step N's numerical
reference, not substituted with it. No full-grid refusal rate is inferred.

Prepare requests with `tests/p5/protected-guard-sample.R` and the fixture/price
scripts beside it. Compile the native test executable with
`go -C inst/dsvert-mpc test -c -tags dsvert_p5_test ./internal/guard`. The client's
`tests/p5-p-continue.py` runs a bounded number of requests and checkpoints each
completed execution. Run each continuation under `tests/p5-run.py`; it enforces
one CPU from the shared host, nice 10, a 2 GB process-tree RSS limit and 885 seconds. A failed
or interrupted native job never becomes completed evidence. Continuations
reject incompatible completed source/binary hashes.

References: the accepted K1-K8 specification; the GMW Boolean-circuit protocol
([published implementation account](https://eprint.iacr.org/2011/257));
[SecureML Theorem 1](https://eprint.iacr.org/2017/396); the pinned Lattigo v6.2.0
and markkurossi/mpc versions in `inst/dsvert-mpc/go.mod`.

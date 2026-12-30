# Phase 5 binary backend binding

This is an implementation record for the reviewer, not a security assessment.
No phase-5 real-data endpoint is registered.

The selected backend is **Tinier**: XOR shares of bits and additive MAC shares
over GF(2^128), with one fresh local MAC-key share per owner and session.
This is the binary type used by MP-SPDZ's prime-field `Share`, including its
mixed-domain edaBit implementation. It is not arithmetic PRandBit.

Sources:

- Escudero et al., [CRYPTO 2020 edaBits](https://eprint.iacr.org/2020/338),
  section 6.2 and Appendix A.
- Frederiksen et al., [FKOS15](https://eprint.iacr.org/2015/901),
  authentication and MAC checks in Figures 6–7, bit triples in Figure 15,
  and sacrifice/combining in Figure 23, Table 2.
- MP-SPDZ revision `e2974ea0ee2d3589b439e24dfbc89ac4041142aa`:
  [`Share.h`](https://github.com/data61/MP-SPDZ/blob/e2974ea0ee2d3589b439e24dfbc89ac4041142aa/Protocols/Share.h),
  [`TinierShare.h`](https://github.com/data61/MP-SPDZ/blob/e2974ea0ee2d3589b439e24dfbc89ac4041142aa/GC/TinierShare.h), and
  [`OTMultiplier.hpp`](https://github.com/data61/MP-SPDZ/blob/e2974ea0ee2d3589b439e24dfbc89ac4041142aa/OT/OTMultiplier.hpp).

`tiny.go` implements authentication, initialization, public coins, echoed
openings and the GF(2^128) MAC check. `tiny_triples.go` follows MP-SPDZ's
separate ROT-product and x/y/z-authentication schedule. It retains separate
product and MAC labels; only product labels are hashed. This records the
implementation schedule explicitly instead of claiming a literal fused
256-bit call from Figure 15. Existing SHA-256 pads are retained.

Every OT call uses the checked, padded `internal/ot` API. Triple generation
uses the Table 2 profile: 1,024 outputs, bucket sizes 5 and 5, and 37 opened
candidates. Other check-bit profiles are refused until their table is supplied.
All sacrifice and combining phases precede use. Material is session-local,
consumed once, cleared on close, and never serialized. Arithmetic and binary
MAC checks complete before returning checked preprocessing.

`TestTinierTwoAndThreeOwners` checks AND identities with both rosters using
fresh randomness and all published preprocessing phases. These are functional
checks, not a proof or approval of the integrated engine. The provisional
relay/abort contract and unpublished chain entry remain reviewer dependencies.

## Mixed-domain preprocessing

`dabit.go` follows edaBits Appendix A, Figures 13 and 16, including arithmetic
bitness checks. The subset-mask layout follows MP-SPDZ's
[`DabitSacrifice.hpp`](https://github.com/data61/MP-SPDZ/blob/e2974ea0ee2d3589b439e24dfbc89ac4041142aa/Protocols/DabitSacrifice.hpp):
each check has its own discarded candidate. Integer mask widths include the
declared 64-bit margin above the subset-sum bound. ConvertB2A consumes each
checked daBit once and opens only the binary masked difference.

`edabits.go` implements Figures 3–5: private candidate inputs, the specified
private triples, separate random permutations, opened candidates, bucket
checks using exactly the equation-(1) ripple adder, carry conversion, global
addition and high-bit correction. Table 1 uses N=1,024 and B=C=C'=5 at s=40.
It is not reduced for a small request. Both random-mask pieces of TruncPr are
strict edaBits; the public graph still checks their combined no-wrap bound.
LTZ/EQZ use the binary carry/equality trees and ConvertB2A for the result.

Functional evidence: full MASCOT daBits for both rosters; full two-owner
MASCOT+edaBit batch; both-roster edaBit composition and signed integer paths
with an explicit test-only daBit/mask dealer. The dealer fixtures do not price
real preprocessing. Native Tinier AND and cold DSLite edaBit observations are
kept separate from arithmetic-bit prices in the client ledger. A cold edaBit
request must pay for its entire minimum batch; unused items stay only in the
session and are discarded on close. Arithmetic bits remain the default.

## Step D batch accounting

The explicit native `TestIntegerBatchMeasurement` and strict DSLite harness now
request 1,024 truncations or comparisons, including both real mask widths. No
partial observation is divided into a unit price. Native peer bytes exclude
federation and DSI encoding and cannot establish a DSI saving.

A separate **derived implementation floor**, not a measurement, explains the
large startup. For two owners, each edaBit width requires 9,216 checked daBits
(1,024 times eight private-bucket carries plus one global carry). The first
width also reserves 1,024 conversion daBits; the second uses the existing pool.
The two `checkedDaBits` calls therefore consume 20,520 and 18,472 arithmetic
triples for XOR/bitness checks. Each also generates 40 times 78 arithmetic mask
bits, with one triple per bit: another 6,240 triples. That is **45,232 arithmetic
triples before the other edaBit work**, unchanged by requesting all 1,024 outputs.
The current truncation path also reserves the conversion pool even though it
does not consume it. This is accounting of the current code, not a proposed
protocol change.

Applying the existing padded-MASCOT traffic floor gives at least 6.423 GB at
128 bits, or 8.617 GB at 152 bits, before binary work, authentication overhead,
inputs and release. Across 1,024 completed outputs those terms alone would be
6.272 and 8.415 MB per output. These are derived lower bounds, never measured
amortized prices and never evidence for changing the default backend.

## Numerical coefficient refinement

The secret Aly–Smart range-reduction graph now increases public polynomial
terms when the corrected exp table or printed log table cannot meet the error
budget. The fallback coefficients use the exponential and logarithm series in
[DLMF 4.2.19](https://dlmf.nist.gov/4.2.E19) and
[DLMF 4.6.1](https://dlmf.nist.gov/4.6.E1), in the same Horner evaluator.
The plan binds the degree. Exact rational whole-interval remainders include
constant conversion, dyadic coefficient rounding and fixed-point operations.
No observed error on a test grid is substituted for those remainders.

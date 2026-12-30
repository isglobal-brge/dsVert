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

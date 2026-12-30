# Step E native kernels

All phase-5 uses remain unregistered and tests-only. These changes preserve
OT hash domains, padding, message formats, randomness, sacrifice, echo and MAC
checks. No protocol parameter, message format or registered release is changed.

The initial MASCOT usable-batch CPU profile attributed 17.7% to Keccak,
7.9% to OT transposition, 18.8% cumulatively to big-integer division and 24.2%
cumulatively to allocation (categories overlap). A fresh 1,024-AND Tinier
profile attributed 33.3% to transposition. Profiles are native; neither is a
complete-fit price.

* OT transposition now uses 8-by-8 word shuffles. The microbenchmark improved
  from 270,331 to 27,313 ns per 512-row tile (9.9 times). Random matrices,
  partial byte rows and the honest checked-OT identity agree with the original
  bit-at-a-time definition.
* Field addition/subtraction reduce a canonical sum with one correction;
  arbitrary signed public operands retain a general modular fallback.
  Multiplication avoids an extra result allocation. The MASCOT weighted sums
  reduce once per field element, preserving exactly the same corrections.
* The MASCOT field PRF reuses its SHAKE workspace and byte buffer. Tests compare
  the exact previous byte stream and rejection sampling at every tested seed
  and counter, including a small prime that exercises rejection.
* Tinier reserves its opening vector once per batch, reuses the MAC challenge
  buffer, and hoists the public-owner selection outside the AND loop.
* GF(2^128) already uses feature-gated PCLMULQDQ. Two alternative fused
  multiplication/reduction kernels measured 15.6 and 15.9 ns, versus 14.3 ns
  for the existing kernel, so neither is retained. A 10,000-case deterministic
  comparison with the portable field definition covers the retained kernel.

These microbenchmarks ran on an Intel i7-7700 with Go 1.26.4 and one Go thread.
They are diagnostics, not substitutes for complete 1,024-item edaBit requests.
The resource runner retains those observations, including time/memory censors,
with their binary hashes and whole-process-tree one-core accounting. No partial
batch is divided by its requested count.

The complete two-owner comparison profile (1,024 requests, 128-bit field)
then attributed 28.8% of CPU to Keccak, 14.8% to SHA-256 and 2.4% to the
optimized transpose. Four independent SHAKE256 field PRFs now use CIRCL's
24-round AVX2 Keccak permutation. Prefix, counter encoding, SHAKE suffix,
output bytes and rejection sampling are identical to the scalar implementation;
unsupported CPUs and widths retain that implementation. The tests compare
four-way/scalar streams at 1,000 counters in 9-, 128-, 256- and 521-bit fields.
The small prime exercises rejection. CIRCL's module requirements also advance
x/crypto, x/sys and x/text; no alternative hash or protocol is selected.

Correlation vectors now stream into their existing fixed-width byte buffers.
The four PRF integers and decode workspace are reused only inside one owner
operation. Every received residue is still checked, including unused branches;
sender encoding retains its canonical check. Exact vector-codec tests and the
usable MASCOT batch identities cover the change. No message is combined,
removed or reordered by this allocation optimization.

After allocation streaming, the censored three-owner truncation profile used
755.15 sampled CPU seconds: 26.47% in SHA-256 compression, 22.93% in four-way
Keccak, and 3.26% in transposition. Triple generation accounted for 97.11%
cumulatively. The 1,024-request batch did not finish within its 870-second
native deadline. This partial profile identifies remaining CPU work; it does
not supply an amortized price or establish a runtime lower bound.

The final two-owner native batches completed within the time budget:
comparison 299.864 s (280.062 process CPU s, 396.927 MB peak RSS), and
truncation 498.614 s (458.338 CPU s, 590.541 MB peak RSS). Per request,
comparison is 0.292836 s / 3.753257 native peer MB; truncation is
0.486928 s / 4.540587 native peer MB. Both include real MASCOT, Tinier,
checked daBits at both widths, input, online work and final checks.
Fresh-randomness runs retain the same 42,587 comparison rounds.

Final three-owner comparison and truncation batches were censored at 870 s.
The final strict-DSLite two-owner comparison retry was censored at its 850 s
primitive deadline. Their amortized prices remain unknown. Each process tree
was pinned to one CPU with the same 2 GB watchdog; the shared host had other
work. These are native observations, not complete fitted-model or DSI prices.

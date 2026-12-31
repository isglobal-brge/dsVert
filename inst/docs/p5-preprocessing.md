# Step H preprocessing experiments

Everything here is unregistered and tests-only. Entry retains the test dealer;
piece A remains deferred. This records implementation and measurements, not a
security design, assessment, or approval of an accepted coalition case.

The optional `dsvert_p5_test,dsvert_p5_softspoken` build calls the malicious
`SoftSpokenMalOtSender` and `SoftSpokenMalOtReceiver` from the MP-SPDZ libOTe fork,
revision `fe6b2ff82a976a5332b3a2efe325831588b1324a`. It uses k=2, one library
thread, the existing independent MASCOT base-OT directions, and coproto's
`BufferingSocket` through the existing peer relay. The library runs its full
extension, consistency checks, and output hash. Arithmetic MASCOT COPE,
authentication, combining, sacrifice, PRandBit, daBit subset/bitness checks,
and final arithmetic/binary checks retain their implementations. Tinier's
separate correlated-OT path retains the padded checked extension.

Sources: Roy, [SoftSpokenOT, CRYPTO 2022](https://eprint.iacr.org/2022/192),
[MP-SPDZ's implementation adapter](https://github.com/data61/MP-SPDZ/blob/master/OT/OTExtensionWithMatrix.cpp),
[MP-SPDZ's documented k=2 default](https://mp-spdz.readthedocs.io/en/latest/readme.html#dishonest-majority),
and the [pinned libOTe source](https://github.com/mkskeller/libOTe/tree/fe6b2ff82a976a5332b3a2efe325831588b1324a).
This is an external library integration; no new OT protocol or hash is written.
Normal builds keep their existing backend. The explicit test environment
`DSVERT_P5_OT=softspoken` selects the library in the optional build only.

Build the pinned source with its recursive submodules and CMake in
`out/build/linux`, with `ENABLE_SOFTSPOKEN_OT=ON`, `ENABLE_SODIUM=OFF`,
`ENABLE_RELIC=OFF`, `FETCH_COPROTO=ON`, `FETCH_SPAN_LITE=ON`,
`FETCH_LIBDIVIDE=ON`, `ENABLE_BOOST=OFF`, `ENABLE_OPENSSL=OFF`,
`ENABLE_PIC=ON`, `ENABLE_AVX=ON`, `ENABLE_SSE=ON`. Build target `libOTe`.
The adapter supplies base OTs, so no additional base-OT backend is enabled in
libOTe. Clang 15 succeeded; GCC 12 failed while compiling a coproto coroutine.
Debug symbols were omitted to stay within the scratch budget; protocol sources
were unchanged. With matching `CC` and `CXX`, run
`tests/p5/build-softspoken.sh LIBOTE_SOURCE OUTPUT_TEST_BINARY`.
No external dependency is installed into the R packages.

`TestPreprocessingCostFile` measures complete generation and separately checks
the correspondence of every random output. Set `DSVERT_P5_PREP_KIND` to
`triple` or `dabit`, `DSVERT_P5_PREP_OWNERS`, `DSVERT_P5_PREP_COUNT`,
`DSVERT_P5_PREP_BATCH`, and `DSVERT_P5_PREP_OUTPUT`. Run under the existing
process-tree watchdog on one CPU. An incomplete trial earns no price.

Initial complete observations (decimal MB, CPU seconds for the whole process
tree, including the small functional validation):

| Material / owners / count | Extension | Generation MB | Generation rounds | Wall s | CPU s |
| --- | --- | ---: | ---: | ---: | ---: |
| triples / 2 / 256 | IKNP | 15.197 | 74 | 2.681 | 1.744 |
| triples / 2 / 256 | SoftSpoken | 11.699 | 84 | 1.212 | 1.030 |
| daBits / 3 / 256 | IKNP | 712.487 | 2311 | 95.769 | 73.652 |
| daBits / 3 / 256 | SoftSpoken | 557.722 | 2399 | 47.398 | 42.007 |
| daBits / 3 / 256, pooled PRandBit | SoftSpoken | 565.522 | 1277 | 83.927 | 44.205 |

SoftSpoken is selected for subsequent tests-only scale measurements based on
these full-preprocessing wins. The pooled PRandBit candidate batches independent
squares with exactly the same per-output arithmetic, sacrifice and final checks;
unconsumed checked bits stay only in the session and are cleared on close.
It is exposed only through the explicit test harness flag
`DSVERT_P5_BIT_BATCH=1`. This reduced rounds but increased CPU and bytes, so it
is **not selected**. Wall measurements include recorded shared-host contention.
These points are not prices for complete edaBits or for a fitted model.

A matched 1,024-daBit experiment measures batching the existing generation
call, retaining its 40 subset checks, discarded candidates, bitness products,
64-bit masking margin, authentication and final checks in every call:

| Owners / total / call batch | Generation MB | Rounds | Wall s | CPU s | Peak MB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 3 / 1024 / 256 | 2229.286 | 9506 | 232.098 | 173.730 | 167.301 |
| 3 / 1024 / 1024 | 894.912 | 3159 | 85.338 | 69.493 | 172.532 |

Generating the known demand together reduces bytes by 59.9%, CPU by 60.0%
and rounds by 66.8%. This supports the existing request-sized daBit generation
inside edaBits; it does not justify reducing any checks or changing the
published 1,024-output edaBit profile. That path already amortizes one daBit
call over its full larger demand, so this experiment adds no backend default.

SoftSpoken alone still leaves the complete Cox n=1,000/E=100 arithmetic-mask
run time-censored: wall 871.699 s, CPU 788.544 s, peak 1258.705 MB. The complete
three-owner comparison batch is also censored at 870.165 s (CPU 740.616 s,
peak 520.348 MB). Both use one CPU and retain all checks. Neither earns a
completed fit/batch price; the full-cost ledger retains the observations.
An explicit Cox edaBit run is also time-censored: wall 873.522 s, CPU 607.158 s,
peak 1589.649 MB. Its deadline stack is in Tinier raw-triple generation during
the 131-bit high-mask edaBit batch. That binary backend still uses its original
checked correlated-OT implementation and hash. This is a sampled location,
not an attribution of the entire runtime. It does not support a completed Cox
price or an additional backend selection.

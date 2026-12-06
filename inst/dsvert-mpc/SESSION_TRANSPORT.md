The persistent local channel accepts DSVB version 1 frames with a four-byte
big-endian outer length and a 256 MiB ceiling. Its value tags distinguish null,
booleans, IEEE754 doubles, UTF8 strings, canonical base64 byte strings, arrays,
objects, packed double vectors and packed UTF8 string vectors. String vectors
carry an element count, byte count and NUL-terminated strings shorter than
10,000 bytes; longer or mixed values use the general array encoding. Every
nested length is checked before use;
duplicate object keys, trailing bytes, unsupported versions and nonfinite numbers
are refused. Existing CLI JSON requests remain available for administrator tools.

The authenticated loopback channel owns a resident store of immutable byte
buffers. Each handle contains an independent random nonce and an HMAC bound to
the analysis scope and worker secret. Cross-analysis, modified, closed and
previous-worker handles are refused. Per-analysis close overwrites its buffers;
channel closure wipes the entire store. The store is bounded to 512 MiB and never
writes its buffers to disk. Process termination destroys its address space; it
cannot promise erasure of operating-system crash dumps or swap.

The internal session-share command supports conversion, local fixed-point
arithmetic, inspection of byte length/digest, slices, concatenation and transport
sealing/opening. No registered DataSHIELD method exposes arbitrary dispatch or
direct resident byte retrieval. Custodian R methods remain responsible for
admission and aggregate authorization. A worker lost after resident state was
used poisons that login: the caller must create a new DataSHIELD login and rerun
the analysis. Neither inputs nor unfinished operations are replayed automatically.

Migration status: Gaussian normal equations and independent Gram pair sessions
retain column vectors, masked products, OT operands, private OT state and triple
shares in the worker. Gram peer bundles use versioned binary values inside the
encrypted envelope; R handles only their ciphertexts. Temporary products and OT
extension state are wiped after consumption. Grouped-model sessions that reuse
Gram columns in generic products retain their original representation, as do
the nonlinear fitting routes. Interactive exact-circuit jobs still use private
configuration/result spools. Their migration, generic provenance enforcement,
and batching of complete model passes remain required before issue #28/#29 can
be closed. The binary local codec alone does not remove all inner text encodings
from peer payloads; issue #30's end-to-end acceptance remains broader.

Arithmetic and peer cryptography are unchanged. No cross-product replacement,
lattice encryption, new party, or new trust assumption is introduced.

# Step 2 implementation prerequisite

The new protected cross-sum protocol is not implemented. Step 1's public
computation stops remain in place. There is no new runtime command, aggregate
method or fallback that sends rows to the client or another owner.

The prototype in `scratch/core` established arithmetic parity only. It samples
masks modulo the BGV **plaintext** modulus and rerandomizes by adding an
encryption of zero. It does not implement the requested uniform mask over the
whole **ciphertext** modulus. Its joint-seed test is separate from key and
ciphertext generation. It has no secret-multiplier check lane. Its traffic
and timing results cannot price the requested complete protection.

Fable section 3 supplies design suggestions, then explicitly leaves the
composition of its two protections open. Lattigo v6.2.0's `SECURITY.md`, section
“Circuit Privacy,” states that circuit privacy is not automatic. Installing
Lattigo, authenticating the peer and passing arithmetic tests do not supply a
complete active-input protocol specification.

For each requested piece:

- **Whole-modulus masks, fresh rerandomization and joint public seeds:** the
  intended guarantee is that a key owner learns only the permitted masked
  output; it is not established by this implementation. An outside
  cryptographer must specify and review the accepted key/ciphertext relation,
  mask and reconstruction domains, randomness derivation, rerandomization or
  flooding construction, and their whole-session privacy/correctness proof.
- **Secret-multiplier lane and fresh session keys:** the intended guarantee is
  that an inconsistent reply cannot authorize any release; it is not
  implemented. An outside cryptographer must specify and review the check
  equation, modulus/precision compatibility, soundness target over the
  session, and its composition with masked replies before implementation.

A concrete specification must also say which party verifies each check,
which messages it uses, and how both owners authorize the complete release
before any portion is returned. The implementation then needs functional
tests for fresh keys/seeds/masks, agreement, mismatches, session termination
and local abort logging. These are integration and correctness tests, not
cryptanalytic key-recovery tests.

Do not derive the packed/seeded wire format from the unprotected prototype
and call it compliant. The 74 bytes/value target remains unmeasured until
the complete protocol, parameter profile and reply-packing specification
are implemented. No parameter-hardness assessment is included here.

The client contains preparatory, internal consumers of already released
centered moments. Their synthetic tests do not exercise nfilter, a protected
release or server-side reuse. Poisson and logistic remain deferred until the
first family group passes through the protected federation.

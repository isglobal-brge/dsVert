# Phase 5 cost-addendum chain kernels

Status: functional kernels and synthetic oracles, **not complete release routes**.
No phase-5 real-data endpoint is registered. Step 11 remains unpublished and is
not implemented beyond the existing test dealer.

`internal/cross/quadratic.go` uses Lattigo BGV for linear slot combinations
under one owner's key and exactly one ciphertext-ciphertext product. It has no
relinearisation key. Degree-two ciphertexts have a distinct type: they cannot
enter `KeyedRow`, whose components denote separate owners' keys. There is no
degree-two profile selector, release method or dispatch command.

The synthetic GEE fixture places the jth cluster member in slot c of upload j.
Clear evaluator multipliers form the encrypted cluster cross sums without slot
movement. An encrypted unit row represents the evaluator's local score term in
the same linear expression. The final column-pair products sum to the sandwich;
no per-cluster score is released. The tests verify exact integer identities,
including negative inputs, using independent main/check ciphertexts.

The synthetic Cox fixture sums constant ciphertexts of the other owner's event
shares by the time owner's masks. The resulting row factor multiplies x*v for
the score or x*x'*v for final information. Neither released sum requires engine
products. After E*p protected first-moment/reciprocal products, the final outer
products also belong on the chain. These fixtures use explicitly supplied
integer shares; they do not implement a modular-field-to-integer exit.

`quadraticTotalForTest` checks the plain BGV identity c1*s+c2*s^2 with Lattigo's
decryptor, providing only the constant coefficient to the synthetic decoder.
It exists only in the test executable. It deliberately adds no flooding and
makes no security claim about the check-lane product. The addendum marks that
composition and its degree-two noise/flood profile for the outside reviewer.
The existing **linear** release budget must not be silently reused here.

`tests/p5/cox-chain-reference.R` is a plaintext oracle with score-only damped
BFGS passes and final information/likelihood once. Its comparisons to `coxph`
cover untied events, Breslow ties and strata with two owner partitions, weights
and offsets. Its output explicitly says `simulated=TRUE`,
`production_release=FALSE`, `certificate=NULL`. Plaintext parity is not an
end-to-end protected fit or its numerical certificate.

The cost ledger now prices the **candidate** graph: zero engine products for
GEE's released sandwich; E*p for Cox's protected final means, with no first
moments during score-only passes. It retains the full catalogue and marks
three-owner mixed-key products unspecified. Historical engine-only outer-product
floors cannot be applied to this changed graph; removing them establishes no
measured chain saving. Complete fit prices remain unknown.

Milestone 5 still needs the specified degree-two release profile/composition,
field-to-integer exit, actual protected family evaluation, all numerical error
contributions and the protected influence guard. These dependencies remain
explicit instead of introducing a new release, conversion or accepted case.

## Step E: piece C (unregistered, tests only)

`internal/cross/sharing.go` uses Lattigo v6.2 `mpbgv.EncToShareProtocol`
(Mouchet et al., PoPETs 2021, section 5,
https://petsymposium.org/popets/2021/popets-2021-0071.php). It applies
`GenShare` separately to each named linear key part, after fresh row zeros,
and `GetShare` only at the last owner. Each owner retains only plan-selected
slots, separately for main and twin. Shares never undergo signed integer
reconstruction: the product fixture uses CRT representatives solely to feed
ordinary lane arithmetic. Conversion IDs are single use.

The library takes Gaussian flooding; the adapter retains the existing
64-bit ratio, requests sigma at least the existing radius, and checks its
six-sigma support against the ciphertext capacity. `SharingProfile` reserves
capacity through the existing parameter selector and then checks the actual
workload. This is a functional capacity check, not a security assessment or
approval of this composition.

`sharing_products_test.go` implements C3-C5 only in the test executable.
It reuses the owners' existing keys. Main and first-factor twin are ordinary
independently checked cross-sum uploads. Contributions for each uploading
owner are accumulated, including its local diagonal; fresh pairwise-seed
zero-sum pads are added before that subtotal is decoded by the client.
The ordinary checks and probes precede the aggregate C4 twin check and final
signed CRT bound. No individual cross product or cluster score is decoded.
No square-secret key, mixed-key ciphertext product, or piece-A release is added.

`tests/p5/test-chain-shares.R` checks an independence GEE sandwich at the
plain-R linear-fit coefficients and Breslow score/information moments at fixed
coefficients, for two and three owners. The GEE cluster scores are built as
sums of separately owned monomials; the Cox masks and death multiplicities are
last-owner factors. The Cox reciprocal and final means are reference fixtures
in this test, so this is not an end-to-end protected Cox fit. Each invocation
reports elapsed native time, counted serialized payload sizes and scheduled
rounds; these are not DSI measurements or complete-fit prices. Full slot
polynomials and small-fixture setup overhead are charged, not divided into
an assumed packed price.

All of C remains marked for outside review by chain draft 1. Registration,
production chain entry and the accepted cases are unchanged. Piece A is left
untouched. The earlier quadratic algebra oracle remains historical test
coverage, not a release route or a dependency of piece C.

## Step E: piece B

`Session.ExitIntegers` derives k from each declared absolute wire bound and
requires `k + MaskBits + ceil(log2 owners) + 2 <= floor(log2 p)` before
preprocessing. Field sizing includes this condition. Each owner draws its own
uniform integer mask, inputs it through the same SPDZ input implementation,
and the owners open `x + sum(mask) + 2^k`. Echo, MAC check and journal completion
all precede access to any integer factor. Owner 1 subtracts its mask and the
offset; others negate their masks. The resulting integer shares add exactly,
including at negative endpoints. A wire exits once; opaque native handles
provide reusable copies and expire when the session closes. No share can be
formatted or serialized as a value. The older `Exit` fixture returns only
field residues and is explicitly not the integer-chain adapter.

Two-/three-owner tests cover signed endpoints, zero, repeated use, teardown,
serialization refusal and the exact B1 capacity boundary. Step 11 remains
unavailable outside the test dealer; no registry or command was added.

# Third-party notices

The garbled-circuit runtime links these MIT-licensed modules by Markku Rossi:

- github.com/markkurossi/mpc, Copyright 2019 Markku Rossi;
- github.com/markkurossi/crypto, Copyright 2023 Markku Rossi;
- github.com/markkurossi/tabulate, Copyright 2020 Markku Rossi.

Their license texts are included in third_party/markkurossi-mpc.LICENSE,
third_party/markkurossi-crypto.LICENSE, and third_party/markkurossi-tabulate.LICENSE.

The runtime also links golang.org/x/crypto v0.50.0 and indirectly
 golang.org/x/text v0.36.0, Copyright 2009 The Go Authors, BSD-3-Clause.
The common license text is included in third_party/golang-x.LICENSE.

Identifier hashing uses github.com/bytemare/ecc v0.10.0 (MIT), with
github.com/bytemare/hash v0.6.3 and github.com/bytemare/secp256k1 v0.5.0
(MIT). Their licenses are in third_party/bytemare-{ecc,hash,secp256k1}.LICENSE.
Its P-256 implementation uses Fiat field arithmetic derived from Go and
filippo.io/nistec v0.0.4 (BSD-3-Clause). The Go license is also retained in
third_party/filippo-nistec.LICENSE. Transitive curve support includes
filippo.io/edwards25519 v1.2.0 (BSD-3-Clause) and github.com/gtank/ristretto255
v0.2.0 (BSD-3-Clause), with licenses in third_party/filippo-edwards25519.LICENSE
and third_party/gtank-ristretto255.LICENSE. Only the P-256 suite is used here.

# Third-party notices

The garbled-circuit runtime links these MIT-licensed modules by Markku Rossi:

- github.com/markkurossi/mpc, Copyright 2019 Markku Rossi;
- github.com/markkurossi/crypto, Copyright 2023 Markku Rossi;
- github.com/markkurossi/tabulate, Copyright 2020 Markku Rossi.

Their license texts are included in third_party/markkurossi-mpc.LICENSE,
third_party/markkurossi-crypto.LICENSE, and third_party/markkurossi-tabulate.LICENSE.

The runtime also links golang.org/x/crypto v0.57.0 and indirectly
 golang.org/x/text v0.42.0, golang.org/x/sys v0.48.0 and golang.org/x/exp
v0.0.0-20250506013437-ce4c2cf36ca6, Copyright 2009 The Go Authors, BSD-3-Clause.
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

The cross sums and keyed chains use github.com/tuneinsight/lattigo/v6 v6.3.0,
Copyright 2022 EPFL, Tune Insight SA, Apache-2.0; its license and notice are in
third_party/tuneinsight-lattigo.LICENSE and third_party/tuneinsight-lattigo.NOTICE.
Lattigo links github.com/ALTree/bigfloat v0.2.0 (MIT, Copyright 2015 Alberto
Donizetti), github.com/google/go-cmp v0.7.0 (BSD-3-Clause, Copyright 2017 The Go
Authors) and github.com/stretchr/testify v1.10.0 (MIT, Copyright 2012-2020 Mat
Ryer, Tyler Bunnell and contributors), which brings github.com/davecgh/go-spew
v1.1.1 (ISC, Copyright 2012-2016 Dave Collins), github.com/pmezard/go-difflib
v1.0.0 (BSD-3-Clause, Copyright 2013 Patrick Mezard) and gopkg.in/yaml.v3 v3.0.1
(MIT and Apache-2.0, Copyright 2006-2011 Kirill Simonov and 2011-2019 Canonical
Ltd.). Their licenses are in third_party/altree-bigfloat.LICENSE,
third_party/google-go-cmp.LICENSE, third_party/stretchr-testify.LICENSE,
third_party/davecgh-go-spew.LICENSE, third_party/pmezard-go-difflib.LICENSE,
third_party/go-yaml-yaml.LICENSE and third_party/go-yaml-yaml.NOTICE.

The MASCOT SHAKE PRFs use the Keccak-f[1600] permutation of
github.com/cloudflare/circl v1.6.5 (BSD-3-Clause, Copyright 2019 Cloudflare;
it retains code under the Go Authors' BSD-3-Clause license). Its license is in
third_party/cloudflare-circl.LICENSE.

package cross

import (
	"errors"
	"math/big"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// PublishedRule names the selected table, not a new estimate or approval of
// the protocol composition. See inst/docs/parameters.md.
const PublishedRule = "HE-standard-2018-classical-128-ternary"

func modulusLimit(n int) int {
	switch n {
	case 8192:
		return 218
	case 16384:
		return 438
	case 32768:
		return 881
	}
	return 0
}

func modulusProduct(q, p []uint64) *big.Int {
	product := big.NewInt(1)
	for _, primes := range [][]uint64{q, p} {
		for _, prime := range primes {
			product.Mul(product, new(big.Int).SetUint64(prime))
		}
	}
	return product
}

// StandardDimension returns the smallest listed dimension containing the
// actual QP product. Functional noise/depth checks must also pass at that N.
func StandardDimension(q, p []uint64) (int, error) {
	if len(q) == 0 {
		return 0, errors.New("missing ciphertext modulus")
	}
	for _, primes := range [][]uint64{q, p} {
		for _, prime := range primes {
			if prime < 2 {
				return 0, errors.New("invalid ciphertext modulus")
			}
		}
	}
	product := modulusProduct(q, p)
	for _, n := range []int{8192, 16384, 32768} {
		if product.Cmp(new(big.Int).Lsh(big.NewInt(1), uint(modulusLimit(n)))) <= 0 {
			return n, nil
		}
	}
	return 0, errors.New("ciphertext modulus exceeds the published parameter rule")
}

// CheckStandard enforces the published table and its distributions exactly.
// It deliberately does not infer a security claim from functional tests.
func CheckStandard(par bgv.Parameters) error {
	limit := modulusLimit(par.N())
	if limit == 0 || modulusProduct(par.Q(), par.P()).Cmp(new(big.Int).Lsh(big.NewInt(1), uint(limit))) > 0 {
		return errors.New("ciphertext parameters exceed the published parameter rule")
	}
	if par.Xs() != (ring.Ternary{P: 2.0 / 3.0}) {
		return errors.New("the published parameter rule requires dense uniform ternary secrets")
	}
	if par.Xe() != (ring.DiscreteGaussian{Sigma: 3.2, Bound: 19.2}) || par.Xe() != rlwe.DefaultXe {
		return errors.New("the published parameter rule requires Lattigo default Gaussian errors")
	}
	return nil
}

// StandardRecord contains public parameters only. Decimal prime strings avoid
// rounding in downstream JSON readers.
func StandardRecord(par bgv.Parameters) map[string]interface{} {
	strings := func(values []uint64) []string {
		out := make([]string, len(values))
		for i, v := range values {
			out[i] = new(big.Int).SetUint64(v).String()
		}
		return out
	}
	product := modulusProduct(par.Q(), par.P())
	bits := new(big.Int).Sub(product, big.NewInt(1)).BitLen()
	return map[string]interface{}{
		"rule": PublishedRule, "n": par.N(), "q_primes": strings(par.Q()), "p_primes": strings(par.P()),
		"plaintext_modulus": new(big.Int).SetUint64(par.PlaintextModulus()).String(), "qp": product.String(), "log2_qp": par.LogQP(), "ceil_log2_qp": bits,
		"maximum_log2_qp": modulusLimit(par.N()), "secret": "dense-uniform-ternary",
		"error_sigma": 3.2, "error_bound": 19.2, "composition_review": "pending",
	}
}

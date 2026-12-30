package cross

import (
	"math/big"
	"math/bits"
	"testing"
)

func TestProfileCapacity(t *testing.T) {
	for _, n := range []int{1000, 10000, 100000} {
		for _, fraction := range []uint{40, 44, 48} {
			bound := new(big.Int).Lsh(big.NewInt(int64(n*21)), 2*fraction+2)
			uploads := (n*231-1)/2048 + 1
			layout := Layout{Uploads: uploads, Targets: 177, Packing: 4, Direct: true}
			p, err := NewProfile(bound, layout)
			require(t, err)
			capacity := big.NewInt(1)
			for _, par := range p.Params {
				if par.LogN() != 13 || par.QCount() != 4 {
					t.Fatal("ciphertext profile changed")
				}
				capacity.Mul(capacity, new(big.Int).SetUint64(par.PlaintextModulus()))
				_, err := NoiseRadius(par, layout)
				require(t, err)
			}
			if capacity.Cmp(new(big.Int).Lsh(bound, 1)) <= 0 {
				t.Fatal("insufficient signed integer capacity")
			}
			x := new(big.Int).Neg(new(big.Int).Sub(bound, big.NewInt(1)))
			residues := make([]uint64, len(p.Params))
			for i, par := range p.Params {
				residues[i] = residue(x, par.PlaintextModulus())
			}
			got, err := Reconstruct(p, residues, bound)
			require(t, err)
			if got.Cmp(x) != 0 {
				t.Fatal("signed boundary reconstruction")
			}
			t.Logf("rows=%d fraction=%d width=%d lanes=%d uploads=%d", n, fraction,
				bits.Len64(p.Params[0].PlaintextModulus()), len(p.Params), uploads)
		}
	}
}

func TestWideScalarProducts(t *testing.T) {
	for _, width := range []uint{31, 37, 43, 49} {
		modulus := (uint64(1) << width) - 25
		for _, a := range []uint64{0, 1, modulus / 2, modulus - 1} {
			for _, b := range []uint64{0, 1, modulus / 2, modulus - 1} {
				want := new(big.Int).Mul(new(big.Int).SetUint64(a), new(big.Int).SetUint64(b))
				want.Mod(want, new(big.Int).SetUint64(modulus))
				if mulMod(a, b, modulus) != want.Uint64() {
					t.Fatal("wide scalar product differs from integer oracle")
				}
			}
		}
	}
}

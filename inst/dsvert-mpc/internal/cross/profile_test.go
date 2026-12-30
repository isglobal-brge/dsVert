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

// Wide lanes replace the ciphertext modulus as well: every one of its primes
// stays above every lane, inside the published rule, and the standard modulus
// is kept wherever wide lanes would not make a value's polynomials smaller.
func TestWideLanes(t *testing.T) {
	layout := Layout{Uploads: 21, Targets: 13, Direct: true}
	standard, err := NewProfile(new(big.Int).Lsh(big.NewInt(1), 96), layout)
	require(t, err)
	if len(standard.Params) != 2 || bits.Len64(standard.Params[0].PlaintextModulus()) != 49 || serializedBits(standard.Params[0].Q()) != 202 {
		t.Fatal("two standard lanes were not kept")
	}
	// A logistic score pass at 10,000 and at 100,000 rows, p = 20, 40 fractional bits.
	for _, rows := range []int64{10000, 100000} {
		bound := new(big.Int).Lsh(big.NewInt(rows*17), 82)
		p, err := NewProfile(bound, layout)
		require(t, err)
		if len(p.Params) != 2 {
			t.Fatalf("rows=%d: %d lanes", rows, len(p.Params))
		}
		capacity := big.NewInt(1)
		for _, par := range p.Params {
			require(t, CheckStandard(par))
			lane := par.PlaintextModulus()
			if bits.Len64(lane) != 53 || par.QCount() != 4 || serializedBits(par.Q()) != 216 || par.LogQP() >= 213 {
				t.Fatal("unexpected wide profile")
			}
			for _, q := range par.Q() {
				if q <= lane || bits.Len64(q) != 54 {
					t.Fatal("a ciphertext prime is not above the wide lane")
				}
			}
			capacity.Mul(capacity, new(big.Int).SetUint64(lane))
		}
		if capacity.Cmp(new(big.Int).Lsh(bound, 1)) <= 0 {
			t.Fatal("insufficient signed integer capacity")
		}
		t.Logf("rows=%d: 2 lanes of 53 bits, log2 Q %.4f, %d bits per coefficient (standard: 3 lanes, 202 bits)",
			rows, p.Params[0].LogQP(), serializedBits(p.Params[0].Q()))
	}
}

func TestWideScalarProducts(t *testing.T) {
	for _, width := range []uint{31, 37, 43, 49, 53} {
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

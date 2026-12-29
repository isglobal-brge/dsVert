// Package cross contains the exact arithmetic of the draft-2 cross sum.
// It is not a network endpoint: the native federation must authorize messages.
package cross

import (
	"crypto/rand"
	"errors"
	"math"
	"math/big"
	"math/bits"

	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// Profile is an explicitly unreviewed functional profile. Increasing integer
// capacity adds plaintext CRT lanes, never ciphertext modulus bits.
type Profile struct {
	Params []bgv.Parameters
}

func NewProfile(bound *big.Int) (Profile, error) {
	if bound == nil || bound.Sign() < 0 {
		return Profile{}, errors.New("invalid integer bound")
	}
	g := ring.NewNTTFriendlyPrimesGenerator(31, 16384)
	modulus, need := big.NewInt(1), new(big.Int).Lsh(bound, 1)
	p := Profile{}
	for modulus.Cmp(need) <= 0 || len(p.Params) == 0 {
		t, err := g.NextDownstreamPrime()
		if err != nil {
			return Profile{}, err
		}
		par, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{
			LogN: 13, LogQ: []int{50, 50, 50, 50}, PlaintextModulus: t,
		})
		if err != nil {
			return Profile{}, err
		}
		p.Params = append(p.Params, par)
		modulus.Mul(modulus, new(big.Int).SetUint64(t))
	}
	return p, nil
}

// Quantize rounds the exact binary value of x, with ties away from zero.
func Quantize(x float64, fractionalBits int) (*big.Int, error) {
	if math.IsNaN(x) || math.IsInf(x, 0) || fractionalBits < 0 {
		return nil, errors.New("non-finite or invalid fixed-point input")
	}
	// Decode the exact IEEE-754 value directly. A binary64 is an integer
	// significand times a power of two, so no rational allocation or division
	// is needed, including for subnormals and scales above binary64's range.
	encoded := math.Float64bits(x)
	significand := encoded & ((uint64(1) << 52) - 1)
	exponent := int((encoded >> 52) & 2047)
	shift := -1074
	if exponent != 0 {
		significand |= uint64(1) << 52
		shift = exponent - 1023 - 52
	}
	shift += fractionalBits
	q := new(big.Int)
	if shift >= 0 {
		q.SetUint64(significand).Lsh(q, uint(shift))
	} else if shift >= -53 {
		cut := uint(-shift)
		rounded := significand >> cut
		if significand&((uint64(1)<<cut)-1) >= uint64(1)<<(cut-1) {
			rounded++
		}
		q.SetUint64(rounded)
	}
	if encoded>>63 != 0 {
		q.Neg(q)
	}
	return q, nil
}

func residue(x *big.Int, t uint64) uint64 {
	return new(big.Int).Mod(x, new(big.Int).SetUint64(t)).Uint64()
}

// DecodeScalar reproduces BGV's coefficient decoder with scalar exact integer
// arithmetic. Parts are coefficient-domain residues modulo Q, not plaintext
// shares and not BFV's Q/t-scaled messages.
func DecodeScalar(par bgv.Parameters, a, b *big.Int, scale uint64) (uint64, error) {
	q := par.RingQ().ModulusAtLevel[par.MaxLevel()]
	if a == nil || b == nil || a.Sign() < 0 || b.Sign() < 0 || a.Cmp(q) >= 0 || b.Cmp(q) >= 0 {
		return 0, errors.New("invalid reconstruction residue")
	}
	t := new(big.Int).SetUint64(par.PlaintextModulus())
	inv := new(big.Int).ModInverse(new(big.Int).SetUint64(scale), t)
	if inv == nil {
		return 0, errors.New("invalid BGV metadata scale")
	}
	z := new(big.Int).Add(a, b)
	z.Mul(z, t).Mod(z, q)
	if z.Cmp(new(big.Int).Rsh(new(big.Int).Set(q), 1)) > 0 {
		z.Sub(z, q)
	}
	z.Mod(z, t).Mul(z, inv).Mod(z, t)
	return z.Uint64(), nil
}

func Reconstruct(p Profile, residues []uint64, bound *big.Int) (*big.Int, error) {
	if len(residues) != len(p.Params) || bound == nil || bound.Sign() < 0 {
		return nil, errors.New("invalid reconstruction shape")
	}
	x, modulus := new(big.Int), big.NewInt(1)
	for i, par := range p.Params {
		t := new(big.Int).SetUint64(par.PlaintextModulus())
		if residues[i] >= t.Uint64() {
			return nil, errors.New("noncanonical plaintext residue")
		}
		d := new(big.Int).Sub(new(big.Int).SetUint64(residues[i]), new(big.Int).Mod(x, t))
		d.Mul(d, new(big.Int).ModInverse(modulus, t)).Mod(d, t)
		x.Add(x, d.Mul(d, modulus))
		modulus.Mul(modulus, t)
	}
	if modulus.Cmp(new(big.Int).Lsh(bound, 1)) <= 0 {
		return nil, errors.New("insufficient plaintext lanes")
	}
	if x.Cmp(new(big.Int).Rsh(new(big.Int).Set(modulus), 1)) > 0 {
		x.Sub(x, modulus)
	}
	if new(big.Int).Abs(new(big.Int).Set(x)).Cmp(bound) > 0 {
		return nil, errors.New("total exceeds its plan bound")
	}
	return x, nil
}

// Uniform scalar sampling is used for check multipliers, probes and flooding.
func uniform(n *big.Int) (*big.Int, error) { return rand.Int(rand.Reader, n) }

func flood(x, q, radius *big.Int) (*big.Int, error) {
	width := new(big.Int).Add(new(big.Int).Lsh(radius, 1), big.NewInt(1))
	r, err := uniform(width)
	if err != nil {
		return nil, err
	}
	return r.Sub(r, radius).Add(r, x).Mod(r, q), nil
}

// Polynomial serialization only: retain exactly ceil(log2(q)) bits per
// coefficient. The library remains responsible for all polynomial arithmetic.
func pack(par bgv.Parameters, p ring.Poly) []byte {
	size := 0
	for _, q := range par.Q() {
		size += par.N() * bits.Len64(q-1) / 8
	}
	out := make([]byte, size)
	bit := 0
	for j, q := range par.Q() {
		w := bits.Len64(q - 1)
		for _, v := range p.Coeffs[j] {
			for k := 0; k < w; k++ {
				out[bit>>3] |= byte((v>>k)&1) << (bit & 7)
				bit++
			}
		}
	}
	return out
}

func unpack(par bgv.Parameters, data []byte) (ring.Poly, error) {
	size := 0
	for _, q := range par.Q() {
		size += par.N() * bits.Len64(q-1) / 8
	}
	if len(data) != size {
		return ring.Poly{}, errors.New("invalid polynomial length")
	}
	p, bit := par.RingQ().NewPoly(), 0
	for j, q := range par.Q() {
		w := bits.Len64(q - 1)
		for i := range p.Coeffs[j] {
			var v uint64
			for k := 0; k < w; k++ {
				v |= uint64((data[bit>>3]>>(bit&7))&1) << k
				bit++
			}
			if v >= q {
				return ring.Poly{}, errors.New("noncanonical polynomial coefficient")
			}
			p.Coeffs[j][i] = v
		}
	}
	return p, nil
}

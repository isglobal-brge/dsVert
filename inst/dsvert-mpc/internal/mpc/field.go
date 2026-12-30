// Package mpc contains prime-field arithmetic and the provisional online engine.
// It is not a registered worker endpoint. Production chain entry is unavailable.
package mpc

import (
	"crypto/rand"
	"errors"
	"math"
	"math/big"

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

type Field struct {
	prime *big.Int
	width int
}

func NewField(decimal string) (*Field, error) {
	p, ok := new(big.Int).SetString(decimal, 10)
	if !ok || p.String() != decimal || p.Cmp(big.NewInt(2)) <= 0 || !p.ProbablyPrime(64) {
		return nil, errors.New("invalid MPC prime field")
	}
	return &Field{prime: p, width: (p.BitLen() + 7) / 8}, nil
}
func (f *Field) Prime() *big.Int { return new(big.Int).Set(f.prime) }
func (f *Field) Width() int      { return f.width }

// Linear operations usually stay within one modulus of the canonical range.
// Keep the general normalization fallback for arbitrary signed public inputs.
func (f *Field) normalize(x *big.Int) *big.Int { return new(big.Int).Mod(x, f.prime) }
func (f *Field) reduce(z *big.Int) *big.Int {
	if z.Sign() < 0 {
		z.Add(z, f.prime)
		if z.Sign() < 0 {
			z.Mod(z, f.prime)
		}
	} else if z.Cmp(f.prime) >= 0 {
		z.Sub(z, f.prime)
		if z.Cmp(f.prime) >= 0 {
			z.Mod(z, f.prime)
		}
	}
	return z
}
func (f *Field) add(x, y *big.Int) *big.Int { return f.reduce(new(big.Int).Add(x, y)) }
func (f *Field) sub(x, y *big.Int) *big.Int { return f.reduce(new(big.Int).Sub(x, y)) }
func (f *Field) mul(x, y *big.Int) *big.Int { z := new(big.Int).Mul(x, y); return z.Mod(z, f.prime) }
func (f *Field) random() (*big.Int, error)  { return rand.Int(rand.Reader, f.prime) }

// Encode and Decode are exact unsigned residues. They never use binary64.
func (f *Field) Encode(x *big.Int) ([]byte, error) {
	if x == nil || x.Sign() < 0 || x.Cmp(f.prime) >= 0 {
		return nil, errors.New("noncanonical MPC residue")
	}
	return x.FillBytes(make([]byte, f.width)), nil
}
func (f *Field) Decode(data []byte) (*big.Int, error) {
	if len(data) != f.width {
		return nil, errors.New("invalid MPC residue width")
	}
	x := new(big.Int).SetBytes(data)
	if x.Cmp(f.prime) >= 0 {
		return nil, errors.New("noncanonical MPC residue")
	}
	return x, nil
}

// Fits charges the declared absolute integer bound, sign and mask margin.
// The graph must include pre-truncation products and mask intermediates.
func (f *Field) Fits(bound *big.Int, maskBits uint) bool {
	return bound != nil && bound.Sign() >= 0 && maskBits >= 64 &&
		new(big.Int).Lsh(new(big.Int).Lsh(bound, 1), maskBits).Cmp(f.prime) < 0
}
func (f *Field) Signed(x *big.Int) (*big.Int, error) {
	if _, err := f.Encode(x); err != nil {
		return nil, err
	}
	z := new(big.Int).Set(x)
	if z.Cmp(new(big.Int).Rsh(f.Prime(), 1)) > 0 {
		z.Sub(z, f.prime)
	}
	return z, nil
}
func (f *Field) Quantize(x float64, fraction int, bound *big.Int) (*big.Int, *big.Rat, error) {
	if fraction < 0 || !f.Fits(bound, 64) {
		return nil, nil, errors.New("invalid MPC quantization range")
	}
	z, err := xsum.Quantize(x, fraction)
	if err != nil {
		return nil, nil, err
	}
	if new(big.Int).Abs(z).Cmp(bound) > 0 {
		return nil, nil, errors.New("input exceeds declared MPC range")
	}
	exact := new(big.Rat).SetFloat64(x)
	decoded := new(big.Rat).SetFrac(z, new(big.Int).Lsh(big.NewInt(1), uint(fraction)))
	e := new(big.Rat).Abs(new(big.Rat).Sub(exact, decoded))
	return f.normalize(z), e, nil
}

// Reconstruct is for named, checked release residues only. The caller owns
// admission and the release barrier. Decode once, after exact modular addition.
func (f *Field) Reconstruct(parts [][]byte, fraction uint) (float64, *big.Rat, error) {
	if len(parts) < 2 {
		return 0, nil, errors.New("incomplete MPC release")
	}
	sum := new(big.Int)
	for _, part := range parts {
		x, err := f.Decode(part)
		if err != nil {
			return 0, nil, err
		}
		sum = f.add(sum, x)
	}
	z, _ := f.Signed(sum)
	r := new(big.Rat).SetFrac(z, new(big.Int).Lsh(big.NewInt(1), fraction))
	value, _ := r.Float64()
	if math.IsInf(value, 0) {
		return 0, nil, errors.New("MPC release exceeds binary64 range")
	}
	e := new(big.Rat).Abs(new(big.Rat).Sub(r, new(big.Rat).SetFloat64(value)))
	return value, e, nil
}

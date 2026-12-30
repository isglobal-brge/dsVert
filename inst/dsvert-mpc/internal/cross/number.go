// Package cross contains the exact arithmetic of the draft-2 cross sum.
// It is not a network endpoint: the native federation must authorize messages.
package cross

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"math/bits"
	"sync"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// Profile follows the published parameter rule. Its use in this composition
// remains subject to outside review. Integer capacity adds plaintext CRT lanes.
type Profile struct {
	Params []bgv.Parameters
	Chain  *ChainWork
}

var capacityReference struct {
	sync.Once
	par bgv.Parameters
	err error
}

// wideWidth is the nominal width of the wide plaintext lanes. Lattigo's BGV
// requires the plaintext modulus below the first ciphertext prime, so the
// 49-bit ceiling of the standard lanes comes from the 50-bit ciphertext
// primes, not from the noise inequality. Wide lanes therefore have their own
// ciphertext modulus: the four NTT-friendly primes just above 2^53, each above
// every wide lane as the 50-bit primes are above every standard lane. Their
// product is below 2^213, inside the published rule for this N. N, both
// sampling distributions and the flooding inequality are the same. Lane
// residues stay below 2^53, the largest integers a binary64 carries exactly.
const wideWidth uint64 = 53

var wideModulus = sync.OnceValues(func() ([]uint64, error) {
	g := ring.NewNTTFriendlyPrimesGenerator(wideWidth, 16384)
	return g.NextUpstreamPrimes(4)
})

// serializedBits is the size of one packed coefficient, as pack writes it.
func serializedBits(primes []uint64) int {
	size := 0
	for _, q := range primes {
		size += bits.Len64(q - 1)
	}
	return size
}

// laneCount returns how many lanes of this nominal width hold 2*bound, or an
// error when one such lane does not fit the noise inequality over primes.
func laneCount(bound *big.Int, layout Layout, degree int, width uint64, primes []uint64) (int, error) {
	g := ring.NewNTTFriendlyPrimesGenerator(width, 16384)
	largest, err := g.NextDownstreamPrime()
	if err != nil {
		return 0, err
	}
	// Reject widths using scalar arithmetic before allocating their RNS
	// rings. The actual constructed parameters are checked again below.
	if _, err := noiseRadius(degree, largest, primes, layout); err != nil {
		return 0, err
	}
	modulus := new(big.Int).SetUint64(largest)
	need := new(big.Int).Lsh(bound, 1)
	lanes := 1
	for modulus.Cmp(need) <= 0 {
		next, err := g.NextDownstreamPrime()
		if err != nil {
			return 0, err
		}
		modulus.Mul(modulus, new(big.Int).SetUint64(next))
		lanes++
	}
	return lanes, nil
}

// ProfileCapacity selects only public scalar parameters. Layout planning uses
// this same function as construction, without allocating a ring per candidate.
func ProfileCapacity(bound *big.Int, layout Layout) (uint64, int, error) {
	if bound == nil || bound.Sign() < 0 {
		return 0, 0, errors.New("invalid integer bound")
	}
	if layout.Uploads < 1 || layout.Targets < 1 {
		return 0, 0, errors.New("empty cross-sum profile")
	}
	capacityReference.Do(func() {
		var base Profile
		base, capacityReference.err = profileAtWidth(new(big.Int), 31)
		if capacityReference.err == nil {
			capacityReference.par = base.Params[0]
		}
	})
	if capacityReference.err != nil {
		return 0, 0, capacityReference.err
	}
	par := capacityReference.par
	// Standard lanes: widen only the plaintext CRT lanes. Q, N, all sampling
	// distributions and the flooding inequality remain unchanged. Stay below
	// the 50-bit Q generators so plaintext and ciphertext primes cannot
	// coincide. Lattigo's parameter validation remains authoritative.
	width, lanes := uint64(0), 0
	for w := uint64(49); w >= 31 && lanes == 0; w-- {
		if count, err := laneCount(bound, layout, par.N(), w, par.Q()); err == nil {
			width, lanes = w, count
		}
	}
	// Wide lanes are used only when they make the polynomials of one value
	// smaller in total, which needs fewer lanes.
	wide, err := wideModulus()
	if err != nil {
		return 0, 0, err
	}
	if count, err := laneCount(bound, layout, par.N(), wideWidth, wide); err == nil &&
		(lanes == 0 || count*serializedBits(wide) < lanes*serializedBits(par.Q())) {
		return wideWidth, count, nil
	}
	if lanes == 0 {
		return 0, 0, errors.New("cross-sum tile exceeds ciphertext correctness budget")
	}
	return width, lanes, nil
}

func NewProfile(bound *big.Int, layout Layout) (Profile, error) {
	width, lanes, err := ProfileCapacity(bound, layout)
	if err != nil {
		return Profile{}, err
	}
	p, err := profileAtWidth(bound, width)
	if err != nil {
		return Profile{}, err
	}
	if len(p.Params) != lanes {
		return Profile{}, errors.New("profile capacity does not match construction")
	}
	for _, par := range p.Params {
		if _, err := NoiseRadius(par, layout); err != nil {
			return Profile{}, err
		}
	}
	return p, nil
}

func profileAtWidth(bound *big.Int, width uint64) (Profile, error) {
	g := ring.NewNTTFriendlyPrimesGenerator(width, 16384)
	modulus, need := big.NewInt(1), new(big.Int).Lsh(bound, 1)
	p := Profile{}
	for modulus.Cmp(need) <= 0 || len(p.Params) == 0 {
		t, err := g.NextDownstreamPrime()
		if err != nil {
			return Profile{}, err
		}
		literal := bgv.ParametersLiteral{
			LogN: 13, LogQ: []int{50, 50, 50, 50}, PlaintextModulus: t,
			Xs: ring.Ternary{P: 2.0 / 3.0}, Xe: rlwe.DefaultXe,
		}
		if width == wideWidth {
			wide, err := wideModulus()
			if err != nil {
				return Profile{}, err
			}
			literal.LogQ, literal.Q = nil, append([]uint64(nil), wide...)
		}
		par, err := bgv.NewParametersFromLiteral(literal)
		if err != nil {
			return Profile{}, err
		}
		p.Params = append(p.Params, par)
		if err := CheckStandard(par); err != nil {
			return Profile{}, err
		}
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

// Operands are canonical residues. Their full product may exceed uint64 when
// plaintext lanes are wider than 32 bits; the high limb is still below t.
func mulMod(a, b, t uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	_, r := bits.Div64(hi, lo, t)
	return r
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
	// An eight-byte sentinel permits word stores at the final partial word.
	// Only the original exact-length wire representation is returned.
	out := make([]byte, size+8)
	bit := 0
	for j, q := range par.Q() {
		w := bits.Len64(q - 1)
		for _, v := range p.Coeffs[j] {
			at, shift := bit>>3, uint(bit&7)
			v &= ^uint64(0) >> (64 - w)
			word := binary.LittleEndian.Uint64(out[at:]) | v<<shift
			binary.LittleEndian.PutUint64(out[at:], word)
			if w+int(shift) > 64 {
				out[at+8] |= byte(v >> (64 - shift))
			}
			bit += w
		}
	}
	return out[:size]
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
			at, shift := bit>>3, uint(bit&7)
			var word uint64
			if at+8 <= len(data) {
				word = binary.LittleEndian.Uint64(data[at:])
			} else {
				var tail [8]byte
				copy(tail[:], data[at:])
				word = binary.LittleEndian.Uint64(tail[:])
			}
			v := word >> shift
			if w+int(shift) > 64 {
				v |= uint64(data[at+8]) << (64 - shift)
			}
			v &= ^uint64(0) >> (64 - w)
			bit += w
			if v >= q {
				return ring.Poly{}, errors.New("noncanonical polynomial coefficient")
			}
			p.Coeffs[j][i] = v
		}
	}
	return p, nil
}

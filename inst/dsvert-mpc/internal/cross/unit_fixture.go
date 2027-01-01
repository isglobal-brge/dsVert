//go:build dsvert_p5_test

package cross

// Test-only implementation of the unit plan's seeded upload and post-flood
// high-bit wire codec. Protocol review remains external. The ordinary guard
// and production wire paths do not call these helpers.
import (
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
)

func (f *GuardFixture) seededUpload(t *testing.T, owner int, values []*big.Int, recipients ...int) GuardUpload {
	t.Helper()
	if owner < 0 || owner >= f.Owners || len(values) == 0 || len(values) > f.Profile.Params[0].N() {
		t.Fatal("seeded upload shape")
	}
	copies := 1
	if len(recipients) > 0 {
		copies = recipients[0]
	}
	u := GuardUpload{owner: owner, size: len(values)}
	for _, l := range f.lanes {
		seed := make([]byte, 32)
		_, err := rand.Read(seed)
		fixtureRequire(t, err)
		prng, err := sampling.NewKeyedPRNG(seed)
		fixtureRequire(t, err)
		g := multiparty.NewPublicKeyGenProtocol(l.par)
		a := g.SampleCRP(prng)
		s := g.AllocateShare()
		g.GenShare(l.secret[owner], a, &s)
		l.par.RingQ().IMForm(s.Value.Q, s.Value.Q)
		pt := bgv.NewPlaintext(l.par, l.par.MaxLevel())
		fixtureRequire(t, l.enc.Encode(guardResidues(values, l.par.PlaintextModulus(), l.par.N()), pt))
		l.par.RingQ().Add(s.Value.Q, pt.Value, s.Value.Q)
		wire := pack(l.par, s.Value.Q)
		metadata, err := pt.MetaData.MarshalBinary()
		fixtureRequire(t, err)
		ct := bgv.NewCiphertext(l.par, 1, l.par.MaxLevel())
		fixtureRequire(t, ct.MetaData.UnmarshalBinary(metadata))
		ct.Value[0], err = unpack(l.par, wire)
		fixtureRequire(t, err)
		prng, err = sampling.NewKeyedPRNG(seed)
		fixtureRequire(t, err)
		a = g.SampleCRP(prng)
		l.par.RingQ().IMForm(a.Value.Q, ct.Value[1])
		u.ct = append(u.ct, ct)
		u.wireBytes += uint64(len(seed) + len(wire) + len(metadata))
		f.Cost.Uploads += copies
	}
	f.Cost.Bytes += uint64(copies) * u.wireBytes
	return u
}

// Start with the unit plan's ceil(log2(t*(N+1)))+3 retained bits. Keep more
// when the public profile needs them for the unchanged correctness bound.
// Round only AFTER the
// unchanged fresh mask, rerandomization and flood. This uses Lattigo's exact
// CRT conversion; it is deliberately not the plan's faster RNS prototype.
func (f *GuardFixture) roundedWire(t *testing.T, l guardLane, ct *rlwe.Ciphertext, scalar bool) *rlwe.Ciphertext {
	t.Helper()
	rq := l.par.RingQ()
	q := rq.ModulusAtLevel[ct.Level()]
	width := new(big.Int).Mul(new(big.Int).SetUint64(l.par.PlaintextModulus()), big.NewInt(int64(l.par.N()+1)))
	keep := width.Sub(width, big.NewInt(1)).BitLen() + 3
	drop := q.BitLen() - keep
	// Correctness preflight only: retain the prototype's conservative 7-sigma
	// allowance. A narrower rounding interval can only reduce the added error.
	base := new(big.Int).Mul(l.radius, big.NewInt(7))
	factor := new(big.Int).Lsh(new(big.Int).SetUint64(l.par.PlaintextModulus()), 1)
	if new(big.Int).Mul(base, factor).Cmp(q) >= 0 {
		t.Fatal("return exceeds correctness budget before rounding")
	}
	for ; drop > 0; drop-- {
		errorBound := new(big.Int).Add(base, new(big.Int).Lsh(big.NewInt(int64(l.par.N()+1)), uint(drop-1)))
		if errorBound.Mul(errorBound, factor).Cmp(q) < 0 {
			break
		}
	}
	if drop < 1 {
		return f.wire(t, l, ct, scalar)
	}
	metadata, err := ct.MetaData.MarshalBinary()
	fixtureRequire(t, err)
	f.Cost.Bytes += uint64(len(metadata))
	out := bgv.NewCiphertext(l.par, 1, ct.Level())
	fixtureRequire(t, out.MetaData.UnmarshalBinary(metadata))
	half := new(big.Int).Lsh(big.NewInt(1), uint(drop-1))
	for part := 0; part < 2; part++ {
		poly := rq.NewPoly()
		rq.INTT(ct.Value[part], poly)
		count := l.par.N()
		if scalar && part == 0 {
			count = 1
		}
		values := make([]*big.Int, count)
		rq.PolyToBigint(poly, l.par.N()/count, values)
		wireBits := new(big.Int).Rsh(new(big.Int).Add(new(big.Int).Sub(q, big.NewInt(1)), half), uint(drop)).BitLen()
		wire := make([]byte, (count*wireBits+7)/8)
		for i, v := range values {
			v.Add(v, half).Rsh(v, uint(drop))
			unitPack(wire, i*wireBits, wireBits, v)
		}
		f.Cost.Bytes += uint64(len(wire))
		decoded := make([]*big.Int, l.par.N())
		for i := range decoded {
			decoded[i] = new(big.Int)
		}
		for i := 0; i < count; i++ {
			unitUnpack(wire, i*wireBits, wireBits, decoded[i])
			decoded[i].Lsh(decoded[i], uint(drop)).Mod(decoded[i], q)
		}
		rq.SetCoefficientsBigint(decoded, out.Value[part])
		rq.NTT(out.Value[part], out.Value[part])
	}
	return out
}

// Little-endian bit fields, with a byte at a time crossing each boundary.
func unitPack(dst []byte, offset, width int, value *big.Int) {
	v := value.Bytes()
	for used := 0; used < width; used += 8 {
		n := min(8, width-used)
		b := byte(0)
		if used/8 < len(v) {
			b = v[len(v)-1-used/8]
		}
		b &= byte((1 << uint(n)) - 1)
		at, shift := (offset+used)/8, uint((offset+used)%8)
		dst[at] |= b << shift
		if int(shift)+n > 8 {
			dst[at+1] |= b >> (8 - shift)
		}
	}
}
func unitUnpack(src []byte, offset, width int, value *big.Int) {
	v := make([]byte, (width+7)/8)
	for used := 0; used < width; used += 8 {
		n := min(8, width-used)
		at, shift := (offset+used)/8, uint((offset+used)%8)
		b := src[at] >> shift
		if int(shift)+n > 8 {
			b |= src[at+1] << (8 - shift)
		}
		v[len(v)-1-used/8] = b & byte((1<<uint(n))-1)
	}
	value.SetBytes(v)
}

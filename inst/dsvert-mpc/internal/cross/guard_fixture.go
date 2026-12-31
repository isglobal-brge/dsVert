//go:build dsvert_p5_test

package cross

// Draft 3 synthetic, two-owner arithmetic harness. Never a worker endpoint.
// This file implements the specified HE products and local share operations;
// it makes no claim about the security of their composition.
import (
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
)

type GuardShares [2][]*big.Int

type GuardCost struct {
	Bytes   uint64 `json:"native_payload_bytes"`
	Uploads int    `json:"ciphertext_uploads"`
	Returns int    `json:"ciphertext_returns"`
	Rounds  int    `json:"scheduled_rounds"`
	Masks   int    `json:"slot_masks"`
}

type guardLane struct {
	par     bgv.Parameters
	enc     *bgv.Encoder
	eval    *bgv.Evaluator
	encrypt [2]*rlwe.Encryptor
	decrypt [2]*rlwe.Decryptor
	radius  *big.Int
}

type GuardFixture struct {
	// Observe is an optional synthetic test observer, never an owner callback.
	Observe func(string, GuardShares)
	P       *big.Int
	Profile Profile
	Cost    GuardCost
	lanes   []guardLane
	crt     []*big.Int
}

func NewGuardFixture(t *testing.T, terms int) *GuardFixture {
	t.Helper()
	// Four wide lanes, chosen by the existing published table and flood budget.
	p, err := SharingProfile(new(big.Int).Lsh(big.NewInt(1), 199), ChainWork{Terms: terms, Blocks: 1, MinLanes: 4})
	fixtureRequire(t, err)
	f := &GuardFixture{P: big.NewInt(1), Profile: p}
	for _, par := range p.Params {
		if par.PlaintextModulus() <= 1<<50 {
			t.Fatal("draft 3 requires lanes above 2^50")
		}
		f.P.Mul(f.P, new(big.Int).SetUint64(par.PlaintextModulus()))
		radius, e := chainBudget(par, *p.Chain)
		fixtureRequire(t, e)
		l := guardLane{par: par, enc: bgv.NewEncoder(par), eval: bgv.NewEvaluator(par, nil), radius: radius[0]}
		for o := 0; o < 2; o++ {
			sk, pk := rlwe.NewKeyGenerator(par).GenKeyPairNew()
			l.encrypt[o] = rlwe.NewEncryptor(par, pk)
			l.decrypt[o] = rlwe.NewDecryptor(par, sk)
			raw, e := pk.MarshalBinary()
			fixtureRequire(t, e)
			f.Cost.Bytes += uint64(len(raw))
		}
		f.lanes = append(f.lanes, l)
	}
	for _, l := range f.lanes {
		q := new(big.Int).SetUint64(l.par.PlaintextModulus())
		a := new(big.Int).Quo(f.P, q)
		a.Mul(a, new(big.Int).ModInverse(a, q))
		f.crt = append(f.crt, a)
	}
	f.Cost.Rounds = 1 // exchange public keys
	return f
}
func (f *GuardFixture) mod(x *big.Int) *big.Int { return new(big.Int).Mod(x, f.P) }
func (f *GuardFixture) crtValues(lanes [][]uint64) []*big.Int {
	out := make([]*big.Int, len(lanes[0]))
	for i := range out {
		v := new(big.Int)
		for j := range lanes {
			v.Add(v, new(big.Int).Mul(new(big.Int).SetUint64(lanes[j][i]), f.crt[j]))
		}
		out[i] = v.Mod(v, f.P)
	}
	return out
}
func guardZeros(n int) []*big.Int {
	out := make([]*big.Int, n)
	for i := range out {
		out[i] = new(big.Int)
	}
	return out
}
func GuardEmpty(n int) GuardShares { return GuardShares{guardZeros(n), guardZeros(n)} }
func (f *GuardFixture) Share(t *testing.T, x []*big.Int, owner int) GuardShares {
	t.Helper()
	out := GuardEmpty(len(x))
	for i, v := range x {
		r, e := rand.Int(rand.Reader, f.P)
		fixtureRequire(t, e)
		out[owner][i] = r
		out[1-owner][i] = f.mod(new(big.Int).Sub(v, r))
	}
	f.Cost.Bytes += uint64(len(x) * ((f.P.BitLen() + 7) / 8))
	return out
}

// Mohassel-Zhang Theorem 1: the second owner truncates the magnitude of the
// negative representative. Returned shares retain signed integer form, so
// their reduction into a power-of-two circuit input requires no opening.
func (f *GuardFixture) Truncate(x GuardShares, d uint) GuardShares {
	out := GuardEmpty(len(x[0]))
	for i := range x[0] {
		out[0][i].Rsh(f.mod(x[0][i]), d)
		out[1][i].Neg(new(big.Int).Rsh(new(big.Int).Sub(f.P, f.mod(x[1][i])), d))
	}
	return out
}
func (f *GuardFixture) Add(a, b GuardShares) GuardShares {
	out := GuardEmpty(len(a[0]))
	for o := range out {
		for i := range out[o] {
			out[o][i] = f.mod(new(big.Int).Add(a[o][i], b[o][i]))
		}
	}
	return out
}
func (f *GuardFixture) Neg(a GuardShares) GuardShares {
	out := GuardEmpty(len(a[0]))
	for o := range out {
		for i := range out[o] {
			out[o][i] = f.mod(new(big.Int).Neg(a[o][i]))
		}
	}
	return out
}
func (f *GuardFixture) Identity(p int, scale uint) GuardShares {
	out := GuardEmpty(p * p)
	for i := 0; i < p; i++ {
		out[0][i*p+i].Lsh(big.NewInt(1), scale)
	}
	return out
}

// Every upload belongs to one owner; its private key is used only after a
// fresh mask in EVERY slot, a fresh encryption of zero and the prescribed
// flood have been added to the evaluated ciphertext.
type GuardUpload struct {
	owner int
	ct    []*rlwe.Ciphertext
	size  int
}

func (f *GuardFixture) Upload(t *testing.T, owner int, values []*big.Int) GuardUpload {
	t.Helper()
	u := GuardUpload{owner: owner, size: len(values)}
	if len(values) > f.Profile.Params[0].N() {
		t.Fatal("guard upload tile")
	}
	for _, l := range f.lanes {
		v := make([]uint64, l.par.N())
		for i, x := range values {
			v[i] = residue(x, l.par.PlaintextModulus())
		}
		pt := bgv.NewPlaintext(l.par, l.par.MaxLevel())
		fixtureRequire(t, l.enc.Encode(v, pt))
		ct, e := l.encrypt[owner].EncryptNew(pt)
		fixtureRequire(t, e)
		raw, e := ct.MarshalBinary()
		fixtureRequire(t, e)
		f.Cost.Bytes += uint64(len(raw))
		f.Cost.Uploads++
		// Exercise the actual ciphertext wire encoding, including metadata.
		copy := new(rlwe.Ciphertext)
		fixtureRequire(t, copy.UnmarshalBinary(raw))
		u.ct = append(u.ct, copy)
	}
	return u
}
func (f *GuardFixture) Return(t *testing.T, uploads []GuardUpload, factors [][]*big.Int) GuardShares {
	t.Helper()
	if len(uploads) == 0 || len(uploads) != len(factors) || len(uploads) > f.Profile.Chain.Terms {
		t.Fatal("guard return shape")
	}
	owner, size := uploads[0].owner, uploads[0].size
	var decoded, masks [][]uint64
	for lane, l := range f.lanes {
		var sum *rlwe.Ciphertext
		for j, u := range uploads {
			if u.owner != owner || u.size != size || len(factors[j]) != size {
				t.Fatal("mixed guard uploads")
			}
			v := make([]uint64, l.par.N())
			for i, x := range factors[j] {
				v[i] = residue(x, l.par.PlaintextModulus())
			}
			pt := bgv.NewPlaintext(l.par, l.par.MaxLevel())
			fixtureRequire(t, l.enc.Encode(v, pt))
			ct, e := l.eval.MulNew(u.ct[lane], pt)
			fixtureRequire(t, e)
			if sum == nil {
				sum = ct
			} else {
				fixtureRequire(t, l.eval.Add(sum, ct, sum))
			}
		}
		q := new(big.Int).SetUint64(l.par.PlaintextModulus())
		v := make([]uint64, l.par.N())
		for i := range v {
			r, e := rand.Int(rand.Reader, q)
			fixtureRequire(t, e)
			v[i] = r.Uint64()
		}
		f.Cost.Masks += len(v)
		pt := bgv.NewPlaintext(l.par, l.par.MaxLevel())
		pt.Scale = sum.Scale
		fixtureRequire(t, l.enc.Encode(v, pt))
		fixtureRequire(t, l.eval.Add(sum, pt, sum))
		zero := bgv.NewCiphertext(l.par, 1, l.par.MaxLevel())
		*zero.MetaData = *sum.MetaData
		fixtureRequire(t, l.encrypt[owner].EncryptZero(zero))
		fixtureRequire(t, l.eval.Add(sum, zero, sum))
		// Same six-sigma library flood charged by SharingProfile/validateSlots.
		prng, e := sampling.NewPRNG()
		fixtureRequire(t, e)
		sigma, _ := new(big.Float).SetInt(l.radius).Float64()
		sigma = math.Nextafter(sigma, math.Inf(1))
		sampler, e := ring.NewSampler(prng, l.par.RingQ(), ring.DiscreteGaussian{Sigma: sigma, Bound: 6 * sigma}, false)
		fixtureRequire(t, e)
		noise := l.par.RingQ().NewPoly()
		sampler.Read(noise)
		l.par.RingQ().NTT(noise, noise)
		l.par.RingQ().Add(sum.Value[0], noise, sum.Value[0])
		raw, e := sum.MarshalBinary()
		fixtureRequire(t, e)
		f.Cost.Bytes += uint64(len(raw))
		f.Cost.Returns++
		reply := new(rlwe.Ciphertext)
		fixtureRequire(t, reply.UnmarshalBinary(raw))
		plain := l.decrypt[owner].DecryptNew(reply)
		out := make([]uint64, l.par.N())
		fixtureRequire(t, l.enc.Decode(plain, out))
		decoded = append(decoded, out[:size])
		masks = append(masks, v[:size])
	}
	out := GuardEmpty(size)
	out[owner] = f.crtValues(decoded)
	out[1-owner] = f.crtValues(masks)
	for i := range out[1-owner] {
		out[1-owner][i] = f.mod(new(big.Int).Neg(out[1-owner][i]))
	}
	return out
}

func (f *GuardFixture) MatMul(t *testing.T, a, b GuardShares, p int) GuardShares {
	t.Helper()
	out := GuardEmpty(p * p)
	slots := f.Profile.Params[0].N()
	for o := 0; o < 2; o++ {
		for j := 0; j < p; j++ {
			for k := 0; k < p; k++ {
				for l := 0; l < p; l++ {
					out[o][j*p+l].Add(out[o][j*p+l], new(big.Int).Mul(a[o][j*p+k], b[o][k*p+l]))
				}
			}
		}
	}
	for start := 0; start < p*p*p; start += slots {
		size := min(slots, p*p*p-start)
		for owner := 0; owner < 2; owner++ {
			av, bv := guardZeros(size), guardZeros(size)
			for i := 0; i < size; i++ {
				index := start + i
				j, k, l := index/(p*p), (index/p)%p, index%p
				av[i] = a[owner][j*p+k]
				bv[i] = b[1-owner][k*p+l]
			}
			u := f.Upload(t, owner, av)
			v := f.Return(t, []GuardUpload{u}, [][]*big.Int{bv})
			for o := 0; o < 2; o++ {
				for i := 0; i < size; i++ {
					index := start + i
					j, l := index/(p*p), index%p
					out[o][j*p+l].Add(out[o][j*p+l], v[o][i])
				}
			}
		}
	}
	for o := range out {
		for i := range out[o] {
			out[o][i].Mod(out[o][i], f.P)
		}
	}
	f.Cost.Rounds += 2
	return out
}

// Arithmetic takes only each owner's rounded columns and returns shares of
// X, the exact-C residual, and h. There is no clear inverse or leverage here.
func (f *GuardFixture) Arithmetic(t *testing.T, z [][]*big.Int, columnOwners []int, fz uint) (x, r, h GuardShares) {
	t.Helper()
	p, n := len(z), len(z[0])
	slots := f.Profile.Params[0].N()
	uploads := make([][]GuardUpload, p)
	for j := range z {
		for start := 0; start < n; start += slots {
			uploads[j] = append(uploads[j], f.Upload(t, columnOwners[j], z[j][start:min(n, start+slots)]))
		}
	}
	f.Cost.Rounds++
	c := GuardEmpty(p * p)
	for j := 0; j < p; j++ {
		for k := j; k < p; k++ {
			if columnOwners[j] == columnOwners[k] {
				sum := new(big.Int)
				for i := 0; i < n; i++ {
					sum.Add(sum, new(big.Int).Mul(z[j][i], z[k][i]))
				}
				v := f.Share(t, []*big.Int{sum}, columnOwners[j])
				for o := 0; o < 2; o++ {
					c[o][j*p+k].Set(v[o][0])
				}
			} else {
				for block, u := range uploads[j] {
					start := block * slots
					v := f.Return(t, []GuardUpload{u}, [][]*big.Int{z[k][start:min(n, start+slots)]})
					for o := 0; o < 2; o++ {
						for _, a := range v[o] {
							c[o][j*p+k].Add(c[o][j*p+k], a)
						}
					}
				}
			}
			for o := 0; o < 2; o++ {
				c[o][j*p+k].Mod(c[o][j*p+k], f.P)
				c[o][k*p+j].Set(c[o][j*p+k])
			}
		}
	}
	f.Cost.Rounds++
	if f.Observe != nil {
		f.Observe("C", c)
	}
	cx := f.Truncate(c, 2*fz-40)
	x = f.Identity(p, 38)
	for step := 0; step < 40; step++ {
		product := f.Truncate(f.MatMul(t, cx, x, p), 40)
		x = f.Truncate(f.MatMul(t, x, f.Add(f.Identity(p, 41), f.Neg(product)), p), 40)
	}
	if f.Observe != nil {
		f.Observe("X", x)
	}
	r = f.Truncate(f.Add(f.Identity(p, 2*fz+40), f.Neg(f.MatMul(t, c, x, p))), 2*fz)
	h = GuardEmpty(n)
	for block, start := 0, 0; start < n; block, start = block+1, start+slots {
		size := min(slots, n-start)
		v := make([]GuardShares, p)
		for j := 0; j < p; j++ {
			v[j] = GuardEmpty(size)
			for owner := 0; owner < 2; owner++ {
				var us []GuardUpload
				var fs [][]*big.Int
				for k := 0; k < p; k++ {
					if columnOwners[k] == owner {
						us = append(us, uploads[k][block])
						factor := make([]*big.Int, size)
						for i := 0; i < size; i++ {
							factor[i] = x[1-owner][j*p+k]
							v[j][owner][i].Add(v[j][owner][i], new(big.Int).Mul(x[owner][j*p+k], z[k][start+i]))
						}
						fs = append(fs, factor)
					}
				}
				if len(us) > 0 {
					v[j] = f.Add(v[j], f.Return(t, us, fs))
				}
			}
			if f.Observe != nil {
				f.Observe("v", v[j])
			}
			v[j] = f.Truncate(v[j], fz)
		}
		for owner := 0; owner < 2; owner++ {
			var us []GuardUpload
			var fs [][]*big.Int
			for j := 0; j < p; j++ {
				if columnOwners[j] == owner {
					us = append(us, uploads[j][block])
					fs = append(fs, v[j][1-owner])
					for i := 0; i < size; i++ {
						h[owner][start+i].Add(h[owner][start+i], new(big.Int).Mul(z[j][start+i], v[j][owner][i]))
					}
				}
			}
			if len(us) > 0 {
				part := f.Return(t, us, fs)
				for o := 0; o < 2; o++ {
					for i := 0; i < size; i++ {
						h[o][start+i].Add(h[o][start+i], part[o][i])
					}
				}
			}
		}
	}
	f.Cost.Rounds += 2
	if f.Observe != nil {
		f.Observe("h", h)
	}
	h = f.Truncate(h, fz+24)
	return
}

// J3 component. The first owner subtracts its OWN high mask as well. Without
// this subtraction the printed draft's expression retains r'_0; the component
// checks that elementary identity and does not treat it as an approved design.
func GuardTruncateThree(t *testing.T, shares [3]*big.Int, P *big.Int, d, L uint) ([3]*big.Int, [2]*big.Int) {
	t.Helper()
	var out [3]*big.Int
	var messages [2]*big.Int
	if d > L || P.BitLen() < int(L+67) {
		t.Fatal("three-owner truncation public domain")
	}
	c := new(big.Int)
	for owner := 0; owner < 3; owner++ {
		low, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), d))
		fixtureRequire(t, e)
		high, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), L-d+64))
		fixtureRequire(t, e)
		masked := new(big.Int).Add(shares[owner], new(big.Int).Lsh(new(big.Int).Set(high), d))
		masked.Add(masked, low).Mod(masked, P)
		c.Add(c, masked)
		out[owner] = new(big.Int).Neg(high)
		if owner > 0 {
			messages[owner-1] = masked
		}
	}
	// Only the upper 2^L residues can encode negative c. Positive masks may
	// exceed P/2, so ordinary centered decoding would be incorrect here.
	c.Mod(c, P)
	if c.Cmp(new(big.Int).Sub(P, new(big.Int).Lsh(big.NewInt(1), L))) > 0 {
		c.Sub(c, P)
	}
	out[0].Add(out[0], new(big.Int).Rsh(c, d))
	return out, messages
}

func (f *GuardFixture) String() string { return fmt.Sprintf("guard fixture (%d lanes)", len(f.lanes)) }

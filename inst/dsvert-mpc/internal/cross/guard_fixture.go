//go:build dsvert_p5_test

package cross

// Drafts 3-4 synthetic, two/three-owner arithmetic harness. Never a worker endpoint.
// This file implements the specified HE products and local share operations;
// it makes no claim about the security of their composition.
import (
	"bufio"
	"crypto/rand"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/bits"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
)

type GuardShares [][]*big.Int

// Preserve full reads from the same OS randomness source while amortising
// its small reads. Lattigo's sampler expects each requested buffer to be filled.
type guardRandom struct{ reader *bufio.Reader }

func (r guardRandom) Read(p []byte) (int, error) { return io.ReadFull(r.reader, p) }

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
	encrypt [3]*rlwe.Encryptor
	secret  [3]*rlwe.SecretKey
	decrypt [3]*rlwe.Decryptor
	radius  *big.Int
	packing [3][]unitPackingKey
	masks   *ring.UniformSampler
}

type GuardFixture struct {
	// Observe is an optional synthetic test observer, never an owner callback.
	Observe        func(string, GuardShares)
	unit           bool
	compactPacking bool
	scalarTotals   bool
	Owners         int
	P              *big.Int
	Profile        Profile
	Cost           GuardCost
	lanes          []guardLane
	crt            []*big.Int
}

func NewGuardFixture(t *testing.T, terms int, roster ...int) *GuardFixture {
	t.Helper()
	// Four wide lanes, chosen by the existing published table and flood budget.
	p, err := SharingProfile(new(big.Int).Lsh(big.NewInt(1), 199), ChainWork{Terms: terms, Blocks: 1, MinLanes: 4})
	fixtureRequire(t, err)
	owners := 2
	if len(roster) > 0 {
		owners = roster[0]
	}
	if owners < 2 || owners > 3 {
		t.Fatal("guard roster")
	}
	for _, par := range p.Params {
		if par.PlaintextModulus() <= 1<<50 {
			t.Fatal("draft 3 requires lanes above 2^50")
		}
	}
	return newGuardFixture(t, p, owners)
}

// Shared by the guard and the scale-addendum fixture. The guard keeps its
// original profile; other callers must supply their own public field budget.
func newGuardFixture(t *testing.T, p Profile, owners int) *GuardFixture {
	t.Helper()
	f := &GuardFixture{P: big.NewInt(1), Profile: p, Owners: owners}
	for _, par := range p.Params {
		f.P.Mul(f.P, new(big.Int).SetUint64(par.PlaintextModulus()))
		radius, e := chainBudget(par, *p.Chain)
		fixtureRequire(t, e)
		l := guardLane{par: par, enc: bgv.NewEncoder(par), eval: bgv.NewEvaluator(par, nil), radius: radius[0]}
		prng, e := sampling.NewPRNG()
		fixtureRequire(t, e)
		if par.RingT().N() != par.N() {
			t.Fatal("guard requires full plaintext slots")
		}
		l.masks = ring.NewUniformSampler(prng, par.RingT())
		for o := 0; o < f.Owners; o++ {
			sk, pk := rlwe.NewKeyGenerator(par).GenKeyPairNew()
			l.encrypt[o] = rlwe.NewEncryptor(par, pk)
			l.secret[o] = sk
			l.decrypt[o] = rlwe.NewDecryptor(par, sk)
			raw, e := pk.MarshalBinary()
			fixtureRequire(t, e)
			f.Cost.Bytes += uint64((f.Owners - 1) * len(raw))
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
func GuardEmpty(n int, roster ...int) GuardShares {
	m := 2
	if len(roster) > 0 {
		m = roster[0]
	}
	out := make(GuardShares, m)
	for o := range out {
		out[o] = guardZeros(n)
	}
	return out
}
func (f *GuardFixture) empty(n int) GuardShares { return GuardEmpty(n, f.Owners) }
func (f *GuardFixture) Share(t *testing.T, x []*big.Int, owner int) GuardShares {
	t.Helper()
	out := f.empty(len(x))
	for i, v := range x {
		out[owner][i].Set(v)
		for peer := 0; peer < f.Owners; peer++ {
			if peer == owner {
				continue
			}
			r, e := rand.Int(rand.Reader, f.P)
			fixtureRequire(t, e)
			out[peer][i] = r
			out[owner][i].Sub(out[owner][i], r)
		}
		out[owner][i].Mod(out[owner][i], f.P)
	}
	f.Cost.Bytes += uint64((f.Owners - 1) * len(x) * ((f.P.BitLen() + 7) / 8))
	return out
}

// Mohassel-Zhang Theorem 1: the second owner truncates the magnitude of the
// negative representative. Returned shares retain signed integer form, so
// their reduction into a power-of-two circuit input requires no opening.
func (f *GuardFixture) Truncate(x GuardShares, d uint) GuardShares {
	out := f.empty(len(x[0]))
	for i := range x[0] {
		out[0][i].Rsh(f.mod(x[0][i]), d)
		out[1][i].Neg(new(big.Int).Rsh(new(big.Int).Sub(f.P, f.mod(x[1][i])), d))
	}
	return out
}
func (f *GuardFixture) cut(t *testing.T, x GuardShares, d, L uint) GuardShares {
	if f.Owners == 2 {
		return f.Truncate(x, d)
	}
	out := f.empty(len(x[0]))
	for i := range x[0] {
		v, msg := GuardTruncateThree(t, [3]*big.Int{x[0][i], x[1][i], x[2][i]}, f.P, d, L)
		for o := range out {
			out[o][i] = v[o]
		}
		// Fixed-width field messages, including leading zero bytes.
		for _, a := range msg {
			wire := a.FillBytes(make([]byte, (f.P.BitLen()+7)/8))
			f.Cost.Bytes += uint64(len(wire))
		}
	}
	f.Cost.Rounds++
	return out
}

func (f *GuardFixture) Add(a, b GuardShares) GuardShares {
	out := f.empty(len(a[0]))
	for o := range out {
		for i := range out[o] {
			out[o][i] = f.mod(new(big.Int).Add(a[o][i], b[o][i]))
		}
	}
	return out
}
func (f *GuardFixture) Neg(a GuardShares) GuardShares {
	out := f.empty(len(a[0]))
	for o := range out {
		for i := range out[o] {
			out[o][i] = f.mod(new(big.Int).Neg(a[o][i]))
		}
	}
	return out
}
func (f *GuardFixture) Identity(p int, scale uint) GuardShares {
	out := f.empty(p * p)
	for i := 0; i < p; i++ {
		out[0][i*p+i].Lsh(big.NewInt(1), scale)
	}
	return out
}

// Every upload belongs to one owner; its private key is used only after a
// fresh mask in EVERY slot, a fresh encryption of zero and the prescribed
// flood have been added to the evaluated ciphertext.
type GuardUpload struct {
	owner     int
	ct        []*rlwe.Ciphertext
	size      int
	wireBytes uint64
}

// Repeated pointers are public layout reuse (matrix entries or share scalars),
// not a test of secret values. Avoid repeating the same integer reduction.
func guardResidues(values []*big.Int, modulus uint64, slots int) []uint64 {
	out := make([]uint64, slots)
	var previous *big.Int
	var value uint64
	for i, x := range values {
		if x != previous {
			value = residue(x, modulus)
			previous = x
		}
		out[i] = value
	}
	return out
}

func (f *GuardFixture) Upload(t *testing.T, owner int, values []*big.Int, recipients ...int) GuardUpload {
	t.Helper()
	if f.unit {
		return f.seededUpload(t, owner, values, recipients...)
	}
	u := GuardUpload{owner: owner, size: len(values)}
	if len(values) > f.Profile.Params[0].N() {
		t.Fatal("guard upload tile")
	}
	for _, l := range f.lanes {
		v := guardResidues(values, l.par.PlaintextModulus(), l.par.N())
		pt := bgv.NewPlaintext(l.par, l.par.MaxLevel())
		fixtureRequire(t, l.enc.Encode(v, pt))
		ct, e := l.encrypt[owner].EncryptNew(pt)
		fixtureRequire(t, e)
		before := f.Cost.Bytes
		copy := f.wire(t, l, ct, false)
		copies := 1
		if len(recipients) > 0 {
			copies = recipients[0]
		}
		f.Cost.Bytes += uint64(copies-1) * (f.Cost.Bytes - before)
		f.Cost.Uploads += copies
		u.ct = append(u.ct, copy)
	}
	return u
}
func (f *GuardFixture) Return(t *testing.T, uploads []GuardUpload, factors [][]*big.Int, peers ...int) GuardShares {
	peer := 1 - uploads[0].owner
	if len(peers) > 0 {
		peer = peers[0]
	}
	return f.reply(t, uploads, factors, peer, false)
}

type guardReduction struct {
	Index []int
	Size  int
}

func (f *GuardFixture) reply(t *testing.T, uploads []GuardUpload, factors [][]*big.Int, peer int, scalar bool, reductions ...guardReduction) GuardShares {
	t.Helper()
	if len(uploads) == 0 || len(uploads) != len(factors) || len(uploads) > f.Profile.Chain.Terms {
		t.Fatal("guard return shape")
	}
	owner, size := uploads[0].owner, uploads[0].size
	var decoded, masks [][]uint64
	for lane, l := range f.lanes {
		var sum *rlwe.Ciphertext
		for j, u := range uploads {
			if u.owner != owner || (!scalar && u.size != size) || len(factors[j]) != u.size {
				t.Fatal("mixed guard uploads")
			}
			constant := len(factors[j]) > 0
			for _, x := range factors[j] {
				if x != factors[j][0] {
					constant = false
					break
				}
			}
			var ct *rlwe.Ciphertext
			var e error
			if constant {
				// H4's factor is a share scalar. Uploaded padding slots contain zero.
				ct, e = l.eval.MulNew(u.ct[lane], residue(factors[j][0], l.par.PlaintextModulus()))
			} else {
				v := guardResidues(factors[j], l.par.PlaintextModulus(), l.par.N())
				pt := bgv.NewPlaintext(l.par, l.par.MaxLevel())
				fixtureRequire(t, l.enc.Encode(v, pt))
				ct, e = l.eval.MulNew(u.ct[lane], pt)
			}
			fixtureRequire(t, e)
			if sum == nil {
				sum = ct
			} else {
				fixtureRequire(t, l.eval.Add(sum, ct, sum))
			}
		}
		maskPoly := l.par.RingT().NewPoly()
		l.masks.Read(maskPoly)
		v := maskPoly.Coeffs[0]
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
		sampler, e := ring.NewSampler(guardRandom{bufio.NewReaderSize(prng, 65536)}, l.par.RingQ(), ring.DiscreteGaussian{Sigma: sigma, Bound: 6 * sigma}, false)
		fixtureRequire(t, e)
		noise := l.par.RingQ().NewPoly()
		sampler.Read(noise)
		l.par.RingQ().NTT(noise, noise)
		l.par.RingQ().Add(sum.Value[0], noise, sum.Value[0])
		var reply *rlwe.Ciphertext
		if f.unit {
			reply = f.roundedWire(t, l, sum, scalar)
		} else {
			reply = f.wire(t, l, sum, scalar)
		}
		f.Cost.Returns++
		plain := l.decrypt[owner].DecryptNew(reply)
		if scalar {
			poly := l.par.RingQ().NewPoly()
			l.par.RingQ().INTT(plain.Value, poly)
			res := make([]uint64, len(poly.Coeffs))
			for j := range res {
				res[j] = poly.Coeffs[j][0]
			}
			value, e := DecodeScalar(l.par, coefficient(l.par, res), new(big.Int), sum.Scale.Uint64())
			fixtureRequire(t, e)
			value = mulMod(value, uint64(l.par.N()), l.par.PlaintextModulus())
			mask := uint64(0)
			for _, a := range v {
				mask = (mask + a) % l.par.PlaintextModulus()
			}
			decoded = append(decoded, []uint64{value})
			masks = append(masks, []uint64{mask})
		} else {
			out := make([]uint64, l.par.N())
			fixtureRequire(t, l.enc.Decode(plain, out))
			if len(reductions) > 0 {
				reduction := reductions[0]
				if len(reduction.Index) != size || reduction.Size < 1 {
					t.Fatal("guard reduction shape")
				}
				sums, maskSums := make([]uint64, reduction.Size), make([]uint64, reduction.Size)
				for i, index := range reduction.Index {
					if index < 0 || index >= reduction.Size {
						t.Fatal("guard reduction index")
					}
					sums[index] = (sums[index] + out[i]) % l.par.PlaintextModulus()
					maskSums[index] = (maskSums[index] + v[i]) % l.par.PlaintextModulus()
				}
				decoded = append(decoded, sums)
				masks = append(masks, maskSums)
			} else {
				decoded = append(decoded, out[:size])
				masks = append(masks, v[:size])
			}
		}
	}
	if scalar {
		size = 1
	} else if len(reductions) > 0 {
		size = reductions[0].Size
	}
	out := f.empty(size)
	out[owner] = f.crtValues(decoded)
	out[peer] = f.crtValues(masks)
	for i := range out[peer] {
		out[peer][i] = f.mod(new(big.Int).Neg(out[peer][i]))
	}
	return out
}

// Exact wire conversion: Lattigo metadata and the package's canonical Q-bit
// polynomial codec. Scalar replies retain only coefficient zero of c0; c1 is
// retained in full, as in the existing direct cross-sum path. No new keys.
func (f *GuardFixture) wire(t *testing.T, l guardLane, ct *rlwe.Ciphertext, scalar bool) *rlwe.Ciphertext {
	raw, e := ct.MetaData.MarshalBinary()
	fixtureRequire(t, e)
	f.Cost.Bytes += uint64(len(raw))
	out := bgv.NewCiphertext(l.par, 1, ct.Level())
	fixtureRequire(t, out.MetaData.UnmarshalBinary(raw))
	for j := 0; j < 2; j++ {
		if scalar && j == 0 {
			poly := l.par.RingQ().NewPoly()
			l.par.RingQ().INTT(ct.Value[0], poly)
			kept := l.par.RingQ().NewPoly()
			for q := range poly.Coeffs {
				width := (bits.Len64(l.par.Q()[q]-1) + 7) / 8
				raw := new(big.Int).SetUint64(poly.Coeffs[q][0]).FillBytes(make([]byte, width))
				f.Cost.Bytes += uint64(len(raw))
				kept.Coeffs[q][0] = new(big.Int).SetBytes(raw).Uint64()
			}
			l.par.RingQ().NTT(kept, out.Value[0])
		} else {
			wire := pack(l.par, ct.Value[j])
			f.Cost.Bytes += uint64(len(wire))
			out.Value[j], e = unpack(l.par, wire)
			fixtureRequire(t, e)
		}
	}
	return out
}

func (f *GuardFixture) MatMul(t *testing.T, a, b GuardShares, p int) GuardShares {
	t.Helper()
	out := f.empty(p * p)
	slots := f.Profile.Params[0].N()
	for o := 0; o < f.Owners; o++ {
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
		for owner := 0; owner < f.Owners; owner++ {
			av := make([]*big.Int, size)
			for i := range av {
				index := start + i
				j, k := index/(p*p), (index/p)%p
				av[i] = a[owner][j*p+k]
			}
			u := f.Upload(t, owner, av, f.Owners-1)
			for peer := 0; peer < f.Owners; peer++ {
				if peer == owner {
					continue
				}
				bv := make([]*big.Int, size)
				for i := range bv {
					index := start + i
					k, l := (index/p)%p, index%p
					bv[i] = b[peer][k*p+l]
				}
				reduction := guardReduction{Size: p * p, Index: make([]int, size)}
				for i := range reduction.Index {
					index := start + i
					reduction.Index[i] = (index/(p*p))*p + index%p
				}
				// Sum each owner's decoded masked residues before CRT reconstruction.
				// This is the same modular sum as reconstructing every term separately.
				v := f.reply(t, []GuardUpload{u}, [][]*big.Int{bv}, peer, false, reduction)
				for o := range out {
					for i := range out[o] {
						out[o][i].Add(out[o][i], v[o][i])
					}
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
			uploads[j] = append(uploads[j], f.Upload(t, columnOwners[j], z[j][start:min(n, start+slots)], f.Owners-1))
		}
	}
	f.Cost.Rounds++
	c := f.empty(p * p)
	for j := 0; j < p; j++ {
		for k := j; k < p; k++ {
			if columnOwners[j] == columnOwners[k] {
				sum := new(big.Int)
				for i := 0; i < n; i++ {
					sum.Add(sum, new(big.Int).Mul(z[j][i], z[k][i]))
				}
				v := f.Share(t, []*big.Int{sum}, columnOwners[j])
				for o := 0; o < f.Owners; o++ {
					c[o][j*p+k].Set(v[o][0])
				}
			} else {
				for first := 0; first < len(uploads[j]); first += f.Profile.Chain.Terms {
					last := min(len(uploads[j]), first+f.Profile.Chain.Terms)
					factors := make([][]*big.Int, last-first)
					for block := first; block < last; block++ {
						start := block * slots
						factors[block-first] = z[k][start:min(n, start+slots)]
					}
					v := f.reply(t, uploads[j][first:last], factors, columnOwners[k], true)
					for o := range c {
						c[o][j*p+k].Add(c[o][j*p+k], v[o][0])
					}
				}
			}
			for o := 0; o < f.Owners; o++ {
				c[o][j*p+k].Mod(c[o][j*p+k], f.P)
				c[o][k*p+j].Set(c[o][j*p+k])
			}
		}
	}
	f.Cost.Rounds++
	if f.Observe != nil {
		f.Observe("C", c)
	}
	lr := 2*fz + 64
	lv := uint(bits.Len(uint(p*65536-1))) + 40 + fz + 1
	lh := fz + 40 + uint(bits.Len(uint(p*f.Owners*65536-1))) + 1
	cx := f.cut(t, c, 2*fz-40, lr)
	x = f.Identity(p, 38)
	for step := 0; step < 40; step++ {
		product := f.cut(t, f.MatMul(t, cx, x, p), 40, lr)
		x = f.cut(t, f.MatMul(t, x, f.Add(f.Identity(p, 41), f.Neg(product)), p), 40, lr)
	}
	if f.Observe != nil {
		f.Observe("X", x)
	}
	r = f.cut(t, f.Add(f.Identity(p, 2*fz+40), f.Neg(f.MatMul(t, c, x, p))), 2*fz, lr)
	h = f.empty(n)
	for block, start := 0, 0; start < n; block, start = block+1, start+slots {
		size := min(slots, n-start)
		v := make([]GuardShares, p)
		for j := 0; j < p; j++ {
			v[j] = f.empty(size)
			for owner := 0; owner < f.Owners; owner++ {
				for k := 0; k < p; k++ {
					if columnOwners[k] == owner {
						for i := 0; i < size; i++ {
							v[j][owner][i].Add(v[j][owner][i], new(big.Int).Mul(x[owner][j*p+k], z[k][start+i]))
						}
					}
				}
				for peer := 0; peer < f.Owners; peer++ {
					if peer == owner {
						continue
					}
					var us []GuardUpload
					var fs [][]*big.Int
					for k := 0; k < p; k++ {
						if columnOwners[k] == owner {
							us = append(us, uploads[k][block])
							factor := make([]*big.Int, size)
							for i := range factor {
								factor[i] = x[peer][j*p+k]
							}
							fs = append(fs, factor)
						}
					}
					if len(us) > 0 {
						v[j] = f.Add(v[j], f.Return(t, us, fs, peer))
					}
				}
			}
			if f.Observe != nil {
				f.Observe("v", v[j])
			}
			v[j] = f.cut(t, v[j], fz, max(lr, lv))
		}
		for owner := 0; owner < f.Owners; owner++ {
			for j := 0; j < p; j++ {
				if columnOwners[j] == owner {
					for i := 0; i < size; i++ {
						h[owner][start+i].Add(h[owner][start+i], new(big.Int).Mul(z[j][start+i], v[j][owner][i]))
					}
				}
			}
			for peer := 0; peer < f.Owners; peer++ {
				if peer == owner {
					continue
				}
				var us []GuardUpload
				var fs [][]*big.Int
				for j := 0; j < p; j++ {
					if columnOwners[j] == owner {
						us = append(us, uploads[j][block])
						fs = append(fs, v[j][peer])
					}
				}
				if len(us) > 0 {
					part := f.Return(t, us, fs, peer)
					for o := range h {
						for i := 0; i < size; i++ {
							h[o][start+i].Add(h[o][start+i], part[o][i])
						}
					}
				}
			}
		}
	}
	f.Cost.Rounds += 2
	if f.Observe != nil {
		f.Observe("h", h)
	}
	fraction := uint(16)
	if f.Owners == 3 {
		fraction = 10
	}
	h = f.cut(t, h, fz+40-fraction, max(lr, lh))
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

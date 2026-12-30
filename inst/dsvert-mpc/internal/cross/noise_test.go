package cross

// These tests keep the noise bound honest. They are white box: the test holds
// the secret keys, so it reads the noise of the very ciphertexts whose
// coefficients a release floods, before the flood. They are functional
// measurements on synthetic values, not cryptanalysis.

import (
	"crypto/sha256"
	"fmt"
	"math"
	"math/big"
	"math/rand"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// noiseMargin is the stated margin: every noise measured below, worst-case
// inputs included, must stay this many times under the bound that is flooded.
const noiseMargin = 16

// phaseNoise returns |k| for one coefficient of a phase T^-1*m + k (mod q).
// The client decodes T*phase = m + T*k with m in [0, t), so k is what remains.
func phaseNoise(phase, q *big.Int, plaintext uint64) *big.Int {
	t := new(big.Int).SetUint64(plaintext)
	z := new(big.Int).Mul(phase, t)
	z.Mod(z, q)
	if z.Cmp(new(big.Int).Rsh(q, 1)) > 0 {
		z.Sub(z, q)
	}
	m := new(big.Int).Mod(z, t)
	return z.Sub(z, m).Quo(z, t).Abs(z)
}

func log2(x *big.Int) float64 {
	if x.Sign() == 0 {
		return 0
	}
	mantissa := new(big.Float)
	exponent := new(big.Float).SetInt(x).MantExp(mantissa)
	f, _ := mantissa.Float64()
	return float64(exponent) + math.Log2(f)
}

type noiseInputs struct {
	values  [][]*big.Int   // upload, row
	weights [][][]*big.Int // upload, total, row
}

// uniform draws every residue of every lane uniformly; the totals then have no
// integer meaning, only their noise is read.
func uniformInputs(r *rand.Rand, modulus *big.Int, uploads, totals, rows int) noiseInputs {
	in := noiseInputs{}
	for u := 0; u < uploads; u++ {
		v := make([]*big.Int, rows)
		w := make([][]*big.Int, totals)
		for i := range v {
			v[i] = new(big.Int).Rand(r, modulus)
		}
		for j := range w {
			w[j] = make([]*big.Int, rows)
			for i := range w[j] {
				w[j][i] = new(big.Int).Rand(r, modulus)
			}
		}
		in.values, in.weights = append(in.values, v), append(in.weights, w)
	}
	return in
}

// extremalInputs make every upload and multiplier coefficient t-1 on every
// lane (the multiplier layout stores -w for rows after the first), so the
// plaintext-product carry reaches its bound. Their totals are small integers.
func extremalInputs(uploads, totals, rows int) noiseInputs {
	in := noiseInputs{}
	for u := 0; u < uploads; u++ {
		v := make([]*big.Int, rows)
		w := make([][]*big.Int, totals)
		for i := range v {
			v[i] = big.NewInt(-1)
		}
		for j := range w {
			w[j] = make([]*big.Int, rows)
			for i := range w[j] {
				w[j][i] = big.NewInt(1)
			}
			w[j][0] = big.NewInt(-1)
		}
		in.values, in.weights = append(in.values, v), append(in.weights, w)
	}
	return in
}

// rangedInputs fill the whole signed fixed-point range of a plan.
func rangedInputs(r *rand.Rand, valueBits uint, uploads, totals, rows int) noiseInputs {
	span := new(big.Int).Lsh(big.NewInt(1), valueBits+1)
	half := new(big.Int).Lsh(big.NewInt(1), valueBits)
	draw := func() *big.Int {
		x := new(big.Int).Rand(r, span)
		return x.Sub(x, half)
	}
	in := noiseInputs{}
	for u := 0; u < uploads; u++ {
		v := make([]*big.Int, rows)
		w := make([][]*big.Int, totals)
		for i := range v {
			v[i] = draw()
		}
		for j := range w {
			w[j] = make([]*big.Int, rows)
			for i := range w[j] {
				w[j][i] = draw()
			}
		}
		in.values, in.weights = append(in.values, v), append(in.weights, w)
	}
	return in
}

func (in noiseInputs) totals() []*big.Int {
	out := make([]*big.Int, len(in.weights[0]))
	for j := range out {
		out[j] = new(big.Int)
		for u, v := range in.values {
			for i := range v {
				out[j].Add(out[j], new(big.Int).Mul(v[i], in.weights[u][j][i]))
			}
		}
	}
	return out
}

type noiseFixture struct {
	t      *testing.T
	p      Profile
	layout Layout
	owner  *Owner
	eval   *Evaluator
	next   uint64
}

func newNoiseFixture(t *testing.T, name string, bound *big.Int, layout Layout) *noiseFixture {
	p, err := NewProfile(bound, layout)
	require(t, err)
	context := sha256.Sum256([]byte("noise bound fixture/" + name))
	o, err := NewOwner(p, context, "owner")
	require(t, err)
	t.Cleanup(o.Close)
	keys, err := o.Keys(!layout.Direct)
	require(t, err)
	e, err := NewEvaluator(p, context, "owner", keys)
	require(t, err)
	return &noiseFixture{t: t, p: p, layout: layout, owner: o, eval: e}
}

func (f *noiseFixture) batch(in noiseInputs) *Batch {
	stride := max(1, f.layout.Packing)
	b, err := f.eval.BeginPacked(f.layout.Targets-1, stride)
	require(f.t, err)
	for u, v := range in.values {
		upload, err := f.owner.EncryptPacked(f.next, v, stride)
		require(f.t, err)
		f.next++
		require(f.t, b.Add(upload, in.weights[u]))
	}
	return b
}

// measure returns, per lane, the noise of every released coefficient (main and
// check lane merged, the probe last) and, when scan is set, the largest noise
// over every coefficient of the ciphertexts that carry them.
func (f *noiseFixture) measure(b *Batch, scan bool) (released [][]*big.Int, anywhere []*big.Int) {
	plan := ReleasePlan{Direct: f.layout.Direct, Packing: f.layout.Packing, Targets: make([]int, f.layout.Targets)}
	for lane, par := range f.p.Params {
		q := par.RingQ().ModulusAtLevel[par.MaxLevel()]
		largest := new(big.Int)
		targets := make([]*big.Int, len(plan.Targets))
		for i := range targets {
			targets[i] = new(big.Int)
		}
		res := make([]uint64, len(par.Q()))
		for check := 0; check < 2; check++ {
			cts, err := b.masked(lane, check, f.layout.Direct)
			require(f.t, err)
			wanted := make([]map[int]int, len(cts))
			for i := range wanted {
				wanted[i] = map[int]int{}
			}
			for i := range plan.Targets {
				group, at := 0, i
				if f.layout.Direct {
					group, at = plan.directTarget(i)
				}
				wanted[group][at] = i
			}
			for group, ct := range cts {
				pt := rlwe.NewDecryptor(par, f.owner.secret[lane]).DecryptNew(ct)
				par.RingQ().INTT(pt.Value, pt.Value)
				for i := 0; i < par.N(); i++ {
					target, isTarget := wanted[group][i]
					// Repacking leaves nothing meaningful outside its targets.
					if !isTarget && (!scan || !f.layout.Direct) {
						continue
					}
					for j := range res {
						res[j] = pt.Value.Coeffs[j][i]
					}
					k := phaseNoise(coefficient(par, res), q, par.PlaintextModulus())
					if k.Cmp(largest) > 0 {
						largest.Set(k)
					}
					if isTarget && k.Cmp(targets[target]) > 0 {
						targets[target].Set(k)
					}
				}
			}
		}
		released, anywhere = append(released, targets), append(anywhere, largest)
	}
	return released, anywhere
}

// limits returns, per lane, the bound that the flood radius is derived from.
func (f *noiseFixture) limits() []*big.Int {
	out := make([]*big.Int, len(f.p.Params))
	for lane, par := range f.p.Params {
		radius, err := NoiseRadius(par, f.layout)
		require(f.t, err)
		out[lane] = new(big.Int).Rsh(radius, FloodBits)
		if new(big.Int).Lsh(out[lane], FloodBits).Cmp(radius) != 0 {
			f.t.Fatal("flood radius is not 2^FloodBits times its bound")
		}
	}
	return out
}

// exact runs the unmodified release, floods on, and compares with integers.
func (f *noiseFixture) exact(in noiseInputs, bound *big.Int) {
	request, left, plan, err := f.batch(in).Finish()
	require(f.t, err)
	right, alpha, err := f.owner.Share(request, plan)
	require(f.t, err)
	want := in.totals()
	bounds := make([]*big.Int, len(want))
	for i := range bounds {
		bounds[i] = bound
	}
	got, err := Open(f.p, plan, left, right, alpha, bounds)
	require(f.t, err)
	for i := range want {
		if got[i].Cmp(want[i]) != 0 {
			f.t.Fatalf("flooded total %d: got %s want %s", i, got[i], want[i])
		}
	}
}

func largest(values []*big.Int) *big.Int {
	out := new(big.Int)
	for _, v := range values {
		if v.Cmp(out) > 0 {
			out = v
		}
	}
	return out
}

func TestCrossNoiseBound(t *testing.T) {
	for _, c := range []struct {
		name                    string
		uploads, totals, stride int  // stride 0: Galois keys repack the reply
		valueBits               uint // exact runs fill |value| <= 2^valueBits
		trials                  int
		small                   bool // also read every coefficient and open extremal totals
		lanes, width            int  // the profile that the bound selects
	}{
		{"direct", 3, 3, 1, 16, 6, true, 1, 49},
		{"strided", 3, 6, 4, 16, 6, true, 1, 49},
		{"repacked", 3, 3, 0, 16, 3, true, 1, 49},
		// One wide lane instead of two standard ones, with Galois keys over
		// the wide ciphertext modulus.
		{"wide repacked", 3, 3, 0, 18, 3, true, 1, 53},
		// The shape of one logistic score pass at n = 10,000, p = 20 with 40
		// fractional bits: 21 uploads, 12 totals and the probe, two wide lanes.
		{"logistic", 21, 12, 1, 41, 1, false, 2, 53},
	} {
		t.Run(c.name, func(t *testing.T) {
			if testing.Short() && !c.small {
				t.Skip("full-size shape")
			}
			layout := Layout{Uploads: c.uploads, Targets: c.totals + 1, Direct: c.stride > 0}
			if c.stride > 1 {
				layout.Packing = c.stride
			}
			rows := 8192 / max(1, c.stride)
			bound := new(big.Int).Lsh(big.NewInt(int64(c.uploads*rows)), 2*c.valueBits)
			f := newNoiseFixture(t, c.name, bound, layout)
			if len(f.p.Params) != c.lanes || new(big.Int).SetUint64(f.p.Params[0].PlaintextModulus()).BitLen() != c.width {
				t.Fatalf("selected %d lanes of %d bits", len(f.p.Params), new(big.Int).SetUint64(f.p.Params[0].PlaintextModulus()).BitLen())
			}
			modulus := big.NewInt(1)
			for _, par := range f.p.Params {
				modulus.Mul(modulus, new(big.Int).SetUint64(par.PlaintextModulus()))
			}
			limits := f.limits()
			r := rand.New(rand.NewSource(20261230))
			check := func(kind string, in noiseInputs) {
				released, anywhere := f.measure(f.batch(in), c.small)
				for lane := range limits {
					if new(big.Int).Mul(anywhere[lane], big.NewInt(noiseMargin)).Cmp(limits[lane]) > 0 {
						t.Fatalf("%s inputs, lane %d: noise 2^%.2f is within %d times the bound 2^%.2f",
							kind, lane, log2(anywhere[lane]), noiseMargin, log2(limits[lane]))
					}
				}
				t.Logf("%-9s inputs: released noise 2^%.2f, any coefficient read 2^%.2f, bound 2^%.2f, flood radius 2^%.2f",
					kind, log2(largest(released[0])), log2(anywhere[0]), log2(limits[0]), log2(limits[0])+FloodBits)
			}
			for trial := 0; trial < c.trials; trial++ {
				check(fmt.Sprint("random ", trial), uniformInputs(r, modulus, c.uploads, c.totals, rows))
			}
			check("extremal", extremalInputs(c.uploads, c.totals, rows))
			if !layout.Direct {
				// Uploads of zeros times the constant multiplier 1 leave only
				// encryption errors in the totals, which isolates the repacking term.
				quiet := noiseInputs{}
				for u := 0; u < c.uploads; u++ {
					v := make([]*big.Int, rows)
					w := make([][]*big.Int, c.totals)
					for i := range v {
						v[i] = new(big.Int)
					}
					for j := range w {
						w[j] = []*big.Int{big.NewInt(1)}
					}
					quiet.values, quiet.weights = append(quiet.values, v), append(quiet.weights, w)
				}
				released, _ := f.measure(f.batch(quiet), false)
				for lane, par := range f.p.Params {
					products := new(big.Int).Mul(big.NewInt(int64(21*c.uploads*par.N())), new(big.Int).SetUint64(par.PlaintextModulus()))
					term := new(big.Int).Sub(limits[lane], products)
					worst := largest(released[lane][:c.totals])
					if new(big.Int).Mul(worst, big.NewInt(noiseMargin)).Cmp(term) > 0 {
						t.Fatalf("lane %d: repacking noise 2^%.2f is within %d times its term 2^%.2f", lane, log2(worst), noiseMargin, log2(term))
					}
					if lane == 0 {
						t.Logf("repacking alone: released noise 2^%.2f, zero encryption and key switching terms 2^%.2f", log2(worst), log2(term))
					}
				}
			}
			f.exact(rangedInputs(r, c.valueBits, c.uploads, c.totals, rows), bound)
			if c.small {
				f.exact(extremalInputs(c.uploads, c.totals, rows), bound)
			}
			t.Logf("lanes=%d width=%d: totals exact with both floods on",
				len(f.p.Params), new(big.Int).SetUint64(f.p.Params[0].PlaintextModulus()).BitLen())
		})
	}
}

// chainFixture runs the separate-key chain 0 -> 1 with one forward hop.
type chainFixture struct {
	t       *testing.T
	p       Profile
	context [32]byte
	owners  map[string]*Owner
	keys    map[string]*Evaluator
	upload  uint64
	forward uint64
}

func newChainFixture(t *testing.T, name string, bound *big.Int, work ChainWork, packing bool) *chainFixture {
	p, err := ChainProfile(bound, work)
	require(t, err)
	f := &chainFixture{t: t, p: p, context: sha256.Sum256([]byte("chain noise fixture/" + name)),
		owners: map[string]*Owner{}, keys: map[string]*Evaluator{}}
	for _, owner := range []string{"0", "1"} {
		o, err := NewOwner(p, f.context, owner)
		require(t, err)
		t.Cleanup(o.Close)
		// Only a remote key holder's part is repacked, with its own keys.
		k, err := o.Keys(packing && owner == "0")
		require(t, err)
		f.owners[owner] = o
		f.keys[owner], err = NewChainEvaluator(p, f.context, owner, k)
		require(t, err)
	}
	return f
}

// row uploads one block from owner 0 and, when hop is 1, forwards it through owner 1.
func (f *chainFixture) row(hop int, a, b []*big.Int) *KeyedRow {
	u, err := f.owners["0"].EncryptSlots(f.upload, a)
	require(f.t, err)
	f.upload++
	row, err := f.keys["0"].Slots(u)
	require(f.t, err)
	if hop == 1 {
		row, err = f.owners["1"].Forward(row, f.forward, b, f.keys)
		require(f.t, err)
		f.forward++
	}
	return row
}

func chainSlots(r *rand.Rand, modulus *big.Int, rows int) []*big.Int {
	out := make([]*big.Int, rows)
	for i := range out {
		out[i] = new(big.Int).Rand(r, modulus)
	}
	return out
}

// extremalSlots returns the slot values whose polynomial has every coefficient
// t-1 on every lane, which makes plaintext products carry the most.
func extremalSlots(t *testing.T, p Profile) []*big.Int {
	n := p.Params[0].N()
	out := make([]*big.Int, n)
	for i := range out {
		out[i] = new(big.Int)
	}
	modulus := big.NewInt(1)
	for _, par := range p.Params {
		codec := bgv.NewEncoder(par)
		v := make([]uint64, n)
		for i := range v {
			v[i] = par.PlaintextModulus() - 1
		}
		coefficients := bgv.NewPlaintext(par, par.MaxLevel())
		coefficients.IsBatched = false
		require(t, codec.Encode(v, coefficients))
		// Reading the same polynomial as slots gives the values to upload.
		coefficients.IsBatched = true
		require(t, codec.Decode(coefficients, v))
		slots := bgv.NewPlaintext(par, par.MaxLevel())
		require(t, codec.Encode(v, slots))
		if !slots.Value.Equal(&coefficients.Value) {
			t.Fatal("slot values do not give the extremal polynomial")
		}
		q := new(big.Int).SetUint64(par.PlaintextModulus())
		inverse := new(big.Int).ModInverse(modulus, q)
		for i, x := range out {
			d := new(big.Int).Sub(new(big.Int).SetUint64(v[i]), x)
			d.Mul(d, inverse).Mod(d, q)
			x.Add(x, d.Mul(d, modulus))
		}
		modulus.Mul(modulus, q)
	}
	return out
}

// chainNoise returns |noise| of coefficient 0 of a separate-key ciphertext.
func (f *chainFixture) chainNoise(lane int, ct *rlwe.Ciphertext, names []string) *big.Int {
	par := f.p.Params[lane]
	level := ct.Level()
	low, err := levelProfile(f.p, level)
	require(f.t, err)
	rq := par.RingQ().AtLevel(level)
	phase := rq.NewPoly()
	phase.Copy(ct.Value[0])
	tmp := rq.NewPoly()
	for i, name := range names {
		rq.MulCoeffsMontgomery(ct.Value[i+1], f.owners[name].secret[lane].Value.Q, tmp)
		rq.Add(phase, tmp, phase)
	}
	rq.INTT(phase, phase)
	res := make([]uint64, level+1)
	for j := range res {
		res[j] = phase.Coeffs[j][0]
	}
	return phaseNoise(coefficient(low.Params[lane], res), rq.ModulusAtLevel[level], par.PlaintextModulus())
}

func TestChainNoiseBound(t *testing.T) {
	const (
		valueBits = 8
		rows      = 8192
		totals    = 2
		trials    = 4
	)
	work := ChainWork{Hops: 1, Terms: 1, Blocks: 2}
	bound := new(big.Int).Lsh(big.NewInt(int64(work.Blocks*rows)), 3*valueBits)
	f := newChainFixture(t, "direct", bound, work, false)
	modulus := big.NewInt(1)
	for _, par := range f.p.Params {
		modulus.Mul(modulus, new(big.Int).SetUint64(par.PlaintextModulus()))
	}
	r := rand.New(rand.NewSource(20261230))
	extreme := extremalSlots(t, f.p)
	for hop := 0; hop <= work.Hops; hop++ {
		limits := make([]*big.Int, len(f.p.Params))
		for lane, par := range f.p.Params {
			radii, err := chainBudget(par, work)
			require(t, err)
			limits[lane] = new(big.Int).Rsh(radii[hop], FloodBits)
			if new(big.Int).Lsh(limits[lane], FloodBits).Cmp(radii[hop]) != 0 {
				t.Fatal("chain flood radius is not 2^FloodBits times its bound")
			}
		}
		// The last batch is the extremal one.
		var random, extremal float64
		for trial := 0; trial <= trials; trial++ {
			sample := func() []*big.Int {
				if trial == trials {
					return extreme
				}
				return chainSlots(r, modulus, rows)
			}
			batch, err := NewChainTotals(f.p, f.keys, totals)
			require(t, err)
			for block := 0; block < work.Blocks; block++ {
				row := f.row(hop, sample(), sample())
				require(t, batch.Add(row, [][]*big.Int{sample(), sample()}))
			}
			for lane, par := range f.p.Params {
				for _, acc := range [][]*rlwe.Ciphertext{batch.main[lane], batch.check[lane]} {
					for _, ct := range acc {
						// Finish adds these fresh zeros before it floods coefficient 0.
						require(t, chainZeros(par, ct, batch.names, batch.keys, lane))
						k := f.chainNoise(lane, ct, batch.names)
						if new(big.Int).Mul(k, big.NewInt(noiseMargin)).Cmp(limits[lane]) > 0 {
							t.Fatalf("hop %d, batch %d, lane %d: noise 2^%.2f is within %d times the bound 2^%.2f",
								hop, trial, lane, log2(k), noiseMargin, log2(limits[lane]))
						}
						if lane == 0 && trial == trials {
							extremal = max(extremal, log2(k))
						} else if lane == 0 {
							random = max(random, log2(k))
						}
					}
				}
			}
		}
		t.Logf("hop %d: released noise 2^%.2f over %d random batches, 2^%.2f extremal, bound 2^%.2f, flood radius 2^%.2f",
			hop, random, trials, extremal, log2(limits[0]), log2(limits[0])+FloodBits)
	}
	// The unmodified release, all floods on, against integers.
	span := int64(1) << valueBits
	draw := func() []*big.Int {
		out := make([]*big.Int, rows)
		for i := range out {
			out[i] = big.NewInt(r.Int63n(2*span+1) - span)
		}
		return out
	}
	batch, err := NewChainTotals(f.p, f.keys, totals)
	require(t, err)
	want := []*big.Int{new(big.Int), new(big.Int)}
	var names []string
	for block := 0; block < work.Blocks; block++ {
		a, b, w := draw(), draw(), [][]*big.Int{draw(), draw()}
		row := f.row(1, a, b)
		names = row.Names
		require(t, batch.Add(row, w))
		for j := range want {
			for i := range a {
				v := new(big.Int).Mul(a[i], b[i])
				want[j].Add(want[j], v.Mul(v, w[j][i]))
			}
		}
	}
	requests, left, plan, err := batch.Finish()
	require(t, err)
	shares, alphas := map[string]Parts{}, map[string][]uint64{}
	for _, name := range names {
		shares[name], alphas[name], err = f.owners[name].ShareChain(requests[name], plan)
		require(t, err)
	}
	got, err := OpenChain(f.p, plan, left, shares, alphas, []*big.Int{bound, bound})
	require(t, err)
	for j := range want {
		if got[j].Cmp(want[j]) != 0 {
			t.Fatalf("flooded chain total %d: got %s want %s", j, got[j], want[j])
		}
	}
	t.Logf("lanes=%d width=%d: chain totals exact with all floods on", len(f.p.Params), new(big.Int).SetUint64(f.p.Params[0].PlaintextModulus()).BitLen())
}

// The packed chain repacks owner 0's key part with owner 0's Galois keys; the
// evaluator, owner 1, keeps its own part unpacked. The state read here is what
// the packed release floods.
func TestPackedChainNoiseBound(t *testing.T) {
	const (
		valueBits = 8
		rows      = 8192
		totals    = 2
		trials    = 3
	)
	work := ChainWork{Hops: 1, Terms: 1, Blocks: 2, Packing: totals + 1, FinalTerms: 1}
	bound := new(big.Int).Lsh(big.NewInt(int64(work.Blocks*rows)), 3*valueBits)
	f := newChainFixture(t, "packed", bound, work, true)
	modulus := big.NewInt(1)
	for _, par := range f.p.Params {
		modulus.Mul(modulus, new(big.Int).SetUint64(par.PlaintextModulus()))
	}
	level := f.p.Params[0].MaxLevel() - work.Hops
	low, err := levelProfile(f.p, level)
	require(t, err)
	r := rand.New(rand.NewSource(20261230))
	extreme := extremalSlots(t, f.p)
	limits := make([]*big.Int, len(f.p.Params))
	for lane, par := range f.p.Params {
		radii, err := chainBudget(par, work)
		require(t, err)
		limits[lane] = new(big.Int).Rsh(radii[work.Hops], FloodBits)
	}
	// The last batch is the extremal one.
	var random, extremal float64
	for trial := 0; trial <= trials; trial++ {
		sample := func() []*big.Int {
			if trial == trials {
				return extreme
			}
			return chainSlots(r, modulus, rows)
		}
		batch, err := NewChainTotals(f.p, f.keys, totals)
		require(t, err)
		batch.SetEvaluator("1")
		for block := 0; block < work.Blocks; block++ {
			row := f.row(1, sample(), sample())
			require(t, batch.Add(row, [][]*big.Int{sample(), sample()}))
		}
		for lane, par := range f.p.Params {
			rq := par.RingQ().AtLevel(level)
			q := rq.ModulusAtLevel[level]
			res := make([]uint64, level+1)
			at := func(poly ring.Poly, secret string, index int) *big.Int {
				tmp := rq.NewPoly()
				rq.MulCoeffsMontgomery(poly, f.owners[secret].secret[lane].Value.Q, tmp)
				rq.INTT(tmp, tmp)
				for j := range res {
					res[j] = tmp.Coeffs[j][index]
				}
				return coefficient(low.Params[lane], res)
			}
			for _, sums := range []*packedChainLane{batch.packedMain[lane], batch.packedCheck[lane]} {
				for out := range sums.left {
					phase := new(big.Int).Set(sums.left[out])
					phase.Add(phase, at(sums.own[out], "1", 0))
					phase.Add(phase, at(sums.remote["0"], "0", out))
					k := phaseNoise(phase.Mod(phase, q), q, par.PlaintextModulus())
					if new(big.Int).Mul(k, big.NewInt(noiseMargin)).Cmp(limits[lane]) > 0 {
						t.Fatalf("batch %d, lane %d: packed noise 2^%.2f is within %d times the bound 2^%.2f",
							trial, lane, log2(k), noiseMargin, log2(limits[lane]))
					}
					if lane == 0 && trial == trials {
						extremal = max(extremal, log2(k))
					} else if lane == 0 {
						random = max(random, log2(k))
					}
				}
			}
		}
	}
	t.Logf("packed release: noise 2^%.2f over %d random batches, 2^%.2f extremal, bound 2^%.2f, flood radius 2^%.2f",
		random, trials, extremal, log2(limits[0]), log2(limits[0])+FloodBits)

	span := int64(1) << valueBits
	draw := func() []*big.Int {
		out := make([]*big.Int, rows)
		for i := range out {
			out[i] = big.NewInt(r.Int63n(2*span+1) - span)
		}
		return out
	}
	batch, err := NewChainTotals(f.p, f.keys, totals)
	require(t, err)
	batch.SetEvaluator("1")
	want := []*big.Int{new(big.Int), new(big.Int)}
	for block := 0; block < work.Blocks; block++ {
		a, b, w := draw(), draw(), [][]*big.Int{draw(), draw()}
		require(t, batch.Add(f.row(1, a, b), w))
		for j := range want {
			for i := range a {
				v := new(big.Int).Mul(a[i], b[i])
				want[j].Add(want[j], v.Mul(v, w[j][i]))
			}
		}
	}
	requests, left, plan, err := batch.Finish()
	require(t, err)
	if len(plan.PackedNames) != 1 || plan.PackedNames[0] != "0" {
		t.Fatal("release was not packed")
	}
	shares, alphas := map[string]Parts{}, map[string][]uint64{}
	for _, name := range []string{"0", "1"} {
		shares[name], alphas[name], err = f.owners[name].ShareChain(requests[name], plan)
		require(t, err)
	}
	got, err := OpenChain(f.p, plan, left, shares, alphas, []*big.Int{bound, bound})
	require(t, err)
	for j := range want {
		if got[j].Cmp(want[j]) != 0 {
			t.Fatalf("flooded packed total %d: got %s want %s", j, got[j], want[j])
		}
	}
	t.Logf("lanes=%d width=%d: packed chain totals exact with all floods on", len(f.p.Params), new(big.Int).SetUint64(f.p.Params[0].PlaintextModulus()).BitLen())
}

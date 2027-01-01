//go:build dsvert_p5_test

package cross

// Scale addendum S1-S6. Synthetic owner states coexist only in this opt-in
// executable. No worker endpoint, serialization of slots, or comparison API.
import (
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/bits"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

type ScalePlan struct {
	Owners              int
	Fraction, Magnitude uint
	Truncations         uint64
}

// RequiredBits is an integer ceiling of section 1.5. Magnitude bounds the
// represented product, including propagated errors, before its fractional cut.
func (p ScalePlan) RequiredBits() (uint, error) {
	if p.Owners < 2 || p.Owners > 3 || p.Fraction == 0 || p.Truncations == 0 {
		return 0, errors.New("invalid share-layer public budget")
	}
	margin := uint(66)
	if p.Owners == 2 {
		margin = 41 + uint(bits.Len64(p.Truncations-1))
	}
	if p.Magnitude > ^uint(0)-margin || p.Fraction > (^uint(0)-p.Magnitude-margin)/2 {
		return 0, errors.New("share-layer precision arithmetic overflow")
	}
	return 2*p.Fraction + p.Magnitude + margin, nil
}

type ScaleValue struct {
	shares  GuardShares
	bound   fixed.Bound
	session *ScaleFixture
	id      uint64
}

func (ScaleValue) Format(s fmt.State, _ rune) { io.WriteString(s, "<slot shares>") }
func (ScaleValue) MarshalJSON() ([]byte, error) {
	return nil, errors.New("slot shares cannot be serialized")
}
func (v ScaleValue) Bound() fixed.Bound { return v.bound }
func (v ScaleValue) Len() int           { return len(v.shares[0]) }

type ScaleTotal struct {
	Value *big.Rat `json:"value"`
	Error *big.Rat `json:"error"`
}

type ScaleFixture struct {
	he                    *GuardFixture
	Plan                  ScalePlan
	Cuts                  uint64
	Totals                uint64
	nextID                uint64
	uploads               map[[3]uint64]GuardUpload
	cacheBytes, cacheHits uint64
	cacheBudget           uint64
	factorColumns         int
	cacheOrder            [][2]uint64
	cacheSizes            map[[2]uint64]uint64
	delivered             map[[3]uint64]uint64
}

func NewScaleFixture(t *testing.T, plan ScalePlan, sumTerms ...int) *ScaleFixture {
	t.Helper()
	width, e := plan.RequiredBits()
	fixtureRequire(t, e)
	// Reuse the guard's wide-lane table, codecs, masks, rerandomization and flood.
	terms := 2
	if len(sumTerms) > 0 {
		terms = max(terms, sumTerms[0])
	}
	packing := 0
	if len(sumTerms) > 1 && sumTerms[1] > 0 {
		packing = 1
	}
	p, e := SharingProfile(new(big.Int).Lsh(big.NewInt(1), width), ChainWork{Terms: terms, Blocks: 1, MinLanes: 4, Packing: packing})
	fixtureRequire(t, e)
	f := &ScaleFixture{he: newGuardFixture(t, p, plan.Owners), Plan: plan}
	f.he.unit = true
	f.he.scalarTotals = unitPackingBytes(p, plan.Owners) > unitPackingCacheLimit
	if width > 600 {
		// Wide profiles retain public packing-key c0 values in their existing
		// wire representation and leave more memory for the active lane.
		f.he.compactPacking = true
		f.cacheBudget = 64 << 20
	}
	if uint(f.he.P.BitLen()-1) < width {
		t.Fatal("share-layer field budget")
	}
	return f
}
func (f *ScaleFixture) Measurement() map[string]any {
	width, _ := f.Plan.RequiredBits()
	return map[string]any{"cost": f.he.Cost, "field_bits": f.he.P.BitLen(), "required_bits": width, "fraction": f.Plan.Fraction, "lanes": len(f.he.lanes), "slots": f.he.Profile.Params[0].N(), "truncations": f.Cuts, "truncation_budget": f.Plan.Truncations, "totals_opened": f.Totals, "slot_openings": 0, "upload_cache_hits": f.cacheHits, "upload_cache_bytes": f.cacheBytes, "upload_cache_limit": f.cacheLimit(), "factor_batch_columns": f.factorColumns, "packing_key_wire_cache": f.he.compactPacking && !f.he.scalarTotals, "packing_key_wire_bytes": unitPackingBytes(f.he.Profile, f.Plan.Owners), "packing_key_cache_limit": unitPackingCacheLimit, "scalar_total_fallback": f.he.scalarTotals, "packed_totals": f.he.Profile.Chain.Packing > 0 && !f.he.scalarTotals, "sum_terms": f.he.Profile.Chain.Terms, "production_release": false}
}
func scaleRat(v int64) *big.Rat { return new(big.Rat).SetInt64(v) }
func scalePow(f uint) *big.Int  { return new(big.Int).Lsh(big.NewInt(1), f) }
func scaleRound(v *big.Rat, f uint) *big.Int {
	// Nearest, with ties away from zero. The enclosure charges a full ulp.
	return scaleRoundQuotient(new(big.Int).Lsh(v.Num(), f), v.Denom())
}
func scaleRoundQuotient(n, d *big.Int) *big.Int {
	q, remainder := new(big.Int), new(big.Int)
	q.QuoRem(new(big.Int).Abs(n), d, remainder)
	if new(big.Int).Lsh(remainder, 1).Cmp(d) >= 0 {
		q.Add(q, big.NewInt(1))
	}
	if n.Sign() < 0 {
		q.Neg(q)
	}
	return q
}
func scaleBound(t *testing.T, lo, hi, e *big.Rat, fraction uint) fixed.Bound {
	b, err := fixed.New(lo, hi, e, fraction)
	fixtureRequire(t, err)
	return b
}
func (f *ScaleFixture) check(t *testing.T, a ScaleValue) {
	t.Helper()
	if a.session != f || len(a.shares) != f.Plan.Owners || a.Len() == 0 || a.bound.Fraction() != f.Plan.Fraction {
		t.Fatal("share-layer value/session shape")
	}
}
func (f *ScaleFixture) value(s GuardShares, b fixed.Bound) ScaleValue {
	f.nextID++
	return ScaleValue{shares: s, bound: b, session: f, id: f.nextID}
}

// Reuse immutable ciphertexts within this live session. Returns still draw
// fresh masks, rerandomization and flooding. The cache is never checkpointed.
// Charge dissemination to every peer on first upload, even if only one uses it.
const scaleCacheLimit = 128 << 20

func (f *ScaleFixture) cacheLimit() uint64 {
	if f.cacheBudget != 0 {
		return f.cacheBudget
	}
	return scaleCacheLimit
}

// Pool only immutable owner-local representations above the small-vector
// working set. The bounded pool changes allocation, never arithmetic or wire
// scheduling; continuous columns can pass through without being retained.
const scaleLocalPoolThreshold = 32768
const scaleLocalPoolEntries = 256

func (f *ScaleFixture) upload(t *testing.T, a ScaleValue, owner, start, end int, destinations ...int) GuardUpload {
	f.check(t, a)
	key := [3]uint64{a.id, uint64(owner), uint64(start)}
	vector := [2]uint64{a.id, uint64(owner)}
	wanted := uint64(0)
	if len(destinations) == 0 {
		for peer := 0; peer < f.Plan.Owners; peer++ {
			if peer != owner {
				wanted |= 1 << uint(peer)
			}
		}
	} else {
		for _, peer := range destinations {
			if peer == owner || peer < 0 || peer >= f.Plan.Owners {
				t.Fatal("upload destination")
			}
			wanted |= 1 << uint(peer)
		}
	}
	if u, ok := f.uploads[key]; ok {
		f.cacheHits++
		fresh := wanted &^ f.delivered[key]
		f.he.Cost.Bytes += uint64(bits.OnesCount64(fresh)) * u.wireBytes
		f.he.Cost.Uploads += bits.OnesCount64(fresh) * len(u.ct)
		f.delivered[key] |= wanted
		for i, id := range f.cacheOrder {
			if id == vector {
				f.cacheOrder = append(append(f.cacheOrder[:i], f.cacheOrder[i+1:]...), id)
				break
			}
		}
		return u
	}
	u := f.he.Upload(t, owner, a.shares[owner][start:end], bits.OnesCount64(wanted))
	if f.uploads == nil {
		f.uploads = make(map[[3]uint64]GuardUpload)
		f.cacheSizes = make(map[[2]uint64]uint64)
		f.delivered = make(map[[3]uint64]uint64)
	}
	// Admit or evict complete vectors, never flush a vector while walking its
	// tiles. Wire accounting avoids treating Lattigo's expanded limbs as wire.
	tiles := (a.Len() + f.he.Profile.Params[0].N() - 1) / f.he.Profile.Params[0].N()
	reserved := uint64(tiles) * u.wireBytes
	if reserved > f.cacheLimit() {
		return u
	}
	if _, ok := f.cacheSizes[vector]; !ok {
		for f.cacheBytes+reserved > f.cacheLimit() {
			old := f.cacheOrder[0]
			f.cacheOrder = f.cacheOrder[1:]
			f.cacheBytes -= f.cacheSizes[old]
			delete(f.cacheSizes, old)
			for k := range f.uploads {
				if k[0] == old[0] && k[1] == old[1] {
					delete(f.uploads, k)
					delete(f.delivered, k)
				}
			}
		}
		f.cacheSizes[vector] = reserved
		f.cacheBytes += reserved
		f.cacheOrder = append(f.cacheOrder, vector)
	}
	f.uploads[key] = u
	f.delivered[key] = wanted
	return u
}
func (f *ScaleFixture) Input(t *testing.T, v []*big.Rat, owner int, lo, hi *big.Rat) ScaleValue {
	t.Helper()
	if owner < 0 || owner >= f.Plan.Owners || len(v) == 0 {
		t.Fatal("share input owner/shape")
	}
	q := make([]*big.Int, len(v))
	for i, x := range v {
		if x == nil || x.Cmp(lo) < 0 || x.Cmp(hi) > 0 {
			t.Fatal("owner input outside declared box")
		}
		q[i] = scaleRound(x, f.Plan.Fraction)
	}
	return f.value(f.he.Share(t, q, owner), scaleBound(t, lo, hi, fixed.ULP(f.Plan.Fraction), f.Plan.Fraction))
}
func (f *ScaleFixture) Constant(t *testing.T, v *big.Rat, n int) ScaleValue {
	if n < 1 {
		t.Fatal("empty public slot vector")
	}
	s := f.he.empty(n)
	q := scaleRound(v, f.Plan.Fraction)
	for i := range s[0] {
		s[0][i].Set(q)
	}
	e := new(big.Rat).Abs(new(big.Rat).Sub(v, new(big.Rat).SetFrac(q, scalePow(f.Plan.Fraction))))
	return f.value(s, scaleBound(t, v, v, e, f.Plan.Fraction))
}
func (f *ScaleFixture) Add(t *testing.T, a, b ScaleValue) ScaleValue {
	f.check(t, a)
	f.check(t, b)
	if a.Len() != b.Len() {
		t.Fatal("slot addition shape")
	}
	bound, e := fixed.Add(a.bound, b.bound)
	fixtureRequire(t, e)
	return f.value(f.he.Add(a.shares, b.shares), bound)
}
func (f *ScaleFixture) Neg(t *testing.T, a ScaleValue) ScaleValue {
	f.check(t, a)
	lo, hi := a.bound.Range()
	return f.value(f.he.Neg(a.shares), scaleBound(t, new(big.Rat).Neg(hi), new(big.Rat).Neg(lo), a.bound.Error(), f.Plan.Fraction))
}
func (f *ScaleFixture) Sub(t *testing.T, a, b ScaleValue) ScaleValue { return f.Add(t, a, f.Neg(t, b)) }
func (f *ScaleFixture) cut(t *testing.T, s GuardShares, b fixed.Bound) ScaleValue {
	t.Helper()
	n := uint64(len(s[0]))
	if f.Cuts > f.Plan.Truncations || n > f.Plan.Truncations-f.Cuts {
		t.Fatal("share-layer truncation budget exhausted")
	}
	if b.RepresentedMagnitude().Cmp(new(big.Rat).SetInt(scalePow(f.Plan.Magnitude))) >= 0 {
		t.Fatal("share-layer represented product exceeds public magnitude")
	}
	f.Cuts += n
	b, e := fixed.Rescale(b, f.Plan.Fraction)
	fixtureRequire(t, e)
	if f.Plan.Owners == 3 {
		lo, hi := b.Range()
		b = scaleBound(t, lo, hi, new(big.Rat).Add(b.Error(), new(big.Rat).Mul(scaleRat(2), fixed.ULP(f.Plan.Fraction))), f.Plan.Fraction)
	}
	lo, hi := b.Range()
	b = scaleBound(t, lo, hi, scaleUp(b.Error(), f.Plan.Fraction+32), f.Plan.Fraction)
	s = f.he.cut(t, s, f.Plan.Fraction, 2*f.Plan.Fraction+f.Plan.Magnitude)
	return f.value(s, b)
}

// S2: every ordered pair contributes, and every owner retains its local term.
// Tiles are discarded immediately. No product ever reconstructs a slot.
func (f *ScaleFixture) Mul(t *testing.T, a, b ScaleValue) ScaleValue {
	t.Helper()
	f.check(t, a)
	f.check(t, b)
	if a.Len() != b.Len() {
		t.Fatal("slot product shape")
	}
	bound := fixed.Multiply(a.bound, b.bound)
	if bound.RepresentedMagnitude().Cmp(new(big.Rat).SetInt(scalePow(f.Plan.Magnitude))) >= 0 {
		t.Fatal("share-layer product preflight")
	}
	out := f.he.empty(a.Len())
	slots := f.he.Profile.Params[0].N()
	for o := range out {
		for i := range out[o] {
			out[o][i].Mul(a.shares[o][i], b.shares[o][i])
		}
	}
	for start := 0; start < a.Len(); start += slots {
		end := min(a.Len(), start+slots)
		for o := 0; o < len(out)-1; o++ {
			destinations := make([]int, len(out)-o-1)
			for j := range destinations {
				destinations[j] = o + 1 + j
			}
			x := f.upload(t, a, o, start, end, destinations...)
			y := f.upload(t, b, o, start, end, destinations...)
			for peer := o + 1; peer < len(out); peer++ {
				v := f.he.Return(t, []GuardUpload{x, y}, [][]*big.Int{b.shares[peer][start:end], a.shares[peer][start:end]}, peer)
				for h := range out {
					for i := start; i < end; i++ {
						out[h][i].Add(out[h][i], v[h][i-start])
					}
				}
			}
		}
	}
	for o := range out {
		for i := range out[o] {
			out[o][i].Mod(out[o][i], f.he.P)
		}
	}
	f.he.Cost.Rounds += 2
	return f.cut(t, out, bound)
}

// Integer public factors preserve scale exactly. Fractional factors use the
// existing masked S1 return before S3: arbitrary locally scaled shares need
// not have the uniform representative required by the two-owner local cut.
func (f *ScaleFixture) Scale(t *testing.T, a ScaleValue, c *big.Rat) ScaleValue {
	f.check(t, a)
	if c.IsInt() {
		s := f.he.empty(a.Len())
		for o := range s {
			for i := range s[o] {
				s[o][i].Mul(a.shares[o][i], c.Num()).Mod(s[o][i], f.he.P)
			}
		}
		lo, hi := a.bound.Range()
		lo.Mul(lo, c)
		hi.Mul(hi, c)
		if lo.Cmp(hi) > 0 {
			lo, hi = hi, lo
		}
		return f.value(s, scaleBound(t, lo, hi, new(big.Rat).Mul(a.bound.Error(), new(big.Rat).Abs(c)), f.Plan.Fraction))
	}
	v := make([]*big.Rat, a.Len())
	for i := range v {
		v[i] = c
	}
	return f.TimesOwner(t, a, v, 0, c, c)
}

// Public layout operations: membership must not depend on private values.
func (f *ScaleFixture) Gather(t *testing.T, a ScaleValue, index []int) ScaleValue {
	f.check(t, a)
	s := f.he.empty(len(index))
	for i, j := range index {
		if j < 0 || j >= a.Len() {
			t.Fatal("public slot index")
		}
		for o := range s {
			s[o][i].Set(a.shares[o][j])
		}
	}
	return f.value(s, a.bound)
}
func (f *ScaleFixture) Group(t *testing.T, a ScaleValue, index []int, n int) ScaleValue {
	f.check(t, a)
	if len(index) != a.Len() || n < 1 {
		t.Fatal("public slot groups")
	}
	s := f.he.empty(n)
	count := make([]int, n)
	largest := 0
	for i, j := range index {
		if j < 0 || j >= n {
			t.Fatal("public slot group")
		}
		count[j]++
		largest = max(largest, count[j])
		for o := range s {
			s[o][j].Add(s[o][j], a.shares[o][i]).Mod(s[o][j], f.he.P)
		}
	}
	lo, hi := a.bound.Range()
	lo.Mul(lo, scaleRat(int64(largest)))
	hi.Mul(hi, scaleRat(int64(largest)))
	// Empty and shorter groups require zero in the common enclosure.
	if lo.Sign() > 0 {
		lo.SetInt64(0)
	}
	if hi.Sign() < 0 {
		hi.SetInt64(0)
	}
	return f.value(s, scaleBound(t, lo, hi, new(big.Rat).Mul(a.bound.Error(), scaleRat(int64(largest))), f.Plan.Fraction))
}

// S4: the only opening is a complete slot sum. Each holder sends one field
// value; no per-owner subtotal is decoded separately.
func (f *ScaleFixture) Total(t *testing.T, a ScaleValue) ScaleTotal {
	f.check(t, a)
	magnitude := new(big.Int).Mul(a.bound.IntegerBound(), big.NewInt(int64(a.Len())))
	if new(big.Int).Lsh(magnitude, 1).Cmp(f.he.P) >= 0 {
		t.Fatal("total exceeds field")
	}
	sum := new(big.Int)
	for _, owner := range a.shares {
		local := new(big.Int)
		for _, v := range owner {
			local.Add(local, v)
		}
		local.Mod(local, f.he.P)
		wire := local.FillBytes(make([]byte, (f.he.P.BitLen()+7)/8))
		f.he.Cost.Bytes += uint64(len(wire))
		sum.Add(sum, new(big.Int).SetBytes(wire))
	}
	sum.Mod(sum, f.he.P)
	if sum.Cmp(new(big.Int).Rsh(new(big.Int).Set(f.he.P), 1)) > 0 {
		sum.Sub(sum, f.he.P)
	}
	f.he.Cost.Rounds++
	f.Totals++
	return ScaleTotal{new(big.Rat).SetFrac(sum, scalePow(f.Plan.Fraction)), new(big.Rat).Mul(a.bound.Error(), scaleRat(int64(a.Len())))}
}

// Linear combinations of already condensed totals have one S4 opening.
// Carry public denominators in that opening's scale instead of evaluating a
// new protected product by a fractional constant. If the exact numerator
// cannot fit this field, retain the existing rounded share-arithmetic path.
func (f *ScaleFixture) linearTotal(t *testing.T, values []ScaleValue, coefficients []*big.Rat) ScaleTotal {
	t.Helper()
	if len(values) == 0 || len(values) != len(coefficients) {
		t.Fatal("linear total shape")
	}
	denominator := big.NewInt(1)
	for j, v := range values {
		f.check(t, v)
		if v.Len() != 1 || coefficients[j] == nil {
			t.Fatal("linear total requires condensed inputs")
		}
		d := coefficients[j].Denom()
		gcd := new(big.Int).GCD(nil, nil, denominator, d)
		denominator.Mul(new(big.Int).Quo(denominator, gcd), d)
	}
	factors := make([]*big.Int, len(values))
	magnitude := new(big.Int)
	errorBound := scaleRat(0)
	for j, v := range values {
		factors[j] = new(big.Int).Mul(new(big.Int).Quo(denominator, coefficients[j].Denom()), coefficients[j].Num())
		magnitude.Add(magnitude, new(big.Int).Mul(v.bound.IntegerBound(), new(big.Int).Abs(factors[j])))
		errorBound.Add(errorBound, new(big.Rat).Mul(v.bound.Error(), new(big.Rat).Abs(coefficients[j])))
	}
	if new(big.Int).Lsh(magnitude, 1).Cmp(f.he.P) >= 0 {
		v := f.Scale(t, values[0], coefficients[0])
		for j := 1; j < len(values); j++ {
			v = f.Add(t, v, f.Scale(t, values[j], coefficients[j]))
		}
		return f.Total(t, v)
	}
	sum := new(big.Int)
	for owner := 0; owner < f.Plan.Owners; owner++ {
		local := new(big.Int)
		for j, v := range values {
			local.Add(local, new(big.Int).Mul(v.shares[owner][0], factors[j]))
		}
		local.Mod(local, f.he.P)
		wire := local.FillBytes(make([]byte, (f.he.P.BitLen()+7)/8))
		f.he.Cost.Bytes += uint64(len(wire))
		sum.Add(sum, new(big.Int).SetBytes(wire))
	}
	sum.Mod(sum, f.he.P)
	if sum.Cmp(new(big.Int).Rsh(new(big.Int).Set(f.he.P), 1)) > 0 {
		sum.Sub(sum, f.he.P)
	}
	f.he.Cost.Rounds++
	f.Totals++
	return ScaleTotal{new(big.Rat).SetFrac(sum, new(big.Int).Mul(scalePow(f.Plan.Fraction), denominator)), errorBound}
}

// Owner-local factors enter directly, with no row opening. S1 returns a fresh
// masked/flooded encrypted product, then S3 cuts it before the next factor.
func (f *ScaleFixture) Factors(t *testing.T, values [][]*big.Rat, bounds [][2]*big.Rat) ScaleValue {
	if len(values) != f.Plan.Owners || len(bounds) != len(values) {
		t.Fatal("local factor roster")
	}
	a := f.local(t, values[0], 0, bounds[0][0], bounds[0][1])
	for o := 1; o < f.Plan.Owners; o++ {
		a = f.TimesOwner(t, a, values[o], o, bounds[o][0], bounds[o][1])
	}
	return a
}
func (f *ScaleFixture) local(t *testing.T, v []*big.Rat, owner int, lo, hi *big.Rat) ScaleValue {
	if owner < 0 || owner >= f.Plan.Owners || len(v) == 0 {
		t.Fatal("local input shape")
	}
	s := f.he.empty(len(v))
	for i, x := range v {
		if x == nil || x.Cmp(lo) < 0 || x.Cmp(hi) > 0 {
			t.Fatal("owner input outside declared box")
		}
		s[owner][i] = scaleRound(x, f.Plan.Fraction)
	}
	return f.value(s, scaleBound(t, lo, hi, fixed.ULP(f.Plan.Fraction), f.Plan.Fraction))
}
func (f *ScaleFixture) TimesOwner(t *testing.T, a ScaleValue, v []*big.Rat, owner int, lo, hi *big.Rat) ScaleValue {
	f.check(t, a)
	b := f.local(t, v, owner, lo, hi)
	if a.Len() != b.Len() {
		t.Fatal("local factor shape")
	}
	bound := fixed.Multiply(a.bound, b.bound)
	if bound.RepresentedMagnitude().Cmp(new(big.Rat).SetInt(scalePow(f.Plan.Magnitude))) >= 0 {
		t.Fatal("local factor product preflight")
	}
	out := f.he.empty(a.Len())
	slots := f.he.Profile.Params[0].N()
	for i := range out[owner] {
		out[owner][i].Mul(a.shares[owner][i], b.shares[owner][i])
	}
	for start := 0; start < a.Len(); start += slots {
		end := min(a.Len(), start+slots)
		for o := range out {
			if o == owner {
				continue
			}
			u := f.upload(t, a, o, start, end)
			v := f.he.Return(t, []GuardUpload{u}, [][]*big.Int{b.shares[owner][start:end]}, owner)
			for h := range out {
				for i := start; i < end; i++ {
					out[h][i].Add(out[h][i], v[h][i-start])
				}
			}
		}
	}
	for o := range out {
		for i := range out[o] {
			out[o][i].Mod(out[o][i], f.he.P)
		}
	}
	f.he.Cost.Rounds += 2
	return f.cut(t, out, bound)
}

// M2: public Newton schedule. The exact residual contracts by squaring. Error
// propagation uses that residual, not independent intervals for repeated D,w.
// This is numerical analysis only; the boxes are enforced at owner entry.
func (f *ScaleFixture) Reciprocal(t *testing.T, d ScaleValue, lower, upper, target *big.Rat) (ScaleValue, int) {
	f.check(t, d)
	lo, hi := d.bound.Range()
	if lower.Sign() <= 0 || lower.Cmp(lo) > 0 || upper.Cmp(hi) < 0 || target.Sign() <= 0 {
		t.Fatal("reciprocal public box")
	}
	seed := new(big.Rat).Inv(upper)
	w := f.Constant(t, seed, d.Len())
	residual := new(big.Rat).Sub(scaleRat(1), new(big.Rat).Quo(lower, upper))
	invLower := new(big.Rat).Inv(lower)
	rounding := new(big.Rat).Mul(scaleRat(int64(1+2*(f.Plan.Owners-2))), fixed.ULP(f.Plan.Fraction))
	e := w.bound.Error()
	// Plan solely from the declared interval and requested numerical tolerance.
	steps := 0
	tail := new(big.Rat).Quo(residual, lower)
	for tail.Cmp(new(big.Rat).Quo(target, scaleRat(2))) > 0 {
		residual.Mul(residual, residual)
		tail.Quo(residual, lower)
		steps++
		// Public dyadic upward rounding avoids exponentially growing denominators.
		residual = scaleUp(residual, f.Plan.Fraction+32)
		if steps > int(f.Plan.Fraction)+int(upper.Num().BitLen()+lower.Denom().BitLen())+32 {
			t.Fatal("reciprocal schedule cannot reach target")
		}
	}
	residual.Sub(scaleRat(1), new(big.Rat).Quo(lower, upper))
	for j := 0; j < steps; j++ {
		dw := f.Mul(t, d, w)
		v := f.Sub(t, f.Constant(t, scaleRat(2), d.Len()), dw)
		next := f.Mul(t, w, v)
		// |w* - w| recurrence, with D input error and two truncations.
		magnitude := new(big.Rat).Add(invLower, e)
		ne := new(big.Rat).Mul(new(big.Rat).Mul(scaleRat(2), residual), e)
		ne.Add(ne, new(big.Rat).Mul(upper, new(big.Rat).Mul(e, e)))
		ne.Add(ne, new(big.Rat).Mul(d.bound.Error(), new(big.Rat).Mul(magnitude, magnitude)))
		ne.Add(ne, new(big.Rat).Mul(rounding, magnitude))
		ne.Add(ne, rounding)
		e = scaleUp(ne, f.Plan.Fraction+32)
		residual = scaleUp(new(big.Rat).Mul(residual, residual), f.Plan.Fraction+32)
		next.bound = scaleBound(t, scaleRat(0), invLower, e, f.Plan.Fraction)
		w = next
	}
	e.Add(e, new(big.Rat).Quo(residual, lower))
	w.bound = scaleBound(t, new(big.Rat).Inv(upper), invLower, e, f.Plan.Fraction)
	if e.Cmp(target) > 0 {
		t.Fatal("reciprocal certificate needs more fraction bits")
	}
	return w, steps
}
func scaleUp(x *big.Rat, f uint) *big.Rat {
	v := new(big.Rat).Mul(x, new(big.Rat).SetInt(scalePow(f)))
	q, r := new(big.Int).QuoRem(v.Num(), v.Denom(), new(big.Int))
	if r.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return new(big.Rat).SetFrac(q, scalePow(f))
}

// Public visit-pattern coefficients use the same masked return before the
// fractional cut. No private branch or opening depends on those coefficients.
func (f *ScaleFixture) PublicProduct(t *testing.T, a ScaleValue, v []*big.Rat) ScaleValue {
	f.check(t, a)
	if len(v) != a.Len() {
		t.Fatal("public factor shape")
	}
	lo, hi := new(big.Rat).Set(v[0]), new(big.Rat).Set(v[0])
	for _, c := range v {
		if c.Cmp(lo) < 0 {
			lo.Set(c)
		}
		if c.Cmp(hi) > 0 {
			hi.Set(c)
		}
	}
	return f.TimesOwner(t, a, v, 0, lo, hi)
}

// Condensed S4 exit: sum encrypted products before the masked return. Only
// the aggregate is cut, so its public bound includes the complete slot count.
func (f *ScaleFixture) TotalProduct(t *testing.T, a, b ScaleValue) ScaleTotal {
	return f.Total(t, f.ProductSums(t, a, []ScaleValue{b})[0])
}
func (f *ScaleFixture) TotalTimesOwner(t *testing.T, a ScaleValue, v []*big.Rat, owner int, lo, hi *big.Rat) ScaleTotal {
	return f.Total(t, f.OwnerProducts(t, a, [][]*big.Rat{v}, []int{owner}, lo, hi, true)[0])
}

// Condense before the masked return and cut. Each output is still a shared
// total; callers can combine it with other totals before its sole opening.
// A tile's upload is consumed by every right-hand factor before it is evicted.
func (f *ScaleFixture) ProductSums(t *testing.T, a ScaleValue, bs []ScaleValue) []ScaleValue {
	f.check(t, a)
	out := make([]GuardShares, len(bs))
	bounds := make([]fixed.Bound, len(bs))
	n := a.Len()
	for j, b := range bs {
		f.check(t, b)
		if b.Len() != n {
			t.Fatal("condensed product shape")
		}
		out[j] = f.he.empty(1)
		v := fixed.Multiply(a.bound, b.bound)
		lo, hi := v.Range()
		count := scaleRat(int64(n))
		bounds[j] = scaleBound(t, new(big.Rat).Mul(lo, count), new(big.Rat).Mul(hi, count), new(big.Rat).Mul(v.Error(), count), v.Fraction())
		if bounds[j].RepresentedMagnitude().Cmp(new(big.Rat).SetInt(scalePow(f.Plan.Magnitude))) >= 0 {
			t.Fatal("condensed product magnitude preflight")
		}
		for o := range out[j] {
			for i := 0; i < n; i++ {
				out[j][o][0].Add(out[j][o][0], new(big.Int).Mul(a.shares[o][i], b.shares[o][i]))
			}
		}
	}
	slots := f.he.Profile.Params[0].N()
	for o := 0; o < f.Plan.Owners; o++ {
		uploads := []GuardUpload{}
		for start := 0; start < n; start += slots {
			uploads = append(uploads, f.upload(t, a, o, start, min(n, start+slots)))
		}
		for peer := 0; peer < f.Plan.Owners; peer++ {
			if peer == o {
				continue
			}
			factors := make([][][]*big.Int, len(bs))
			for j, b := range bs {
				factors[j] = make([][]*big.Int, len(uploads))
				for tile := range uploads {
					start := tile * slots
					factors[j][tile] = b.shares[peer][start:min(n, start+slots)]
				}
			}
			for j, v := range f.he.totalReplies(t, uploads, factors, peer) {
				for h := range out[j] {
					out[j][h][0].Add(out[j][h][0], v[h][0])
				}
			}
		}
	}
	result := make([]ScaleValue, len(bs))
	for j := range result {
		for o := range out[j] {
			out[j][o][0].Mod(out[j][o][0], f.he.P)
		}
		result[j] = f.cut(t, out[j], bounds[j])
	}
	f.he.Cost.Rounds += 2
	return result
}

// M3/M4 and A2 share one upload across all clear column factors in a tile.
// Condensed outputs are protected sums; row outputs retain the existing S1 cut.
func (f *ScaleFixture) OwnerProducts(t *testing.T, a ScaleValue, columns [][]*big.Rat, owners []int, lo, hi *big.Rat, condensed bool) []ScaleValue {
	f.check(t, a)
	if len(columns) != len(owners) || len(columns) == 0 {
		t.Fatal("owner product batch shape")
	}
	n := a.Len()
	size := n
	if condensed {
		size = 1
	}
	out := make([]GuardShares, len(columns))
	bound := fixed.Multiply(a.bound, scaleBound(t, lo, hi, fixed.ULP(f.Plan.Fraction), f.Plan.Fraction))
	if condensed {
		l, h := bound.Range()
		m := scaleRat(int64(n))
		bound = scaleBound(t, new(big.Rat).Mul(l, m), new(big.Rat).Mul(h, m), new(big.Rat).Mul(bound.Error(), m), bound.Fraction())
	}
	if bound.RepresentedMagnitude().Cmp(new(big.Rat).SetInt(scalePow(f.Plan.Magnitude))) >= 0 {
		t.Fatal("owner batch magnitude preflight")
	}
	for j, v := range columns {
		if len(v) != n || owners[j] < 0 || owners[j] >= f.Plan.Owners {
			t.Fatal("owner product batch input")
		}
		out[j] = f.he.empty(size)
	}
	if condensed {
		values := make([][]*big.Int, len(columns))
		var rounded []map[*big.Rat]*big.Int
		if n >= scaleLocalPoolThreshold {
			rounded = make([]map[*big.Rat]*big.Int, f.Plan.Owners)
			for owner := range rounded {
				rounded[owner] = make(map[*big.Rat]*big.Int)
			}
		}
		roundColumn := func(j int, local bool) []*big.Int {
			v := make([]*big.Int, n)
			for i, x := range columns[j] {
				if x == nil || x.Cmp(lo) < 0 || x.Cmp(hi) > 0 {
					t.Fatal("owner input outside declared box")
				}
				var value *big.Int
				if rounded != nil {
					value = rounded[owners[j]][x]
				}
				if value == nil {
					value = scaleRound(x, f.Plan.Fraction)
					if rounded != nil && len(rounded[owners[j]]) < scaleLocalPoolEntries {
						rounded[owners[j]][x] = value
					}
				}
				v[i] = value
				if local {
					out[j][owners[j]][0].Add(out[j][owners[j]][0], new(big.Int).Mul(a.shares[owners[j]][i], value))
				}
			}
			return v
		}
		// Validate every factor and accumulate owner-local terms before upload.
		// Bounded batches retain only the current peer's columns; exact local
		// conversion may be repeated, but no protected product is repeated.
		for j := range columns {
			v := roundColumn(j, true)
			if f.factorColumns == 0 {
				values[j] = v
			}
		}
		slots := f.he.Profile.Params[0].N()
		for o := 0; o < f.Plan.Owners; o++ {
			destinations := []int{}
			seen := map[int]bool{}
			for _, owner := range owners {
				if owner != o && !seen[owner] {
					destinations = append(destinations, owner)
					seen[owner] = true
				}
			}
			if len(destinations) == 0 {
				continue
			}
			uploads := []GuardUpload{}
			for start := 0; start < n; start += slots {
				uploads = append(uploads, f.upload(t, a, o, start, min(n, start+slots), destinations...))
			}
			for _, peer := range destinations {
				indices := []int{}
				for j, owner := range owners {
					if owner == peer {
						indices = append(indices, j)
					}
				}
				batch := len(indices)
				if f.factorColumns > 0 {
					batch = min(batch, f.factorColumns)
				}
				for first := 0; first < len(indices); first += batch {
					selected := indices[first:min(len(indices), first+batch)]
					factors := make([][][]*big.Int, len(selected))
					for index, j := range selected {
						v := values[j]
						if v == nil {
							v = roundColumn(j, false)
						}
						tiles := make([][]*big.Int, len(uploads))
						for tile := range uploads {
							start := tile * slots
							tiles[tile] = v[start:min(n, start+slots)]
						}
						factors[index] = tiles
					}
					for index, v := range f.he.totalReplies(t, uploads, factors, peer) {
						j := selected[index]
						for h := range out[j] {
							out[j][h][0].Add(out[j][h][0], v[h][0])
						}
					}
				}
			}
		}
		result := make([]ScaleValue, len(columns))
		for j := range result {
			for o := range out[j] {
				out[j][o][0].Mod(out[j][o][0], f.he.P)
			}
			result[j] = f.cut(t, out[j], bound)
		}
		f.he.Cost.Rounds += 2
		return result
	}
	slots := f.he.Profile.Params[0].N()
	for start := 0; start < n; start += slots {
		end := min(n, start+slots)
		values := make([][]*big.Int, len(columns))
		for j, col := range columns {
			values[j] = make([]*big.Int, end-start)
			for i := start; i < end; i++ {
				x := col[i]
				if x == nil || x.Cmp(lo) < 0 || x.Cmp(hi) > 0 {
					t.Fatal("owner input outside declared box")
				}
				v := scaleRound(x, f.Plan.Fraction)
				values[j][i-start] = v
				at := i
				if condensed {
					at = 0
				}
				out[j][owners[j]][at].Add(out[j][owners[j]][at], new(big.Int).Mul(a.shares[owners[j]][i], v))
			}
		}
		for o := 0; o < f.Plan.Owners; o++ {
			needed := false
			for _, owner := range owners {
				needed = needed || owner != o
			}
			if !needed {
				continue
			}
			u := f.upload(t, a, o, start, end)
			for j, owner := range owners {
				if owner == o {
					continue
				}
				v := f.he.reply(t, []GuardUpload{u}, [][]*big.Int{values[j]}, owner, condensed)
				for h := range out[j] {
					if condensed {
						out[j][h][0].Add(out[j][h][0], v[h][0])
					} else {
						for i := start; i < end; i++ {
							out[j][h][i].Add(out[j][h][i], v[h][i-start])
						}
					}
				}
			}
		}
	}
	result := make([]ScaleValue, len(columns))
	for j := range result {
		for o := range out[j] {
			for i := range out[j][o] {
				out[j][o][i].Mod(out[j][o][i], f.he.P)
			}
		}
		result[j] = f.cut(t, out[j], bound)
	}
	f.he.Cost.Rounds += 2
	return result
}

// ProtectedTotal supplies only additive shares of a complete sum to the
// existing guard comparison backend. It does not open or serialize the sum.
// The guard must account for the returned error before authorizing its bit.
func (f *ScaleFixture) ProtectedTotal(t *testing.T, a ScaleValue) (GuardShares, *big.Int, *big.Rat) {
	f.check(t, a)
	s := f.he.empty(1)
	for o, row := range a.shares {
		for _, v := range row {
			s[o][0].Add(s[o][0], v)
		}
		s[o][0].Mod(s[o][0], f.he.P)
	}
	return s, new(big.Int).Set(f.he.P), new(big.Rat).Mul(a.bound.Error(), scaleRat(int64(a.Len())))
}

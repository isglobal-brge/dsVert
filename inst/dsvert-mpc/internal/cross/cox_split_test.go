//go:build dsvert_p5_test

package cross

import (
	"crypto/rand"
	"math"
	"math/big"
	"math/bits"
	"testing"
)

// O2: independently shuffled, distinct shared endpoint keys; only order
// comparisons are opened. O3: primary-key equality stays a shared bit.
// This object is session-local and is never part of a continuation record.
type coxSplit struct {
	permutations   [][]int
	order, inverse []int
	same           ScaleValue
	n              int
}

func coxTrim(t *testing.T, f *ScaleFixture, v ScaleValue, n int) ScaleValue {
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	return f.Gather(t, v, idx)
}
func coxInverse(p []int) []int {
	v := make([]int, len(p))
	for i, j := range p {
		v[j] = i
	}
	return v
}
func coxPermute(t *testing.T, r *coxRouter, v ScaleValue, p []int, owner int) ScaleValue {
	return coxTrim(t, r.f, r.permutation(t, v, append(append([]int(nil), p...), -1), owner), len(p))
}
func coxNewSplit(t *testing.T, r *coxRouter, d coxData) *coxSplit {
	model := r.f
	n := len(d.X)
	N := 2 * n
	ib := bits.Len(uint(N))
	// Sort keys are unsigned words, as in the guard's word circuits. They
	// carry no fixed-point fraction. Routing uses the same additive switch
	// operation modulo the word width; model values retain their own field.
	f := &ScaleFixture{he: &GuardFixture{Owners: d.Owners, P: new(big.Int).Lsh(big.NewInt(1), uint(64+ib))}, Plan: ScalePlan{Owners: d.Owners}}
	keyRouter := &coxRouter{f: f}
	s := f.he.empty(N)
	for i := 0; i < N; i++ {
		row := i % n
		time, owner := d.Time[row], d.TimeOwner
		if i >= n {
			time, owner = d.Entry[row], d.EntryOwner
		}
		if time == 0 {
			time = 0
		} // canonicalise signed zero, as R's time equality does
		key := math.Float64bits(time)
		if key>>63 != 0 {
			key = ^key
		} else {
			key ^= 1 << 63
		}
		v := new(big.Int).Lsh(new(big.Int).SetUint64(key), uint(ib))
		v.Add(v, big.NewInt(int64(i)))
		s[owner][i].Set(v)
	}
	keys := f.value(s, scaleBound(t, scaleRat(0), new(big.Rat).SetInt(new(big.Int).Lsh(big.NewInt(1), uint(64+ib))), scaleRat(0), f.Plan.Fraction))
	// Joint interval admission opens one all-valid bit, never row outcomes.
	stopIndex, entryIndex := make([]int, n), make([]int, n)
	for i := range stopIndex {
		stopIndex[i] = i
		entryIndex[i] = i + n
	}
	valid := coxPredicate(t, keyRouter, f.Gather(t, keys, entryIndex), f.Gather(t, keys, stopIndex), 0, "less", 0)
	validSum := coxSum(t, f, coxArithmeticBit(t, keyRouter, valid))
	if !coxOpenBit(t, keyRouter, coxPredicate(t, keyRouter, validSum, validSum, 0, "constant", n)) {
		t.Fatal("Cox entry must precede stop")
	}
	plan := &coxSplit{n: n}
	for o := 0; o < d.Owners; o++ {
		p := make([]int, N)
		for i := range p {
			p[i] = i
		}
		for i := N - 1; i > 0; i-- {
			v, e := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
			fixtureRequire(t, e)
			j := int(v.Int64())
			p[i], p[j] = p[j], p[i]
		}
		plan.permutations = append(plan.permutations, p)
		keys = coxPermute(t, keyRouter, keys, p, o)
	}
	// Breadth-first quicksort batches all comparisons at one partition depth.
	// It uses O(n log n) expected comparisons after the specified random shuffle.
	plan.order = make([]int, N)
	for i := range plan.order {
		plan.order[i] = i
	}
	groups := [][2]int{{0, N}}
	for len(groups) > 0 {
		a, b := []int{}, []int{}
		for _, g := range groups {
			for j := g[0] + 1; j < g[1]; j++ {
				a = append(a, plan.order[j])
				b = append(b, plan.order[g[0]])
			}
		}
		if len(a) == 0 {
			break
		}
		shares := coxPredicate(t, keyRouter, f.Gather(t, keys, a), f.Gather(t, keys, b), 0, "less", 0)
		// These are exactly O2's permitted comparison outcomes, not time keys.
		result := make([]byte, len(a))
		for o := range shares {
			for i, v := range shares[o] {
				result[i] ^= v
			}
		}
		keyRouter.comparisons += uint64(len(result))
		f.he.Cost.Bytes += uint64(len(result) * d.Owners)
		f.he.Cost.Rounds++
		next := [][2]int{}
		at := 0
		for _, g := range groups {
			pivot := plan.order[g[0]]
			lo, hi := []int{}, []int{}
			for j := g[0] + 1; j < g[1]; j++ {
				if result[at] != 0 {
					lo = append(lo, plan.order[j])
				} else {
					hi = append(hi, plan.order[j])
				}
				at++
			}
			copy(plan.order[g[0]:], lo)
			mid := g[0] + len(lo)
			plan.order[mid] = pivot
			copy(plan.order[mid+1:], hi)
			if len(lo) > 1 {
				next = append(next, [2]int{g[0], mid})
			}
			if len(hi) > 1 {
				next = append(next, [2]int{mid + 1, g[1]})
			}
		}
		groups = next
	}
	plan.inverse = coxInverse(plan.order)
	keys = f.Gather(t, keys, plan.order)
	left, right := make([]int, N-1), make([]int, N-1)
	for i := range left {
		left[i] = i
		right[i] = i + 1
	}
	equal := coxPredicate(t, keyRouter, f.Gather(t, keys, left), f.Gather(t, keys, right), ib, "equal", 0)
	for o := range equal {
		equal[o] = append([]byte{0}, equal[o]...)
	}
	plan.same = coxArithmeticBit(t, r, equal)
	model.he.Cost = scaleCostAdd(model.he.Cost, f.he.Cost)
	r.routes += keyRouter.routes
	r.ots += keyRouter.ots
	r.comparisons += keyRouter.comparisons
	r.decisions += keyRouter.decisions
	return plan
}
func (s *coxSplit) forward(t *testing.T, r *coxRouter, v ScaleValue) ScaleValue {
	for o, p := range s.permutations {
		v = coxPermute(t, r, v, p, o)
	}
	return r.f.Gather(t, v, s.order)
}
func (s *coxSplit) backward(t *testing.T, r *coxRouter, v ScaleValue) ScaleValue {
	v = r.f.Gather(t, v, s.inverse)
	for o := len(s.permutations) - 1; o >= 0; o-- {
		v = coxPermute(t, r, v, coxInverse(s.permutations[o]), o)
	}
	return v
}
func coxJoin(t *testing.T, f *ScaleFixture, a, b ScaleValue) ScaleValue {
	s := f.he.empty(a.Len() + b.Len())
	for o := range s {
		for i := range a.shares[o] {
			s[o][i].Set(a.shares[o][i])
		}
		for i := range b.shares[o] {
			s[o][i+a.Len()].Set(b.shares[o][i])
		}
	}
	al, ah := a.bound.Range()
	bl, bh := b.bound.Range()
	lo := al
	if bl.Cmp(lo) < 0 {
		lo = bl
	}
	hi := ah
	if bh.Cmp(hi) > 0 {
		hi = bh
	}
	return f.value(s, scaleBound(t, lo, hi, srmax(a.bound.Error(), b.bound.Error()), f.Plan.Fraction))
}
func coxShift(t *testing.T, f *ScaleFixture, a ScaleValue, step int) ScaleValue {
	s := f.he.empty(a.Len())
	for o := range s {
		for i := range s[o] {
			j := i - step
			if j >= 0 && j < a.Len() {
				s[o][i].Set(a.shares[o][j])
			}
		}
	}
	lo, hi := a.bound.Range()
	if lo.Sign() > 0 {
		lo = scaleRat(0)
	}
	if hi.Sign() < 0 {
		hi = scaleRat(0)
	}
	return f.value(s, scaleBound(t, lo, hi, a.bound.Error(), f.Plan.Fraction))
}

// Parallel segmented scan copies a block's first (or last) value. Its
// boundaries are arithmetic shares; neither block starts nor sizes open.
func coxBlockCopy(t *testing.T, f *ScaleFixture, v, same ScaleValue, reverse bool) ScaleValue {
	if reverse {
		idx := make([]int, v.Len())
		for i := range idx {
			idx[i] = v.Len() - 1 - i
		}
		v = f.Gather(t, v, idx)
		same = f.Gather(t, coxShift(t, f, same, -1), idx)
	}
	one := f.Constant(t, scaleRat(1), v.Len())
	flag := f.Sub(t, one, same)
	out := f.Mul(t, flag, v)
	for step := 1; step < v.Len(); step *= 2 {
		carry := f.Sub(t, one, flag)
		out = f.Add(t, out, f.Mul(t, carry, coxShift(t, f, out, step)))
		flag = f.Add(t, flag, f.Mul(t, carry, coxShift(t, f, flag, step)))
		flag.bound = scaleBound(t, scaleRat(0), scaleRat(1), flag.bound.Error(), f.Plan.Fraction)
	}
	if reverse {
		idx := make([]int, v.Len())
		for i := range idx {
			idx[i] = v.Len() - 1 - i
		}
		out = f.Gather(t, out, idx)
	}
	return out
}
func (s *coxSplit) risk(t *testing.T, r *coxRouter, v ScaleValue) ScaleValue {
	f := r.f
	v = s.forward(t, r, coxJoin(t, f, v, f.Neg(t, v)))
	return coxBlockCopy(t, f, coxScan(t, f, v, true), s.same, false)
}
func (s *coxSplit) back(t *testing.T, r *coxRouter, g ScaleValue) ScaleValue {
	f := r.f
	v := coxBlockCopy(t, f, coxScan(t, f, g, false), s.same, true)
	v = s.backward(t, r, v)
	a, b := make([]int, s.n), make([]int, s.n)
	for i := range a {
		a[i] = i
		b[i] = i + s.n
	}
	return f.Sub(t, f.Gather(t, v, a), f.Gather(t, v, b))
}

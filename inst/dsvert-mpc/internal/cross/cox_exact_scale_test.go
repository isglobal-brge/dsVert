//go:build dsvert_p5_test

package cross

import (
	"math/big"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

// Part 4 P4. Newton identities on event slots and their person-form
// derivative. The public cap determines every polynomial and routing pass.
func coxExactEvaluate(t *testing.T, r *coxRouter, l coxLayout, cols [][]*big.Rat, w ScaleValue, status, beta []*big.Rat, final bool) coxEvaluation {
	f, d := r.f, l.d
	n, p, E := len(d.X), len(cols), len(l.slots)
	cap := d.Cap
	powers, sums := make([]ScaleValue, cap+1), make([]ScaleValue, cap+1)
	powers[1] = w
	for m := 1; m <= cap; m++ {
		if m > 1 {
			powers[m] = f.Mul(t, powers[m-1], w)
		}
		sums[m] = l.risk(t, r, powers[m])
	}
	e := make([]ScaleValue, cap+1)
	e[0] = f.Constant(t, scaleRat(1), E)
	_, wh := w.bound.Range()
	high := scaleRat(1)
	for k := 1; k <= cap; k++ {
		e[k] = f.Constant(t, scaleRat(0), E)
		for m := 1; m <= k; m++ {
			v := f.Mul(t, e[k-m], sums[m])
			if m%2 == 0 {
				v = f.Neg(t, v)
			}
			e[k] = f.Add(t, e[k], v)
		}
		e[k] = f.Scale(t, e[k], big.NewRat(1, int64(k)))
		high.Mul(high, wh)
		upper := srmul(new(big.Rat).SetInt(new(big.Int).Binomial(int64(n), int64(k))), high)
		e[k].bound = scaleBound(t, scaleRat(0), upper, e[k].bound.Error(), f.Plan.Fraction)
	}
	masks := make([][]*big.Rat, cap+1)
	inverseComb, pad := make([]*big.Rat, E), make([]*big.Rat, E)
	for k := 1; k <= cap; k++ {
		masks[k] = make([]*big.Rat, E)
		for j, s := range l.slots {
			masks[k][j] = scaleRat(0)
			if s.active && s.count == k {
				masks[k][j] = scaleRat(1)
			}
		}
	}
	den := f.Constant(t, scaleRat(0), E)
	for k := 1; k <= cap; k++ {
		den = f.Add(t, den, coxMask(t, r, e[k], masks[k], d.TimeOwner))
	}
	for j, s := range l.slots {
		inverseComb[j] = scaleRat(1)
		pad[j] = scaleRat(1)
		if s.active {
			if s.count > cap || s.count > s.size {
				t.Fatal("exact tie exceeds public cap: engine required")
			}
			inverseComb[j] = new(big.Rat).SetFrac(big.NewInt(1), new(big.Int).Binomial(int64(s.size), int64(s.count)))
			pad[j] = scaleRat(0)
		}
	}
	den = coxMask(t, r, den, inverseComb, d.TimeOwner)
	den = f.Add(t, den, f.local(t, pad, d.TimeOwner, scaleRat(0), scaleRat(1)))
	wl, wh := w.bound.Range()
	lo, hi := scaleRat(1), scaleRat(1)
	for k := 0; k < cap; k++ {
		lo.Mul(lo, wl)
		hi.Mul(hi, wh)
	}
	den.bound = scaleBound(t, lo, hi, den.bound.Error(), f.Plan.Fraction)
	rec := coxReciprocal(t, f, den, lo, hi)
	rec = coxMask(t, r, rec, inverseComb, d.TimeOwner)
	msum := f.Constant(t, scaleRat(0), n)
	for m := 1; m <= cap; m++ {
		g := f.Constant(t, scaleRat(0), E)
		for k := m; k <= cap; k++ {
			g = f.Add(t, g, coxMask(t, r, e[k-m], masks[k], d.TimeOwner))
		}
		g = f.Mul(t, g, rec)
		v := f.Mul(t, powers[m], l.back(t, r, g))
		if m%2 == 0 {
			v = f.Neg(t, v)
		}
		msum = f.Add(t, msum, v)
	}
	residual := f.Sub(t, f.local(t, status, d.StatusOwner, scaleRat(0), scaleRat(1)), msum)
	result := coxEvaluation{Score: make([]ScaleTotal, p)}
	if final && r.skipScore {
		result.Score = r.center
	} else {
		for j := 0; j < p; j++ {
			result.Score[j] = f.TotalTimesOwner(t, residual, cols[j], d.ColumnOwners[j], scaleRat(-1), scaleRat(1))
		}
	}
	if !final {
		return result
	}
	// One final information evaluation by score differences. Its analytic
	// third-derivative envelope is charged, never a discrepancy with coxph.
	h := fixed.ULP(56)
	L := scaleRat(int64(8 * d.Events * cap * cap * cap * p * p))
	result.Information = make([][]ScaleTotal, p)
	for j := range result.Information {
		result.Information[j] = make([]ScaleTotal, p)
	}
	first, last := r.first, r.last
	if last == 0 {
		last = p
	}
	for k := first; k < last; k++ {
		b := make([]*big.Rat, p)
		for j := range b {
			b[j] = new(big.Rat).Set(beta[j])
		}
		b[k].Add(b[k], h)
		probe := coxEvaluate(t, r, d, b, false)
		for j := 0; j < p; j++ {
			result.Information[j][k] = ScaleTotal{srdiv(srsub(result.Score[j].Value, probe.Score[j].Value), h), sradd(srdiv(sradd(result.Score[j].Error, probe.Score[j].Error), h), srmul(L, h))}
		}
	}
	if first == 0 && last == p {
		for j := 0; j < p; j++ {
			for k := 0; k < j; k++ {
				a, b := result.Information[j][k], result.Information[k][j]
				v := ScaleTotal{srdiv(sradd(a.Value, b.Value), scaleRat(2)), srdiv(sradd(a.Error, b.Error), scaleRat(2))}
				result.Information[j][k] = v
				result.Information[k][j] = v
			}
		}
	}
	if r.skipLog {
		return result
	}
	ld := coxLog(t, f, den)
	logs, le := coxLocalLogs(t, f, inverseComb, n*cap)
	local := f.local(t, logs, d.TimeOwner, scaleRat(-int64(2*n*cap)), scaleRat(0))
	local.bound = scaleBound(t, scaleRat(-int64(2*n*cap)), scaleRat(0), sradd(local.bound.Error(), le), f.Plan.Fraction)
	ld = f.Sub(t, ld, local)
	ll := f.Total(t, coxMask(t, r, ld, l.active, d.TimeOwner))
	ll.Value.Neg(ll.Value)
	for j := 0; j < p; j++ {
		v := f.TotalTimesOwner(t, f.local(t, status, d.StatusOwner, scaleRat(0), scaleRat(1)), cols[j], d.ColumnOwners[j], scaleRat(-1), scaleRat(1))
		ll.Value.Add(ll.Value, srmul(beta[j], v.Value))
		ll.Error.Add(ll.Error, srmul(srabs(beta[j]), v.Error))
	}
	result.Loglik = ll
	return result
}

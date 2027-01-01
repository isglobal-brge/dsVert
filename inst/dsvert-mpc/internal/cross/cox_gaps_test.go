//go:build dsvert_p5_test

package cross

import (
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math/big"
	"math/bits"
	"sort"
	"testing"
)

type coxGapPlan struct {
	layout  coxLayout
	split   *coxSplit
	status  ScaleValue
	masks   []ScaleValue
	strata  []coxStratumPlan
	capPass bool
}
type coxStratumPlan struct{ member, status, count, zero, inverse, logsize ScaleValue }

func coxGap(d coxData) bool {
	return len(d.Entry) > 0 && d.EntryOwner != d.TimeOwner || len(d.Strata) > 0 && d.StrataOwner != d.TimeOwner || d.StatusOwner != d.TimeOwner && d.Ties != "breslow"
}
func coxOneMinus(t *testing.T, f *ScaleFixture, v ScaleValue) ScaleValue {
	return f.Sub(t, f.Constant(t, scaleRat(1), v.Len()), v)
}
func coxZero(t *testing.T, r *coxRouter, v ScaleValue) ScaleValue {
	return coxCountMasks(t, r, v, 0)[0]
}

// Private power-of-two normalization of integer risk-set sizes. Only shared
// comparisons are used; log(size) never opens. The normalized denominator
// lies in [exp(-band),2 exp(band)], so the existing atanh certificate applies.
func coxRiskScale(t *testing.T, r *coxRouter, size, zero ScaleValue, n int) (ScaleValue, ScaleValue) {
	f := r.f
	size = f.Add(t, f.Mul(t, size, coxOneMinus(t, f, zero)), zero)
	if size.bound.Error().Cmp(big.NewRat(1, 4)) >= 0 {
		t.Fatal("integer risk size enclosure")
	}
	rounded := f.Add(t, size, f.Constant(t, big.NewRat(1, 2), size.Len()))
	width := bits.Len(uint(n))
	ln2, logError := coxLocalLog(scaleRat(2), f.Plan.Fraction+16)
	inverseShares, logShares := f.he.empty(size.Len()), f.he.empty(size.Len())
	inverseError, logRoundError := scaleRat(0), scaleRat(0)
	for start := 0; start < size.Len(); start += 1024 {
		end := min(start+1024, size.Len())
		index := make([]int, end-start)
		for i := range index {
			index[i] = start + i
		}
		// Unscaled bit shares represent b*2^-f. Public integer factors then
		// produce the rounded fixed-point coefficients exactly, through Q's
		// existing integer Scale path, with no fractional truncation.
		buckets := coxRiskBucketValues(t, r, f.Gather(t, rounded, index), width, false)
		inverse, logs := f.Constant(t, scaleRat(0), len(index)), f.Constant(t, scaleRat(0), len(index))
		ie, le := scaleRat(0), scaleRat(0)
		for k, bucket := range buckets {
			a := new(big.Rat).SetFrac(big.NewInt(1), new(big.Int).Lsh(big.NewInt(1), uint(k)))
			b := srmul(scaleRat(int64(k)), ln2)
			ai, bi := scaleRound(a, f.Plan.Fraction), scaleRound(b, f.Plan.Fraction)
			inverse = f.Add(t, inverse, f.Scale(t, bucket, new(big.Rat).SetInt(ai)))
			logs = f.Add(t, logs, f.Scale(t, bucket, new(big.Rat).SetInt(bi)))
			ie.Add(ie, srabs(srsub(new(big.Rat).SetFrac(ai, scalePow(f.Plan.Fraction)), a)))
			le.Add(le, srabs(srsub(new(big.Rat).SetFrac(bi, scalePow(f.Plan.Fraction)), b)))
		}
		inverseError = srmax(inverseError, ie)
		logRoundError = srmax(logRoundError, le)
		for o := range inverseShares {
			for i := range index {
				inverseShares[o][start+i].Set(inverse.shares[o][i])
				logShares[o][start+i].Set(logs.shares[o][i])
			}
		}
	}
	inv := f.value(inverseShares, scaleBound(t, big.NewRat(1, int64(n)), scaleRat(1), inverseError, f.Plan.Fraction))
	logsize := f.value(logShares, scaleBound(t, scaleRat(0), scaleRat(int64(n)), sradd(logRoundError, srmul(scaleRat(int64(width)), logError)), f.Plan.Fraction))
	return inv, logsize
}
func coxNewGapPlan(t *testing.T, r *coxRouter, d coxData) *coxGapPlan {
	f := r.f
	n := len(d.X)
	plan := &coxGapPlan{capPass: true}
	status := make([]*big.Rat, n)
	for i := range status {
		status[i] = scaleRat(int64(d.Status[i]))
	}
	plan.status = f.local(t, status, d.StatusOwner, scaleRat(0), scaleRat(1))
	if len(d.Entry) > 0 && d.EntryOwner != d.TimeOwner {
		plan.split = coxNewSplit(t, r, d)
		count := plan.split.forward(t, r, coxJoin(t, f, plan.status, f.Constant(t, scaleRat(0), n)))
		zero := coxOneMinus(t, f, count)
		inverse, logsize := coxRiskScale(t, r, plan.split.risk(t, r, f.Constant(t, scaleRat(1), n)), zero, n)
		plan.strata = []coxStratumPlan{{status: plan.status, count: count, zero: zero, inverse: inverse, logsize: logsize}}
		return plan
	}
	// Time owner creates all time blocks without consulting status or strata.
	local := d
	local.Strata = nil
	local.Ties = "breslow"
	local.StatusOwner = (d.TimeOwner + 1) % d.Owners
	plan.layout = coxMakeLayout(local)
	if len(d.Strata) > 0 && d.StrataOwner != d.TimeOwner {
		levels := map[int]bool{}
		for _, v := range d.Strata {
			levels[v] = true
		}
		labels := []int{}
		for v := range levels {
			labels = append(labels, v)
		}
		sort.Ints(labels)
		for _, level := range labels {
			mask := make([]*big.Rat, n)
			for i, v := range d.Strata {
				mask[i] = scaleRat(0)
				if v == level {
					mask[i] = scaleRat(1)
				}
			}
			member := f.local(t, mask, d.StrataOwner, scaleRat(0), scaleRat(1))
			ds := coxMask(t, r, plan.status, mask, d.StrataOwner)
			counts := plan.layout.block(t, r, ds)
			zero := coxZero(t, r, counts)
			inv, logs := coxRiskScale(t, r, plan.layout.risk(t, r, member), zero, n)
			plan.strata = append(plan.strata, coxStratumPlan{member: member, status: ds, count: counts, zero: zero, inverse: inv, logsize: logs})
		}
		return plan
	}
	counts := plan.layout.block(t, r, plan.status)
	plan.masks = coxCountMasks(t, r, counts, d.Cap)
	valid := f.Constant(t, scaleRat(0), counts.Len())
	for _, m := range plan.masks {
		valid = f.Add(t, valid, m)
	}
	sum := f.Add(t, coxSum(t, f, valid), f.Constant(t, big.NewRat(1, 2), 1))
	plan.capPass = coxOpenBit(t, r, coxPredicate(t, r, sum, sum, int(f.Plan.Fraction), "constant", counts.Len()))
	return plan
}

type coxGapTerm struct {
	rec, counts ScaleValue
	risk        func(ScaleValue) ScaleValue
}
type coxGapValues struct {
	residual, denominator, w, m ScaleValue
	cols                        [][]*big.Rat
	terms                       []coxGapTerm
}

func coxGapCore(t *testing.T, r *coxRouter, d coxData, beta []*big.Rat, likelihood bool) coxGapValues {
	f := r.f
	n := len(d.X)
	if r.gap == nil {
		r.gap = coxNewGapPlan(t, r, d)
	}
	plan := r.gap
	if !plan.capPass {
		t.Fatal("above-cap ties require retained engine")
	}
	sd := scaleData{X: d.X, Y: make([]float64, n), ColumnOwners: d.ColumnOwners, Owners: d.Owners, ExactBeta: beta, Box: 1}
	cols := scaleColumns(t, sd)
	band := scaleRat(0)
	for _, b := range beta {
		band.Add(band, srabs(b))
	}
	if band.Cmp(big.NewRat(1, 2)) >= 0 {
		t.Fatal("Cox predictor band")
	}
	w := scaleExpRange(t, f, f.exp(t, scaleEta(sd, cols, beta, scaleRat(1)), 1, scaleLocalBoxes(sd, beta, scaleRat(1))), band)
	m := f.Constant(t, scaleRat(0), n)
	ld := f.Constant(t, scaleRat(0), 1)
	terms := []coxGapTerm{}
	if len(plan.strata) > 0 {
		for _, s := range plan.strata {
			ww := w
			var risk ScaleValue
			if plan.split != nil {
				risk = plan.split.risk(t, r, ww)
			} else {
				ww = f.Mul(t, w, s.member)
				risk = plan.layout.risk(t, r, ww)
			}
			active := coxOneMinus(t, f, s.zero)
			den := f.Add(t, f.Mul(t, risk, active), s.zero)
			den = f.Mul(t, den, s.inverse)
			lo, hi := w.bound.Range()
			hi.Mul(hi, scaleRat(2))
			den.bound = scaleBound(t, lo, hi, den.bound.Error(), f.Plan.Fraction)
			rec := f.Mul(t, coxReciprocal(t, f, den, lo, hi), s.inverse)
			rec = f.Mul(t, rec, active)
			g := f.Mul(t, rec, s.count)
			terms = append(terms, coxGapTerm{rec: rec, counts: s.count, risk: func(v ScaleValue) ScaleValue {
				if plan.split != nil {
					return plan.split.risk(t, r, v)
				}
				return plan.layout.risk(t, r, f.Mul(t, v, s.member))
			}})
			var back ScaleValue
			if plan.split != nil {
				back = plan.split.back(t, r, g)
			} else {
				back = plan.layout.back(t, r, g)
			}
			m = f.Add(t, m, f.Mul(t, ww, back))
			if likelihood {
				logs := f.Add(t, coxLog(t, f, den), s.logsize)
				ld = f.Add(t, ld, f.ProductSums(t, s.count, []ScaleValue{logs})[0])
			}
		}
	} else if d.Ties == "efron" {
		l := plan.layout
		E := len(l.slots)
		risk := l.risk(t, r, w)
		dw := f.Mul(t, w, plan.status)
		event := l.block(t, r, dw)
		for level := 0; level < d.Cap; level++ {
			active, frac := f.Constant(t, scaleRat(0), E), f.Constant(t, scaleRat(0), E)
			for k := level + 1; k <= d.Cap; k++ {
				active = f.Add(t, active, plan.masks[k])
				frac = f.Add(t, frac, f.Scale(t, plan.masks[k], big.NewRat(int64(level), int64(k))))
			}
			inv := make([]*big.Rat, E)
			for j, s := range l.slots {
				inv[j] = big.NewRat(1, int64(max(1, s.size-level)))
			}
			den := coxMask(t, r, f.Sub(t, risk, f.Mul(t, frac, event)), inv, d.TimeOwner)
			den = f.Add(t, f.Mul(t, den, active), coxOneMinus(t, f, active))
			lo, hi := w.bound.Range()
			den.bound = scaleBound(t, lo, hi, den.bound.Error(), f.Plan.Fraction)
			rec := coxMask(t, r, coxReciprocal(t, f, den, lo, hi), inv, d.TimeOwner)
			rec = f.Mul(t, rec, active)
			terms = append(terms, coxGapTerm{rec: rec, counts: active, risk: func(v ScaleValue) ScaleValue {
				return f.Sub(t, l.risk(t, r, v), f.Mul(t, frac, l.block(t, r, f.Mul(t, v, plan.status))))
			}})
			m = f.Add(t, m, f.Sub(t, f.Mul(t, w, l.back(t, r, rec)), f.Mul(t, dw, l.correction(t, r, f.Mul(t, rec, frac)))))
			if likelihood {
				logs, err := coxLocalLogs(t, f, inv, n)
				local := f.local(t, logs, d.TimeOwner, scaleRat(-int64(2*n)), scaleRat(0))
				local.bound = scaleBound(t, scaleRat(-int64(2*n)), scaleRat(0), sradd(local.bound.Error(), err), f.Plan.Fraction)
				ld = f.Add(t, ld, f.ProductSums(t, active, []ScaleValue{f.Sub(t, coxLog(t, f, den), local)})[0])
			}
		}
	} else {
		l := plan.layout
		E := len(l.slots)
		cap := d.Cap
		powers, sums, es := make([]ScaleValue, cap+1), make([]ScaleValue, cap+1), make([]ScaleValue, cap+1)
		powers[1] = w
		es[0] = f.Constant(t, scaleRat(1), E)
		_, wh := w.bound.Range()
		upper := scaleRat(1)
		for k := 1; k <= cap; k++ {
			if k > 1 {
				powers[k] = f.Mul(t, powers[k-1], w)
			}
			sums[k] = l.risk(t, r, powers[k])
			es[k] = f.Constant(t, scaleRat(0), E)
			for j := 1; j <= k; j++ {
				v := f.Mul(t, es[k-j], sums[j])
				if j%2 == 0 {
					v = f.Neg(t, v)
				}
				es[k] = f.Add(t, es[k], v)
			}
			es[k] = f.Scale(t, es[k], big.NewRat(1, int64(k)))
			upper.Mul(upper, wh)
			es[k].bound = scaleBound(t, scaleRat(0), srmul(new(big.Rat).SetInt(new(big.Int).Binomial(int64(n), int64(k))), upper), es[k].bound.Error(), f.Plan.Fraction)
		}
		norm := make([]ScaleValue, cap+1)
		den := plan.masks[0]
		logs := f.Constant(t, scaleRat(0), E)
		for k := 1; k <= cap; k++ {
			inv := make([]*big.Rat, E)
			for j, s := range l.slots {
				inv[j] = scaleRat(1)
				if s.size >= k {
					inv[j] = new(big.Rat).SetFrac(big.NewInt(1), new(big.Int).Binomial(int64(s.size), int64(k)))
				}
			}
			norm[k] = coxMask(t, r, plan.masks[k], inv, d.TimeOwner)
			den = f.Add(t, den, f.Mul(t, es[k], norm[k]))
			if likelihood {
				local, err := coxLocalLogs(t, f, inv, n*cap)
				v := f.local(t, local, d.TimeOwner, scaleRat(-int64(2*n*cap)), scaleRat(0))
				v.bound = scaleBound(t, scaleRat(-int64(2*n*cap)), scaleRat(0), sradd(v.bound.Error(), err), f.Plan.Fraction)
				logs = f.Sub(t, logs, f.Mul(t, plan.masks[k], v))
			}
		}
		wl, wh := w.bound.Range()
		lo, hi := scaleRat(1), scaleRat(1)
		for k := 0; k < cap; k++ {
			lo.Mul(lo, wl)
			hi.Mul(hi, wh)
		}
		den.bound = scaleBound(t, lo, hi, den.bound.Error(), f.Plan.Fraction)
		rec := coxReciprocal(t, f, den, lo, hi)
		for j := 1; j <= cap; j++ {
			g := f.Constant(t, scaleRat(0), E)
			for k := j; k <= cap; k++ {
				g = f.Add(t, g, f.Mul(t, es[k-j], norm[k]))
			}
			v := f.Mul(t, powers[j], l.back(t, r, f.Mul(t, g, rec)))
			if j%2 == 0 {
				v = f.Neg(t, v)
			}
			m = f.Add(t, m, v)
		}
		if likelihood {
			ld = f.ProductSums(t, coxOneMinus(t, f, plan.masks[0]), []ScaleValue{f.Add(t, coxLog(t, f, den), logs)})[0]
		}
	}
	m.bound = scaleBound(t, scaleRat(0), scaleRat(int64(d.Events)), m.bound.Error(), f.Plan.Fraction)
	return coxGapValues{f.Sub(t, plan.status, m), ld, w, m, cols, terms}
}

// Final information uses the person weights and event means once. Exact
// ties retain their certified score differences; all openings are counted.
func coxGapEvaluate(t *testing.T, r *coxRouter, d coxData, beta []*big.Rat, final bool) coxEvaluation {
	values := coxGapCore(t, r, d, beta, final && !r.skipLog)
	residual, ld, cols := values.residual, values.denominator, values.cols
	f := r.f
	p := len(cols)
	v := coxEvaluation{}
	if final && r.skipScore {
		v.Score = r.center
	} else {
		v.Score = coxScoreExit(t, f, residual, cols, d.ColumnOwners)
	}
	if !final {
		return v
	}
	first, last := r.first, r.last
	if last == 0 {
		last = p
	}
	if d.Ties != "exact" {
		wx := f.OwnerProducts(t, values.w, cols[:last], d.ColumnOwners[:last], scaleRat(-1), scaleRat(1), false)
		means := make([][]ScaleValue, len(values.terms))
		for i, term := range values.terms {
			means[i] = make([]ScaleValue, last)
			for j := 0; j < last; j++ {
				means[i][j] = f.Mul(t, term.risk(wx[j]), term.rec)
				means[i][j].bound = scaleBound(t, scaleRat(-1), scaleRat(1), means[i][j].bound.Error(), f.Plan.Fraction)
			}
		}
		mx := f.OwnerProducts(t, values.m, cols[first:last], d.ColumnOwners[first:last], scaleRat(-1), scaleRat(1), false)
		v.Information = make([][]ScaleTotal, p)
		for j := first; j < last; j++ {
			v.Information[j] = make([]ScaleTotal, p)
			left := f.OwnerProducts(t, mx[j-first], cols[:j+1], d.ColumnOwners[:j+1], scaleRat(-1), scaleRat(1), true)
			for i, term := range values.terms {
				right := f.ProductSums(t, f.Mul(t, means[i][j], term.counts), means[i][:j+1])
				for k := range left {
					left[k] = f.Sub(t, left[k], right[k])
				}
			}
			for k := range left {
				v.Information[j][k] = f.Total(t, left[k])
			}
		}
		if first == 0 && last == p {
			for j := 0; j < p; j++ {
				for k := j + 1; k < p; k++ {
					v.Information[j][k] = v.Information[k][j]
				}
			}
		}
		if !r.skipLog {
			v.Loglik = coxLikelihoodExit(t, f, ld, r.gap.status, cols, d.ColumnOwners, beta)
		}
		return v
	}
	h := fixed.ULP(56)
	cap := 1
	if d.Ties == "exact" {
		cap = d.Cap
	}
	L := scaleRat(int64(8 * d.Events * cap * cap * cap * p * p))
	v.Information = make([][]ScaleTotal, p)
	for j := range v.Information {
		v.Information[j] = make([]ScaleTotal, p)
	}
	for k := first; k < last; k++ {
		b := make([]*big.Rat, p)
		for j := range b {
			b[j] = new(big.Rat).Set(beta[j])
		}
		b[k].Add(b[k], h)
		probe := coxGapEvaluate(t, r, d, b, false)
		for j := 0; j < p; j++ {
			v.Information[j][k] = ScaleTotal{srdiv(srsub(v.Score[j].Value, probe.Score[j].Value), h), sradd(srdiv(sradd(v.Score[j].Error, probe.Score[j].Error), h), srmul(L, h))}
		}
	}
	if first == 0 && last == p {
		for j := 0; j < p; j++ {
			for k := 0; k < j; k++ {
				a, b := v.Information[j][k], v.Information[k][j]
				q := ScaleTotal{srdiv(sradd(a.Value, b.Value), scaleRat(2)), srdiv(sradd(a.Error, b.Error), scaleRat(2))}
				v.Information[j][k], v.Information[k][j] = q, q
			}
		}
	}
	if !r.skipLog {
		v.Loglik = coxLikelihoodExit(t, f, ld, r.gap.status, cols, d.ColumnOwners, beta)
	}
	return v
}

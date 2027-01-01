//go:build dsvert_p5_test

package cross

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"sort"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

type coxData struct {
	X                                                                    [][]float64
	Time, Entry                                                          []float64
	Status, Strata, ColumnOwners                                         []int
	Owners, TimeOwner, EntryOwner, StatusOwner, StrataOwner, Events, Cap int
	Ties                                                                 string
	Beta                                                                 []float64
}

func (d coxData) validate() error {
	n := len(d.X)
	p := len(d.ColumnOwners)
	if n < 1 || p < 1 || d.Owners < 2 || d.Owners > 3 || len(d.Time) != n || len(d.Status) != n || d.Events < 1 || d.Events > n {
		return fmt.Errorf("Cox public shape or event count")
	}
	for _, o := range append(append([]int(nil), d.ColumnOwners...), d.TimeOwner, d.EntryOwner, d.StatusOwner, d.StrataOwner) {
		if o < 0 || o >= d.Owners {
			return fmt.Errorf("Cox owner")
		}
	}
	if len(d.Entry) != 0 && len(d.Entry) != n || len(d.Strata) != 0 && len(d.Strata) != n {
		return fmt.Errorf("Cox interval/strata shape")
	}
	if d.Ties != "breslow" && d.Ties != "efron" && d.Ties != "exact" {
		return fmt.Errorf("Cox tie method")
	}
	for i, row := range d.X {
		if len(row) != p || !isFinite(d.Time[i]) || d.Status[i] < 0 || d.Status[i] > 1 {
			return fmt.Errorf("Cox owner input")
		}
		for _, x := range row {
			if !isFinite(x) || math.Abs(x) > 1 {
				return fmt.Errorf("Cox design outside declared box")
			}
		}
		if len(d.Entry) > 0 && (!isFinite(d.Entry[i]) || d.EntryOwner == d.TimeOwner && d.Entry[i] >= d.Time[i]) {
			return fmt.Errorf("Cox entry must precede stop")
		}
	}
	deaths := 0
	for _, v := range d.Status {
		deaths += v
	}
	if deaths != d.Events {
		return fmt.Errorf("Cox public event count mismatch")
	}
	return nil
}
func isFinite(x float64) bool { return !math.IsNaN(x) && !math.IsInf(x, 0) }
func (d coxData) stratum(i int) int {
	if len(d.Strata) == 0 {
		return 0
	}
	return d.Strata[i]
}
func (d coxData) route() string {
	if coxGap(d) {
		if len(d.Entry) > 0 && d.EntryOwner != d.TimeOwner && (len(d.Strata) > 0 || d.Ties != "breslow") {
			return "engine: combined split variant"
		}
		if len(d.Strata) > 0 && d.StrataOwner != d.TimeOwner && d.Ties != "breslow" {
			return "engine: separate strata non-Breslow"
		}
		if d.StatusOwner != d.TimeOwner && d.Ties != "breslow" && (len(d.Strata) > 0 || len(d.Entry) > 0 || d.Cap < 1) {
			return "engine: private-status combination or missing cap"
		}
	}
	if d.Ties == "exact" && d.Cap < 1 {
		return "engine: exact cap"
	}
	return "share"
}

type coxSlot struct {
	time                        float64
	stratum, count, level, size int
	active                      bool
}
type coxLayout struct {
	d                                coxData
	slots                            []coxSlot
	stop, entry                      []int
	start, end, entryStart, entryEnd []int
	active, counts, fraction, sizes  []*big.Rat
}

func coxMakeLayout(d coxData) coxLayout {
	n := len(d.X)
	l := coxLayout{d: d}
	l.stop = make([]int, n+1)
	for i := 0; i < n; i++ {
		l.stop[i] = i
	}
	l.stop[n] = -1
	sort.Slice(l.stop[:n], func(i, j int) bool {
		a, b := l.stop[i], l.stop[j]
		if d.stratum(a) != d.stratum(b) {
			return d.stratum(a) < d.stratum(b)
		}
		return d.Time[a] < d.Time[b]
	})
	for b := 0; b < n; {
		end := b + 1
		i := l.stop[b]
		for end < n && d.stratum(l.stop[end]) == d.stratum(i) && d.Time[l.stop[end]] == d.Time[i] {
			end++
		}
		deaths := 0
		if d.StatusOwner == d.TimeOwner {
			for k := b; k < end; k++ {
				deaths += d.Status[l.stop[k]]
			}
		}
		// With a separate status owner, the time owner creates every time block,
		// never reads status to compact the slots, and uses shared block counts.
		if d.StatusOwner != d.TimeOwner {
			l.slots = append(l.slots, coxSlot{time: d.Time[i], stratum: d.stratum(i), active: true})
		} else if deaths > 0 {
			copies := 1
			if d.Ties == "efron" {
				copies = deaths
			}
			for k := 0; k < copies; k++ {
				l.slots = append(l.slots, coxSlot{time: d.Time[i], stratum: d.stratum(i), count: deaths, level: k, active: true})
			}
		}
		b = end
	}
	slots := d.Events
	if d.StatusOwner != d.TimeOwner {
		slots = n
	}
	for len(l.slots) < slots {
		l.slots = append(l.slots, coxSlot{})
	}
	if len(d.Entry) > 0 {
		l.entry = append([]int(nil), l.stop...)
		sort.Slice(l.entry[:n], func(i, j int) bool {
			a, b := l.entry[i], l.entry[j]
			if d.stratum(a) != d.stratum(b) {
				return d.stratum(a) < d.stratum(b)
			}
			return d.Entry[a] < d.Entry[b]
		})
	}
	for j, s := range l.slots {
		a, b, ea, eb := n, n, n, n
		size := 0
		if s.active {
			a = sort.Search(n, func(k int) bool {
				i := l.stop[k]
				return d.stratum(i) > s.stratum || d.stratum(i) == s.stratum && d.Time[i] >= s.time
			})
			b = sort.Search(n, func(k int) bool { return d.stratum(l.stop[k]) > s.stratum })
			size = b - a
			if len(l.entry) > 0 {
				ea = sort.Search(n, func(k int) bool {
					i := l.entry[k]
					return d.stratum(i) > s.stratum || d.stratum(i) == s.stratum && d.Entry[i] >= s.time
				})
				eb = sort.Search(n, func(k int) bool { return d.stratum(l.entry[k]) > s.stratum })
				size -= eb - ea
			}
		}
		l.slots[j].size = size
		l.start = append(l.start, a)
		l.end = append(l.end, b)
		l.entryStart = append(l.entryStart, ea)
		l.entryEnd = append(l.entryEnd, eb)
		active, count, frac := scaleRat(0), scaleRat(0), scaleRat(0)
		if s.active {
			active.SetInt64(1)
			count.SetInt64(int64(s.count))
			if d.Ties == "efron" {
				count.SetInt64(1)
				frac.SetFrac64(int64(s.level), int64(s.count))
			}
		}
		l.active = append(l.active, active)
		l.counts = append(l.counts, count)
		l.fraction = append(l.fraction, frac)
		l.sizes = append(l.sizes, scaleRat(int64(max(1, size))))
	}
	return l
}

func coxScan(t *testing.T, f *ScaleFixture, a ScaleValue, suffix bool) ScaleValue {
	s := f.he.empty(a.Len())
	for o := range s {
		v := new(big.Int)
		for k := 0; k < a.Len(); k++ {
			i := k
			if suffix {
				i = a.Len() - 1 - k
			}
			v.Add(v, a.shares[o][i]).Mod(v, f.he.P)
			s[o][i].Set(v)
		}
	}
	lo, hi := a.bound.Range()
	n := scaleRat(int64(a.Len()))
	lo.Mul(lo, n)
	hi.Mul(hi, n)
	if lo.Sign() > 0 {
		lo.SetInt64(0)
	}
	if hi.Sign() < 0 {
		hi.SetInt64(0)
	}
	return f.value(s, scaleBound(t, lo, hi, srmul(a.bound.Error(), n), f.Plan.Fraction))
}
func (l coxLayout) risk(t *testing.T, r *coxRouter, a ScaleValue) ScaleValue {
	f := r.f
	v := coxScan(t, f, r.permutation(t, a, l.stop, l.d.TimeOwner), true)
	var out ScaleValue
	if l.d.Ties == "efron" {
		out = r.route(t, v, l.start, l.d.TimeOwner)
	} else {
		out = r.selection(t, v, l.start, len(l.d.X), l.d.TimeOwner)
	}
	if len(l.d.Strata) > 0 {
		out = f.Sub(t, out, r.route(t, v, l.end, l.d.TimeOwner))
	}
	if len(l.entry) > 0 {
		v = coxScan(t, f, r.permutation(t, a, l.entry, l.d.TimeOwner), true)
		q := r.route(t, v, l.entryStart, l.d.TimeOwner)
		if len(l.d.Strata) > 0 {
			q = f.Sub(t, q, r.route(t, v, l.entryEnd, l.d.TimeOwner))
		}
		out = f.Sub(t, out, q)
	}
	return out
}

// Transpose of the risk-set incidence map: cumulative event-slot sums at
// stop minus entry, including each stratum's opening prefix. No row opening.
func (l coxLayout) back(t *testing.T, r *coxRouter, a ScaleValue) ScaleValue {
	f := r.f
	prefix := coxScan(t, f, a, false)
	right, left := make([]int, len(l.d.X)), make([]int, len(l.d.X))
	for i := range right {
		s := l.d.stratum(i)
		right[i] = l.endpoint(s, l.d.Time[i], true)
		left[i] = l.endpoint(s, math.Inf(-1), false)
		if len(l.d.Entry) > 0 {
			left[i] = l.endpoint(s, l.d.Entry[i], true)
		}
	}
	out := r.route(t, prefix, right, l.d.TimeOwner)
	if len(l.d.Entry) == 0 && len(l.d.Strata) == 0 {
		return out
	}
	return f.Sub(t, out, r.route(t, prefix, left, l.d.TimeOwner))
}
func (l coxLayout) endpoint(stratum int, time float64, inclusive bool) int {
	return sort.Search(len(l.slots), func(j int) bool {
		s := l.slots[j]
		return !s.active || s.stratum > stratum || s.stratum == stratum && (s.time > time || !inclusive && s.time == time)
	}) - 1
}
func (l coxLayout) block(t *testing.T, r *coxRouter, a ScaleValue) ScaleValue {
	f := r.f
	v := coxScan(t, f, r.permutation(t, a, l.stop, l.d.TimeOwner), true)
	ends := make([]int, len(l.slots))
	for j, s := range l.slots {
		ends[j] = len(l.d.X)
		if s.active {
			ends[j] = sort.Search(len(l.d.X), func(k int) bool {
				i := l.stop[k]
				return l.d.stratum(i) > s.stratum || l.d.stratum(i) == s.stratum && l.d.Time[i] > s.time
			})
		}
	}
	return f.Sub(t, r.route(t, v, l.start, l.d.TimeOwner), r.route(t, v, ends, l.d.TimeOwner))
}
func (l coxLayout) correction(t *testing.T, r *coxRouter, a ScaleValue) ScaleValue {
	// Slot ranges for each person's tied time, independent of status. Multiplying
	// by status afterwards leaves event corrections private at its owner.
	f := r.f
	prefix := coxScan(t, f, a, false)
	left, right := make([]int, len(l.d.X)), make([]int, len(l.d.X))
	for i := range left {
		left[i] = l.endpoint(l.d.stratum(i), l.d.Time[i], false)
		right[i] = l.endpoint(l.d.stratum(i), l.d.Time[i], true)
	}
	return f.Sub(t, r.route(t, prefix, right, l.d.TimeOwner), r.route(t, prefix, left, l.d.TimeOwner))
}
func coxOwner(t *testing.T, r *coxRouter, a ScaleValue, v []*big.Rat, owner int, lo, hi int64) ScaleValue {
	return r.f.TimesOwner(t, a, v, owner, scaleRat(lo), scaleRat(hi))
}
func coxMask(t *testing.T, r *coxRouter, a ScaleValue, v []*big.Rat, owner int) ScaleValue {
	return coxOwner(t, r, a, v, owner, 0, 1)
}

type coxEvaluation struct {
	Score       []ScaleTotal
	Information [][]ScaleTotal
	Loglik      ScaleTotal
}

func coxEvaluate(t *testing.T, r *coxRouter, d coxData, beta []*big.Rat, final bool) coxEvaluation {
	if coxGap(d) {
		return coxGapEvaluate(t, r, d, beta, final)
	}
	f := r.f
	l := coxMakeLayout(d)
	n, p := len(d.X), len(d.ColumnOwners)
	E := len(l.slots)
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
	status := make([]*big.Rat, n)
	for i := range status {
		status[i] = scaleRat(int64(d.Status[i]))
	}
	if d.Ties == "exact" {
		return coxExactEvaluate(t, r, l, cols, w, status, beta, final)
	}
	dw := coxMask(t, r, w, status, d.StatusOwner)
	den := l.risk(t, r, w)
	if d.Ties == "efron" {
		den = f.Sub(t, den, coxMask(t, r, l.block(t, r, dw), l.fraction, d.TimeOwner))
	}
	// Scale each slot by the owner's effective (possibly Efron fractional)
	// risk count. Padding is denominator one and zero event weight.
	invSize, pad := make([]*big.Rat, E), make([]*big.Rat, E)
	for j, s := range l.slots {
		size := new(big.Rat).Set(l.sizes[j])
		if d.Ties == "efron" && s.active {
			size.Sub(size, scaleRat(int64(s.level)))
		}
		invSize[j] = new(big.Rat).Inv(size)
		pad[j] = srsub(scaleRat(1), l.active[j])
	}
	den = coxMask(t, r, den, invSize, d.TimeOwner)
	den = f.Add(t, den, f.local(t, pad, d.TimeOwner, scaleRat(0), scaleRat(1)))
	lo, hi := w.bound.Range()
	den.bound = scaleBound(t, lo, hi, den.bound.Error(), f.Plan.Fraction)
	rec := coxReciprocal(t, f, den, lo, hi)
	rec = coxMask(t, r, rec, invSize, d.TimeOwner)
	counts := f.local(t, l.counts, d.TimeOwner, scaleRat(0), scaleRat(int64(d.Events)))
	if d.StatusOwner != d.TimeOwner {
		counts = l.block(t, r, f.local(t, status, d.StatusOwner, scaleRat(0), scaleRat(1)))
	}
	g := f.Mul(t, rec, counts)
	A := l.back(t, r, g)
	m := f.Mul(t, w, A)
	if d.Ties == "efron" {
		q := coxMask(t, r, rec, l.fraction, d.TimeOwner)
		m = f.Sub(t, m, f.Mul(t, dw, l.correction(t, r, q)))
	}
	// Each event term allocates nonnegative risk probabilities summing to one.
	// Retain the propagated error, but use the analytic range of their sum.
	m.bound = scaleBound(t, scaleRat(0), scaleRat(int64(d.Events)), m.bound.Error(), f.Plan.Fraction)
	residual := f.Sub(t, f.local(t, status, d.StatusOwner, scaleRat(0), scaleRat(1)), m)
	result := coxEvaluation{}
	if !final || !r.skipScore {
		result.Score = coxScoreExit(t, f, residual, cols, d.ColumnOwners)
	}
	if !final {
		return result
	}
	first, last := r.first, r.last
	if last == 0 {
		last = p
	}
	means := make([]ScaleValue, last)
	for j := 0; j < last; j++ {
		wx := f.TimesOwner(t, w, cols[j], d.ColumnOwners[j], scaleRat(-1), scaleRat(1))
		q := l.risk(t, r, wx)
		if d.Ties == "efron" {
			q = f.Sub(t, q, coxMask(t, r, l.block(t, r, coxMask(t, r, wx, status, d.StatusOwner)), l.fraction, d.TimeOwner))
		}
		means[j] = f.Mul(t, q, rec)
		// S1/S0 is a weighted mean of columns in [-1,1], also for Efron's
		// nonnegative fractional risk weights. Padding gives zero.
		means[j].bound = scaleBound(t, scaleRat(-1), scaleRat(1), means[j].bound.Error(), f.Plan.Fraction)
		unitCheckpoint(t, f, fmt.Sprintf("final-mean-%d", j))
	}
	result.Information = make([][]ScaleTotal, p)
	for j := first; j < last; j++ {
		result.Information[j] = make([]ScaleTotal, p)
		a := f.Mul(t, means[j], counts)
		mx := f.TimesOwner(t, m, cols[j], d.ColumnOwners[j], scaleRat(-1), scaleRat(1))
		copy(result.Information[j], coxInformationRow(t, f, mx, a, cols[:j+1], d.ColumnOwners[:j+1], means[:j+1]))
		unitCheckpoint(t, f, fmt.Sprintf("final-information-%d", j))
	}
	if first == 0 && last == p {
		for j := 0; j < p; j++ {
			for k := j + 1; k < p; k++ {
				result.Information[j][k] = result.Information[k][j]
			}
		}
	}
	if r.skipLog {
		return result
	}
	logden := coxLog(t, f, den)
	// Private log(size) is computed locally with the same certified public
	// series, without exposing sizes or tie multiplicities.
	logs, logError := coxLocalLogs(t, f, invSize, n)
	logden = f.Sub(t, logden, f.local(t, logs, d.TimeOwner, scaleRat(-int64(2*n)), scaleRat(0)))
	logden.bound = scaleBound(t, scaleRat(-int64(2*n)), scaleRat(int64(2*n)), sradd(logden.bound.Error(), logError), f.Plan.Fraction)
	ds := f.local(t, status, d.StatusOwner, scaleRat(0), scaleRat(1))
	result.Loglik = coxLikelihoodExit(t, f, f.ProductSums(t, counts, []ScaleValue{logden})[0], ds, cols, d.ColumnOwners, beta)
	return result
}

// Exact atanh series after power-of-two normalization; only owner-local
// positive rational values enter. The geometric remainder is bounded.
func coxLocalLog(x *big.Rat, fraction uint) (*big.Rat, *big.Rat) {
	y := new(big.Rat).Set(x)
	k := int64(0)
	for y.Cmp(scaleRat(2)) > 0 {
		y.Quo(y, scaleRat(2))
		k++
	}
	for y.Cmp(scaleRat(1)) < 0 {
		y.Mul(y, scaleRat(2))
		k--
	}
	series := func(z *big.Rat) (*big.Rat, *big.Rat) {
		z = srdiv(srsub(z, scaleRat(1)), sradd(z, scaleRat(1)))
		z2 := srmul(z, z)
		term, sum := new(big.Rat).Set(z), scaleRat(0)
		err := scaleRat(1)
		for j := 0; err.Cmp(fixed.ULP(fraction)) > 0; j++ {
			sum.Add(sum, srdiv(srmul(scaleRat(2), term), scaleRat(int64(2*j+1))))
			term.Mul(term, z2)
			err = srdiv(srmul(scaleRat(2), srabs(term)), srmul(scaleRat(int64(2*j+3)), srsub(scaleRat(1), z2)))
		}
		return sum, err
	}
	v, e := series(y)
	v2, e2 := series(scaleRat(2))
	v.Add(v, srmul(scaleRat(k), v2))
	e.Add(e, srmul(scaleRat(int64(math.Abs(float64(k)))), e2))
	return v, e
}
func coxLocalLogs(t *testing.T, f *ScaleFixture, x []*big.Rat, publicLogBound int) ([]*big.Rat, *big.Rat) {
	v := make([]*big.Rat, len(x))
	err := scaleRat(0)
	cache := map[string][2]*big.Rat{}
	for i, a := range x {
		q, ok := cache[a.RatString()]
		if !ok {
			q[0], q[1] = coxLocalLog(a, f.Plan.Fraction+16)
			cache[a.RatString()] = q
		}
		v[i] = q[0]
		// Only the public envelope enters the shared graph/certificate.
		if q[1].Cmp(srmul(scaleRat(int64(publicLogBound+1)), fixed.ULP(f.Plan.Fraction+16))) > 0 {
			t.Fatal("local logarithm public error envelope")
		}
	}
	err = srmul(scaleRat(int64(publicLogBound+1)), fixed.ULP(f.Plan.Fraction+16))
	return v, err
}
func coxReciprocal(t *testing.T, f *ScaleFixture, d ScaleValue, lo, hi *big.Rat) ScaleValue {
	// This tolerance scales with the propagated public graph enclosure;
	// the final whole-fit certificate decides whether precision suffices.
	target := srdiv(srmul(scaleRat(65536), sradd(d.bound.Error(), fixed.ULP(f.Plan.Fraction))), srmul(lo, lo))
	w, _ := f.Reciprocal(t, d, lo, hi, target)
	return w
}

// Q's atanh logarithm with a reciprocal tolerance carrying the Cox graph's
// larger input enclosure. The schedule and every error charge are public.
func coxLog(t *testing.T, f *ScaleFixture, d ScaleValue) ScaleValue {
	lo, hi := d.bound.Range()
	c := srdiv(sradd(lo, hi), scaleRat(2))
	den := f.Add(t, d, f.Constant(t, c, d.Len()))
	dl, dh := den.bound.Range()
	z := f.Mul(t, f.Sub(t, d, f.Constant(t, c, d.Len())), coxReciprocal(t, f, den, dl, dh))
	r := srmax(srabs(srdiv(srsub(lo, c), sradd(lo, c))), srabs(srdiv(srsub(hi, c), sradd(hi, c))))
	z.bound = scaleBound(t, new(big.Rat).Neg(r), r, z.bound.Error(), f.Plan.Fraction)
	power, rr := new(big.Rat).Set(r), srmul(r, r)
	terms := 0
	tail := scaleRat(1)
	for tail.Cmp(fixed.ULP(f.Plan.Fraction/2)) > 0 {
		terms++
		power.Mul(power, rr)
		tail = srdiv(srmul(scaleRat(2), power), srmul(scaleRat(int64(2*terms+1)), srsub(scaleRat(1), rr)))
	}
	z2 := f.Mul(t, z, z)
	a := f.Constant(t, big.NewRat(1, int64(2*terms-1)), d.Len())
	for j := terms - 2; j >= 0; j-- {
		a = f.Add(t, f.Mul(t, a, z2), f.Constant(t, big.NewRat(1, int64(2*j+1)), d.Len()))
	}
	a = f.Scale(t, f.Mul(t, a, z), scaleRat(2))
	lc, ce := coxLocalLog(c, f.Plan.Fraction+16)
	a = f.Add(t, a, f.Constant(t, lc, d.Len()))
	l, h := a.bound.Range()
	a.bound = scaleBound(t, l, h, sradd(a.bound.Error(), sradd(tail, ce)), f.Plan.Fraction)
	return a
}

func TestCoxScaleFile(t *testing.T) {
	path := os.Getenv("DSVERT_COX_INPUT")
	if path == "" {
		t.Skip("explicit Cox fixture")
	}
	raw, e := os.ReadFile(path)
	fixtureRequire(t, e)
	var d coxData
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	fixtureRequire(t, decoder.Decode(&d))
	fixtureRequire(t, d.validate())
	unitStart(t)
	result := coxFit(t, d)
	result["live_session"] = unitLive()
	result["live_checkpoints"] = unitSession.sequence
	raw, e = json.MarshalIndent(result, "", "  ")
	fixtureRequire(t, e)
	fixtureRequire(t, os.WriteFile(os.Getenv("DSVERT_COX_OUTPUT"), raw, 0600))
}

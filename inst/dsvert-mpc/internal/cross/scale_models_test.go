//go:build dsvert_p5_test

package cross

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

// A numerical local exponential, with a public Taylor schedule. Every rounded
// term is charged; exp(B) <= 3^B bounds the integral remainder on [-B,B].
func scaleExpLocal(t *testing.T, x *big.Rat, box int, fraction uint) *big.Rat {
	if box < 1 || new(big.Rat).Abs(x).Cmp(scaleRat(int64(box))) > 0 {
		t.Fatal("local predictor box")
	}
	upper := new(big.Int).Exp(big.NewInt(3), big.NewInt(int64(box)), nil)
	termBound := scaleRat(1)
	terms := 0
	for {
		terms++
		termBound.Mul(termBound, big.NewRat(int64(box), int64(terms)))
		if new(big.Rat).Mul(new(big.Rat).SetInt(upper), termBound).Cmp(fixed.ULP(fraction+4)) < 0 {
			break
		}
	}
	work := fraction + 32 + uint(2*box)
	// The sum of propagated rounding errors is at most terms*exp(B)*ulp(work).
	if new(big.Rat).Mul(new(big.Rat).SetInt(upper), new(big.Rat).Mul(scaleRat(int64(terms)), fixed.ULP(work))).Cmp(fixed.ULP(fraction+4)) > 0 {
		t.Fatal("local exponential working precision")
	}
	// Each rounded term is an integer times 2^-work. Preserve the exact
	// recurrence without repeatedly reducing intermediate rational numbers.
	term, sum := scalePow(work), scalePow(work)
	for i := 1; i < terms; i++ {
		numerator := new(big.Int).Mul(term, x.Num())
		denominator := new(big.Int).Mul(x.Denom(), big.NewInt(int64(i)))
		term = scaleRoundQuotient(numerator, denominator)
		sum.Add(sum, term)
	}
	return new(big.Rat).SetFrac(scaleRoundQuotient(sum, scalePow(work-fraction)), scalePow(fraction))
}
func (f *ScaleFixture) exp(t *testing.T, eta [][]*big.Rat, box int, localBoxes ...[]int) ScaleValue {
	a := f.Constant(t, scaleRat(1), len(eta[0]))
	first := true
	for o := range eta {
		b := box
		if len(localBoxes) > 0 {
			b = localBoxes[0][o]
		}
		if b == 0 {
			continue
		} // this owner's public coefficient block is zero
		upper := new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(3), big.NewInt(int64(b)), nil))
		lower := new(big.Rat).Inv(upper)
		values := make([]*big.Rat, len(eta[o]))
		cache := map[string]*big.Rat{}
		for i, v := range eta[o] {
			key := v.RatString()
			z, ok := cache[key]
			if !ok {
				z = scaleExpLocal(t, v, b, f.Plan.Fraction)
				cache[key] = z
			}
			values[i] = z
		}
		if first {
			a = f.local(t, values, o, new(big.Rat).Sub(lower, fixed.ULP(f.Plan.Fraction)), new(big.Rat).Add(upper, fixed.ULP(f.Plan.Fraction)))
			a.bound = scaleBound(t, lower, upper, new(big.Rat).Mul(scaleRat(2), fixed.ULP(f.Plan.Fraction)), f.Plan.Fraction)
			first = false
		} else {
			old := a.bound
			a = f.TimesOwner(t, a, values, o, new(big.Rat).Sub(lower, fixed.ULP(f.Plan.Fraction)), new(big.Rat).Add(upper, fixed.ULP(f.Plan.Fraction)))
			lo, hi := old.Range()
			lo.Mul(lo, lower)
			hi.Mul(hi, upper)
			e := new(big.Rat).Add(a.bound.Error(), new(big.Rat).Mul(old.RepresentedMagnitude(), fixed.ULP(f.Plan.Fraction)))
			a.bound = scaleBound(t, lo, hi, e, f.Plan.Fraction)
		}
	}
	return a
}

type scaleData struct {
	X                              [][]float64
	Y                              []float64
	ColumnOwners                   []int
	Owners, Classes, Box           int
	Beta                           []float64
	ExactBeta                      []*big.Rat `json:"-"`
	ExactAlpha                     []*big.Rat `json:"-"`
	Family, Correlation            string
	Cluster, Wave                  []int
	Eligibility                    [][]int
	PublicPattern                  bool
	Alpha                          []float64
	Final                          bool
	FinalRowStart, FinalRowEnd     int
	SkipFinalScore                 bool `json:"-"`
	SkipFinalBread                 bool `json:"-"`
	SkipFinalMeat                  bool `json:"-"`
	ScoreStart, ScoreEnd           int  `json:"-"`
	FinalClassStart, FinalClassEnd int  `json:"-"`
	SkipLoglik, LoglikOnly         bool `json:"-"`
	Fraction                       uint
}

func (d scaleData) betaRats() []*big.Rat {
	if d.ExactBeta != nil {
		return d.ExactBeta
	}
	v := make([]*big.Rat, len(d.Beta))
	for j, b := range d.Beta {
		v[j] = new(big.Rat).SetFloat64(b)
	}
	return v
}
func (d scaleData) alphaRat(j int) *big.Rat {
	if d.ExactAlpha != nil {
		return d.ExactAlpha[j]
	}
	return new(big.Rat).SetFloat64(d.Alpha[j])
}

func scaleColumns(t *testing.T, d scaleData) [][]*big.Rat {
	n, p := len(d.Y), len(d.ColumnOwners)
	if n < 1 || p < 1 || len(d.X) != n || d.Owners < 2 || d.Owners > 3 {
		t.Fatal("scale fixture shape")
	}
	cols := make([][]*big.Rat, p)
	var local []map[uint64]*big.Rat
	if n >= scaleLocalPoolThreshold {
		local = make([]map[uint64]*big.Rat, d.Owners)
		for owner := range local {
			local[owner] = make(map[uint64]*big.Rat)
		}
	}
	for j := range cols {
		if d.ColumnOwners[j] < 0 || d.ColumnOwners[j] >= d.Owners {
			t.Fatal("column owner")
		}
		cols[j] = make([]*big.Rat, n)
	}
	for i, row := range d.X {
		if len(row) != p {
			t.Fatal("design shape")
		}
		for j, x := range row {
			if math.IsNaN(x) || math.IsInf(x, 0) || math.Abs(x) > 1 {
				t.Fatal("declared design box")
			}
			var value *big.Rat
			key := math.Float64bits(x)
			if local != nil {
				value = local[d.ColumnOwners[j]][key]
			}
			if value == nil {
				value = new(big.Rat).SetFloat64(x)
				if local != nil && len(local[d.ColumnOwners[j]]) < scaleLocalPoolEntries {
					local[d.ColumnOwners[j]][key] = value
				}
			}
			cols[j][i] = value
		}
	}
	return cols
}
func scaleEta(d scaleData, cols [][]*big.Rat, beta []*big.Rat, mult *big.Rat) [][]*big.Rat {
	eta := make([][]*big.Rat, d.Owners)
	for o := range eta {
		eta[o] = make([]*big.Rat, len(d.Y))
		for i := range eta[o] {
			eta[o][i] = new(big.Rat)
		}
	}
	for j, c := range cols {
		b := new(big.Rat).Mul(beta[j], mult)
		for i, v := range c {
			eta[d.ColumnOwners[j]][i].Add(eta[d.ColumnOwners[j]][i], new(big.Rat).Mul(v, b))
		}
	}
	return eta
}

// Owner boxes depend only on public coefficients and the declared |x|<=1
// design box. An owner's identically zero coefficient block needs no upload.
func scaleLocalBoxes(d scaleData, beta []*big.Rat, mult *big.Rat) []int {
	boxes := make([]int, d.Owners)
	norms := make([]*big.Rat, d.Owners)
	for o := range norms {
		norms[o] = scaleRat(0)
	}
	for j, b := range beta {
		norms[d.ColumnOwners[j]].Add(norms[d.ColumnOwners[j]], new(big.Rat).Abs(new(big.Rat).Mul(b, mult)))
	}
	for o, v := range norms {
		q, r := new(big.Int).QuoRem(v.Num(), v.Denom(), new(big.Int))
		if r.Sign() > 0 {
			q.Add(q, big.NewInt(1))
		}
		boxes[o] = int(q.Int64())
	}
	return boxes
}

func scaleEligible(t *testing.T, f *ScaleFixture, d scaleData) ScaleValue {
	n := len(d.Y)
	a := f.Constant(t, scaleRat(1), n)
	if len(d.Eligibility) == 0 {
		return a
	}
	if len(d.Eligibility) != d.Owners {
		t.Fatal("eligibility roster")
	}
	for o, v := range d.Eligibility {
		if len(v) != n {
			t.Fatal("eligibility shape")
		}
		r := make([]*big.Rat, n)
		for i, x := range v {
			if x != 0 && x != 1 {
				t.Fatal("eligibility domain")
			}
			r[i] = scaleRat(int64(x))
		}
		a = f.TimesOwner(t, a, r, o, scaleRat(0), scaleRat(1))
	}
	// The product is a bit. Rounding uncertainty is retained.
	a.bound = scaleBound(t, scaleRat(0), scaleRat(1), a.bound.Error(), f.Plan.Fraction)
	return a
}

// Any K: M1-M4, class-major coefficient order. Rows remain shares, including
// probabilities, eligibility and all class-pair information weights.
func scaleMultinomial(t *testing.T, f *ScaleFixture, d scaleData) map[string]any {
	cols := scaleColumns(t, d)
	n, p, k := len(d.Y), len(cols), d.Classes
	if k < 2 || len(d.Beta) != (k-1)*p || d.Box < 1 {
		t.Fatal("multinomial public shape")
	}
	for _, v := range d.Y {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v >= float64(k) || v != math.Trunc(v) {
			t.Fatal("class domain")
		}
	}
	eligible := scaleEligible(t, f, d)
	ex := make([]ScaleValue, k-1)
	den := f.Constant(t, scaleRat(1), n)
	for c := range ex {
		ex[c] = f.exp(t, scaleEta(d, cols, d.betaRats()[c*p:(c+1)*p], scaleRat(1)), d.Box, scaleLocalBoxes(d, d.betaRats()[c*p:(c+1)*p], scaleRat(1)))
		band := scaleRat(0)
		for _, b := range d.betaRats()[c*p : (c+1)*p] {
			band.Add(band, new(big.Rat).Abs(b))
		}
		ex[c] = scaleExpRange(t, f, ex[c], band)
		den = f.Add(t, den, ex[c])
	}
	lo, hi := den.bound.Range()
	prob := make([]ScaleValue, k-1)
	var w ScaleValue
	steps := 0
	if !d.LoglikOnly {
		w, steps = f.Reciprocal(t, den, lo, hi, new(big.Rat).Mul(scaleRat(4096), fixed.ULP(f.Plan.Fraction)))
	}
	score := make([]ScaleTotal, (k-1)*p)
	if d.LoglikOnly || d.Final && (d.FinalRowStart > 0 || d.SkipFinalScore) {
		// A prior evaluation already supplied the complete-cohort score.
		score = nil
	}
	for c := range prob {
		if d.LoglikOnly || !d.Final && d.ScoreEnd > 0 && (c*p >= d.ScoreEnd || (c+1)*p <= d.ScoreStart) {
			continue
		}
		prob[c] = f.Mul(t, ex[c], w)
		// Softmax is in [0,1] on the full declared box.
		prob[c].bound = scaleBound(t, scaleRat(0), scaleRat(1), prob[c].bound.Error(), f.Plan.Fraction)
		if score == nil {
			continue
		}
		y := make([]*big.Rat, n)
		for i, v := range d.Y {
			y[i] = scaleRat(0)
			if int(v) == c+1 {
				y[i] = scaleRat(1)
			}
		}
		residual := f.Sub(t, f.Input(t, y, 0, scaleRat(0), scaleRat(1)), prob[c])
		if d.Eligibility != nil {
			residual = f.Mul(t, eligible, residual)
		}
		begin, end := 0, p
		if !d.Final && d.ScoreEnd > 0 {
			begin, end = max(0, d.ScoreStart-c*p), min(p, d.ScoreEnd-c*p)
		}
		totals := f.OwnerProducts(t, residual, cols[begin:end], d.ColumnOwners[begin:end], scaleRat(-1), scaleRat(1), true)
		for j := begin; j < end; j++ {
			score[c*p+j] = f.Total(t, totals[j-begin])
		}
	}
	result := map[string]any{"score": score, "newton_steps": steps, "classes": k, "n": n, "p": p, "owners": d.Owners, "whole_fit_certificate": false, "guard_integrated": false, "production_release": false}
	if d.Final && !d.LoglikOnly {
		q := (k - 1) * p
		info := make([][]ScaleTotal, q)
		for j := range info {
			info[j] = make([]ScaleTotal, q)
		}
		for c := 0; c < k-1; c++ {
			if d.FinalRowEnd > 0 && (c*p >= d.FinalRowEnd || (c+1)*p <= d.FinalRowStart) {
				continue
			}
			for e := c; e < k-1; e++ {
				if d.FinalClassEnd > 0 && (e < d.FinalClassStart || e >= d.FinalClassEnd) {
					continue
				}
				weight := f.Neg(t, f.Mul(t, prob[c], prob[e]))
				if c == e {
					weight = f.Add(t, prob[c], weight)
				}
				if d.Eligibility != nil {
					weight = f.Mul(t, weight, eligible)
				}
				for j := range cols {
					if d.FinalRowEnd > 0 && (c*p+j < d.FinalRowStart || c*p+j >= d.FinalRowEnd) {
						continue
					}
					first := f.TimesOwner(t, weight, cols[j], d.ColumnOwners[j], scaleRat(-1), scaleRat(1))
					begin := 0
					if c == e {
						begin = j
					}
					totals := f.OwnerProducts(t, first, cols[begin:], d.ColumnOwners[begin:], scaleRat(-1), scaleRat(1), true)
					for l := begin; l < p; l++ {
						total := f.Total(t, totals[l-begin])
						info[c*p+j][e*p+l] = total
						info[e*p+l][c*p+j] = total
					}
					unitCheckpoint(t, f, fmt.Sprintf("information-%d-%d-%d", c, e, j))
				}
			}
		}
		result["information"] = info
	}
	if d.Final && !d.SkipLoglik && d.ExactBeta != nil && (d.LoglikOnly || d.FinalRowEnd == 0 || d.FinalRowEnd >= (k-1)*p) {
		objective := f.Neg(t, scaleLog(t, f, den))
		for c := 0; c < k-1; c++ {
			y := make([]*big.Rat, n)
			for i, v := range d.Y {
				y[i] = scaleRat(0)
				if int(v) == c+1 {
					y[i] = scaleRat(1)
				}
			}
			eta := scaleEta(d, cols, d.betaRats()[c*p:(c+1)*p], scaleRat(1))
			for o, v := range eta {
				a := f.Input(t, v, o, scaleRat(-int64(d.Box)), scaleRat(int64(d.Box)))
				objective = f.Add(t, objective, f.TimesOwner(t, a, y, 0, scaleRat(0), scaleRat(1)))
			}
		}
		result["loglik"] = f.Total(t, f.Mul(t, objective, eligible))
	}
	result["share_layer"] = f.Measurement()
	return result
}
func TestScaleMultinomialFile(t *testing.T) {
	path := os.Getenv("DSVERT_SCALE_INPUT")
	if path == "" {
		t.Skip("synthetic fixture only")
	}
	raw, e := os.ReadFile(path)
	fixtureRequire(t, e)
	var d scaleData
	fixtureRequire(t, json.Unmarshal(raw, &d))
	if d.Fraction == 0 {
		d.Fraction = 64
	}
	n, p, k := len(d.Y), len(d.ColumnOwners), d.Classes
	// A public upper schedule for this evaluator; unused budget is never spent.
	plan := ScalePlan{d.Owners, d.Fraction, 64, uint64(n) * uint64(200+100*k+10*k*k*p*p)}
	f := NewScaleFixture(t, plan)
	result := scaleMultinomial(t, f, d)
	out, e := json.Marshal(result)
	fixtureRequire(t, e)
	fixtureRequire(t, os.WriteFile(os.Getenv("DSVERT_SCALE_OUTPUT"), out, 0600))
}

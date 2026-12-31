//go:build dsvert_p5_test

package mpc

// Unequal binomial groups, a varying fitted covariate and protected group
// modes. ML working fits profile the residual scale and a random-intercept
// variance ratio using Woodbury's identity. Only global working moments,
// coefficients and the aggregate stopping criterion are released.
import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

type pqlData struct {
	X, Y   []int64
	Group  []int
	Owners int
}

func pqlGraphInput(g *numericGraph, index int, lo, hi, error *big.Rat) int {
	b, _ := fixed.New(lo, hi, error, g.fraction)
	return g.node(numericNode{op: "input", a: index, bound: b})
}
func pqlRebound(g *numericGraph, x int, lo, hi *big.Rat) int {
	b, _ := fixed.New(lo, hi, laplaceGraphError(g, g.bound(x).Error()), g.fraction)
	return g.rebound(x, b)
}
func pqlParameter(g *numericGraph, x pqlInterval) int {
	center := x.center()
	v := g.public(center, g.fraction)
	b, _ := fixed.New(center, center, laplaceError(new(big.Rat).Add(x.errorAt(center), g.bound(v).Error())), g.fraction)
	return g.rebound(v, b)
}
func pqlWorking(t *testing.T, n int, beta []pqlInterval, modeError *big.Rat) (*numericGraph, []int) {
	g := &numericGraph{fraction: laplaceFraction}
	pub := func(x *big.Rat) int { return g.public(x, g.fraction) }
	mul := func(a, b int) int { return laplaceCompress(g, g.product(a, b)) }
	one := pub(big.NewRat(1, 1))
	m := pub(big.NewRat(int64(n/2), 1))
	mode := pqlGraphInput(g, 2, big.NewRat(-3, 4), big.NewRat(3, 4), modeError)
	b0, b1 := pqlParameter(g, beta[0]), pqlParameter(g, beta[1])
	out := make([]int, 5)
	for j := range out {
		out[j] = pub(new(big.Rat))
	}
	for h, sign := range []int64{-1, 1} {
		y := pqlGraphInput(g, h, big.NewRat(int64(n), 6), big.NewRat(int64(n), 3), new(big.Rat))
		eta := g.add(mode, g.add(b0, mul(pub(big.NewRat(sign, 1)), b1)))
		ex := laplaceUnary(t, g, eta, "exp")
		mu := mul(ex, g.inverse(g.add(one, ex), 9))
		mu = pqlRebound(g, mu, big.NewRat(1, 4), big.NewRat(3, 4))
		w := mul(mu, g.sub(one, mu))
		w = pqlRebound(g, w, big.NewRat(1, 6), big.NewRat(1, 4))
		W := mul(m, w)
		delta := g.sub(y, mul(m, mu))
		WZ := g.add(mul(W, eta), delta)
		residual2 := g.add(mul(y, g.sub(one, mul(pub(big.NewRat(2, 1)), mu))), mul(m, mul(mu, mu)))
		WZZ := g.add(g.add(mul(W, mul(eta, eta)), mul(pub(big.NewRat(2, 1)), mul(eta, delta))), mul(residual2, g.inverse(w, 9)))
		vals := []int{W, mul(pub(big.NewRat(sign, 1)), W), WZ, mul(pub(big.NewRat(sign, 1)), WZ), WZZ}
		for j, v := range vals {
			out[j] = g.add(out[j], v)
		}
	}
	return g, out
}
func pqlProfile(t *testing.T, n int, tau *big.Rat, errs []*big.Rat) (*numericGraph, []int) {
	g := &numericGraph{fraction: laplaceFraction}
	pub := func(x *big.Rat) int { return g.public(x, g.fraction) }
	mul := func(a, b int) int { return laplaceCompress(g, g.product(a, b)) }
	N := big.NewRat(int64(n), 1)
	neg := new(big.Rat).Neg(N)
	W := pqlGraphInput(g, 0, new(big.Rat).Quo(N, big.NewRat(6, 1)), new(big.Rat).Quo(N, big.NewRat(4, 1)), errs[0])
	X := pqlGraphInput(g, 1, neg, N, errs[1])
	Z := pqlGraphInput(g, 2, new(big.Rat).Mul(neg, big.NewRat(4, 1)), new(big.Rat).Mul(N, big.NewRat(4, 1)), errs[2])
	XZ := pqlGraphInput(g, 3, new(big.Rat).Mul(neg, big.NewRat(4, 1)), new(big.Rat).Mul(N, big.NewRat(4, 1)), errs[3])
	ZZ := pqlGraphInput(g, 4, new(big.Rat), new(big.Rat).Mul(N, big.NewRat(16, 1)), errs[4])
	den := g.add(pub(big.NewRat(1, 1)), mul(pub(tau), W))
	inv := g.inverse(den, 10)
	inv2 := mul(inv, inv)
	c := []int{mul(pub(tau), inv), inv2, g.neg(mul(pub(big.NewRat(2, 1)), mul(W, mul(inv2, inv))))}
	base := []int{W, X, W, Z, XZ, ZZ}
	u := []int{W, X, Z}
	indices := [][2]int{{0, 0}, {0, 1}, {1, 1}, {0, 2}, {1, 2}, {2, 2}}
	outputs := []int{}
	for k := 0; k < 3; k++ {
		for j, pair := range indices {
			v := g.neg(mul(c[k], mul(u[pair[0]], u[pair[1]])))
			if k == 0 {
				v = g.add(base[j], v)
			}
			outputs = append(outputs, v)
		}
	}
	outputs = append(outputs, mul(W, inv), g.neg(mul(mul(W, W), inv2)))
	return g, outputs
}
func pqlSolve(t *testing.T, v []pqlInterval, n int) (beta []pqlInterval, sigma, gradient, hessian pqlInterval, cov []pqlInterval) {
	point := func(x int64) pqlInterval { return pqlPoint(big.NewRat(x, 1)) }
	det := v[0].mul(v[2]).sub(v[1].mul(v[1]))
	inv := []pqlInterval{v[2].div(t, det), v[1].neg().div(t, det), v[0].div(t, det)}
	beta = []pqlInterval{inv[0].mul(v[3]).add(inv[1].mul(v[4])), inv[1].mul(v[3]).add(inv[2].mul(v[4]))}
	s := v[5].sub(beta[0].mul(v[3]).add(beta[1].mul(v[4])))
	derivative := func(k int) pqlInterval {
		z := v[6*k+5].sub(point(2).mul(beta[0].mul(v[6*k+3]).add(beta[1].mul(v[6*k+4]))))
		return z.add(beta[0].mul(beta[0]).mul(v[6*k])).add(point(2).mul(beta[0].mul(beta[1]).mul(v[6*k+1]))).add(beta[1].mul(beta[1]).mul(v[6*k+2]))
	}
	sp, spp := derivative(1), derivative(2)
	u0 := v[9].sub(v[6].mul(beta[0]).add(v[7].mul(beta[1])))
	u1 := v[10].sub(v[7].mul(beta[0]).add(v[8].mul(beta[1])))
	q := inv[0].mul(u0.mul(u0)).add(point(2).mul(inv[1].mul(u0.mul(u1)))).add(inv[2].mul(u1.mul(u1)))
	spp = spp.sub(point(2).mul(q))
	ratio := sp.div(t, s)
	gradient = point(int64(n)).mul(ratio).add(v[18])
	hessian = point(int64(n)).mul(spp.div(t, s).sub(ratio.mul(ratio))).add(v[19])
	sigma = s.div(t, point(int64(n)))
	cov = []pqlInterval{s.div(t, point(int64(n-2))).mul(inv[0]), s.div(t, point(int64(n-2))).mul(inv[2])}
	return
}
func pqlUpdate(t *testing.T, n int, tau pqlInterval, beta, previous []pqlInterval, errs []*big.Rat, modeError *big.Rat) (*numericGraph, []int) {
	g := &numericGraph{fraction: laplaceFraction}
	pub := func(x *big.Rat) int { return g.public(x, g.fraction) }
	mul := func(a, b int) int { return laplaceCompress(g, g.product(a, b)) }
	W := pqlGraphInput(g, 0, big.NewRat(int64(n), 6), big.NewRat(int64(n), 4), errs[0])
	X := pqlGraphInput(g, 1, big.NewRat(int64(-n), 1), big.NewRat(int64(n), 1), errs[1])
	Z := pqlGraphInput(g, 2, big.NewRat(int64(-4*n), 1), big.NewRat(int64(4*n), 1), errs[2])
	old := pqlGraphInput(g, 3, big.NewRat(-3, 4), big.NewRat(3, 4), modeError)
	T := pqlParameter(g, tau)
	b0, b1 := pqlParameter(g, beta[0]), pqlParameter(g, beta[1])
	mode := mul(mul(T, g.inverse(g.add(pub(big.NewRat(1, 1)), mul(T, W)), 10)), g.sub(Z, g.add(mul(b0, W), mul(b1, X))))
	criterion := pub(new(big.Rat))
	for _, sign := range []int64{-1, 1} {
		x := pub(big.NewRat(sign, 1))
		eta := g.add(mode, g.add(b0, mul(x, b1)))
		before := g.add(old, g.add(pqlParameter(g, previous[0]), mul(x, pqlParameter(g, previous[1]))))
		diff := g.sub(eta, before)
		term := g.sub(mul(diff, diff), mul(pub(big.NewRat(1, 1000000)), mul(eta, eta)))
		criterion = g.add(criterion, mul(pub(big.NewRat(int64(n/2), 1)), term))
	}
	return g, []int{mode, criterion}
}

func TestPQLGeneralFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_PQL_GENERAL_INPUT")
	if path == "" {
		t.Skip("explicit unequal-group PQL fixture")
	}
	start := time.Now()
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d pqlData
	if e = decodeDesignFixture(data, &d); e != nil {
		t.Fatal(e)
	}
	n := len(d.Y)
	if d.Owners < 2 || d.Owners > 3 || n == 0 || len(d.X) != n || len(d.Group) != n {
		t.Fatal("PQL shape")
	}
	groups := 0
	for i, y := range d.Y {
		if y < 0 || y > 1 || d.Group[i] < 0 || (d.X[i] != -1 && d.X[i] != 1) {
			t.Fatal("PQL integer data")
		}
		groups = max(groups, d.Group[i]+1)
	}
	counts := make([][2]int, groups)
	ys := make([][2]int64, groups)
	for i, y := range d.Y {
		h := int((d.X[i] + 1) / 2)
		counts[d.Group[i]][h]++
		ys[d.Group[i]][h] += y
	}
	for j, c := range counts {
		if c[0] != c[1] || (c[0] < 8 || c[0] > 36) {
			t.Fatal("PQL paired covariate strata")
		}
		for h, y := range ys[j] {
			if 3*y < int64(c[h]) || 3*y > int64(2*c[h]) {
				t.Fatal("PQL response fraction band")
			}
		}
	}
	p := testPlan(d.Owners)
	p.Family = "unequal-binomial-pql"
	p.MemoryBytes = 256 << 20
	p.Wires = nil
	p.Exits = nil
	p.Releases = nil
	p.Prime = new(big.Int).Sub(pow2(1279), big.NewInt(1)).String()
	for j, c := range counts {
		for h := 0; h < 2; h++ {
			p.Wires = append(p.Wires, Wire{Name: fmt.Sprintf("y%d/%d", j, h), Op: "input", Owner: p.Owners[d.Owners-1], Fraction: laplaceFraction, Bound: new(big.Int).Mul(big.NewInt(int64(c[h])), pow2(laplaceFraction)).String()})
		}
	}
	for j := 0; j < 8000; j++ {
		name := fmt.Sprintf("total%d", j)
		p.Wires = append(p.Wires, Wire{Name: name, Op: "input", Owner: p.Owners[0], Fraction: laplaceFraction, Bound: pow2(laplaceFraction + 80).String()})
		p.Releases = append(p.Releases, name)
	}
	p.Wires = append(p.Wires, Wire{Name: "internal", Op: "input", Owner: p.Owners[0], Bound: pow2(4*laplaceFraction + 96).String()})
	p, e = p.WithSizedField()
	if e != nil {
		t.Fatal(e)
	}
	r := newCoxRunner(t, p, "dealer", "")
	chain := cross.NewSyntheticShares(t, d.Owners, n, pow2(64))
	// Signed covariate indicators and response/group labels are at different
	// owners. Grouped counts enter only the explicit test dealer, via C1.
	terms := make([][][]*big.Int, n)
	for i, y := range d.Y {
		terms[i] = make([][]*big.Int, d.Owners)
		for o := range terms[i] {
			terms[i][o] = make([]*big.Int, 2*groups)
			for j := 0; j < groups; j++ {
				for h := 0; h < 2; h++ {
					z := int64(1)
					if o == 0 && int((d.X[i]+1)/2) != h {
						z = 0
					}
					if o == d.Owners-1 {
						if d.Group[i] == j {
							z *= y
						} else {
							z = 0
						}
					}
					terms[i][o][2*j+h] = big.NewInt(z)
				}
			}
		}
	}
	shares, alpha := chain.Convert(t, terms)
	groupCounts := chain.DealerTotalsForTest(t, shares, alpha, pow2(64))
	for j := 0; j < groups; j++ {
		for h := 0; h < 2; h++ {
			r.entry(t, fmt.Sprintf("y%d/%d", j, h), new(big.Int).Mul(groupCounts[2*j+h], pow2(laplaceFraction)))
		}
	}
	// Only the two overall response totals are released for the initial GLM.
	totals := [2]int64{}
	for h := 0; h < 2; h++ {
		selector := make([][]*big.Int, d.Owners)
		for o := range selector {
			selector[o] = make([]*big.Int, 2*groups)
			for j := range selector[o] {
				selector[o][j] = new(big.Int)
				if o == d.Owners-1 && j%2 == h {
					selector[o][j].SetInt64(1)
				}
			}
		}
		name := fmt.Sprintf("initial-count/%d", h)
		totals[h] = chain.Product(t, shares, chain.IntegerFactors(selector), alpha, pow2(64), "response-counts", name).Int64()
	}
	logits := make([]pqlInterval, 2)
	for h, y := range totals {
		v, err := laplacePublicLog(big.NewRat(y, int64(n/2)-y))
		logits[h] = pqlAround(v, err)
	}
	half := pqlPoint(big.NewRat(1, 2))
	beta := []pqlInterval{logits[0].add(logits[1]).mul(half), logits[1].sub(logits[0]).mul(half)}
	modes := make([][]value, d.Owners)
	for o, s := range r.sessions {
		modes[o] = make([]value, groups)
		for j := range modes[o] {
			modes[o][j] = s.public(new(big.Int))
		}
	}
	modeErrors := make([]*big.Rat, groups)
	for j := range modeErrors {
		modeErrors[j] = new(big.Rat)
	}
	serial := 0
	release := func(graphs []*numericGraph, outputs [][]int, inputs [][][]value) ([]pqlInterval, [][][]value) {
		width := len(outputs[0])
		names := p.Releases[serial : serial+width]
		serial += width
		got := make([][][]byte, d.Owners)
		private := make([][][]value, d.Owners)
		for _, g := range graphs {
			if e := g.fits(p); e != nil {
				t.Fatal(e)
			}
		}
		r.run(t, func(o int, s *Session) error {
			label := fmt.Sprintf("pql-eval/%d", serial)
			if e := s.Begin(label); e != nil {
				return e
			}
			sum := make([]value, width)
			for k := range sum {
				sum[k] = s.public(new(big.Int))
			}
			private[o] = make([][]value, groups)
			for j, g := range graphs {
				v, e := g.evaluateInputs(s, fmt.Sprintf("%s/g%d", label, j), inputs[o][j], outputs[j])
				if e != nil {
					return e
				}
				private[o][j] = v
				for k := range v {
					sum[k] = s.plus(sum[k], v[k])
				}
			}
			for k, v := range sum {
				s.store(names[k], v)
			}
			if e := s.Check(label); e != nil {
				return e
			}
			var e error
			got[o], e = s.Release(names)
			return e
		})
		values := make([]pqlInterval, width)
		field := r.sessions[0].field
		for k := range values {
			z := new(big.Int)
			err := new(big.Rat)
			for o := range got {
				v, e := field.Decode(got[o][k])
				if e != nil {
					t.Fatal(e)
				}
				z.Add(z, v)
			}
			z.Mod(z, field.prime)
			if z.Cmp(new(big.Int).Rsh(new(big.Int).Set(field.prime), 1)) > 0 {
				z.Sub(z, field.prime)
			}
			for j, g := range graphs {
				err.Add(err, g.bound(outputs[j][k]).Error())
			}
			values[k] = pqlAround(new(big.Rat).SetFrac(z, pow2(laplaceFraction)), err)
		}
		return values, private
	}
	var sigma, tau pqlInterval
	var covariance []pqlInterval
	trace := []map[string]any{}
	stopped := false
	for pass := 0; pass < 10; pass++ {
		previous := beta
		band := new(big.Rat)
		for _, v := range beta {
			band.Add(band, new(big.Rat).Add(new(big.Rat).Abs(v.center()), v.errorAt(v.center())))
		}
		if band.Cmp(big.NewRat(1, 8)) > 0 {
			t.Fatal("PQL coefficient box")
		}
		stats := make([][][]value, d.Owners)
		for o := range stats {
			stats[o] = make([][]value, groups)
		}
		errs := make([][]*big.Rat, groups)
		for j, c := range counts {
			g, out := pqlWorking(t, 2*c[0], previous, modeErrors[j])
			if e := g.fits(p); e != nil {
				t.Fatal(e)
			}
			errs[j] = make([]*big.Rat, 5)
			for k, x := range out {
				errs[j][k] = g.bound(x).Error()
			}
			readyName := p.Releases[serial]
			serial++
			r.run(t, func(o int, s *Session) error {
				label := fmt.Sprintf("working/%d/%d", pass, j)
				if e := s.Begin(label); e != nil {
					return e
				}
				var e error
				stats[o][j], e = g.evaluateInputs(s, label, []value{s.values[fmt.Sprintf("y%d/0", j)], s.values[fmt.Sprintf("y%d/1", j)], modes[o][j]}, out)
				if e != nil {
					return e
				}
				if e = s.Check(label); e != nil {
					return e
				}
				s.store(readyName, s.public(new(big.Int)))
				_, e = s.Release([]string{readyName})
				return e
			})
		}
		at := big.NewRat(1, 32)
		converged := false
		var evaluated []pqlInterval
		for iter := 0; iter < 24; iter++ {
			graphs := make([]*numericGraph, groups)
			out := make([][]int, groups)
			for j, c := range counts {
				graphs[j], out[j] = pqlProfile(t, 2*c[0], at, errs[j])
			}
			evaluated, _ = release(graphs, out, stats)
			_, _, gradient, hessian, _ := pqlSolve(t, evaluated, n)
			if hessian.lo.Sign() <= 0 {
				t.Fatal("PQL profile curvature is not positive")
			}
			delta := new(big.Rat).Quo(gradient.center(), hessian.center())
			size := math.Abs(toFloat(delta))
			t.Logf("PQL general pass=%d inner=%d tau=%.12g step=%.3g", pass, iter, toFloat(at), size)
			if size < 1e-32 {
				radius := new(big.Rat).Quo(new(big.Rat).Mul(big.NewRat(4, 1), new(big.Rat).Add(new(big.Rat).Abs(gradient.center()), gradient.errorAt(gradient.center()))), hessian.lo)
				// On the declared box, W<=n/4, V^-1 has positive denominators,
				// lambda_min(X'V^-1 X)>=n/(6*(1+n/4)), SSE>=3*n/4.
				// Differentiating the Woodbury rational formulas three times is bounded
				// by 2^40*n^6. Use twice that bound for the interval's Hessian variation.
				lipschitz := new(big.Rat).SetInt(new(big.Int).Mul(pow2(41), new(big.Int).Exp(big.NewInt(int64(n)), big.NewInt(6), nil)))
				if new(big.Rat).Mul(lipschitz, radius).Cmp(new(big.Rat).Quo(hessian.lo, big.NewRat(2, 1))) >= 0 {
					t.Fatal("PQL profile root enclosure unresolved")
				}
				tau = pqlAround(at, radius)
				if tau.lo.Sign() <= 0 || tau.hi.Cmp(big.NewRat(1, 9)) > 0 {
					t.Fatal("PQL variance-ratio box")
				}
				// The global moment derivatives enclose the evaluation's change over the
				// root ball using their exact displayed derivative enclosures.
				for k := 0; k < 6; k++ {
					error := new(big.Rat).Mul(new(big.Rat).Add(new(big.Rat).Abs(evaluated[6+k].center()), evaluated[6+k].errorAt(evaluated[6+k].center())), radius)
					error.Add(error, new(big.Rat).Mul(lipschitz, new(big.Rat).Mul(radius, radius)))
					evaluated[k] = pqlAround(evaluated[k].center(), new(big.Rat).Add(evaluated[k].errorAt(evaluated[k].center()), error))
				}
				beta, sigma, _, _, covariance = pqlSolve(t, evaluated, n)
				converged = true
				break
			}
			for size > 0.05 || new(big.Rat).Sub(at, delta).Sign() <= 0 || new(big.Rat).Sub(at, delta).Cmp(big.NewRat(1, 9)) >= 0 {
				delta.Quo(delta, big.NewRat(2, 1))
				size /= 2
			}
			at.Sub(at, delta)
			at.SetFrac(roundRat(at, laplaceFraction), pow2(laplaceFraction))
		}
		if !converged {
			t.Fatal("PQL ML working fit did not converge")
		}
		band.SetInt64(0)
		for _, v := range beta {
			band.Add(band, new(big.Rat).Add(new(big.Rat).Abs(v.center()), v.errorAt(v.center())))
		}
		if band.Cmp(big.NewRat(1, 8)) > 0 {
			t.Fatal("PQL updated coefficient box")
		}
		graphs := make([]*numericGraph, groups)
		out := make([][]int, groups)
		inputs := make([][][]value, d.Owners)
		for o := range inputs {
			inputs[o] = make([][]value, groups)
			for j := 0; j < groups; j++ {
				inputs[o][j] = []value{stats[o][j][0], stats[o][j][1], stats[o][j][2], modes[o][j]}
			}
		}
		// Evaluate/store modes privately; release only the aggregate stop criterion.
		for j, c := range counts {
			graphs[j], out[j] = pqlUpdate(t, 2*c[0], tau, beta, previous, errs[j], modeErrors[j])
		}
		names := p.Releases[serial : serial+1]
		serial++
		got := make([][][]byte, d.Owners)
		criterionError := new(big.Rat)
		for j, g := range graphs {
			if e := g.fits(p); e != nil {
				t.Fatal(e)
			}
			criterionError.Add(criterionError, g.bound(out[j][1]).Error())
			modeErrors[j] = g.bound(out[j][0]).Error()
		}
		r.run(t, func(o int, s *Session) error {
			label := fmt.Sprintf("pql-update/%d", pass)
			if e := s.Begin(label); e != nil {
				return e
			}
			sum := s.public(new(big.Int))
			for j, g := range graphs {
				v, e := g.evaluateInputs(s, fmt.Sprintf("%s/g%d", label, j), inputs[o][j], out[j])
				if e != nil {
					return e
				}
				modes[o][j] = v[0]
				sum = s.plus(sum, v[1])
			}
			s.store(names[0], sum)
			if e := s.Check(label); e != nil {
				return e
			}
			var e error
			got[o], e = s.Release(names)
			return e
		})
		z := new(big.Int)
		field := r.sessions[0].field
		for o := range got {
			v, e := field.Decode(got[o][0])
			if e != nil {
				t.Fatal(e)
			}
			z.Add(z, v)
		}
		z.Mod(z, field.prime)
		if z.Cmp(new(big.Int).Rsh(new(big.Int).Set(field.prime), 1)) > 0 {
			z.Sub(z, field.prime)
		}
		criterion := pqlAround(new(big.Rat).SetFrac(z, pow2(laplaceFraction)), criterionError)
		trace = append(trace, map[string]any{"pass": pass + 1, "criterion_lower": criterion.lo.RatString(), "criterion_upper": criterion.hi.RatString()})
		if criterion.hi.Sign() < 0 {
			stopped = true
			break
		}
		if criterion.lo.Sign() <= 0 {
			t.Fatal("PQL outer stopping decision unresolved")
		}
	}
	if !stopped {
		t.Fatal("PQL outer iteration exhausted")
	}
	coefficients := make([]float64, 2)
	variances := []float64{toFloat(tau.mul(sigma).center()), toFloat(sigma.center())}
	ses := make([]float64, 2)
	ce, seError := new(big.Rat), new(big.Rat)
	for j, v := range beta {
		coefficients[j] = toFloat(v.center())
	}
	for _, v := range append(beta, tau.mul(sigma), sigma) {
		err := v.errorAt(new(big.Rat).SetFloat64(toFloat(v.center())))
		if err.Cmp(ce) > 0 {
			ce.Set(err)
		}
	}
	for j, v := range covariance {
		ses[j] = math.Sqrt(toFloat(v.center()))
		z := new(big.Rat).SetFloat64(ses[j])
		err := new(big.Rat).Quo(v.errorAt(new(big.Rat).Mul(z, z)), z)
		if err.Cmp(seError) > 0 {
			seError.Set(err)
		}
	}
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: new(big.Rat), StandardError: new(big.Rat), Objective: new(big.Rat)}
	}
	components["solver-conditioning"] = fixed.ErrorComponent{Coefficient: ce, StandardError: seError, Objective: new(big.Rat)}
	cert, e := fixed.Assemble(components, new(big.Rat))
	if e != nil || !cert.Complete || !cert.Pass {
		t.Fatal("PQL finite-fit certificate", e, cert)
	}
	result := map[string]any{"family": "binomial-pql-unequal", "n": n, "owners": d.Owners, "coefficients": coefficients, "variance_components": variances, "se": ses, "loglik": nil, "objective_defined": false, "certificate": cert, "chain": chain.Measurement(), "engine_peer_bytes": r.count.Bytes, "engine_rounds": r.count.Rounds, "passes": len(trace), "stopping_trace": trace, "preprocessing": "dealer", "test_dealer_entry": true, "whole_fit_certificate": true, "production_release": false, "guard_integrated": false, "wall_seconds": time.Since(start).Seconds(), "released_group_values": false, "scope": "unequal binomial groups; paired signed covariate strata; interior ML variance ratio; synthetic entry; general private admission pending"}
	encoded, _ := json.Marshal(result)
	if e = os.WriteFile(os.Getenv("DSVERT_P5_PQL_GENERAL_OUTPUT"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
}

// With |eta|<=7/8 and q in [1/3,2/3], the group-stratum working
// response eta+(q-mu)/(mu*(1-mu)) is in [-1,1]. Its extrema are at
// q endpoints, eta endpoints, eta=0 or eta=logit(q); symmetry reduces
// the largest endpoint to q=2/3, eta=-7/8. This certifies the mode box:
// tau<=1/9, W<=18 and |beta|_1<=1/8 give |b|<=(2/3)*(9/8)=3/4.
func TestPQLWorkingResponseBox(t *testing.T) {
	eta := big.NewRat(-7, 8)
	v, e := transcendentalReference(eta, "exp")
	ex := pqlAround(v, e)
	one := pqlPoint(big.NewRat(1, 1))
	mu := ex.div(t, one.add(ex))
	w := mu.mul(one.sub(mu))
	z := pqlPoint(eta).add(pqlPoint(big.NewRat(2, 3)).sub(mu).div(t, w))
	if z.hi.Cmp(big.NewRat(1, 1)) >= 0 {
		t.Fatal("working response endpoint enclosure")
	}
	// The interior stationary value is logit(2/3)=log(2)<1.
	l, le := laplacePublicLog(big.NewRat(2, 1))
	if new(big.Rat).Add(l, le).Cmp(big.NewRat(1, 1)) >= 0 {
		t.Fatal("working response stationary enclosure")
	}
}

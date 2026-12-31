//go:build dsvert_p5_test

package mpc

// Balanced binomial PQL fixture. Symmetric, equally sized groups make the
// weighted random-intercept ML fit algebraic; this is not a general lme solver.
// Only global working moments cross the release boundary. Group predictors,
// means, weights and working responses remain protected.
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

// Exact rational intervals for the public postprocessing of released totals.
// These enclose the finite PQL algorithm, including its stopping decision;
// they do not assert that PQL maximizes the GLMM likelihood.
type pqlInterval struct{ lo, hi *big.Rat }

func pqlPoint(x *big.Rat) pqlInterval { return pqlInterval{new(big.Rat).Set(x), new(big.Rat).Set(x)} }
func pqlAround(x, e *big.Rat) pqlInterval {
	return pqlInterval{new(big.Rat).Sub(x, e), new(big.Rat).Add(x, e)}
}
func (a pqlInterval) add(b pqlInterval) pqlInterval {
	return pqlInterval{new(big.Rat).Add(a.lo, b.lo), new(big.Rat).Add(a.hi, b.hi)}
}
func (a pqlInterval) neg() pqlInterval {
	return pqlInterval{new(big.Rat).Neg(a.hi), new(big.Rat).Neg(a.lo)}
}
func (a pqlInterval) sub(b pqlInterval) pqlInterval { return a.add(b.neg()) }
func (a pqlInterval) mul(b pqlInterval) pqlInterval {
	v := []*big.Rat{new(big.Rat).Mul(a.lo, b.lo), new(big.Rat).Mul(a.lo, b.hi), new(big.Rat).Mul(a.hi, b.lo), new(big.Rat).Mul(a.hi, b.hi)}
	lo, hi := new(big.Rat).Set(v[0]), new(big.Rat).Set(v[0])
	for _, x := range v[1:] {
		if x.Cmp(lo) < 0 {
			lo.Set(x)
		}
		if x.Cmp(hi) > 0 {
			hi.Set(x)
		}
	}
	return pqlInterval{lo, hi}
}
func (a pqlInterval) div(t *testing.T, b pqlInterval) pqlInterval {
	t.Helper()
	if b.lo.Sign() <= 0 {
		t.Fatal("PQL interval denominator reaches zero")
	}
	return a.mul(pqlInterval{new(big.Rat).Inv(b.hi), new(big.Rat).Inv(b.lo)})
}
func (a pqlInterval) center() *big.Rat {
	x := new(big.Rat).Quo(new(big.Rat).Add(a.lo, a.hi), big.NewRat(2, 1))
	return new(big.Rat).SetFrac(roundRat(x, laplaceFraction), pow2(laplaceFraction))
}
func (a pqlInterval) errorAt(x *big.Rat) *big.Rat {
	l := new(big.Rat).Abs(new(big.Rat).Sub(x, a.lo))
	h := new(big.Rat).Abs(new(big.Rat).Sub(x, a.hi))
	if h.Cmp(l) > 0 {
		l.Set(h)
	}
	return laplaceError(l)
}

func pqlGraph(t *testing.T, c, cError *big.Rat) (*numericGraph, []int) {
	t.Helper()
	if c.Sign() < 0 || c.Cmp(big.NewRat(4, 1)) >= 0 || cError.Cmp(fixed.ULP(32)) > 0 {
		t.Fatal("PQL fixture predictor domain")
	}
	f := laplaceFraction
	g := &numericGraph{fraction: f}
	pub := func(x *big.Rat) int { return g.public(x, f) }
	mul := func(a, b int) int { return laplaceCompress(g, g.product(a, b)) }
	rebound := func(x int, lo, hi *big.Rat) int {
		b, _ := fixed.New(lo, hi, laplaceError(g.bound(x).Error()), f)
		return g.rebound(x, b)
	}
	y := g.node(numericNode{op: "input", bound: exactBound(big.NewRat(24, 1), big.NewRat(40, 1), 0)})
	q := mul(y, pub(big.NewRat(1, 64)))
	d := g.sub(q, pub(big.NewRat(1, 2)))
	coefficient := pub(c)
	b, _ := fixed.New(c, c, new(big.Rat).Add(g.bound(coefficient).Error(), cError), f)
	coefficient = g.rebound(coefficient, b)
	eta := mul(coefficient, d)
	ex := laplaceUnary(t, g, eta, "exp")
	one := pub(big.NewRat(1, 1))
	mu := mul(ex, g.inverse(g.add(one, ex), 9))
	mu = rebound(mu, big.NewRat(1, 3), big.NewRat(2, 3))
	w := mul(mu, g.sub(one, mu))
	w = rebound(w, big.NewRat(1, 5), big.NewRat(1, 4))
	inv := g.inverse(w, 9)
	z := g.add(eta, mul(g.sub(q, mu), inv))
	// Each group's within-response variance is q(1-q). The ML residual
	// dispersion is n/(n-1) times q(1-q)/w in this balanced design.
	sigma := mul(pub(big.NewRat(64, 63)), mul(mul(q, g.sub(one, q)), inv))
	outputs := []int{w, sigma, mul(z, z), mul(z, d), z}
	g.output = outputs[0]
	if g.err != nil {
		t.Fatal(g.err)
	}
	return g, outputs
}

func TestPQLFitFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_PQL_INPUT")
	if path == "" {
		t.Skip("explicit balanced PQL fixture")
	}
	start := time.Now()
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var D struct {
		Y      []int64
		Group  []int
		Owners int
		Family string
	}
	if e = decodeDesignFixture(data, &D); e != nil {
		t.Fatal(e)
	}
	if D.Owners < 2 || D.Owners > 3 || D.Family != "binomial" || len(D.Y) != 256 || len(D.Group) != 256 {
		t.Fatal("balanced PQL fixture shape")
	}
	counts, sums := make([]int, 4), make([]int64, 4)
	for i, y := range D.Y {
		j := D.Group[i]
		if j < 0 || j >= 4 || y < 0 || y > 1 {
			t.Fatal("balanced PQL fixture row")
		}
		counts[j]++
		sums[j] += y
	}
	total := int64(0)
	for j, n := range counts {
		if n != 64 || (sums[j] != 24 && sums[j] != 40) {
			t.Fatal("balanced PQL fixture symmetry")
		}
		total += sums[j]
	}
	if total != 128 {
		t.Fatal("balanced PQL fixture centering")
	}
	p := testPlan(D.Owners)
	p.Family, p.MemoryBytes = "balanced-binomial-pql", 256<<20
	p.Wires, p.Releases, p.Exits = nil, nil, nil
	for j := 0; j < 4; j++ {
		p.Wires = append(p.Wires, Wire{Name: fmt.Sprintf("y%d", j), Op: "input", Owner: p.Owners[D.Owners-1], Bound: "40"})
	}
	for pass := 0; pass < 10; pass++ {
		for j := 0; j < 5; j++ {
			name := fmt.Sprintf("pql%d/total%d", pass, j)
			p.Wires = append(p.Wires, Wire{Name: name, Op: "input", Owner: p.Owners[0], Fraction: laplaceFraction, Bound: pow2(laplaceFraction + 20).String()})
			p.Releases = append(p.Releases, name)
		}
	}
	p.Wires = append(p.Wires, Wire{Name: "pql-internal-bound", Op: "input", Owner: p.Owners[0], Bound: pow2(4*laplaceFraction + 64).String()})
	p, e = p.WithSizedField()
	if e != nil {
		t.Fatal(e)
	}
	r := newCoxRunner(t, p, "dealer", "")
	defer r.Close()
	chain := cross.NewSyntheticShares(t, D.Owners, 4, pow2(64))
	terms := make([][][]*big.Int, 64)
	for k := range terms {
		terms[k] = make([][]*big.Int, D.Owners)
		for o := range terms[k] {
			terms[k][o] = make([]*big.Int, 4)
			for j := range terms[k][o] {
				terms[k][o][j] = big.NewInt(1)
			}
		}
	}
	positions := make([]int, 4)
	for i, y := range D.Y {
		j := D.Group[i]
		terms[positions[j]][D.Owners-1][j] = big.NewInt(y)
		positions[j]++
	}
	shares, a := chain.Convert(t, terms)
	ys := chain.DealerTotalsForTest(t, shares, a, pow2(64))
	for j, y := range ys {
		r.entry(t, fmt.Sprintf("y%d", j), y)
	}
	c := pqlPoint(new(big.Rat))
	var variance, sigma, beta, fixedVariance pqlInterval
	passes, stopped := 0, false
	trace := []map[string]any{}
	for pass := 0; pass < 10; pass++ {
		center := c.center()
		g, outputs := pqlGraph(t, center, c.errorAt(center))
		if e = g.fits(p); e != nil {
			t.Fatal(e)
		}
		got := make([][][]byte, D.Owners)
		releases := p.Releases[5*pass : 5*(pass+1)]
		r.run(t, func(o int, s *Session) error {
			label := fmt.Sprintf("pql%d", pass)
			if e := s.Begin(label); e != nil {
				return e
			}
			totals := make([]value, 5)
			for j := range totals {
				totals[j] = s.public(new(big.Int))
			}
			for j := 0; j < 4; j++ {
				v, e := g.evaluateOutputs(s, fmt.Sprintf("%s/group%d", label, j), s.values[fmt.Sprintf("y%d", j)], outputs)
				if e != nil {
					return e
				}
				for k := range v {
					totals[k] = s.plus(totals[k], v[k])
				}
				clearValues(v)
			}
			for j, v := range totals {
				s.store(releases[j], v)
			}
			if e := s.Check(label); e != nil {
				return e
			}
			var e error
			got[o], e = s.Release(releases)
			return e
		})
		mean := make([]pqlInterval, 5)
		for j := range mean {
			z := new(big.Int)
			field := r.sessions[0].field
			for o := range got {
				z = field.add(z, new(big.Int).SetBytes(got[o][j]))
			}
			z, _ = field.Signed(z)
			x := new(big.Rat).SetFrac(z, new(big.Int).Mul(big.NewInt(4), pow2(laplaceFraction)))
			mean[j] = pqlAround(x, g.bound(outputs[j]).Error())
		}
		w := mean[0]
		sigma, beta = mean[1], mean[4]
		variance = mean[2].sub(sigma.div(t, w.mul(pqlPoint(big.NewRat(64, 1)))))
		if variance.lo.Sign() <= 0 {
			t.Fatal("PQL fixture variance boundary")
		}
		fixedVariance = mean[2].mul(pqlPoint(big.NewRat(64, 255)))
		next := mean[3].mul(pqlPoint(big.NewRat(64, 1))).mul(variance).div(t, mean[2])
		diff := next.sub(c)
		// Squaring an interval that straddles zero needs a zero lower bound.
		squared := diff.mul(diff)
		if diff.lo.Sign() <= 0 && diff.hi.Sign() >= 0 {
			squared.lo.SetInt64(0)
		}
		criterion := squared.sub(next.mul(next).mul(pqlPoint(big.NewRat(1, 1000000))))
		passes = pass + 1
		trace = append(trace, map[string]any{"pass": passes, "criterion_lower": criterion.lo.RatString(), "criterion_upper": criterion.hi.RatString()})
		t.Logf("PQL owners=%d pass=%d variance=%.12g elapsed=%.3fs", D.Owners, passes, toFloat(variance.center()), time.Since(start).Seconds())
		if criterion.hi.Sign() < 0 {
			stopped = true
			break
		}
		if criterion.lo.Sign() <= 0 {
			t.Fatal("PQL stopping decision unresolved by enclosure")
		}
		// Compress only the interval representation, outward, before carrying it
		// to the next graph. This bounds rational numerator growth.
		nextCenter := next.center()
		c = pqlAround(nextCenter, next.errorAt(nextCenter))
	}
	if !stopped {
		t.Fatal("PQL fixture exhausted glmmPQL's iteration limit")
	}
	coefficientError := new(big.Rat)
	coefficients := make([]float64, 3)
	for j, v := range []pqlInterval{beta, variance, sigma} {
		coefficients[j] = toFloat(v.center())
		err := v.errorAt(new(big.Rat).SetFloat64(coefficients[j]))
		if err.Cmp(coefficientError) > 0 {
			coefficientError.Set(err)
		}
	}
	se := math.Sqrt(toFloat(fixedVariance.center()))
	seRat := new(big.Rat).SetFloat64(se)
	// |sqrt(x)-s| = |x-s*s|/(sqrt(x)+s) <= |x-s*s|/s.
	seError := new(big.Rat).Quo(fixedVariance.errorAt(new(big.Rat).Mul(seRat, seRat)), seRat)
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: new(big.Rat), StandardError: new(big.Rat), Objective: new(big.Rat)}
	}
	components["solver-conditioning"] = fixed.ErrorComponent{Coefficient: coefficientError, StandardError: seError, Objective: new(big.Rat)}
	cert, e := fixed.Assemble(components, new(big.Rat))
	if e != nil || !cert.Pass || !cert.Complete {
		t.Fatal("PQL finite-iteration certificate", e)
	}
	result := map[string]any{"family": "binomial-pql", "owners": D.Owners, "n": 256, "groups": 4, "coefficients": coefficients[:1], "variance_components": coefficients[1:], "se": []float64{se}, "loglik": nil, "objective_defined": false, "certificate": cert, "stopping_trace": trace, "passes": passes, "chain": chain.Measurement(), "engine_peer_bytes": r.count.Bytes, "engine_rounds": r.count.Rounds, "wall_seconds": time.Since(start).Seconds(), "test_dealer_entry": true, "preprocessing": "dealer", "released_group_values": false, "whole_fit_certificate": true, "production_release": false, "guard_integrated": false, "scope": "balanced symmetric binomial random-intercept PQL; finite ML working-fit sequence; synthetic entry; general lme, admission and influence guard pending"}
	encoded, _ := json.Marshal(result)
	if e = os.WriteFile(os.Getenv("DSVERT_P5_PQL_OUTPUT"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
}

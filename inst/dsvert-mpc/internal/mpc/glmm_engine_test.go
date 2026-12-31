//go:build dsvert_p5_test

package mpc

// Step-27 conditional Laplace kernel. The fixed effects and precision are
// supplied, not estimated here. Its certificate is NOT a whole-fit certificate.
import (
	"encoding/json"
	"fmt"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math"
	"math/big"
	"os"
	"testing"
	"time"
)

const glmmFraction uint = 96
const glmmSteps = 8

type glmmData struct {
	Slope  []int64
	Y      []int64
	Group  []int
	Owners int
	Family string
	Beta   float64
}

// Splice the existing certified Aly-Smart/series graph, retaining its input
// perturbation bound and every intermediate truncation and field bound.
func glmmRoundError(x *big.Rat) *big.Rat {
	s := new(big.Rat).Mul(x, new(big.Rat).SetInt(pow2(120)))
	q, r := new(big.Int).QuoRem(s.Num(), s.Denom(), new(big.Int))
	if r.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return new(big.Rat).SetFrac(q, pow2(120))
}
func glmmUnary(t *testing.T, g *numericGraph, x int, op string) int {
	t.Helper()
	b := g.bound(x)
	lo, _ := b.Range()
	in := Wire{Name: "x", Op: "input", Fraction: b.Fraction(), Bound: b.IntegerBound().String(), ErrorBound: glmmRoundError(b.Error()).RatString()}
	if op == "log" {
		// The log graph acts on the represented input. Its lower endpoint
		// must include upstream error, just as IntegerBound includes it above.
		lower := new(big.Rat).Sub(lo, glmmRoundError(b.Error()))
		if lower.Sign() <= 0 {
			t.Fatal("log input uncertainty reaches zero")
		}
		lower.Mul(lower, new(big.Rat).SetInt(pow2(b.Fraction())))
		in.Minimum = new(big.Int).Quo(lower.Num(), lower.Denom()).String()
	}
	out := Wire{Name: "v", Op: op, Inputs: []string{"x"}, Fraction: g.fraction, Steps: 9, Terms: 64}
	sub, err := transcendentalGraph(in, out, 256<<20)
	if err != nil {
		t.Fatal(err)
	}
	offset := len(g.nodes)
	for _, node := range sub.nodes {
		if node.op == "input" {
			node.op = "alias"
			node.a = x
		} else {
			node.a += offset
			if node.op == "add" || node.op == "mul" {
				node.b += offset
			}
		}
		g.nodes = append(g.nodes, node)
	}
	index := offset + sub.output
	bound := g.bound(index)
	lo, hi := bound.Range()
	bounded, _ := fixed.New(lo, hi, glmmRoundError(bound.Error()), g.fraction)
	return g.rebound(index, bounded)
}
func glmmGraph(t *testing.T, family string, beta float64) (*numericGraph, *big.Rat) {
	t.Helper()
	f := glmmFraction
	g := &numericGraph{fraction: f}
	in, _ := fixed.New(big.NewRat(0, 1), big.NewRat(9, 1), new(big.Rat), 0)
	y := g.node(numericNode{op: "input", bound: in})
	// The input count is exactly integral; multiply by the public dyadic unit.
	y = g.mul(y, g.public(big.NewRat(1, 1), f))
	mode := g.public(new(big.Rat), f)
	b := g.public(new(big.Rat).SetFloat64(beta), f)
	lambda := g.public(big.NewRat(16, 1), f)
	n := g.public(big.NewRat(3, 1), f)
	rebind := func(x int, lo, hi *big.Rat) int {
		v, _ := fixed.New(lo, hi, glmmRoundError(g.bound(x).Error()), f)
		return g.rebound(x, v)
	}
	evaluate := func(mode int) (eta, ex, mu, h int) {
		eta = g.add(b, mode)
		ex = glmmUnary(t, g, eta, "exp")
		mu = ex
		variance := ex
		if family == "binomial" {
			den := g.add(g.public(big.NewRat(1, 1), f), ex)
			mu = g.product(ex, g.inverse(den, 9))
			mu = rebind(mu, big.NewRat(0, 1), big.NewRat(1, 1))
			variance = g.product(mu, g.sub(g.public(big.NewRat(1, 1), f), mu))
			variance = rebind(variance, big.NewRat(0, 1), big.NewRat(1, 4))
		}
		h = g.add(lambda, g.product(n, variance))
		h = rebind(h, big.NewRat(16, 1), big.NewRat(28, 1))
		return
	}
	for step := 0; step < glmmSteps; step++ {
		_, _, mu, h := evaluate(mode)
		score := g.sub(g.sub(y, g.product(n, mu)), g.product(lambda, mode))
		mode = g.add(mode, g.product(score, g.inverse(h, 9)))
		mode = rebind(mode, big.NewRat(-1, 1), big.NewRat(1, 1))
	}
	eta, ex, _, h := evaluate(mode)
	normalizer := ex
	if family == "binomial" {
		normalizer = glmmUnary(t, g, g.add(g.public(big.NewRat(1, 1), f), ex), "log")
	}
	ll := g.sub(g.sub(g.product(y, eta), g.product(n, normalizer)), g.product(g.public(big.NewRat(8, 1), f), g.product(mode, mode)))
	ll = g.add(ll, g.product(g.public(big.NewRat(1, 2), f), g.sub(glmmUnary(t, g, lambda, "log"), glmmUnary(t, g, h, "log"))))
	g.output = ll
	if g.err != nil {
		t.Fatal(g.err)
	}
	// |score(0)|<=9 and H>=16 imply |b*|<=9/16. On |eta|<=5/4,
	// |H'|<=12, so e_next<=3e^2/8. The first iterate has magnitude
	// <=9/16+3(9/16)^2/8<1; later errors decrease, keeping every
	// exact iterate in [-1,1]. The weaker e0<=1 gives this tail.
	modeTail := new(big.Rat).Mul(big.NewRat(8, 3), geeRatPow(big.NewRat(3, 8), (1<<glmmSteps)-1))
	// |d Laplace / db| <= 40 on this box, including log H.
	err := new(big.Rat).Add(g.bound(ll).Error(), new(big.Rat).Mul(big.NewRat(40, 1), modeTail))
	return g, err
}
func TestGLMMLaplaceFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_GLMM_INPUT")
	if path == "" {
		t.Skip("explicit conditional Laplace fixture")
	}
	start := time.Now()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var D glmmData
	if err = json.Unmarshal(data, &D); err != nil {
		t.Fatal(err)
	}
	if D.Owners < 2 || D.Owners > 3 || len(D.Y) != len(D.Group) || len(D.Y) == 0 || D.Beta < -0.25 || D.Beta > .25 || (D.Family != "binomial" && D.Family != "poisson") {
		t.Fatal("GLMM fixture domain")
	}
	groups := 0
	for i, y := range D.Y {
		if y < 0 || y > 3 || (D.Family == "binomial" && y > 1) || D.Group[i] < 0 {
			t.Fatal("GLMM fixture response")
		}
		groups = max(groups, D.Group[i]+1)
	}
	counts := make([]int, groups)
	for _, g := range D.Group {
		counts[g]++
	}
	for _, n := range counts {
		if n != 3 {
			t.Fatal("GLMM fixture requires three-person groups")
		}
	}
	g, perGroupError := glmmGraph(t, D.Family, D.Beta)
	p := testPlan(D.Owners)
	p.Family = "conditional-laplace"
	p.MemoryBytes = 256 << 20
	p.Wires = nil
	p.Exits = nil
	p.Releases = []string{"likelihood"}
	p.Prime = new(big.Int).Sub(pow2(521), big.NewInt(1)).String()
	for j := 0; j < groups; j++ {
		p.Wires = append(p.Wires, Wire{Name: fmt.Sprintf("y%d", j), Op: "input", Owner: p.Owners[D.Owners-1], Bound: "9"})
	}
	p.Wires = append(p.Wires, Wire{Name: "factorial", Op: "input", Owner: p.Owners[D.Owners-1], Bound: pow2(glmmFraction + 20).String(), Fraction: glmmFraction})
	p.Wires = append(p.Wires, Wire{Name: "likelihood", Op: "input", Owner: p.Owners[D.Owners-1], Bound: pow2(glmmFraction + 20).String(), Fraction: glmmFraction})
	if err = g.fits(p); err != nil {
		t.Fatal(err)
	}
	runner := newCoxRunner(t, p, "dealer", "")
	chain := cross.NewSyntheticShares(t, D.Owners, 1, pow2(2*glmmFraction+32))
	terms := make([][][]*big.Int, 3)
	for r := range terms {
		terms[r] = make([][]*big.Int, D.Owners)
		for o := range terms[r] {
			terms[r][o] = make([]*big.Int, groups)
			for j := range terms[r][o] {
				terms[r][o][j] = big.NewInt(1)
			}
		}
	}
	positions := make([]int, groups)
	factorial := new(big.Rat)
	factorialError := new(big.Rat)
	for i, y := range D.Y {
		j := D.Group[i]
		terms[positions[j]][D.Owners-1][j] = big.NewInt(y)
		positions[j]++
		if D.Family == "poisson" {
			v, e := transcendentalReference(new(big.Rat).SetInt(new(big.Int).MulRange(1, y)), "log")
			factorial.Add(factorial, v)
			factorialError.Add(factorialError, e)
		}
	}
	sums, a := chain.Convert(t, terms)
	ys := chain.DealerTotalsForTest(t, sums, a, pow2(2*glmmFraction+32))
	runner.run(t, func(_ int, s *Session) error { return s.Begin("conditional-laplace") })
	for j, y := range ys {
		runner.entry(t, fmt.Sprintf("y%d", j), y)
	}
	runner.entry(t, "factorial", roundRat(factorial, glmmFraction))
	got := make([][][]byte, D.Owners)
	runner.run(t, func(owner int, s *Session) error {
		sum := s.public(new(big.Int))
		for j := 0; j < groups; j++ {
			v, e := g.evaluate(s, fmt.Sprintf("group%d", j), s.values[fmt.Sprintf("y%d", j)])
			if e != nil {
				return e
			}
			sum = s.plus(sum, v)
		}
		// Synthetic dealer entry for the outcome owner's log-factorial total.
		// It is already an aggregate; no per-group likelihood or mode is released.
		sum = s.minus(sum, s.values["factorial"])
		s.store("likelihood", sum)
		if e := s.Check("conditional-laplace"); e != nil {
			return e
		}
		var e error
		got[owner], e = s.Release(p.Releases)
		return e
	})
	field, _ := NewField(p.Prime)
	parts := make([][]byte, D.Owners)
	for o := range parts {
		parts[o] = got[o][0]
	}
	ll, releaseError, err := field.Reconstruct(parts, glmmFraction)
	if err != nil {
		t.Fatal(err)
	}
	errorBound := new(big.Rat).Mul(big.NewRat(int64(groups), 1), perGroupError)
	errorBound.Add(errorBound, factorialError)
	errorBound.Add(errorBound, fixed.ULP(glmmFraction))
	errorBound.Add(errorBound, releaseError)
	if errorBound.Cmp(big.NewRat(1, 100000000)) >= 0 {
		t.Fatal("conditional Laplace certificate exceeds budget", errorBound.FloatString(16))
	}
	result := map[string]any{"family": D.Family, "owners": D.Owners, "n": len(D.Y), "groups": groups, "loglik": ll, "absolute_error_bound": errorBound.RatString(), "absolute_error_upper": math.Nextafter(toFloat(errorBound), math.Inf(1)), "steps": glmmSteps, "fraction": glmmFraction, "chain": chain.Measurement(), "engine_peer_bytes": runner.count.Bytes, "engine_rounds": runner.count.Rounds, "wall_seconds": time.Since(start).Seconds(), "test_dealer_entry": true, "preprocessing": "dealer", "released_group_values": false, "production_release": false, "whole_fit_certificate": false, "scope": "conditional Laplace objective at supplied beta and precision=16; no outer fit or fit certificate"}
	encoded, _ := json.Marshal(result)
	if err = os.WriteFile(os.Getenv("DSVERT_P5_GLMM_OUTPUT"), encoded, 0600); err != nil {
		t.Fatal(err)
	}
}

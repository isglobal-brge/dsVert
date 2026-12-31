//go:build dsvert_p5_test

package mpc

// A full, interior random-intercept Laplace fit in synthetic owner states.
// The entry dealer is explicit; only aggregate objective/score/information
// leave the engine. This is not a registered model endpoint.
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

const laplaceFraction uint = 192

func laplaceError(x *big.Rat) *big.Rat {
	s := new(big.Rat).Mul(x, new(big.Rat).SetInt(pow2(512)))
	q, r := new(big.Int).QuoRem(s.Num(), s.Denom(), new(big.Int))
	if r.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return new(big.Rat).SetFrac(q, pow2(512))
}

// Preserve the historical 512-bit outward error grid at f<=192. Larger
// synthetic compilers increase the error grid along with arithmetic precision.
func laplaceGraphError(g *numericGraph, x *big.Rat) *big.Rat {
	bits := max(uint(512), 2*g.fraction+64)
	z := new(big.Rat).Mul(x, new(big.Rat).SetInt(pow2(bits)))
	q, r := new(big.Int).QuoRem(z.Num(), z.Denom(), new(big.Int))
	if r.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return new(big.Rat).SetFrac(q, pow2(bits))
}

func laplaceCompress(g *numericGraph, x int) int {
	b := g.bound(x)
	lo, hi := b.Range()
	v, e := fixed.New(lo, hi, laplaceGraphError(g, b.Error()), b.Fraction())
	if e != nil {
		g.err = e
	}
	return g.rebound(x, v)
}
func laplacePolynomial(g *numericGraph, x int, p []*big.Rat) int {
	if g.fraction > 192 {
		// Block Horner: reuse powers and accumulate public-coefficient products
		// before rescaling. The same polynomial and tail remain in force.
		a := generalGraph{g: g}
		width := 1
		for width*width < len(p) {
			width++
		}
		powers := make([]int, width+1)
		powers[0], powers[1] = a.number(1), x
		for j := 2; j <= width; j++ {
			powers[j] = a.mul(powers[j-1], x)
		}
		y := a.number(0)
		for block := (len(p) - 1) / width; block >= 0; block-- {
			coefficients := make([]int, min(width, len(p)-block*width))
			for j := range coefficients {
				coefficients[j] = g.public(p[block*width+j], g.fraction)
			}
			v := a.dot(coefficients, powers[:len(coefficients)])
			y = a.add(a.mul(y, powers[width]), v)
		}
		return y
	}
	y := g.public(p[len(p)-1], g.fraction)
	for i := len(p) - 2; i >= 0; i-- {
		y = laplaceCompress(g, g.add(laplaceCompress(g, g.product(y, x)), g.public(p[i], g.fraction)))
	}
	return y
}

// Direct bounded series avoid integer range reduction for this public box.
// Taylor's integral remainder and the atanh geometric tail cover every input.
func laplacePublicLog(x *big.Rat) (*big.Rat, *big.Rat) {
	exponent := ceilLog2(x)
	normalized := new(big.Rat).Mul(x, rat2(-exponent))
	v, e := transcendentalReference(normalized, "log")
	ln2, le := fixed.LogTwoPrecision(laplaceFraction + 64)
	v.Add(v, new(big.Rat).Mul(big.NewRat(int64(exponent), 1), ln2))
	e.Add(e, new(big.Rat).Mul(new(big.Rat).Abs(big.NewRat(int64(exponent), 1)), le))
	return v, e
}
func laplaceUnary(t *testing.T, g *numericGraph, x int, op string) int {
	t.Helper()
	b := g.bound(x)
	lo, hi := b.Range()
	var out int
	tail := new(big.Rat)
	if op == "exp" {
		magnitude := new(big.Rat).Abs(lo)
		if hi.Cmp(magnitude) > 0 {
			magnitude.Set(hi)
		}
		if magnitude.Cmp(big.NewRat(17, 16)) > 0 {
			t.Fatal("Laplace exponential series domain")
		}
		degree := 64
		if g.fraction > 192 {
			// Extra terms follow the public precision and predictor band.
			factorial := big.NewInt(1)
			for k := int64(2); k <= 65; k++ {
				factorial.Mul(factorial, big.NewInt(k))
			}
			bound := new(big.Rat).Quo(new(big.Rat).Mul(big.NewRat(9, 1), geeRatPow(magnitude, 65)), new(big.Rat).SetInt(factorial))
			for bound.Cmp(fixed.ULP(g.fraction+32)) > 0 {
				degree++
				bound.Mul(bound, magnitude)
				bound.Quo(bound, big.NewRat(int64(degree+1), 1))
			}
		}
		coefficients := make([]*big.Rat, degree+1)
		factorial := big.NewInt(1)
		for i := range coefficients {
			if i > 0 {
				factorial.Mul(factorial, big.NewInt(int64(i)))
			}
			coefficients[i] = new(big.Rat).SetFrac(big.NewInt(1), new(big.Int).Set(factorial))
		}
		out = laplacePolynomial(g, x, coefficients)
		tail.Quo(new(big.Rat).Mul(big.NewRat(9, 1), geeRatPow(magnitude, degree+1)), new(big.Rat).SetInt(new(big.Int).Mul(factorial, big.NewInt(int64(degree+1)))))
		// exp([-17/16,17/16]) lies inside [1/3,3].
		lo, hi = big.NewRat(1, 3), big.NewRat(3, 1)
	} else if op == "log" {
		if lo.Sign() <= 0 {
			t.Fatal("Laplace logarithm domain")
		}
		center := new(big.Rat).Quo(new(big.Rat).Add(lo, hi), big.NewRat(2, 1))
		c := g.public(center, g.fraction)
		z := g.product(g.sub(x, c), g.inverse(g.add(x, c), 9))
		q := new(big.Rat).Quo(new(big.Rat).Sub(center, lo), new(big.Rat).Add(center, lo))
		zb, _ := fixed.New(new(big.Rat).Neg(q), q, laplaceGraphError(g, g.bound(z).Error()), g.fraction)
		z = g.rebound(z, zb)
		z2 := g.product(z, z)
		coefficients := make([]*big.Rat, 96)
		for i := range coefficients {
			coefficients[i] = big.NewRat(2, int64(2*i+1))
		}
		value, err := laplacePublicLog(center)
		out = g.add(g.public(value, g.fraction), g.product(z, laplacePolynomial(g, z2, coefficients)))
		tail.Quo(new(big.Rat).Mul(big.NewRat(2, 1), geeRatPow(q, 193)), new(big.Rat).Mul(big.NewRat(193, 1), new(big.Rat).Sub(big.NewRat(1, 1), new(big.Rat).Mul(q, q))))
		tail.Add(tail, err)
		lo, hi = g.bound(out).Range()
	} else {
		t.Fatal("unknown Laplace unary operation")
	}
	error := laplaceGraphError(g, new(big.Rat).Add(g.bound(out).Error(), tail))
	result, _ := fixed.New(lo, hi, error, g.fraction)
	return g.rebound(out, result)
}

func laplaceGraph(t *testing.T, family string, beta, variance *big.Rat) (*numericGraph, []int, []*big.Rat) {
	t.Helper()
	f := laplaceFraction
	if new(big.Rat).Abs(beta).Cmp(big.NewRat(1, 16)) > 0 || variance.Cmp(big.NewRat(1, 128)) < 0 || variance.Cmp(big.NewRat(1, 16)) > 0 {
		t.Fatal("Laplace fixture parameter box")
	}
	g := &numericGraph{fraction: f}
	pub := func(v *big.Rat) int { return g.public(v, f) }
	scale := func(k int64, x int) int { return g.mul(g.public(big.NewRat(k, 1), 0), x) }
	mul := func(a, b int) int { return laplaceCompress(g, g.product(a, b)) }
	rebound := func(x int, lo, hi *big.Rat) int {
		b, _ := fixed.New(lo, hi, laplaceError(g.bound(x).Error()), f)
		return g.rebound(x, b)
	}
	yl, yh := int64(24), int64(40)
	bl, bh := big.NewRat(-1, 1), big.NewRat(1, 1)
	if family == "poisson" {
		yl, yh = 52, 76
		bl, bh = big.NewRat(-5, 8), big.NewRat(5, 8)
	}
	y := g.node(numericNode{op: "input", bound: exactBound(big.NewRat(yl, 1), big.NewRat(yh, 1), 0)})
	y = mul(y, pub(big.NewRat(1, 1)))
	b := pub(beta)
	l := new(big.Rat).Inv(variance)
	lambda := pub(l)
	one := pub(big.NewRat(1, 1))
	mode := pub(new(big.Rat))
	var eta, mu, w, w1, w2, h int
	evaluate := func() {
		eta = g.add(b, mode)
		mu = laplaceUnary(t, g, eta, "exp")
		if family == "binomial" {
			mu = mul(mu, g.inverse(g.add(one, mu), 9))
			mu = rebound(mu, big.NewRat(0, 1), big.NewRat(1, 1))
			w = mul(mu, g.sub(one, mu))
			w = rebound(w, big.NewRat(0, 1), big.NewRat(1, 4))
			w1 = mul(w, g.sub(one, scale(2, mu)))
			w2 = mul(w, g.add(g.sub(one, scale(6, mu)), scale(6, mul(mu, mu))))
			h = rebound(g.add(lambda, scale(64, w)), l, new(big.Rat).Add(l, big.NewRat(16, 1)))
		} else {
			mu = rebound(mu, big.NewRat(1, 2), big.NewRat(2, 1))
			w, w1, w2 = mu, mu, mu
			h = rebound(g.add(lambda, scale(64, w)), new(big.Rat).Add(l, big.NewRat(32, 1)), new(big.Rat).Add(l, big.NewRat(128, 1)))
		}
	}
	for i := 0; i < 8; i++ {
		evaluate()
		score := g.sub(g.sub(y, scale(64, mu)), mul(lambda, mode))
		mode = rebound(g.add(mode, mul(score, g.inverse(h, 9))), bl, bh)
	}
	evaluate()
	inv := g.inverse(h, 9)
	inv2 := mul(inv, inv)
	eb := mul(lambda, inv)
	el := g.neg(mul(mode, inv))
	bb := g.sub(eb, one)
	hb := scale(64, mul(w1, eb))
	hl := g.add(one, scale(64, mul(w1, el)))
	ebb := g.neg(scale(64, mul(mul(w1, mul(eb, eb)), inv)))
	ebl := g.sub(inv, mul(mul(lambda, hl), inv2))
	ell := mul(mul(mode, g.add(one, hl)), inv2)
	hbb := scale(64, g.add(mul(w2, mul(eb, eb)), mul(w1, ebb)))
	hbl := scale(64, g.add(mul(w2, mul(eb, el)), mul(w1, ebl)))
	hll := scale(64, g.add(mul(w2, mul(el, el)), mul(w1, ell)))
	half := func(x int) int { return g.shift(x, 1) }
	loghess := func(a, c, d int) int { return half(g.sub(mul(a, inv), mul(mul(c, d), inv2))) }
	sb := g.sub(mul(lambda, mode), half(mul(hb, inv)))
	sl := g.sub(half(g.sub(pub(variance), mul(mode, mode))), half(mul(hl, inv)))
	lbb := g.sub(mul(lambda, bb), loghess(hbb, hb, hb))
	lbl := g.sub(g.add(mode, mul(lambda, el)), loghess(hbl, hb, hl))
	lll := g.sub(g.sub(g.neg(mul(mode, el)), half(pub(new(big.Rat).Mul(variance, variance)))), loghess(hll, hl, hl))
	l2, l3, l4 := new(big.Rat).Mul(l, l), new(big.Rat), new(big.Rat)
	l3.Mul(l2, l)
	l4.Mul(l2, l2)
	sv := g.neg(mul(pub(l2), sl))
	ibb := g.neg(lbb)
	ibv := mul(pub(l2), lbl)
	ivv := g.neg(g.add(mul(pub(l4), lll), scale(2, mul(pub(l3), sl))))
	normalizer := mu
	if family == "binomial" {
		normalizer = laplaceUnary(t, g, g.add(one, laplaceUnary(t, g, eta, "exp")), "log")
	}
	ll := g.sub(g.sub(mul(y, eta), scale(64, normalizer)), half(mul(lambda, mul(mode, mode))))
	ll = g.add(ll, half(g.sub(laplaceUnary(t, g, lambda, "log"), laplaceUnary(t, g, h, "log"))))
	outputs := []int{ll, sb, sv, ibb, ibv, ivv}
	errors := make([]*big.Rat, len(outputs))
	// The whole-box Newton tail is <=2*2^-256 (see p5-numerics.md).
	// A 2^60 Lipschitz bound in the mode covers each displayed formula.
	modeError := new(big.Rat).SetFrac(big.NewInt(2), pow2(196))
	for i, j := range outputs {
		errors[i] = new(big.Rat).Add(g.bound(j).Error(), modeError)
	}
	g.output = ll
	if g.err != nil {
		t.Fatal(g.err)
	}
	return g, outputs, errors
}

func TestGLMMFitFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_GLMM_FIT_INPUT")
	if path == "" {
		t.Skip("explicit complete Laplace fixture")
	}
	start := time.Now()
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var D glmmFitData
	if e = decodeDesignFixture(data, &D); e != nil {
		t.Fatal(e)
	}
	if D.Owners < 2 || D.Owners > 3 || len(D.Y) != len(D.Group) || len(D.Y) == 0 || (D.Family != "binomial" && D.Family != "poisson") {
		t.Fatal("Laplace fit fixture shape")
	}
	slope := len(D.Slope) > 0
	if slope && (D.Family != "binomial" || len(D.Slope) != len(D.Y)) {
		t.Fatal("signed binomial random-slope fixture shape")
	}
	if slope {
		for _, x := range D.Slope {
			if x != -1 && x != 1 {
				t.Fatal("signed random-slope domain")
			}
		}
	}
	groups := 0
	for i, y := range D.Y {
		if D.Group[i] < 0 || y < 0 || y > 3 || (D.Family == "binomial" && y > 1) {
			t.Fatal("Laplace fit response")
		}
		groups = max(groups, D.Group[i]+1)
	}
	counts, sums := make([]int, groups), make([]int64, groups)
	factorial, factorialError := new(big.Rat), new(big.Rat)
	for i, y := range D.Y {
		counts[D.Group[i]]++
		transformed := y
		if slope && D.Slope[i] < 0 {
			transformed = 1 - y
		}
		sums[D.Group[i]] += transformed
		if D.Family == "poisson" {
			v, er := transcendentalReference(new(big.Rat).SetInt(new(big.Int).MulRange(1, y)), "log")
			factorial.Add(factorial, v)
			factorialError.Add(factorialError, er)
		}
	}
	for i, n := range counts {
		lo, hi := int64(24), int64(40)
		if D.Family == "poisson" {
			lo, hi = 52, 76
		}
		if n != 64 || sums[i] < lo || sums[i] > hi {
			t.Fatal("Laplace fit public group domain")
		}
	}
	p := testPlan(D.Owners)
	p.Family = "laplace-fit"
	p.MemoryBytes = 256 << 20
	p.Wires = nil
	p.Exits = nil
	p.Releases = nil
	p.Prime = new(big.Int).Sub(pow2(1279), big.NewInt(1)).String()
	for j := 0; j < groups; j++ {
		p.Wires = append(p.Wires, Wire{Name: fmt.Sprintf("y%d", j), Op: "input", Owner: p.Owners[D.Owners-1], Bound: "76"})
	}
	for pass := 0; pass < 16; pass++ {
		for j := 0; j < 6; j++ {
			name := fmt.Sprintf("pass%d/total%d", pass, j)
			p.Wires = append(p.Wires, Wire{Name: name, Op: "input", Owner: p.Owners[0], Fraction: laplaceFraction, Bound: pow2(laplaceFraction + 40).String()})
			p.Releases = append(p.Releases, name)
		}
	}
	// Goldschmidt squares its residual at fraction 2*f before rescaling.
	p.Wires = append(p.Wires, Wire{Name: "laplace-internal-bound", Op: "input", Owner: p.Owners[0], Bound: pow2(4*laplaceFraction + 64).String()})
	p, e = p.WithSizedField()
	if e != nil {
		t.Fatal(e)
	}
	r := newCoxRunner(t, p, "dealer", "")
	chain := cross.NewSyntheticShares(t, D.Owners, groups, pow2(64))
	terms := make([][][]*big.Int, 64)
	for k := range terms {
		terms[k] = make([][]*big.Int, D.Owners)
		for o := range terms[k] {
			terms[k][o] = make([]*big.Int, groups)
			for j := range terms[k][o] {
				terms[k][o][j] = big.NewInt(1)
			}
		}
	}
	position := make([]int, groups)
	for i, y := range D.Y {
		j := D.Group[i]
		if slope {
			// x and y belong to different owners. The chain forms the signed
			// response product; only its protected group total enters the dealer.
			terms[position[j]][0][j] = big.NewInt(D.Slope[i])
			terms[position[j]][D.Owners-1][j] = big.NewInt(2*y - 1)
		} else {
			terms[position[j]][D.Owners-1][j] = big.NewInt(y)
		}
		position[j]++
	}
	shares, a := chain.Convert(t, terms)
	ys := chain.DealerTotalsForTest(t, shares, a, pow2(64))
	t.Logf("Laplace entry complete after %.3fs", time.Since(start).Seconds())
	for j, y := range ys {
		if slope {
			y = new(big.Int).Add(y, big.NewInt(int64(counts[j])))
			if y.Bit(0) != 0 {
				t.Fatal("signed slope count parity")
			}
			y.Quo(y, big.NewInt(2))
		}
		r.entry(t, fmt.Sprintf("y%d", j), y)
	}
	theta := []*big.Rat{new(big.Rat), big.NewRat(1, 64)}
	if D.Family == "poisson" {
		// Fixed public start for this fixture; no private mode is released.
		theta = []*big.Rat{big.NewRat(-1, 128), big.NewRat(5, 256)}
	}
	var values, evalError []*big.Rat
	var info fixed.Matrix
	pass := 0
	for ; pass < 16; pass++ {
		g, outputs, errs := laplaceGraph(t, D.Family, theta[0], theta[1])
		t.Logf("Laplace graph pass=%d nodes=%d elapsed=%.3fs", pass, len(g.nodes), time.Since(start).Seconds())
		if e = g.fits(p); e != nil {
			t.Fatal(e)
		}
		got := make([][][]byte, D.Owners)
		releases := p.Releases[6*pass : 6*(pass+1)]
		r.run(t, func(o int, s *Session) error {
			label := fmt.Sprintf("laplace-fit/%d", pass)
			if e := s.Begin(label); e != nil {
				return e
			}
			totals := make([]value, 6)
			for j := range totals {
				totals[j] = s.public(new(big.Int))
			}
			for j := 0; j < groups; j++ {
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
		field, _ := NewField(p.Prime)
		values = make([]*big.Rat, 6)
		evalError = make([]*big.Rat, 6)
		for j := range values {
			parts := make([][]byte, D.Owners)
			for o := range parts {
				parts[o] = got[o][j]
			}
			z := new(big.Int)
			for _, part := range parts {
				v, e := field.Decode(part)
				if e != nil {
					t.Fatal(e)
				}
				z.Add(z, v)
			}
			z.Mod(z, field.prime)
			if z.Cmp(new(big.Int).Rsh(new(big.Int).Set(field.prime), 1)) > 0 {
				z.Sub(z, field.prime)
			}
			values[j] = new(big.Rat).SetFrac(z, pow2(laplaceFraction))
			evalError[j] = new(big.Rat).Mul(big.NewRat(int64(groups), 1), errs[j])
		}
		values[0].Sub(values[0], factorial)
		evalError[0].Add(evalError[0], factorialError)
		info = fixed.Matrix{{values[3], values[4]}, {values[4], values[5]}}
		det := new(big.Rat).Sub(new(big.Rat).Mul(values[3], values[5]), new(big.Rat).Mul(values[4], values[4]))
		if det.Sign() <= 0 || values[3].Sign() <= 0 {
			t.Fatal("Laplace information is not positive definite")
		}
		step := []*big.Rat{new(big.Rat).Quo(new(big.Rat).Sub(new(big.Rat).Mul(values[5], values[1]), new(big.Rat).Mul(values[4], values[2])), det), new(big.Rat).Quo(new(big.Rat).Sub(new(big.Rat).Mul(values[3], values[2]), new(big.Rat).Mul(values[4], values[1])), det)}
		size := math.Max(math.Abs(toFloat(step[0])), math.Abs(toFloat(step[1])))
		t.Logf("Laplace %s owners=%d pass=%d step=%g variance=%.12g", D.Family, D.Owners, pass, size, toFloat(theta[1]))
		if size < 1e-28 {
			break
		}
		// The signed-slope fixture accepts a Newton step when its public
		// destination stays in the already compiled box. No reference estimate
		// is used as a start; the same whole-fit certificate decides the result.
		outside := func() bool {
			b := new(big.Rat).Add(theta[0], step[0])
			v := new(big.Rat).Add(theta[1], step[1])
			return new(big.Rat).Abs(b).Cmp(big.NewRat(1, 16)) >= 0 || v.Cmp(big.NewRat(1, 128)) <= 0 || v.Cmp(big.NewRat(1, 16)) >= 0
		}
		for outside() || (!slope && (math.Abs(toFloat(step[0])) > 1.0/128 || math.Abs(toFloat(step[1])) > 1.0/128)) {
			for j := range step {
				step[j].Quo(step[j], big.NewRat(2, 1))
			}
		}
		for j := range theta {
			theta[j].Add(theta[j], step[j])
			theta[j].SetFrac(roundRat(theta[j], laplaceFraction), pow2(laplaceFraction))
		}
	}
	if pass == 16 {
		t.Fatal("Laplace outer optimizer did not converge")
	}
	inverse := multiInverse(info)
	matrixError := new(big.Rat)
	for _, i := range []int{3, 4, 5} {
		matrixError.Add(matrixError, evalError[i])
	}
	scoreError := new(big.Rat).Add(evalError[1], evalError[2])
	radius := new(big.Rat)
	for _, row := range inverse {
		v := new(big.Rat)
		for j, b := range row {
			v.Add(v, new(big.Rat).Mul(b, values[j+1]))
		}
		v.Abs(v)
		if v.Cmp(radius) > 0 {
			radius.Set(v)
		}
	}
	radius.Add(radius, new(big.Rat).Mul(geeMatrixNorm(inverse), scoreError))
	radius.Mul(radius, big.NewRat(4, 1))
	if radius.Cmp(fixed.ULP(180)) < 0 {
		radius.Set(fixed.ULP(180))
	}
	if new(big.Rat).Add(new(big.Rat).Abs(theta[0]), radius).Cmp(big.NewRat(1, 16)) >= 0 || new(big.Rat).Sub(theta[1], radius).Cmp(big.NewRat(1, 128)) <= 0 || new(big.Rat).Add(theta[1], radius).Cmp(big.NewRat(1, 16)) >= 0 {
		t.Fatal("Laplace certificate ball leaves parameter box")
	}
	variation := new(big.Rat).Mul(new(big.Rat).SetInt(new(big.Int).Mul(big.NewInt(int64(4*groups)), pow2(60))), radius)
	root, e := fixed.NonlinearCertificate(info, inverse, values[1:3], matrixError, scoreError, variation, radius)
	if e != nil {
		t.Fatal(e)
	}
	objectiveError, e := fixed.NonlinearObjectiveError(values[1:3], scoreError, new(big.Rat).SetInt(new(big.Int).Mul(big.NewInt(int64(groups)), pow2(60))), root.Coefficient, evalError[0])
	if e != nil {
		t.Fatal(e)
	}
	coeff, se := make([]float64, 2), make([]float64, 2)
	coefficientError, seError := new(big.Rat).Set(root.Coefficient), new(big.Rat).Set(root.StandardError)
	for j := range theta {
		coeff[j] = toFloat(theta[j])
		coefficientError.Add(coefficientError, new(big.Rat).Abs(new(big.Rat).Sub(theta[j], new(big.Rat).SetFloat64(coeff[j]))))
		se[j] = math.Sqrt(toFloat(inverse[j][j]))
		z := new(big.Rat).SetFloat64(se[j])
		seError.Add(seError, new(big.Rat).Quo(new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).Mul(z, z), inverse[j][j])), z))
	}
	objectiveError.Add(objectiveError, new(big.Rat).Abs(new(big.Rat).Sub(values[0], new(big.Rat).SetFloat64(toFloat(values[0])))))
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: new(big.Rat), StandardError: new(big.Rat), Objective: new(big.Rat)}
	}
	components["solver-conditioning"] = fixed.ErrorComponent{Coefficient: coefficientError, StandardError: seError, Objective: objectiveError}
	cert, e := fixed.Assemble(components, new(big.Rat).Abs(values[0]))
	if e != nil || !cert.Pass || !cert.Complete {
		t.Fatal("full Laplace certificate", e, cert)
	}
	result := map[string]any{"family": D.Family, "owners": D.Owners, "n": len(D.Y), "groups": groups, "coefficients": coeff[:1], "variance_components": coeff[1:], "se": se[:1], "variance_component_se": se[1:], "loglik": toFloat(values[0]), "certificate": cert, "chain": chain.Measurement(), "engine_peer_bytes": r.count.Bytes, "engine_rounds": r.count.Rounds, "passes": pass + 1, "wall_seconds": time.Since(start).Seconds(), "test_dealer_entry": true, "preprocessing": "dealer", "released_group_values": false, "whole_fit_certificate": true, "production_release": false, "guard_integrated": false, "scope": "interior random-intercept Laplace fit; synthetic entry; admission and influence guard pending"}
	if slope {
		result["random_slope"] = true
		result["scope"] = "signed binomial random-slope Laplace fit; y~0+x+(0+x|g); exact response reflection; synthetic entry; general slopes, admission and influence guard pending"
	}

	encoded, _ := json.Marshal(result)
	if e = os.WriteFile(os.Getenv("DSVERT_P5_GLMM_FIT_OUTPUT"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
}

func TestLaplaceGraphBounds(t *testing.T) {
	for _, family := range []string{"binomial", "poisson"} {
		start := time.Now()
		g, _, e := laplaceGraph(t, family, new(big.Rat), big.NewRat(1, 32))
		t.Logf("%s graph nodes=%d elapsed=%g", family, len(g.nodes), time.Since(start).Seconds())
		for i, v := range e {
			if v.Cmp(new(big.Rat).SetFrac(big.NewInt(1), pow2(80))) > 0 {
				t.Fatal("Laplace graph error", family, i, v.FloatString(60))
			}
		}
	}
}

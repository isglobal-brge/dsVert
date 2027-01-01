//go:build dsvert_p5_test

package mpc

// Tests-only dense protected algebra. Bounds describe the public synthetic
// design domain, never an observed private pivot. No worker dispatch uses it.
import (
	"fmt"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math/big"
	"testing"
)

type generalGraph struct {
	g *numericGraph
	t *testing.T
}

func (a generalGraph) number(x int64) int { return a.g.public(big.NewRat(x, 1), a.g.fraction) }

// Keep exact low-precision factors at their declared scale. Upscaling is an
// exact public multiplication; only products exceeding the working scale need
// the existing truncation operation.
func (a generalGraph) align(x int, fraction uint) int {
	f := a.g.bound(x).Fraction()
	if f == fraction {
		return x
	}
	if f > fraction {
		return laplaceCompress(a.g, a.g.cut(x, fraction))
	}
	return laplaceCompress(a.g, a.g.mul(a.g.public(big.NewRat(1, 1), fraction-f), x))
}
func (a generalGraph) mul(x, y int) int {
	for _, pair := range [][2]int{{x, y}, {y, x}} {
		node := a.g.nodes[pair[0]]
		if node.op == "constant" && node.bound.Error().Sign() == 0 {
			v := new(big.Rat).SetFrac(node.constant, pow2(node.bound.Fraction()))
			if v.Sign() == 0 {
				return a.number(0)
			}
			if v.Cmp(big.NewRat(1, 1)) == 0 {
				return pair[1]
			}
			// Exact dyadic constants need only their reduced denominator's bits.
			f := uint(v.Denom().BitLen() - 1)
			z := a.g.mul(a.g.public(v, f), pair[1])
			if a.g.bound(z).Fraction() > a.g.fraction {
				z = a.g.cut(z, a.g.fraction)
			}
			return laplaceCompress(a.g, z)
		}
	}
	z := a.g.mul(x, y)
	if a.g.bound(z).Fraction() > a.g.fraction {
		z = a.g.cut(z, a.g.fraction)
	}
	return laplaceCompress(a.g, z)
}
func (a generalGraph) add(x, y int) int {
	f := max(a.g.bound(x).Fraction(), a.g.bound(y).Fraction())
	return laplaceCompress(a.g, a.g.add(a.align(x, f), a.align(y, f)))
}
func (a generalGraph) sub(x, y int) int            { return a.add(x, a.g.neg(y)) }
func (a generalGraph) scale(x int, c *big.Rat) int { return a.mul(x, a.g.public(c, a.g.fraction)) }
func (a generalGraph) rangeOf(x int, lo, hi *big.Rat) int {
	b, _ := fixed.New(lo, hi, laplaceGraphError(a.g, a.g.bound(x).Error()), a.g.bound(x).Fraction())
	return a.g.rebound(x, b)
}

// Accumulate exact fixed-point products and rescale their sum once.
func (a generalGraph) dot(x, y []int) int {
	if len(x) != len(y) {
		a.t.Fatal("numerical dot-product shape")
	}
	if len(x) == 0 {
		return a.number(0)
	}
	terms := make([]int, 0, len(x))
	f := uint(0)
	for j := range x {
		product := a.g.mul(x[j], y[j])
		b := a.g.bound(product)
		if b.Magnitude().Sign() == 0 && b.Error().Sign() == 0 {
			continue
		}
		terms = append(terms, product)
		f = max(f, b.Fraction())
	}
	if len(terms) == 0 {
		return a.number(0)
	}
	sum := a.g.public(new(big.Rat), f)
	for _, v := range terms {
		sum = a.add(sum, a.align(v, f))
	}
	return a.align(sum, a.g.fraction)
}
func generalTranspose(x [][]int) [][]int {
	if len(x) == 0 {
		return nil
	}
	z := make([][]int, len(x[0]))
	for j := range z {
		z[j] = make([]int, len(x))
		for k := range x {
			z[j][k] = x[k][j]
		}
	}
	return z
}
func (a generalGraph) matVec(x [][]int, y []int) []int {
	z := make([]int, len(x))
	for j := range z {
		z[j] = a.dot(x[j], y)
	}
	return z
}
func (a generalGraph) matMul(x, y [][]int) [][]int {
	yt := generalTranspose(y)
	z := a.zeros(len(x), len(yt))
	for j := range z {
		for k := range z[j] {
			z[j][k] = a.dot(x[j], yt[k])
		}
	}
	return z
}
func (a generalGraph) zeros(n, m int) [][]int {
	z := make([][]int, n)
	for i := range z {
		z[i] = make([]int, m)
		for j := range z[i] {
			z[i][j] = a.number(0)
		}
	}
	return z
}

// A has spectrum in [lower,upper]. Every Schur complement has the same
// bounds; D is in [lower,upper], |L_ij| and |(L^-1)_ij| <= sqrt(upper/lower).
// The latter follows from A^-1=L^-T D^-1 L^-1 and ||A^-1||2<=1/lower.
// A deliberately larger rational bound avoids a rounded square root.
// All rebound operations retain propagated fixed-point errors.
func (a generalGraph) inverse(A [][]int, lower, upper *big.Rat) [][]int {
	n := len(A)
	L, U := a.zeros(n, n), a.zeros(n, n)
	d, di := make([]int, n), make([]int, n)
	ratio := new(big.Rat).Quo(upper, lower)
	b := big.NewRat(1, 1)
	for new(big.Rat).Mul(b, b).Cmp(ratio) < 0 {
		b.Mul(b, big.NewRat(2, 1))
	}
	neg := new(big.Rat).Neg(b)
	for i := 0; i < n; i++ {
		L[i][i] = a.number(1)
		for j := 0; j < i; j++ {
			v := A[i][j]
			for k := 0; k < j; k++ {
				v = a.sub(v, a.mul(a.mul(L[i][k], d[k]), L[j][k]))
			}
			L[i][j] = a.rangeOf(a.mul(v, di[j]), neg, b)
		}
		v := A[i][i]
		for k := 0; k < i; k++ {
			v = a.sub(v, a.mul(a.mul(L[i][k], L[i][k]), d[k]))
		}
		d[i] = a.rangeOf(v, lower, upper)
		// Number of squarings adapts to the public condition bound and precision.
		steps := uint(10 + max(0, ceilLog2(ratio)))
		di[i] = laplaceCompress(a.g, a.g.inverse(d[i], steps))
	}
	for j := 0; j < n; j++ {
		for i := 0; i < n; i++ {
			v := a.number(0)
			if i == j {
				v = a.number(1)
			}
			for k := 0; k < i; k++ {
				v = a.sub(v, a.mul(L[i][k], U[k][j]))
			}
			U[i][j] = a.rangeOf(v, neg, b)
		}
	}
	out := a.zeros(n, n)
	invbound := new(big.Rat).Inv(lower)
	for i := range out {
		for j := 0; j <= i; j++ {
			for k := 0; k < n; k++ {
				out[i][j] = a.add(out[i][j], a.mul(a.mul(U[k][i], di[k]), U[k][j]))
			}
			out[i][j] = a.rangeOf(out[i][j], new(big.Rat).Neg(invbound), invbound)
			out[j][i] = out[i][j]
		}
	}
	return out
}

// A bounded graph is immutable before owner sessions start. Entry is the
// existing explicit synthetic dealer. Only caller-selected aggregate outputs
// are reconstructed; matrices and row values are retained as shares.
type generalGuard struct {
	Leverage, Counts []int
	Minimum          []int64
}

func generalRun(t *testing.T, g *numericGraph, inputs []*big.Int, outputs []int, owners int, guards ...generalGuard) ([]*big.Rat, map[string]any) {
	t.Helper()
	if g.err != nil {
		t.Fatal(g.err)
	}
	p := testPlan(owners)
	p.Family = "general-numerical-kernel"
	p.Wires = nil
	p.Exits = nil
	p.Releases = nil
	p.MemoryBytes = 1 << 30
	maximum := big.NewInt(1)
	for _, node := range g.nodes {
		v := node.bound.IntegerBound()
		if v.Cmp(maximum) > 0 {
			maximum.Set(v)
		}
		if node.op == "cut" || node.op == "decompose" {
			v = pow2(node.k + 1)
			if v.Cmp(maximum) > 0 {
				maximum.Set(v)
			}
		}
	}
	if len(guards) > 0 {
		maximum.Lsh(maximum, 3)
		v := pow2(max(g.fraction+34, 66))
		if v.Cmp(maximum) > 0 {
			maximum.Set(v)
		}
	}
	for i := range inputs {
		p.Wires = append(p.Wires, Wire{Name: fmt.Sprintf("input/%d", i), Op: "input", Owner: p.Owners[i%owners], Fraction: g.fraction, Bound: maximum.String()})
	}
	// Entry and computation widths are solely graph-derived.
	p.Wires = append(p.Wires, Wire{Name: "internal", Op: "input", Owner: p.Owners[0], Bound: maximum.String()})
	for i, j := range outputs {
		name := fmt.Sprintf("output/%d", i)
		p.Releases = append(p.Releases, name)
		p.Wires = append(p.Wires, Wire{Name: name, Op: "input", Owner: p.Owners[0], Fraction: g.fraction, Bound: g.bound(j).IntegerBound().String()})
	}
	fitNames := append([]string(nil), p.Releases...)
	allOutputs := append([]int(nil), outputs...)
	guarded := len(guards) > 0
	if guarded {
		for _, node := range guards[0].Leverage {
			if g.bound(node).Error().Cmp(big.NewRat(1, 1000000)) >= 0 {
				t.Fatal("guard needs greater numerical precision")
			}
		}
	}
	if guarded {
		allOutputs = append(allOutputs, guards[0].Leverage...)
		allOutputs = append(allOutputs, guards[0].Counts...)
		p.Releases = append(p.Releases, "guard")
		p.Wires = append(p.Wires, Wire{Name: "guard", Op: "input", Owner: p.Owners[0], Bound: "1"})
	}
	var err error
	p, err = p.WithSizedField()
	if err != nil {
		t.Fatal(err)
	}
	if err = g.fits(p); err != nil {
		t.Fatal(err)
	}
	r := newCoxRunner(t, p, "dealer", "")
	defer r.Close()
	for i, x := range inputs {
		r.entry(t, fmt.Sprintf("input/%d", i), x)
	}
	got := make([][][]byte, owners)
	r.run(t, func(o int, s *Session) error {
		if e := s.Begin("general"); e != nil {
			return e
		}
		v := make([]value, len(inputs))
		for i := range v {
			v[i] = s.values[fmt.Sprintf("input/%d", i)]
		}
		z, e := g.evaluateInputs(s, "general", v, allOutputs)
		if e != nil {
			return e
		}
		for i, name := range fitNames {
			s.store(name, z[i])
		}
		if guarded {
			pass, e := generalGuardBit(s, g, z[len(outputs):], guards[0])
			if e != nil {
				return e
			}
			s.store("guard", pass)
		}
		if e = s.Check("general"); e != nil {
			return e
		}
		names := fitNames
		if guarded {
			names = []string{"guard"}
		}
		got[o], e = s.Release(names)
		return e
	})
	metrics := map[string]any{"engine_peer_bytes": r.count.Bytes, "engine_rounds": r.count.Rounds, "nodes": len(g.nodes), "fraction": g.fraction, "test_dealer_entry": true, "preprocessing": "dealer"}
	if guarded {
		bit := new(big.Int)
		for _, v := range got {
			bit.Add(bit, new(big.Int).SetBytes(v[0]))
		}
		bit.Mod(bit, r.sessions[0].field.prime)
		if !bit.IsInt64() || bit.Int64() < 0 || bit.Int64() > 1 {
			t.Fatal("guard bit")
		}
		metrics["guard_pass"] = bit.Sign() == 1
		metrics["guard_released_bits"] = 1
		metrics["M_released"] = false
		if bit.Sign() == 0 {
			return nil, metrics
		}
		r.run(t, func(o int, s *Session) error {
			if e := s.Begin("fit-release"); e != nil {
				return e
			}
			if e := s.Check("fit-release"); e != nil {
				return e
			}
			var e error
			got[o], e = s.Release(fitNames)
			return e
		})
		metrics["engine_peer_bytes"], metrics["engine_rounds"] = r.count.Bytes, r.count.Rounds
	}
	values := make([]*big.Rat, len(outputs))
	for j := range values {
		v := new(big.Int)
		for o := range got {
			v.Add(v, new(big.Int).SetBytes(got[o][j]))
		}
		v.Mod(v, r.sessions[0].field.prime)
		v, _ = r.sessions[0].field.Signed(v)
		values[j] = new(big.Rat).SetFrac(v, pow2(g.fraction))
	}
	return values, metrics
}

func generalOutputBounds(t *testing.T, g *numericGraph, outputs []int, values []*big.Rat) ([]float64, []string) {
	t.Helper()
	v := make([]float64, len(outputs))
	bounds := make([]string, len(outputs))
	for i, j := range outputs {
		v[i] = toFloat(values[i])
		e := new(big.Rat).Add(g.bound(j).Error(), new(big.Rat).Abs(new(big.Rat).Sub(values[i], new(big.Rat).SetFloat64(v[i]))))
		if e.Cmp(big.NewRat(1, 100000000)) >= 0 {
			t.Fatalf("kernel output %d requires greater precision: %g", i, toFloat(e))
		}
		bounds[i] = e.RatString()
	}
	return v, bounds
}

func TestGeneralMatrixInverse(t *testing.T) {
	g := &numericGraph{fraction: 192}
	a := generalGraph{g, t}
	A := a.zeros(3, 3)
	v := []int64{5, 1, 2, 1, 4, 0, 2, 0, 6}
	inputs := make([]*big.Int, 9)
	for i := range A {
		for j := range A[i] {
			k := 3*i + j
			A[i][j] = pqlGraphInput(g, k, big.NewRat(-8, 1), big.NewRat(8, 1), new(big.Rat))
			inputs[k] = new(big.Int).Mul(big.NewInt(v[k]), pow2(g.fraction))
		}
	}
	inv := a.inverse(A, big.NewRat(1, 1), big.NewRat(16, 1))
	outputs := []int{}
	for _, row := range inv {
		outputs = append(outputs, row...)
	}
	values, _ := generalRun(t, g, inputs, outputs, 2)
	exact := mixedZeros(3, 3, 0)
	for i := range exact {
		for j := range exact[i] {
			exact[i][j] = mixedNumber(v[3*i+j], 0)
		}
	}
	ref, _ := mixedInverse(t, exact)
	for i := range inv {
		for j, k := range inv[i] {
			want := ref[i][j].v
			err := new(big.Rat).Add(g.bound(k).Error(), want.errorAt(want.center()))
			if new(big.Rat).Abs(new(big.Rat).Sub(values[3*i+j], want.center())).Cmp(err) > 0 {
				t.Fatal("protected inverse enclosure")
			}
		}
	}
	_, _ = generalOutputBounds(t, g, outputs, values)
}

// Step 36 fallback: sum the largest four person-level leverages inside the
// engine. Each is rounded upward by its certified numerical error. Only one
// combined admission/influence bit is released before any fitted quantity.
func generalGuardBit(s *Session, g *numericGraph, z []value, guard generalGuard) (value, error) {
	top := make([]value, 4)
	for i := range top {
		top[i] = s.public(new(big.Int))
	}
	for i, node := range guard.Leverage {
		const guardFraction uint = 32
		errorScaled := new(big.Rat).Mul(g.bound(node).Error(), new(big.Rat).SetInt(pow2(guardFraction)))
		margin := new(big.Int).Quo(errorScaled.Num(), errorScaled.Denom())
		margin.Add(margin, big.NewInt(2))
		v, e := s.cut(fmt.Sprintf("guard/truncate/%d", i), z[i], uint(g.bound(node).IntegerBound().BitLen()+2), g.fraction-guardFraction)
		if e != nil {
			return value{}, e
		}
		v = s.plus(v, s.public(margin))
		width := uint(64)

		for j := range top {
			delta := s.minus(v, top[j])
			bit, e := s.ltzValue(fmt.Sprintf("guard/%d/%d", i, j), s.minus(top[j], v), width)
			if e != nil {
				return value{}, e
			}
			product, e := s.products(fmt.Sprintf("guard/select/%d/%d", i, j), []value{bit}, []value{delta})
			if e != nil {
				return value{}, e
			}
			top[j] = s.plus(top[j], product[0])
			v = s.minus(v, product[0])
		}
	}
	total := s.public(new(big.Int))
	for _, v := range top {
		total = s.plus(total, v)
	}
	pass, e := s.ltzValue("guard/top-four", s.minus(total, s.public(pow2(31))), 64)
	if e != nil {
		return value{}, e
	}
	for i, node := range guard.Counts {
		// Counts are entered bits and exact integer sums, encoded at scale 2^f.
		if g.bound(node).Error().Sign() != 0 {
			return value{}, fmt.Errorf("admission count is not exact")
		}
		fail, e := s.ltzValue(fmt.Sprintf("guard/count/%d", i), s.minus(z[len(guard.Leverage)+i], s.public(new(big.Int).Mul(big.NewInt(guard.Minimum[i]), pow2(g.fraction)))), g.fraction+32)
		if e != nil {
			return value{}, e
		}
		v, e := s.products(fmt.Sprintf("guard/admit/%d", i), []value{pass}, []value{s.minus(s.public(big.NewInt(1)), fail)})
		if e != nil {
			return value{}, e
		}
		pass = v[0]
	}
	return pass, nil
}

func TestGeneralPersonGuardBoundary(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for _, tc := range []struct {
			name  string
			n     int
			count int64
			pass  bool
		}{{"ordinary", 32, 8, true}, {"strict equality", 16, 8, false}, {"rare class", 32, 1, false}} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, owners), func(t *testing.T) {
				g := &numericGraph{fraction: 96}
				a := generalGraph{g, t}
				guard := generalGuard{Minimum: []int64{5}}
				for i := 0; i < tc.n; i++ {
					guard.Leverage = append(guard.Leverage, g.public(big.NewRat(2, int64(tc.n)), g.fraction))
				}
				guard.Counts = []int{a.number(tc.count)}
				v, m := generalRun(t, g, nil, []int{a.number(7)}, owners, guard)
				if m["guard_pass"] != tc.pass || m["M_released"] != false || m["guard_released_bits"] != 1 {
					t.Fatal("guard decision contract", m)
				}
				if tc.pass {
					if len(v) != 1 || v[0].Cmp(big.NewRat(7, 1)) != 0 {
						t.Fatal("admitted result")
					}
				} else if len(v) != 0 {
					t.Fatal("refused guard released a fitted quantity")
				}
			})
		}
	}
}

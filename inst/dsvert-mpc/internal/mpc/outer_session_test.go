//go:build dsvert_p5_test

package mpc

// Tests-only resident numerical graphs. Uses the existing session operations;
// no protocol, preprocessing backend, admission rule or endpoint is changed.
import (
	"fmt"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math/big"
	"testing"
)

type outerSession struct {
	t        *testing.T
	r        *coxRunner
	fraction uint
	serial   int
}
type outerCondition struct {
	node         int
	lower, upper *big.Rat
}

func newOuterSession(t *testing.T, owners int, fraction uint, entries []*big.Int, inputFractions []uint) *outerSession {
	p := testPlan(owners)
	p.Family = "outer-mixed-numerical-fixture"
	p.MemoryBytes = 1 << 30
	p.Wires = nil
	p.Exits = nil
	p.Releases = nil
	maximum := pow2(2*fraction + 256)
	for j := range entries {
		p.Wires = append(p.Wires, Wire{Name: fmt.Sprintf("input/%d", j), Op: "input", Owner: p.Owners[j%owners], Fraction: inputFractions[j], Bound: maximum.String()})
	}
	for j := 0; j < 6000; j++ {
		name := fmt.Sprintf("total/%d", j)
		p.Wires = append(p.Wires, Wire{Name: name, Op: "input", Owner: p.Owners[0], Fraction: fraction, Bound: maximum.String()})
		p.Releases = append(p.Releases, name)
	}
	var e error
	p, e = p.WithSizedField()
	if e != nil {
		t.Fatal(e)
	}
	r := newCoxRunner(t, p, "dealer", "")
	for j, v := range entries {
		r.entry(t, fmt.Sprintf("input/%d", j), v)
	}
	return &outerSession{t, r, fraction, 0}
}
func (r *outerSession) inputs(count int) [][]value {
	z := make([][]value, len(r.r.sessions))
	for o, s := range r.r.sessions {
		z[o] = make([]value, count)
		for j := range z[o] {
			z[o][j] = s.values[fmt.Sprintf("input/%d", j)]
		}
	}
	return z
}

// Condition decisions include outward graph errors. Only their conjunction is
// opened. A failed numerical domain/convergence condition releases no totals.
// Private outputs remain live shares in these same sessions.
func (r *outerSession) evaluate(g *numericGraph, inputs [][]value, private, public []int, conditions []outerCondition) ([][]value, []pqlInterval, bool) {
	t := r.t
	if e := g.fits(r.r.sessions[0].plan); e != nil {
		t.Fatal(e)
	}
	out := append(append([]int(nil), private...), public...)
	for _, c := range conditions {
		out = append(out, c.node)
	}
	if len(out) == 0 {
		t.Fatal("outer empty graph")
	}
	if r.serial+len(public)+1 > len(r.r.sessions[0].plan.Releases) {
		t.Fatal("outer synthetic release schedule exhausted")
	}
	names := r.r.sessions[0].plan.Releases[r.serial : r.serial+len(public)+1]
	r.serial += len(public) + 1
	got := make([][][]byte, len(inputs))
	saved := make([][]value, len(inputs))
	label := fmt.Sprintf("outer/%d", r.serial)
	r.r.run(t, func(o int, s *Session) error {
		if e := s.Begin(label); e != nil {
			return e
		}
		v, e := g.evaluateInputs(s, label, inputs[o], out)
		if e != nil {
			return e
		}
		saved[o] = v[:len(private)]
		pass := s.public(big.NewInt(1))
		for j, c := range conditions {
			x := v[len(private)+len(public)+j]
			err := g.bound(c.node).Error()
			width := uint(g.bound(c.node).IntegerBound().BitLen() + 3)
			for k, b := range []*big.Rat{c.lower, c.upper} {
				if b == nil {
					continue
				}
				threshold := new(big.Rat).Set(b)
				if k == 0 {
					threshold.Add(threshold, err)
				} else {
					threshold.Sub(threshold, err)
				}
				scaled := new(big.Rat).Mul(threshold, new(big.Rat).SetInt(pow2(g.bound(c.node).Fraction())))
				integer := new(big.Int).Quo(scaled.Num(), scaled.Denom())
				if k == 0 {
					integer.Add(integer, big.NewInt(2))
				} else {
					integer.Sub(integer, big.NewInt(2))
				}
				delta := s.minus(s.public(integer), x)
				if k == 1 {
					delta = s.minus(x, s.public(integer))
				}
				ok, e := s.ltzValue(fmt.Sprintf("%s/condition/%d/%d", label, j, k), delta, width)
				if e != nil {
					return e
				}
				z, e := s.products(fmt.Sprintf("%s/pass/%d/%d", label, j, k), []value{pass}, []value{ok})
				if e != nil {
					return e
				}
				pass = z[0]
			}
		}
		s.store(names[0], pass)
		for j := range public {
			s.store(names[j+1], v[len(private)+j])
		}
		if e = s.Check(label); e != nil {
			return e
		}
		got[o], e = s.Release(names[:1])
		return e
	})
	field := r.r.sessions[0].field
	bit := new(big.Int)
	for _, v := range got {
		bit.Add(bit, new(big.Int).SetBytes(v[0]))
	}
	bit.Mod(bit, field.prime)
	if bit.Cmp(big.NewInt(1)) != 0 {
		for _, v := range saved {
			clearValues(v)
		}
		return nil, nil, false
	}
	if len(public) == 0 {
		return saved, nil, true
	}
	r.r.run(t, func(o int, s *Session) error {
		if e := s.Begin(label + "/totals"); e != nil {
			return e
		}
		if e := s.Check(label + "/totals"); e != nil {
			return e
		}
		var e error
		got[o], e = s.Release(names[1:])
		return e
	})
	result := make([]pqlInterval, len(public))
	for j, node := range public {
		v := new(big.Int)
		for o := range got {
			v.Add(v, new(big.Int).SetBytes(got[o][j]))
		}
		v.Mod(v, field.prime)
		v, _ = field.Signed(v)
		result[j] = pqlAround(new(big.Rat).SetFrac(v, pow2(g.fraction)), g.bound(node).Error())
	}
	return saved, result, true
}

func TestOuterDyadicScales(t *testing.T) {
	for _, owners := range []int{2, 3} {
		g := &numericGraph{fraction: 128}
		a := generalGraph{g, t}
		b, _ := fixed.New(big.NewRat(1, 8), big.NewRat(3, 4), new(big.Rat), 3)
		x := g.node(numericNode{op: "input", a: 0, bound: b})
		y := g.node(numericNode{op: "input", a: 1, bound: b})
		v := a.align(a.add(a.mul(x, y), a.scale(x, big.NewRat(1, 2))), 128)
		for _, n := range g.nodes {
			if n.op == "cut" {
				t.Fatal("exact dyadic algebra was truncated")
			}
		}
		inverse := outerReciprocal(g, x)
		r := newOuterSession(t, owners, 128, []*big.Int{big.NewInt(1), big.NewInt(3)}, []uint{3, 3})
		_, values, ok := r.evaluate(g, r.inputs(2), nil, []int{v, inverse}, nil)
		r.r.Close()
		if !ok {
			t.Fatal("dyadic fixture")
		}
		for j, want := range []*big.Rat{big.NewRat(7, 64), big.NewRat(8, 1)} {
			if values[j].lo.Cmp(want) > 0 || values[j].hi.Cmp(want) < 0 {
				t.Fatal("dyadic or Newton numerical enclosure", j)
			}
		}
	}
}

func TestOuterPolynomialBlocks(t *testing.T) {
	for _, owners := range []int{2, 3} {
		g := &numericGraph{fraction: 256}
		coefficients := make([]*big.Rat, 137)
		for j := range coefficients {
			coefficients[j] = big.NewRat(int64((j%5)-2), int64(j+1))
		}
		entries := []*big.Int{big.NewInt(-6), big.NewInt(0), big.NewInt(6)}
		out := make([]int, len(entries))
		want := make([]*big.Rat, len(entries))
		for j, entry := range entries {
			b, _ := fixed.New(big.NewRat(-1, 1), big.NewRat(1, 1), fixed.ULP(220), 3)
			x := g.node(numericNode{op: "input", a: j, bound: b})
			out[j] = laplacePolynomial(g, x, coefficients)
			point := new(big.Rat).SetFrac(entry, big.NewInt(8))
			want[j] = new(big.Rat)
			for k := len(coefficients) - 1; k >= 0; k-- {
				want[j].Mul(want[j], point).Add(want[j], coefficients[k])
			}
		}
		r := newOuterSession(t, owners, 256, entries, []uint{3, 3, 3})
		_, values, ok := r.evaluate(g, r.inputs(len(entries)), nil, out, nil)
		r.r.Close()
		if !ok {
			t.Fatal("polynomial fixture")
		}
		for j, v := range values {
			if v.lo.Cmp(want[j]) > 0 || v.hi.Cmp(want[j]) < 0 {
				t.Fatal("block polynomial numerical enclosure", j)
			}
		}
	}
}

func TestOuterTwoByTwo(t *testing.T) {
	for _, owners := range []int{2, 3} {
		g := &numericGraph{fraction: 256}
		a := outerAlgebra{generalGraph{g, t}}
		matrix := a.zeros(2, 2)
		entries := []*big.Int{roundRat(big.NewRat(2, 1), 256), roundRat(big.NewRat(1, 2), 256), roundRat(big.NewRat(1, 1), 256)}
		for j, pair := range [][2]int{{0, 0}, {1, 0}, {1, 1}} {
			matrix[pair[0]][pair[1]] = a.constant(pqlGraphInput(g, j, new(big.Rat), big.NewRat(3, 1), fixed.ULP(220)))
		}
		matrix[0][1] = matrix[1][0]
		inverse, _ := a.inverse(matrix, big.NewRat(1, 2), big.NewRat(3, 1), false)
		r := newOuterSession(t, owners, 256, entries, []uint{256, 256, 256})
		_, values, ok := r.evaluate(g, r.inputs(3), nil, []int{inverse[0][0].v, inverse[1][0].v, inverse[1][1].v}, nil)
		r.r.Close()
		if !ok {
			t.Fatal("two-by-two fixture")
		}
		for j, want := range []*big.Rat{big.NewRat(4, 7), big.NewRat(-2, 7), big.NewRat(8, 7)} {
			if values[j].lo.Cmp(want) > 0 || values[j].hi.Cmp(want) < 0 {
				t.Fatal("two-by-two enclosure", j)
			}
		}
	}
}

func TestOuterLogBlocks(t *testing.T) {
	for _, owners := range []int{2, 3} {
		g := &numericGraph{fraction: 256}
		entries := []*big.Int{big.NewInt(3), big.NewInt(12), big.NewInt(28)}
		out := make([]int, len(entries))
		want := make([]pqlInterval, len(entries))
		for j, entry := range entries {
			b, _ := fixed.New(big.NewRat(1, 2), big.NewRat(32, 1), fixed.ULP(220), 2)
			x := g.node(numericNode{op: "input", a: j, bound: b})
			out[j] = outerLog(t, g, x)
			want[j] = mixedLogPoint(t, new(big.Rat).SetFrac(entry, big.NewInt(4)))
		}
		r := newOuterSession(t, owners, 256, entries, []uint{2, 2, 2})
		_, values, ok := r.evaluate(g, r.inputs(len(entries)), nil, out, nil)
		r.r.Close()
		if !ok {
			t.Fatal("logarithm fixture")
		}
		for j, v := range values {
			if v.lo.Cmp(want[j].lo) > 0 || v.hi.Cmp(want[j].hi) < 0 {
				t.Fatal("block logarithm numerical enclosure", j)
			}
		}
	}
}

func TestOuterPrecisionStages(t *testing.T) {
	for _, owners := range []int{2, 3} {
		want := big.NewRat(3, 7)
		r := newOuterSession(t, owners, 768, []*big.Int{roundRat(want, 640)}, []uint{640})
		g := &numericGraph{fraction: 256}
		b, _ := fixed.New(big.NewRat(1, 4), big.NewRat(1, 2), fixed.ULP(640), 640)
		x := g.node(numericNode{op: "input", a: 0, bound: b})
		out := g.cut(x, 256)
		kept, _, ok := r.evaluate(g, r.inputs(1), []int{out}, nil, nil)
		if !ok {
			t.Fatal("precision-stage rescaling")
		}
		fine := &numericGraph{fraction: 384}
		x = fine.node(numericNode{op: "input", a: 0, bound: g.bound(out)})
		inverse := outerReciprocal(fine, x)
		_, values, ok := r.evaluate(fine, kept, nil, []int{inverse}, nil)
		for _, v := range kept {
			clearValues(v)
		}
		r.r.Close()
		expected := new(big.Rat).Inv(want)
		if !ok || values[0].lo.Cmp(expected) > 0 || values[0].hi.Cmp(expected) < 0 {
			t.Fatal("precision-stage numerical enclosure")
		}
	}
}

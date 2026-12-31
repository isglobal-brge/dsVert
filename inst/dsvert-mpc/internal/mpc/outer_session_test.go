//go:build dsvert_p5_test

package mpc

// Tests-only resident numerical graphs. Uses the existing session operations;
// no protocol, preprocessing backend, admission rule or endpoint is changed.
import (
	"fmt"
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

func newOuterSession(t *testing.T, owners int, fraction uint, entries []*big.Int) *outerSession {
	p := testPlan(owners)
	p.Family = "outer-mixed-numerical-fixture"
	p.MemoryBytes = 1 << 30
	p.Wires = nil
	p.Exits = nil
	p.Releases = nil
	maximum := pow2(4*fraction + 256)
	for j := range entries {
		p.Wires = append(p.Wires, Wire{Name: fmt.Sprintf("input/%d", j), Op: "input", Owner: p.Owners[j%owners], Fraction: fraction, Bound: maximum.String()})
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

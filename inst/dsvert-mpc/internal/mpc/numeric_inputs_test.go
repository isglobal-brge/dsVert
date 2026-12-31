//go:build dsvert_p5_test

package mpc

import (
	"fmt"
	"math/big"
	"testing"
)

func TestNumericGraphMultipleInputs(t *testing.T) {
	for _, owners := range []int{2, 3} {
		t.Run(fmt.Sprint(owners), func(t *testing.T) {
			p := testPlan(owners)
			p.Wires = nil
			p.Releases = []string{"sum", "product"}
			p.Exits = nil
			for _, name := range []string{"a", "b", "sum", "product"} {
				p.Wires = append(p.Wires, Wire{Name: name, Op: "input", Owner: p.Owners[0], Bound: "16"})
			}
			r := newCoxRunner(t, p, "dealer", "")
			r.entry(t, "a", big.NewInt(-2))
			r.entry(t, "b", big.NewInt(3))
			g := &numericGraph{}
			a := pqlGraphInput(g, 0, big.NewRat(-3, 1), big.NewRat(3, 1), new(big.Rat))
			b := pqlGraphInput(g, 1, big.NewRat(-3, 1), big.NewRat(3, 1), new(big.Rat))
			out := []int{g.add(a, b), g.product(a, b)}
			got := make([][][]byte, owners)
			r.run(t, func(o int, s *Session) error {
				if e := s.Begin("multi-input"); e != nil {
					return e
				}
				av, bv := new(big.Int).Set(s.values["a"].x), new(big.Int).Set(s.values["b"].x)
				v, e := g.evaluateInputs(s, "multi-input", []value{s.values["a"], s.values["b"]}, out)
				if e != nil {
					return e
				}
				if av.Cmp(s.values["a"].x) != 0 || bv.Cmp(s.values["b"].x) != 0 {
					return fmt.Errorf("input shares were cleared")
				}
				for j, name := range p.Releases {
					s.store(name, v[j])
				}
				if e = s.Check("multi-input"); e != nil {
					return e
				}
				got[o], e = s.Release(p.Releases)
				return e
			})
			for j, want := range []int64{1, -6} {
				total := new(big.Int)
				for o := range got {
					total.Add(total, new(big.Int).SetBytes(got[o][j]))
				}
				total.Mod(total, r.sessions[0].field.prime)
				expected := new(big.Int).Mod(big.NewInt(want), r.sessions[0].field.prime)
				if total.Cmp(expected) != 0 {
					t.Fatal("multi-input result differs")
				}
			}
		})
	}
}

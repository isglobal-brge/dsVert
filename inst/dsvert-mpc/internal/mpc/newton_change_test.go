package mpc

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

func TestNewtonPublicChangeBandAndSizedField(t *testing.T) {
	const f uint = 64
	for _, owners := range []int{2, 3} {
		t.Run(fmt.Sprint(owners), func(t *testing.T) {
			p := testPlan(owners)
			p.Exits = nil
			p.MemoryBytes = 64 << 20
			p.Wires = []Wire{
				{Name: "d0", Op: "input", Owner: p.Owners[0], Fraction: f, Minimum: pow2(f).String(), Bound: pow2(f + 1).String()},
				{Name: "seed", Op: "input", Owner: p.Owners[0], Fraction: f, Bound: pow2(f + 1).String()},
				{Name: "d1", Op: "input", Owner: p.Owners[1], Fraction: f, Minimum: pow2(f).String(), Bound: pow2(f + 1).String()},
				{Name: "result", Op: "newton", Inputs: []string{"d1", "seed"}, Fraction: f, Bound: pow2(f + 1).String(), Steps: 5, ChangeBound: "4/3", ErrorBound: "1/1000000000000"},
			}
			p.Releases = []string{"result"}
			var err error
			p, err = p.WithSizedField()
			if err != nil {
				t.Fatal(err)
			}
			var certificate *big.Rat
			got := numericFixture(t, p, func(owner int, s *Session) ([][]byte, error) {
				if e := s.Begin("changed"); e != nil {
					return nil, e
				}
				for _, in := range []struct {
					name   string
					source int
					v      *big.Rat
				}{{"d0", 0, big.NewRat(3, 2)}, {"seed", 0, big.NewRat(2, 3)}, {"d1", 1, big.NewRat(7, 4)}} {
					var values []*big.Int
					if owner == in.source {
						scaled := new(big.Rat).Mul(in.v, new(big.Rat).SetInt(pow2(f)))
						values = []*big.Int{new(big.Int).Quo(scaled.Num(), scaled.Denom())}
					}
					if _, e := s.Input(p.Owners[in.source], in.name, values); e != nil {
						return nil, e
					}
				}
				u := fixed.ULP(f)
				s.numeric = map[string]numericRange{"seed": {new(big.Rat).Sub(big.NewRat(2, 3), u), new(big.Rat).Add(big.NewRat(2, 3), u), u, "d0"}}
				if _, e := s.Newton("result", Share{s, "d1"}, Share{s, "seed"}); e != nil {
					return nil, e
				}
				if owner == 0 {
					certificate = new(big.Rat).Set(s.numeric["result"].error)
				}
				if e := s.Check("changed"); e != nil {
					return nil, e
				}
				return s.Release(p.Releases)
			})
			field, _ := NewField(p.Prime)
			sum := new(big.Int)
			for _, v := range got[0] {
				sum = field.add(sum, v)
			}
			delta := new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).SetFrac(sum, pow2(f)), big.NewRat(4, 7)))
			if delta.Cmp(certificate) > 0 {
				t.Fatal("warm reciprocal exceeds its numerical certificate")
			}
		})
	}
}

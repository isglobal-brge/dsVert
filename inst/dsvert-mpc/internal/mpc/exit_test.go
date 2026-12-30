package mpc

import (
	"encoding/json"
	"fmt"
	"math/big"
	"testing"
)

func TestIntegerExitExactAndSingleUse(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for _, input := range []int64{-31, 0, 31} {
			t.Run(fmt.Sprintf("%d/%d", owners, input), func(t *testing.T) {
				p := testPlan(owners)
				p.Wires = []Wire{{Name: "x", Op: "input", Owner: p.Owners[0], Bound: "31"}}
				p.Releases = nil
				p.Exits = []string{"x"}
				var err error
				p, err = p.WithSizedField()
				if err != nil {
					t.Fatal(err)
				}
				factors := make([]*big.Int, owners)
				numericFixture(t, p, func(i int, s *Session) ([][]byte, error) {
					if e := s.Begin("exit"); e != nil {
						return nil, e
					}
					var clear []*big.Int
					if i == 0 {
						clear = []*big.Int{big.NewInt(input)}
					}
					if _, e := s.Input(p.Owners[0], "x", clear); e != nil {
						return nil, e
					}
					result, e := s.ExitIntegers([]string{"x"})
					if e != nil {
						return nil, e
					}
					factors[i], e = result[0].Factor()
					if e != nil {
						return nil, e
					}
					again, e := result[0].Factor()
					if e != nil || again.Cmp(factors[i]) != 0 {
						return nil, fmt.Errorf("integer exit handle changed")
					}
					if _, e = json.Marshal(result[0]); e == nil {
						return nil, fmt.Errorf("integer share serialized")
					}
					if e = s.Begin("repeat"); e != nil {
						return nil, e
					}
					if _, e = s.ExitIntegers([]string{"x"}); e == nil {
						return nil, fmt.Errorf("integer wire exited twice")
					}
					s.Close()
					if _, e = result[0].Factor(); e == nil {
						return nil, fmt.Errorf("closed integer handle retained")
					}
					return nil, nil
				})
				sum := new(big.Int)
				limit := new(big.Int).Add(new(big.Int).Mul(big.NewInt(int64(owners)), pow2(69)), pow2(5))
				for _, v := range factors {
					sum.Add(sum, v)
					if new(big.Int).Abs(v).Cmp(limit) >= 0 {
						t.Fatal("integer share exceeds B4 bound")
					}
					wipe(v)
				}
				if sum.Cmp(big.NewInt(input)) != 0 {
					t.Fatal("integer shares do not sum exactly")
				}
			})
		}
	}
}
func TestIntegerExitRangeCondition(t *testing.T) {
	p := testPlan(3)
	p.Wires = []Wire{{Name: "x", Op: "input", Owner: "A", Bound: new(big.Int).Sub(pow2(59), big.NewInt(1)).String()}}
	p.Releases = nil
	p.Exits = []string{"x"}
	p.Prime = new(big.Int).Sub(pow2(128), big.NewInt(159)).String()
	// 59+64+2+2=127 is exactly allowed at floor(log2 p)=127.
	if _, _, e := p.validate(); e != nil {
		t.Fatal(e)
	}
	p.Wires[0].Bound = new(big.Int).Sub(pow2(60), big.NewInt(1)).String()
	if _, _, e := p.validate(); e == nil {
		t.Fatal("integer exit accepted beyond B1")
	}
	sized, e := p.WithSizedField()
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = sized.validate(); e != nil {
		t.Fatal(e)
	}
}

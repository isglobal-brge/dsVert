package mpc

import (
	"math/big"
	"testing"
)

func TestSizedFieldIncludesIntegerMasks(t *testing.T) {
	p := testPlan(2)
	p.Wires = []Wire{{Name: "x", Op: "input", Owner: p.Owners[0], Bound: new(big.Int).Sub(pow2(82), big.NewInt(1)).String(), Fraction: 80},
		{Name: "z", Op: "truncpr", Inputs: []string{"x"}, Bound: pow2(42).String(), IntegerBits: 83, Drop: 40, Fraction: 40}}
	p.Releases = []string{"z"}
	p.Exits = nil
	sized, err := p.WithSizedField()
	if err != nil {
		t.Fatal(err)
	}
	f, _ := NewField(sized.Prime)
	if f.prime.BitLen() != 152 {
		t.Fatal("wrong mask-aware size", f.prime.BitLen())
	}
	if new(big.Int).Add(pow2(147), pow2(83)).Cmp(f.prime) >= 0 {
		t.Fatal("masked opening wraps")
	}
	p.Wires[1].Op = "newton"
	if _, err := p.WithSizedField(); err == nil {
		t.Fatal("unbounded composite sized")
	}
}

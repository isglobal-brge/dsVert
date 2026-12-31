package mpc

import (
	"fmt"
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

func TestSizedFieldRepeatedCompositeDescriptors(t *testing.T) {
	p := testPlan(2)
	p.MemoryBytes = 64 << 20
	p.Wires, p.Releases, p.Exits = nil, nil, nil
	for i := 0; i < 3; i++ {
		name := fmt.Sprint("x", i)
		in := Wire{Name: name, Op: "input", Owner: p.Owners[0], Fraction: 64,
			Minimum: pow2(62).String(), Bound: pow2(66).String()}
		out := Wire{Name: fmt.Sprint("log", i), Op: "log", Inputs: []string{name},
			Fraction: 64, Steps: 9, Terms: 32, Bound: pow2(70).String()}
		p.Wires = append(p.Wires, in, out)
	}
	repeated, err := p.WithSizedField()
	if err != nil {
		t.Fatal(err)
	}
	one := p
	one.Wires = p.Wires[:2]
	single, err := one.WithSizedField()
	if err != nil || repeated.Prime != single.Prime {
		t.Fatal("repeated graph changed field", err)
	}
	// A later descriptor with a missing positive log band must still fail;
	// names alone cannot determine a cache hit.
	p.Wires[4].Minimum = ""
	if _, err = p.WithSizedField(); err == nil {
		t.Fatal("changed input descriptor reused cached bounds")
	}
}

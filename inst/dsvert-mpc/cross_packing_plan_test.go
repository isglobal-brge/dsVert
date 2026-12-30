package main

import (
	"math/big"
	"math/bits"
	"testing"

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

func TestPackingUsesConstructedCapacity(t *testing.T) {
	cases := []struct{ rows, inputs, outputs, fraction, terms, stride, lanes, width int }{
		{10000, 143, 176, 44, 13, 2, 3, 49},
		{100000, 143, 176, 40, 13, 2, 2, 53},
		{100000, 143, 176, 44, 13, 2, 3, 49},
		{1000, 143, 176, 40, 13, 4, 2, 49},
		// A logistic score pass, p = 20: two wide lanes instead of three standard ones.
		{10000, 17, 12, 40, 17, 1, 2, 53},
		{100000, 17, 12, 40, 17, 1, 2, 53},
	}
	for _, c := range cases {
		choice, err := chooseCrossPacking(c.rows, c.inputs, c.outputs, c.fraction, c.terms)
		if err != nil {
			t.Fatal(err)
		}
		if choice.Stride != c.stride || choice.Lanes != c.lanes || int(choice.Width) != c.width || !choice.Direct || choice.Resident > crossResidentBudget {
			t.Fatalf("shape=%+v choice=%+v", c, choice)
		}
		bound := new(big.Int).Lsh(big.NewInt(int64(c.rows*c.terms)), uint(2*c.fraction+2))
		layout := xsum.Layout{Uploads: choice.Uploads, Targets: c.outputs + 1, Direct: choice.Direct}
		if choice.Stride > 1 {
			layout.Packing = choice.Stride
		}
		profile, err := xsum.NewProfile(bound, layout)
		if err != nil {
			t.Fatal(err)
		}
		if len(profile.Params) != choice.Lanes || bits.Len64(profile.Params[0].PlaintextModulus()) != int(choice.Width) {
			t.Fatal("constructed capacity differs from selected layout")
		}
		t.Logf("rows=%d fraction=%d stride=%d lanes=%d width=%d uploads=%d resident=%d", c.rows, c.fraction,
			choice.Stride, choice.Lanes, choice.Width, choice.Uploads, choice.Resident)
	}
	packed, err := chooseCrossPacking(100000, 30, 200, 0, 1)
	if err != nil || packed.Direct || packed.Lanes != 1 || packed.Resident > crossResidentBudget {
		t.Fatalf("low-capacity Galois layout: %+v %v", packed, err)
	}
	wide, err := chooseCrossPacking(1000, 3, 200, 2000, 1)
	if err != nil || !wide.Direct || wide.Resident <= crossResidentBudget {
		t.Fatalf("least-resident fallback: %+v %v", wide, err)
	}
}

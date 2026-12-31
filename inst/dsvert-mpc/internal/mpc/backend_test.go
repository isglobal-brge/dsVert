package mpc

import (
	"fmt"
	"testing"
)

func TestMeasuredBackendSelection(t *testing.T) {
	for _, kind := range []string{"truncpr", "ltz"} {
		p := testPlan(2)
		p.Wires, p.Exits, p.Releases = nil, nil, nil
		for i := 0; i < edaCount; i++ {
			w := Wire{Name: fmt.Sprint(i), Op: kind, Bound: "1", IntegerBits: 43}
			if kind == "truncpr" {
				w.Fraction, w.Drop, w.IntegerBits = 40, 40, 83
			}
			p.Wires = append(p.Wires, w)
		}
		bits := uint(128)
		if kind == "truncpr" {
			bits = 152
		}
		p.Prime = pow2(bits - 1).String() // Selection reads public width, validation checks the prime separately.
		if DefaultBitBackend(p) != "edabits" {
			t.Fatal("completed profile was not selected")
		}
		p.Owners = append(p.Owners, "third")
		if DefaultBitBackend(p) != "arithmetic" {
			t.Fatal("roster outside the selected default profiles")
		}
		p.Owners = p.Owners[:2]
		p.Wires = p.Wires[:edaCount-1]
		if DefaultBitBackend(p) != "arithmetic" {
			t.Fatal("underfilled cold batch was selected")
		}
	}
}

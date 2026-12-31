//go:build dsvert_p5_test

package guard

// Named admission fixtures, using the existing share arithmetic and the guard's
// field-add/comparison circuits. Only the conjunction is opened; counts stay
// shares even when a class fails nfilter.tab.
import (
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/markkurossi/mpc/circuit"
	"github.com/markkurossi/mpc/types"
)

type scaleAdmissionData struct {
	Owners, Classes int
	Family          string
	Y               []float64
	ColumnOwners    []int
	Eligibility     [][]int
}

func scaleAdmission(t *testing.T, d scaleAdmissionData) map[string]any {
	n, p := len(d.Y), len(d.ColumnOwners)
	K := d.Classes
	if d.Family == "binomial" {
		K = 2
	}
	if d.Family != "binomial" && d.Family != "multinomial" {
		K = 0
	}
	if d.Owners < 2 || d.Owners > 3 || n < 1 || p < 1 || K < 0 {
		t.Fatal("admission shape")
	}
	f := cross.NewScaleFixture(t, cross.ScalePlan{Owners: d.Owners, Fraction: 48, Magnitude: 40, Truncations: uint64(n * (d.Owners + K + 2))})
	one, zero := big.NewRat(1, 1), big.NewRat(0, 1)
	eligible := f.Constant(t, one, n)
	if len(d.Eligibility) > 0 && len(d.Eligibility) != d.Owners {
		t.Fatal("admission eligibility roster")
	}
	for o, row := range d.Eligibility {
		if len(row) != n {
			t.Fatal("admission eligibility shape")
		}
		v := make([]*big.Rat, n)
		for i, b := range row {
			if b != 0 && b != 1 {
				t.Fatal("admission eligibility domain")
			}
			v[i] = big.NewRat(int64(b), 1)
		}
		eligible = f.TimesOwner(t, eligible, v, o, zero, one)
	}
	sums := cross.GuardEmpty(K+1, d.Owners)
	var P *big.Int
	for c := 0; c <= K; c++ {
		v := eligible
		if c < K {
			y := make([]*big.Rat, n)
			for i, a := range d.Y {
				if a < 0 || a >= float64(K) || a != float64(int(a)) {
					t.Fatal("admission class domain")
				}
				y[i] = big.NewRat(0, 1)
				if int(a) == c {
					y[i] = one
				}
			}
			v = f.TimesOwner(t, eligible, y, 0, zero, one)
		}
		sum, field, e := f.ProtectedTotal(t, v)
		P = field
		if e.Cmp(big.NewRat(1, 4)) >= 0 {
			t.Fatal("count rounding does not determine its integer")
		}
		for o := range sums {
			sums[o][c] = sum[o][0]
		}
	}
	q := p * max(1, K-1)
	minimum := make([]int, K+1)
	for j := range minimum {
		minimum[j] = 5
	}
	minimum[K] = max(5, 3*q)
	low, high := make([]*big.Int, K+1), make([]*big.Int, K+1)
	for j := range low {
		low[j] = new(big.Int).Lsh(big.NewInt(int64(2*minimum[j]-1)), 47)
		high[j] = new(big.Int).Lsh(big.NewInt(int64(2*n+1)), 47)
	}
	fw := P.BitLen() + 1
	var pass bool
	var metric map[string]any
	if d.Owners == 3 {
		g := newGMW(t)
		in := inputX(sums, fw, P)
		v := g.fieldAdd(g.fieldAdd(in[0], in[1], P), in[2], P)
		valid := g.and(notX(g.less(v, constantX(low, fw))), g.less(v, constantX(high, fw)))
		pass = g.openRoot(g.all(valid))
		metric = map[string]any{"backend": "GMW", "native_payload_bytes": g.bytes, "scheduled_rounds": 3 + 2*g.depth + 1, "output_bits": 1}
	} else {
		size := fw * (K + 1)
		b := builder{c: circuit.Circuit{NumWires: 2 * size}}
		b.c.Inputs = circuit.IO{{Name: "owner0", Type: types.Info{Type: types.TUint, Bits: types.Size(size)}}, {Name: "owner1", Type: types.Info{Type: types.TUint, Bits: types.Size(size)}}}
		b.c.Outputs = circuit.IO{{Name: "admit", Type: types.Info{Type: types.TBool, Bits: 1}}}
		b.zero = b.xor(0, 0)
		b.one = b.gate(circuit.XNOR, 0, 0)
		valid := b.one
		for j := range low {
			v := b.fieldSum(wireRange(j*fw, fw), wireRange(size+j*fw, fw), P)
			valid = b.and(valid, b.not(b.lessConstant(v, low[j])))
			valid = b.and(valid, b.lessConstant(v, high[j]))
		}
		b.xor(valid, b.zero)
		b.c.NumGates = len(b.c.Gates)
		var input [2][]bool
		for o := range input {
			input[o] = make([]bool, size)
			for j, v := range sums[o] {
				v = new(big.Int).Mod(v, P)
				for bit := 0; bit < fw; bit++ {
					input[o][j*fw+bit] = v.Bit(bit) != 0
				}
			}
		}
		pass, metric = runCircuit(t, &b.c, input)
	}
	return map[string]any{"admitted": pass, "counts_opened": 0, "output_bits": 1, "share_layer": f.Measurement(), "circuit": metric, "production_release": false}
}
func TestScaleAdmissionFile(t *testing.T) {
	path := os.Getenv("DSVERT_SCALE_ADMISSION_INPUT")
	if path == "" {
		t.Skip("explicit admission fixture")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var d scaleAdmissionData
	if e = json.Unmarshal(raw, &d); e != nil {
		t.Fatal(e)
	}
	r := scaleAdmission(t, d)
	raw, e = json.MarshalIndent(r, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("DSVERT_SCALE_ADMISSION_OUTPUT"), raw, 0600); e != nil {
		t.Fatal(e)
	}
}
func TestScaleRareClass(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for _, rare := range []bool{false, true} {
			d := scaleAdmissionData{Owners: owners, Classes: 3, Family: "multinomial", Y: make([]float64, 60), ColumnOwners: []int{0, 1}, Eligibility: make([][]int, owners)}
			for i := range d.Y {
				d.Y[i] = float64(i % 3)
			}
			for o := range d.Eligibility {
				d.Eligibility[o] = make([]int, 60)
				for i := range d.Y {
					d.Eligibility[o][i] = 1
				}
			}
			if rare {
				for i := 14; i < 60; i += 3 {
					d.Eligibility[owners-1][i] = 0
				}
			}
			r := scaleAdmission(t, d)
			if r["admitted"] == rare || r["counts_opened"] != 0 {
				t.Fatal("rare class admission")
			}
		}
	}
}

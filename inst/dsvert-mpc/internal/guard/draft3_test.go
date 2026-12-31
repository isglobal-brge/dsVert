//go:build dsvert_p5_test

package guard

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"os"
	"runtime/debug"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/markkurossi/mpc/circuit"
	"github.com/markkurossi/mpc/types"
)

type budget struct {
	N, P, Owners, K, Fz, Fx, Fv, U, A int
	D0, DQ, D1, D2, Eps               float64
	ResidualUnits                     uint64
	Lv, Lr, Lh, RequiredBits          int
	Truncations                       int64
}

func publicBudget(n, p, m, k int) (budget, error) {
	if n < k || p < 1 || m < 2 || m > 3 || k < 2 {
		return budget{}, fmt.Errorf("invalid public budget shape")
	}
	b := budget{N: n, P: p, Owners: m, K: k, Fx: 40, Fv: 40, U: 1, A: 2}
	if m == 3 {
		b.U = 3
		b.A = 1
	}
	b.ResidualUnits = 1024 - uint64(b.U)
	// The exact residual can exceed the truncated one by u units. Charge the
	// reserved u here too: using p*2^-30 is conservative relative to J2/J6.
	b.Eps = float64(p) * math.Ldexp(1, -30)
	if b.Eps >= 1 {
		return b, fmt.Errorf("residual public domain")
	}
	B := float64(p) * 65536
	b.Fz = int(math.Ceil(13 + .5*math.Log2(B*float64(n*p)/(1-b.Eps))))
	b.D0 = math.Sqrt(B/(1-b.Eps)) * math.Sqrt(float64(n*p)) * math.Ldexp(1, -b.Fz-1)
	for b.D0 > math.Ldexp(1, -14) {
		b.Fz++
		b.D0 /= 2
	}
	b.DQ = 64 * math.Ldexp(1, -52) * float64(p)
	b.D1 = math.Sqrt(float64(m)*B/(1-b.Eps)) * b.Eps
	b.D2 = float64(b.U) * math.Sqrt(float64(p*m)) * math.Ldexp(1, -40)
	// Upward floating-point rounding is retained when forming the rational
	// circuit threshold. These public numbers are not secret observations.
	b.D0 = math.Nextafter(b.D0, math.Inf(1))
	b.D1 = math.Nextafter(b.D1, math.Inf(1))
	b.D2 = math.Nextafter(b.D2, math.Inf(1))
	b.Lv = int(math.Ceil(math.Log2(B))) + 40 + b.Fz + 1
	b.Lr = 2*b.Fz + 40 + 24
	b.Lh = b.Fz + 40 + int(math.Ceil(math.Log2(float64(m)*B))) + 1
	b.Truncations = int64(n)*(int64(p)+1) + int64(82*p*p)
	if m == 2 {
		b.RequiredBits = max(b.Lv, b.Lr, b.Lh) + 1 + int(math.Ceil(math.Log2(float64(b.Truncations)))) + 40
	} else {
		b.RequiredBits = max(b.Lv, b.Lr, b.Lh) + 66
	}
	return b, nil
}
func (d budget) limit(rho string) (uint64, error) {
	r, ok := new(big.Rat).SetString(rho)
	if !ok || r.Cmp(big.NewRat(1, 1)) < 0 {
		return 0, fmt.Errorf("rho domain")
	}
	allowance := new(big.Rat)
	for _, x := range []float64{d.D0, d.DQ, d.D1, d.D2} {
		allowance.Add(allowance, new(big.Rat).SetFloat64(x))
	}
	allowance.Mul(allowance, big.NewRat(int64(d.K-1), 1))
	value := new(big.Rat).Sub(new(big.Rat).Quo(big.NewRat(9, 10), r), allowance)
	if value.Sign() <= 0 {
		return 0, nil
	}
	value.Mul(value, big.NewRat(65536, 1))
	ceil := new(big.Int).Add(value.Num(), new(big.Int).Sub(value.Denom(), big.NewInt(1)))
	ceil.Quo(ceil, value.Denom())
	ceil.Add(ceil, big.NewInt(int64((d.K-1)*(65536-d.A))))
	return ceil.Uint64(), nil
}
func (b *builder) bigConstant(v *big.Int, n int) []circuit.Wire {
	out := make([]circuit.Wire, n)
	for i := range out {
		out[i] = b.zero
		if v.Bit(i) != 0 {
			out[i] = b.one
		}
	}
	return out
}

// Constant arithmetic omits public-zero gates; it changes no secret branch.
func (b *builder) addConstant(a []circuit.Wire, v *big.Int) []circuit.Wire {
	out := make([]circuit.Wire, len(a))
	carry := b.zero
	for i := range a {
		if v.Bit(i) == 0 {
			if carry == b.zero {
				out[i] = a[i]
				continue
			}
			out[i] = b.xor(a[i], carry)
			if i+1 < len(a) {
				carry = b.and(a[i], carry)
			}
		} else {
			if carry == b.zero {
				out[i] = b.not(a[i])
				carry = a[i]
				continue
			}
			out[i] = b.not(b.xor(a[i], carry))
			if i+1 < len(a) {
				carry = b.not(b.and(b.not(a[i]), b.not(carry)))
			}
		}
	}
	return out
}
func (b *builder) lessConstant(a []circuit.Wire, v *big.Int) circuit.Wire {
	carry := b.zero
	for i := range a {
		if v.Bit(i) == 0 {
			if carry != b.zero {
				carry = b.and(b.not(a[i]), carry)
			}
		} else {
			if carry == b.zero {
				carry = b.not(a[i])
			} else {
				carry = b.not(b.and(a[i], b.not(carry)))
			}
		}
	}
	return carry
}
func (b *builder) selectWords(choice circuit.Wire, a, c []circuit.Wire) []circuit.Wire {
	out := make([]circuit.Wire, len(a))
	for i := range out {
		out[i] = b.xor(c[i], b.and(choice, b.xor(a[i], c[i])))
	}
	return out
}
func (b *builder) fieldSum(a, c []circuit.Wire, P *big.Int) []circuit.Wire {
	sum := b.add(a, c)
	under := b.lessConstant(sum, P)
	negative := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(len(sum))), P)
	reduced := b.addConstant(sum, negative)
	return b.selectWords(under, sum, reduced)
}
func (b *builder) withinField(v []circuit.Wire, P, bound *big.Int) circuit.Wire {
	positive := b.lessConstant(v, new(big.Int).Add(bound, big.NewInt(1)))
	negative := b.not(b.lessConstant(v, new(big.Int).Sub(P, bound)))
	return b.not(b.and(b.not(positive), b.not(negative)))
}
func hWidth(d budget) int { return bits.Len(uint(d.P*d.Owners*65536)) + 16 + 2 }
func buildDraft3(d budget, P *big.Int, rho string, capacity int) (*circuit.Circuit, error) {
	if err := roster(d.Owners); err != nil {
		return nil, err
	}
	limit, err := d.limit(rho)
	if err != nil {
		return nil, err
	}
	hw, fw := hWidth(d), P.BitLen()+1
	input := hw*d.N + 2*d.P*d.P*fw
	b := builder{c: circuit.Circuit{NumWires: 2 * input}}
	if capacity > 0 {
		b.c.Gates = make([]circuit.Gate, 0, capacity)
	}
	b.c.Inputs = circuit.IO{{Name: "garbler", Type: types.Info{Type: types.TUint, Bits: types.Size(input)}}, {Name: "evaluator", Type: types.Info{Type: types.TUint, Bits: types.Size(input)}}}
	b.c.Outputs = circuit.IO{{Name: "pass", Type: types.Info{Type: types.TBool, Bits: 1}}}
	b.zero = b.xor(0, 0)
	b.one = b.gate(circuit.XNOR, 0, 0)
	valid := b.one
	top := make([][]circuit.Wire, d.K-1)
	for i := range top {
		top[i] = b.constant(0, 19)
	}
	for row := 0; row < d.N; row++ {
		h := b.add(wireRange(hw*row, hw), wireRange(input+hw*row, hw))
		shifted := b.addConstant(h, big.NewInt(65536))
		valid = b.and(valid, b.lessConstant(shifted, big.NewInt(3*65536+1))) // inclusive [-1,2]
		x := append([]circuit.Wire(nil), shifted[:19]...)
		for j := range top {
			swap := b.less(top[j], x)
			for bit := range x {
				v := b.and(swap, b.xor(x[bit], top[j][bit]))
				top[j][bit], x[bit] = b.xor(top[j][bit], v), b.xor(x[bit], v)
			}
		}
	}
	width := 19 + bits.Len(uint(d.K-1))
	sum := b.constant(0, width)
	for _, v := range top {
		sum = b.add(sum, append(v, b.constant(0, width-19)...))
	}
	valid = b.and(valid, b.lessConstant(sum, new(big.Int).SetUint64(limit)))
	if limit == 0 {
		valid = b.zero
	}
	for j := 0; j < 2*d.P*d.P; j++ {
		offset := hw*d.N + j*fw
		value := b.fieldSum(wireRange(offset, fw), wireRange(input+offset, fw), P)
		bound := new(big.Int).Lsh(big.NewInt(1), 56)
		if j >= d.P*d.P {
			bound.SetUint64(d.ResidualUnits)
		}
		valid = b.and(valid, b.withinField(value, P, bound))
	}
	b.xor(valid, b.zero)
	b.c.NumGates = len(b.c.Gates)
	return &b.c, nil
}
func draftInputs(d budget, P *big.Int, x, r, h cross.GuardShares) [2][]bool {
	hw, fw := hWidth(d), P.BitLen()+1
	var out [2][]bool
	for o := 0; o < 2; o++ {
		out[o] = make([]bool, hw*d.N+2*fw*d.P*d.P)
		offset := 0
		for _, group := range []struct {
			v     []*big.Int
			w     int
			field bool
		}{{h[o], hw, false}, {x[o], fw, true}, {r[o], fw, true}} {
			modulus := new(big.Int).Lsh(big.NewInt(1), uint(group.w))
			if group.field {
				modulus = P
			}
			for _, v := range group.v {
				v = new(big.Int).Mod(v, modulus)
				for bit := 0; bit < group.w; bit++ {
					out[o][offset+bit] = v.Bit(bit) != 0
				}
				offset += group.w
			}
		}
	}
	return out
}
func draftPlan(d budget, P *big.Int, rho string) (int, int64, error) {
	small := d
	small.N = d.K
	a, err := buildDraft3(small, P, rho, 0)
	if err != nil {
		return 0, 0, err
	}
	small.N++
	b, err := buildDraft3(small, P, rho, 0)
	if err != nil {
		return 0, 0, err
	}
	gates := a.NumGates + (d.N-d.K)*(b.NumGates-a.NumGates)
	wires := a.NumWires + (d.N-d.K)*(b.NumWires-a.NumWires)
	ands := int(a.Stats[circuit.AND]) + (d.N-d.K)*int(b.Stats[circuit.AND]-a.Stats[circuit.AND])
	memory := int64(gates)*72 + int64(wires)*48 + int64(ands)*32 + int64(hWidth(d)*d.N+2*d.P*d.P*(P.BitLen()+1))*100 + (220 << 20)
	return gates, memory, nil
}
func draftDecision(t *testing.T, d budget, P *big.Int, rho string, x, r, h cross.GuardShares) (bool, map[string]any) {
	t.Helper()
	gates, memory, err := draftPlan(d, P, rho)
	if err != nil {
		t.Fatal(err)
	}
	if memory > 1_800_000_000 {
		t.Fatalf("draft3 memory preflight: %d bytes exceeds 1800000000", memory)
	}
	c, err := buildDraft3(d, P, rho, gates)
	if err != nil {
		t.Fatal(err)
	}
	if c.NumGates != gates {
		t.Fatal("draft3 allocation plan differs")
	}
	input := draftInputs(d, P, x, r, h)
	debug.FreeOSMemory()
	pass, result := runCircuit(t, c, input)
	result["memory_preflight_bytes"] = memory
	return pass, result
}

type guardRequest struct {
	Name                 string
	Owners, K, Fz        int
	Z                    [][]int64 // columns, each owner's QR basis already frozen in the fixture
	ColumnOwners         []int
	Rhos                 []string
	LocalPass, ExactPass []bool
}

func protected(t *testing.T, q guardRequest) map[string]any {
	t.Helper()
	start := time.Now()
	if err := roster(q.Owners); err != nil {
		t.Fatal(err)
	}
	p, n := len(q.Z), len(q.Z[0])
	d, err := publicBudget(n, p, q.Owners, q.K)
	if err != nil {
		t.Fatal(err)
	}
	if q.Fz != d.Fz || len(q.ColumnOwners) != p {
		t.Fatal("public design precision/shape differs")
	}
	if len(q.Rhos) == 0 || len(q.LocalPass) != len(q.Rhos) || len(q.ExactPass) != len(q.Rhos) {
		t.Fatal("guard band shape")
	}
	anyLocal := false
	for _, ok := range q.LocalPass {
		anyLocal = anyLocal || ok
	}
	if !anyLocal {
		return map[string]any{"name": q.Name, "n": n, "p": p, "owners": q.Owners, "pass": make([]bool, len(q.Rhos)), "layer_one_refused": true, "arithmetic": cross.GuardCost{}, "circuits": []map[string]any{}, "protected_arithmetic": false, "production_release": false}
	}
	f := cross.NewGuardFixture(t, p)
	if f.P.BitLen()-1 < d.RequiredBits {
		t.Fatal("J4 field capacity")
	}
	for _, rho := range q.Rhos {
		_, memory, e := draftPlan(d, f.P, rho)
		if e != nil {
			t.Fatal(e)
		}
		if memory > 1_800_000_000 {
			t.Fatalf("draft3 memory preflight: %d bytes exceeds 1800000000", memory)
		}
	}
	z := make([][]*big.Int, p)
	for j, col := range q.Z {
		if len(col) != n || q.ColumnOwners[j] < 0 || q.ColumnOwners[j] > 1 {
			t.Fatal("column shape")
		}
		z[j] = make([]*big.Int, n)
		for i, value := range col {
			z[j][i] = big.NewInt(value)
			if new(big.Int).Abs(z[j][i]).Cmp(new(big.Int).Lsh(big.NewInt(1), uint(d.Fz))) > 0 {
				t.Fatal("J10 Z domain")
			}
		}
	}
	// Observer assertions compare shares only in this synthetic executable.
	// They never supply any input or predicate to either owner's circuit.
	domainOK := map[string]bool{"C": true, "X": true, "v": true, "h": true}
	f.Observe = func(stage string, s cross.GuardShares) {
		var bound *big.Int
		switch stage {
		case "C":
			bound = new(big.Int).Lsh(big.NewInt(1), uint(2*d.Fz+1))
		case "X":
			bound = new(big.Int).Lsh(big.NewInt(1), 56)
		case "v":
			bound = new(big.Int).Lsh(big.NewInt(int64(p*65536)), uint(40+d.Fz))
		case "h":
			bound = new(big.Int).Lsh(big.NewInt(int64(p*2*65536)), uint(d.Fz+40))
		}
		for i := range s[0] {
			value := new(big.Int).Add(s[0][i], s[1][i])
			value.Mod(value, f.P)
			if value.Cmp(new(big.Int).Rsh(new(big.Int).Set(f.P), 1)) > 0 {
				value.Sub(value, f.P)
			}
			if value.Abs(value).Cmp(bound) > 0 {
				domainOK[stage] = false
			}
		}
	}
	x, r, h := f.Arithmetic(t, z, q.ColumnOwners, uint(q.Fz))
	if !domainOK["C"] || (domainOK["X"] && (!domainOK["v"] || !domainOK["h"])) {
		t.Fatal("J10 arithmetic domain")
	}
	f.Observe = nil
	arithmeticSeconds := time.Since(start).Seconds()
	circuits := []map[string]any{}
	passes := []bool{}
	for i, rho := range q.Rhos {
		if !q.LocalPass[i] {
			passes = append(passes, false)
			circuits = append(circuits, map[string]any{"rho": rho, "pass": false, "layer_one_refused": true, "native_payload_bytes": uint64(0), "output_bits": 0})
			continue
		}
		pass, result := draftDecision(t, d, f.P, rho, x, r, h)
		pass = pass && q.LocalPass[i]
		if pass && !q.ExactPass[i] {
			t.Fatalf("%s: unexpected protected pass", q.Name)
		}
		result["rho"], result["pass"] = rho, pass
		circuits = append(circuits, result)
		passes = append(passes, pass)
	}
	return map[string]any{"name": q.Name, "n": n, "p": p, "owners": q.Owners, "budget": d, "field_bits": f.P.BitLen(), "slots": f.Profile.Params[0].N(), "lanes": len(f.Profile.Params), "arithmetic": f.Cost, "arithmetic_seconds": arithmeticSeconds, "circuits": circuits, "pass": passes, "elapsed_seconds": time.Since(start).Seconds(), "domain_assertions": true, "protected_arithmetic": true, "production_release": false}
}
func TestGuardProtectedFile(t *testing.T) {
	path := os.Getenv("DSVERT_GUARD_INPUT")
	if path == "" {
		t.Skip("explicit protected fixture")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var qs []guardRequest
	if err = json.Unmarshal(raw, &qs); err != nil {
		t.Fatal(err)
	}
	out := []map[string]any{}
	for _, q := range qs {
		out = append(out, protected(t, q))
		debug.FreeOSMemory()
	}
	raw, err = json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("DSVERT_GUARD_OUTPUT"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("P5_GUARD_PROTECTED %d\n", len(out))
}
func TestGuardBudget(t *testing.T) {
	for _, m := range []int{2, 3} {
		for _, n := range []int{300, 1000, 10000, 100000} {
			for _, p := range []int{5, 10, 20} {
				d, err := publicBudget(n, p, m, 3)
				if err != nil || d.D0 > math.Ldexp(1, -14) || d.Fz < 20 || d.RequiredBits > 210 {
					t.Fatal("public budget")
				}
				if m == 2 && d.A != 2 || m == 3 && d.A != 1 {
					t.Fatal("J8 units")
				}
			}
		}
	}
}
func TestGuardCertificate(t *testing.T) {
	d, _ := publicBudget(8, 2, 2, 3)
	P := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 211), big.NewInt(1))
	for _, tc := range []struct {
		name  string
		which int
		value int64
		want  bool
	}{
		{"zero", 0, 0, true}, {"X_boundary", 0, 1 << 56, true}, {"X_above", 0, 1<<56 + 1, false}, {"X_negative", 0, -1 << 56, true}, {"X_below", 0, -1<<56 - 1, false},
		{"R_boundary", 1, 1023, true}, {"R_above", 1, 1024, false}, {"R_negative", 1, -1023, true}, {"R_below", 1, -1024, false},
		{"h_low", 2, -65536, true}, {"h_below", 2, -65537, false}, {"h_high", 2, 131072, false}, {"h_above", 2, 131073, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, r, h := cross.GuardEmpty(4), cross.GuardEmpty(4), cross.GuardEmpty(8)
			dst := []cross.GuardShares{x, r, h}[tc.which]
			dst[0][0].SetInt64(tc.value)
			pass, _ := draftDecision(t, d, P, "1", x, r, h)
			if pass != tc.want {
				t.Fatal("certificate/decision boundary")
			}
		})
	}
}

func TestGuardPreflight(t *testing.T) {
	P := cross.NewGuardFixture(t, 20).P
	for _, n := range []int{10000, 100000} {
		d, _ := publicBudget(n, 20, 2, 3)
		g, m, e := draftPlan(d, P, "1")
		if e != nil {
			t.Fatal(e)
		}
		t.Logf("n=%d gates=%d memory=%d", n, g, m)
	}
	low, high := 3, 100000
	for low < high {
		mid := (low + high + 1) / 2
		d, _ := publicBudget(mid, 20, 2, 3)
		_, m, _ := draftPlan(d, P, "1")
		if m <= 1_800_000_000 {
			low = mid
		} else {
			high = mid - 1
		}
	}
	t.Logf("largest_preflight_n=%d", low)
}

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
)

type budget struct {
	Bounds                            [4]string // upward dyadic d0,dQ,d1,d2; threshold uses these exactly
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
	eps := big.NewRat(int64(p), 1<<30)
	oneMinus := new(big.Rat).Sub(big.NewRat(1, 1), eps)
	d0square := func(fz int) *big.Rat {
		value := new(big.Rat).Quo(big.NewRat(int64(p)*65536*int64(n)*int64(p), 1), oneMinus)
		return value.Quo(value, new(big.Rat).SetInt(new(big.Int).Lsh(big.NewInt(1), uint(2*fz+2))))
	}
	target := big.NewRat(1, 1<<28)
	for d0square(b.Fz).Cmp(target) > 0 {
		b.Fz++
	}
	for b.Fz > 20 && d0square(b.Fz-1).Cmp(target) <= 0 {
		b.Fz--
	}
	d1square := new(big.Rat).Mul(eps, eps)
	d1square.Mul(d1square, big.NewRat(int64(m*p)*65536, 1))
	d1square.Quo(d1square, oneMinus)
	d2square := new(big.Rat).SetFrac(big.NewInt(int64(b.U*b.U*p*m)), new(big.Int).Lsh(big.NewInt(1), 80))
	exact := []*big.Rat{sqrtUp(d0square(b.Fz)), big.NewRat(int64(64*p), 1<<52), sqrtUp(d1square), sqrtUp(d2square)}
	display := []*float64{&b.D0, &b.DQ, &b.D1, &b.D2}
	for i, v := range exact {
		b.Bounds[i] = v.RatString()
		x, _ := v.Float64()
		*display[i] = math.Nextafter(x, math.Inf(1))
	}
	b.Lv = bits.Len(uint(p*65536-1)) + 40 + b.Fz + 1
	b.Lr = 2*b.Fz + 40 + 24
	b.Lh = b.Fz + 40 + bits.Len(uint(p*m*65536-1)) + 1
	b.Truncations = int64(n)*(int64(p)+1) + int64(82*p*p)
	if m == 2 {
		b.RequiredBits = max(b.Lv, b.Lr, b.Lh) + 1 + bits.Len64(uint64(b.Truncations-1)) + 40
	} else {
		b.RequiredBits = max(b.Lv, b.Lr, b.Lh) + 66
	}
	return b, nil
}

// Ceiling square root on a public 80-bit dyadic grid. All operations before
// the final integer square root are rational; no binary64 result authorizes a
// pass or chooses a precision below J5's stated inequality.
func sqrtUp(x *big.Rat) *big.Rat {
	numerator := new(big.Int).Lsh(new(big.Int).Set(x.Num()), 160)
	scaled := new(big.Int).Quo(numerator, x.Denom())
	root := new(big.Int).Sqrt(scaled)
	square := new(big.Int).Mul(new(big.Int).Mul(root, root), x.Denom())
	if square.Cmp(numerator) < 0 {
		root.Add(root, big.NewInt(1))
	}
	return new(big.Rat).SetFrac(root, new(big.Int).Lsh(big.NewInt(1), 80))
}
func (d budget) limit(rho string) (uint64, error) {
	r, ok := new(big.Rat).SetString(rho)
	if !ok || r.Cmp(big.NewRat(1, 1)) < 0 {
		return 0, fmt.Errorf("rho domain")
	}
	allowance := new(big.Rat)
	for _, x := range d.Bounds {
		v, ok := new(big.Rat).SetString(x)
		if !ok {
			return 0, fmt.Errorf("missing exact rounding bound")
		}
		allowance.Add(allowance, v)
	}
	allowance.Mul(allowance, big.NewRat(int64(d.K-1), 1))
	value := new(big.Rat).Sub(new(big.Rat).Quo(big.NewRat(9, 10), r), allowance)
	if value.Sign() <= 0 {
		return 0, nil
	}
	scale := int64(65536)
	if d.Owners == 3 {
		scale = 1024
		// Conservative K1 reading: charge its extra cut allowance in addition
		// to J8's one upward unit at the new precision.
		value.Sub(value, big.NewRat(int64(d.K-1), 1024))
		if value.Sign() <= 0 {
			return 0, nil
		}
	}
	value.Mul(value, big.NewRat(scale, 1))
	ceil := new(big.Int).Add(value.Num(), new(big.Int).Sub(value.Denom(), big.NewInt(1)))
	ceil.Quo(ceil, value.Denom())
	ceil.Add(ceil, big.NewInt(int64(d.K-1)*(scale-int64(d.A))))
	return ceil.Uint64(), nil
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
func draftDecision(t *testing.T, d budget, P *big.Int, rho string, x, r, h cross.GuardShares) (bool, map[string]any) {
	t.Helper()
	if d.Owners == 3 {
		return gmwDecision(t, d, P, rho, x, r, h)
	}
	return streamDecision(t, d, P, rho, x, r, h)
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
	if q.Owners < 2 || q.Owners > 3 {
		t.Fatal("protected guard roster")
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
	f := cross.NewGuardFixture(t, p, q.Owners)
	if f.P.BitLen()-1 < d.RequiredBits {
		t.Fatal("J4 field capacity")
	}

	z := make([][]*big.Int, p)
	for j, col := range q.Z {
		if len(col) != n || q.ColumnOwners[j] < 0 || q.ColumnOwners[j] >= q.Owners {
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
			bound = new(big.Int).Lsh(big.NewInt(int64(p*q.Owners*65536)), uint(d.Fz+40))
		}
		for i := range s[0] {
			value := new(big.Int)
			for o := range s {
				value.Add(value, s[o][i])
			}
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
	return map[string]any{"name": q.Name, "n": n, "p": p, "owners": q.Owners, "column_owners": q.ColumnOwners, "budget": d, "field_bits": f.P.BitLen(), "slots": f.Profile.Params[0].N(), "lanes": len(f.Profile.Params), "arithmetic": f.Cost, "arithmetic_seconds": arithmeticSeconds, "circuits": circuits, "pass": passes, "elapsed_seconds": time.Since(start).Seconds(), "domain_assertions": true, "protected_arithmetic": true, "production_release": false}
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

func TestGuardLayerOneFirst(t *testing.T) {
	d, _ := publicBudget(16, 2, 2, 3)
	result := protected(t, guardRequest{Name: "layer_one", Owners: 2, K: 3, Fz: d.Fz, Z: [][]int64{make([]int64, 16), make([]int64, 16)}, ColumnOwners: []int{0, 1}, Rhos: []string{"1"}, LocalPass: []bool{false}, ExactPass: []bool{false}})
	if result["protected_arithmetic"] != false || result["arithmetic"].(cross.GuardCost).Bytes != 0 {
		t.Fatal("upload before layer one")
	}
}
func TestGuardProtectedConcurrent(t *testing.T) {
	for _, rho := range []string{"1", "4"} {
		t.Run(rho, func(t *testing.T) {
			t.Parallel()
			d, _ := publicBudget(16, 2, 2, 3)
			z := [][]int64{make([]int64, 16), make([]int64, 16)}
			for i := range z[0] {
				z[0][i] = 1 << (d.Fz - 2)
				z[1][i] = z[0][i]
				if i%2 != 0 {
					z[1][i] = -z[1][i]
				}
			}
			want := rho == "1"
			result := protected(t, guardRequest{Name: "concurrent/" + rho, Owners: 2, K: 3, Fz: d.Fz, Z: z, ColumnOwners: []int{0, 1}, Rhos: []string{rho}, LocalPass: []bool{true}, ExactPass: []bool{want}})
			if result["pass"].([]bool)[0] != want {
				t.Fatal("concurrent guard decision")
			}
		})
	}
}

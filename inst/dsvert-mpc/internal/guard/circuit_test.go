//go:build dsvert_p5_test

// Package guard contains opt-in component fixtures, never a worker endpoint.
// Draft-2 observer fixtures are historical; draft3_test.go connects H3-H6.
package guard

import (
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"math/bits"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"testing"
	"time"

	checked "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"
	"github.com/markkurossi/mpc/circuit"
	"github.com/markkurossi/mpc/ot"
	"github.com/markkurossi/mpc/types"
)

type builder struct {
	c         circuit.Circuit
	zero, one circuit.Wire
}

func (b *builder) gate(op circuit.Operation, a, c circuit.Wire) circuit.Wire {
	w := circuit.Wire(b.c.NumWires)
	b.c.NumWires++
	b.c.Gates = append(b.c.Gates, circuit.Gate{Op: op, Input0: a, Input1: c, Output: w})
	b.c.Stats[op]++
	return w
}
func (b *builder) xor(a, c circuit.Wire) circuit.Wire { return b.gate(circuit.XOR, a, c) }
func (b *builder) and(a, c circuit.Wire) circuit.Wire { return b.gate(circuit.AND, a, c) }
func (b *builder) not(a circuit.Wire) circuit.Wire    { return b.gate(circuit.XNOR, a, b.zero) }
func (b *builder) majority(a, c, d circuit.Wire) circuit.Wire {
	return b.xor(a, b.and(b.xor(a, c), b.xor(a, d)))
}
func (b *builder) constant(v uint64, n int) []circuit.Wire {
	out := make([]circuit.Wire, n)
	for i := range out {
		out[i] = b.zero
		if i < 64 && v>>i&1 != 0 {
			out[i] = b.one
		}
	}
	return out
}
func wireRange(start, n int) []circuit.Wire {
	out := make([]circuit.Wire, n)
	for i := range out {
		out[i] = circuit.Wire(start + i)
	}
	return out
}
func (b *builder) add(a, c []circuit.Wire) []circuit.Wire {
	out := make([]circuit.Wire, len(a))
	carry := b.zero
	for i := range out {
		out[i] = b.xor(b.xor(a[i], c[i]), carry)
		if i+1 < len(out) {
			carry = b.majority(a[i], c[i], carry)
		}
	}
	return out
}
func (b *builder) less(a, c []circuit.Wire) circuit.Wire {
	carry := b.zero
	for i := range a {
		carry = b.majority(b.not(a[i]), c[i], carry)
	}
	return carry
}

// Public integer limit: sum(h16) < ceil((9/10-delta)*2^16/rho).
// The caller must supply a justified delta; this component does not certify it.
func threshold(rho, delta string) (uint64, error) {
	r, ok := new(big.Rat).SetString(rho)
	d, ok2 := new(big.Rat).SetString(delta)
	if !ok || !ok2 || r.Cmp(big.NewRat(1, 1)) < 0 || d.Sign() < 0 || d.Cmp(big.NewRat(9, 10)) >= 0 {
		return 0, fmt.Errorf("invalid public guard threshold")
	}
	x := new(big.Rat).Sub(big.NewRat(9, 10), d)
	x.Quo(x, r).Mul(x, big.NewRat(1<<16, 1))
	n := new(big.Int).Add(x.Num(), new(big.Int).Sub(x.Denom(), big.NewInt(1)))
	return n.Quo(n, x.Denom()).Uint64(), nil
}

func build(n, k int, limit, residualLimit, normLimit uint64, capacity int) (*circuit.Circuit, error) {
	if n < k || k < 2 || limit == 0 || residualLimit == 0 || normLimit == 0 || n > (1<<26) {
		return nil, fmt.Errorf("invalid guard circuit shape")
	}
	input := 17*n + 128
	b := builder{c: circuit.Circuit{NumWires: 2 * input}}
	if capacity > 0 {
		b.c.Gates = make([]circuit.Gate, 0, capacity)
	}
	b.c.Inputs = circuit.IO{{Name: "garbler", Type: types.Info{Type: types.TUint, Bits: types.Size(input)}},
		{Name: "evaluator", Type: types.Info{Type: types.TUint, Bits: types.Size(input)}}}
	b.c.Outputs = circuit.IO{{Name: "pass", Type: types.Info{Type: types.TBool, Bits: 1}}}
	b.zero = b.xor(0, 0)
	b.one = b.gate(circuit.XNOR, 0, 0)
	top := make([][]circuit.Wire, k-1)
	for i := range top {
		top[i] = b.constant(0, 17)
	}
	for row := 0; row < n; row++ {
		x := b.add(wireRange(17*row, 17), wireRange(input+17*row, 17))
		for j := range top {
			swap := b.less(top[j], x)
			for bit := range x {
				d := b.and(swap, b.xor(x[bit], top[j][bit]))
				top[j][bit], x[bit] = b.xor(top[j][bit], d), b.xor(x[bit], d)
			}
		}
	}
	width := 17 + bits.Len(uint(k-1))
	sum := b.constant(0, width)
	for _, v := range top {
		v = append(v, b.constant(0, width-17)...)
		sum = b.add(sum, v)
	}
	pass := b.less(sum, b.constant(limit, width))
	for i, limit := range []uint64{residualLimit, normLimit} {
		offset := 17*n + 64*i
		v := b.add(wireRange(offset, 64), wireRange(input+offset, 64))
		pass = b.and(pass, b.less(v, b.constant(limit, 64)))
	}
	b.xor(pass, b.zero) // one output wire, last in the circuit
	b.c.NumGates = len(b.c.Gates)
	return &b.c, nil
}

type fixture struct {
	Name                                                 string
	Owners, K                                            int
	H                                                    []uint32
	Rho, Delta, Residual, Norm, ResidualLimit, NormLimit string
	Want                                                 bool
}

func number(t *testing.T, s string) uint64 {
	t.Helper()
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func random64(t *testing.T) uint64 {
	t.Helper()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return binary.LittleEndian.Uint64(b[:])
}

// Observer-only two-owner input sharing. Three-owner folding is refused.
func inputs(t *testing.T, d fixture) ([2][]bool, uint64) {
	t.Helper()
	if err := roster(d.Owners); err != nil {
		t.Fatal(err)
	}
	n := len(d.H)
	width := 17*n + 128
	all := make([][]uint64, d.Owners)
	for i := range all {
		all[i] = make([]uint64, n+2)
	}
	for j := 0; j < n+2; j++ {
		value, mask := uint64(0), ^uint64(0)
		if j < n {
			value = uint64(d.H[j])
			mask = (1 << 17) - 1
			if value > mask {
				t.Fatal("leverage fixture exceeds ring")
			}
		} else if j == n {
			value = number(t, d.Residual)
		} else {
			value = number(t, d.Norm)
		}
		for o := 1; o < d.Owners; o++ {
			all[o][j] = random64(t) & mask
			value -= all[o][j]
		}
		all[0][j] = value & mask
	}
	foldBytes := uint64(0)
	var out [2][]bool
	for o := range out {
		out[o] = make([]bool, width)
		offset := 0
		for j, v := range all[o] {
			w := 64
			if j < n {
				w = 17
			}
			for bit := 0; bit < w; bit++ {
				out[o][offset+bit] = v>>bit&1 != 0
			}
			offset += w
		}
		clear(all[o])
	}
	return out, foldBytes
}

type base struct {
	wires    []ot.Wire
	selected []ot.Label
	delta    ot.Label
	bytes    uint64
}

func newBase(t *testing.T) base {
	t.Helper()
	curve := elliptic.P256()
	setup, err := ot.GenerateCOSenderSetup(rand.Reader, curve)
	if err != nil {
		t.Fatal(err)
	}
	wires, err := checked.RandomBaseWires()
	if err != nil {
		t.Fatal(err)
	}
	delta, err := ot.NewLabel(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	choices := make([]bool, checked.Security)
	for i := range choices {
		choices[i] = delta.Bit(i) == 1
	}
	bundle, points, err := ot.BuildCOChoices(rand.Reader, curve, setup.Ax, setup.Ay, choices)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := ot.EncryptCOCiphertexts(curve, setup, points, wires)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := ot.DecryptCOCiphertexts(curve, bundle, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	size := len(elliptic.MarshalCompressed(curve, setup.Ax, setup.Ay))
	for i, p := range points {
		size += len(elliptic.MarshalCompressed(curve, p.X, p.Y)) + len(encrypted[i].Zero) + len(encrypted[i].One)
	}
	setup.Scalar.SetInt64(0)
	for _, v := range bundle.Scalars {
		v.SetInt64(0)
	}
	clear(bundle.Bits)
	return base{wires, selected, delta, uint64(size)}
}

// Uses the pinned library's actual half-gates and checked padded extension.
// The in-memory component harness counts native payloads, excluding envelopes
// and client relay legs. No table of input labels or plaintext h is an output.
func execute(t *testing.T, d fixture) map[string]any {
	t.Helper()
	start := time.Now()
	n := len(d.H)
	if d.Owners != 2 {
		t.Fatal("unsupported fixture roster")
	}
	limit, err := threshold(d.Rho, d.Delta)
	if err != nil {
		t.Fatal(err)
	}
	rLimit, xLimit := number(t, d.ResidualLimit), number(t, d.NormLimit)
	// Account for both parties and the materialized public circuit BEFORE its
	// large allocation. The fixed component envelope is deliberately bounded.
	small, _ := build(d.K, d.K, limit, rLimit, xLimit, 0)
	next, _ := build(d.K+1, d.K, limit, rLimit, xLimit, 0)
	gates := int64(small.NumGates) + int64(n-d.K)*int64(next.NumGates-small.NumGates)
	wires := int64(small.NumWires) + int64(n-d.K)*int64(next.NumWires-small.NumWires)
	ands := int64(small.Stats[circuit.AND]) + int64(n-d.K)*int64(next.Stats[circuit.AND]-small.Stats[circuit.AND])
	// Exact gate preallocation plus a spare gate-sized allocation, table
	// headers, both label sets, OT buffers, half-gate rows, and runtime headroom.
	memory := gates*(2*24+24) + wires*48 + ands*32 + int64(17*n+128)*100 + (128 << 20)
	if memory > 1_800_000_000 {
		t.Fatalf("component memory preflight: %d bytes exceeds 1800000000", memory)
	}
	c, err := build(n, d.K, limit, rLimit, xLimit, int(gates))
	if err != nil {
		t.Fatal(err)
	}
	if int64(c.NumGates) != gates || int64(c.NumWires) != wires {
		t.Fatal("public circuit allocation plan differs")
	}
	// Release temporary construction slices before allocating both parties'
	// labels. This cost remains inside the measured component execution.
	debug.FreeOSMemory()
	input, foldBytes := inputs(t, d)

	pass, result := runCircuit(t, c, input)
	if pass != d.Want {
		t.Fatalf("%s: circuit %v != oracle %v", d.Name, pass, d.Want)
	}
	result["name"], result["owners"], result["n"], result["k"] = d.Name, d.Owners, n, d.K
	result["scope"] = "H6 component only; observer-supplied shares"
	result["fold_bytes"], result["elapsed_seconds"], result["memory_preflight_bytes"] = foldBytes, time.Since(start).Seconds(), memory
	result["protected_arithmetic"], result["production_release"] = false, false
	return result
}

func runCircuit(t *testing.T, c *circuit.Circuit, input [2][]bool) (bool, map[string]any) {
	t.Helper()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	g, err := c.Garble(rand.Reader, key[:])
	if err != nil {
		t.Fatal(err)
	}
	count := len(input[0])
	// Only garbler input pairs and the one-bit decode mask are needed after
	// garbling. Discard interior garbler labels before the evaluator allocates
	// its wire array; do not retain two full wire histories at the same time.
	inputLabels := append([]ot.Wire(nil), g.Wires[:2*count]...)
	decode := g.Wires[c.NumWires-1].L0.S()
	clear(g.Wires)
	g.Wires = nil
	debug.FreeOSMemory()
	w := make([]ot.Label, c.NumWires)
	for i, choice := range input[0] {
		w[i] = circuit.LabelForBit(inputLabels[i], choice)
	}
	b := newBase(t)
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("exact-guard-component/%x", nonce)
	recv, u, check, err := checked.ExtendReceiver(b.wires, input[1], count, "guard17", domain)
	if err != nil {
		t.Fatal(err)
	}
	send, err := checked.ExtendSender(b.selected, b.delta, u, count, count, "guard17", domain, check)
	if err != nil {
		t.Fatal(err)
	}
	for i, choice := range input[1] {
		branch := byte(0)
		if choice {
			branch = 1
		}
		zero := checked.Pad(send[i], i, 0)
		oneSeed := send[i]
		oneSeed.Xor(b.delta)
		one := checked.Pad(oneSeed, i, 1)
		zero.Xor(inputLabels[count+i].L0)
		one.Xor(inputLabels[count+i].L1)
		selected := zero
		if choice {
			selected = one
		}
		selected.Xor(checked.Pad(recv[i], i, branch))
		w[count+i] = selected
	}
	tables := uint64(0)
	for i, row := range g.Gates {
		if c.Gates[i].Op == circuit.AND && len(row) != 2 {
			t.Fatal("not a half-gates AND")
		}
		tables += uint64(len(row) * 16)
	}
	if err = c.Eval(key[:], w, g.Gates); err != nil {
		t.Fatal(err)
	}
	pass := w[c.NumWires-1].S() != decode

	bytes := tables + uint64(count*16) + b.bytes + uint64(len(u)+len(check)+count*32) + 32 + 2
	return pass, map[string]any{"pass": pass, "output_bits": c.Outputs.Size(), "and_gates": c.Stats[circuit.AND], "gates": c.NumGates, "ots": count, "half_gate_bytes": tables, "base_ot_bytes": b.bytes, "native_payload_bytes": bytes, "scheduled_rounds": 6}
}

func example(n, owners int) fixture {
	d := fixture{Name: "ordinary", Owners: owners, K: 3, H: make([]uint32, n), Rho: "1", Delta: "1/4096",
		Residual: "0", Norm: "1048576", ResidualLimit: "16777216", NormLimit: "1125899906842624", Want: true}
	for i := range d.H {
		d.H[i] = uint32((20*65536 + n - 1) / n)
	}
	return d
}
func clearDecision(t *testing.T, d fixture) bool {
	t.Helper()
	h := append([]uint32(nil), d.H...)
	sort.Slice(h, func(i, j int) bool { return h[i] > h[j] })
	sum := uint64(0)
	for _, x := range h[:d.K-1] {
		sum += uint64(x)
	}
	lim, err := threshold(d.Rho, d.Delta)
	if err != nil {
		t.Fatal(err)
	}
	return sum < lim && number(t, d.Residual) < number(t, d.ResidualLimit) && number(t, d.Norm) < number(t, d.NormLimit)
}
func TestExactGuardCircuit(t *testing.T) {
	for _, owners := range []int{2} {
		for _, k := range []int{2, 3, 5} {
			for caseID := 0; caseID < 8; caseID++ {
				d := example(32, owners)
				d.K = k
				d.Name = fmt.Sprintf("%d/%d/%d", owners, k, caseID)
				for i := range d.H {
					d.H[i] = uint32((i*7919 + caseID*157) % 12000)
				}
				switch caseID {
				case 1:
					d.H[3] = 65536
				case 2:
					d.Residual = d.ResidualLimit
				case 3:
					d.Norm = d.NormLimit
				case 4:
					d.Rho = "4"
				case 5:
					clear(d.H)
					lim, _ := threshold(d.Rho, d.Delta)
					d.H[0] = uint32(lim)
				case 6:
					clear(d.H)
					lim, _ := threshold(d.Rho, d.Delta)
					d.H[0] = uint32(lim - 1)
				case 7:
					d.H[0] = (1 << 17) - 1
				}
				d.Want = clearDecision(t, d)
				execute(t, d)
			}
		}
	}
}

func TestExactGuardCircuitConcurrent(t *testing.T) {
	for _, owners := range []int{2} {
		for _, refused := range []bool{false, true} {
			t.Run(fmt.Sprintf("owners%d/refused%v", owners, refused), func(t *testing.T) {
				t.Parallel()
				d := example(64, owners)
				if refused {
					d.H[0] = 65536
				}
				d.Want = clearDecision(t, d)
				execute(t, d)
			})
		}
	}
}
func TestExactGuardCircuitFile(t *testing.T) {
	path := os.Getenv("DSVERT_GUARD_INPUT")
	if path == "" {
		t.Skip("explicit fixture only")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []fixture
	if err = json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	results := []map[string]any{}
	for _, d := range fixtures {
		results = append(results, execute(t, d))
	}
	raw, err = json.MarshalIndent(results, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("DSVERT_GUARD_OUTPUT"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func TestExactGuardCircuitPrice(t *testing.T) {
	n, err := strconv.Atoi(os.Getenv("DSVERT_GUARD_N"))
	if err != nil {
		t.Skip("explicit bounded price only")
	}
	owners, err := strconv.Atoi(os.Getenv("DSVERT_GUARD_OWNERS"))
	if err != nil {
		t.Fatal(err)
	}
	d := example(n, owners)
	d.Want = clearDecision(t, d)
	raw, err := json.Marshal(execute(t, d))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("P5_GUARD_COMPONENT %s\n", raw)
}

func roster(owners int) error {
	if owners != 2 {
		return fmt.Errorf("three-owner layer two refused: three-party circuit specification pending")
	}
	return nil
}
func TestThreeOwnerLayerTwoRefused(t *testing.T) {
	if roster(3) == nil || roster(2) != nil {
		t.Fatal("guard roster boundary")
	}
}

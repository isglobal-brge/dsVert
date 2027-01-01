//go:build dsvert_p5_test

package cross

// Cox-only adapters of the guard's half-gate/checked-OT and three-holder
// GMW fixtures. Protocols and libraries are unchanged; no worker API.
import (
	"crypto/rand"
	"fmt"
	checked "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"
	"github.com/markkurossi/mpc/circuit"
	"github.com/markkurossi/mpc/ot"
	"github.com/markkurossi/mpc/types"
	"math/big"
	"runtime/debug"
	"testing"
)

type coxBuilder struct {
	c         circuit.Circuit
	zero, one circuit.Wire
}

func (b *coxBuilder) gate(op circuit.Operation, a, c circuit.Wire) circuit.Wire {
	w := circuit.Wire(b.c.NumWires)
	b.c.NumWires++
	b.c.Gates = append(b.c.Gates, circuit.Gate{Op: op, Input0: a, Input1: c, Output: w})
	b.c.Stats[op]++
	return w
}
func (b *coxBuilder) xor(a, c circuit.Wire) circuit.Wire { return b.gate(circuit.XOR, a, c) }
func (b *coxBuilder) and(a, c circuit.Wire) circuit.Wire { return b.gate(circuit.AND, a, c) }
func (b *coxBuilder) not(a circuit.Wire) circuit.Wire    { return b.gate(circuit.XNOR, a, b.zero) }
func (b *coxBuilder) majority(a, c, d circuit.Wire) circuit.Wire {
	return b.xor(a, b.and(b.xor(a, c), b.xor(a, d)))
}
func (b *coxBuilder) constant(v uint64, n int) []circuit.Wire {
	out := make([]circuit.Wire, n)
	for i := range out {
		out[i] = b.zero
		if i < 64 && v>>i&1 != 0 {
			out[i] = b.one
		}
	}
	return out
}
func coxWires(start, n int) []circuit.Wire {
	out := make([]circuit.Wire, n)
	for i := range out {
		out[i] = circuit.Wire(start + i)
	}
	return out
}
func (b *coxBuilder) add(a, c []circuit.Wire) []circuit.Wire {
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
func (b *coxBuilder) less(a, c []circuit.Wire) circuit.Wire {
	carry := b.zero
	for i := range a {
		carry = b.majority(b.not(a[i]), c[i], carry)
	}
	return carry
}

func coxYao(t *testing.T, r *coxRouter, c *circuit.Circuit, input [2][]bool) [][]byte {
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
	outputs := int(c.Outputs.Size())
	decode := make([]bool, outputs)
	for i := range decode {
		decode[i] = g.Wires[c.NumWires-outputs+i].L0.S()
	}
	clear(g.Wires)
	g.Wires = nil
	debug.FreeOSMemory()
	w := make([]ot.Label, c.NumWires)
	for i, choice := range input[0] {
		w[i] = circuit.LabelForBit(inputLabels[i], choice)
	}
	b := coxNewBase(t)
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("cox-circuit/%x", nonce)
	recv, u, check, err := checked.ExtendReceiver(b.wires, input[1], count, "cox-circuit", domain)
	if err != nil {
		t.Fatal(err)
	}
	send, err := checked.ExtendSender(b.selected, b.delta, u, count, count, "cox-circuit", domain, check)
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
	out := [][]byte{make([]byte, outputs), make([]byte, outputs)}
	// The garbler retains decode bits, the evaluator retains label selection
	// bits. No output is decoded here; the caller names permitted openings.
	for i := range decode {
		if decode[i] {
			out[0][i] = 1
		}
		if w[c.NumWires-outputs+i].S() {
			out[1][i] = 1
		}
	}

	bytes := tables + uint64(count*16) + b.bytes + uint64(len(u)+len(check)+count*32) + 32 + 2
	r.f.he.Cost.Bytes += bytes
	r.f.he.Cost.Rounds += 6
	return out
}

func (b *coxBuilder) integer(x *big.Int, width int) []circuit.Wire {
	out := make([]circuit.Wire, width)
	for i := range out {
		out[i] = b.zero
		if x.Bit(i) != 0 {
			out[i] = b.one
		}
	}
	return out
}
func (b *coxBuilder) selectWord(s circuit.Wire, a, c []circuit.Wire) []circuit.Wire {
	out := make([]circuit.Wire, len(a))
	for i := range out {
		out[i] = b.xor(c[i], b.and(s, b.xor(a[i], c[i])))
	}
	return out
}
func (b *coxBuilder) fieldAdd(a, c []circuit.Wire, P *big.Int) []circuit.Wire {
	s := b.add(a, c)
	under := b.less(s, b.integer(P, len(a)))
	neg := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(len(a))), P)
	return b.selectWord(under, s, b.add(s, b.integer(neg, len(a))))
}

// Operations: less compares distinct shuffled keys (opening permitted);
// equal compares adjacent primary keys (output remains shared); positive
// count selectors remain shared. Integer inputs are unscaled field shares.
func coxWordWidth(P *big.Int) int {
	if new(big.Int).And(P, new(big.Int).Sub(P, big.NewInt(1))).Sign() == 0 {
		return P.BitLen() - 1
	}
	return 0
}
func coxCircuit(P *big.Int, owners, count, skip int, op string, constants []int) *circuit.Circuit {
	width := P.BitLen() + 1
	word := coxWordWidth(P)
	if word > 0 {
		width = word
	}
	per := 2 * width * count
	b := coxBuilder{c: circuit.Circuit{NumWires: owners * per}}
	for o := 0; o < owners; o++ {
		b.c.Inputs = append(b.c.Inputs, circuit.IOArg{Name: fmt.Sprint(o), Type: types.Info{Type: types.TUint, Bits: types.Size(per)}})
	}
	b.zero = b.xor(0, 0)
	b.one = b.gate(circuit.XNOR, 0, 0)
	outputs := make([]circuit.Wire, count)
	for j := 0; j < count; j++ {
		a, c := coxWires(2*j*width, width), coxWires((2*j+1)*width, width)
		for o := 1; o < owners; o++ {
			if word > 0 {
				a = b.add(a, coxWires(o*per+2*j*width, width))
			} else {
				a = b.fieldAdd(a, coxWires(o*per+2*j*width, width), P)
			}
			if op == "less" || op == "equal" {
				if word > 0 {
					c = b.add(c, coxWires(o*per+(2*j+1)*width, width))
				} else {
					c = b.fieldAdd(c, coxWires(o*per+(2*j+1)*width, width), P)
				}
			}
		}
		switch op {
		case "less":
			outputs[j] = b.less(a, c)
		case "equal":
			eq := b.one
			for k := skip; k < width; k++ {
				eq = b.and(eq, b.not(b.xor(a[k], c[k])))
			}
			outputs[j] = eq
		case "lessconst":
			outputs[j] = b.less(a[skip:], b.integer(big.NewInt(int64(constants[j])), width-skip))
		case "constant":
			eq := b.one
			for k := skip; k < width; k++ {
				v := b.zero
				if (k-skip) < 63 && uint64(constants[j])>>uint(k-skip)&1 != 0 {
					v = b.one
				}
				eq = b.and(eq, b.not(b.xor(a[k], v)))
			}
			outputs[j] = eq
		default:
			panic("Cox circuit operation")
		}
	}
	for _, v := range outputs {
		b.xor(v, b.zero)
	}
	b.c.NumGates = len(b.c.Gates)
	b.c.Outputs = circuit.IO{{Name: "shared", Type: types.Info{Type: types.TUint, Bits: types.Size(count)}}}
	return &b.c
}

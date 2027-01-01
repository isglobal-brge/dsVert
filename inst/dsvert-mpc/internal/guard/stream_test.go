//go:build dsvert_p5_test

package guard

import (
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"math/bits"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	checked "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"
	"github.com/markkurossi/mpc/circuit"
	"github.com/markkurossi/mpc/env"
	"github.com/markkurossi/mpc/ot"
	"github.com/markkurossi/mpc/p2p"
	"github.com/markkurossi/mpc/types"
)

// A chunk retains only top k-1 words and the cumulative validity wire. The
// pinned library carries their labels between circuits; no intermediate decode.
func draftChunk(d budget, P *big.Int, rho string, rows int, final bool) *circuit.Circuit {
	state := 1 + 19*(d.K-1)
	hw, fw := hWidth(d), P.BitLen()+1
	fields := 0
	if final {
		fields = 2 * d.P * d.P * fw
	}
	count := hw*rows + fields
	b := builder{c: circuit.Circuit{NumWires: state + 2*count}}
	b.c.Inputs = circuit.IO{{Name: "inputs", Type: types.Info{Type: types.TUint, Bits: types.Size(state + 2*count)}}}
	b.c.Outputs = circuit.IO{{Name: "state", Type: types.Info{Type: types.TUint, Bits: types.Size(state)}}}
	b.zero = b.xor(0, 0)
	b.one = b.not(b.zero)
	valid := circuit.Wire(0)
	top := make([][]circuit.Wire, d.K-1)
	for i := range top {
		top[i] = wireRange(1+19*i, 19)
	}
	for row := 0; row < rows; row++ {
		h := b.add(wireRange(state+hw*row, hw), wireRange(state+count+hw*row, hw))
		shifted := b.addConstant(h, big.NewInt(65536))
		valid = b.and(valid, b.lessConstant(shifted, big.NewInt(3*65536+1)))
		x := append([]circuit.Wire{}, shifted[:19]...)
		for j := range top {
			swap := b.less(top[j], x)
			for bit := range x {
				v := b.and(swap, b.xor(x[bit], top[j][bit]))
				top[j][bit], x[bit] = b.xor(top[j][bit], v), b.xor(x[bit], v)
			}
		}
	}
	if final {
		width := 19 + bits.Len(uint(d.K-1))
		sum := b.constant(0, width)
		for _, v := range top {
			sum = b.add(sum, append(v, b.constant(0, width-19)...))
		}
		limit, _ := d.limit(rho)
		valid = b.and(valid, b.lessConstant(sum, new(big.Int).SetUint64(limit)))
		for j := 0; j < 2*d.P*d.P; j++ {
			offset := state + hw*rows + j*fw
			value := b.fieldSum(wireRange(offset, fw), wireRange(count+offset, fw), P)
			bound := new(big.Int).Lsh(big.NewInt(1), 56)
			if j >= d.P*d.P {
				bound.SetUint64(d.ResidualUnits)
			}
			valid = b.and(valid, b.withinField(value, P, bound))
		}
	}
	b.xor(valid, b.zero)
	for _, v := range top {
		for _, bit := range v {
			b.xor(bit, b.zero)
		}
	}
	b.c.NumGates = len(b.c.Gates)
	return &b.c
}

type pipeRW struct {
	io.Reader
	io.Writer
}

func streamDecision(t *testing.T, d budget, P *big.Int, rho string, x, r, h cross.GuardShares) (bool, map[string]any) {
	startTime := time.Now()
	input := draftInputs(d, P, x, r, h)
	count := len(input[0])
	state := 1 + 19*(d.K-1)
	var key, nonce [32]byte
	if _, e := rand.Read(key[:]); e != nil {
		t.Fatal(e)
	}
	if _, e := rand.Read(nonce[:]); e != nil {
		t.Fatal(e)
	}
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	sender := p2p.NewConn(pipeRW{Reader: reader, Writer: writer})
	receiver := p2p.NewConn(pipeRW{Reader: reader, Writer: io.Discard})
	defer receiver.Close()
	stream, e := circuit.NewStreaming(&env.Config{}, key[:], wireRange(0, 2*count+state), sender)
	if e != nil {
		t.Fatal(e)
	}
	selected := make([]ot.Label, 2*count+state)
	var initialData ot.LabelData
	var initialBytes uint64
	initialLabel := func(wire int, bit bool) {
		label := circuit.LabelForBit(stream.GetInput(circuit.Wire(wire)), bit)
		packet := label.Bytes(&initialData)
		selected[wire].SetBytes(packet)
		initialBytes += uint64(len(packet))
	}
	for i, v := range input[0] {
		initialLabel(i, v)
	}
	for i := 0; i < state; i++ {
		initialLabel(2*count+i, i == 0)
	}
	base := newBase(t)
	// The initial public state also needs selected labels at the evaluator.
	payload := base.bytes + initialBytes + 64 + 2
	messages := 3
	for start := 0; start < count; start += 32768 {
		end := min(count, start+32768)
		domain := fmt.Sprintf("guard-stream/%x/%d", nonce, start)
		recv, u, check, e := checked.ExtendReceiver(base.wires, input[1][start:end], end-start, "guard", domain)
		if e != nil {
			t.Fatal(e)
		}
		send, e := checked.ExtendSender(base.selected, base.delta, u, end-start, end-start, "guard", domain, check)
		if e != nil {
			t.Fatal(e)
		}
		for i, choice := range input[1][start:end] {
			pair := stream.GetInput(circuit.Wire(count + start + i))
			zero := checked.Pad(send[i], i, 0)
			seed := send[i]
			seed.Xor(base.delta)
			one := checked.Pad(seed, i, 1)
			zero.Xor(pair.L0)
			one.Xor(pair.L1)
			label, branch := zero, byte(0)
			if choice {
				label = one
				branch = 1
			}
			label.Xor(checked.Pad(recv[i], i, branch))
			selected[count+start+i] = label
		}
		payload += uint64(len(u) + len(check) + (end-start)*32)
		messages += 2
	}
	hw := hWidth(d)
	ands, gates, chunks := 0, 0, 0
	// The library stream feeds a local packetizer. Both owners construct the
	// public circuit, so only its half-gate tables cross the counted wire.
	for start := 0; start < d.N; start += 1024 {
		rows := min(1024, d.N-start)
		final := start+rows == d.N
		c := draftChunk(d, P, rho, rows, final)
		in := wireRange(2*count, state)
		for owner := 0; owner < 2; owner++ {
			in = append(in, wireRange(owner*count+hw*start, hw*rows)...)
			if final {
				in = append(in, wireRange(owner*count+hw*d.N, count-hw*d.N)...)
			}
		}
		out := wireRange(2*count, state)
		wires := make([]ot.Label, c.NumWires)
		for i, wire := range in {
			wires[i] = selected[wire]
		}
		done := make(chan error, 1)
		go func() {
			_, _, e := stream.Garble(c, in, out)
			if e == nil {
				e = sender.Flush()
			}
			done <- e
		}()
		packet := make([]byte, 0, int(c.Stats[circuit.AND])*32)
		var data ot.LabelData
		var label ot.Label
		for _, gate := range c.Gates {
			op, e := receiver.ReceiveByte()
			if e != nil {
				t.Fatal(e)
			}
			if circuit.Operation(op&15) != gate.Op {
				t.Fatal("stream operation differs")
			}
			for j := 0; j < 3; j++ {
				if op&16 != 0 {
					_, e = receiver.ReceiveUint16()
				} else {
					_, e = receiver.ReceiveUint32()
				}
				if e != nil {
					t.Fatal(e)
				}
			}
			if gate.Op == circuit.AND {
				for j := 0; j < 2; j++ {
					if e = receiver.ReceiveLabel(&label, &data); e != nil {
						t.Fatal(e)
					}
					packet = append(packet, label.Bytes(&data)...)
				}
			}
		}
		if e = <-done; e != nil {
			t.Fatal(e)
		}
		// This is the recipient's exact compact-table decoder. The library's
		// local opcode/index stream is never counted as a network message.
		tables := make([][]ot.Label, c.NumGates)
		offset := 0
		for i, gate := range c.Gates {
			if gate.Op == circuit.AND {
				tables[i] = make([]ot.Label, 2)
				for j := range tables[i] {
					tables[i][j].SetBytes(packet[offset : offset+16])
					offset += 16
				}
			}
		}
		if offset != len(packet) {
			t.Fatal("compact circuit packet shape")
		}
		payload += uint64(len(packet))
		if e = c.Eval(key[:], wires, tables); e != nil {
			t.Fatal(e)
		}
		copy(selected[2*count:], wires[c.NumWires-state:])
		ands += int(c.Stats[circuit.AND])
		gates += c.NumGates
		chunks++
	}
	if e = sender.Close(); e != nil {
		t.Fatal(e)
	}

	messages += chunks + 2
	pass := selected[2*count].S() != stream.GetInput(circuit.Wire(2*count)).L0.S()
	return pass, map[string]any{"pass": pass, "output_bits": 1, "backend": "streaming half-gates", "and_gates": ands, "gates": gates, "ots": count, "base_ot_bytes": base.bytes, "initial_label_bytes": initialBytes, "native_payload_bytes": payload, "scheduled_rounds": 6, "payload_messages": messages, "circuit_chunks": chunks, "rows_per_chunk": 1024, "table_wire_bytes": uint64(ands) * 32, "local_library_stream_bytes": sender.Stats.Sent.Load(), "elapsed_seconds": time.Since(startTime).Seconds()}
}

func TestStreamCarry(t *testing.T) {
	d, _ := publicBudget(2051, 2, 2, 3)
	P := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 204), big.NewInt(1))
	for _, refuse := range []bool{false, true} {
		x, r, h := cross.GuardEmpty(4), cross.GuardEmpty(4), cross.GuardEmpty(d.N)
		for i := range h[0] {
			h[0][i].SetInt64(17)
			h[1][i].SetInt64(-11)
		}
		if refuse {
			h[0][1023].SetInt64(33000)
			h[0][2049].SetInt64(33000)
		}
		pass, result := streamDecision(t, d, P, "1", x, r, h)
		if pass == refuse || result["circuit_chunks"] != 3 {
			t.Fatal("stream state across chunk boundaries")
		}
	}
}
func TestProtectedGuardConcurrent(t *testing.T) {
	// Two analysts share the harness's CPU and process memory budget.
	for _, owners := range []int{2, 3} {
		t.Run(fmt.Sprint(owners), func(t *testing.T) {
			t.Parallel()
			d, _ := publicBudget(17, 2, owners, 3)
			P := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 204), big.NewInt(1))
			x, r, h := cross.GuardEmpty(4, owners), cross.GuardEmpty(4, owners), cross.GuardEmpty(17, owners)
			pass, _ := draftDecision(t, d, P, "1", x, r, h)
			if !pass {
				t.Fatal("concurrent decision")
			}
		})
	}
}

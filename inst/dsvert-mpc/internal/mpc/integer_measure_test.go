package mpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"testing"
	"time"
)

// Explicit complete primitive batch, including real preprocessing. This native
// measurement complements (and never substitutes for) the strict DSI run.
func TestIntegerBatchMeasurement(t *testing.T) {
	kind := os.Getenv("DSVERT_P5_INTEGER_BATCH")
	if kind == "" {
		t.Skip("explicit complete-batch measurement")
	}
	if kind != "truncpr" && kind != "compare" {
		t.Fatal("unknown integer measurement")
	}
	owners, err := strconv.Atoi(os.Getenv("DSVERT_P5_EDABIT_OWNERS"))
	if err != nil || owners < 2 || owners > 3 {
		t.Fatal("invalid measurement roster")
	}
	p := testPlan(owners)
	p.MemoryBytes = 256 << 20
	p.Exits = nil
	const f = 40
	inputFraction, k, drop := uint(f), uint(f+3), uint(0)
	if kind == "truncpr" {
		inputFraction, k, drop = 2*f, 2*f+3, f
	}
	p.Wires = []Wire{{Name: "x", Op: "input", Owner: p.Owners[0],
		Bound: new(big.Int).Sub(pow2(inputFraction+2), big.NewInt(1)).String(), Fraction: inputFraction}}
	p.Releases = nil
	for i := 0; i < edaCount; i++ {
		w := Wire{Name: fmt.Sprintf("out%d", i), Op: "ltz", Inputs: []string{"x"}, Bound: "1", IntegerBits: k}
		if kind == "truncpr" {
			w.Op, w.Fraction, w.Drop, w.Bound = "truncpr", f, drop, pow2(f+2).String()
		}
		p.Wires = append(p.Wires, w)
		p.Releases = append(p.Releases, w.Name)
	}
	p, err = p.WithSizedField()
	if err != nil {
		t.Fatal(err)
	}
	counters := make([]binaryCounter, owners)
	got := make([][][]byte, owners)
	start := time.Now()
	parallelMASCOTPlan(t, p, func(i int, outer *mascot) error {
		relay := &binaryMeasure{outer.transport, p.Owners[i], &counters[i]}
		backend := NewMASCOTEdaBits(relay, outer.journal)
		backend.bitBatch = os.Getenv("DSVERT_P5_BIT_BATCH") == "1"
		s, err := NewOnline(p, p.Owners[i], relay, outer.journal, backend)
		if err != nil {
			return err
		}
		defer s.Close()
		if err = s.Begin("integer-batch"); err != nil {
			return err
		}
		var clear []*big.Int
		if i == 0 {
			clear = []*big.Int{new(big.Int).Mul(big.NewInt(-13), pow2(inputFraction-3))}
		}
		input, err := s.Input(p.Owners[0], "x", clear)
		if err != nil {
			return err
		}
		for index, name := range p.Releases {
			if kind == "truncpr" {
				_, err = s.TruncPr(name, input[0])
			} else {
				_, err = s.LTZ(name, input[0])
			}
			if err != nil {
				return err
			}
			if i == 0 && (index == 0 || (index+1)%256 == 0) {
				fmt.Printf("P5_INTEGER_PROGRESS operators=%d/%d wall_seconds=%.3f\n", index+1, edaCount, time.Since(start).Seconds())
			}
		}
		if err = s.Check("integer-batch"); err != nil {
			return err
		}
		got[i], err = s.Release(p.Releases)
		return err
	}, false, 870*time.Second)
	field, _ := NewField(p.Prime)
	want := big.NewInt(1)
	if kind == "truncpr" {
		want.Mul(big.NewInt(-13), pow2(f-3))
	}
	for j := 0; j < edaCount; j++ {
		sum := new(big.Int)
		for i := range got {
			if len(got[i]) != edaCount {
				t.Fatal(errors.New("incomplete checked batch"))
			}
			sum = field.add(sum, new(big.Int).SetBytes(got[i][j]))
		}
		signed, _ := field.Signed(sum)
		if signed.Cmp(want) != 0 {
			t.Fatal("integer batch identity differs")
		}
	}
	var bytes, rounds uint64
	for _, c := range counters {
		bytes += c.Bytes
		rounds = max(rounds, c.Rounds)
	}
	result, _ := json.Marshal(map[string]any{"primitive": kind, "owners": owners,
		"batch": edaCount, "field_bits": field.prime.BitLen(), "fraction": f,
		"raw_peer_bytes": bytes, "rounds": rounds, "wall_seconds": time.Since(start).Seconds(),
		"scope": "native-only", "bit_backend": "edabits", "status": "completed",
		"includes": "real MASCOT, Tinier, checked daBits, both mask widths, input, online and MAC checks",
		"excludes": "federation envelopes and DSI encoding", "binary_ot_padding_rows": 192,
		"ot_extension": measuredOT(), "batched_random_bits": os.Getenv("DSVERT_P5_BIT_BATCH") == "1"})
	fmt.Println("P5_INTEGER_BATCH " + string(result))
}

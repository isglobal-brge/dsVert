package mpc

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"
)

const testPrime = "115792089237316195423570985008687907853269984665640564039457584007913129639747" // 2^256-189; test profile only.
func testPlan(k int) Plan {
	owners := []string{"A", "B", "C"}[:k]
	sources := make([]Source, k)
	for i, o := range owners {
		sources[i] = Source{o, "revision-1"}
	}
	return Plan{Version: "draft1-test", Job: "synthetic", Family: "reference", Alignment: "aligned", Cohort: "complete",
		Owners: owners, Sources: sources, Prime: testPrime, MaskBits: 64, CheckBits: 40, OTBits: 128, MemoryBytes: 1 << 20,
		Wires: []Wire{{Name: "x", Op: "input", Bound: "16"}, {Name: "y", Op: "input", Bound: "16"},
			{Name: "sum", Op: "add", Bound: "32", Inputs: []string{"x", "y"}},
			{Name: "scaled", Op: "scale", Constant: "-3", Bound: "96", Inputs: []string{"sum"}}}, Releases: []string{"scaled"}}
}

// Test dealer is compiled only into the Go test executable. No production
// constructor, command, option or selector can call this injection routine.
func dealerInput(t *testing.T, sessions []*Session, name string, clear int64) []Share {
	t.Helper()
	f := sessions[0].field
	alpha := new(big.Int)
	for _, s := range sessions {
		alpha = f.add(alpha, s.alpha)
	}
	x := f.normalize(big.NewInt(clear))
	mac := f.mul(alpha, x)
	handles := make([]Share, len(sessions))
	for i, s := range sessions {
		a, b := x, mac
		if i < len(sessions)-1 {
			var err error
			a, err = f.random()
			if err != nil {
				t.Fatal(err)
			}
			b, err = f.random()
			if err != nil {
				t.Fatal(err)
			}
		}
		handles[i] = s.store(name, value{new(big.Int).Set(a), new(big.Int).Set(b)})
		x = f.sub(x, a)
		mac = f.sub(mac, b)
	}
	return handles
}
func dealerOpen(t *testing.T, sessions []*Session, shares []Share) *big.Int {
	t.Helper()
	f := sessions[0].field
	x, mac, alpha := new(big.Int), new(big.Int), new(big.Int)
	for i, s := range sessions {
		v, err := s.get(shares[i])
		if err != nil {
			t.Fatal(err)
		}
		x = f.add(x, v.x)
		mac = f.add(mac, v.mac)
		alpha = f.add(alpha, s.alpha)
	}
	if f.mul(alpha, x).Cmp(mac) != 0 {
		t.Fatal("reference authentication identity differs")
	}
	signed, _ := f.Signed(x)
	return signed
}

func TestFieldExactArithmetic(t *testing.T) {
	f, err := NewField(testPrime)
	if err != nil {
		t.Fatal(err)
	}
	limit := new(big.Int).Rsh(f.Prime(), 65)
	if !f.Fits(limit, 64) || f.Fits(new(big.Int).Add(limit, big.NewInt(1)), 64) || f.Fits(limit, 63) {
		t.Fatal("field margin")
	}
	for _, x := range []*big.Int{new(big.Int), big.NewInt(1), new(big.Int).Sub(f.Prime(), big.NewInt(1)), limit} {
		data, err := f.Encode(x)
		if err != nil {
			t.Fatal(err)
		}
		got, err := f.Decode(data)
		if err != nil || got.Cmp(x) != 0 {
			t.Fatal("exact field codec")
		}
	}
	for _, p := range []string{"", "01", "2", "15", "-7"} {
		if _, err := NewField(p); err == nil {
			t.Fatal("invalid field")
		}
	}
	for _, x := range []float64{-13.0 / 8, 0, 13.0 / 8, math.Nextafter(.5, 0), math.Nextafter(.5, 1), math.SmallestNonzeroFloat64} {
		for _, fraction := range []int{0, 1, 40, 80} {
			z, e, err := f.Quantize(x, fraction, limit)
			if err != nil {
				t.Fatal(err)
			}
			signed, _ := f.Signed(z)
			r := new(big.Rat).SetFrac(signed, new(big.Int).Lsh(big.NewInt(1), uint(fraction)))
			want := new(big.Rat).Abs(new(big.Rat).Sub(r, new(big.Rat).SetFloat64(x)))
			if e.Cmp(want) != 0 || e.Cmp(new(big.Rat).SetFrac64(1, 1)) > 0 {
				t.Fatal("quantization bound")
			}
		}
	}
	for _, x := range []float64{math.Inf(1), math.NaN()} {
		if _, _, err := f.Quantize(x, 40, limit); err == nil {
			t.Fatal("nonfinite input")
		}
	}
	if _, err := f.Decode(f.Prime().Bytes()); err == nil {
		t.Fatal("noncanonical residue")
	}
}

func TestDealerLinearLifecycle(t *testing.T) {
	for _, k := range []int{2, 3} {
		for _, x := range []int64{-16, -1, 0, 1, 16} {
			p := testPlan(k)
			sessions := make([]*Session, k)
			for i, owner := range p.Owners {
				var err error
				sessions[i], err = NewSession(p, owner)
				if err != nil {
					t.Fatal(err)
				}
			}
			// Caller edits cannot change the active plan.
			p.Wires[2].Inputs[0] = "wrong"
			a := dealerInput(t, sessions, "x", x)
			b := dealerInput(t, sessions, "y", 3)
			sum, scaled := make([]Share, k), make([]Share, k)
			for i, s := range sessions {
				var err error
				sum[i], err = s.Add("sum", a[i], b[i])
				if err != nil {
					t.Fatal(err)
				}
				scaled[i], err = s.Scale("scaled", sum[i])
				if err != nil {
					t.Fatal(err)
				}
				if _, err = s.Add("sum", a[i], b[i]); err == nil {
					t.Fatal("duplicate planned operation")
				}
				if _, err = s.Release([]string{"scaled"}); err != ErrSchedule {
					t.Fatal("release unavailable")
				}
				if err = s.Check("batch"); err != ErrSchedule {
					t.Fatal("check unavailable")
				}
				if _, err = s.Entry("total", big.NewInt(16), 40); err != ErrEntry {
					t.Fatal("production entry unavailable")
				}
				if _, err = json.Marshal(scaled[i]); err == nil {
					t.Fatal("share serialization")
				}
				if fmt.Sprintf("%#v", scaled[i]) != "<MPC share>" || fmt.Sprintf("%+v", s) != "<MPC session>" {
					t.Fatal("opaque formatting")
				}
			}
			if dealerOpen(t, sessions, scaled).Cmp(big.NewInt(-3*(x+3))) != 0 {
				t.Fatal("linear identity")
			}
			if _, err := sessions[0].get(a[1]); err == nil {
				t.Fatal("foreign session handle")
			}
			for i, s := range sessions {
				retained := s.values["x"].x
				s.Close()
				s.Close()
				if s.alpha.Sign() != 0 || retained.Sign() != 0 || len(s.values) != 0 {
					t.Fatal("session cleanup")
				}
				if _, err := s.get(a[i]); err == nil {
					t.Fatal("closed share")
				}
			}
		}
	}
}

func TestReleaseReconstructionIsExactBeforeFloat(t *testing.T) {
	f, _ := NewField(testPrime)
	for _, k := range []int{2, 3} {
		for _, z := range []int64{-13, 0, 13} {
			rest := f.normalize(big.NewInt(z))
			parts := make([][]byte, k)
			for i := range parts {
				x := rest
				if i < k-1 {
					var err error
					x, err = f.random()
					if err != nil {
						t.Fatal(err)
					}
				}
				parts[i], _ = f.Encode(x)
				rest = f.sub(rest, x)
			}
			got, e, err := f.Reconstruct(parts, 3)
			if err != nil || got != float64(z)/8 || e.Sign() != 0 {
				t.Fatal("dyadic release")
			}
		}
	}
	// Non-dyadic binary64 conversion after a wide fixed-point result is charged.
	z := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 60), big.NewInt(1))
	a, _ := f.Encode(z)
	b, _ := f.Encode(new(big.Int))
	_, e, err := f.Reconstruct([][]byte{a, b}, 60)
	if err != nil || e.Cmp(new(big.Rat).SetFrac(big.NewInt(1), new(big.Int).Lsh(big.NewInt(1), 60))) != 0 {
		t.Fatal("conversion error")
	}
}

func TestPlansBindRevisionsAndCapacity(t *testing.T) {
	p := testPlan(3)
	first, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	p.Sources[2].Revision = "changed"
	second, _ := p.Digest()
	if first == second {
		t.Fatal("revision not bound")
	}
	p.Owners[2] = p.Owners[1]
	if _, err = p.Digest(); err == nil {
		t.Fatal("duplicate owner")
	}
	p = testPlan(2)
	p.Wires[0].Bound = strings.Repeat("9", 80)
	if _, err = p.Digest(); err == nil {
		t.Fatal("overflowing wire")
	}
	for _, field := range []string{"mask", "check", "ot"} {
		p = testPlan(2)
		switch field {
		case "mask":
			p.MaskBits = 63
		case "check":
			p.CheckBits = 39
		case "ot":
			p.OTBits = 127
		}
		if _, err = p.Digest(); err == nil {
			t.Fatal("parameter floor")
		}
	}
}

package mpc

import (
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestEdaBitIntegerPathsWithTestDealer(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for _, x := range []int64{-15, -8, -1, 0, 1, 8, 15} {
			p := testPlan(owners)
			p.MemoryBytes = 128 << 20
			p.Exits = nil
			p.Prime = new(big.Int).Sub(pow2(128), big.NewInt(159)).String()
			p.Wires = []Wire{{Name: "x", Op: "input", Owner: p.Owners[0], Bound: "15", Fraction: 4},
				{Name: "t", Op: "truncpr", Inputs: []string{"x"}, Bound: "2", Fraction: 1, IntegerBits: 5, Drop: 3},
				{Name: "l", Op: "ltz", Inputs: []string{"x"}, Bound: "1", IntegerBits: 5},
				{Name: "e", Op: "eqz", Inputs: []string{"x"}, Bound: "1", IntegerBits: 5}}
			p.Releases = []string{"t", "l", "e"}
			got := make([][][]byte, owners)
			parallelMASCOTPlan(t, p, func(i int, outer *mascot) error {
				backend := NewMASCOTEdaBits(outer.transport, outer.journal)
				s, err := NewOnline(p, outer.s.owner, outer.transport, outer.journal, backend)
				if err != nil {
					return err
				}
				defer s.Close()
				if err = backend.begin("test-dealer-setup", 1); err != nil {
					return err
				}
				binary, err := backend.binaryBackend()
				if err != nil {
					return err
				}
				if err = backend.end(); err != nil {
					return err
				}
				// Only this test supplies known masks. Normal constructors fill pools
				// exclusively through the full checked edaBit/daBit protocols.
				for _, width := range []uint{3, 4, 5, 64, 65, 66} {
					raw := new(big.Int).Sub(pow2(width), big.NewInt(3))
					b := make([]binaryValue, width)
					for j := range b {
						b[j] = binary.public(byte(raw.Bit(j)))
					}
					backend.edaPool[width] = []edaBit{{backend.s.public(raw), b}}
					backend.edaBytes += uint64(width)*32 + 512
				}
				backend.daPool = []daBit{{backend.s.public(big.NewInt(0)), binary.public(0)}, {backend.s.public(big.NewInt(1)), binary.public(1)}}
				if err = s.Begin("integer"); err != nil {
					return err
				}
				var clear []*big.Int
				if i == 0 {
					clear = []*big.Int{big.NewInt(x)}
				}
				a, err := s.Input(p.Owners[0], "x", clear)
				if err != nil {
					return err
				}
				if _, err = s.TruncPr("t", a[0]); err != nil {
					return err
				}
				if _, err = s.LTZ("l", a[0]); err != nil {
					return err
				}
				if _, err = s.EQZ("e", a[0]); err != nil {
					return err
				}
				if err = s.Check("integer"); err != nil {
					return err
				}
				got[i], err = s.Release(p.Releases)
				return err
			}, false, 120*time.Second)
			field, _ := NewField(p.Prime)
			values := make([]int64, 3)
			for j := range values {
				sum := new(big.Int)
				for i := range got {
					part, err := field.Decode(got[i][j])
					if err != nil {
						t.Fatal(err)
					}
					sum = field.add(sum, part)
				}
				sum, _ = field.Signed(sum)
				values[j] = sum.Int64()
			}
			delta := 8*values[0] - x
			if delta <= -8 || delta >= 8 || values[1] != boolInt(x < 0) || values[2] != boolInt(x == 0) {
				t.Fatal(errors.New("mixed-domain integer result differs"), x, values)
			}
		}
	}
}
func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

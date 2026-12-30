package mpc

import (
	"errors"
	"math/big"
	"math/bits"
	"testing"
	"time"
)

// Functional composition fixture only: the daBit dealer supplies known
// alternating mask bits, with valid MACs, and is never part of a worker.
// The real daBit protocol is checked independently for both rosters; the full
// MASCOT+edaBit batch has a separate explicitly enabled resource test.
func TestEdaBitBothRostersWithDaBitDealer(t *testing.T) {
	for _, owners := range []int{2, 3} {
		p := testPlan(owners)
		p.MemoryBytes = 256 << 20
		p.Prime = new(big.Int).Sub(pow2(128), big.NewInt(159)).String()
		parallelMASCOTPlan(t, p, func(i int, m *mascot) error {
			if err := m.begin("dealer-setup", 1); err != nil {
				return err
			}
			binary, err := m.binaryBackend()
			if err != nil {
				return err
			}
			if err = m.end(); err != nil {
				return err
			}
			n := edaCount * ((edaBucket-1)*owners + bits.Len(uint(owners-1)))
			masks := make([]daBit, n)
			for i := range masks {
				masks[i] = daBit{m.s.public(big.NewInt(int64(i % 2))), binary.public(byte(i % 2))}
			}
			v, err := m.combineEdaBits(5, "dealer-eda", masks)
			clearDaBits(masks)
			if err != nil {
				return err
			}
			defer clearEdaBits(v)
			if err = m.begin("dealer-eda-verify", 1); err != nil {
				return err
			}
			a := make([]value, len(v))
			b := make([]binaryValue, 0, 5*len(v))
			for i, x := range v {
				a[i] = x.a
				b = append(b, x.b...)
			}
			ac, err := m.s.open("verify", a)
			if err != nil {
				return err
			}
			bc, err := binary.open(b)
			if err != nil {
				return err
			}
			if err = m.end(); err != nil {
				return err
			}
			for i, x := range ac {
				want := new(big.Int)
				for j := 0; j < 5; j++ {
					want.SetBit(want, j, uint(bc[5*i+j]))
				}
				if x.Cmp(want) != 0 {
					return errors.New("mixed-domain value differs")
				}
			}
			return nil
		}, false, 400*time.Second)
	}
}

package mpc

import (
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestDaBitTwoAndThreeOwners(t *testing.T) {
	for _, owners := range []int{2, 3} {
		p := testPlan(owners)
		p.MemoryBytes = 128 << 20
		p.Prime = new(big.Int).Sub(pow2(128), big.NewInt(159)).String()
		parallelMASCOTPlan(t, p, func(i int, m *mascot) error {
			v, err := m.checkedDaBits("functional", 8)
			if err != nil {
				return err
			}
			defer clearDaBits(v)
			if err = m.begin("open-functional", 1); err != nil {
				return err
			}
			a := make([]value, len(v))
			b := make([]binaryValue, len(v))
			for i, x := range v {
				a[i] = x.a
				b[i] = x.b
			}
			ac, err := m.s.open("functional", a)
			if err != nil {
				return err
			}
			bc, err := m.binary.open(b)
			if err != nil {
				return err
			}
			if err = m.end(); err != nil {
				return err
			}
			for i, x := range ac {
				if x.Cmp(big.NewInt(int64(bc[i]))) != 0 {
					return errors.New("daBit domains differ")
				}
			}
			return nil
		}, false, 800*time.Second)
	}
}

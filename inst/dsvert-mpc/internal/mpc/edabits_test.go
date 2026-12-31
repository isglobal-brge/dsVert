package mpc

import (
	"errors"
	"math/big"
	"os"
	"strconv"
	"testing"
	"time"
)

// The published minimum batch is deliberately not shrunk for this fixture.
// Run each roster separately under the external 895-second/2GB watchdog.
func TestEdaBitPublishedBatch(t *testing.T) {
	owners, err := strconv.Atoi(os.Getenv("DSVERT_P5_EDABIT_OWNERS"))
	if err != nil || owners < 2 || owners > 3 {
		t.Skip("explicit complete-batch measurement")
	}
	p := testPlan(owners)
	p.MemoryBytes = 256 << 20
	p.Prime = new(big.Int).Sub(pow2(128), big.NewInt(159)).String()
	parallelMASCOTPlan(t, p, func(i int, m *mascot) error {
		m.bitBatch = os.Getenv("DSVERT_P5_BIT_BATCH") == "1"
		v, err := m.generateEdaBits(3)
		if err != nil {
			return err
		}
		defer clearEdaBits(v)
		if len(v) != edaCount {
			return errors.New("published output count differs")
		}
		if err = m.begin("eda-functional-open", 1); err != nil {
			return err
		}
		a := make([]value, len(v))
		b := make([]binaryValue, 0, 3*len(v))
		for i, x := range v {
			a[i] = x.a
			b = append(b, x.b...)
		}
		ac, err := m.s.open("eda-functional", a)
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
			want := int64(bc[3*i] + 2*bc[3*i+1] + 4*bc[3*i+2])
			if x.Cmp(big.NewInt(want)) != 0 {
				return errors.New("edaBit binary and arithmetic values differ")
			}
		}
		return nil
	}, false, 870*time.Second)
}

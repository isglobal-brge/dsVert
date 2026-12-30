//go:build p5integration

package mpc

import (
	"errors"
	"math/big"
	"testing"
	"time"
)

// This slower native functional fixture has no dealer. It is separate from
// the independent-process DSI calibration and supplies no transport price.
func TestMASCOTColdAndWarmReciprocalThreeOwners(t *testing.T) {
	const fraction = 40
	p := testPlan(3)
	p.MemoryBytes = 64 << 20
	minimum, maximum := pow2(fraction), pow2(fraction+1)
	d := new(big.Int).Mul(minimum, big.NewInt(13))
	d.Rsh(d, 3)
	p.Wires = []Wire{
		{Name: "d", Op: "input", Owner: p.Owners[0], Bound: maximum.String(), Minimum: minimum.String(), Fraction: fraction},
		{Name: "cold", Op: "goldschmidt", Inputs: []string{"d"}, Bound: maximum.String(), Fraction: fraction, Steps: 4, Power: 1, ErrorBound: "1/100000000"},
		{Name: "warm", Op: "newton", Inputs: []string{"d", "cold"}, Bound: maximum.String(), Fraction: fraction, Steps: 1, ErrorBound: "1/100000000"},
	}
	p.Releases = []string{"cold", "warm"}
	got := make([][][]byte, len(p.Owners))
	parallelMASCOTPlan(t, p, func(owner int, m *mascot) error {
		s, err := NewSession(m.s.plan, m.s.owner)
		if err != nil {
			return err
		}
		wipe(s.alpha)
		s.alpha = new(big.Int).Set(m.s.alpha)
		s.online = &online{transport: m.transport, journal: m.journal, backend: m, digest: m.s.online.digest, used: map[string]bool{}}
		defer s.Close()
		if err = s.Begin("cold-pass"); err != nil {
			return err
		}
		var clear []*big.Int
		if owner == 0 {
			clear = []*big.Int{d}
		}
		denominator, err := s.Input(p.Owners[0], "d", clear)
		if err != nil {
			return err
		}
		seed, err := s.Goldschmidt("cold", denominator[0])
		if err != nil {
			return err
		}
		if err = s.Check("cold-pass"); err != nil {
			return err
		}
		cold, err := s.Release([]string{"cold"})
		if err != nil {
			return err
		}
		if err = s.Begin("warm-pass"); err != nil {
			return err
		}
		if _, err = s.Newton("warm", denominator[0], seed); err != nil {
			return err
		}
		if _, err = s.Release([]string{"warm"}); !errors.Is(err, ErrSchedule) {
			return errors.New("warm release used the previous batch's check")
		}
		if err = s.Check("warm-pass"); err != nil {
			return err
		}
		warm, err := s.Release([]string{"warm"})
		if err == nil {
			got[owner] = append(cold, warm...)
		}
		return err
	}, false, 11*time.Minute)
	f, _ := NewField(p.Prime)
	want := new(big.Rat).SetFrac64(8, 13)
	for output := 0; output < 2; output++ {
		value := new(big.Int)
		for owner := range p.Owners {
			if len(got[owner]) != 2 {
				t.Fatal("missing checked reciprocal release")
			}
			value = f.add(value, new(big.Int).SetBytes(got[owner][output]))
		}
		value, _ = f.Signed(value)
		error := new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).SetFrac(value, pow2(fraction)), want))
		if error.Cmp(new(big.Rat).SetFrac64(1, 100000000)) > 0 {
			t.Fatal("MASCOT reciprocal exceeds its exact rational tolerance", error)
		}
	}
}

package mpc

import (
	"errors"
	"testing"
)

func TestTinierTwoAndThreeOwners(t *testing.T) {
	for _, owners := range []int{2, 3} {
		parallelMASCOT(t, owners, func(i int, m *mascot) error {
			if err := m.begin("tiny-functional", 1); err != nil {
				return err
			}
			b, err := m.binaryBackend()
			if err != nil {
				return err
			}
			own := make([]byte, 16)
			for j := range own {
				own[j] = byte((i + j) % 2)
			}
			v, err := b.authenticate(own)
			if err != nil {
				return err
			}
			square, err := b.and(v, v)
			if err != nil {
				return err
			}
			neg := make([]binaryValue, len(v))
			for j := range neg {
				neg[j] = binaryXOR(v[j], b.public(1))
			}
			zero, err := b.and(v, neg)
			if err != nil {
				return err
			}
			opened, err := b.open(append(square, zero...))
			if err != nil {
				return err
			}
			if err = m.end(); err != nil {
				return err
			}
			for j := range v {
				want := byte(0)
				for owner := 0; owner < owners; owner++ {
					want ^= byte((owner + j) % 2)
				}
				if opened[j] != want || opened[len(v)+j] != 0 {
					return errors.New("binary AND differs from reference")
				}
			}
			return nil
		}, false)
	}
}

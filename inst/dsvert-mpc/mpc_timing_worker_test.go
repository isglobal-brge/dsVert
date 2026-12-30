package main

import (
	"math/big"
	"syscall"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/mpc"
)

// Test-only owner-process accounting. Counts and durations contain no material.
// Each operation is inclusive of its backend's dependencies. A bit's internal
// triples therefore cannot also be billed as independent triple calls.
type fixtureCost struct {
	Units                    uint64
	CoreSeconds, WallSeconds float64
}
type fixtureTimedBackend struct {
	mpc.Backend
	costs map[string]fixtureCost
}

func (b *fixtureTimedBackend) Unwrap() mpc.Backend { return b.Backend }

func fixtureCPU() float64 {
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil {
		panic("fixture process accounting unavailable")
	}
	return float64(usage.Utime.Sec+usage.Stime.Sec) + 1e-6*float64(usage.Utime.Usec+usage.Stime.Usec)
}
func (b *fixtureTimedBackend) timing(name string, units uint64) func() {
	return fixtureTiming(b.costs, name, units)
}
func fixtureTiming(costs map[string]fixtureCost, name string, units uint64) func() {
	start, cpu := time.Now(), fixtureCPU()
	return func() {
		v := costs[name]
		v.Units += units
		v.CoreSeconds += fixtureCPU() - cpu
		v.WallSeconds += time.Since(start).Seconds()
		costs[name] = v
	}
}
func (b *fixtureTimedBackend) Init(p mpc.Plan, owner string, alpha *big.Int) error {
	defer b.timing("backend-init", 1)()
	return b.Backend.Init(p, owner, alpha)
}
func (b *fixtureTimedBackend) PreprocessTriples(ids []string) error {
	defer b.timing("preprocess-ahead", uint64(len(ids)))()
	if p, ok := b.Backend.(interface{ PreprocessTriples([]string) error }); ok {
		return p.PreprocessTriples(ids)
	}
	return nil // the separate dealer has already preloaded the fixture
}
func (b *fixtureTimedBackend) Mask(id, owner string) (mpc.LocalMaterial, *big.Int, error) {
	defer b.timing("input-mask", 1)()
	return b.Backend.Mask(id, owner)
}
func (b *fixtureTimedBackend) Triple(id string) ([3]mpc.LocalMaterial, error) {
	defer b.timing("triple-fetch-or-generate", 1)()
	return b.Backend.Triple(id)
}
func (b *fixtureTimedBackend) RandomBits(id string, width uint) ([]mpc.LocalMaterial, error) {
	defer b.timing("arithmetic-bits", uint64(width))()
	return b.Backend.(mpc.BitBackend).RandomBits(id, width)
}

//go:build dsvert_p5_test

package mpc

import (
	"math/big"
	"testing"
)

// Reserve every public truncation-width pool at full capacity, plus the
// largest generation workspace. This changes neither the published batch
// size nor its checks. The external process-tree RSS limit remains decisive.
func coxEdaMemory(input Wire, meanBits uint, graph *numericGraph, owners int, maskBits uint) uint64 {
	widths := map[uint]bool{}
	cut := func(k, drop uint) {
		if drop > 0 {
			widths[drop], widths[k+maskBits-drop] = true, true
		}
	}
	for _, node := range graph.nodes {
		if node.op == "cut" {
			cut(node.k, node.drop)
		}
	}
	f := input.Fraction
	cut(meanBits, f)
	cut(2*f+3, f) // Newton's denominator-times-inverse truncation.
	// Each certified Newton residual is in [0,1), hence MaxY is between
	// 1/lower and 2/lower. Reserve every possible correction-product width.
	low, _ := new(big.Int).SetString(input.Minimum, 10)
	lower := new(big.Rat).SetFrac(low, pow2(f))
	first := exactBound(new(big.Rat), new(big.Rat).Quo(big.NewRat(3, 1), lower), 2*f)
	last := exactBound(new(big.Rat), new(big.Rat).Quo(big.NewRat(6, 1), lower), 2*f)
	for k := uint(first.IntegerBound().BitLen() + 1); k <= uint(last.IntegerBound().BitLen()+1); k++ {
		cut(k, f)
	}
	var pools, working uint64
	for width := range widths {
		pools += edaCount * (uint64(width)*32 + 512)
		working = max(working, edaCount*uint64(width)*uint64(1024+256*owners))
	}
	budget := uint64(256 << 20)
	for budget < working+pools {
		budget *= 2
	}
	return budget
}

func TestCoxEdaMemory(t *testing.T) {
	for _, owners := range []int{2, 3} {
		p := coxPlan(t, 1000, 1, owners, 72)
		var graph *numericGraph
		for _, wire := range p.Wires {
			if wire.Op == "log" {
				var err error
				graph, err = transcendentalGraph(p.Wires[0], wire, p.MemoryBytes)
				if err != nil {
					t.Fatal(err)
				}
				break
			}
		}
		var largest uint64
		for _, node := range graph.nodes {
			if node.op == "cut" && node.drop > 0 {
				for _, width := range []uint{node.drop, node.k + p.MaskBits - node.drop} {
					largest = max(largest, edaCount*uint64(width)*uint64(1024+256*owners))
				}
			}
		}
		// A single final-log batch already exceeds the old budget, before
		// retained reciprocal and mean pools are charged.
		if largest <= 256<<20 || p.MemoryBytes <= largest || p.MemoryBytes > 512<<20 {
			t.Fatalf("owners=%d largest=%d budget=%d", owners, largest, p.MemoryBytes)
		}
		if err := graph.fits(p); err != nil {
			t.Fatal(err)
		}
		t.Logf("owners=%d largest batch=%d compiler budget=%d", owners, largest, p.MemoryBytes)
	}
}

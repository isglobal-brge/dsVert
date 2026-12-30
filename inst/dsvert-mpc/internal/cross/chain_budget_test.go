package cross

import (
	"math/big"
	"testing"
)

func TestChainBudgetProfiles(t *testing.T) {
	for _, owners := range []int{2, 3, 5, 10} {
		work := ChainWork{Hops: owners - 2, Terms: 30, Blocks: 123}
		p, err := ChainProfile(new(big.Int).Lsh(big.NewInt(1), 200), work)
		require(t, err)

		for _, par := range p.Params {
			require(t, CheckStandard(par))
			if par.PlaintextModulus() < 1<<40 || par.PlaintextModulus() >= 1<<53 {
				t.Fatal("chain lane must satisfy the check floor and exact R representation")
			}
			radii, err := chainBudget(par, work)
			require(t, err)
			if len(radii) != owners-1 {
				t.Fatal("missing intermediate probe budget")
			}
			for _, r := range radii {
				if r.Sign() <= 0 {
					t.Fatal("missing flood")
				}
			}
		}
		t.Logf("owners=%d terms=%d blocks=%d lanes=%d profile=%v", owners, work.Terms, work.Blocks, len(p.Params), StandardRecord(p.Params[0]))
	}
}

func TestChainFloorAndCachedCapacity(t *testing.T) {
	bound := new(big.Int).Lsh(big.NewInt(1), 170)
	work := ChainWork{Hops: 1, Terms: 1, Blocks: 1}
	p, err := ChainProfile(bound, work)
	require(t, err)
	if p.Params[0].N() != 8192 {
		t.Fatal("small one-hop chain needlessly enlarged the ring")
	}
	t.Logf("lanes=%d profile=%v", len(p.Params), StandardRecord(p.Params[0]))
	next := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 171), big.NewInt(1))
	cached, err := ChainProfile(next, work)
	require(t, err)
	capacity := big.NewInt(1)
	for i, par := range p.Params {
		require(t, CheckStandard(par))
		if !par.Equal(&cached.Params[i]) {
			t.Fatal("capacity bucket changed parameters")
		}
		if par.PlaintextModulus() <= 1<<40 {
			t.Fatal("check lane below its floor")
		}
		capacity.Mul(capacity, new(big.Int).SetUint64(par.PlaintextModulus()))
		radii, err := chainBudget(par, work)
		require(t, err)
		for _, r := range radii {
			if r.BitLen() <= FloodBits {
				t.Fatal("missing flood")
			}
		}
	}
	if capacity.Cmp(new(big.Int).Lsh(next, 1)) <= 0 {
		t.Fatal("cached capacity does not cover its bucket")
	}
	if bound.Cmp(new(big.Int).Lsh(big.NewInt(1), 170)) != 0 {
		t.Fatal("changed caller's certified bound")
	}
}

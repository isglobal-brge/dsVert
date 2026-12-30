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

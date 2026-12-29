package cross

import (
	"math/big"
	"testing"
)

func TestPackedChainCapacity(t *testing.T) {
	for _, rows := range []int{10000, 100000} {
		bound := new(big.Int).Lsh(big.NewInt(int64(rows*12)), 120)
		for _, selectProfile := range []func(*big.Int, ChainWork) (Profile, error){ChainProfile} {
			p, err := selectProfile(bound, ChainWork{Hops: 1, Terms: 12, Blocks: (rows-1)/8192 + 1, Packing: 17, FinalTerms: 1})
			if err != nil {
				t.Fatal(err)
			}
			public, packing := 0, 0
			for _, par := range p.Params {
				if err = CheckStandard(par); err != nil {
					t.Fatal(err)
				}
				low, err := levelProfile(p, par.MaxLevel()-1)
				if err != nil {
					t.Fatal(err)
				}
				digits := 0
				poly := 0
				for _, q := range low.Params[0].Q() {
					w := new(big.Int).SetUint64(q - 1).BitLen()
					digits += (w + 31) / 32
					poly += par.N() * w / 8
				}
				for _, q := range par.Q() {
					public += par.N() * new(big.Int).SetUint64(q-1).BitLen() / 8
				}
				packing += poly * digits * par.LogN()
			}
			t.Logf("rows=%d N=%d lanes=%d Q=%g public=%d packing=%d", rows, p.Params[0].N(), len(p.Params), p.Params[0].LogQ(), public, packing)
		}
	}
}

package cross

import (
	"errors"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"math/big"
)

// ChainWork is a public upper bound on this linear circuit. Terms bounds the
// number of inputs summed at any hop. Blocks bounds the final accumulation.
type ChainWork struct{ Hops, Terms, Blocks int }

func chainBudget(par bgv.Parameters, work ChainWork) ([]*big.Int, error) {
	if work.Hops < 0 || work.Terms < 1 || work.Blocks < 1 || par.QCount() <= work.Hops {
		return nil, errors.New("invalid chain work bound")
	}
	t := new(big.Int).SetUint64(par.PlaintextModulus())
	n := big.NewInt(int64(par.N()))
	nt := new(big.Int).Mul(n, t)
	zero := new(big.Int).Mul(t, big.NewInt(int64(20*(2*par.N()+1))))
	d := new(big.Int).Mul(t, big.NewInt(21))
	radii := make([]*big.Int, work.Hops+1)
	for hop := 0; hop <= work.Hops; hop++ {
		k, level := hop+1, par.MaxLevel()-hop
		total := new(big.Int).Mul(d, nt)
		total.Mul(total, big.NewInt(int64(work.Blocks))).Mul(total, big.NewInt(int64(work.Terms)))
		total.Add(total, new(big.Int).Mul(zero, big.NewInt(int64(k))))
		radii[hop] = new(big.Int).Lsh(new(big.Int).Add(total, t), 40)
		flooded := new(big.Int).Mul(radii[hop], big.NewInt(int64(k+1)))
		flooded.Mul(flooded, t).Add(flooded, total).Lsh(flooded, 1)
		if flooded.Cmp(par.RingQ().ModulusAtLevel[level]) >= 0 {
			return nil, errors.New("chain release exceeds ciphertext correctness budget")
		}
		if hop == work.Hops {
			break
		}
		d.Mul(d, nt).Mul(d, big.NewInt(int64(work.Terms)))
		q := new(big.Int).SetUint64(par.Q()[level])
		d.Add(d, new(big.Int).Sub(q, big.NewInt(1))).Quo(d, q)
		d.Add(d, new(big.Int).Mul(t, big.NewInt(int64(1+k*par.N()))))
		d.Add(d, new(big.Int).Mul(zero, big.NewInt(int64(k))))
		d.Add(d, new(big.Int).Mul(t, big.NewInt(20)))
	}
	return radii, nil
}

// ChainProfile chooses the first functional profile at the smallest listed N.
// This candidate family uses 50-bit switch primes and 31-bit CRT primes.
// Every actual QP product is checked, including prime-generation rounding.
func ChainProfile(bound *big.Int, work ChainWork) (Profile, error) {
	if bound == nil || bound.Sign() < 0 || work.Hops < 0 || work.Terms < 1 || work.Blocks < 1 {
		return Profile{}, errors.New("invalid chain profile")
	}
	for _, logN := range []int{13, 14, 15} {
		maxLimbs := modulusLimit(1<<logN) / 50
		for release := 1; release+work.Hops <= maxLimbs; release++ {
			gen := ring.NewNTTFriendlyPrimesGenerator(31, uint64(2<<logN))
			t, err := gen.NextDownstreamPrime()
			if err != nil {
				return Profile{}, err
			}
			logs := make([]int, release+work.Hops)
			for i := range logs {
				logs[i] = 50
			}
			par, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{LogN: logN, LogQ: logs, PlaintextModulus: t, Xs: ring.Ternary{P: 2.0 / 3.0}, Xe: rlwe.DefaultXe})
			if err != nil {
				return Profile{}, err
			}
			if err = CheckStandard(par); err != nil {
				continue
			}
			if _, err = chainBudget(par, work); err != nil {
				continue
			}
			copyWork := work
			p := Profile{Params: []bgv.Parameters{par}, Chain: &copyWork}
			modulus := new(big.Int).SetUint64(t)
			need := new(big.Int).Lsh(bound, 1)
			for modulus.Cmp(need) <= 0 {
				t, err = gen.NextDownstreamPrime()
				if err != nil {
					return Profile{}, err
				}
				next, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{LogN: logN, Q: par.Q(), PlaintextModulus: t, Xs: ring.Ternary{P: 2.0 / 3.0}, Xe: rlwe.DefaultXe})
				if err != nil {
					return Profile{}, err
				}
				if err = CheckStandard(next); err != nil {
					return Profile{}, err
				}
				if _, err = chainBudget(next, work); err != nil {
					return Profile{}, err
				}
				p.Params = append(p.Params, next)
				modulus.Mul(modulus, new(big.Int).SetUint64(t))
			}
			return p, nil
		}
	}
	return Profile{}, errors.New("chain budget does not fit the published parameter profiles")
}

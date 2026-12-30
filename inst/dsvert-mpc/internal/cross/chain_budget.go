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
type ChainWork struct{ Hops, Terms, Blocks, Packing, FinalTerms int }

func chainBudget(par bgv.Parameters, work ChainWork) ([]*big.Int, error) {
	return chainBudgetValues(par.N(), par.PlaintextModulus(), par.Q(), work)
}

func chainBudgetValues(dimension int, plaintext uint64, primes []uint64, work ChainWork) ([]*big.Int, error) {
	if work.Hops < 0 || work.Terms < 1 || work.Blocks < 1 || len(primes) <= work.Hops {
		return nil, errors.New("invalid chain work bound")
	}
	moduli := make([]*big.Int, len(primes))
	product := big.NewInt(1)
	for i, q := range primes {
		product.Mul(product, new(big.Int).SetUint64(q))
		moduli[i] = new(big.Int).Set(product)
	}
	t := new(big.Int).SetUint64(plaintext)
	n := big.NewInt(int64(dimension))
	nt := new(big.Int).Mul(n, t)
	zero := new(big.Int).Mul(t, big.NewInt(int64(20*(2*dimension+1))))
	d := new(big.Int).Mul(t, big.NewInt(21))
	radii := make([]*big.Int, work.Hops+1)
	for hop := 0; hop <= work.Hops; hop++ {
		k, level := hop+1, (len(primes)-1)-hop
		total := new(big.Int).Mul(d, nt)
		terms := work.Terms
		if hop == work.Hops && work.FinalTerms > 0 {
			terms = work.FinalTerms
		}
		total.Mul(total, big.NewInt(int64(work.Blocks*terms)))
		zeros := k
		if work.Packing > 0 && hop == work.Hops {
			zeros *= work.Blocks * terms
		}
		total.Add(total, new(big.Int).Mul(zero, big.NewInt(int64(zeros))))

		if work.Packing > 0 && hop == work.Hops {
			// Separate-key coefficient packing repacks each key part of each
			// accumulated block with Lattigo. Repacking first multiplies by
			// N^-1 and then doubles a target coefficient at each of its log N
			// merges, so the noise above returns unchanged and totals are
			// never added to each other. The no-P, base-2^32 switch of one
			// merge adds at most digits*N*2^32*20 and is doubled by the merges
			// after it: below N times that per block and key part.
			digits := 0
			for _, q := range primes[:level+1] {
				digits += (new(big.Int).SetUint64(q-1).BitLen() + 31) / 32
			}
			switching := new(big.Int).Lsh(big.NewInt(int64(20*digits)), 32)
			switching.Mul(switching, n).Mul(switching, n).Mul(switching, t)
			switching.Mul(switching, big.NewInt(int64(k*work.Blocks*terms)))
			total.Add(total, switching)
		}
		// total bounds T times the phase, message included (m < t). A flood is
		// added to the phase itself, so in the flood's units the noise is at
		// most ceil((total + t) / t).
		noise := new(big.Int).Add(total, t)
		noise.Add(noise, new(big.Int).Sub(t, big.NewInt(1))).Quo(noise, t)
		radii[hop] = new(big.Int).Lsh(noise, FloodBits)
		// The evaluator and each of the k key holders flood independently.
		flooded := new(big.Int).Mul(radii[hop], big.NewInt(int64(k+1)))
		flooded.Mul(flooded, t).Add(flooded, total).Lsh(flooded, 1)
		if flooded.Cmp(moduli[level]) >= 0 {
			return nil, errors.New("chain release exceeds ciphertext correctness budget")
		}
		if hop == work.Hops {
			break
		}
		d.Mul(d, nt).Mul(d, big.NewInt(int64(work.Terms)))
		q := new(big.Int).SetUint64(primes[level])
		d.Add(d, new(big.Int).Sub(q, big.NewInt(1))).Quo(d, q)
		d.Add(d, new(big.Int).Mul(t, big.NewInt(int64(1+k*dimension))))
		d.Add(d, new(big.Int).Mul(zero, big.NewInt(int64(k))))
		d.Add(d, new(big.Int).Mul(t, big.NewInt(20)))
	}
	return radii, nil
}

// ChainProfile chooses the smallest published N with a functional profile.
// Forward primes have 60 bits; the release modulus is sized bit by bit and
// split into primes of at most 60 bits. At that N, choose the smallest total
// serialized CRT polynomial size, then the smaller Q product on a tie.
func ChainProfile(bound *big.Int, work ChainWork) (Profile, error) {
	if bound == nil || bound.Sign() < 0 || work.Hops < 0 || work.Terms < 1 || work.Blocks < 1 {
		return Profile{}, errors.New("invalid chain profile")
	}
	for _, logN := range []int{13, 14, 15} {
		limit := modulusLimit(1 << logN)
		bestSize := int(^uint(0) >> 1)
		var bestQ, bestT []uint64
		maximumRelease := limit - 60*work.Hops
		moduli := map[int][]uint64{}
		at := func(release int) ([]uint64, error) {
			if q := moduli[release]; q != nil {
				return q, nil
			}
			q, err := chainPrimes(logN, release, work.Hops)
			if err == nil {
				moduli[release] = q
			}
			return q, err
		}
		// Every individual check lane exceeds 2^40; the largest lane is
		// below 2^53 so its public residues remain exact in R's binary64.
		for width := int(wideWidth); width >= 41; width-- {
			gen := ring.NewNTTFriendlyPrimesGenerator(uint64(width), uint64(2<<logN))
			t, err := gen.NextDownstreamPrime()
			if err != nil {
				continue
			}
			ts := []uint64{t}
			product := new(big.Int).SetUint64(t)
			need := new(big.Int).Lsh(bound, 1)
			for product.Cmp(need) <= 0 {
				next, e := gen.NextDownstreamPrime()
				if e != nil {
					err = e
					break
				}
				ts = append(ts, next)
				product.Mul(product, new(big.Int).SetUint64(next))
			}
			if err != nil {
				continue
			}
			// Search increasing release sizes, constructing only public moduli here.
			// Full Lattigo parameter tables are allocated only for the chosen profile.
			for release := 50; release <= maximumRelease; release++ {
				q, err := at(release)
				if err != nil {
					continue
				}
				// Use distinct ciphertext and plaintext prime ranges. Lattigo
				// also requires t below Q[0]; every release limb is above t.
				above := true
				for _, prime := range q[:len(q)-work.Hops] {
					above = above && prime > t
				}
				if !above {
					continue
				}
				if _, err = chainBudgetValues(1<<logN, t, q, work); err != nil {
					continue
				}
				bits := 0
				for _, prime := range q {
					bits += new(big.Int).SetUint64(prime - 1).BitLen()
				}
				size := len(ts) * bits
				if size < bestSize || size == bestSize && modulusProduct(q, nil).Cmp(modulusProduct(bestQ, nil)) < 0 {
					bestSize = size
					bestQ = q
					bestT = ts
				}
				break
			}
		}
		if len(bestQ) > 0 {
			copyWork := work
			p := Profile{Chain: &copyWork}
			for _, t := range bestT {
				par, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{LogN: logN, Q: bestQ, PlaintextModulus: t, Xs: ring.Ternary{P: 2.0 / 3.0}, Xe: rlwe.DefaultXe})
				if err != nil {
					return Profile{}, err
				}
				if err = CheckStandard(par); err != nil {
					return Profile{}, err
				}
				if _, err = chainBudget(par, work); err != nil {
					return Profile{}, err
				}
				p.Params = append(p.Params, par)
			}
			return p, nil
		}
	}
	return Profile{}, errors.New("chain budget does not fit the published parameter profiles")
}

func chainPrimes(logN, release, hops int) ([]uint64, error) {
	if release < logN+2 {
		return nil, errors.New("insufficient release modulus")
	}
	count := (release + 59) / 60
	widths := make([]int, count+hops)
	for i := 0; i < count; i++ {
		widths[i] = release / count
		if i < release%count {
			widths[i]++
		}
	}
	for i := count; i < len(widths); i++ {
		widths[i] = 60
	}
	primes := []uint64{}
	used := map[uint64]bool{}
	for _, width := range widths {
		gen := ring.NewNTTFriendlyPrimesGenerator(uint64(width), uint64(2<<logN))
		for {
			q, err := gen.NextDownstreamPrime()
			if err != nil {
				return nil, err
			}
			if !used[q] {
				primes = append(primes, q)
				used[q] = true
				break
			}
		}
	}
	return primes, nil
}

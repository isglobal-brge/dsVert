package cross

import (
	"errors"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"math/big"
	"sync"
)

// ChainWork is a public upper bound on this linear circuit. Terms bounds the
// number of inputs summed at any hop. Blocks bounds the final accumulation.
type ChainWork struct {
	Hops, Terms, Blocks, Packing, FinalTerms int
	// MinLanes preserves protocol requirements independent of integer capacity.
	MinLanes int
}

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

// The single-entry cache contains only public scalar choices. It neither
// retains key material nor accumulates NTT tables across parameter changes.
var chainChoice struct {
	sync.Mutex
	bits int
	work ChainWork
	logN int
	q, t []uint64
}

// ChainProfile selects public moduli before constructing Lattigo tables. The
// rounded capacity key is conservative; the caller's exact bound is unchanged.
func ChainProfile(bound *big.Int, work ChainWork) (Profile, error) {
	if bound == nil || bound.Sign() < 0 || work.Hops < 0 || work.Terms < 1 || work.Blocks < 1 || work.MinLanes < 0 {
		return Profile{}, errors.New("invalid chain profile")
	}
	chainChoice.Lock()
	defer chainChoice.Unlock()
	bits := bound.BitLen()
	if chainChoice.q == nil || chainChoice.bits != bits || chainChoice.work != work {
		capacity := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(bits)), big.NewInt(1))
		logN, q, t, err := chooseChain(capacity, work)
		if err != nil {
			return Profile{}, err
		}
		chainChoice.bits, chainChoice.work, chainChoice.logN = bits, work, logN
		chainChoice.q, chainChoice.t = q, t
	}
	copyWork := work
	p := Profile{Chain: &copyWork}
	for _, t := range chainChoice.t {
		par, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{LogN: chainChoice.logN, Q: chainChoice.q, PlaintextModulus: t, Xs: ring.Ternary{P: 2.0 / 3.0}, Xe: rlwe.DefaultXe})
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

func chooseChain(bound *big.Int, work ChainWork) (int, []uint64, []uint64, error) {
	for _, logN := range []int{13, 14, 15} {
		limit := modulusLimit(1 << logN)
		bestSize := int(^uint(0) >> 1)
		var bestQ, bestT []uint64
		primeCache := map[int][]uint64{}
		for _, forward := range []int{60, 50, 40, 30, 25, 20} {
			maximumRelease := limit - forward*work.Hops
			if maximumRelease < 50 {
				continue
			}
			moduli := map[int][]uint64{}
			at := func(release int) ([]uint64, error) {
				if q := moduli[release]; q != nil {
					return q, nil
				}
				q, err := chainPrimes(logN, release, work.Hops, forward, primeCache)
				if err == nil {
					moduli[release] = q
				}
				return q, err
			}
			for width := int(wideWidth); width >= 40; width-- {
				gen := ring.NewNTTFriendlyPrimesGenerator(uint64(width), uint64(2<<logN))
				next := gen.NextDownstreamPrime
				// Just ABOVE 2^40 still meets the floor. This boundary candidate can
				// fit a one-hop chain at N=8192 when primes just below 2^41 cannot.
				if width == 40 {
					next = gen.NextUpstreamPrime
				}
				t, err := next()
				if err != nil {
					continue
				}
				q, err := at(maximumRelease)
				if err != nil {
					continue
				}
				if _, err = chainBudgetValues(1<<logN, t, q, work); err != nil {
					continue
				}
				ts := []uint64{t}
				product := new(big.Int).SetUint64(t)
				need := new(big.Int).Lsh(bound, 1)
				for product.Cmp(need) <= 0 || len(ts) < work.MinLanes {
					v, e := next()
					if e != nil {
						err = e
						break
					}
					ts = append(ts, v)
					product.Mul(product, new(big.Int).SetUint64(v))
				}
				if err != nil {
					continue
				}
				largest := ts[0]
				for _, v := range ts {
					if v > largest {
						largest = v
					}
				}
				for release := 50; release <= maximumRelease; release++ {
					q, err := at(release)
					if err != nil {
						continue
					}
					above := true
					for _, prime := range q[:len(q)-work.Hops] {
						above = above && prime > largest
					}
					for _, prime := range q {
						for _, plain := range ts {
							above = above && prime != plain
						}
					}
					if !above {
						continue
					}
					// All lanes (including the ascending floor candidate) use the
					// largest plaintext prime in the unchanged correctness inequality.
					if _, err = chainBudgetValues(1<<logN, largest, q, work); err != nil {
						continue
					}
					// A row travels at upload and release, and remote key parts travel
					// again at release. Price those three polynomials, not just upload.
					size := len(ts) * (serializedBits(q) + 2*serializedBits(q[:len(q)-work.Hops]))
					if size < bestSize || size == bestSize && modulusProduct(q, nil).Cmp(modulusProduct(bestQ, nil)) < 0 {
						bestSize, bestQ, bestT = size, q, ts
					}
					break
				}
			}
			if work.Hops == 0 {
				break
			}
		}
		if len(bestQ) > 0 {
			return logN, bestQ, bestT, nil
		}
	}
	return 0, nil, nil, errors.New("chain budget does not fit the published parameter profiles")
}

func chainPrimes(logN, release, hops, forward int, cache map[int][]uint64) ([]uint64, error) {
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
		widths[i] = forward
	}
	primes := []uint64{}
	used := map[uint64]bool{}
	for _, width := range widths {
		// The same public limb widths recur at many release candidates.
		// Memoize prime generation for this search, not just complete Qs.
		for index := 0; ; index++ {
			if len(cache[width]) <= index {
				gen := ring.NewNTTFriendlyPrimesGenerator(uint64(width), uint64(2<<logN))
				values, err := gen.NextDownstreamPrimes(index + 1)
				if err != nil {
					return nil, err
				}
				cache[width] = values
			}
			q := cache[width][index]
			if !used[q] {
				primes = append(primes, q)
				used[q] = true
				break
			}
		}
	}
	return primes, nil
}

package cross

import (
	"errors"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"math/big"
)

type packedChainLane struct {
	level  int
	scale  uint64
	left   []*big.Int
	own    []ring.Poly
	remote map[string]ring.Poly
}

// Fold each block before retaining another one. Only the evaluator's own
// key part remains unpacked; no secret is used until the complete-cohort
// authorized release. Packing switch errors and fresh zeros are budgeted for
// every block. Each remote part uses only its holder's Galois keys.
func (b *ChainTotals) foldPacked() error {
	if b.evaluator == "" {
		return errors.New("Missing packed row evaluator")
	}
	level := b.main[0][0].Level()
	low, err := levelProfile(b.profile, level)
	if err != nil {
		return err
	}
	if b.packedMain == nil {
		b.packedMain = make([]*packedChainLane, len(low.Params))
		b.packedCheck = make([]*packedChainLane, len(low.Params))
	}
	for lane, par := range low.Params {
		rq := par.RingQ()
		q := rq.ModulusAtLevel[level]
		for check := 0; check < 2; check++ {
			acc := b.main[lane]
			saved := b.packedMain
			if check == 1 {
				acc = b.check[lane]
				saved = b.packedCheck
			}
			if saved[lane] == nil {
				saved[lane] = &packedChainLane{level: level, scale: acc[0].Scale.Uint64(), left: make([]*big.Int, len(acc)), own: make([]ring.Poly, len(acc)), remote: map[string]ring.Poly{}}
				for i := range acc {
					saved[lane].left[i] = new(big.Int)
				}
			}
			sums := saved[lane]
			res := make([]uint64, level+1)
			for out, ct := range acc {
				if err = chainZeros(b.profile.Params[lane], ct, b.names, b.keys, lane); err != nil {
					return err
				}
				rq.INTT(ct.Value[0], ct.Value[0])
				for j := range res {
					res[j] = ct.Value[0].Coeffs[j][0]
				}
				sums.left[out].Add(sums.left[out], coefficient(par, res)).Mod(sums.left[out], q)
			}
			for part, name := range b.names {
				if name == b.evaluator {
					for out, ct := range acc {
						if len(sums.own[out].Coeffs) == 0 {
							sums.own[out] = ct.Value[part+1]
						} else {
							rq.Add(sums.own[out], ct.Value[part+1], sums.own[out])
						}
					}
				} else {
					key := b.keys[name]
					if key == nil || key.lanes[lane].packing == nil {
						return errors.New("Missing authorized row packing keys")
					}
					inputs := map[int]*rlwe.Ciphertext{}
					for out, ct := range acc {
						pair := bgv.NewCiphertext(par, 1, level)
						*pair.MetaData = *ct.MetaData
						pair.Value[1] = ct.Value[part+1]
						inputs[out] = pair
					}
					packed, e := key.lanes[lane].packing.Repack(inputs)
					if e != nil {
						return e
					}
					previous := sums.remote[name]
					if len(previous.Coeffs) == 0 {
						sums.remote[name] = packed.Value[1]
					} else {
						rq.Add(previous, packed.Value[1], previous)
					}
					rq.INTT(packed.Value[0], packed.Value[0])
					for out := range sums.left {
						for j := range res {
							res[j] = packed.Value[0].Coeffs[j][out]
						}
						sums.left[out].Add(sums.left[out], coefficient(par, res)).Mod(sums.left[out], q)
					}
				}
			}
			if check == 0 {
				b.main[lane] = nil
			} else {
				b.check[lane] = nil
			}
		}
	}
	b.main = nil
	b.check = nil
	return nil
}

func (b *ChainTotals) finishPacked() (map[string]Request, Parts, ChainRelease, error) {
	empty := Parts{}
	zero := ChainRelease{}
	if b.closed || b.uploads == 0 || b.evaluator == "" || len(b.packedMain) == 0 {
		return nil, empty, zero, errors.New("Missing packed row accumulation")
	}
	plan, err := PlannedChainRelease(b.profile, b.profile.Params[0].MaxLevel()-b.packedMain[0].level, b.outputs, b.names, b.evaluator)
	if err != nil {
		return nil, empty, zero, err
	}
	b.closed = true
	low, err := levelProfile(b.profile, plan.Level)
	if err != nil {
		return nil, empty, zero, err
	}
	requests := map[string]Request{}
	for _, name := range b.names {
		if name == b.evaluator {
			requests[name] = Request{DirectMain: make([][][]byte, len(low.Params)), DirectCheck: make([][][]byte, len(low.Params))}
		} else {
			requests[name] = Request{Main: make([][]byte, len(low.Params)), Check: make([][]byte, len(low.Params))}
		}
	}
	left := Parts{Main: make([][]*big.Int, len(low.Params)), Check: make([][]*big.Int, len(low.Params))}
	for lane, par := range low.Params {
		for check := 0; check < 2; check++ {
			sums := b.packedMain[lane]
			if check == 1 {
				sums = b.packedCheck[lane]
			}
			if sums.scale != plan.Scale[lane] {
				return nil, empty, zero, errors.New("Packed scale differs from its plan")
			}
			for _, name := range b.names {
				request := requests[name]
				if name == b.evaluator {
					components := make([][]byte, len(sums.own))
					for out, poly := range sums.own {
						components[out] = pack(par, poly)
					}
					if check == 0 {
						request.DirectMain[lane] = components
					} else {
						request.DirectCheck[lane] = components
					}
				} else {
					if check == 0 {
						request.Main[lane] = pack(par, sums.remote[name])
					} else {
						request.Check[lane] = pack(par, sums.remote[name])
					}
				}
				requests[name] = request
			}
			values := make([]*big.Int, len(sums.left))
			for out, v := range sums.left {
				values[out], err = flood(v, par.RingQ().ModulusAtLevel[plan.Level], plan.Radius[lane])
				if err != nil {
					return nil, empty, zero, err
				}
			}
			if check == 0 {
				left.Main[lane] = values
				b.packedMain[lane] = nil
			} else {
				left.Check[lane] = values
				b.packedCheck[lane] = nil
			}
		}
	}
	b.packedMain = nil
	b.packedCheck = nil
	return requests, left, plan, nil
}

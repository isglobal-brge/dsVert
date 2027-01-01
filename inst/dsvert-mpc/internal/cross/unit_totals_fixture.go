//go:build dsvert_p5_test

package cross

import (
	"bufio"
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"sync"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
)

// Every output is a complete-cohort sum. Tile addition precedes Lattigo's
// existing coefficient repacking. Fresh coefficient masks cover the entire
// packed plaintext before zero encryption, flooding and high-bit conversion.
func (f *GuardFixture) packedTotals(t *testing.T, uploads []GuardUpload, factors [][][]*big.Int, peer int) []GuardShares {
	t.Helper()
	if f.Profile.Chain.Packing == 0 || len(uploads) == 0 || len(uploads) > f.Profile.Chain.Terms || len(factors) < 2 || len(factors) > f.Profile.Params[0].N() {
		t.Fatal("packed total public shape")
	}
	owner := uploads[0].owner
	decoded, masks := make([][][]uint64, len(factors)), make([][][]uint64, len(factors))
	for lane := range f.lanes {
		l := &f.lanes[lane]
		packing := f.packingEvaluator(t, l, owner)
		inputs := make(map[int]*rlwe.Ciphertext, len(factors))
		for j, tiles := range factors {
			if len(tiles) != len(uploads) {
				t.Fatal("packed total tile shape")
			}
			for tile, u := range uploads {
				if u.owner != owner || len(tiles[tile]) != u.size {
					t.Fatal("packed total owner shape")
				}
				pt := bgv.NewPlaintext(l.par, l.par.MaxLevel())
				fixtureRequire(t, l.enc.Encode(guardResidues(tiles[tile], l.par.PlaintextModulus(), l.par.N()), pt))
				ct, err := l.eval.MulNew(u.ct[lane], pt)
				fixtureRequire(t, err)
				if inputs[j] == nil {
					inputs[j] = ct
				} else {
					fixtureRequire(t, l.eval.Add(inputs[j], ct, inputs[j]))
				}
			}
			inputs[j].IsBatched = false
		}
		sum, err := packing.Repack(inputs)
		fixtureRequire(t, err)
		maskPoly := l.par.RingT().NewPoly()
		l.masks.Read(maskPoly)
		v := maskPoly.Coeffs[0]
		f.Cost.Masks += len(v)
		pt := bgv.NewPlaintext(l.par, l.par.MaxLevel())
		pt.IsBatched, pt.Scale = false, sum.Scale
		fixtureRequire(t, l.enc.Encode(v, pt))
		fixtureRequire(t, l.eval.Add(sum, pt, sum))
		zero := bgv.NewCiphertext(l.par, 1, l.par.MaxLevel())
		*zero.MetaData = *sum.MetaData
		fixtureRequire(t, l.encrypt[owner].EncryptZero(zero))
		fixtureRequire(t, l.eval.Add(sum, zero, sum))
		prng, err := sampling.NewPRNG()
		fixtureRequire(t, err)
		sigma, _ := new(big.Float).SetInt(l.radius).Float64()
		sigma = math.Nextafter(sigma, math.Inf(1))
		sampler, err := ring.NewSampler(guardRandom{bufio.NewReaderSize(prng, 65536)}, l.par.RingQ(), ring.DiscreteGaussian{Sigma: sigma, Bound: 6 * sigma}, false)
		fixtureRequire(t, err)
		noise := l.par.RingQ().NewPoly()
		sampler.Read(noise)
		l.par.RingQ().NTT(noise, noise)
		l.par.RingQ().Add(sum.Value[0], noise, sum.Value[0])
		reply := f.roundedWire(t, *l, sum, false)
		f.Cost.Returns++
		plain := l.decrypt[owner].DecryptNew(reply)
		plain.IsBatched = false
		values := make([]uint64, l.par.N())
		fixtureRequire(t, l.enc.Decode(plain, values))
		for j := range factors {
			decoded[j] = append(decoded[j], []uint64{mulMod(values[j], uint64(l.par.N()), l.par.PlaintextModulus())})
			masks[j] = append(masks[j], []uint64{mulMod(v[j], uint64(l.par.N()), l.par.PlaintextModulus())})
		}
	}
	out := make([]GuardShares, len(factors))
	for j := range out {
		out[j] = f.empty(1)
		out[j][owner] = f.crtValues(decoded[j])
		out[j][peer] = f.crtValues(masks[j])
		out[j][peer][0].Neg(out[j][peer][0]).Mod(out[j][peer][0], f.P)
	}
	return out
}

// The public packing keys are retained for the whole session. When their
// original wire values exceed this budget, use the existing scalar-total
// reply for each output, still accumulating tiles before the aggregate cut.
const unitPackingCacheLimit = 768 << 20

func unitPackingBytes(profile Profile, owners int) uint64 {
	if profile.Chain.Packing == 0 {
		return 0
	}
	var total uint64
	for _, par := range profile.Params {
		var poly, cells uint64
		for _, q := range par.Q() {
			poly += uint64(par.N()) * uint64(bits.Len64(q-1)) / 8
		}
		for _, n := range par.BaseTwoDecompositionVectorSize(par.MaxLevel(), -1, 32) {
			cells += uint64(n)
		}
		total += uint64(owners) * uint64(len(rlwe.GaloisElementsForPack(par, par.LogN()))) * (32 + cells*poly)
	}
	return total
}

func (f *GuardFixture) totalReplies(t *testing.T, uploads []GuardUpload, factors [][][]*big.Int, peer int) []GuardShares {
	// Public layouts may expand a vector beyond the fit's initial row count.
	// Bound each accumulation by the already selected profile; sum its shares
	// locally before the caller's single aggregate cut and opening.
	if len(uploads) > f.Profile.Chain.Terms {
		out := make([]GuardShares, len(factors))
		for j := range out {
			out[j] = f.empty(1)
		}
		for start := 0; start < len(uploads); start += f.Profile.Chain.Terms {
			end := min(len(uploads), start+f.Profile.Chain.Terms)
			part := make([][][]*big.Int, len(factors))
			for j := range part {
				part[j] = factors[j][start:end]
			}
			for j, v := range f.totalReplies(t, uploads[start:end], part, peer) {
				for o := range out[j] {
					out[j][o][0].Add(out[j][o][0], v[o][0]).Mod(out[j][o][0], f.P)
				}
			}
		}
		return out
	}
	if f.Profile.Chain.Packing == 0 || f.scalarTotals || len(factors) < 2 {
		out := make([]GuardShares, len(factors))
		for j := range out {
			out[j] = f.reply(t, uploads, factors[j], peer, true)
		}
		return out
	}
	out := []GuardShares{}
	for start := 0; start < len(factors); start += f.Profile.Params[0].N() {
		end := min(len(factors), start+f.Profile.Params[0].N())
		if end-start == 1 {
			out = append(out, f.reply(t, uploads, factors[start], peer, true))
		} else {
			out = append(out, f.packedTotals(t, uploads, factors[start:end], peer)...)
		}
	}
	return out
}

// Same seeded, no-P base-2^32 Galois-key wire pattern as Owner.Key and
// NewChainEvaluator. Retain each decoded public c0 share, expanding c1 for one lane only.
type unitPackingKey struct {
	seed  []byte
	share multiparty.GaloisKeyGenShare
	wire  [][][]byte
}

func (key unitPackingKey) expand(par bgv.Parameters, g multiparty.GaloisKeyGenProtocol, option rlwe.EvaluationKeyParameters, element uint64) (*rlwe.GaloisKey, error) {
	prng, err := sampling.NewKeyedPRNG(key.seed)
	if err != nil {
		return nil, err
	}
	a := g.SampleCRP(prng, option)
	share := key.share
	if key.wire != nil {
		share = g.AllocateShare(option)
		share.GaloisElement = element
		for i, row := range key.wire {
			for j, wire := range row {
				if share.Value[i][j][0].Q, err = unpack(par, wire); err != nil {
					return nil, err
				}
			}
		}
	}
	result := rlwe.NewGaloisKey(par, option)
	if err = g.GenGaloisKey(share, a, result); err != nil {
		return nil, err
	}
	return result, nil
}

// Repack requests its existing keys through Lattigo's EvaluationKeySet API.
// Keep one expanded key while retaining every original public wire value.
// Returned keys are immutable; eviction never modifies a caller's key.
type unitPackingKeySet struct {
	mu       sync.Mutex
	params   bgv.Parameters
	protocol multiparty.GaloisKeyGenProtocol
	option   rlwe.EvaluationKeyParameters
	elements []uint64
	keys     []unitPackingKey
	current  *rlwe.GaloisKey
}

func (set *unitPackingKeySet) GetGaloisKeysList() []uint64 {
	return append([]uint64(nil), set.elements...)
}

func (set *unitPackingKeySet) GetRelinearizationKey() (*rlwe.RelinearizationKey, error) {
	return nil, fmt.Errorf("packing key set has no relinearization key")
}

func (set *unitPackingKeySet) GetGaloisKey(element uint64) (*rlwe.GaloisKey, error) {
	set.mu.Lock()
	defer set.mu.Unlock()
	if set.current != nil && set.current.GaloisElement == element {
		return set.current, nil
	}
	for i, candidate := range set.elements {
		if candidate == element {
			key, err := set.keys[i].expand(set.params, set.protocol, set.option, element)
			if err != nil {
				return nil, err
			}
			set.current = key
			return key, nil
		}
	}
	return nil, fmt.Errorf("unknown packing key %d", element)
}

func (f *GuardFixture) packingEvaluator(t *testing.T, l *guardLane, owner int) *rlwe.RingPackingEvaluator {
	t.Helper()
	base := 32
	option := rlwe.EvaluationKeyParameters{BaseTwoDecomposition: &base}
	g := multiparty.NewGaloisKeyGenProtocol(l.par)
	elements := rlwe.GaloisElementsForPack(l.par, l.par.LogN())
	if l.packing[owner] == nil {
		for _, element := range elements {
			key := unitPackingKey{seed: make([]byte, 32)}
			_, err := rand.Read(key.seed)
			fixtureRequire(t, err)
			prng, err := sampling.NewKeyedPRNG(key.seed)
			fixtureRequire(t, err)
			a := g.SampleCRP(prng, option)
			key.share = g.AllocateShare(option)
			fixtureRequire(t, g.GenShare(l.secret[owner], element, a, &key.share))
			if f.compactPacking {
				key.wire = make([][][]byte, len(key.share.Value))
			}
			bytes := len(key.seed)
			for i, row := range key.share.Value {
				if f.compactPacking {
					key.wire[i] = make([][]byte, len(row))
				}
				for j, cell := range row {
					wire := pack(l.par, cell[0].Q)
					bytes += len(wire)
					if f.compactPacking {
						key.wire[i][j] = wire
					} else {
						key.share.Value[i][j][0].Q, err = unpack(l.par, wire)
						fixtureRequire(t, err)
					}
				}
			}
			if f.compactPacking {
				key.share = multiparty.GaloisKeyGenShare{}
			}
			f.Cost.Bytes += uint64((f.Owners - 1) * bytes)
			l.packing[owner] = append(l.packing[owner], key)
		}
		f.Cost.Rounds++
	}
	var keyset rlwe.EvaluationKeySet
	if f.compactPacking {
		keyset = &unitPackingKeySet{params: l.par, protocol: g, option: option, elements: elements, keys: l.packing[owner]}
	} else {
		keys := make([]*rlwe.GaloisKey, len(elements))
		for k := range elements {
			var err error
			keys[k], err = l.packing[owner][k].expand(l.par, g, option, elements[k])
			fixtureRequire(t, err)
		}
		keyset = rlwe.NewMemEvaluationKeySet(nil, keys...)
	}
	return rlwe.NewRingPackingEvaluator(&rlwe.RingPackingEvaluationKey{
		Parameters: map[int]rlwe.ParameterProvider{l.par.LogN(): l.par},
		RepackKeys: map[int]rlwe.EvaluationKeySet{l.par.LogN(): keyset},
	})
}

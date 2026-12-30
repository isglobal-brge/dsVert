package cross

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"runtime/debug"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
)

type KeyLane struct {
	Public  []byte
	Packing [][][]byte
}
type Keys []KeyLane

// Owner is private worker state. It must never be serialized into R or a ticket.
type Owner struct {
	profile                  Profile
	context                  [32]byte
	borrowed                 bool
	name                     string
	secret                   []*rlwe.SecretKey
	alpha                    []uint64
	beta                     []uint64
	used                     map[string]bool
	chainInput, chainForward uint64
}

func NewOwner(p Profile, context [32]byte, name string) (*Owner, error) {
	if name == "" || len(p.Params) == 0 {
		return nil, errors.New("missing cross-sum context")
	}
	o := &Owner{profile: p, context: context, name: name, used: map[string]bool{}}
	for _, par := range p.Params {
		if err := CheckStandard(par); err != nil {
			return nil, err
		}
	}
	for _, par := range p.Params {
		o.secret = append(o.secret, rlwe.NewKeyGenerator(par).GenSecretKeyNew())
		x, err := uniform(new(big.Int).SetUint64(par.PlaintextModulus() - 1))
		if err != nil {
			o.Close()
			return nil, err
		}
		o.alpha = append(o.alpha, x.Uint64()+1)
	}
	return o, nil
}

func (o *Owner) Close() {
	for _, sk := range o.secret {
		if sk != nil && !o.borrowed {
			for _, c := range sk.Value.Q.Coeffs {
				clear(c)
			}
			for _, c := range sk.Value.P.Coeffs {
				clear(c)
			}
		}
	}
	clear(o.alpha)
	clear(o.beta)
	o.alpha = nil
	o.beta = nil
	o.secret = nil
	o.used = nil
}

// ForJob reuses a live epoch's key while giving every job independent seeded
// upload/forward domains and counters. The epoch must outlive its jobs.
func (o *Owner) ForJob(p Profile, context [32]byte) (*Owner, error) {
	if o.used == nil || o.borrowed || !sameParameters(o.profile, p) {
		return nil, errors.New("closed or incompatible chain key epoch")
	}
	return &Owner{profile: p, context: context, name: o.name, secret: append([]*rlwe.SecretKey(nil), o.secret...),
		alpha: append([]uint64(nil), o.alpha...), used: map[string]bool{}, borrowed: true}, nil
}

func sameParameters(a, b Profile) bool {
	if len(a.Params) != len(b.Params) {
		return false
	}
	for i := range a.Params {
		if !a.Params[i].Equal(&b.Params[i]) {
			return false
		}
	}
	return true
}

func crs(context [32]byte, name, purpose string, lane int, id uint64) (*sampling.KeyedPRNG, error) {
	h := sha256.New()
	h.Write([]byte("dsVert crs v1"))
	h.Write(context[:])
	root := h.Sum(nil)
	h.Reset()
	h.Write(root)
	for _, s := range []string{name, purpose} {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(len(s)))
		h.Write(b[:])
		h.Write([]byte(s))
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(lane))
	binary.BigEndian.PutUint64(b[8:], id)
	h.Write(b[:])
	return sampling.NewKeyedPRNG(h.Sum(nil))
}

func (o *Owner) Keys(packing bool) (Keys, error) {
	keys := make(Keys, len(o.profile.Params))
	for lane := range keys {
		key, err := o.Key(lane, packing)
		if err != nil {
			return nil, err
		}
		keys[lane] = key
	}
	return keys, nil
}

// Key streams a single lane; secret/error sampling is unchanged.
func (o *Owner) Key(lane int, packing bool) (KeyLane, error) {
	id := fmt.Sprintf("keys/%d", lane)
	if o.used == nil || o.borrowed || o.used[id] || lane < 0 || lane >= len(o.profile.Params) {
		return KeyLane{}, errors.New("keys already supplied or owner closed")
	}
	o.used[id] = true
	keys := make(Keys, len(o.profile.Params))
	base := 20
	if o.profile.Chain != nil && o.profile.Chain.Packing > 0 {
		base = 32
	}
	par := o.profile.Params[lane]
	{
		gen := multiparty.NewPublicKeyGenProtocol(par)
		prng, err := crs(o.context, o.name, "public", lane, 0)
		if err != nil {
			return KeyLane{}, err
		}
		a := gen.SampleCRP(prng)
		share := gen.AllocateShare()
		gen.GenShare(o.secret[lane], a, &share)
		keys[lane].Public = pack(par, share.Value.Q)
		if packing {
			if o.profile.Chain != nil {
				low, e := levelProfile(o.profile, par.MaxLevel()-o.profile.Chain.Hops)
				if e != nil {
					return KeyLane{}, e
				}
				par = low.Params[lane]
			}
			g := multiparty.NewGaloisKeyGenProtocol(par)
			option := rlwe.EvaluationKeyParameters{BaseTwoDecomposition: &base}
			for _, el := range rlwe.GaloisElementsForPack(par, par.LogN()) {
				prng, err := crs(o.context, o.name, "packing", lane, el)
				if err != nil {
					return KeyLane{}, err
				}
				a := g.SampleCRP(prng, option)
				share := g.AllocateShare(option)
				if err = g.GenShare(o.secret[lane], el, a, &share); err != nil {
					return KeyLane{}, err
				}
				polys := [][]byte{}
				for _, row := range share.Value {
					for _, cell := range row {
						polys = append(polys, pack(par, cell[0].Q))
					}
				}
				keys[lane].Packing = append(keys[lane].Packing, polys)
			}
		}
	}
	return keys[lane], nil
}

type evalLane struct {
	par     bgv.Parameters
	codec   *bgv.Encoder
	eval    *bgv.Evaluator
	zero    *rlwe.Encryptor
	packing *rlwe.RingPackingEvaluator
}
type Evaluator struct {
	profile Profile
	context [32]byte
	name    string
	lanes   []evalLane
}

// ForJob changes only the upload domain; the caller serializes evaluator use.
func (e *Evaluator) ForJob(p Profile, context [32]byte) (*Evaluator, error) {
	if !sameParameters(e.profile, p) {
		return nil, errors.New("incompatible chain evaluator epoch")
	}
	return &Evaluator{profile: p, context: context, name: e.name, lanes: e.lanes}, nil
}

func NewEvaluator(p Profile, context [32]byte, name string, keys Keys) (*Evaluator, error) {
	return newEvaluator(p, context, name, keys, false)
}

// NewChainEvaluator retains the public-key encryptor needed for independent
// zero encryptions. Chain multiplication creates its own degree-one workspace;
// retaining a coefficient evaluator and encoder for every peer wastes buffers.
func NewChainEvaluator(p Profile, context [32]byte, name string, keys Keys) (*Evaluator, error) {
	if p.Chain == nil {
		return nil, errors.New("missing chain profile")
	}
	return newEvaluator(p, context, name, keys, true)
}

func newEvaluator(p Profile, context [32]byte, name string, keys Keys, chain bool) (*Evaluator, error) {
	if len(keys) != len(p.Params) {
		return nil, errors.New("incorrect key lane count")
	}
	e := &Evaluator{profile: p, context: context, name: name}
	base := 20
	if p.Chain != nil && p.Chain.Packing > 0 {
		base = 32
	}
	for lane, par := range p.Params {
		if err := CheckStandard(par); err != nil {
			return nil, err
		}
		gen := multiparty.NewPublicKeyGenProtocol(par)
		prng, err := crs(context, name, "public", lane, 0)
		if err != nil {
			return nil, err
		}
		a := gen.SampleCRP(prng)
		s := gen.AllocateShare()
		s.Value.Q, err = unpack(par, keys[lane].Public)
		if err != nil {
			return nil, err
		}
		pk := rlwe.NewPublicKey(par)
		gen.GenPublicKey(s, a, pk)
		l := evalLane{par: par, zero: rlwe.NewEncryptor(par, pk)}
		if !chain {
			l.codec, l.eval = bgv.NewEncoder(par), bgv.NewEvaluator(par, nil)
		}
		if len(keys[lane].Packing) > 0 {
			if chain {
				if p.Chain.Packing == 0 {
					return nil, errors.New("packing keys are outside the linear chain plan")
				}
				low, e := levelProfile(p, par.MaxLevel()-p.Chain.Hops)
				if e != nil {
					return nil, e
				}
				par = low.Params[lane]
			}
			elements := rlwe.GaloisElementsForPack(par, par.LogN())
			if len(keys[lane].Packing) != len(elements) {
				return nil, errors.New("incorrect packing key count")
			}
			g := multiparty.NewGaloisKeyGenProtocol(par)
			option := rlwe.EvaluationKeyParameters{BaseTwoDecomposition: &base}
			gks := make([]*rlwe.GaloisKey, len(elements))
			for k, el := range elements {
				prng, err := crs(context, name, "packing", lane, el)
				if err != nil {
					return nil, err
				}
				a := g.SampleCRP(prng, option)
				share := g.AllocateShare(option)
				share.GaloisElement = el
				count := 0
				for _, row := range share.Value {
					count += len(row)
				}
				if len(keys[lane].Packing[k]) != count {
					return nil, errors.New("incorrect packing key dimensions")
				}
				index := 0
				for i, row := range share.Value {
					for j := range row {
						share.Value[i][j][0].Q, err = unpack(par, keys[lane].Packing[k][index])
						if err != nil {
							return nil, err
						}
						index++
					}
				}
				gks[k] = rlwe.NewGaloisKey(par, option)
				if err = g.GenGaloisKey(share, a, gks[k]); err != nil {
					return nil, err
				}
			}
			keyset := rlwe.NewMemEvaluationKeySet(nil, gks...)
			l.packing = rlwe.NewRingPackingEvaluator(&rlwe.RingPackingEvaluationKey{
				Parameters: map[int]rlwe.ParameterProvider{par.LogN(): par},
				RepackKeys: map[int]rlwe.EvaluationKeySet{par.LogN(): keyset},
			})
		}
		e.lanes = append(e.lanes, l)
	}
	return e, nil
}

// Upload holds only seeded c0 components. The integer vector is supplied solely
// by the owning worker. ID must be unique within its session, including retries.
type Upload struct {
	ID          uint64
	Main, Check [][]byte
}

func (o *Owner) Encrypt(id uint64, values []*big.Int) (Upload, error) {
	return o.encrypt(id, values, false)
}

// EncryptAdmission retains the ordinary alpha copy while multiplying the
// plaintext by the separate native-only admission multiplier.
func (o *Owner) EncryptAdmission(id uint64, values []*big.Int) (Upload, error) {
	return o.encrypt(id, values, true)
}

func (o *Owner) encrypt(id uint64, values []*big.Int, admission bool, slots ...bool) (Upload, error) {
	key := fmt.Sprintf("input/%d", id)
	if o.used == nil || o.used[key] || len(values) > o.profile.Params[0].N() {
		return Upload{}, errors.New("invalid or repeated upload")
	}
	if admission && o.beta == nil {
		o.beta = make([]uint64, len(o.profile.Params))
		for lane, par := range o.profile.Params {
			x, err := uniform(new(big.Int).SetUint64(par.PlaintextModulus() - 1))
			if err != nil {
				clear(o.beta)
				o.beta = nil
				return Upload{}, err
			}
			o.beta[lane] = x.Uint64() + 1
		}
	}
	o.used[key] = true
	u := Upload{ID: id, Main: make([][]byte, len(o.profile.Params)), Check: make([][]byte, len(o.profile.Params))}
	for lane, par := range o.profile.Params {
		for check := 0; check < 2; check++ {
			v := make([]uint64, par.N())
			for i, x := range values {
				if x == nil {
					return Upload{}, errors.New("missing input integer")
				}
				v[i] = residue(x, par.PlaintextModulus())
				if admission {
					v[i] = mulMod(v[i], o.beta[lane], par.PlaintextModulus())
				}
				if check == 1 {
					v[i] = mulMod(v[i], o.alpha[lane], par.PlaintextModulus())
				}
			}
			pt := bgv.NewPlaintext(par, par.MaxLevel())
			pt.IsBatched = len(slots) > 0 && slots[0]
			if err := bgv.NewEncoder(par).Encode(v, pt); err != nil {
				return Upload{}, err
			}
			g := multiparty.NewPublicKeyGenProtocol(par)
			prng, err := crs(o.context, o.name, fmt.Sprintf("upload/%d", check), lane, id)
			if err != nil {
				return Upload{}, err
			}
			a := g.SampleCRP(prng)
			s := g.AllocateShare()
			g.GenShare(o.secret[lane], a, &s)
			// The key-generation API uses Montgomery form; BGV ciphertexts do not.
			par.RingQ().IMForm(s.Value.Q, s.Value.Q)
			par.RingQ().Add(s.Value.Q, pt.Value, s.Value.Q)
			if check == 0 {
				u.Main[lane] = pack(par, s.Value.Q)
			} else {
				u.Check[lane] = pack(par, s.Value.Q)
			}
		}
	}
	return u, nil
}

// VerifyAdmission accepts only canonical field residues. It never returns beta.
func (o *Owner) VerifyAdmission(values, tags [][]uint64) error {
	if len(values) == 0 || len(values) != len(tags) || len(o.beta) != len(o.profile.Params) {
		return errors.New("invalid admission return")
	}
	for i := range values {
		if len(values[i]) != len(o.profile.Params) || len(tags[i]) != len(o.profile.Params) {
			return errors.New("invalid admission lane count")
		}
		for lane, par := range o.profile.Params {
			t := par.PlaintextModulus()
			if values[i][lane] >= t || tags[i][lane] >= t || tags[i][lane] != mulMod(values[i][lane], o.beta[lane], t) {
				return errors.New("admission consistency check failed")
			}
		}
	}
	return nil
}

type Batch struct {
	e       *Evaluator
	outputs int
	packing int
	acc     [][][]*rlwe.Ciphertext
	seen    map[uint64]bool
	closed  bool
}

func (e *Evaluator) Begin(outputs int) (*Batch, error) {
	if len(e.lanes) == 0 || e.lanes[0].eval == nil || outputs < 1 || outputs >= e.profile.Params[0].N() {
		return nil, errors.New("invalid output tile")
	}
	b := &Batch{e: e, outputs: outputs, seen: map[uint64]bool{}}
	for range e.lanes {
		b.acc = append(b.acc, [][]*rlwe.Ciphertext{make([]*rlwe.Ciphertext, outputs+1), make([]*rlwe.Ciphertext, outputs+1)})
	}
	return b, nil
}

func (e *Evaluator) BeginPacked(outputs, stride int) (*Batch, error) {
	if stride < 1 || stride > e.profile.Params[0].N() || stride&(stride-1) != 0 || (stride > 1 && e.lanes[0].packing != nil) {
		return nil, errors.New("invalid coefficient stride")
	}
	b, err := e.Begin(outputs)
	if err == nil && stride > 1 {
		b.packing = stride
		for lane := range b.acc {
			for check := range b.acc[lane] {
				b.acc[lane][check] = make([]*rlwe.Ciphertext, b.group(outputs)+1)
			}
		}
	}
	return b, err
}

// Statistical products are accumulated directly in their final residue class.
// This retains only ceil(outputs/stride) ciphertexts plus the full probe.
func (b *Batch) group(out int) int {
	if b.packing < 2 {
		return out
	}
	if out == b.outputs {
		return (b.outputs + b.packing - 1) / b.packing
	}
	return out / b.packing
}

func (o *Owner) EncryptPacked(id uint64, values []*big.Int, stride int) (Upload, error) {
	v, err := spread(values, stride, o.profile.Params[0].N())
	if err != nil {
		return Upload{}, err
	}
	return o.Encrypt(id, v)
}

func spread(values []*big.Int, stride, n int) ([]*big.Int, error) {
	if stride < 1 || stride > n || stride&(stride-1) != 0 || len(values) > n/stride {
		return nil, errors.New("invalid packed vector")
	}
	if stride == 1 {
		return values, nil
	}
	v := make([]*big.Int, len(values)*stride)
	zero := new(big.Int)
	for i := range v {
		v[i] = zero
	}
	for i, x := range values {
		v[i*stride] = x
	}
	return v, nil
}

func (b *Batch) Add(u Upload, weights [][]*big.Int) error {
	if b.closed || b.seen[u.ID] || len(weights) != b.outputs || len(u.Main) != len(b.e.lanes) || len(u.Check) != len(b.e.lanes) {
		return errors.New("unexpected cross-sum upload")
	}
	b.seen[u.ID] = true
	stride := max(1, b.packing)
	active := make([]bool, b.outputs)
	for out, w := range weights {
		if len(w) > b.e.profile.Params[0].N()/stride {
			return errors.New("invalid multiplier length")
		}
		for _, x := range w {
			if x == nil {
				return errors.New("missing multiplier integer")
			}
			active[out] = active[out] || x.Sign() != 0
		}
	}
	for lane, l := range b.e.lanes {
		n, t := l.par.N(), l.par.PlaintextModulus()
		inputs := make([]*rlwe.Ciphertext, 2)
		for check := 0; check < 2; check++ {
			encoded := u.Main[lane]
			if check == 1 {
				encoded = u.Check[lane]
			}
			ct := bgv.NewCiphertext(l.par, 1, l.par.MaxLevel())
			ct.IsBatched = false
			var err error
			ct.Value[0], err = unpack(l.par, encoded)
			if err != nil {
				return err
			}
			prng, err := crs(b.e.context, b.e.name, fmt.Sprintf("upload/%d", check), lane, u.ID)
			if err != nil {
				return err
			}
			a := multiparty.NewPublicKeyGenProtocol(l.par).SampleCRP(prng)
			l.par.RingQ().IMForm(a.Value.Q, ct.Value[1])
			inputs[check] = ct
		}
		// Reuse one encoding buffer. Multiplication accumulates through Lattigo
		// directly after the group's first contribution, without a product copy.
		v := make([]uint64, n)
		plain := bgv.NewPlaintext(l.par, l.par.MaxLevel())
		plain.IsBatched = false
		for out := 0; out <= b.outputs; out++ {
			if out < b.outputs && !active[out] {
				continue
			}
			clear(v)
			if out == b.outputs {
				// The probe covers every coefficient, including sparse padding.
				for i := range v {
					x, err := uniform(new(big.Int).SetUint64(t))
					if err != nil {
						return err
					}
					v[i] = x.Uint64()
				}
			} else {
				target := out % stride
				for i, x := range weights[out] {
					z := residue(x, t)
					if i == 0 {
						v[target] = z
					} else if z != 0 {
						v[n-i*stride+target] = t - z
					}
				}
			}
			if err := l.codec.Encode(v, plain); err != nil {
				return err
			}
			group := b.group(out)
			for check := 0; check < 2; check++ {
				if b.acc[lane][check][group] == nil {
					prod, err := l.eval.MulNew(inputs[check], plain)
					if err != nil {
						return err
					}
					b.acc[lane][check][group] = prod
				} else if err := l.eval.MulThenAdd(inputs[check], plain, b.acc[lane][check][group]); err != nil {
					return err
				}
			}
		}
		b.compact()
	}
	return nil
}

// Large packed jobs allocate many short-lived products. Collect them between
// plaintext lanes so the default heap growth does not double the live HE state.
// This does not impose a dimension limit or change any arithmetic operation.
func (b *Batch) compact() {
	par := b.e.profile.Params[0]
	resident := int64(b.group(b.outputs)+1) * int64(len(b.e.lanes)) * 4 * int64(par.N()) * int64(par.QCount()) * 8
	if resident >= 128<<20 || b.e.lanes[0].packing != nil {
		debug.FreeOSMemory()
	}
}

// Request contains only c1; it travels on the authenticated owner-to-owner
// channel. Targets, scale and flooding radius come from the committed plan.
type Request struct {
	Main, Check             [][]byte
	DirectMain, DirectCheck [][][]byte
}
type Parts struct{ Main, Check [][]*big.Int }
type ReleasePlan struct {
	Direct  bool
	Packing int
	Targets []int
	Scale   []uint64
	Radius  []*big.Int
}

// Layout holds the public plan values that fix how much noise can reach one
// released coefficient.
type Layout struct {
	Uploads int  // uploads multiplied into the batch
	Targets int  // released coefficients, the probe included
	Packing int  // direct plans: totals sharing one polynomial (0 or 1: none)
	Direct  bool // false: Galois keys repack every target into one ciphertext
}

// Layout describes this plan for the noise bound.
func (p ReleasePlan) Layout(uploads int) Layout {
	return Layout{Uploads: uploads, Targets: len(p.Targets), Packing: p.Packing, Direct: p.Direct}
}

// FloodBits is the ratio, in bits, of every flood radius to the noise bound of
// the value it hides: a released value is within statistical distance 2^-65 of
// one that carries no evaluation noise.
const FloodBits = 64

// NoiseRadius returns the flood radius of one released coefficient: 2^FloodBits
// times a bound on the noise that the coefficient can carry. It is a
// *functional* bound for this circuit; it does not certify circuit privacy or
// hardness.
//
// Units. Lattigo keeps a BGV message as T^-1*m, so a phase is T^-1*m + k
// (mod Q) with m in [0, t). The noise k and both floods are plain additive
// terms of that phase, and every term below is counted in those units.
//
//   - Plaintext products, N*(t + 20*t) per upload. A product is
//     (T^-1*m1 + e)*m2 = T^-1*(m1*m2) + e*m2 with m2 lifted to [0, t).
//     Reducing m1*m2 modulo t leaves a carry below K*t, and |e*m2| < 20*K*t
//     because 20 bounds the library's truncated Gaussian (sigma 3.2, bound
//     19.2). K counts the multiplier coefficients that reach one polynomial:
//     one full multiplier, or Packing multipliers of N/Packing coefficients, so
//     K <= N.
//   - Fresh zero encryptions, 20*(2N + 1) each: u*e_pk + e0 + e1*s with
//     ternary u and s. One per total that shares the released polynomial.
//   - Repacking, only when Galois keys are used. Lattigo first multiplies by
//     N^-1 and then doubles a target coefficient at each of its log N merges,
//     so the noise above returns unchanged. The base-2^20, no-P switch of merge
//     i adds at most digits*N*2^20*20 and is doubled by the merges after it:
//     below N times that in total.
//
// Released coefficients are never added to each other, so no term is
// multiplied by the number of totals.
func NoiseRadius(par bgv.Parameters, l Layout) (*big.Int, error) {
	return noiseRadius(par.N(), par.PlaintextModulus(), par.Q(), l)
}

func noiseRadius(degree int, plaintext uint64, primes []uint64, l Layout) (*big.Int, error) {
	if l.Uploads < 1 || l.Targets < 1 || l.Packing < 0 || (!l.Direct && l.Packing > 1) {
		return nil, errors.New("empty or invalid cross-sum batch")
	}
	n, t := big.NewInt(int64(degree)), new(big.Int).SetUint64(plaintext)
	bound := new(big.Int).Mul(big.NewInt(21), t)
	bound.Mul(bound, n).Mul(bound, big.NewInt(int64(l.Uploads)))
	zeros := 1
	if l.Packing > 1 {
		zeros = min(l.Packing, max(1, l.Targets-1))
	}
	zero := big.NewInt(20 * int64(2*degree+1))
	bound.Add(bound, zero.Mul(zero, big.NewInt(int64(zeros))))
	q := big.NewInt(1)
	digits := 0
	for _, prime := range primes {
		q.Mul(q, new(big.Int).SetUint64(prime))
		digits += (bits.Len64(prime) + 19) / 20
	}
	if !l.Direct {
		keySwitch := new(big.Int).Lsh(big.NewInt(int64(20*digits)), 20)
		bound.Add(bound, keySwitch.Mul(keySwitch, n).Mul(keySwitch, n))
	}
	radius := new(big.Int).Lsh(bound, FloodBits)
	// Both independent floods must fit the centered BGV conversion.
	maximum := new(big.Int).Add(new(big.Int).Lsh(radius, 1), bound)
	maximum.Mul(maximum, t).Add(maximum, t)
	if new(big.Int).Lsh(maximum, 1).Cmp(q) >= 0 {
		return nil, errors.New("cross-sum tile exceeds ciphertext correctness budget")
	}
	return radius, nil
}

func coefficient(par bgv.Parameters, poly []uint64) *big.Int {
	x, m := new(big.Int), big.NewInt(1)
	for i, qi := range par.Q() {
		q := new(big.Int).SetUint64(qi)
		d := new(big.Int).Sub(new(big.Int).SetUint64(poly[i]), new(big.Int).Mod(x, q))
		d.Mul(d, new(big.Int).ModInverse(m, q)).Mod(d, q)
		x.Add(x, new(big.Int).Mul(d, m))
		m.Mul(m, q)
	}
	return x
}

// masked completes one lane's accumulators for release. Every total receives
// its own fresh zero encryption, even when its accumulator already shares a
// polynomial with others; a plan with Galois keys is then repacked into one
// ciphertext. Finish floods coefficients of exactly these ciphertexts, so their
// noise is what NoiseRadius has to bound.
func (b *Batch) masked(lane, check int, direct bool) ([]*rlwe.Ciphertext, error) {
	l := b.e.lanes[lane]
	for out := 0; out <= b.outputs; out++ {
		ct := b.acc[lane][check][b.group(out)]
		zero := bgv.NewCiphertext(l.par, 1, l.par.MaxLevel())
		*zero.MetaData = *ct.MetaData
		if err := l.zero.EncryptZero(zero); err != nil {
			return nil, err
		}
		if b.packing > 1 && out < b.outputs && out%b.packing != 0 {
			for _, poly := range zero.Value {
				l.par.RingQ().INTT(poly, poly)
				l.par.RingQ().MultByMonomial(poly, out%b.packing, poly)
				l.par.RingQ().NTT(poly, poly)
			}
		}
		if err := l.eval.Add(ct, zero, ct); err != nil {
			return nil, err
		}
	}
	if direct {
		return b.acc[lane][check], nil
	}
	inputs := map[int]*rlwe.Ciphertext{}
	for out, ct := range b.acc[lane][check] {
		inputs[out] = ct
	}
	ct, err := l.packing.Repack(inputs)
	if err != nil {
		return nil, err
	}
	return []*rlwe.Ciphertext{ct}, nil
}

func (b *Batch) Finish() (Request, Parts, ReleasePlan, error) {
	if b.closed || len(b.seen) == 0 {
		return Request{}, Parts{}, ReleasePlan{}, errors.New("batch is empty or finished")
	}
	b.closed = true
	request := Request{Main: make([][]byte, len(b.e.lanes)), Check: make([][]byte, len(b.e.lanes))}
	parts := Parts{Main: make([][]*big.Int, len(b.e.lanes)), Check: make([][]*big.Int, len(b.e.lanes))}
	plan := ReleasePlan{Targets: make([]int, b.outputs+1), Packing: b.packing}
	plan.Direct = b.e.lanes[0].packing == nil
	if plan.Direct {
		request.Main = nil
		request.Check = nil
		request.DirectMain = make([][][]byte, len(b.e.lanes))
		request.DirectCheck = make([][][]byte, len(b.e.lanes))
	}
	for i := range plan.Targets {
		plan.Targets[i] = i
	}
	for lane, l := range b.e.lanes {
		for check := 0; check < 2; check++ {
			for out := range b.acc[lane][check] {
				if b.acc[lane][check][out] == nil {
					ct := bgv.NewCiphertext(l.par, 1, l.par.MaxLevel())
					ct.IsBatched = false
					b.acc[lane][check][out] = ct
				}
			}
		}
		radius, err := NoiseRadius(l.par, plan.Layout(len(b.seen)))
		if err != nil {
			return Request{}, Parts{}, ReleasePlan{}, err
		}
		plan.Radius = append(plan.Radius, radius)
		plan.Scale = append(plan.Scale, b.acc[lane][0][0].Scale.Uint64())
		for check := 0; check < 2; check++ {
			sealed, err := b.masked(lane, check, plan.Direct)
			if err != nil {
				return Request{}, Parts{}, ReleasePlan{}, err
			}
			if plan.Direct {
				grouped := sealed
				components := make([][]byte, len(grouped))
				for i, ct := range grouped {
					components[i] = pack(l.par, ct.Value[1])
					l.par.RingQ().INTT(ct.Value[0], ct.Value[0])
				}
				values := make([]*big.Int, len(plan.Targets))
				res := make([]uint64, len(l.par.Q()))
				for i := range values {
					group, target := plan.directTarget(i)
					for j := range res {
						res[j] = grouped[group].Value[0].Coeffs[j][target]
					}
					values[i], err = flood(coefficient(l.par, res), l.par.RingQ().ModulusAtLevel[l.par.MaxLevel()], radius)
					if err != nil {
						return Request{}, Parts{}, ReleasePlan{}, err
					}
				}
				if check == 0 {
					request.DirectMain[lane] = components
					parts.Main[lane] = values
				} else {
					request.DirectCheck[lane] = components
					parts.Check[lane] = values
				}
				b.acc[lane][check] = nil
				b.compact()
				continue
			}
			ct := sealed[0]
			// c1 is kept in NTT form for the owner. c0 is converted locally;
			// only the authorized target coefficients leave this evaluator.
			c1 := pack(l.par, ct.Value[1])
			l.par.RingQ().INTT(ct.Value[0], ct.Value[0])
			values := make([]*big.Int, len(plan.Targets))
			res := make([]uint64, len(l.par.Q()))
			for i, target := range plan.Targets {
				for j := range res {
					res[j] = ct.Value[0].Coeffs[j][target]
				}
				values[i], err = flood(coefficient(l.par, res), l.par.RingQ().ModulusAtLevel[l.par.MaxLevel()], radius)
				if err != nil {
					return Request{}, Parts{}, ReleasePlan{}, err
				}
			}
			if check == 0 {
				request.Main[lane] = c1
				parts.Main[lane] = values
			} else {
				request.Check[lane] = c1
				parts.Check[lane] = values
			}
			b.acc[lane][check] = nil
			b.compact()
		}
	}
	b.acc = nil
	return request, parts, plan, nil
}

// The full-polynomial probe always has a separate direct ciphertext.
func (p ReleasePlan) directCount() int {
	if p.Packing < 2 {
		return len(p.Targets)
	}
	return (len(p.Targets)-2)/p.Packing + 2
}
func (p ReleasePlan) directTarget(i int) (int, int) {
	if p.Packing < 2 {
		return i, 0
	}
	if i == len(p.Targets)-1 {
		return p.directCount() - 1, 0
	}
	return i / p.Packing, i % p.Packing
}
func validatePlan(p Profile, plan ReleasePlan) error {
	if plan.Packing < 0 || plan.Packing > p.Params[0].N() || (plan.Packing > 0 && (plan.Packing&(plan.Packing-1) != 0 || !plan.Direct)) {
		return errors.New("invalid release packing")
	}

	if len(plan.Scale) != len(p.Params) || len(plan.Radius) != len(p.Params) || len(plan.Targets) < 2 {
		return errors.New("invalid release plan")
	}
	seen := map[int]bool{}
	for _, i := range plan.Targets {
		if i < 0 || i >= p.Params[0].N() || seen[i] {
			return errors.New("invalid target coefficient")
		}
		seen[i] = true
	}
	for lane, par := range p.Params {
		if plan.Scale[lane] == 0 || plan.Scale[lane] >= par.PlaintextModulus() || plan.Radius[lane] == nil || plan.Radius[lane].Sign() <= 0 {
			return errors.New("invalid release arithmetic")
		}
	}
	return nil
}

// Share must only be invoked after the native federation authenticates the
// evaluator and obtains plan from its own committed state, never from a caller.
func (o *Owner) Share(request Request, plan ReleasePlan) (Parts, []uint64, error) {
	if o.used == nil {
		return Parts{}, nil, errors.New("owner closed")
	}
	if err := validatePlan(o.profile, plan); err != nil {
		return Parts{}, nil, err
	}
	if plan.Direct {
		if len(request.Main) != 0 || len(request.Check) != 0 || len(request.DirectMain) != len(o.secret) || len(request.DirectCheck) != len(o.secret) {
			return Parts{}, nil, errors.New("invalid direct share request")
		}
	} else if len(request.DirectMain) != 0 || len(request.DirectCheck) != 0 || len(request.Main) != len(o.secret) || len(request.Check) != len(o.secret) {
		return Parts{}, nil, errors.New("invalid share request")
	}
	parts := Parts{Main: make([][]*big.Int, len(o.secret)), Check: make([][]*big.Int, len(o.secret))}
	for lane, par := range o.profile.Params {
		for check := 0; check < 2; check++ {
			if plan.Direct {
				components := request.DirectMain[lane]
				if check == 1 {
					components = request.DirectCheck[lane]
				}
				if len(components) != plan.directCount() {
					return Parts{}, nil, errors.New("incomplete direct share request")
				}
				values := make([]*big.Int, len(plan.Targets))
				res := make([]uint64, len(par.Q()))
				for group, encoded := range components {
					c1, err := unpack(par, encoded)
					if err != nil {
						return Parts{}, nil, err
					}
					ct := bgv.NewCiphertext(par, 1, par.MaxLevel())
					ct.Value[1] = c1
					ct.IsBatched = false
					pt := rlwe.NewDecryptor(par, o.secret[lane]).DecryptNew(ct)
					par.RingQ().INTT(pt.Value, pt.Value)
					for i := range values {
						g, target := plan.directTarget(i)
						if g != group {
							continue
						}
						for j := range res {
							res[j] = pt.Value.Coeffs[j][target]
						}
						values[i], err = flood(coefficient(par, res), par.RingQ().ModulusAtLevel[par.MaxLevel()], plan.Radius[lane])
						if err != nil {
							return Parts{}, nil, err
						}
					}
				}
				if check == 0 {
					parts.Main[lane] = values
				} else {
					parts.Check[lane] = values
				}
				continue
			}
			encoded := request.Main[lane]
			if check == 1 {
				encoded = request.Check[lane]
			}
			c1, err := unpack(par, encoded)
			if err != nil {
				return Parts{}, nil, err
			}
			ct := bgv.NewCiphertext(par, 1, par.MaxLevel())
			ct.Value[1] = c1
			ct.IsBatched = false
			pt := rlwe.NewDecryptor(par, o.secret[lane]).DecryptNew(ct)
			par.RingQ().INTT(pt.Value, pt.Value)
			values := make([]*big.Int, len(plan.Targets))
			res := make([]uint64, len(par.Q()))
			for i, target := range plan.Targets {
				for j := range res {
					res[j] = pt.Value.Coeffs[j][target]
				}
				values[i], err = flood(coefficient(par, res), par.RingQ().ModulusAtLevel[par.MaxLevel()], plan.Radius[lane])
				if err != nil {
					return Parts{}, nil, err
				}
			}
			if check == 0 {
				parts.Main[lane] = values
			} else {
				parts.Check[lane] = values
			}
		}
	}
	return parts, append([]uint64(nil), o.alpha...), nil
}

// Open is all-or-nothing. The last coefficient is the probe and is never
// returned as a statistical total. No caller receives partial decoded totals.
func Open(p Profile, plan ReleasePlan, a, b Parts, alpha []uint64, bounds []*big.Int) ([]*big.Int, error) {
	if len(bounds)+1 != len(plan.Targets) {
		return nil, errors.New("invalid release bounds")
	}
	residues, err := OpenResidues(p, plan, a, b, alpha)
	if err != nil {
		return nil, err
	}
	out := make([]*big.Int, len(bounds))
	for i, bound := range bounds {
		out[i], err = Reconstruct(p, residues[i], bound)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// OpenResidues verifies every ordinary check and the probe before returning
// unsigned plaintext fields. Masked admission values have no signed bound.
func OpenResidues(p Profile, plan ReleasePlan, a, b Parts, alpha []uint64) ([][]uint64, error) {
	if err := validatePlan(p, plan); err != nil {
		return nil, err
	}
	lanes := len(p.Params)
	if len(alpha) != lanes || len(a.Main) != lanes || len(a.Check) != lanes || len(b.Main) != lanes || len(b.Check) != lanes {
		return nil, errors.New("invalid complete release")
	}
	residues := make([][]uint64, len(plan.Targets)-1)
	for i := range residues {
		residues[i] = make([]uint64, lanes)
	}
	for lane, par := range p.Params {
		if alpha[lane] == 0 || alpha[lane] >= par.PlaintextModulus() {
			return nil, errors.New("invalid check multiplier")
		}
		if len(a.Main[lane]) != len(plan.Targets) || len(a.Check[lane]) != len(plan.Targets) || len(b.Main[lane]) != len(plan.Targets) || len(b.Check[lane]) != len(plan.Targets) {
			return nil, errors.New("incomplete release")
		}
		for i := range plan.Targets {
			m, err := DecodeScalar(par, a.Main[lane][i], b.Main[lane][i], plan.Scale[lane])
			if err != nil {
				return nil, err
			}
			check, err := DecodeScalar(par, a.Check[lane][i], b.Check[lane][i], plan.Scale[lane])
			if err != nil {
				return nil, err
			}
			if check != mulMod(m, alpha[lane], par.PlaintextModulus()) {
				return nil, errors.New("cross-sum consistency check failed")
			}
			if i < len(residues) {
				residues[i][lane] = m
			}
		}
	}
	return residues, nil
}

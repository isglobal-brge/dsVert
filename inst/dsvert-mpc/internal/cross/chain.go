package cross

// Default separate-key-part row arithmetic. This file is not a network
// endpoint. A caller must bind the ordered owners, factors, recipients and
// target releases into its authenticated plan before using these primitives.
import (
	"errors"
	"fmt"
	"math/big"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// KeyedRow is native-only. Ciphertext components 1..len(Names) belong to
// distinct keys in Names; they are never powers of one secret or summed keys.
type KeyedRow struct {
	Names       []string
	Main, Check []*rlwe.Ciphertext
}

func (o *Owner) EncryptSlots(id uint64, values []*big.Int) (Upload, error) {
	if o.used == nil || id != o.chainInput {
		return Upload{}, errors.New("unexpected chain upload sequence")
	}
	u, err := o.encrypt(id, values, false, true)
	if err == nil {
		o.chainInput++
		delete(o.used, fmt.Sprintf("input/%d", id))
	}
	return u, err
}

func (e *Evaluator) Slots(u Upload) (*KeyedRow, error) {
	if len(u.Main) != len(e.lanes) || len(u.Check) != len(e.lanes) {
		return nil, errors.New("invalid slot upload")
	}
	row := &KeyedRow{Names: []string{e.name}}
	for lane, l := range e.lanes {
		for check := 0; check < 2; check++ {
			data := u.Main[lane]
			if check == 1 {
				data = u.Check[lane]
			}
			ct := bgv.NewCiphertext(l.par, 1, l.par.MaxLevel())
			var err error
			ct.Value[0], err = unpack(l.par, data)
			if err != nil {
				return nil, err
			}
			prng, err := crs(e.context, e.name, fmt.Sprintf("upload/%d", check), lane, u.ID)
			if err != nil {
				return nil, err
			}
			a := multiparty.NewPublicKeyGenProtocol(l.par).SampleCRP(prng)
			l.par.RingQ().IMForm(a.Value.Q, ct.Value[1])
			if check == 0 {
				row.Main = append(row.Main, ct)
			} else {
				row.Check = append(row.Check, ct)
			}
		}
	}
	return row, nil
}

func chainShape(p Profile, row *KeyedRow) error {
	if row == nil || len(row.Names) == 0 || len(row.Main) != len(p.Params) || len(row.Check) != len(p.Params) {
		return errors.New("invalid keyed row")
	}
	seen := map[string]bool{}
	for _, name := range row.Names {
		if name == "" || seen[name] {
			return errors.New("repeated chain key")
		}
		seen[name] = true
	}
	for lane, par := range p.Params {
		for _, ct := range []*rlwe.Ciphertext{row.Main[lane], row.Check[lane]} {
			if ct == nil || ct.MetaData == nil || !ct.IsNTT || !ct.IsBatched || ct.Degree() != len(row.Names) || ct.LogN() != par.LogN() || ct.Level() > par.MaxLevel() || ct.Level() < 0 {
				return errors.New("invalid chain component")
			}
			if ct.Level() != row.Main[0].Level() || !ct.Scale.Equal(row.Main[lane].Scale) {
				return errors.New("inconsistent chain level or scale")
			}
		}
	}
	return nil
}

// Multiply each distinct part using Lattigo's supported degree-one plaintext
// multiplication. The temporary ciphertext with zero c0 never leaves native
// state and is never decrypted. No ciphertext-ciphertext product occurs.
func chainMultiply(par bgv.Parameters, ct *rlwe.Ciphertext, pt *rlwe.Plaintext) (*rlwe.Ciphertext, error) {
	out := rlwe.NewCiphertext(par, ct.Degree(), ct.Level())
	*out.MetaData = *ct.MetaData
	eval := bgv.NewEvaluator(par, nil)
	for part := 1; part < len(ct.Value); part++ {
		pair := bgv.NewCiphertext(par, 1, ct.Level())
		*pair.MetaData = *ct.MetaData
		pair.IsBatched = pt.IsBatched
		if part == 1 {
			pair.Value[0] = ct.Value[0]
		}
		pair.Value[1] = ct.Value[part]
		prod, err := eval.MulNew(pair, pt)
		if err != nil {
			return nil, err
		}
		if part == 1 {
			out.Value[0] = prod.Value[0]
			*out.MetaData = *prod.MetaData
		}
		out.Value[part] = prod.Value[1]
	}
	return out, nil
}

func chainZeros(par bgv.Parameters, ct *rlwe.Ciphertext, names []string, keys map[string]*Evaluator, lane int) error {
	rq := par.RingQ().AtLevel(ct.Level())
	for i, name := range names {
		e := keys[name]
		if e == nil || lane >= len(e.lanes) {
			return errors.New("missing chain public key")
		}
		zero := bgv.NewCiphertext(par, 1, ct.Level())
		*zero.MetaData = *ct.MetaData
		if err := e.lanes[lane].zero.EncryptZero(zero); err != nil {
			return err
		}
		rq.Add(ct.Value[0], zero.Value[0], ct.Value[0])
		rq.Add(ct.Value[i+1], zero.Value[1], ct.Value[i+1])
	}
	return nil
}

// Forward performs draft-2 step 3. Each prior part receives an independent
// encryption of zero. A new owner contributes its own seeded part and alpha;
// an owner already represented contributes neither again.
func (o *Owner) Forward(row *KeyedRow, id uint64, values []*big.Int, keys map[string]*Evaluator) (*KeyedRow, error) {
	return o.ForwardTerms([]*KeyedRow{row}, id, [][]*big.Int{values}, keys)
}

func (o *Owner) ForwardTerms(rows []*KeyedRow, id uint64, weights [][]*big.Int, keys map[string]*Evaluator) (*KeyedRow, error) {
	if o.profile.Chain == nil || len(rows) == 0 || len(rows) != len(weights) || len(rows) > o.profile.Chain.Terms {
		return nil, errors.New("invalid chain term count")
	}
	row := rows[0]
	for i, r := range rows {
		if err := chainShape(o.profile, r); err != nil {
			return nil, err
		}
		if len(weights[i]) > o.profile.Params[0].N() || len(r.Names) != len(row.Names) {
			return nil, errors.New("inconsistent chain terms")
		}
		for j, name := range r.Names {
			if name != row.Names[j] {
				return nil, errors.New("inconsistent chain key order")
			}
		}
		for lane := range r.Main {
			if r.Main[lane].Level() != row.Main[lane].Level() || !r.Main[lane].Scale.Equal(row.Main[lane].Scale) {
				return nil, errors.New("inconsistent chain term scale")
			}
		}
	}
	if o.used == nil {
		return nil, errors.New("owner closed")
	}
	if err := chainShape(o.profile, row); err != nil {
		return nil, err
	}
	if row.Main[0].Level() <= o.profile.Params[0].MaxLevel()-o.profile.Chain.Hops {
		return nil, errors.New("invalid chain forward depth or length")
	}
	if id != o.chainForward {
		return nil, errors.New("unexpected chain forward sequence")
	}
	o.chainForward++
	fresh := true
	for _, name := range row.Names {
		if name == o.name {
			fresh = false
		}
	}
	out := &KeyedRow{Names: append([]string(nil), row.Names...)}
	if fresh {
		out.Names = append(out.Names, o.name)
	}
	for lane, par := range o.profile.Params {
		for check := 0; check < 2; check++ {
			var next *rlwe.Ciphertext
			var err error
			for termIndex, term := range rows {
				ct := term.Main[lane]
				if check == 1 {
					ct = term.Check[lane]
				}
				v := make([]uint64, par.N())
				for i, x := range weights[termIndex] {
					if x == nil {
						return nil, errors.New("missing chain factor")
					}
					v[i] = residue(x, par.PlaintextModulus())
					if check == 1 && fresh {
						v[i] = mulMod(v[i], o.alpha[lane], par.PlaintextModulus())
					}
				}
				pt := bgv.NewPlaintext(par, ct.Level())
				if err := bgv.NewEncoder(par).Encode(v, pt); err != nil {
					return nil, err
				}
				product, err := chainMultiply(par, ct, pt)
				if err != nil {
					return nil, err
				}
				if next == nil {
					next = product
				} else {
					rq := par.RingQ().AtLevel(next.Level())
					for i := range next.Value {
						rq.Add(next.Value[i], product.Value[i], next.Value[i])
					}
				}
			}

			if err = bgv.NewEvaluator(par, nil).Rescale(next, next); err != nil {
				return nil, err
			}
			if err = chainZeros(par, next, row.Names, keys, lane); err != nil {
				return nil, err
			}
			if fresh {
				gen := multiparty.NewPublicKeyGenProtocol(par)
				prng, err := crs(o.context, o.name, fmt.Sprintf("forward/%d", check), lane, id)
				if err != nil {
					return nil, err
				}
				a := gen.SampleCRP(prng)
				share := gen.AllocateShare()
				gen.GenShare(o.secret[lane], a, &share)
				rq := par.RingQ().AtLevel(next.Level())
				z := rq.NewPoly()
				part := rq.NewPoly()
				rq.IMForm(share.Value.Q, z)
				rq.Add(next.Value[0], z, next.Value[0])
				rq.IMForm(a.Value.Q, part)
				next.Value = append(next.Value, part)
			}
			if check == 0 {
				out.Main = append(out.Main, next)
			} else {
				out.Check = append(out.Check, next)
			}
		}
	}
	return out, nil
}

// ChainTotals keeps c0 local. Its requests contain only separate key parts;
// the caller sends each request to its authenticated named key holder.
type ChainTotals struct {
	spool                   *chainSpool
	profile                 Profile
	keys                    map[string]*Evaluator
	names                   []string
	outputs, uploads        int
	main, check             [][]*rlwe.Ciphertext
	closed                  bool
	evaluator               string
	packedMain, packedCheck []*packedChainLane
}

func NewChainTotals(p Profile, keys map[string]*Evaluator, outputs int) (*ChainTotals, error) {
	if outputs < 0 || len(p.Params) == 0 || p.Chain == nil {
		return nil, errors.New("invalid chain totals")
	}
	// Include every main/check polynomial before accepting an output tile.
	resident := new(big.Int).SetInt64(int64(p.Params[0].N() * 8 * p.Params[0].QCount()))
	for _, factor := range []int{len(p.Params), 2, outputs + 1, p.Chain.Hops + 2} {
		resident.Mul(resident, big.NewInt(int64(factor)))
	}
	if resident.Cmp(big.NewInt(384<<20)) > 0 {
		return nil, errors.New("chain output tile exceeds the resident budget")
	}
	return &ChainTotals{profile: p, keys: keys, outputs: outputs}, nil
}
func (b *ChainTotals) Add(row *KeyedRow, weights [][]*big.Int) error {
	if b.closed || len(weights) != b.outputs || b.uploads >= b.profile.Chain.Blocks*b.profile.Chain.Terms {
		return errors.New("unexpected chain total input")
	}
	if err := chainShape(b.profile, row); err != nil {
		return err
	}

	limit := b.profile.Chain.Terms
	hop := b.profile.Params[0].MaxLevel() - row.Main[0].Level()
	if hop == b.profile.Chain.Hops && b.profile.Chain.FinalTerms > 0 {
		limit = b.profile.Chain.FinalTerms
	}
	if b.uploads >= b.profile.Chain.Blocks*limit {
		return errors.New("chain accumulation exceeds its final term bound")
	}
	if err := b.loadSpool(); err != nil {
		return err
	}
	if b.uploads == 0 {
		b.names = append([]string(nil), row.Names...)
	} else {
		if len(row.Names) != len(b.names) {
			return errors.New("chain keys changed within a batch")
		}
		for i, name := range row.Names {
			if name != b.names[i] {
				return errors.New("chain key order changed")
			}
		}
		for lane := range row.Main {
			if b.packedMain != nil {
				if row.Main[lane].Level() != b.packedMain[lane].level || row.Main[lane].Scale.Uint64() != b.packedMain[lane].scale {
					return errors.New("chain level or scale changed")
				}
			} else if row.Main[lane].Level() != b.main[lane][0].Level() || !row.Main[lane].Scale.Equal(b.main[lane][0].Scale) {
				return errors.New("chain level or scale changed")
			}
		}
	}
	if b.main == nil {
		b.main = make([][]*rlwe.Ciphertext, len(b.profile.Params))
		b.check = make([][]*rlwe.Ciphertext, len(b.profile.Params))
		for lane := range b.main {
			b.main[lane] = make([]*rlwe.Ciphertext, b.outputs+1)
			b.check[lane] = make([]*rlwe.Ciphertext, b.outputs+1)
		}
	}

	for lane, par := range b.profile.Params {
		for out := 0; out <= b.outputs; out++ {
			pt := bgv.NewPlaintext(par, row.Main[lane].Level())
			v := make([]uint64, par.N())
			if out == b.outputs {
				pt.IsBatched = false
				for i := range v {
					x, err := uniform(new(big.Int).SetUint64(par.PlaintextModulus()))
					if err != nil {
						return err
					}
					v[i] = x.Uint64()
				}
			} else {
				if len(weights[out]) > par.N() {
					return errors.New("invalid chain multiplier length")
				}
				for i, x := range weights[out] {
					if x == nil {
						return errors.New("missing chain multiplier")
					}
					v[i] = residue(x, par.PlaintextModulus())
				}
			}
			if err := bgv.NewEncoder(par).Encode(v, pt); err != nil {
				return err
			}
			for check := 0; check < 2; check++ {
				ct, acc := row.Main[lane], b.main[lane]
				if check == 1 {
					ct, acc = row.Check[lane], b.check[lane]
				}
				prod, err := chainMultiply(par, ct, pt)
				if err != nil {
					return err
				}
				if acc[out] == nil {
					acc[out] = prod
				} else {
					rq := par.RingQ().AtLevel(prod.Level())
					for j := range prod.Value {
						rq.Add(acc[out].Value[j], prod.Value[j], acc[out].Value[j])
					}
				}
			}
		}
	}
	b.uploads++
	if b.spool != nil {
		return b.saveSpool()
	}
	if b.profile.Chain.Packing > 0 && b.outputs > 0 && b.evaluator != "" {
		return b.foldPacked()
	}
	return nil
}

type ChainRelease struct {
	Level       int
	Scale       []uint64
	Radius      []*big.Int
	Outputs     int
	Names       []string
	PackedNames []string
}

func levelProfile(p Profile, level int) (Profile, error) {
	out := Profile{}
	for _, par := range p.Params {
		if level < 0 || level > par.MaxLevel() {
			return Profile{}, errors.New("invalid chain release level")
		}
		low, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{LogN: par.LogN(), Q: par.Q()[:level+1], PlaintextModulus: par.PlaintextModulus()})
		if err != nil {
			return Profile{}, err
		}
		out.Params = append(out.Params, low)
	}
	return out, nil
}

func (b *ChainTotals) SetEvaluator(name string) { b.evaluator = name }
func (b *ChainTotals) Finish() (map[string]Request, Parts, ChainRelease, error) {
	if err := b.loadSpool(); err != nil {
		return nil, Parts{}, ChainRelease{}, err
	}
	if b.spool != nil {
		defer b.ClearSpool()
		if b.profile.Chain.Packing > 0 && b.outputs > 0 && b.evaluator != "" {
			if err := b.foldPacked(); err != nil {
				return nil, Parts{}, ChainRelease{}, err
			}
		}
	}
	if b.profile.Chain != nil && b.profile.Chain.Packing > 0 && b.outputs > 0 && b.evaluator != "" {
		return b.finishPacked()
	}
	if b.closed || b.uploads == 0 {
		return nil, Parts{}, ChainRelease{}, errors.New("chain totals empty or closed")
	}
	b.closed = true
	plan := ChainRelease{Level: b.main[0][0].Level(), Outputs: b.outputs, Names: append([]string(nil), b.names...)}
	low, err := levelProfile(b.profile, plan.Level)
	if err != nil {
		return nil, Parts{}, plan, err
	}
	requests := map[string]Request{}
	for _, name := range b.names {
		requests[name] = Request{DirectMain: make([][][]byte, len(b.profile.Params)), DirectCheck: make([][][]byte, len(b.profile.Params))}
	}
	left := Parts{Main: make([][]*big.Int, len(b.profile.Params)), Check: make([][]*big.Int, len(b.profile.Params))}
	for lane, par := range b.profile.Params {
		if b.profile.Chain == nil || b.uploads > b.profile.Chain.Blocks*b.profile.Chain.Terms {
			return nil, Parts{}, plan, errors.New("chain accumulation exceeds its plan")
		}
		radii, err := chainBudget(par, *b.profile.Chain)
		if err != nil {
			return nil, Parts{}, plan, err
		}
		hops := par.MaxLevel() - plan.Level
		if hops < 0 || hops >= len(radii) {
			return nil, Parts{}, plan, errors.New("unplanned chain level")
		}
		radius := radii[hops]
		plan.Radius = append(plan.Radius, radius)
		plan.Scale = append(plan.Scale, b.main[lane][0].Scale.Uint64())
		for check := 0; check < 2; check++ {
			acc := b.main[lane]
			if check == 1 {
				acc = b.check[lane]
			}
			values := make([]*big.Int, len(acc))
			components := make([][][]byte, len(b.names))
			for i := range components {
				components[i] = make([][]byte, len(acc))
			}
			rq := par.RingQ().AtLevel(plan.Level)
			res := make([]uint64, plan.Level+1)
			for out, ct := range acc {
				if err := chainZeros(par, ct, b.names, b.keys, lane); err != nil {
					return nil, Parts{}, plan, err
				}
				for i := range b.names {
					components[i][out] = pack(low.Params[lane], ct.Value[i+1])
				}
				rq.INTT(ct.Value[0], ct.Value[0])
				for i := range res {
					res[i] = ct.Value[0].Coeffs[i][0]
				}
				values[out], err = flood(coefficient(low.Params[lane], res), rq.ModulusAtLevel[plan.Level], radius)
				if err != nil {
					return nil, Parts{}, plan, err
				}
			}
			for i, name := range b.names {
				r := requests[name]
				if check == 0 {
					r.DirectMain[lane] = components[i]
				} else {
					r.DirectCheck[lane] = components[i]
				}
				requests[name] = r
			}
			if check == 0 {
				left.Main[lane] = values
			} else {
				left.Check[lane] = values
			}
		}
	}
	b.main = nil
	b.check = nil
	return requests, left, plan, nil
}

// ShareChain has the same precondition as Owner.Share: the native session must
// authenticate the evaluator and derive this plan locally before invoking it.
func (o *Owner) ShareChain(request Request, plan ChainRelease) (Parts, []uint64, error) {
	if o.used == nil {
		return Parts{}, nil, errors.New("owner closed")
	}
	present := false
	for _, name := range plan.Names {
		present = present || name == o.name
	}
	if !present {
		return Parts{}, nil, errors.New("key holder outside the chain")
	}
	p, err := levelProfile(o.profile, plan.Level)
	if err != nil {
		return Parts{}, nil, err
	}
	packed := false
	for _, name := range plan.PackedNames {
		packed = packed || name == o.name
	}
	shape := len(request.Main) == 0 && len(request.Check) == 0 && len(request.DirectMain) == len(p.Params) && len(request.DirectCheck) == len(p.Params)
	if packed {
		shape = len(request.Main) == len(p.Params) && len(request.Check) == len(p.Params) && len(request.DirectMain) == 0 && len(request.DirectCheck) == 0
	}
	if plan.Outputs < 0 || len(plan.Scale) != len(p.Params) || len(plan.Radius) != len(p.Params) || !shape {
		return Parts{}, nil, errors.New("invalid chain share plan")
	}
	if o.profile.Chain == nil {
		return Parts{}, nil, errors.New("missing chain schedule")
	}
	hop := o.profile.Params[0].MaxLevel() - plan.Level
	if hop < 0 || hop > o.profile.Chain.Hops || len(plan.Names) > hop+1 {
		return Parts{}, nil, errors.New("unplanned chain release level")
	}
	for lane, par := range o.profile.Params {
		radii, err := chainBudget(par, *o.profile.Chain)
		if err != nil {
			return Parts{}, nil, err
		}
		scale := par.DefaultScale()
		for level := par.MaxLevel(); level > plan.Level; level-- {
			scale = scale.Div(par.NewScale(par.Q()[level]))
		}
		if plan.Radius[lane] == nil || plan.Radius[lane].Cmp(radii[hop]) != 0 || plan.Scale[lane] != scale.Uint64() {
			return Parts{}, nil, errors.New("chain release differs from its functional budget")
		}
	}
	result := Parts{Main: make([][]*big.Int, len(p.Params)), Check: make([][]*big.Int, len(p.Params))}
	for lane, par := range p.Params {
		if plan.Radius[lane] == nil || plan.Radius[lane].Sign() <= 0 || plan.Scale[lane] == 0 || plan.Scale[lane] >= par.PlaintextModulus() {
			return Parts{}, nil, errors.New("invalid chain share arithmetic")
		}
		for check := 0; check < 2; check++ {
			var components [][]byte
			if packed {
				if check == 0 {
					components = [][]byte{request.Main[lane]}
				} else {
					components = [][]byte{request.Check[lane]}
				}
			} else {
				components = request.DirectMain[lane]
				if check == 1 {
					components = request.DirectCheck[lane]
				}
			}
			count := plan.Outputs + 1
			if packed {
				count = 1
			}
			if len(components) != count {
				return Parts{}, nil, errors.New("incomplete chain share request")
			}
			values := make([]*big.Int, plan.Outputs+1)
			res := make([]uint64, len(par.Q()))
			for i, data := range components {
				part, err := unpack(par, data)
				if err != nil {
					return Parts{}, nil, err
				}
				ct := bgv.NewCiphertext(par, 1, par.MaxLevel())
				ct.Value[1] = part
				pt := rlwe.NewDecryptor(par, o.secret[lane]).DecryptNew(ct)
				par.RingQ().INTT(pt.Value, pt.Value)
				targets := 1
				if packed {
					targets = plan.Outputs + 1
				}
				for target := 0; target < targets; target++ {
					for j := range res {
						res[j] = pt.Value.Coeffs[j][target]
					}
					index := i
					if packed {
						index = target
					}
					values[index], err = flood(coefficient(par, res), par.RingQ().ModulusAtLevel[par.MaxLevel()], plan.Radius[lane])
					if err != nil {
						return Parts{}, nil, err
					}
				}
			}
			if check == 0 {
				result.Main[lane] = values
			} else {
				result.Check[lane] = values
			}
		}
	}
	return result, append([]uint64(nil), o.alpha...), nil
}

// OpenChain is client arithmetic. It verifies all lanes and the probe before
// reconstructing any signed statistical total.
func OpenChain(p Profile, plan ChainRelease, left Parts, shares map[string]Parts, alphas map[string][]uint64, bounds []*big.Int) ([]*big.Int, error) {
	if plan.Outputs != len(bounds) || len(plan.Names) == 0 || len(plan.Scale) != len(p.Params) || len(left.Main) != len(p.Params) || len(left.Check) != len(p.Params) {
		return nil, errors.New("invalid chain release shape")
	}
	low, err := levelProfile(p, plan.Level)
	if err != nil {
		return nil, err
	}
	residues := make([][]uint64, plan.Outputs)
	for i := range residues {
		residues[i] = make([]uint64, len(p.Params))
	}
	for lane, par := range low.Params {
		if len(left.Main[lane]) != plan.Outputs+1 || len(left.Check[lane]) != plan.Outputs+1 {
			return nil, errors.New("invalid evaluator release")
		}
		alpha := uint64(1)
		t := par.PlaintextModulus()
		q := par.RingQ().ModulusAtLevel[par.MaxLevel()]
		for _, name := range plan.Names {
			a := alphas[name]
			s, ok := shares[name]
			if !ok || len(a) != len(p.Params) || a[lane] == 0 || a[lane] >= t || len(s.Main) != len(p.Params) || len(s.Check) != len(p.Params) || len(s.Main[lane]) != plan.Outputs+1 || len(s.Check[lane]) != plan.Outputs+1 {
				return nil, errors.New("incomplete chain release")
			}
			alpha = mulMod(alpha, a[lane], t)
		}
		for out := 0; out <= plan.Outputs; out++ {
			decoded := [2]uint64{}
			for check := 0; check < 2; check++ {
				local := left.Main[lane][out]
				if check == 1 {
					local = left.Check[lane][out]
				}
				sum := new(big.Int)
				for _, name := range plan.Names {
					s := shares[name]
					v := s.Main[lane][out]
					if check == 1 {
						v = s.Check[lane][out]
					}
					if v == nil || v.Sign() < 0 || v.Cmp(q) >= 0 {
						return nil, errors.New("invalid chain residue")
					}
					sum.Add(sum, v)
				}
				decoded[check], err = DecodeScalar(par, local, sum.Mod(sum, q), plan.Scale[lane])
				if err != nil {
					return nil, err
				}
			}
			if decoded[1] != mulMod(decoded[0], alpha, t) {
				return nil, errors.New("chain consistency check failed")
			}
			if out < plan.Outputs {
				residues[out][lane] = mulMod(decoded[0], uint64(par.N()), t)
			}
		}
	}
	result := make([]*big.Int, len(bounds))
	for i, bound := range bounds {
		result[i], err = Reconstruct(p, residues[i], bound)
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

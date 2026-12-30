package cross

// Draft-1 chain piece C. Native, unregistered building blocks only; the
// composition is awaiting outside review. No ciphertext products are used.
import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/multiparty/mpbgv"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// LaneShare holds only an owner's plan-selected slots, in plaintext lanes.
// It must stay in the native worker and is never an aggregate reply.
type LaneShare struct{ main, twin [][]uint64 }

func (LaneShare) Format(s fmt.State, _ rune) { io.WriteString(s, "<chain lane share>") }
func (LaneShare) MarshalJSON() ([]byte, error) {
	return nil, errors.New("chain shares cannot be serialized")
}
func (s *LaneShare) Close() {
	for _, lanes := range [][][]uint64{s.main, s.twin} {
		for _, v := range lanes {
			clear(v)
		}
	}
	s.main = nil
	s.twin = nil
}

// ShareSlotsPlan is fixed before a request. Radius uses the existing linear
// chain budget; Lattigo's Gaussian bound (six sigma) is charged explicitly.
type ShareSlotsPlan struct {
	ID      string
	Names   []string
	Targets []int
	Level   int
	Scale   []uint64
	Radius  []*big.Int
}
type SlotShareRequest struct{ main, twin []*rlwe.Ciphertext }
type SlotShareReply struct{ main, twin []multiparty.KeySwitchShare }
type SlotConversion struct {
	p    Profile
	plan ShareSlotsPlan
	row  *KeyedRow
	used bool
}

// SharingProfile reserves room for the library's six-sigma flooding support
// by selecting with a larger public workload, then checks the actual workload.
// It retains the existing parameter table and 64-bit flooding ratio.
func SharingProfile(bound *big.Int, work ChainWork) (Profile, error) {
	charged := work
	for {
		p, err := ChainProfile(bound, charged)
		if err != nil {
			return Profile{}, err
		}
		actual := work
		p.Chain = &actual
		plan := ShareSlotsPlan{ID: "profile", Targets: []int{0}, Level: p.Params[0].MaxLevel() - work.Hops}
		for i := 0; i <= work.Hops; i++ {
			plan.Names = append(plan.Names, fmt.Sprint(i))
		}
		for _, par := range p.Params {
			radii, e := chainBudget(par, work)
			if e != nil {
				return Profile{}, e
			}
			plan.Radius = append(plan.Radius, radii[work.Hops])
			plan.Scale = append(plan.Scale, 1)
		}
		if validateSlots(p, plan) == nil {
			return p, nil
		}
		if charged.Terms > int(^uint(0)>>1)/2 {
			return Profile{}, errors.New("chain share workload overflow")
		}
		charged.Terms *= 2
		if charged.FinalTerms > 0 {
			charged.FinalTerms *= 2
		}
	}
}

func validateSlots(p Profile, plan ShareSlotsPlan) error {
	if p.Chain == nil || plan.ID == "" || len(plan.Names) == 0 || len(plan.Targets) == 0 || len(plan.Scale) != len(p.Params) || len(plan.Radius) != len(p.Params) {
		return errors.New("invalid chain share plan")
	}
	seen := map[string]bool{}
	for _, name := range plan.Names {
		if name == "" || seen[name] {
			return errors.New("invalid chain share roster")
		}
		seen[name] = true
	}
	targets := map[int]bool{}
	for _, target := range plan.Targets {
		if target < 0 || target >= p.Params[0].N() || targets[target] {
			return errors.New("invalid chain share target")
		}
		targets[target] = true
	}
	for lane, par := range p.Params {
		if plan.Level < 0 || plan.Level > par.MaxLevel() || plan.Scale[lane] == 0 || plan.Scale[lane] >= par.PlaintextModulus() || plan.Radius[lane] == nil {
			return errors.New("invalid chain share level or scale")
		}
		radii, err := chainBudget(par, *p.Chain)
		if err != nil {
			return err
		}
		hop := par.MaxLevel() - plan.Level
		if hop >= len(radii) || plan.Radius[lane].Cmp(radii[hop]) < 0 {
			return errors.New("chain share flood below planned radius")
		}
		// C1 adds one Gaussian per key part. Include a spare radius for the
		// original phase and rounding. This is a correctness range check only.
		need := new(big.Int).Mul(plan.Radius[lane], big.NewInt(int64(2*(6*len(plan.Names)+1))))
		need.Mul(need, new(big.Int).SetUint64(par.PlaintextModulus()))
		if need.Cmp(par.RingQ().ModulusAtLevel[plan.Level]) >= 0 {
			return errors.New("chain share Gaussian flood exceeds ciphertext capacity")
		}
	}
	return nil
}

// NewSlotConversion adds the row-spec zeros before distributing each key part.
// c0 stays with the last owner. Each holder receives only its own c1.
func NewSlotConversion(p Profile, row *KeyedRow, keys map[string]*Evaluator, plan ShareSlotsPlan) (*SlotConversion, map[string]SlotShareRequest, error) {
	if err := chainShape(p, row); err != nil {
		return nil, nil, err
	}
	if err := validateSlots(p, plan); err != nil {
		return nil, nil, err
	}
	if len(plan.Names) != len(row.Names) {
		return nil, nil, errors.New("chain share roster differs")
	}
	for i, name := range row.Names {
		if name != plan.Names[i] {
			return nil, nil, errors.New("chain share key order differs")
		}
	}
	copyRow := &KeyedRow{Names: append([]string(nil), row.Names...)}
	requests := map[string]SlotShareRequest{}
	for _, name := range row.Names {
		requests[name] = SlotShareRequest{}
	}
	for lane, par := range p.Params {
		for check := 0; check < 2; check++ {
			ct := row.Main[lane]
			if check == 1 {
				ct = row.Check[lane]
			}
			if ct.Level() != plan.Level || ct.Scale.Uint64() != plan.Scale[lane] {
				return nil, nil, errors.New("chain share metadata differs")
			}
			ct = ct.CopyNew()
			if err := chainZeros(par, ct, row.Names, keys, lane); err != nil {
				return nil, nil, err
			}
			if check == 0 {
				copyRow.Main = append(copyRow.Main, ct)
			} else {
				copyRow.Check = append(copyRow.Check, ct)
			}
			for i, name := range row.Names {
				pair := bgv.NewCiphertext(par, 1, ct.Level())
				*pair.MetaData = *ct.MetaData
				pair.Value[1] = *ct.Value[i+1].CopyNew()
				r := requests[name]
				if check == 0 {
					r.main = append(r.main, pair)
				} else {
					r.twin = append(r.twin, pair)
				}
				requests[name] = r
			}
		}
	}
	plan.Names = append([]string(nil), plan.Names...)
	plan.Targets = append([]int(nil), plan.Targets...)
	plan.Scale = append([]uint64(nil), plan.Scale...)
	plan.Radius = append([]*big.Int(nil), plan.Radius...)
	for i, r := range plan.Radius {
		plan.Radius[i] = new(big.Int).Set(r)
	}
	return &SlotConversion{p: p, plan: plan, row: copyRow}, requests, nil
}

func slotProtocol(par bgv.Parameters, radius *big.Int) (mpbgv.EncToShareProtocol, error) {
	sigma, _ := new(big.Float).SetInt(radius).Float64()
	// Round up: float conversion must not reduce the requested flood.
	sigma = math.Nextafter(sigma, math.Inf(1))
	return mpbgv.NewEncToShareProtocol(par, ring.DiscreteGaussian{Sigma: sigma, Bound: 6 * sigma})
}
func selectedSlots(par bgv.Parameters, share multiparty.AdditiveShare, scale uint64, targets []int) []uint64 {
	v := make([]uint64, par.N())
	bgv.NewEncoder(par).DecodeRingT(share.Value, rlwe.NewScaleModT(scale, par.PlaintextModulus()), v)
	out := make([]uint64, len(targets))
	for i, j := range targets {
		out[i] = v[j]
	}
	clear(v)
	share.Value.Zero()
	return out
}

// ShareSlots uses Lattigo EncToShare separately on each distinct key part.
func (o *Owner) ShareSlots(plan ShareSlotsPlan, request SlotShareRequest) (LaneShare, SlotShareReply, error) {
	var local LaneShare
	var reply SlotShareReply
	if err := validateSlots(o.profile, plan); err != nil {
		return local, reply, err
	}
	key := "slot-share/" + plan.ID
	found := false
	for _, name := range plan.Names {
		found = found || name == o.name
	}
	if !found || o.used == nil || o.used[key] || len(request.main) != len(o.secret) || len(request.twin) != len(o.secret) {
		return local, reply, errors.New("unexpected chain share request")
	}
	o.used[key] = true
	for lane, par := range o.profile.Params {
		for check := 0; check < 2; check++ {
			ct := request.main[lane]
			if check == 1 {
				ct = request.twin[lane]
			}
			if ct == nil || ct.MetaData == nil || ct.Degree() != 1 || ct.LogN() != par.LogN() || ct.Level() != plan.Level || !ct.IsNTT || !ct.IsBatched || ct.Scale.Uint64() != plan.Scale[lane] {
				local.Close()
				return local, reply, errors.New("chain share request metadata differs")
			}
			protocol, err := slotProtocol(par, plan.Radius[lane])
			if err != nil {
				local.Close()
				return local, reply, err
			}
			secret := mpbgv.NewAdditiveShare(par)
			public := protocol.AllocateShare(plan.Level)
			protocol.GenShare(o.secret[lane], ct, &secret, &public)
			v := selectedSlots(par, secret, plan.Scale[lane], plan.Targets)
			if check == 0 {
				local.main = append(local.main, v)
				reply.main = append(reply.main, public)
			} else {
				local.twin = append(local.twin, v)
				reply.twin = append(reply.twin, public)
			}
		}
	}
	return local, reply, nil
}

// Finish returns only the last owner's share of the named slots.
func (c *SlotConversion) Finish(replies map[string]SlotShareReply) (LaneShare, error) {
	var local LaneShare
	if c.used || len(replies) != len(c.plan.Names) {
		return local, errors.New("unexpected chain share replies")
	}
	c.used = true
	defer func() { c.row = nil }()
	for lane, par := range c.p.Params {
		for check := 0; check < 2; check++ {
			protocol, err := slotProtocol(par, c.plan.Radius[lane])
			if err != nil {
				local.Close()
				return local, err
			}
			aggregate := protocol.AllocateShare(c.plan.Level)
			for _, name := range c.plan.Names {
				r, ok := replies[name]
				if !ok || len(r.main) != len(c.p.Params) || len(r.twin) != len(c.p.Params) {
					local.Close()
					return local, errors.New("incomplete chain share reply")
				}
				parts := r.main
				if check == 1 {
					parts = r.twin
				}
				if parts[lane].Value.N() != par.N() || parts[lane].Level() != c.plan.Level {
					local.Close()
					return local, errors.New("invalid chain share reply")
				}
				if err = protocol.AggregateShares(aggregate, parts[lane], &aggregate); err != nil {
					local.Close()
					return local, err
				}
			}
			ct := c.row.Main[lane]
			if check == 1 {
				ct = c.row.Check[lane]
			}
			secret := mpbgv.NewAdditiveShare(par)
			protocol.GetShare(nil, aggregate, ct, &secret)
			v := selectedSlots(par, secret, c.plan.Scale[lane], c.plan.Targets)
			if check == 0 {
				local.main = append(local.main, v)
			} else {
				local.twin = append(local.twin, v)
			}
		}
	}
	return local, nil
}

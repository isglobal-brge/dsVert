package cross

import (
	"errors"
	"fmt"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"math/big"
)

// ChainPacket carries no decryption share. The newest part is regenerated
// from its public domain-separated seed; previous parts remain separate.
type ChainPacket struct {
	Names       []string
	Level       int
	Scale       []uint64
	Main, Check [][][]byte
	SeedOwner   string
	SeedID      uint64
}

func PackChain(p Profile, row *KeyedRow, seedOwner string, id uint64) (ChainPacket, error) {
	if err := chainShape(p, row); err != nil {
		return ChainPacket{}, err
	}
	if seedOwner != "" && row.Names[len(row.Names)-1] != seedOwner {
		return ChainPacket{}, errors.New("incorrect new chain part")
	}
	out := ChainPacket{Names: append([]string(nil), row.Names...), Level: row.Main[0].Level(), SeedOwner: seedOwner, SeedID: id}
	low, err := levelProfile(p, out.Level)
	if err != nil {
		return ChainPacket{}, err
	}
	for lane, par := range low.Params {
		out.Scale = append(out.Scale, row.Main[lane].Scale.Uint64())
		for check := 0; check < 2; check++ {
			ct := row.Main[lane]
			if check == 1 {
				ct = row.Check[lane]
			}
			count := len(ct.Value)
			if seedOwner != "" {
				count--
			}
			polys := make([][]byte, count)
			for i := range polys {
				polys[i] = pack(par, ct.Value[i])
			}
			if check == 0 {
				out.Main = append(out.Main, polys)
			} else {
				out.Check = append(out.Check, polys)
			}
		}
	}
	return out, nil
}

func UnpackChain(p Profile, context [32]byte, in ChainPacket) (*KeyedRow, error) {
	if len(in.Names) == 0 || len(in.Main) != len(p.Params) || len(in.Check) != len(p.Params) || len(in.Scale) != len(p.Params) {
		return nil, errors.New("invalid chain packet")
	}
	if in.SeedOwner != "" && in.Names[len(in.Names)-1] != in.SeedOwner {
		return nil, errors.New("incorrect seeded chain part")
	}
	low, err := levelProfile(p, in.Level)
	if err != nil {
		return nil, err
	}
	row := &KeyedRow{Names: append([]string(nil), in.Names...)}
	for lane, par := range low.Params {
		if in.Scale[lane] == 0 || in.Scale[lane] >= par.PlaintextModulus() {
			return nil, errors.New("invalid chain scale")
		}
		for check := 0; check < 2; check++ {
			polys := in.Main[lane]
			if check == 1 {
				polys = in.Check[lane]
			}
			count := len(in.Names) + 1
			if in.SeedOwner != "" {
				count--
			}
			if len(polys) != count {
				return nil, errors.New("incomplete chain components")
			}
			ct := rlwe.NewCiphertext(par, len(in.Names), in.Level)
			ct.IsBatched = true
			ct.Scale = par.NewScale(in.Scale[lane])
			for i, data := range polys {
				ct.Value[i], err = unpack(par, data)
				if err != nil {
					return nil, err
				}
			}
			if in.SeedOwner != "" {
				prng, err := crs(context, in.SeedOwner, fmt.Sprintf("forward/%d", check), lane, in.SeedID)
				if err != nil {
					return nil, err
				}
				a := multiparty.NewPublicKeyGenProtocol(p.Params[lane]).SampleCRP(prng)
				par.RingQ().IMForm(a.Value.Q, ct.Value[len(in.Names)])
			}
			if check == 0 {
				row.Main = append(row.Main, ct)
			} else {
				row.Check = append(row.Check, ct)
			}
		}
	}
	if err := chainShape(p, row); err != nil {
		return nil, err
	}
	return row, nil
}

// PlannedChainRelease is derived from the native graph before authenticating
// a share request. No caller-supplied radius or scale is authoritative.
func PlannedChainRelease(p Profile, hop, outputs int, names []string, evaluator ...string) (ChainRelease, error) {
	if p.Chain == nil || hop < 0 || hop > p.Chain.Hops || outputs < 0 || len(names) == 0 || len(names) > hop+1 {
		return ChainRelease{}, errors.New("invalid chain release schedule")
	}
	seen := map[string]bool{}
	for _, name := range names {
		if name == "" || seen[name] {
			return ChainRelease{}, errors.New("invalid chain key order")
		}
		seen[name] = true
	}
	out := ChainRelease{Level: p.Params[0].MaxLevel() - hop, Outputs: outputs, Names: append([]string(nil), names...)}
	if p.Chain.Packing > 0 && outputs > 0 && len(evaluator) > 0 {
		if len(evaluator) != 1 || evaluator[0] == "" || outputs+1 > p.Chain.Packing {
			return ChainRelease{}, errors.New("Missing packed release evaluator")
		}
		for _, name := range names {
			if name != evaluator[0] {
				out.PackedNames = append(out.PackedNames, name)
			}
		}
	}
	for _, par := range p.Params {
		radii, err := chainBudget(par, *p.Chain)
		if err != nil {
			return ChainRelease{}, err
		}
		scale := par.DefaultScale()
		for level := par.MaxLevel(); level > out.Level; level-- {
			scale = scale.Div(par.NewScale(par.Q()[level]))
		}
		out.Scale = append(out.Scale, scale.Uint64())
		out.Radius = append(out.Radius, new(big.Int).Set(radii[hop]))
	}
	return out, nil
}

func ChainBytes(p Profile, level, parts int, seeded bool) (int, error) {
	if len(p.Params) == 0 || level < 0 || level > p.Params[0].MaxLevel() || parts < 1 {
		return 0, errors.New("invalid chain byte layout")
	}
	polys := parts + 1
	if seeded {
		polys--
	}
	size := 0
	for _, par := range p.Params {
		for _, q := range par.Q()[:level+1] {
			size += par.N() * new(big.Int).SetUint64(q-1).BitLen() / 8
		}
	}
	return size * 2 * polys, nil
}

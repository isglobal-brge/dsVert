package mpc

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
)

// These public descriptors are supplied by fixed family builders, never by a
// registered analyst circuit endpoint. Numeric planning is a later milestone.
type Wire struct {
	Name, Op, Bound, Constant string
	Owner                     string
	Inputs                    []string
	Fraction                  uint
	IntegerBits, Drop         uint
	Minimum, ErrorBound       string
	Steps                     uint
	Terms                     uint // zero selects the published coefficient table
	Power                     int
	ChangeBound               string // public bound c>=1 on d_new/d_old and its inverse
}
type Source struct{ Owner, Revision string }
type Resource struct {
	Kind  string
	Count uint64
	Width uint
}
type Plan struct {
	Version, Job, Family, Alignment, Cohort string
	Owners                                  []string
	Sources                                 []Source
	Prime                                   string
	MaskBits, CheckBits, OTBits             uint
	Wires                                   []Wire
	Releases                                []string
	Exits                                   []string
	Resources                               []Resource
	MemoryBytes                             uint64
}

func (p Plan) validate() (*Field, map[string]Wire, error) {
	bad := errors.New("incomplete or inconsistent MPC plan")
	if p.Version == "" || p.Job == "" || p.Family == "" || p.Alignment == "" || p.Cohort == "" ||
		len(p.Owners) < 2 || len(p.Sources) != len(p.Owners) || p.MaskBits < 64 || p.CheckBits < 40 ||
		p.OTBits != 128 || p.MemoryBytes == 0 || len(p.Wires) == 0 {
		return nil, nil, bad
	}
	seen := map[string]bool{}
	for _, owner := range p.Owners {
		if owner == "" || seen[owner] {
			return nil, nil, bad
		}
		seen[owner] = true
	}
	for _, source := range p.Sources {
		if !seen[source.Owner] || source.Revision == "" {
			return nil, nil, bad
		}
		delete(seen, source.Owner)
	}
	f, err := NewField(p.Prime)
	if err != nil {
		return nil, nil, err
	}
	wires := map[string]Wire{}
	for _, w := range p.Wires {
		if w.Name == "" || wires[w.Name].Name != "" {
			return nil, nil, bad
		}
		bound, ok := new(big.Int).SetString(w.Bound, 10)
		if !ok || bound.String() != w.Bound || !f.Fits(bound, p.MaskBits) {
			return nil, nil, errors.New("MPC wire exceeds field capacity")
		}
		// Fraction is part of the public field-capacity budget, not an arbitrary
		// application precision ceiling. Higher precision needs a larger field.
		if w.Fraction > uint(f.prime.BitLen()) {
			return nil, nil, bad
		}
		for _, in := range w.Inputs {
			if wires[in].Name == "" {
				return nil, nil, bad
			}
		}
		switch w.Op {
		case "input":
			if len(w.Inputs) != 0 {
				return nil, nil, bad
			}
		case "add", "mul", "newton":
			if len(w.Inputs) != 2 {
				return nil, nil, bad
			}
		case "goldschmidt", "exp", "exp2", "log", "log2":
			if len(w.Inputs) != 1 || w.Steps == 0 {
				return nil, nil, bad
			}
		case "truncpr", "ltz", "eqz":
			if len(w.Inputs) != 1 || w.IntegerBits < 2 || w.IntegerBits > uint(f.prime.BitLen()) {
				return nil, nil, bad
			}
		case "scale", "affine":
			if len(w.Inputs) != 1 {
				return nil, nil, bad
			}
			c, ok := new(big.Int).SetString(w.Constant, 10)
			if !ok || c.String() != w.Constant {
				return nil, nil, bad
			}
		default:
			return nil, nil, errors.New("MPC operation is not implemented")
		}
		if w.ChangeBound != "" {
			c, ok := new(big.Rat).SetString(w.ChangeBound)
			if w.Op != "newton" || !ok || c.Cmp(big.NewRat(1, 1)) < 0 {
				return nil, nil, errors.New("invalid Newton change band")
			}
		}
		wires[w.Name] = w
	}
	for _, name := range p.Releases {
		if wires[name].Name == "" || seen[name] {
			return nil, nil, bad
		}
		seen[name] = true
	}
	for _, name := range p.Exits {
		if wires[name].Name == "" || seen["exit/"+name] {
			return nil, nil, bad
		}
		bound, _ := new(big.Int).SetString(wires[name].Bound, 10)
		if _, err := exitWidth(f, bound, len(p.Owners), p.MaskBits); err != nil {
			return nil, nil, err
		}
		seen["exit/"+name] = true
	}
	return f, wires, nil
}
func (p Plan) Digest() ([32]byte, error) {
	if _, _, err := p.validate(); err != nil {
		return [32]byte{}, err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

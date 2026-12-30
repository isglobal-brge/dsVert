package mpc

// Draft-1 chain piece B. Native, unregistered; no field residue is treated as
// an integer-chain share. Inputs and the masked opening use the existing SPDZ
// echo/MAC barrier. The composition awaits the outside review.
import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/bits"
	"slices"
)

type IntegerShare struct {
	session *Session
	name    string
}

func (IntegerShare) Format(s fmt.State, _ rune) { io.WriteString(s, "<integer chain share>") }
func (IntegerShare) MarshalJSON() ([]byte, error) {
	return nil, errors.New("integer chain shares cannot be serialized")
}

// Factor returns an owner-local copy, for native chain arithmetic only.
func (x IntegerShare) Factor() (*big.Int, error) {
	if x.session == nil || x.session.closed {
		return nil, ErrSchedule
	}
	v := x.session.integers[x.name]
	if v == nil {
		return nil, ErrSchedule
	}
	return new(big.Int).Set(v), nil
}

func exitWidth(f *Field, bound *big.Int, owners int, maskBits uint) (uint, error) {
	if bound == nil || bound.Sign() < 0 || owners < 2 || maskBits < 64 {
		return 0, errors.New("invalid integer exit range")
	}
	k := uint(max(1, bound.BitLen()))
	if k+maskBits+uint(bits.Len(uint(owners-1)))+2 > uint(f.prime.BitLen()-1) {
		return 0, errors.New("integer exit exceeds masked-opening range")
	}
	return k, nil
}

// ExitIntegers runs once per named wire; the returned handles can be reused.
// It completes the current batch, including checks, before exposing a factor.
func (s *Session) ExitIntegers(names []string) ([]IntegerShare, error) {
	if err := s.active(); err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, ErrSchedule
	}
	widths := make([]uint, len(names))
	values := make([]value, len(names))
	seen := map[string]bool{}
	for i, name := range names {
		w, ok := s.wires[name]
		v, exists := s.values[name]
		if !ok || !exists || !slices.Contains(s.plan.Exits, name) || seen[name] || s.online.used["exit/"+name] {
			return nil, errors.New("integer exit outside plan or already consumed")
		}
		seen[name] = true
		b, _ := new(big.Int).SetString(w.Bound, 10)
		var err error
		widths[i], err = exitWidth(s.field, b, len(s.plan.Owners), s.plan.MaskBits)
		if err != nil {
			return nil, err
		}
		values[i] = v
	}
	masks := make([]*big.Int, len(names))
	defer func() {
		for _, r := range masks {
			wipe(r)
		}
	}()
	masked := make([]value, len(names))
	defer func() {
		for _, v := range masked {
			wipe(v.x)
			wipe(v.mac)
		}
	}()
	for i, name := range names {
		s.online.used["exit/"+name] = true
		limit := pow2(widths[i] + s.plan.MaskBits)
		var err error
		masks[i], err = rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, s.fail(err)
		}
		masked[i] = s.plus(values[i], s.public(pow2(widths[i])))
		bound := new(big.Int).Sub(limit, big.NewInt(1))
		for _, owner := range s.plan.Owners {
			var local *big.Int
			if owner == s.owner {
				local = masks[i]
			}
			v, e := s.inputValue(owner, "exit-mask/"+name+"/"+owner, local, bound, new(big.Int))
			if e != nil {
				return nil, e
			}
			next := s.plus(masked[i], v)
			wipe(masked[i].x)
			wipe(masked[i].mac)
			wipe(v.x)
			wipe(v.mac)
			masked[i] = next
		}
	}
	opened, err := s.open("integer-exit", masked)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, v := range opened {
			wipe(v)
		}
	}()
	if err = s.Check(s.online.batch); err != nil {
		return nil, err
	}
	if err = s.online.journal.Complete(s.online.batch); err != nil {
		return nil, s.fail(err)
	}
	if s.integers == nil {
		s.integers = map[string]*big.Int{}
	}
	out := make([]IntegerShare, len(names))
	for i, name := range names {
		x := new(big.Int).Neg(masks[i])
		if s.owner == s.plan.Owners[0] {
			x.Add(x, opened[i]).Sub(x, pow2(widths[i]))
		}
		s.integers[name] = x
		out[i] = IntegerShare{s, name}
	}
	for _, a := range s.online.openings {
		wipe(a.x)
		wipe(a.mac)
	}
	s.online.openings = nil
	s.online.batch = ""
	s.online.checked = false
	return out, nil
}

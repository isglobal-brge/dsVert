package mpc

import (
	"errors"
	"fmt"
	"math/big"
)

// BitBackend supplies authenticated arithmetic bits. This is deliberately not
// the binary-sharing backend or the edaBit protocol of Escudero et al. (2020).
type BitBackend interface {
	RandomBits(id string, width uint) ([]LocalMaterial, error)
}

// beaver is the same multiplication used by MulMany, for fixed internal
// protocol circuits whose triple identifiers are derived from a planned wire.
func (s *Session) beaver(label string, a, b []value, material [][3]LocalMaterial) ([]value, error) {
	if len(a) == 0 || len(a) != len(b) || len(a) != len(material) {
		return nil, errors.New("internal product shape differs")
	}
	t := make([][3]value, len(a))
	defer func() {
		for _, row := range material {
			for _, v := range row {
				v.clear()
			}
		}
	}()
	diff := make([]value, 0, 2*len(a))
	for i, row := range material {
		for j, v := range row {
			var err error
			t[i][j], err = s.local(v)
			if err != nil {
				return nil, s.fail(err)
			}
		}
		diff = append(diff, s.minus(a[i], t[i][0]), s.minus(b[i], t[i][1]))
	}
	opened, err := s.open(label, diff)
	if err != nil {
		return nil, err
	}
	out := make([]value, len(a))
	for i := range out {
		d, e := opened[2*i], opened[2*i+1]
		out[i] = s.plus(s.plus(t[i][2], s.times(t[i][1], d)),
			s.plus(s.times(t[i][0], e), s.public(s.field.mul(d, e))))
	}
	return out, nil
}

func (s *Session) products(label string, a, b []value) ([]value, error) {
	if len(a) == 0 || len(a) != len(b) {
		return nil, errors.New("internal product shape differs")
	}
	ids := make([]string, len(a))
	for i := range ids {
		ids[i] = fmt.Sprintf("numeric/%s/%d", label, i)
		if s.online.used[ids[i]] {
			return nil, s.fail(ErrPreprocessing)
		}
	}
	// Independent products at one circuit level also share a preprocessing
	// batch. MASCOT still generates and sacrifices every triple, in bounded
	// tiles. A dealer without this optional interface is already preloaded.
	if batch, ok := s.online.backend.(interface{ PreprocessTriples([]string) error }); ok && len(ids) > 1 {
		if err := batch.PreprocessTriples(ids); err != nil {
			return nil, s.fail(err)
		}
	}
	t := make([][3]LocalMaterial, len(a))
	defer func() {
		for _, row := range t {
			for _, v := range row {
				v.clear()
			}
		}
	}()
	for i := range t {
		id := ids[i]
		s.online.used[id] = true
		var err error
		t[i], err = s.online.backend.Triple(id)
		if err != nil {
			return nil, s.fail(err)
		}
	}
	return s.beaver(label, a, b, t)
}

// RandomBits implements Catrina–de Hoogh (SCN 2010), Protocol 2.1 PRandBit,
// using MASCOT-authenticated random field values and sacrificed Beaver triples.
// All square openings pass the provisional echo/MAC barrier before use.
// A zero square is a terminal session incident, never an automatic retry.
func (m *mascot) RandomBits(id string, width uint) ([]LocalMaterial, error) {
	if m.s == nil || m.s.closed || width == 0 || width > uint(m.s.field.prime.BitLen()) || m.used["bits/"+id] {
		return nil, ErrPreprocessing
	}
	m.used["bits/"+id] = true
	if !m.bitBatch {
		return m.randomBits(id, width)
	}
	if len(m.bitPool) < int(width) {
		// PRandBit is vectorized over independent random field elements. The
		// same squares, sacrificed products and final MAC checks run for every
		// generated bit. Only unused checked outputs are kept in this session.
		per := uint64(m.s.field.prime.BitLen()) * uint64(512+64*len(m.s.plan.Owners))
		count := max(int(width)-len(m.bitPool), int(m.s.plan.MemoryBytes/(per*4)))
		m.bitSerial++
		v, err := m.randomBits(fmt.Sprintf("pool/%d", m.bitSerial), uint(count))
		if err != nil {
			return nil, err
		}
		m.bitPool = append(m.bitPool, v...)
	}
	out := append([]LocalMaterial{}, m.bitPool[:width]...)
	clear(m.bitPool[:width])
	m.bitPool = m.bitPool[width:]
	return out, nil
}

func (m *mascot) randomBits(id string, width uint) ([]LocalMaterial, error) {
	ids := make([]string, width)
	for i := range ids {
		ids[i] = fmt.Sprintf("bit-square/%s/%d", id, i)
	}
	if err := m.PreprocessTriples(ids); err != nil {
		return nil, err
	}
	if err := m.begin("bits/"+id, int(width)); err != nil {
		return nil, err
	}
	s, f := m.s, m.s.field
	r := make([]value, width)
	for i := range r {
		r[i] = s.public(new(big.Int))
	}
	for _, owner := range s.plan.Owners {
		var local []*big.Int
		if owner == s.owner {
			local = make([]*big.Int, width)
			for i := range local {
				var err error
				local[i], err = f.random()
				if err != nil {
					return nil, s.fail(err)
				}
			}
		}
		part, err := m.authenticateTiles(owner, local, int(width))
		for _, x := range local {
			wipe(x)
		}
		if err != nil {
			return nil, s.fail(err)
		}
		for i := range r {
			r[i] = s.plus(r[i], part[i])
		}
	}
	t := make([][3]LocalMaterial, width)
	for i := range t {
		var err error
		t[i], err = m.Triple(ids[i])
		if err != nil {
			return nil, s.fail(err)
		}
	}
	squares, err := s.beaver("bit-squares", r, r, t)
	if err != nil {
		return nil, err
	}
	u, err := s.open("bit-square-values", squares)
	if err != nil {
		return nil, err
	}
	if err = m.end(); err != nil {
		return nil, err
	}
	out := make([]LocalMaterial, width)
	inv2 := new(big.Int).ModInverse(big.NewInt(2), f.prime)
	for i := range out {
		root := new(big.Int).ModSqrt(u[i], f.prime)
		if root == nil || root.Sign() == 0 {
			return nil, s.fail(errors.New("random-bit square cannot be used"))
		}
		v := s.times(s.plus(s.times(r[i], new(big.Int).ModInverse(root, f.prime)), s.public(big.NewInt(1))), inv2)
		out[i] = LocalMaterial{v.x, v.mac}
	}
	return out, nil
}

package mpc

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/cloudflare/circl/simd/keccakf1600"
	"github.com/markkurossi/mpc/ot"
	"golang.org/x/crypto/sha3"
)

// MASCOT follows Keller, Orsini and Scholl (CCS 2016), Protocols 1–5:
// https://eprint.iacr.org/2016/505 . The vector combining parameter is four
// (Protocol 4). This implementation has no registered or real-data endpoint.
// Relay checks and output ordering are provisional, for the outside reviewer.
type mascot struct {
	extension   io.Closer
	bitBatch    bool
	bitPool     []LocalMaterial
	bitSerial   uint64
	prfValues   [4]big.Int
	prfFour     *keccakf1600.StateX4
	prfHash     sha3.ShakeHash
	prfBuffer   []byte
	eda         bool
	edaPool     map[uint][]edaBit
	edaBytes    uint64
	edaSerial   uint64
	daPool      []daBit
	binary      *tiny
	s           *Session
	transport   PeerTransport
	journal     Journal
	bases       map[string]*mascotBase
	recvCounter map[string]uint64
	used        map[string]bool
	triples     map[string][3]LocalMaterial
	queued      uint64
}

func NewMASCOT(transport PeerTransport, journal Journal) *mascot {
	return &mascot{transport: transport, journal: journal, recvCounter: map[string]uint64{}, used: map[string]bool{}, triples: map[string][3]LocalMaterial{}}
}
func (m *mascot) Init(plan Plan, owner string, alpha *big.Int) error {
	if m.s != nil || m.transport == nil || m.journal == nil {
		return errors.New("MASCOT requires a fresh owner session")
	}
	s, err := NewSession(plan, owner)
	if err != nil {
		return err
	}
	wipe(s.alpha)
	s.alpha = new(big.Int).Set(alpha)
	digest, _ := plan.Digest()
	s.online = &online{transport: m.transport, journal: m.journal, digest: digest, used: map[string]bool{}}
	m.s = s
	return nil
}
func (m *mascot) clearPRF() {
	for i := range m.prfValues {
		wipe(&m.prfValues[i])
	}
	if m.prfFour != nil {
		clear(m.prfFour.Initialize(false))
		m.prfFour = nil
	}
	if m.prfHash != nil {
		m.prfHash.Reset()
		m.prfHash = nil
	}
	clear(m.prfBuffer)
	m.prfBuffer = nil
}
func (m *mascot) Close() {
	for _, v := range m.bitPool {
		v.clear()
	}
	m.bitPool = nil
	if m.extension != nil {
		m.extension.Close()
		m.extension = nil
	}
	m.clearPRF()
	for width, v := range m.edaPool {
		clearEdaBits(v)
		delete(m.edaPool, width)
	}
	m.edaBytes = 0
	clearDaBits(m.daPool)
	m.daPool = nil
	if m.binary != nil {
		m.binary.clear()
		m.binary = nil
	}
	if m.s != nil {
		m.s.Close()
	}
	for _, b := range m.bases {
		clear(b.wires)
		clear(b.labels)
		b.delta = struct{ D0, D1 uint64 }{}
		clear(b.copeSend)
		clear(b.copeRecv)
	}
	for id, t := range m.triples {
		for _, v := range t {
			v.clear()
		}
		delete(m.triples, id)
	}
	m.bases = nil
	m.queued = 0
}
func (m *mascot) begin(id string, n int) error {
	if m.s == nil || m.s.closed || n < 1 || m.used["generate/"+id] {
		return ErrPreprocessing
	}
	// Conservative live vectors, OT matrices, JSON copies and all-owner relay
	// buffers; batches must be reduced before generation if this does not fit.
	per := uint64(m.s.field.prime.BitLen()) * uint64(512+64*len(m.s.plan.Owners))
	if uint64(n) > m.s.plan.MemoryBytes/per || m.queued > m.s.plan.MemoryBytes-uint64(n)*per {
		return errors.New("MASCOT batch exceeds its memory budget")
	}
	m.used["generate/"+id] = true
	if err := m.s.Begin("prep/" + id); err != nil {
		return err
	}
	if err := m.setup(); err != nil {
		return m.s.fail(err)
	}
	return nil
}
func (m *mascot) clearOpenings() {
	for _, v := range m.s.online.openings {
		wipe(v.x)
		wipe(v.mac)
	}
	m.s.online.openings = nil
	m.s.online.checked = false
}
func (m *mascot) check() error {
	if m.binary != nil {
		if err := m.binary.check(); err != nil {
			return err
		}
	}
	if err := m.s.Check(m.s.online.batch); err != nil {
		return err
	}
	m.clearOpenings()
	return nil
}
func (m *mascot) end() error {
	if err := m.check(); err != nil {
		return err
	}
	if err := m.journal.Complete(m.s.online.batch); err != nil {
		return m.s.fail(err)
	}
	m.s.online.batch = ""
	return nil
}
func (m *mascot) randoms(label string, n int) ([]*big.Int, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	defer clear(seed)
	seeds, err := m.s.commitOpen(label, seed)
	if err != nil {
		return nil, err
	}
	joint := make([]byte, 32)
	defer clear(joint)
	for _, owner := range m.s.plan.Owners {
		v := seeds[owner]
		if len(v) != 32 {
			return nil, errors.New("MASCOT seed shape differs")
		}
		for i, b := range v {
			joint[i] ^= b
		}
	}
	h := sha3.NewShake256()
	h.Write([]byte("dsVert MASCOT public randomness v1"))
	h.Write(m.s.online.digest[:])
	h.Write([]byte(m.s.online.batch))
	h.Write([]byte(label))
	h.Write(joint)
	out := make([]*big.Int, n)
	for i := range out {
		out[i], err = rand.Int(h, m.s.field.prime)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// authenticate is Protocol 3 Input, including its extra random input and MAC
// consistency check. It reshapes the source's clear values into additive shares.
func (m *mascot) authenticate(source string, inputs []*big.Int, n int) ([]value, error) {
	s := m.s
	f := s.field
	out := map[string][]byte{}
	var clear []*big.Int
	if s.owner == source {
		if len(inputs) != n {
			return nil, errors.New("MASCOT input shape differs")
		}
		extra, err := f.random()
		if err != nil {
			return nil, err
		}
		clear = append([]*big.Int{extra}, inputs...)
		rest := make([]*big.Int, n+1)
		for i, v := range clear {
			rest[i] = new(big.Int).Set(v)
		}
		for _, peer := range s.plan.Owners {
			if peer != source {
				part := make([]*big.Int, n+1)
				for i := range part {
					var err error
					part[i], err = f.random()
					if err != nil {
						return nil, err
					}
					rest[i] = f.sub(rest[i], part[i])
				}
				out[peer] = m.encode(part)
			}
		}
		out[source] = m.encode(rest)
	}
	messages, err := m.peers("authenticate-shares", out)
	if err != nil {
		return nil, err
	}
	var own []byte
	if s.owner == source {
		own = out[source]
	} else {
		own = messages[source]
	}
	shares, err := m.decode(own, n+1)
	if err != nil {
		return nil, err
	}
	macs, err := m.cope(source, clear, n+1)
	if err != nil {
		return nil, err
	}
	r, err := m.randoms("authenticate-coefficients", n+1)
	if err != nil {
		return nil, err
	}
	y := new(big.Int)
	localMAC := new(big.Int)
	for i := range r {
		localMAC = f.add(localMAC, f.mul(r[i], macs[i]))
		if s.owner == source {
			y = f.add(y, f.mul(r[i], clear[i]))
		}
	}
	var payload []byte
	if s.owner == source {
		payload = m.encode([]*big.Int{y})
	}
	opened, err := s.exchange("authenticate-combination", payload)
	if err != nil {
		return nil, err
	}
	public, err := m.decode(opened[source], 1)
	if err != nil {
		return nil, err
	}
	s.online.openings = append(s.online.openings, opening{public[0], localMAC})
	if err = m.check(); err != nil {
		return nil, err
	}
	result := make([]value, n)
	for i := range result {
		result[i] = value{shares[i+1], macs[i+1]}
	}
	wipe(shares[0])
	wipe(macs[0])
	if len(clear) > 0 {
		wipe(clear[0])
	}
	return result, nil
}
func (m *mascot) Mask(id, owner string) (LocalMaterial, *big.Int, error) {
	if m.used["take/"+id] {
		return LocalMaterial{}, nil, ErrPreprocessing
	}
	if err := m.begin(id, 1); err != nil {
		return LocalMaterial{}, nil, err
	}
	m.used["take/"+id] = true
	var r *big.Int
	var x []*big.Int
	var err error
	if m.s.owner == owner {
		r, err = m.s.field.random()
		if err != nil {
			return LocalMaterial{}, nil, m.s.fail(err)
		}
		x = []*big.Int{r}
	}
	values, err := m.authenticate(owner, x, 1)
	if err == nil {
		err = m.end()
	}
	if err != nil {
		wipe(r)
		return LocalMaterial{}, nil, m.s.fail(err)
	}
	return LocalMaterial{values[0].x, values[0].mac}, r, nil
}
func (m *mascot) Triple(id string) ([3]LocalMaterial, error) {
	if m.used["take/"+id] {
		return [3]LocalMaterial{}, ErrPreprocessing
	}
	if _, ok := m.triples[id]; !ok {
		if err := m.PreprocessTriples([]string{id}); err != nil {
			return [3]LocalMaterial{}, err
		}
	}
	result := m.triples[id]
	delete(m.triples, id)
	m.used["take/"+id] = true
	m.queued -= m.tripleBytes()
	return result, nil
}
func (m *mascot) tripleBytes() uint64 { return uint64(6*m.s.field.width + 256) }

// Working reservation includes the field/OT vectors and room for overlapping
// relay encodings and allocator copies. This bounds the generator's tile, not
// whole-process RSS: the client/transport must also enforce its memory budget.
// The larger reservation follows the process-tree batch measurement; it is an
// engineering allowance, not a proof of a Go/R runtime memory upper bound.
func (m *mascot) tripleWorkingBytes() uint64 {
	return uint64(m.s.field.prime.BitLen()) * uint64(512+64*len(m.s.plan.Owners)) * 16
}

// PreprocessTriples batches the published protocol; returned material is kept
// only in this owner session and each named item can subsequently be taken once.
func (m *mascot) PreprocessTriples(ids []string) error {
	if m.s == nil || m.s.closed || len(ids) == 0 {
		return ErrPreprocessing
	}
	seen := map[string]bool{}
	for _, id := range ids {
		_, queued := m.triples[id]
		if id == "" || seen[id] || queued || m.used["take/"+id] {
			return ErrPreprocessing
		}
		seen[id] = true
	}
	budget, working := m.s.plan.MemoryBytes, m.tripleWorkingBytes()
	// Reserve the whole requested queue and at least one working item before
	// generating anything. Callers drain and request another window if needed.
	if working > budget || m.queued > budget-working || uint64(len(ids)) > (budget-working-m.queued)/m.tripleBytes() {
		return errors.New("MASCOT queue exceeds its memory budget")
	}
	for first := 0; first < len(ids); {
		count := int((budget - m.queued) / working)
		if count > len(ids)-first {
			count = len(ids) - first
		}
		if err := m.begin("triples/"+ids[first], count); err != nil {
			return err
		}
		result, err := m.generateTriples(count)
		if err == nil {
			err = m.end()
		}
		if err != nil {
			return m.s.fail(err)
		}
		for i, id := range ids[first : first+count] {
			m.triples[id] = result[i]
			m.queued += m.tripleBytes()
		}
		first += count
	}
	return nil
}
func (m *mascot) generateTriples(n int) ([][3]LocalMaterial, error) {
	s := m.s
	f := s.field
	k := f.prime.BitLen()
	const tau = 4
	a, c := make([]*big.Int, n*tau), make([]*big.Int, n*tau)
	b := make([]*big.Int, n)
	for i := range b {
		var err error
		b[i], err = f.random()
		if err != nil {
			return nil, err
		}
	}
	choices := make([]bool, n*tau*k)
	defer clear(choices)
	for i := range a {
		var err error
		a[i], err = f.random()
		if err != nil {
			return nil, err
		}
		c[i] = f.mul(a[i], b[i/tau])
		for bit := 0; bit < k; bit++ {
			choices[i*k+bit] = a[i].Bit(bit) == 1
		}
	}
	send, recv, err := m.rot("multiply", choices)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, v := range send {
			clear(v)
		}
		for _, v := range recv {
			clear(v)
		}
	}()
	out := map[string][]byte{}
	for peer, seeds := range send {
		corrections := make([]byte, len(seeds)*f.width)
		weighted := new(big.Int)
		for first := 0; first < len(seeds); first += 2 {
			labels := [4]ot.Label{seeds[first][0], seeds[first][1]}
			if first+1 < len(seeds) {
				labels[2], labels[3] = seeds[first+1][0], seeds[first+1][1]
			}
			q := m.prf4(labels, 0)
			for j := 0; j < 2 && first+j < len(seeds); j++ {
				i := first + j
				q0, q1 := q[2*j], q[2*j+1]
				m.encodeInto(f.reduce(q1.Sub(q0, q1).Add(q1, b[(i/k)/tau])), corrections[i*f.width:(i+1)*f.width])
				weighted.Add(weighted, q0.Lsh(q0, uint(i%k)))
				if i%k == k-1 {
					c[i/k] = f.reduce(c[i/k].Sub(c[i/k], weighted.Mod(weighted, f.prime)))
					weighted.SetInt64(0)
				}
			}
		}
		out[peer] = corrections
	}
	incoming, err := m.peers("multiply-correlations", out)
	if err != nil {
		return nil, err
	}
	for peer, seeds := range recv {
		corrections := incoming[peer]
		if e := m.validateVector(corrections, len(choices)); e != nil {
			return nil, e
		}
		var correction big.Int
		weighted := new(big.Int)
		for first := 0; first < len(seeds); first += 4 {
			var labels [4]ot.Label
			copy(labels[:], seeds[first:min(first+4, len(seeds))])
			q := m.prf4(labels, 0)
			for j := 0; j < 4 && first+j < len(seeds); j++ {
				i := first + j
				t := q[j]
				if choices[i] {
					correction.SetBytes(corrections[i*f.width : (i+1)*f.width])
					t = f.reduce(t.Add(t, &correction))
				}
				weighted.Add(weighted, t.Lsh(t, uint(i%k)))
				if i%k == k-1 {
					c[i/k] = f.reduce(c[i/k].Add(c[i/k], weighted.Mod(weighted, f.prime)))
					weighted.SetInt64(0)
				}
			}
		}
	}
	r, err := m.randoms("combine", 2*n*tau)
	if err != nil {
		return nil, err
	}
	local := make([]*big.Int, 5*n)
	for h := 0; h < n; h++ {
		for j := 0; j < 5; j++ {
			local[5*h+j] = new(big.Int)
		}
		local[5*h+1] = b[h]
		for j := 0; j < tau; j++ {
			i := h*tau + j
			local[5*h] = f.add(local[5*h], f.mul(a[i], r[2*i]))
			local[5*h+2] = f.add(local[5*h+2], f.mul(c[i], r[2*i]))
			local[5*h+3] = f.add(local[5*h+3], f.mul(a[i], r[2*i+1]))
			local[5*h+4] = f.add(local[5*h+4], f.mul(c[i], r[2*i+1]))
		}
	}
	auth := make([]value, 5*n)
	for i := range auth {
		auth[i] = value{new(big.Int), new(big.Int)}
	}
	for _, owner := range s.plan.Owners {
		var x []*big.Int
		if owner == s.owner {
			x = local
		}
		part, e := m.authenticate(owner, x, len(local))
		if e != nil {
			return nil, e
		}
		for i := range part {
			auth[i] = s.plus(auth[i], part[i])
		}
	}
	if err := m.sacrifice(auth); err != nil {
		return nil, err
	}
	result := make([][3]LocalMaterial, n)
	for h := range result {
		for j := 0; j < 3; j++ {
			v := auth[5*h+j]
			result[h][j] = LocalMaterial{v.x, v.mac}
		}
	}
	return result, nil
}

func (m *mascot) sacrifice(auth []value) error {
	s := m.s
	n := len(auth) / 5
	if n < 1 || len(auth) != 5*n {
		return errors.New("invalid sacrifice shape")
	}
	challenge, err := m.randoms("sacrifice", n)
	if err != nil {
		return err
	}
	rho := make([]value, n)
	for h := range rho {
		rho[h] = s.minus(s.times(auth[5*h], challenge[h]), auth[5*h+3])
	}
	opened, err := s.open("sacrifice-rho", rho)
	if err != nil {
		return err
	}
	for h := range rho {
		sigma := s.minus(s.minus(s.times(auth[5*h+2], challenge[h]), auth[5*h+4]), s.times(auth[5*h+1], opened[h]))
		// Protocol 4 step 5 checks rho and sigma against the prescribed zero.
		s.online.openings = append(s.online.openings, opening{new(big.Int), sigma.mac})
	}
	return nil
}
func (m *mascot) String() string { return "<MASCOT owner preprocessing>" }
func (m *mascot) MarshalJSON() ([]byte, error) {
	return nil, fmt.Errorf("preprocessing cannot be serialized")
}

func (m *mascot) GoString() string           { return m.String() }
func (m *mascot) Format(s fmt.State, _ rune) { io.WriteString(s, m.String()) }

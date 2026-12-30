package mpc

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"

	"golang.org/x/crypto/sha3"
)

// Transport is implemented by the owner worker, using federation.seal/open.
// Exchange returns one message from every owner, including the caller. It must
// never put plaintext on the analyst relay. A failed exchange is never retried.
type Transport interface {
	Exchange(step string, own []byte) (map[string][]byte, error)
}

// PeerTransport sends different owner-local payloads on the same relay round.
// Preprocessing uses it for additive shares and ordered-pair OT messages.
type PeerTransport interface {
	Transport
	ExchangePeers(step string, own map[string][]byte) (map[string][]byte, error)
}

// Journal persists before the first opening; an interrupted batch remains locked.
// Complete is called only after every owner has acknowledged its own MAC check.
type Journal interface {
	Pending(batch string) error
	Complete(batch string) error
	Incident(reason string) error
}

// LocalMaterial is an owner-local preprocessing value, never a relay payload.
// Only the preprocessing implementation and the test dealer construct it.
type LocalMaterial struct{ X, MAC *big.Int }

func (LocalMaterial) String() string             { return "<local MPC material>" }
func (LocalMaterial) GoString() string           { return "<local MPC material>" }
func (LocalMaterial) Format(s fmt.State, _ rune) { io.WriteString(s, "<local MPC material>") }
func (LocalMaterial) MarshalJSON() ([]byte, error) {
	return nil, errors.New("preprocessing cannot be serialized")
}
func (v LocalMaterial) clear() { wipe(v.X); wipe(v.MAC) }

// Backend owns one-use, session-local masks/triples. Init receives only this
// owner's fresh key share. No production worker command selects a backend yet.
type Backend interface {
	Init(plan Plan, owner string, alpha *big.Int) error
	Mask(id, owner string) (LocalMaterial, *big.Int, error)
	Triple(id string) ([3]LocalMaterial, error)
	Close()
}
type opening struct{ x, mac *big.Int }
type online struct {
	transport Transport
	journal   Journal
	backend   Backend
	digest    [32]byte
	batch     string
	sequence  uint64
	checked   bool
	used      map[string]bool
	openings  []opening
}

func (o *online) clear() {
	for _, a := range o.openings {
		wipe(a.x)
		wipe(a.mac)
	}
	o.openings = nil
	if o.backend != nil {
		o.backend.Close()
	}
}
func NewOnline(plan Plan, owner string, transport Transport, journal Journal, backend Backend) (*Session, error) {
	if transport == nil || journal == nil || backend == nil {
		return nil, ErrPreprocessing
	}
	s, err := NewSession(plan, owner)
	if err != nil {
		return nil, err
	}
	digest, _ := plan.Digest()
	s.online = &online{transport: transport, journal: journal, backend: backend, digest: digest, used: map[string]bool{}}
	local := new(big.Int).Set(s.alpha)
	err = backend.Init(s.plan, owner, local)
	wipe(local)
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}
func (s *Session) fail(err error) error {
	if s.online != nil {
		record := s.online.journal.Incident("MPC batch failed; administrator clearance required")
		s.Close()
		return errors.Join(err, record)
	}
	s.Close()
	return err
}

// Abort is terminal. A failed participant causes every owner worker to abort;
// a lost relay leaves each owner's durable pending record in place.
func (s *Session) Abort() error { return s.fail(errors.New("MPC session ended without release")) }
func (s *Session) Begin(batch string) error {
	if s.closed || s.online == nil || batch == "" {
		return ErrSchedule
	}
	o := s.online
	if o.batch != "" || o.used["batch/"+batch] {
		return ErrSchedule
	}
	if err := o.journal.Pending(batch); err != nil {
		return s.fail(err)
	}
	o.batch = batch
	o.checked = false
	o.used["batch/"+batch] = true
	return nil
}
func (s *Session) exchange(phase string, payload []byte) (map[string][]byte, error) {
	if s.closed || s.online == nil || s.online.batch == "" {
		return nil, ErrSchedule
	}
	o := s.online
	o.sequence++
	tag := fmt.Sprintf("mpc/%x/%s/%d/%s", o.digest, o.batch, o.sequence, phase)
	messages, err := o.transport.Exchange(tag, payload)
	if err != nil {
		return nil, s.fail(err)
	}
	if len(messages) != len(s.plan.Owners) {
		return nil, s.fail(errors.New("incomplete MPC owner round"))
	}
	for _, owner := range s.plan.Owners {
		if _, ok := messages[owner]; !ok {
			return nil, s.fail(errors.New("missing MPC owner"))
		}
	}
	if !bytes.Equal(messages[s.owner], payload) {
		return nil, s.fail(errors.New("local MPC round differs"))
	}
	return messages, nil
}
func (s *Session) active() error {
	if s.closed || s.online == nil || s.online.batch == "" || s.online.checked {
		return ErrSchedule
	}
	return nil
}
func (s *Session) local(v LocalMaterial) (value, error) {
	if _, err := s.field.Encode(v.X); err != nil {
		return value{}, err
	}
	if _, err := s.field.Encode(v.MAC); err != nil {
		return value{}, err
	}
	return value{new(big.Int).Set(v.X), new(big.Int).Set(v.MAC)}, nil
}
func (s *Session) public(x *big.Int) value {
	a := new(big.Int)
	if s.owner == s.plan.Owners[0] {
		a = s.field.normalize(x)
	}
	return value{a, s.field.mul(s.alpha, x)}
}
func (s *Session) plus(a, b value) value {
	return value{s.field.add(a.x, b.x), s.field.add(a.mac, b.mac)}
}
func (s *Session) minus(a, b value) value {
	return value{s.field.sub(a.x, b.x), s.field.sub(a.mac, b.mac)}
}
func (s *Session) times(a value, b *big.Int) value {
	return value{s.field.mul(a.x, b), s.field.mul(a.mac, b)}
}
func (s *Session) open(phase string, values []value) ([]*big.Int, error) {
	if err := s.active(); err != nil {
		return nil, err
	}
	// Charge values, local MACs, echo hashes and all-owner opening buffers.
	charge := uint64(len(s.online.openings)+len(values)) * uint64(128+4*s.field.width+len(s.plan.Owners)*s.field.width)
	if charge > s.plan.MemoryBytes {
		return nil, s.fail(errors.New("MPC opening batch exceeds its memory budget"))
	}
	payload := make([]byte, 0, len(values)*s.field.width)
	for _, v := range values {
		b, err := s.field.Encode(v.x)
		if err != nil {
			return nil, s.fail(err)
		}
		payload = append(payload, b...)
	}
	messages, err := s.exchange(phase, payload)
	if err != nil {
		return nil, err
	}
	out := make([]*big.Int, len(values))
	for i := range out {
		out[i] = new(big.Int)
	}
	for _, owner := range s.plan.Owners {
		data := messages[owner]
		if len(data) != len(payload) {
			return nil, s.fail(errors.New("MPC opening shape differs"))
		}
		for i := range out {
			x, e := s.field.Decode(data[i*s.field.width : (i+1)*s.field.width])
			if e != nil {
				return nil, s.fail(e)
			}
			out[i] = s.field.add(out[i], x)
		}
	}
	for i, v := range values {
		s.online.openings = append(s.online.openings, opening{new(big.Int).Set(out[i]), new(big.Int).Set(v.mac)})
	}
	return out, nil
}

// Input is SPDZ input: only the named owner obtains the clear mask and supplies
// the clear input. The public difference is echoed with every other opening.
func (s *Session) Input(owner, out string, clear []*big.Int) ([]Share, error) {
	if err := s.active(); err != nil {
		return nil, err
	}
	w, _, err := s.operation(out, "input")
	if err != nil {
		return nil, err
	}
	if w.Owner != owner || !slices.Contains(s.plan.Owners, owner) {
		return nil, errors.New("MPC input owner differs from plan")
	}
	if (s.owner == owner && (len(clear) != 1 || clear[0] == nil)) || (s.owner != owner && len(clear) != 0) {
		return nil, errors.New("MPC input is owner local")
	}
	bound, _ := new(big.Int).SetString(w.Bound, 10)
	var minimum *big.Int
	if w.Minimum != "" {
		var ok bool
		minimum, ok = new(big.Int).SetString(w.Minimum, 10)
		if !ok {
			return nil, s.fail(errors.New("invalid MPC input minimum"))
		}
	}
	var input *big.Int
	if s.owner == owner {
		input = clear[0]
	}
	v, err := s.inputValue(owner, "input/"+out, input, bound, minimum)
	if err != nil {
		return nil, err
	}
	return []Share{s.store(out, v)}, nil
}

// inputValue is the single SPDZ input implementation, also used for the
// owner-local random masks specified by chain piece B.
func (s *Session) inputValue(owner, id string, clear, bound, minimum *big.Int) (value, error) {
	if s.online.used[id] {
		return value{}, ErrPreprocessing
	}
	s.online.used[id] = true
	material, mask, err := s.online.backend.Mask(id, owner)
	if err != nil {
		return value{}, s.fail(err)
	}
	defer material.clear()
	defer wipe(mask)
	r, err := s.local(material)
	if err != nil {
		return value{}, s.fail(err)
	}
	var payload []byte
	if s.owner == owner {
		if new(big.Int).Abs(clear).Cmp(bound) > 0 || mask == nil {
			return value{}, s.fail(errors.New("MPC input exceeds declared range or has no mask"))
		}
		if minimum != nil {
			if clear.Cmp(minimum) < 0 {
				return value{}, s.fail(errors.New("MPC input is below its declared minimum"))
			}
		}
		payload, _ = s.field.Encode(s.field.sub(clear, mask))
	} else if mask != nil {
		return value{}, s.fail(errors.New("input mask delivered to the wrong owner"))
	}
	messages, err := s.exchange(id, payload)
	if err != nil {
		return value{}, err
	}
	for _, peer := range s.plan.Owners {
		if peer != owner && len(messages[peer]) != 0 {
			return value{}, s.fail(errors.New("unexpected input contribution"))
		}
	}
	delta, err := s.field.Decode(messages[owner])
	if err != nil {
		return value{}, s.fail(err)
	}
	s.online.openings = append(s.online.openings, opening{new(big.Int).Set(delta), s.field.mul(s.alpha, delta)})
	return s.plus(r, s.public(delta)), nil
}
func (s *Session) Mul(out string, a, b Share) (Share, error) {
	values, err := s.MulMany([]string{out}, []Share{a}, []Share{b})
	if err != nil {
		return Share{}, err
	}
	return values[0], nil
}

// MulMany opens all independent Beaver differences in one dependency round.
// A preprocessing backend may fill its bounded queue before this online batch.
func (s *Session) MulMany(outputs []string, a, b []Share) ([]Share, error) {
	if err := s.active(); err != nil {
		return nil, err
	}
	n := len(outputs)
	if n == 0 || len(a) != n || len(b) != n {
		return nil, errors.New("MPC product batch shape differs")
	}
	operands := make([][]value, n)
	seen := map[string]bool{}
	for i, out := range outputs {
		w, v, err := s.operation(out, "mul", a[i], b[i])
		if err != nil {
			return nil, err
		}
		if seen[out] {
			return nil, errors.New("duplicate MPC product output")
		}
		seen[out] = true
		left, right := s.wires[a[i].name], s.wires[b[i].name]
		l, _ := new(big.Int).SetString(left.Bound, 10)
		r, _ := new(big.Int).SetString(right.Bound, 10)
		bound, _ := new(big.Int).SetString(w.Bound, 10)
		if w.Fraction != left.Fraction+right.Fraction || l.Mul(l, r).Cmp(bound) > 0 {
			return nil, errors.New("MPC product exceeds planned range or scale")
		}
		if s.online.used["mul/"+out] {
			return nil, ErrPreprocessing
		}
		operands[i] = v
	}
	triples := make([][3]value, n)
	differences := make([]value, 2*n)
	defer func() {
		for _, triple := range triples {
			for _, v := range triple {
				wipe(v.x)
				wipe(v.mac)
			}
		}
	}()
	for i, out := range outputs {
		id := "mul/" + out
		s.online.used[id] = true
		t, err := s.online.backend.Triple(id)
		if err != nil {
			return nil, s.fail(err)
		}
		for j, material := range t {
			triples[i][j], err = s.local(material)
			material.clear()
			if err != nil {
				return nil, s.fail(err)
			}
		}
		differences[2*i] = s.minus(operands[i][0], triples[i][0])
		differences[2*i+1] = s.minus(operands[i][1], triples[i][1])
	}
	opened, err := s.open("mul/"+outputs[0], differences)
	if err != nil {
		return nil, err
	}
	result := make([]Share, n)
	for i, out := range outputs {
		t := triples[i]
		d, e := opened[2*i], opened[2*i+1]
		v := s.plus(t[2], s.plus(s.times(t[1], d), s.times(t[0], e)))
		result[i] = s.store(out, s.plus(v, s.public(s.field.mul(d, e))))
	}
	return result, nil
}

// Check implements MPC draft 2 steps 6–8: provisional, for the outside reviewer.
// Order: openings; per-value all-owner echo; seed commit/open; random linear
// combination; residual commit/open (Damgard et al., ESORICS 2013, MACCheck);
// all-owner acknowledgement; only then a plan-named release or exit.
func (s *Session) Check(batch string) error {
	if err := s.active(); err != nil {
		return err
	}
	o := s.online
	if batch != o.batch {
		return ErrSchedule
	}
	echo := make([]byte, 0, 32*len(o.openings))
	for i, a := range o.openings {
		b, _ := s.field.Encode(a.x)
		prefix := make([]byte, 8)
		binary.BigEndian.PutUint64(prefix, uint64(i))
		h := sha256.Sum256(append(prefix, b...))
		echo = append(echo, h[:]...)
	}
	messages, err := s.exchange("echo", echo)
	if err != nil {
		return err
	}
	for _, peer := range s.plan.Owners {
		if !bytes.Equal(messages[peer], echo) {
			return s.fail(errors.New("MPC opening echo differs"))
		}
	}
	seed := make([]byte, 32)
	if _, err = rand.Read(seed); err != nil {
		return s.fail(err)
	}
	defer clear(seed)
	seeds, err := s.commitOpen("seed", seed)
	if err != nil {
		return err
	}
	joint := make([]byte, 32)
	defer clear(joint)
	for _, peer := range s.plan.Owners {
		if len(seeds[peer]) != 32 {
			return s.fail(errors.New("invalid MPC seed"))
		}
		for i, b := range seeds[peer] {
			joint[i] ^= b
		}
	}
	stream := sha3.NewShake256()
	stream.Write([]byte("dsVert MPC MACCheck v1"))
	stream.Write(o.digest[:])
	stream.Write([]byte(o.batch))
	stream.Write(joint)
	total, mac := new(big.Int), new(big.Int)
	for _, a := range o.openings {
		coefficient, e := rand.Int(stream, s.field.prime)
		if e != nil {
			return s.fail(e)
		}
		total = s.field.add(total, s.field.mul(coefficient, a.x))
		mac = s.field.add(mac, s.field.mul(coefficient, a.mac))
	}
	residual := s.field.sub(mac, s.field.mul(s.alpha, total))
	defer wipe(residual)
	encoded, _ := s.field.Encode(residual)
	checks, err := s.commitOpen("residual", encoded)
	clear(encoded)
	if err != nil {
		return err
	}
	sum := new(big.Int)
	for _, peer := range s.plan.Owners {
		v, e := s.field.Decode(checks[peer])
		if e != nil {
			return s.fail(e)
		}
		sum = s.field.add(sum, v)
	}
	if sum.Sign() != 0 {
		return s.fail(errors.New("MPC MAC check failed"))
	}
	ack, err := s.exchange("checked", []byte{1})
	if err != nil {
		return err
	}
	for _, peer := range s.plan.Owners {
		if !bytes.Equal(ack[peer], []byte{1}) {
			return s.fail(errors.New("MPC owner did not acknowledge check"))
		}
	}
	o.checked = true
	return nil
}
func (s *Session) commitOpen(label string, data []byte) (map[string][]byte, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, s.fail(err)
	}
	defer clear(salt)
	message := append(append([]byte{}, salt...), data...)
	defer clear(message)
	digest := sha256.Sum256(message)
	commits, err := s.exchange(label+"-commit", digest[:])
	if err != nil {
		return nil, err
	}
	opened, err := s.exchange(label+"-open", message)
	if err != nil {
		return nil, err
	}
	result := map[string][]byte{}
	for _, peer := range s.plan.Owners {
		b := opened[peer]
		h := sha256.Sum256(b)
		if len(b) < 32 || !bytes.Equal(commits[peer], h[:]) {
			return nil, s.fail(errors.New("MPC commitment did not open"))
		}
		result[peer] = append([]byte{}, b[32:]...)
	}
	return result, nil
}
func (s *Session) finish(names, permitted []string, kind string) ([][]byte, error) {
	if s.closed || s.online == nil || !s.online.checked || len(names) == 0 {
		return nil, ErrSchedule
	}
	out := make([][]byte, len(names))
	seen := map[string]bool{}
	for i, name := range names {
		v, ok := s.values[name]
		if !ok || !slices.Contains(permitted, name) || seen[name] || s.online.used[kind+"/"+name] {
			return nil, errors.New("MPC output outside plan or already consumed")
		}
		seen[name] = true
		out[i], _ = s.field.Encode(v.x)
	}
	if err := s.online.journal.Complete(s.online.batch); err != nil {
		return nil, s.fail(err)
	}
	for name := range seen {
		s.online.used[kind+"/"+name] = true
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
func (s *Session) Release(names []string) ([][]byte, error) {
	return s.finish(names, s.plan.Releases, "release")
}

// Exit is an owner-local adapter input. These bytes must never be returned by a
// registered aggregate method. These are FIELD residues, retained for the
// existing arithmetic fixture only. Chain factors use ExitIntegers instead.
func (s *Session) Exit(names []string) ([][]byte, error) {
	return s.finish(names, s.plan.Exits, "exit")
}

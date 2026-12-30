package mpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
)

var ErrSchedule = errors.New("MPC check/release/abort schedule awaits reviewer specification")
var ErrPreprocessing = errors.New("MASCOT preprocessing is unavailable")
var ErrEntry = errors.New("production chain entry awaits reviewer specification")

// Share is an opaque reference to session-owned values. Copying it neither
// copies secret material nor makes it valid in a different session.
type Share struct {
	session *Session
	name    string
}

func (Share) String() string               { return "<MPC share>" }
func (Share) GoString() string             { return "<MPC share>" }
func (Share) Format(s fmt.State, _ rune)   { io.WriteString(s, "<MPC share>") }
func (Share) MarshalJSON() ([]byte, error) { return nil, errors.New("MPC shares cannot be serialized") }

type value struct{ x, mac *big.Int }
type Session struct {
	field  *Field
	plan   Plan
	wires  map[string]Wire
	owner  string
	alpha  *big.Int
	values map[string]value
	closed bool
}

func (*Session) String() string             { return "<MPC session>" }
func (*Session) GoString() string           { return "<MPC session>" }
func (*Session) Format(s fmt.State, _ rune) { io.WriteString(s, "<MPC session>") }
func (*Session) MarshalJSON() ([]byte, error) {
	return nil, errors.New("MPC sessions cannot be serialized")
}

func NewSession(plan Plan, owner string) (*Session, error) {
	f, _, err := plan.validate()
	if err != nil {
		return nil, err
	}
	found := false
	for _, p := range plan.Owners {
		found = found || p == owner
	}
	if !found {
		return nil, errors.New("MPC owner outside plan")
	}
	// Freeze all nested slices before retaining the caller's public plan.
	data, _ := json.Marshal(plan)
	var frozen Plan
	if err = json.Unmarshal(data, &frozen); err != nil {
		return nil, err
	}
	_, wires, _ := frozen.validate()
	alpha, err := f.random()
	if err != nil {
		return nil, err
	}
	return &Session{field: f, plan: frozen, wires: wires, owner: owner, alpha: alpha, values: map[string]value{}}, nil
}
func (s *Session) get(h Share) (value, error) {
	if s.closed || h.session != s {
		return value{}, errors.New("inactive or foreign MPC share")
	}
	v, ok := s.values[h.name]
	if !ok {
		return value{}, errors.New("unknown MPC share")
	}
	return v, nil
}
func (s *Session) operation(out, op string, inputs ...Share) (Wire, []value, error) {
	if s.closed {
		return Wire{}, nil, errors.New("closed MPC session")
	}
	w, ok := s.wires[out]
	if _, exists := s.values[out]; !ok || exists || w.Op != op || len(w.Inputs) != len(inputs) {
		return Wire{}, nil, errors.New("operation outside MPC plan")
	}
	values := make([]value, len(inputs))
	for i, h := range inputs {
		if h.name != w.Inputs[i] {
			return Wire{}, nil, errors.New("MPC input does not match plan")
		}
		var err error
		values[i], err = s.get(h)
		if err != nil {
			return Wire{}, nil, err
		}
	}
	return w, values, nil
}
func (s *Session) store(name string, v value) Share { s.values[name] = v; return Share{s, name} }
func (s *Session) Add(out string, a, b Share) (Share, error) {
	w, v, err := s.operation(out, "add", a, b)
	if err != nil {
		return Share{}, err
	}
	left, right := s.wires[a.name], s.wires[b.name]
	l, _ := new(big.Int).SetString(left.Bound, 10)
	r, _ := new(big.Int).SetString(right.Bound, 10)
	bound, _ := new(big.Int).SetString(w.Bound, 10)
	if left.Fraction != right.Fraction || w.Fraction != left.Fraction || l.Add(l, r).Cmp(bound) > 0 {
		return Share{}, errors.New("MPC addition exceeds planned range or scale")
	}
	return s.store(out, value{s.field.add(v[0].x, v[1].x), s.field.add(v[0].mac, v[1].mac)}), nil
}
func (s *Session) Scale(out string, a Share) (Share, error) {
	w, v, err := s.operation(out, "scale", a)
	if err != nil {
		return Share{}, err
	}
	c, _ := new(big.Int).SetString(w.Constant, 10)
	in := s.wires[a.name]
	b, _ := new(big.Int).SetString(in.Bound, 10)
	bound, _ := new(big.Int).SetString(w.Bound, 10)
	if w.Fraction != in.Fraction || b.Mul(b, new(big.Int).Abs(c)).Cmp(bound) > 0 {
		return Share{}, errors.New("MPC public product exceeds planned range or scale")
	}
	return s.store(out, value{s.field.mul(v[0].x, c), s.field.mul(v[0].mac, c)}), nil
}

// These fail closed until the published preprocessing and the specified
// distributed lifecycle are available. No bool supplied by a client checks a share.
func (*Session) Input(string, string, []*big.Int) ([]Share, error) { return nil, ErrPreprocessing }
func (*Session) Mul(string, Share, Share) (Share, error)           { return Share{}, ErrPreprocessing }
func (*Session) Check(string) error                                { return ErrSchedule }
func (*Session) Release([]string) ([][]byte, error)                { return nil, ErrSchedule }
func (*Session) Entry(string, *big.Int, uint) (Share, error)       { return Share{}, ErrEntry }

type Packet struct {
	From, To, Step string
	Number         uint64
	Envelope       []byte
}
type Progress struct {
	Phase    string
	Complete bool
}

func (*Session) Advance([]Packet) ([]Packet, Progress, error) { return nil, Progress{}, ErrSchedule }
func wipe(x *big.Int) {
	if x != nil {
		clear(x.Bits())
		x.SetInt64(0)
	}
}
func (s *Session) Close() {
	if s.closed {
		return
	}
	wipe(s.alpha)
	for name, v := range s.values {
		wipe(v.x)
		wipe(v.mac)
		delete(s.values, name)
	}
	s.closed = true
}

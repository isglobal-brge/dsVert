// Package prep owns bounded, session-local preprocessing queues. It does not
// produce or authenticate material; a future MASCOT backend must do both.
package prep

import (
	"errors"
	"fmt"
	"io"
	"sync"
)

type Material interface {
	Bytes() uint64
	Clear()
}
type Key struct {
	Kind  string
	Width uint
}
type Item struct {
	Number uint64
	Value  Material
	charge uint64
}
type Store struct {
	mu                   sync.Mutex
	session              string
	capacity, used, next uint64
	queues               map[Key][]Item
	closed               bool
}

func New(session string, capacity uint64) (*Store, error) {
	if session == "" || capacity == 0 {
		return nil, errors.New("invalid preprocessing budget")
	}
	return &Store{session: session, capacity: capacity, queues: map[Key][]Item{}}, nil
}
func (*Store) String() string             { return "<MPC preprocessing>" }
func (*Store) Format(s fmt.State, _ rune) { io.WriteString(s, "<MPC preprocessing>") }
func (*Store) MarshalJSON() ([]byte, error) {
	return nil, errors.New("preprocessing cannot be serialized")
}

// Put transfers ownership after all checks pass. The caller must discard its
// references; on error it still owns the material. Numbers are never reused,
// even after consumption. Byte charges include per-item queue bookkeeping.
func (s *Store) Put(session string, key Key, values []Material) ([]uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || session != s.session {
		return nil, errors.New("inactive preprocessing session")
	}
	if key.Width == 0 || len(values) == 0 {
		return nil, errors.New("invalid preprocessing shape")
	}
	switch key.Kind {
	case "triple", "bit", "edabit", "input-mask":
	default:
		return nil, errors.New("unknown preprocessing kind")
	}
	if uint64(len(values)) > ^uint64(0)-s.next {
		return nil, errors.New("preprocessing sequence exhausted")
	}
	charge := uint64(0)
	for _, v := range values {
		if v == nil || v.Bytes() > s.capacity || v.Bytes() > ^uint64(0)-64 {
			return nil, errors.New("preprocessing exceeds memory budget")
		}
		size := v.Bytes() + 64
		if size > s.capacity-charge {
			return nil, errors.New("preprocessing exceeds memory budget")
		}
		charge += size
	}
	if charge > s.capacity-s.used {
		return nil, errors.New("preprocessing queue is full")
	}
	ids := make([]uint64, len(values))
	for i, v := range values {
		s.next++
		ids[i] = s.next
		s.queues[key] = append(s.queues[key], Item{s.next, v, v.Bytes() + 64})
	}
	s.used += charge
	return ids, nil
}

// Take consumes each item once and transfers ownership to the operation.
// The operation must Clear it after use, including failure and cancellation.
func (s *Store) Take(session string, kind string, count int, width uint) ([]Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || session != s.session {
		return nil, errors.New("inactive preprocessing session")
	}
	key := Key{kind, width}
	q := s.queues[key]
	if count < 1 || count > len(q) {
		return nil, errors.New("insufficient preprocessing")
	}
	out := append([]Item(nil), q[:count]...)
	for i := 0; i < count; i++ {
		s.used -= q[i].charge
		q[i] = Item{}
	}
	if count == len(q) {
		delete(s.queues, key)
	} else {
		s.queues[key] = q[count:]
	}
	return out, nil
}
func (s *Store) Used() uint64 { s.mu.Lock(); defer s.mu.Unlock(); return s.used }
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	for key, q := range s.queues {
		for i := range q {
			q[i].Value.Clear()
			q[i] = Item{}
		}
		delete(s.queues, key)
	}
	s.used = 0
	s.closed = true
}

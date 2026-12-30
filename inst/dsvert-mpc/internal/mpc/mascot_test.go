package mpc

import (
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"
)

type memoryRound struct {
	owner, step string
	out         map[string][]byte
	reply       chan map[string][]byte
}
type memoryRelay struct {
	owner  string
	owners []string
	rounds chan memoryRound
	cancel chan struct{}
}

func (r *memoryRelay) Exchange(step string, own []byte) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, p := range r.owners {
		out[p] = own
	}
	return r.ExchangePeers(step, out)
}
func (r *memoryRelay) ExchangePeers(step string, out map[string][]byte) (map[string][]byte, error) {
	copyOut := map[string][]byte{}
	for _, p := range r.owners {
		copyOut[p] = append([]byte{}, out[p]...)
	}
	reply := make(chan map[string][]byte, 1)
	select {
	case r.rounds <- memoryRound{r.owner, step, copyOut, reply}:
	case <-r.cancel:
		return nil, errors.New("fixture ended")
	}
	select {
	case v := <-reply:
		return v, nil
	case <-r.cancel:
		return nil, errors.New("fixture ended")
	}
}

type memoryJournal struct{ pending, incident bool }

func (j *memoryJournal) Pending(string) error  { j.pending = true; return nil }
func (j *memoryJournal) Complete(string) error { j.pending = false; return nil }
func (j *memoryJournal) Incident(string) error { j.incident = true; return nil }
func parallelMASCOT(t *testing.T, k int, run func(int, *mascot) error, invalid bool) {
	t.Helper()
	p := testPlan(k)
	p.MemoryBytes = 64 << 20
	parallelMASCOTPlan(t, p, run, invalid)
}
func parallelMASCOTPlan(t *testing.T, p Plan, run func(int, *mascot) error, invalid bool, limit ...time.Duration) {
	t.Helper()
	k := len(p.Owners)
	rounds := make(chan memoryRound, k)
	cancel := make(chan struct{})
	done := make(chan error, k)
	var once sync.Once
	workers := make([]*mascot, k)
	journals := make([]*memoryJournal, k)
	for i, owner := range p.Owners {
		journals[i] = &memoryJournal{}
		workers[i] = NewMASCOT(&memoryRelay{owner, p.Owners, rounds, cancel}, journals[i])
		if err := workers[i].Init(p, owner, big.NewInt(int64(i+123))); err != nil {
			t.Fatal(err)
		}
	}
	for i, w := range workers {
		go func(i int, w *mascot) {
			err := run(i, w)
			if err != nil {
				once.Do(func() { close(cancel) })
			}
			done <- err
		}(i, w)
	}
	pending := []memoryRound{}
	completed, failures := 0, 0
	deadline := 60 * time.Second
	if len(limit) > 0 {
		deadline = limit[0]
	}
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	for completed < k {
		select {
		case r := <-rounds:
			pending = append(pending, r)
			if len(pending) == k {
				for _, r := range pending {
					if r.step != pending[0].step {
						t.Fatal("MASCOT owner schedule differs")
					}
				}
				for _, r := range pending {
					messages := map[string][]byte{}
					for _, from := range pending {
						messages[from.owner] = from.out[r.owner]
					}
					r.reply <- messages
				}
				pending = nil
			}
		case err := <-done:
			completed++
			if err != nil {
				failures++
				if !invalid {
					t.Error(err)
				}
			}
		case <-timer.C:
			t.Fatal("MASCOT test stalled")
		}
	}
	if invalid && failures != k {
		t.Fatal("invalid fixture passed", failures)
	}
	for i, w := range workers {
		if !invalid && journals[i].pending {
			t.Fatal("pending completed preprocessing")
		}
		w.Close()
	}
}

func TestMASCOTWiderAdaptiveField(t *testing.T) {
	for _, owners := range []int{2, 3} {
		p := testPlan(owners)
		p.Prime = new(big.Int).Sub(pow2(521), big.NewInt(1)).String()
		p.MemoryBytes = 64 << 20
		got := make([][][3]LocalMaterial, owners)
		parallelMASCOTPlan(t, p, func(i int, m *mascot) error {
			ids := []string{"wide/0", "wide/1", "wide/2"}
			if err := m.PreprocessTriples(ids); err != nil {
				return err
			}
			for _, id := range ids {
				v, err := m.Triple(id)
				if err != nil {
					return err
				}
				got[i] = append(got[i], v)
			}
			return nil
		}, false)
		field, _ := NewField(p.Prime)
		alpha := new(big.Int)
		for i := 0; i < owners; i++ {
			alpha.Add(alpha, big.NewInt(int64(i+123)))
		}
		for index := 0; index < 3; index++ {
			values := make([]*big.Int, 3)
			for part := 0; part < 3; part++ {
				value, mac := new(big.Int), new(big.Int)
				for owner := 0; owner < owners; owner++ {
					value = field.add(value, got[owner][index][part].X)
					mac = field.add(mac, got[owner][index][part].MAC)
				}
				if mac.Cmp(field.mul(alpha, value)) != 0 {
					t.Fatal("wide-field MAC identity differs")
				}
				values[part] = value
			}
			if field.mul(values[0], values[1]).Cmp(values[2]) != 0 {
				t.Fatal("wide-field triple differs")
			}
		}
	}
}
func TestMASCOTUsableBatches(t *testing.T) {
	for _, k := range []int{2, 3} {
		for _, count := range []int{1, 4, 64} {
			got := make([][][3]LocalMaterial, k)
			parallelMASCOT(t, k, func(i int, m *mascot) error {
				ids := make([]string, count)
				for j := range ids {
					ids[j] = fmt.Sprintf("batch/%d", j)
				}
				if err := m.PreprocessTriples(ids); err != nil {
					return err
				}
				for _, id := range ids {
					triple, err := m.Triple(id)
					if err != nil {
						return err
					}
					got[i] = append(got[i], triple)
				}
				if _, err := m.Triple(ids[0]); err == nil {
					return errors.New("triple consumed twice")
				}
				if m.queued != 0 {
					return errors.New("drained queue charged")
				}
				return nil
			}, false)
			f, _ := NewField(testPrime)
			alpha := new(big.Int)
			for i := 0; i < k; i++ {
				alpha.Add(alpha, big.NewInt(int64(i+123)))
			}
			for h := 0; h < count; h++ {
				values := [3]*big.Int{new(big.Int), new(big.Int), new(big.Int)}
				macs := [3]*big.Int{new(big.Int), new(big.Int), new(big.Int)}
				for i := 0; i < k; i++ {
					if len(got[i]) != count {
						t.Fatal("incomplete generated triples")
					}
					for j, v := range got[i][h] {
						values[j] = f.add(values[j], v.X)
						macs[j] = f.add(macs[j], v.MAC)
						v.clear()
					}
				}
				for j := range values {
					if f.mul(alpha, values[j]).Cmp(macs[j]) != 0 {
						t.Fatal("generated MAC identity")
					}
				}
				if f.mul(values[0], values[1]).Cmp(values[2]) != 0 {
					t.Fatal("generated triple identity")
				}
			}
		}
	}
}

func TestMASCOTNumericProductBatch(t *testing.T) {
	for _, owners := range []int{2, 3} {
		parallelMASCOT(t, owners, func(_ int, m *mascot) error {
			s, err := NewSession(m.s.plan, m.s.owner)
			if err != nil {
				return err
			}
			wipe(s.alpha)
			s.alpha = new(big.Int).Set(m.s.alpha)
			s.online = &online{transport: m.transport, journal: m.journal, backend: m, digest: m.s.online.digest, used: map[string]bool{}}
			defer s.Close()
			if err = s.Begin("numeric-batch"); err != nil {
				return err
			}
			a, b := []int64{-13, 0, 7, -4294967296}, []int64{7, -5, 0, 4294967296}
			left, right := make([]value, len(a)), make([]value, len(a))
			for i := range a {
				left[i] = s.public(big.NewInt(a[i]))
				right[i] = s.public(big.NewInt(b[i]))
			}
			values, err := s.products("functional", left, right)
			if err != nil {
				return err
			}
			opened, err := s.open("functional-values", values)
			if err != nil {
				return err
			}
			if err = s.Check("numeric-batch"); err != nil {
				return err
			}
			for i, v := range opened {
				want := s.field.mul(big.NewInt(a[i]), big.NewInt(b[i]))
				if v.Cmp(want) != 0 {
					return errors.New("numeric product differs from exact integer reference")
				}
			}
			if !m.used["generate/triples/numeric/functional/0"] || m.used["generate/triples/numeric/functional/1"] {
				return errors.New("independent products did not share their preprocessing batch")
			}
			return nil
		}, false)
	}
}
func TestMASCOTSacrificeRejectsInvalidFixture(t *testing.T) {
	for _, k := range []int{2, 3} {
		parallelMASCOT(t, k, func(i int, m *mascot) error {
			// Fixed authenticated values: the candidate has c=16 while a*b=15.
			// The sacrificial pair has aHat=7, cHat=35 and shares the same b=5.
			if err := m.s.Begin("invalid-fixture"); err != nil {
				return err
			}
			clear := []int64{3, 5, 16, 7, 35}
			auth := make([]value, len(clear))
			for j, v := range clear {
				auth[j] = m.s.public(big.NewInt(v))
			}
			if err := m.sacrifice(auth); err != nil {
				return err
			}
			return m.end()
		}, true)
	}
}

func TestMASCOTStreamsRequestedQueue(t *testing.T) {
	for _, owners := range []int{2, 3} {
		parallelMASCOT(t, owners, func(_ int, m *mascot) error {
			m.s.plan.MemoryBytes = 2*m.tripleWorkingBytes() + 16*m.tripleBytes()
			ids := []string{"stream/0", "stream/1", "stream/2", "stream/3", "stream/4"}
			if err := m.PreprocessTriples(ids); err != nil {
				return err
			}
			for _, id := range []string{"triples/stream/0", "triples/stream/2", "triples/stream/4"} {
				if !m.used["generate/"+id] {
					return errors.New("missing bounded generation tile")
				}
			}
			for _, id := range ids {
				material, err := m.Triple(id)
				if err != nil {
					return err
				}
				for _, v := range material {
					v.clear()
				}
			}
			if m.queued != 0 {
				return errors.New("streamed material remains queued")
			}
			return nil
		}, false)
	}
}

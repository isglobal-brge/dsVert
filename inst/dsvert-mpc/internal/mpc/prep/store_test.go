package prep

import (
	"encoding/json"
	"testing"
)

type synthetic struct{ data [32]byte }

func (*synthetic) Bytes() uint64 { return 32 }
func (s *synthetic) Clear()      { clear(s.data[:]) }
func TestConsumptionAndCleanup(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for owner := 0; owner < owners; owner++ {
			store, err := New("session-1", 192)
			if err != nil {
				t.Fatal(err)
			}
			a, b := &synthetic{}, &synthetic{}
			a.data[0] = 1
			b.data[0] = 2
			ids, err := store.Put("session-1", Key{"triple", 256}, []Material{a, b})
			if err != nil || ids[0] != 1 || ids[1] != 2 || store.Used() != 192 {
				t.Fatal("queue accounting")
			}
			if _, err = store.Put("session-1", Key{"triple", 256}, []Material{&synthetic{}}); err == nil {
				t.Fatal("over budget")
			}
			if _, err = store.Take("session-2", "triple", 1, 256); err == nil {
				t.Fatal("foreign session")
			}
			if _, err = store.Take("session-1", "triple", 1, 128); err == nil {
				t.Fatal("wrong width")
			}
			if _, err = store.Take("session-1", "triple", 3, 256); err == nil || store.Used() != 192 {
				t.Fatal("partial take")
			}
			first, err := store.Take("session-1", "triple", 1, 256)
			if err != nil || first[0].Number != 1 || store.Used() != 96 {
				t.Fatal("consume")
			}
			first[0].Value.Clear()
			store.Close()
			store.Close()
			if a.data[0] != 0 || b.data[0] != 0 || store.Used() != 0 {
				t.Fatal("cleanup")
			}
			if _, err = store.Take("session-1", "triple", 1, 256); err == nil {
				t.Fatal("closed queue")
			}
			if _, err = json.Marshal(store); err == nil {
				t.Fatal("saved preprocessing")
			}
		}
	}
}
func TestSequenceDoesNotResetAfterDrain(t *testing.T) {
	s, _ := New("fresh", 10000)
	defer s.Close()
	for i := uint64(1); i <= 5; i++ {
		ids, err := s.Put("fresh", Key{"edabit", 104}, []Material{&synthetic{}})
		if err != nil || ids[0] != i {
			t.Fatal("reused material id")
		}
		batch, err := s.Take("fresh", "edabit", 1, 104)
		if err != nil {
			t.Fatal(err)
		}
		batch[0].Value.Clear()
	}
}

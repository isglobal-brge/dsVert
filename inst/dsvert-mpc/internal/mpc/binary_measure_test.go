package mpc

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"testing"
)

type binaryCounter struct{ Bytes, Rounds uint64 }
type binaryMeasure struct {
	PeerTransport
	owner   string
	counter *binaryCounter
}

func (t *binaryMeasure) Exchange(step string, own []byte) (map[string][]byte, error) {
	t.counter.Rounds++
	out, err := t.PeerTransport.Exchange(step, own)
	t.counter.Bytes += uint64(len(own) * (len(out) - 1))
	return out, err
}
func (t *binaryMeasure) ExchangePeers(step string, own map[string][]byte) (map[string][]byte, error) {
	t.counter.Rounds++
	for peer, v := range own {
		if peer != t.owner {
			t.counter.Bytes += uint64(len(v))
		}
	}
	return t.PeerTransport.ExchangePeers(step, own)
}
func TestTinierMeasurement(t *testing.T) {
	owners, err := strconv.Atoi(os.Getenv("DSVERT_P5_BINARY_OWNERS"))
	if err != nil || owners < 2 || owners > 3 {
		t.Skip("explicit native measurement")
	}
	counters := make([]binaryCounter, owners)
	parallelMASCOT(t, owners, func(i int, m *mascot) error {
		if err := m.begin("binary-measure", 1); err != nil {
			return err
		}
		relay := &binaryMeasure{m.transport, m.s.owner, &counters[i]}
		m.transport = relay
		m.s.online.transport = relay
		binary, err := m.binaryBackend()
		if err != nil {
			return err
		}
		own := make([]byte, 1024)
		for j := range own {
			own[j] = byte((i + j) % 2)
		}
		v, err := binary.authenticate(own)
		if err != nil {
			return err
		}
		result, err := binary.and(v, v)
		if err != nil {
			return err
		}
		cleartext, err := binary.open(result)
		if err != nil {
			return err
		}
		if err = m.end(); err != nil {
			return err
		}
		for j, v := range cleartext {
			want := byte(0)
			for owner := 0; owner < owners; owner++ {
				want ^= byte((owner + j) % 2)
			}
			if v != want {
				return ErrPreprocessing
			}
		}
		return nil
	}, false)
	var bytes, rounds uint64
	for _, c := range counters {
		bytes += c.Bytes
		rounds = max(rounds, c.Rounds)
	}
	result, _ := json.Marshal(map[string]any{"primitive": "authenticated-binary-and", "owners": owners, "batch": 1024, "raw_peer_bytes": bytes, "rounds": rounds, "scope": "native-only", "includes": "binary base OTs, authentication, preprocessing, online AND, echo and MAC checks", "excludes": "arithmetic setup, federation, R and DSI encoding", "ot_padding_rows": 192})
	fmt.Println("P5_BINARY " + string(result))
}

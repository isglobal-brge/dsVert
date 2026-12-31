//go:build dsvert_p5_test && dsvert_p5_softspoken

package mpc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/softspoken"
	"github.com/markkurossi/mpc/ot"
)

type softPair struct{ send, receive *softspoken.Endpoint }

func measuredOT() string {
	if os.Getenv("DSVERT_P5_OT") == "softspoken" {
		return "softspoken-k2-libote"
	}
	return "iknp"
}

type softState map[string]softPair

func (s softState) Close() error {
	for _, p := range s {
		p.send.Close()
		p.receive.Close()
	}
	clear(s)
	return nil
}

func mascotExtension(m *mascot, label string, choices []bool) (map[string][][2]ot.Label, map[string][]ot.Label, error) {
	if os.Getenv("DSVERT_P5_OT") != "softspoken" {
		return m.rotIKNP(label, choices)
	}
	if m.extension == nil {
		state := softState{}
		m.extension = state
		for _, peer := range m.s.plan.Owners {
			b, ok := m.bases[peer]
			if !ok {
				continue
			}
			send, receive := make([]byte, 128*16), make([]byte, 128*32)
			delta := make([]byte, 16)
			// Preserve the Go labels as opaque 16-byte strings. The choice-vector
			// bit order is explicitly converted to libOTe's little-endian bit order.
			var tmp ot.LabelData
			for i := 0; i < 128; i++ {
				copy(send[16*i:], b.labels[i].Bytes(&tmp))
				copy(receive[32*i:], b.wires[i].L0.Bytes(&tmp))
				copy(receive[32*i+16:], b.wires[i].L1.Bytes(&tmp))
				delta[i/8] |= byte(b.delta.Bit(i)) << uint(i%8)
			}
			tx, err := softspoken.New(true, send, delta)
			clear(send)
			if err != nil {
				clear(receive)
				clear(delta)
				return nil, nil, err
			}
			rx, err := softspoken.New(false, receive, delta)
			clear(receive)
			clear(delta)
			if err != nil {
				tx.Close()
				return nil, nil, err
			}
			state[peer] = softPair{tx, rx}
		}
	}
	state := m.extension.(softState)
	bits := make([]byte, (len(choices)+7)/8)
	defer clear(bits)
	for i, v := range choices {
		if v {
			bits[i/8] |= 1 << uint(i%8)
		}
	}
	for _, peer := range m.s.plan.Owners {
		p, ok := state[peer]
		if !ok {
			continue
		}
		if err := p.send.Start(len(choices), bits); err != nil {
			return nil, nil, err
		}
		if err := p.receive.Start(len(choices), bits); err != nil {
			return nil, nil, err
		}
	}
	sent, received := map[string][][2]ot.Label{}, map[string][]ot.Label{}
	for round := 0; ; round++ {
		out := map[string][]byte{}
		for _, peer := range m.s.plan.Owners {
			p, ok := state[peer]
			if !ok {
				continue
			}
			a, err := p.send.Out()
			if err != nil {
				return nil, nil, err
			}
			b, err := p.receive.Out()
			if err != nil {
				return nil, nil, err
			}
			frame := make([]byte, 9+len(a)+len(b))
			binary.LittleEndian.PutUint64(frame[1:9], uint64(len(a)))
			copy(frame[9:], a)
			copy(frame[9+len(a):], b)
			clear(a)
			clear(b)
			x, sd, err := p.send.Result()
			if err != nil {
				return nil, nil, err
			}
			y, rd, err := p.receive.Result()
			if err != nil {
				clear(x)
				return nil, nil, err
			}
			if sd && rd {
				frame[0] = 1
				if len(x) != 32*len(choices) || len(y) != 16*len(choices) {
					return nil, nil, errors.New("SoftSpoken output shape differs")
				}
				if _, ok := sent[peer]; !ok {
					sent[peer] = make([][2]ot.Label, len(choices))
					received[peer] = make([]ot.Label, len(choices))
					for i := range choices {
						sent[peer][i][0].SetBytes(x[32*i : 32*i+16])
						sent[peer][i][1].SetBytes(x[32*i+16 : 32*i+32])
						received[peer][i].SetBytes(y[16*i : 16*i+16])
					}
				}
			}
			clear(x)
			clear(y)
			out[peer] = frame
		}
		incoming, err := m.peers(fmt.Sprintf("%s-softspoken-%d", label, round), out)
		if err != nil {
			return nil, nil, err
		}
		done := len(sent) == len(state)
		for _, peer := range m.s.plan.Owners {
			p, ok := state[peer]
			if !ok {
				continue
			}
			v := incoming[peer]
			if len(v) < 9 || v[0] > 1 {
				return nil, nil, errors.New("SoftSpoken relay shape differs")
			}
			n := binary.LittleEndian.Uint64(v[1:9])
			if n > uint64(len(v)-9) {
				return nil, nil, errors.New("SoftSpoken relay length differs")
			}
			done = done && v[0] == 1
			if err = p.receive.In(v[9 : 9+int(n)]); err != nil {
				return nil, nil, err
			}
			if err = p.send.In(v[9+int(n):]); err != nil {
				return nil, nil, err
			}
		}
		if done {
			return sent, received, nil
		}
	}
}

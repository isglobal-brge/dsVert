package mpc

import (
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"

	checked "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"
	"github.com/markkurossi/mpc/ot"
	"golang.org/x/crypto/sha3"
)

type mascotBase struct {
	wires    []ot.Wire
	labels   []ot.Label
	delta    ot.Label
	copeSend [][2]ot.Label
	copeRecv []ot.Label
	counter  uint64
}
type otRequest struct {
	U     []byte
	Check string
}

func (m *mascot) peers(phase string, payload map[string][]byte) (map[string][]byte, error) {
	s := m.s
	o := s.online
	o.sequence++
	tag := fmt.Sprintf("mpc/%x/%s/%d/%s", o.digest, o.batch, o.sequence, phase)
	messages, err := m.transport.ExchangePeers(tag, payload)
	if err != nil {
		return nil, s.fail(err)
	}
	if len(messages) != len(s.plan.Owners) {
		return nil, s.fail(errors.New("incomplete MASCOT round"))
	}
	for _, peer := range s.plan.Owners {
		if _, ok := messages[peer]; !ok {
			return nil, s.fail(errors.New("missing MASCOT owner"))
		}
	}
	return messages, nil
}
func marshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func (m *mascot) setup() error {
	if m.bases != nil {
		return nil
	}
	if err := m.setupBases(nil); err != nil {
		return err
	}
	s := m.s
	// MASCOT Protocol 1: fix the receiver's MAC-key bits once per session.
	choices := make([]bool, s.field.prime.BitLen())
	for i := range choices {
		choices[i] = s.alpha.Bit(i) == 1
	}
	defer clear(choices)
	send, recv, err := m.rot("cope-initialize", choices)
	if err != nil {
		return err
	}
	for peer, b := range m.bases {
		b.copeSend = send[peer]
		b.copeRecv = recv[peer]
	}
	return nil
}

// setupBases initializes independent checked-OT directions. A supplied delta
// is the fixed global binary-MAC share used in FKOS15 Figures 6 and 15.
func (m *mascot) setupBases(delta *ot.Label) error {
	s := m.s
	curve := elliptic.P256()
	m.bases = map[string]*mascotBase{}
	setups := map[string]ot.COSenderSetup{}
	bundles := map[string]ot.COChoiceBundle{}
	defer func() {
		for _, v := range setups {
			wipe(v.Scalar)
		}
		for _, v := range bundles {
			for _, x := range v.Scalars {
				wipe(x)
			}
			clear(v.Bits)
		}
	}()
	out := map[string][]byte{}
	for _, peer := range s.plan.Owners {
		if peer != s.owner {
			b := &mascotBase{}
			var err error
			b.wires, err = checked.RandomBaseWires()
			if err != nil {
				return err
			}
			if delta != nil {
				b.delta = *delta
			} else {
				b.delta, err = ot.NewLabel(rand.Reader)
			}
			if err != nil {
				return err
			}
			m.bases[peer] = b
			setup, err := ot.GenerateCOSenderSetup(rand.Reader, curve)
			if err != nil {
				return err
			}
			setups[peer] = setup
			out[peer] = elliptic.MarshalCompressed(curve, setup.Ax, setup.Ay)
		}
	}
	incoming, err := m.peers("ot-base-setup", out)
	if err != nil {
		return err
	}
	out = map[string][]byte{}
	for peer, b := range m.bases {
		x, y := elliptic.UnmarshalCompressed(curve, incoming[peer])
		if x == nil {
			return errors.New("invalid OT setup point")
		}
		choices := make([]bool, checked.Security)
		for i := range choices {
			choices[i] = b.delta.Bit(i) == 1
		}
		bundle, points, e := ot.BuildCOChoices(rand.Reader, curve, x, y, choices)
		clear(choices)
		if e != nil {
			return e
		}
		bundles[peer] = bundle
		data := []byte{}
		for _, p := range points {
			data = append(data, elliptic.MarshalCompressed(curve, p.X, p.Y)...)
		}
		out[peer] = data
	}
	incoming, err = m.peers("ot-base-choices", out)
	if err != nil {
		return err
	}
	out = map[string][]byte{}
	for peer, b := range m.bases {
		data := incoming[peer]
		if len(data) != 33*checked.Security {
			return errors.New("invalid OT base shape")
		}
		points := make([]ot.ECPoint, checked.Security)
		for i := range points {
			x, y := elliptic.UnmarshalCompressed(curve, data[33*i:33*(i+1)])
			if x == nil {
				return errors.New("invalid OT choice point")
			}
			points[i] = ot.ECPoint{X: x, Y: y}
		}
		encrypted, e := ot.EncryptCOCiphertexts(curve, setups[peer], points, b.wires)
		if e != nil {
			return e
		}
		out[peer] = marshal(encrypted)
	}
	incoming, err = m.peers("ot-base-labels", out)
	if err != nil {
		return err
	}
	for peer, b := range m.bases {
		var encrypted []ot.LabelCiphertext
		if err = json.Unmarshal(incoming[peer], &encrypted); err != nil {
			return err
		}
		b.labels, err = ot.DecryptCOCiphertexts(curve, bundles[peer], encrypted)
		if err != nil {
			return err
		}
	}
	return nil
}

// rot uses the existing checked extension in every ordered pair. Labels are
// hashed with its published branch/index convention before use as PRF seeds.
func (m *mascot) rot(label string, choices []bool) (map[string][][2]ot.Label, map[string][]ot.Label, error) {
	return mascotExtension(m, label, choices)
}

func (m *mascot) rotIKNP(label string, choices []bool) (map[string][][2]ot.Label, map[string][]ot.Label, error) {
	s := m.s
	o := s.online
	out := map[string][]byte{}
	received := map[string][]ot.Label{}
	domain := fmt.Sprintf("mpc/%x/%s/%d/%s", o.digest, o.batch, o.sequence, label)
	for peer, b := range m.bases {
		labels, u, check, err := checked.ExtendReceiver(b.wires, choices, len(choices), label, domain+"/"+peer+"/"+s.owner)
		if err != nil {
			return nil, nil, err
		}
		for i := range labels {
			branch := byte(0)
			if choices[i] {
				branch = 1
			}
			labels[i] = checked.Pad(labels[i], i, branch)
		}
		received[peer] = labels
		out[peer] = marshal(otRequest{u, check})
	}
	incoming, err := m.peers(label+"-checked-ot", out)
	if err != nil {
		return nil, nil, err
	}
	sent := map[string][][2]ot.Label{}
	for peer, b := range m.bases {
		var request otRequest
		if err = json.Unmarshal(incoming[peer], &request); err != nil {
			return nil, nil, err
		}
		labels, e := checked.ExtendSender(b.labels, b.delta, request.U, len(choices), len(choices), label, domain+"/"+s.owner+"/"+peer, request.Check)
		if e != nil {
			return nil, nil, e
		}
		pair := make([][2]ot.Label, len(labels))
		for i, l := range labels {
			other := l
			other.Xor(b.delta)
			pair[i] = [2]ot.Label{checked.Pad(l, i, 0), checked.Pad(other, i, 1)}
		}
		clear(labels)
		sent[peer] = pair
	}
	return sent, received, nil
}
func (m *mascot) prf(seed ot.Label, counter uint64) *big.Int {
	var data ot.LabelData
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], counter)
	if m.prfHash == nil {
		m.prfHash = sha3.NewShake256()
		m.prfBuffer = make([]byte, m.s.field.width)
	}
	h := m.prfHash
	h.Reset()
	h.Write([]byte("dsVert MASCOT field PRF v1"))
	h.Write(seed.Bytes(&data))
	h.Write(number[:])
	// Same rejection sampling and byte consumption as crypto/rand.Int. Reuse
	// only the SHAKE workspace and byte buffer, never a seed or counter.
	x := new(big.Int)
	top := uint(m.s.field.prime.BitLen() % 8)
	if top == 0 {
		top = 8
	}
	for {
		if _, err := io.ReadFull(h, m.prfBuffer); err != nil {
			panic(err)
		}
		m.prfBuffer[0] &= byte((1 << top) - 1)
		x.SetBytes(m.prfBuffer)
		if x.Cmp(m.s.field.prime) < 0 {
			return x
		}
	}
}

func (m *mascot) decode(data []byte, n int) ([]*big.Int, error) {
	f := m.s.field
	if len(data) != n*f.width {
		return nil, errors.New("MASCOT field-vector shape differs")
	}
	result := make([]*big.Int, n)
	for i := range result {
		var err error
		result[i], err = f.Decode(data[i*f.width : (i+1)*f.width])
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}
func (m *mascot) encode(values []*big.Int) []byte {
	out := make([]byte, 0, len(values)*m.s.field.width)
	for _, v := range values {
		b, err := m.s.field.Encode(v)
		if err != nil {
			panic(err)
		}
		out = append(out, b...)
	}
	return out
}

// One independent COPE sending direction. The caller owns b and the PRF
// workspace for the duration; the byte stream and counter order are unchanged.
func (m *mascot) copeCorrelation(b *mascotBase, x []*big.Int) ([]byte, []*big.Int, error) {
	f := m.s.field
	k, n := f.prime.BitLen(), len(x)
	values, weighted := make([]byte, n*k*f.width), make([]*big.Int, n)
	for h := 0; h < n; h++ {
		if b.counter == ^uint64(0) {
			clear(values)
			for _, v := range weighted {
				wipe(v)
			}
			return nil, nil, errors.New("MASCOT COPE counter exhausted")
		}
		sum := new(big.Int)
		for first := 0; first < k; first += 2 {
			labels := [4]ot.Label{b.copeSend[first][0], b.copeSend[first][1]}
			if first+1 < k {
				labels[2], labels[3] = b.copeSend[first+1][0], b.copeSend[first+1][1]
			}
			q := m.prf4(labels, b.counter)
			for j := 0; j < 2 && first+j < k; j++ {
				i := first + j
				zero, one := q[2*j], q[2*j+1]
				m.encodeInto(f.reduce(one.Sub(zero, one).Add(one, x[h])), values[(h*k+i)*f.width:(h*k+i+1)*f.width])
				sum.Add(sum, zero.Lsh(zero, uint(i)))
			}
		}
		weighted[h] = sum.Mod(sum, f.prime)
		b.counter++
	}
	return values, weighted, nil
}

// cope is MASCOT Protocol 1 Extend. Each call authenticates one owner's vector;
// only that owner sends correlations, while each peer uses its fixed MAC bits.
func (m *mascot) cope(source string, x []*big.Int, n int) ([]*big.Int, error) {
	s := m.s
	f := s.field
	k := f.prime.BitLen()
	out := map[string][]byte{}
	mac := make([]*big.Int, n)
	for i := range mac {
		mac[i] = new(big.Int)
		if s.owner == source {
			mac[i] = f.mul(x[i], s.alpha)
		}
	}
	if s.owner == source {
		type direction struct {
			peer     string
			data     []byte
			weighted []*big.Int
			err      error
		}
		results := make(chan direction, len(m.bases))
		var workers sync.WaitGroup
		jobs := make(chan string, len(m.bases))
		for peer := range m.bases {
			jobs <- peer
		}
		close(jobs)
		// At most two kernels per owner, under the process CPU allocation.
		// Each peer has a distinct base/counter and each worker its own PRF.
		if len(m.bases) == 1 {
			peer := <-jobs
			data, weighted, err := m.copeCorrelation(m.bases[peer], x)
			results <- direction{peer, data, weighted, err}
		} else {
			for i := 0; i < min(2, len(m.bases)); i++ {
				workers.Add(1)
				go func() {
					defer workers.Done()
					worker := &mascot{s: s}
					defer worker.clearPRF()
					for peer := range jobs {
						data, weighted, err := worker.copeCorrelation(m.bases[peer], x)
						results <- direction{peer, data, weighted, err}
					}
				}()
			}
		}
		var firstError error
		for range m.bases {
			r := <-results
			if r.err != nil {
				firstError = r.err
				continue
			}
			for h, v := range r.weighted {
				mac[h] = f.reduce(mac[h].Sub(mac[h], v))
				wipe(v)
			}
			out[r.peer] = r.data
		}
		workers.Wait()
		if firstError != nil {
			for _, v := range out {
				clear(v)
			}
			return nil, firstError
		}
	}
	incoming, err := m.peers("cope", out)
	if err != nil {
		return nil, err
	}
	if s.owner != source {
		b := m.bases[source]
		values := incoming[source]
		if e := m.validateVector(values, n*k); e != nil {
			return nil, e
		}
		var correction big.Int
		// Receiving and sending COPE directions need independent counters.
		counter := m.recvCounter[source]
		for h := 0; h < n; h++ {
			if counter == ^uint64(0) {
				return nil, errors.New("MASCOT COPE counter exhausted")
			}
			weighted := new(big.Int)
			for first := 0; first < k; first += 4 {
				var labels [4]ot.Label
				copy(labels[:], b.copeRecv[first:min(first+4, k)])
				q := m.prf4(labels, counter)
				for j := 0; j < 4 && first+j < k; j++ {
					i := first + j
					v := q[j]
					if s.alpha.Bit(i) == 1 {
						correction.SetBytes(values[(h*k+i)*f.width : (h*k+i+1)*f.width])
						v = f.reduce(v.Add(v, &correction))
					}
					weighted.Add(weighted, v.Lsh(v, uint(i)))
				}
			}
			mac[h] = f.reduce(mac[h].Add(mac[h], weighted.Mod(weighted, f.prime)))
			counter++
		}
		m.recvCounter[source] = counter
	}
	return mac, nil
}

// Validate every received element, including unused OT branches, before a
// streaming consumer reuses its integer workspace. Bytes and checks are the
// same as decode; no array of per-element big integers is retained.
func (m *mascot) validateVector(data []byte, n int) error {
	f := m.s.field
	if len(data) != n*f.width {
		return errors.New("MASCOT field-vector shape differs")
	}
	var x big.Int
	for i := 0; i < n; i++ {
		x.SetBytes(data[i*f.width : (i+1)*f.width])
		if x.Cmp(f.prime) >= 0 {
			return errors.New("noncanonical MPC residue")
		}
	}
	return nil
}

// Same canonical check and fixed-width bytes as Field.Encode, with a buffer
// owned by the current outgoing vector.
func (m *mascot) encodeInto(x *big.Int, out []byte) {
	f := m.s.field
	if len(out) != f.width || x == nil || x.Sign() < 0 || x.Cmp(f.prime) >= 0 {
		panic("noncanonical MPC residue")
	}
	x.FillBytes(out)
}

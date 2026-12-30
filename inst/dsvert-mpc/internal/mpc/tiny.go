package mpc

// Binary authenticated shares use the Tinier backend selected by MP-SPDZ for
// prime-field edaBits (FKOS15; see inst/docs/p5-binary.md). Bits are XOR
// shares; MACs are additive GF(2^128) shares. This is separate from prime-field
// PRandBit. The existing checked/padded OT and provisional relay are retained.
import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"

	checked "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"
	"github.com/markkurossi/mpc/ot"
	"golang.org/x/crypto/sha3"
)

type binaryValue struct {
	bit byte
	mac checked.CheckElement
}
type binaryOpening struct {
	bit byte
	mac checked.CheckElement
}
type tiny struct {
	m               *mascot
	key, productKey checked.CheckElement
	auth, product   *mascot
	pending         []binaryOpening
	triples         [][3]binaryValue
	serial          uint64
}

func binaryXOR(a, b binaryValue) binaryValue {
	return binaryValue{a.bit ^ b.bit, checked.CheckAdd(a.mac, b.mac)}
}
func binaryScale(a binaryValue, b byte) binaryValue {
	mask := uint64(0) - uint64(b)
	return binaryValue{a.bit & b, checked.CheckElement{Lo: a.mac.Lo & mask, Hi: a.mac.Hi & mask}}
}
func (t *tiny) public(b byte) binaryValue {
	out := binaryScale(binaryValue{0, t.key}, b)
	if t.m.s.owner == t.m.s.plan.Owners[0] {
		out.bit = b
	}
	return out
}
func randomBinary(n int) ([]byte, error) {
	b := make([]byte, n)
	_, e := rand.Read(b)
	for i := range b {
		b[i] &= 1
	}
	return b, e
}
func binaryPack(b []byte) []byte {
	out := make([]byte, (len(b)+7)/8)
	for i, v := range b {
		out[i/8] |= v << uint(i%8)
	}
	return out
}
func binaryUnpack(p []byte, n int) ([]byte, error) {
	if n < 1 || len(p) != (n+7)/8 || n%8 != 0 && p[len(p)-1]>>uint(n%8) != 0 {
		return nil, errors.New("invalid binary vector")
	}
	out := make([]byte, n)
	for i := range out {
		out[i] = (p[i/8] >> uint(i%8)) & 1
	}
	return out, nil
}
func binaryBytes(x checked.CheckElement) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint64(b, x.Lo)
	binary.LittleEndian.PutUint64(b[8:], x.Hi)
	return b
}
func binaryElement(b []byte) (checked.CheckElement, error) {
	if len(b) != 16 {
		return checked.CheckElement{}, errors.New("invalid binary MAC")
	}
	return checked.CheckElement{Lo: binary.LittleEndian.Uint64(b), Hi: binary.LittleEndian.Uint64(b[8:])}, nil
}
func (t *tiny) label(prefix string) string {
	t.serial++
	return fmt.Sprintf("tiny/%s/%d", prefix, t.serial)
}

func (m *mascot) binaryBackend() (*tiny, error) {
	if m.binary != nil {
		return m.binary, nil
	}
	t := &tiny{m: m}
	if m.s.plan.CheckBits != 40 {
		return nil, errors.New("binary triple table requires the 40-bit check profile")
	}
	ready := false
	defer func() {
		if !ready {
			t.clear()
		}
	}()
	for i := 0; i < 2; i++ {
		key, err := ot.NewLabel(rand.Reader)
		if err != nil {
			return nil, err
		}
		link := &mascot{s: m.s, transport: m.transport, journal: m.journal}
		if err = link.setupBases(&key); err != nil {
			return nil, err
		}
		if i == 0 {
			t.key = checked.CheckLabel(key)
			t.auth = link
		} else {
			t.productKey = checked.CheckLabel(key)
			t.product = link
		}
	}
	// Figure 6 Initialize: 128 fresh random dummy values for each correlation.
	for _, item := range []struct {
		link *mascot
		key  checked.CheckElement
	}{{t.auth, t.key}, {t.product, t.productKey}} {
		own, err := randomBinary(128)
		if err != nil {
			return nil, err
		}
		shared, err := t.authenticateWith(item.link, item.key, own)
		clear(own)
		if err != nil {
			return nil, err
		}
		if _, err = t.open(shared); err != nil {
			return nil, err
		}
		if err = t.checkWith(item.key); err != nil {
			return nil, err
		}
	}
	m.binary = t
	ready = true
	return t, nil
}

// cot returns raw checked correlations, before hashing. Each link has the
// same fixed sender delta for every peer; every invocation has a fresh domain.
func (t *tiny) cot(link *mascot, own []byte) (map[string][]ot.Label, map[string][]ot.Label, error) {
	choices := make([]bool, len(own))
	for i, b := range own {
		if b > 1 {
			return nil, nil, errors.New("invalid local bit")
		}
		choices[i] = b == 1
	}
	defer clear(choices)
	domain := fmt.Sprintf("tiny/%x/%s/%s", t.m.s.online.digest, t.m.s.online.batch, t.label("cot"))
	out := map[string][]byte{}
	recv := map[string][]ot.Label{}
	for peer, b := range link.bases {
		labels, u, check, err := checked.ExtendReceiver(b.wires, choices, len(choices), "tiny", domain+"/"+peer+"/"+t.m.s.owner)
		if err != nil {
			return nil, nil, err
		}
		recv[peer] = labels
		out[peer] = marshal(otRequest{u, check})
	}
	incoming, err := link.peers("tiny-checked-ot", out)
	if err != nil {
		return nil, nil, err
	}
	sent := map[string][]ot.Label{}
	for peer, b := range link.bases {
		var req otRequest
		if err = json.Unmarshal(incoming[peer], &req); err != nil {
			return nil, nil, err
		}
		sent[peer], err = checked.ExtendSender(b.labels, b.delta, req.U, len(choices), len(choices), "tiny", domain+"/"+t.m.s.owner+"/"+peer, req.Check)
		if err != nil {
			return nil, nil, err
		}
	}
	return sent, recv, nil
}
func (t *tiny) authenticateWith(link *mascot, key checked.CheckElement, own []byte) ([]binaryValue, error) {
	send, recv, err := t.cot(link, own)
	if err != nil {
		return nil, err
	}
	out := make([]binaryValue, len(own))
	for i, b := range own {
		out[i] = binaryScale(binaryValue{1, key}, b)
		for peer := range send {
			out[i].mac = checked.CheckAdd(out[i].mac, checked.CheckAdd(checked.CheckLabel(send[peer][i]), checked.CheckLabel(recv[peer][i])))
		}
	}
	for peer := range send {
		clear(send[peer])
		clear(recv[peer])
	}
	return out, nil
}
func (t *tiny) authenticate(own []byte) ([]binaryValue, error) {
	return t.authenticateWith(t.auth, t.key, own)
}

func (t *tiny) open(values []binaryValue) ([]byte, error) {
	own := make([]byte, len(values))
	for i, v := range values {
		own[i] = v.bit
	}
	messages, err := t.m.s.exchange(t.label("open"), binaryPack(own))
	clear(own)
	if err != nil {
		return nil, err
	}
	opened := make([]byte, len(values))
	for _, peer := range t.m.s.plan.Owners {
		bits, err := binaryUnpack(messages[peer], len(values))
		if err != nil {
			return nil, t.m.s.fail(err)
		}
		for i, b := range bits {
			opened[i] ^= b
		}
		clear(bits)
	}
	// Echo the opened batch before any MAC challenge, as in the arithmetic lane.
	digest := sha256.Sum256(binaryPack(opened))
	echoes, err := t.m.s.exchange(t.label("echo"), digest[:])
	if err != nil {
		return nil, err
	}
	for _, peer := range t.m.s.plan.Owners {
		if !bytes.Equal(echoes[peer], digest[:]) {
			return nil, t.m.s.fail(errors.New("binary opening views differ"))
		}
	}
	first := len(t.pending)
	t.pending = append(t.pending, make([]binaryOpening, len(values))...)
	for i, v := range values {
		t.pending[first+i] = binaryOpening{opened[i], v.mac}
	}
	return opened, nil
}
func (t *tiny) coins(label string) (io.Reader, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	defer clear(seed)
	parts, err := t.m.s.commitOpen(t.label(label), seed)
	if err != nil {
		return nil, err
	}
	joint := make([]byte, 32)
	for _, peer := range t.m.s.plan.Owners {
		if len(parts[peer]) != 32 {
			return nil, errors.New("invalid binary coin")
		}
		for i, b := range parts[peer] {
			joint[i] ^= b
		}
	}
	h := sha3.NewShake256()
	h.Write([]byte("dsVert Tinier coins v1"))
	h.Write(t.m.s.online.digest[:])
	h.Write(joint)
	clear(joint)
	return h, nil
}
func (t *tiny) checkWith(key checked.CheckElement) error {
	if len(t.pending) == 0 {
		return nil
	}
	coins, err := t.coins("mac-seed")
	if err != nil {
		return err
	}
	var sum checked.CheckElement
	var buffer [16]byte
	buf := buffer[:]
	for _, v := range t.pending {
		if _, err = io.ReadFull(coins, buf); err != nil {
			return err
		}
		r, _ := binaryElement(buf)
		residual := checked.CheckAdd(v.mac, binaryScale(binaryValue{0, key}, v.bit).mac)
		sum = checked.CheckAdd(sum, checked.CheckMul(r, residual))
	}
	residuals, err := t.m.s.commitOpen(t.label("mac-residual"), binaryBytes(sum))
	if err != nil {
		return err
	}
	sum = checked.CheckElement{}
	for _, peer := range t.m.s.plan.Owners {
		v, e := binaryElement(residuals[peer])
		if e != nil {
			return t.m.s.fail(e)
		}
		sum = checked.CheckAdd(sum, v)
	}
	if sum != (checked.CheckElement{}) {
		return t.m.s.fail(errors.New("binary MAC check failed"))
	}
	acks, err := t.m.s.exchange(t.label("mac-ack"), []byte{1})
	if err != nil {
		return err
	}
	for _, peer := range t.m.s.plan.Owners {
		if !bytes.Equal(acks[peer], []byte{1}) {
			return t.m.s.fail(errors.New("binary MAC acknowledgement missing"))
		}
	}
	clear(t.pending)
	t.pending = nil
	return nil
}
func (t *tiny) check() error { return t.checkWith(t.key) }
func (t *tiny) permute(n int) ([]int, error) {
	coins, err := t.coins("permutation")
	if err != nil {
		return nil, err
	}
	p := make([]int, n)
	for i := range p {
		p[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j, err := rand.Int(coins, big.NewInt(int64(i+1)))
		if err != nil {
			return nil, err
		}
		p[i], p[j.Int64()] = p[j.Int64()], p[i]
	}
	return p, nil
}
func (t *tiny) clear() {
	for _, link := range []*mascot{t.auth, t.product} {
		if link != nil {
			for _, b := range link.bases {
				clear(b.wires)
				clear(b.labels)
				b.delta = ot.Label{}
			}
			link.bases = nil
		}
	}
	clear(t.pending)
	clear(t.triples)
	*t = tiny{}
}

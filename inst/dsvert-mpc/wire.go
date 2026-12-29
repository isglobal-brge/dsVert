package main

// Binary relay framing avoids recursively base64-encoding ciphertext bytes.
// The authenticated-data construction and all expected packet fields stay in
// federation.go; this file only represents those same fields on the wire.
import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"unicode/utf8"

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

var packetMagic = []byte("dsVert packet 3\x00")
var crossMagic = []byte("dsVert cross 3\x00")

type wireWriter []byte

func (w *wireWriter) number(n uint64) { *w = binary.BigEndian.AppendUint64(*w, n) }
func (w *wireWriter) raw(b []byte) {
	if b == nil {
		w.number(0)
		return
	}
	w.number(uint64(len(b)) + 1)
	*w = append(*w, b...)
}
func (w *wireWriter) grid(v [][]byte) {
	if v == nil {
		w.number(0)
		return
	}
	w.number(uint64(len(v)) + 1)
	for _, b := range v {
		w.raw(b)
	}
}
func (w *wireWriter) cube(v [][][]byte) {
	if v == nil {
		w.number(0)
		return
	}
	w.number(uint64(len(v)) + 1)
	for _, b := range v {
		w.grid(b)
	}
}
func (w *wireWriter) key(k xsum.KeyLane) { w.raw(k.Public); w.cube(k.Packing) }

type wireReader struct {
	data []byte
	err  error
}

func (r *wireReader) number() uint64 {
	if r.err != nil || len(r.data) < 8 {
		r.err = errors.New("Invalid binary relay message")
		return 0
	}
	n := binary.BigEndian.Uint64(r.data[:8])
	r.data = r.data[8:]
	return n
}
func (r *wireReader) raw() []byte {
	n := r.number()
	if r.err != nil || n == 0 {
		return nil
	}
	n--
	if n > uint64(len(r.data)) {
		r.err = errors.New("Invalid binary relay field length")
		return nil
	}
	b := r.data[:int(n)]
	r.data = r.data[int(n):]
	return b
}
func (r *wireReader) count() (int, bool) {
	n := r.number()
	if r.err != nil || n == 0 {
		return 0, false
	}
	n--
	// Each following element has at least one eight-byte length field.
	if n > uint64(len(r.data)/8) {
		r.err = errors.New("Invalid binary relay array length")
		return 0, false
	}
	return int(n), true
}
func (r *wireReader) grid() [][]byte {
	n, present := r.count()
	if !present {
		return nil
	}
	v := make([][]byte, n)
	for i := range v {
		v[i] = r.raw()
	}
	return v
}
func (r *wireReader) cube() [][][]byte {
	n, present := r.count()
	if !present {
		return nil
	}
	v := make([][][]byte, n)
	for i := range v {
		v[i] = r.grid()
	}
	return v
}
func (r *wireReader) key() xsum.KeyLane { return xsum.KeyLane{Public: r.raw(), Packing: r.cube()} }
func (r *wireReader) end() error {
	if r.err != nil {
		return r.err
	}
	if len(r.data) != 0 {
		return errors.New("Trailing data in binary relay message")
	}
	return nil
}

func packetToken(p packet) string {
	w := wireWriter(append([]byte(nil), packetMagic...))
	w.raw([]byte(p.Sender))
	w.raw([]byte(p.Recipient))
	w.raw([]byte(p.Step))
	w.number(p.Number)
	w.raw(p.Nonce)
	w.raw(p.Data)
	return base64.RawURLEncoding.EncodeToString(w)
}
func readPacket(encoded string, p *packet) error {
	b, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || !bytes.HasPrefix(b, packetMagic) {
		return errors.New("Invalid protocol packet; all servers must use the same wire version")
	}
	r := wireReader{data: b[len(packetMagic):]}
	p.Sender = string(r.raw())
	p.Recipient = string(r.raw())
	p.Step = string(r.raw())
	p.Number = r.number()
	p.Nonce = r.raw()
	p.Data = r.raw()
	if !utf8.ValidString(p.Sender) || !utf8.ValidString(p.Recipient) || !utf8.ValidString(p.Step) {
		return errors.New("Invalid protocol packet text")
	}
	return r.end()
}

func crossBinary(value interface{}) ([]byte, bool) {
	w := wireWriter(append([]byte(nil), crossMagic...))
	switch v := value.(type) {
	case chainKeyMessage:
		w.number(6)
		w.raw([]byte(v.Generation))
		keys, _ := crossBinary(v.Keys)
		w.raw(keys)
	case rowKeyLaneMessage:
		w.number(7)
		w.raw([]byte(v.Generation))
		w.number(uint64(v.Lane))
		keys, _ := crossBinary(v.Keys)
		w.raw(keys)
	case xsum.KeyLane:
		w.number(1)
		w.key(v)
	case xsum.Keys:
		w.number(2)
		if v == nil {
			w.number(0)
		} else {
			w.number(uint64(len(v)) + 1)
			for _, k := range v {
				w.key(k)
			}
		}
	case xsum.Upload:
		w.number(3)
		w.number(v.ID)
		w.grid(v.Main)
		w.grid(v.Check)
	case xsum.ChainPacket:
		w.number(5)
		names := make([][]byte, len(v.Names))
		for i, name := range v.Names {
			names[i] = []byte(name)
		}
		w.grid(names)
		w.number(uint64(v.Level))
		w.number(uint64(len(v.Scale)) + 1)
		for _, scale := range v.Scale {
			w.number(scale)
		}
		w.cube(v.Main)
		w.cube(v.Check)
		w.raw([]byte(v.SeedOwner))
		w.number(v.SeedID)
	case xsum.Request:
		w.number(4)
		w.grid(v.Main)
		w.grid(v.Check)
		w.cube(v.DirectMain)
		w.cube(v.DirectCheck)
	default:
		return nil, false
	}
	return w, true
}
func readCrossBinary(data []byte, value interface{}) (bool, error) {
	kind := uint64(0)
	switch value.(type) {
	case *chainKeyMessage:
		kind = 6
	case *rowKeyLaneMessage:
		kind = 7
	case *xsum.KeyLane:
		kind = 1
	case *xsum.Keys:
		kind = 2
	case *xsum.Upload:
		kind = 3
	case *xsum.Request:
		kind = 4
	case *xsum.ChainPacket:
		kind = 5
	default:
		return false, nil
	}
	if !bytes.HasPrefix(data, crossMagic) {
		return true, errors.New("Invalid cross-sum wire version")
	}
	r := wireReader{data: data[len(crossMagic):]}
	if r.number() != kind {
		return true, errors.New("Unexpected cross-sum wire type")
	}
	switch v := value.(type) {
	case *chainKeyMessage:
		v.Generation = string(r.raw())
		if _, err := readCrossBinary(r.raw(), &v.Keys); err != nil {
			return true, err
		}
	case *rowKeyLaneMessage:
		v.Generation = string(r.raw())
		v.Lane = int(r.number())
		if _, err := readCrossBinary(r.raw(), &v.Keys); err != nil {
			return true, err
		}
	case *xsum.KeyLane:
		*v = r.key()
	case *xsum.Keys:
		n, present := r.count()
		if present {
			*v = make(xsum.Keys, n)
			for i := range *v {
				(*v)[i] = r.key()
			}
		} else {
			*v = nil
		}
	case *xsum.Upload:
		v.ID = r.number()
		v.Main = r.grid()
		v.Check = r.grid()
	case *xsum.ChainPacket:
		names := r.grid()
		v.Names = make([]string, len(names))
		for i, name := range names {
			v.Names[i] = string(name)
			if !utf8.Valid(name) {
				return true, errors.New("Invalid chain key text")
			}
		}
		v.Level = int(r.number())
		count, _ := r.count()
		v.Scale = make([]uint64, count)
		for i := range v.Scale {
			v.Scale[i] = r.number()
		}
		v.Main = r.cube()
		v.Check = r.cube()
		v.SeedOwner = string(r.raw())
		v.SeedID = r.number()
		if !utf8.ValidString(v.SeedOwner) {
			return true, errors.New("Invalid chain seed text")
		}
	case *xsum.Request:
		v.Main = r.grid()
		v.Check = r.grid()
		v.DirectMain = r.cube()
		v.DirectCheck = r.cube()
	}
	return true, r.end()
}

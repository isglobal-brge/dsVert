package ot

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"github.com/markkurossi/mpc/ot"
)

const Security = iknpK

// Raw bindings are retained for historical kernel test oracles only. Runtime
// consumers use the padded ExtendReceiver/ExtendSender or ReceiverTile APIs.
var (
	RandomBaseWires     = iknpRandomBaseWires
	ReceiverExtend      = iknpReceiverExtend
	SenderLabels        = iknpSenderLabels
	Pad                 = iknpPad
	ReceiverCheck       = iknpReceiverKOSCheck
	VerifyCheck         = iknpSenderKOSVerify
	EncodeCheck         = iknpKOSEncode
	DecodeCheckRequired = iknpKOSDecodeRequired
)

// PaddingRows follows KOS15 Figure 7: kappa + s, with s = 64.
// Every public extension call includes these rows; they never become usable OTs.
const PaddingRows = Security + 64

// ReceiverTile retains only the random padding and a binding to one tile. It
// supports PSImple's deterministic regeneration within that same execution.
// It must never be serialized or reused in another execution.
type ReceiverTile struct {
	padding [PaddingRows / 8]byte
	binding [32]byte
	bound   bool
	valid   bool
}

func NewReceiverTile() (*ReceiverTile, error) {
	t := &ReceiverTile{valid: true}
	_, err := rand.Read(t.padding[:])
	return t, err
}

func (t *ReceiverTile) extend(wires []ot.Wire, choices []bool, domain string) ([]ot.Label, []bool, []byte, error) {
	if t == nil || !t.valid || len(wires) != Security || len(choices) == 0 || domain == "" || MatrixBytes(len(choices)) == 0 {
		return nil, nil, nil, errors.New("invalid OT extension shape or domain")
	}
	h := sha256.New()
	h.Write([]byte(domain))
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(choices)))
	h.Write(n[:])
	h.Write(iknpPackChoiceChunk(choices, (len(choices)+7)/8))
	var binding [32]byte
	copy(binding[:], h.Sum(nil))
	if t.bound && t.binding != binding {
		return nil, nil, nil, errors.New("OT tile cannot be reused for different choices or domain")
	}
	t.binding, t.bound = binding, true
	all := make([]bool, len(choices)+PaddingRows)
	copy(all, choices)
	for i := 0; i < PaddingRows; i++ {
		all[len(choices)+i] = t.padding[i/8]>>uint(i%8)&1 == 1
	}
	labels, u, err := iknpReceiverExtend(wires, all, domain)
	return labels, all, u, err
}

func discardPadding(labels []ot.Label, n int) []ot.Label {
	clear(labels[n:])
	return labels[:n:n]
}

func (t *ReceiverTile) Extend(wires []ot.Wire, choices []bool, batch int, kind, domain string) ([]ot.Label, []byte, string, error) {
	if batch < 1 || kind == "" {
		return nil, nil, "", errors.New("invalid OT extension batch")
	}
	labels, all, u, err := t.extend(wires, choices, domain)
	defer clear(all)
	if err != nil {
		return nil, nil, "", err
	}
	x, v := iknpReceiverKOSCheck(labels, all, u, batch, kind, domain)
	return discardPadding(labels, len(choices)), u, iknpKOSEncode(x, v), nil
}

func ExtendReceiver(wires []ot.Wire, choices []bool, batch int, kind, domain string) ([]ot.Label, []byte, string, error) {
	tile, err := NewReceiverTile()
	if err != nil {
		return nil, nil, "", err
	}
	defer tile.Clear()
	return tile.Extend(wires, choices, batch, kind, domain)
}

func (t *ReceiverTile) Clear() {
	if t != nil {
		*t = ReceiverTile{}
	}
}

// Regenerate returns real receiver labels and real matrix rows only. The tile
// binding prevents regeneration for a different choice vector or domain.
func (t *ReceiverTile) Regenerate(wires []ot.Wire, choices []bool, domain string) ([]ot.Label, []ot.Label, error) {
	if t == nil || !t.bound {
		return nil, nil, errors.New("OT tile has not been extended")
	}
	labels, all, u, err := t.extend(wires, choices, domain)
	defer clear(all)
	if err != nil {
		return nil, nil, err
	}
	rows, err := MatrixRows(u, len(choices))
	return discardPadding(labels, len(choices)), rows, err
}

// MatrixBytes is the padded matrix size, excluding the 32-byte opener.
func MatrixBytes(count int) int {
	if count < 1 || count > int(^uint(0)>>1)/Security*8-PaddingRows-7 {
		return 0
	}
	return ((count + PaddingRows + 7) / 8) * Security
}

func MatrixRows(u []byte, count int) ([]ot.Label, error) {
	if MatrixBytes(count) == 0 || len(u) != MatrixBytes(count) {
		return nil, errors.New("invalid OT matrix shape")
	}
	all := count + PaddingRows
	rows := make([]ot.Label, all)
	pos := 0
	for ofs := 0; ofs < all; ofs += iknpChunkRows {
		n := min(iknpChunkRows, all-ofs)
		width := (n + 7) / 8
		iknpCreateLabels(rows[ofs:], u[pos:pos+Security*width], width)
		pos += Security * width
	}
	return discardPadding(rows, count), nil
}

// SenderPRGRows regenerates the sender's local PRG output for PSImple's
// checked resend path. It accepts no peer matrix and exposes no unchecked OTs.
func SenderPRGRows(base []ot.Label, delta ot.Label, count int, domain string) ([]ot.Label, error) {
	if len(base) != Security || MatrixBytes(count) == 0 || domain == "" {
		return nil, errors.New("invalid OT PRG shape")
	}
	labels, err := iknpSenderLabels(base, delta, make([]byte, MatrixBytes(count)), count+PaddingRows, domain)
	if err != nil {
		return nil, err
	}
	return discardPadding(labels, count), nil
}

func ExtendSender(base []ot.Label, increment ot.Label, u []byte, count, batch int, kind, domain, check string) ([]ot.Label, error) {
	if len(base) != Security || MatrixBytes(count) == 0 || batch < 1 || kind == "" || domain == "" {
		return nil, errors.New("invalid OT extension shape or domain")
	}
	x, t, err := iknpKOSDecodeRequired(check)
	if err != nil {
		return nil, err
	}
	labels, err := iknpSenderLabels(base, increment, u, count+PaddingRows, domain)
	if err != nil {
		return nil, err
	}
	if !iknpSenderKOSVerify(labels, increment, u, batch, kind, domain, x, t) {
		clear(labels)
		return nil, errors.New("OT consistency check failed")
	}
	return discardPadding(labels, count), nil
}

// Field-kernel bindings retain existing test oracles. These are binary OT
// check elements, distinct from the MPC prime field.
type CheckElement = gfElem

var (
	CheckSeed        = iknpKOSSeed
	CheckWeight      = iknpKOSChi
	CheckAdd         = gfAdd
	CheckMul         = gfMul
	CheckMulPortable = gfMulPortable
	CheckLabel       = labelToGf
)

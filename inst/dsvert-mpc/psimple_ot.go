package main

// The only place where people matching calls dsVert's OT extension
// (k2_iknp_ot.go with the KOS consistency check of k2_iknp_kos.go). When those
// kernels move to internal/ot, only this file changes.
//
// Random OTs, 128-bit strings: 128 base OTs per execution (Chou-Orlandi, roles
// reversed as in IKNP), then the extension in tiles. Every tile carries 192
// extra rows with random choice bits (kappa + 64), checked with the tile and
// then dropped, so that the KOS openers say nothing about the real choice bits
// (Keller, Orsini, Scholl, CRYPTO 2015, Figure 7). The receiver's string for
// OT j is H(t_j, j, c_j), the sender's are H(q_j, j, 0) and H(q_j + Delta, j, 1).

import (
	"crypto/elliptic"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/markkurossi/mpc/ot"
)

const (
	psiTileRows   = 1 << 16
	psiKOSPadding = 192
)

type psiBaseReceiver struct {
	setup ot.COSenderSetup
	wires []ot.Wire
}

type psiBaseSender struct {
	delta  ot.Label
	bundle ot.COChoiceBundle
	base   []ot.Label
}

func psiPoint33(x, y *big.Int) []byte { return elliptic.MarshalCompressed(ellipticP256(), x, y) }

func psiReadPoint(b []byte) (*big.Int, *big.Int, error) {
	x, y := elliptic.UnmarshalCompressed(ellipticP256(), b)
	if x == nil {
		return nil, nil, errors.New("Invalid base OT point")
	}
	return x, y, nil
}

// Extension receiver: base OT sender setup (message 1).
func psiBaseStart() (*psiBaseReceiver, []byte, error) {
	setup, err := ot.GenerateCOSenderSetup(crand.Reader, ellipticP256())
	if err != nil {
		return nil, nil, err
	}
	wires, err := iknpRandomBaseWires()
	if err != nil {
		return nil, nil, err
	}
	return &psiBaseReceiver{setup, wires}, psiPoint33(setup.Ax, setup.Ay), nil
}

// Extension sender: its global secret Delta selects the base OTs (message 2).
func psiBaseChoose(message []byte) (*psiBaseSender, []byte, error) {
	if len(message) != 33 {
		return nil, nil, errors.New("Invalid base OT setup")
	}
	ax, ay, err := psiReadPoint(message)
	if err != nil {
		return nil, nil, err
	}
	delta, err := ot.NewLabel(crand.Reader)
	if err != nil {
		return nil, nil, err
	}
	bits := make([]bool, iknpK)
	for i := range bits {
		bits[i] = delta.Bit(i) == 1
	}
	bundle, points, err := ot.BuildCOChoices(crand.Reader, ellipticP256(), ax, ay, bits)
	if err != nil {
		return nil, nil, err
	}
	out := make([]byte, 0, 33*iknpK)
	for _, p := range points {
		out = append(out, psiPoint33(p.X, p.Y)...)
	}
	return &psiBaseSender{delta: delta, bundle: bundle}, out, nil
}

// Extension receiver: both labels of every base OT, encrypted (message 3).
func (r *psiBaseReceiver) encrypt(message []byte) ([]byte, error) {
	if len(message) != 33*iknpK {
		return nil, errors.New("Invalid base OT choices")
	}
	points := make([]ot.ECPoint, iknpK)
	for i := range points {
		x, y, err := psiReadPoint(message[33*i : 33*i+33])
		if err != nil {
			return nil, err
		}
		points[i] = ot.ECPoint{X: x, Y: y}
	}
	ct, err := ot.EncryptCOCiphertexts(ellipticP256(), r.setup, points, r.wires)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 32*iknpK)
	for _, c := range ct {
		out = append(append(out, c.Zero[:]...), c.One[:]...)
	}
	return out, nil
}

func (s *psiBaseSender) finish(message []byte) error {
	if len(message) != 32*iknpK {
		return errors.New("Invalid base OT ciphertexts")
	}
	ct := make([]ot.LabelCiphertext, iknpK)
	for i := range ct {
		copy(ct[i].Zero[:], message[32*i:32*i+16])
		copy(ct[i].One[:], message[32*i+16:32*i+32])
	}
	labels, err := ot.DecryptCOCiphertexts(ellipticP256(), s.bundle, ct)
	if err != nil || len(labels) != iknpK {
		return errors.New("Invalid base OT ciphertexts")
	}
	s.base = labels
	s.bundle = ot.COChoiceBundle{}
	return nil
}

// psiTileLength is the size of one extension message for a tile of rows real
// OTs (the extension matrix with its padding, then the 32-byte KOS opener).
func psiTileLength(rows int) int {
	rows += psiKOSPadding
	full := rows / iknpChunkRows
	rest := rows % iknpChunkRows
	return iknpK*(full*iknpChunkByteRows+(rest+7)/8) + 32
}

// Receiver side of one tile: choices holds the tile's real choice bits followed
// by its psiKOSPadding random ones. Returns the labels t_j of the real rows and
// the message for the sender.
func psiExtendTile(r *psiBaseReceiver, choices []bool, domain string) ([]ot.Label, []byte, error) {
	labels, u, err := iknpReceiverExtend(r.wires, choices, domain)
	if err != nil {
		return nil, nil, err
	}
	x, t := iknpReceiverKOSCheck(labels, choices, u, len(choices), "psimple", domain)
	var check [32]byte
	binary.LittleEndian.PutUint64(check[0:], x.lo)
	binary.LittleEndian.PutUint64(check[8:], x.hi)
	binary.LittleEndian.PutUint64(check[16:], t.lo)
	binary.LittleEndian.PutUint64(check[24:], t.hi)
	return labels[:len(choices)-psiKOSPadding], append(u, check[:]...), nil
}

// The receiver's labels of a tile again, from its own seeds (the extension is
// deterministic; the opener is not needed twice).
func psiTileLabels(r *psiBaseReceiver, choices []bool, domain string) ([]ot.Label, error) {
	labels, _, err := iknpReceiverExtend(r.wires, choices, domain)
	if err != nil {
		return nil, err
	}
	return labels[:len(choices)-psiKOSPadding], nil
}

// Sender side of one tile: the labels q_j of the real rows, after the KOS
// check of the whole tile.
func psiCheckTile(s *psiBaseSender, message []byte, rows int, domain string) ([]ot.Label, error) {
	if s.base == nil || len(message) != psiTileLength(rows) {
		return nil, errors.New("Invalid OT extension tile")
	}
	u, check := message[:len(message)-32], message[len(message)-32:]
	all := rows + psiKOSPadding
	labels, err := iknpSenderLabels(s.base, s.delta, u, all, domain)
	if err != nil {
		return nil, errors.New("Invalid OT extension tile")
	}
	x := gfElem{binary.LittleEndian.Uint64(check[0:]), binary.LittleEndian.Uint64(check[8:])}
	t := gfElem{binary.LittleEndian.Uint64(check[16:]), binary.LittleEndian.Uint64(check[24:])}
	if !iknpSenderKOSVerify(labels, s.delta, u, all, "psimple", domain, x, t) {
		return nil, errors.New("The OT extension consistency check failed")
	}
	return labels[:rows], nil
}

// The rows u_j of a tile's extension matrix (its message without the opener),
// transposed with the kernel's own layout: bit i of row j is column i.
func psiRowsOfU(u []byte, rows int) []ot.Label {
	all := rows + psiKOSPadding
	out := make([]ot.Label, all)
	pos := 0
	for ofs := 0; ofs < all; ofs += iknpChunkRows {
		n := min(iknpChunkRows, all-ofs)
		byteRows := (n + 7) / 8
		iknpCreateLabels(out[ofs:], u[pos:pos+iknpK*byteRows], byteRows)
		pos += iknpK * byteRows
	}
	return out[:rows]
}

// The receiver's labels and matrix rows of a tile, regenerated from its seeds.
func psiTileReceiver(r *psiBaseReceiver, choices []bool, domain string) ([]ot.Label, []ot.Label, error) {
	labels, u, err := iknpReceiverExtend(r.wires, choices, domain)
	if err != nil {
		return nil, nil, err
	}
	rows := len(choices) - psiKOSPadding
	return labels[:rows], psiRowsOfU(u, rows), nil
}

// The sender's PRG rows g_j of a tile (its labels for an all-zero matrix), so
// that q_j = g_j + (u_j AND Delta) for rows u_j it receives again.
func psiSenderTileG(s *psiBaseSender, rows int, domain string) ([]ot.Label, error) {
	zero := make([]byte, psiTileLength(rows)-32)
	g, err := iknpSenderLabels(s.base, s.delta, zero, rows+psiKOSPadding, domain)
	if err != nil {
		return nil, err
	}
	return g[:rows], nil
}

func psiSenderOneOfRow(s *psiBaseSender, g, u ot.Label, j int) ot.Label {
	q := ot.Label{D0: g.D0 ^ (u.D0 & s.delta.D0), D1: g.D1 ^ (u.D1 & s.delta.D1)}
	return psiSenderOne(s, q, j)
}

// GF(2^128) of the KOS check, for the sender's fingerprints of re-sent rows.
type psiField = gfElem

func psiMul(a, b psiField) psiField { return gfMul(a, b) }
func psiAdd(a, b psiField) psiField { return gfAdd(a, b) }
func psiGF(l ot.Label) psiField     { return labelToGf(l) }

// Random OT strings.
func psiReceiverString(t ot.Label, j int, choice bool) ot.Label {
	if choice {
		return iknpPad(t, j, 1)
	}
	return iknpPad(t, j, 0)
}

func psiSenderZero(q ot.Label, j int) ot.Label { return iknpPad(q, j, 0) }

func psiSenderOne(s *psiBaseSender, q ot.Label, j int) ot.Label {
	q.Xor(s.delta)
	return iknpPad(q, j, 1)
}

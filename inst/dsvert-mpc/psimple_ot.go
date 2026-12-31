package main

// People matching uses the shared padded extension in internal/ot.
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
	"encoding/base64"
	"errors"
	checked "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"
	"math/big"

	"github.com/markkurossi/mpc/ot"
)

const psiTileRows = 1 << 16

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
	wires, err := checked.RandomBaseWires()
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
	bits := make([]bool, checked.Security)
	for i := range bits {
		bits[i] = delta.Bit(i) == 1
	}
	bundle, points, err := ot.BuildCOChoices(crand.Reader, ellipticP256(), ax, ay, bits)
	if err != nil {
		return nil, nil, err
	}
	out := make([]byte, 0, 33*checked.Security)
	for _, p := range points {
		out = append(out, psiPoint33(p.X, p.Y)...)
	}
	return &psiBaseSender{delta: delta, bundle: bundle}, out, nil
}

// Extension receiver: both labels of every base OT, encrypted (message 3).
func (r *psiBaseReceiver) encrypt(message []byte) ([]byte, error) {
	if len(message) != 33*checked.Security {
		return nil, errors.New("Invalid base OT choices")
	}
	points := make([]ot.ECPoint, checked.Security)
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
	out := make([]byte, 0, 32*checked.Security)
	for _, c := range ct {
		out = append(append(out, c.Zero[:]...), c.One[:]...)
	}
	return out, nil
}

func (s *psiBaseSender) finish(message []byte) error {
	if len(message) != 32*checked.Security {
		return errors.New("Invalid base OT ciphertexts")
	}
	ct := make([]ot.LabelCiphertext, checked.Security)
	for i := range ct {
		copy(ct[i].Zero[:], message[32*i:32*i+16])
		copy(ct[i].One[:], message[32*i+16:32*i+32])
	}
	labels, err := ot.DecryptCOCiphertexts(ellipticP256(), s.bundle, ct)
	if err != nil || len(labels) != checked.Security {
		return errors.New("Invalid base OT ciphertexts")
	}
	s.base = labels
	s.bundle = ot.COChoiceBundle{}
	return nil
}

// psiTileLength is the size of one extension message for a tile of rows real
// OTs (the extension matrix with its padding, then the 32-byte KOS opener).
func psiTileLength(rows int) int { return checked.MatrixBytes(rows) + 32 }

func psiExtendTile(r *psiBaseReceiver, tile *checked.ReceiverTile, choices []bool, domain string) ([]ot.Label, []byte, error) {
	labels, u, check, err := tile.Extend(r.wires, choices, len(choices)+checked.PaddingRows, "psimple", domain)
	if err != nil {
		return nil, nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(check)
	return labels, append(u, raw...), err
}

func psiTileLabels(r *psiBaseReceiver, tile *checked.ReceiverTile, choices []bool, domain string) ([]ot.Label, error) {
	labels, _, err := tile.Regenerate(r.wires, choices, domain)
	return labels, err
}

func psiCheckTile(s *psiBaseSender, message []byte, rows int, domain string) ([]ot.Label, error) {
	if s.base == nil || len(message) != psiTileLength(rows) {
		return nil, errors.New("Invalid OT extension tile")
	}
	u, check := message[:len(message)-32], message[len(message)-32:]
	return checked.ExtendSender(s.base, s.delta, u, rows, rows+checked.PaddingRows, "psimple", domain, base64.StdEncoding.EncodeToString(check))
}

// Called only after psiCheckTile has accepted this same message and shape.
func psiRowsOfU(u []byte, rows int) []ot.Label {
	out, _ := checked.MatrixRows(u, rows)
	return out
}

func psiTileReceiver(r *psiBaseReceiver, tile *checked.ReceiverTile, choices []bool, domain string) ([]ot.Label, []ot.Label, error) {
	return tile.Regenerate(r.wires, choices, domain)
}

func psiSenderTileG(s *psiBaseSender, rows int, domain string) ([]ot.Label, error) {
	return checked.SenderPRGRows(s.base, s.delta, rows, domain)
}

func psiSenderOneOfRow(s *psiBaseSender, g, u ot.Label, j int) ot.Label {
	q := ot.Label{D0: g.D0 ^ (u.D0 & s.delta.D0), D1: g.D1 ^ (u.D1 & s.delta.D1)}
	return psiSenderOne(s, q, j)
}

// GF(2^128) of the KOS check, for the sender's fingerprints of re-sent rows.
type psiField = checked.CheckElement

func psiMul(a, b psiField) psiField { return checked.CheckMul(a, b) }
func psiAdd(a, b psiField) psiField { return checked.CheckAdd(a, b) }
func psiGF(l ot.Label) psiField     { return checked.CheckLabel(l) }

// Random OT strings.
func psiReceiverString(t ot.Label, j int, choice bool) ot.Label {
	if choice {
		return checked.Pad(t, j, 1)
	}
	return checked.Pad(t, j, 0)
}

func psiSenderZero(q ot.Label, j int) ot.Label { return checked.Pad(q, j, 0) }

func psiSenderOne(s *psiBaseSender, q ot.Label, j int) ot.Label {
	q.Xor(s.delta)
	return checked.Pad(q, j, 1)
}

// The current PSI adapter still uses the standard-library P-256 curve.
func ellipticP256() elliptic.Curve { return elliptic.P256() }

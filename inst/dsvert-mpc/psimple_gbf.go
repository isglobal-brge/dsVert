package main

// Garbled Bloom filters for PSImple (Appendix B of the paper): the filter's
// hash functions, its distinct index sets h*(x) (B.2), codewords (B.3) and the
// re-randomisation of a garbled filter over an owner's own items (B.1).

import (
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"slices"

	"github.com/markkurossi/mpc/ot"
)

// psiHash holds the k hash functions h_1..h_k: {0,1}* -> [N_BF] of one run.
// Modelled as random oracles, they are SHAKE256 of the coin-tossed seed and
// the item, read as 64-bit words with rejection, so every index is exactly
// uniform.
type psiHash struct {
	seed   [32]byte
	k, nbf int
}

func (h psiHash) indices(item []byte, out []uint32) []uint32 {
	x := sha3.NewSHAKE256()
	x.Write([]byte("dsVert PSImple filter hash v1\x00"))
	x.Write(h.seed[:])
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(item)))
	x.Write(n[:])
	x.Write(item)
	limit := ^uint64(0) - (^uint64(0)%uint64(h.nbf)+1)%uint64(h.nbf)
	out = out[:0]
	var w [8]byte
	for len(out) < h.k {
		x.Read(w[:])
		// Words above the largest multiple of N_BF are rejected.
		if v := binary.LittleEndian.Uint64(w[:]); v <= limit {
			out = append(out, uint32(v%uint64(h.nbf)))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

type psiBits []uint64

func newPSIBits(n int) psiBits   { return make(psiBits, (n+63)/64) }
func (b psiBits) get(i int) bool { return b[i>>6]>>(uint(i)&63)&1 == 1 }
func (b psiBits) set(i int)      { b[i>>6] |= 1 << (uint(i) & 63) }
func (b psiBits) put(i int, v bool) {
	if v {
		b.set(i)
	} else {
		b[i>>6] &^= 1 << (uint(i) & 63)
	}
}

// psiItems holds an owner's own items with their index sets.
type psiItems struct {
	offsets []int
	index   []uint32
}

func newPSIItems(h psiHash, items [][]byte) psiItems {
	s := psiItems{offsets: make([]int, 1, len(items)+1)}
	var buf []uint32
	for _, item := range items {
		buf = h.indices(item, buf)
		s.index = append(s.index, buf...)
		s.offsets = append(s.offsets, len(s.index))
	}
	return s
}
func (s psiItems) of(i int) []uint32 { return s.index[s.offsets[i]:s.offsets[i+1]] }
func (s psiItems) len() int          { return len(s.offsets) - 1 }

// Step 4 of Figure 5: the Bloom filter of the owner's items and n - n_i
// random dummy items.
func psiBloom(h psiHash, own psiItems, n int) (psiBits, error) {
	bf := newPSIBits(h.nbf)
	for i := 0; i < own.len(); i++ {
		for _, r := range own.of(i) {
			bf.set(int(r))
		}
	}
	dummy := make([]byte, 40)
	copy(dummy, "dummy\x00\x00\x00")
	var buf []uint32
	for i := own.len(); i < n; i++ {
		if _, err := crand.Read(dummy[8:]); err != nil {
			return nil, errors.New("Secure randomness is unavailable")
		}
		buf = h.indices(dummy, buf)
		for _, r := range buf {
			bf.set(int(r))
		}
	}
	return bf, nil
}

func psiCodeword(g []ot.Label, idx []uint32) ot.Label {
	var y ot.Label
	for _, r := range idx {
		y.Xor(g[r])
	}
	return y
}

// psiPRG is a fresh-keyed AES-CTR stream for bulk randomness.
type psiPRG struct{ s cipher.Stream }

func newPSIPRG() (*psiPRG, error) {
	var key [16]byte
	if _, err := crand.Read(key[:]); err != nil {
		return nil, errors.New("Secure randomness is unavailable")
	}
	b, _ := aes.NewCipher(key[:])
	clear(key[:])
	var iv [16]byte
	return &psiPRG{cipher.NewCTR(b, iv[:])}, nil
}

func (p *psiPRG) label() ot.Label {
	var b [16]byte
	p.s.XORKeyStream(b[:], b[:])
	var l ot.Label
	l.SetBytes(b[:])
	return l
}

// Algorithm ReRandGBF (B.1), in place: a uniformly random garbled filter that
// keeps the codewords of the owner's own items (no dummies).
func psiReRandomise(g []ot.Label, own psiItems) error {
	prg, err := newPSIPRG()
	if err != nil {
		return err
	}
	codewords := make([]ot.Label, own.len())
	for i := range codewords {
		codewords[i] = psiCodeword(g, own.of(i))
	}
	clear(g)
	filled := newPSIBits(len(g))
	for i := range codewords {
		final := -1
		share := codewords[i]
		for _, j := range own.of(i) {
			if !filled.get(int(j)) {
				if final == -1 {
					final = int(j)
					continue
				}
				g[j] = prg.label()
				filled.set(int(j))
			}
			share.Xor(g[j])
		}
		if final == -1 {
			return errors.New("The garbled filter could not be re-randomised; match people again")
		}
		g[final] = share
		filled.set(final)
	}
	for i := range g {
		if !filled.get(i) {
			g[i] = prg.label()
		}
	}
	return nil
}

// A zero share S_il, position by position: AES-128 under the seed, counter =
// position, so any tile can be produced on its own.
func psiShareTile(seed []byte, from int, out []ot.Label) {
	b, _ := aes.NewCipher(seed)
	var iv [16]byte
	binary.BigEndian.PutUint64(iv[8:], uint64(from))
	s := cipher.NewCTR(b, iv[:])
	buf := make([]byte, 16*len(out))
	s.XORKeyStream(buf, buf)
	for i := range out {
		var l ot.Label
		l.SetBytes(buf[16*i : 16*i+16])
		out[i].Xor(l)
	}
}

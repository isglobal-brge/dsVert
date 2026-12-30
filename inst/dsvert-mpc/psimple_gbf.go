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

// Step 4 of Figure 5: the Bloom filter of the owner's items and n - n_i
// random dummy items.
func psiBloom(h psiHash, items [][]byte, n int) (psiBits, error) {
	bf := newPSIBits(h.nbf)
	var buf []uint32
	for _, item := range items {
		buf = h.indices(item, buf)
		for _, r := range buf {
			bf.set(int(r))
		}
	}
	dummy := make([]byte, 40)
	copy(dummy, "dummy\x00\x00\x00")
	for i := len(items); i < n; i++ {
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

// psiFill is a non-leader's re-randomised filter (Algorithm ReRandGBF, B.1):
// the positions it draws at random take values of a freshly keyed AES PRF, so
// only one final share per own item is kept.
type psiFill struct {
	prf    cipher.Block
	pos    []uint32
	shares []ot.Label
}

func (f *psiFill) value(r uint32) ot.Label {
	var in, out [16]byte
	binary.BigEndian.PutUint32(in[12:], r)
	f.prf.Encrypt(out[:], in[:])
	var l ot.Label
	l.SetBytes(out[:])
	return l
}

func (f *psiFill) tile(from int, out []ot.Label) {
	for i := range out {
		out[i] = f.value(uint32(from + i))
	}
	k, _ := slices.BinarySearch(f.pos, uint32(from))
	for ; k < len(f.pos) && int(f.pos[k]) < from+len(out); k++ {
		out[int(f.pos[k])-from] = f.shares[k]
	}
}

func psiReRandomise(h psiHash, items [][]byte, codewords []ot.Label, nbf int) (*psiFill, error) {
	var key [16]byte
	if _, err := crand.Read(key[:]); err != nil {
		return nil, errors.New("Secure randomness is unavailable")
	}
	prf, _ := aes.NewCipher(key[:])
	clear(key[:])
	f := &psiFill{prf: prf}
	filled := newPSIBits(nbf)
	finals := make(map[uint32]ot.Label, len(items))
	var idx []uint32
	for i, item := range items {
		idx = h.indices(item, idx)
		final := -1
		share := codewords[i]
		for _, j := range idx {
			if !filled.get(int(j)) {
				if final == -1 {
					final = int(j)
					continue
				}
				filled.set(int(j))
				share.Xor(f.value(j))
			} else if v, ok := finals[j]; ok {
				share.Xor(v)
			} else {
				share.Xor(f.value(j))
			}
		}
		if final == -1 {
			return nil, errors.New("The garbled filter could not be re-randomised; match people again")
		}
		filled.set(final)
		finals[uint32(final)] = share
	}
	f.pos = make([]uint32, 0, len(finals))
	for r := range finals {
		f.pos = append(f.pos, r)
	}
	slices.Sort(f.pos)
	f.shares = make([]ot.Label, len(f.pos))
	for k, r := range f.pos {
		f.shares[k] = finals[r]
	}
	return f, nil
}

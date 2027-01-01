//go:build dsvert_p5_test

package cross

// K2-K3 guard primitives, copied into this tests-only adapter without
// changing Q or guard functions. All three holders remain independent.
import (
	"crypto/rand"
	"fmt"
	checked "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"
	"math/big"
	"testing"
)

type coxXorBits struct {
	share [3][]byte
	depth int
}
type coxXorWord []coxXorBits
type coxGmw struct {
	t                             *testing.T
	bases                         [3][3]coxBase
	nonce                         [32]byte
	serial, depth, ands, messages int
	bytes, baseBytes              uint64
}

func coxNewGMW(t *testing.T) *coxGmw {
	g := &coxGmw{t: t}
	if _, e := rand.Read(g.nonce[:]); e != nil {
		t.Fatal(e)
	}
	for a := 0; a < 3; a++ {
		for b := 0; b < 3; b++ {
			if a != b {
				g.bases[a][b] = coxNewBase(t)
				g.baseBytes += g.bases[a][b].bytes
			}
		}
	}
	// Piggyback the public session nonce on the first base-OT message to each peer.
	g.bytes = g.baseBytes + 2*32
	g.messages = 18
	return g
}
func coxZerosX(n int) coxXorBits {
	v := coxXorBits{}
	for o := range v.share {
		v.share[o] = make([]byte, n)
	}
	return v
}
func coxXorX(a, b coxXorBits) coxXorBits {
	v := coxZerosX(len(a.share[0]))
	v.depth = max(a.depth, b.depth)
	for o := range v.share {
		for i := range v.share[o] {
			v.share[o][i] = a.share[o][i] ^ b.share[o][i]
		}
	}
	return v
}
func coxNotX(a coxXorBits) coxXorBits {
	v := coxZerosX(len(a.share[0]))
	v.depth = a.depth
	for o := range v.share {
		copy(v.share[o], a.share[o])
	}
	for i := range v.share[0] {
		v.share[0][i] ^= 1
	}
	return v
}
func (g *coxGmw) and(a, b coxXorBits) coxXorBits {
	n := len(a.share[0])
	out := coxZerosX(n)
	out.depth = max(a.depth, b.depth) + 1
	g.depth = max(g.depth, out.depth)
	g.ands += n
	g.serial++
	for o := 0; o < 3; o++ {
		for i := 0; i < n; i++ {
			out.share[o][i] = a.share[o][i] & b.share[o][i]
		}
	}
	// Both directed bit OTs for each pair, K3. The extension's 192 padding
	// rows are checked and discarded in every tile, including the final tile.
	for sender := 0; sender < 3; sender++ {
		for receiver := 0; receiver < 3; receiver++ {
			if sender == receiver {
				continue
			}
			bs := g.bases[sender][receiver]
			for start := 0; start < n; start += 32768 {
				count := min(32768, n-start)
				choices := make([]bool, count)
				masks := make([]byte, count)
				if _, e := rand.Read(masks); e != nil {
					g.t.Fatal(e)
				}
				for i := range choices {
					choices[i] = b.share[receiver][start+i] != 0
					masks[i] &= 1
				}
				domain := fmt.Sprintf("guard-coxGmw/%x/%d/%d/%d/%d", g.nonce, sender, receiver, g.serial, start)
				recv, u, check, e := checked.ExtendReceiver(bs.wires, choices, count, "guard-coxGmw", domain)
				if e != nil {
					g.t.Fatal(e)
				}
				send, e := checked.ExtendSender(bs.selected, bs.delta, u, count, count, "guard-coxGmw", domain, check)
				if e != nil {
					g.t.Fatal(e)
				}
				// Two packed ciphertext bits per OT; no label-sized message padding.
				ciphertext := make([]byte, (2*count+7)/8)
				for i := 0; i < count; i++ {
					p0 := checked.Pad(send[i], i, 0)
					seed := send[i]
					seed.Xor(bs.delta)
					p1 := checked.Pad(seed, i, 1)
					c0 := byte(p0.Bit(0)) ^ masks[i]
					c1 := byte(p1.Bit(0)) ^ masks[i] ^ a.share[sender][start+i]
					ciphertext[(2*i)/8] |= c0 << uint((2*i)%8)
					ciphertext[(2*i+1)/8] |= c1 << uint((2*i+1)%8)
					out.share[sender][start+i] ^= masks[i]
				}
				for i, choice := range choices {
					branch := 0
					if choice {
						branch = 1
					}
					at := 2*i + branch
					pad := checked.Pad(recv[i], i, byte(branch))
					selected := ((ciphertext[at/8] >> uint(at%8)) & 1) ^ byte(pad.Bit(0))
					out.share[receiver][start+i] ^= selected
				}
				g.bytes += uint64(len(u) + len(check) + len(ciphertext))
				g.messages += 2
			}
		}
	}
	return out
}
func (g *coxGmw) majority(a, b, c coxXorBits) coxXorBits {
	return coxXorX(a, g.and(coxXorX(a, b), coxXorX(a, c)))
}
func coxConstantX(values []*big.Int, width int) coxXorWord {
	v := make(coxXorWord, width)
	for bit := range v {
		v[bit] = coxZerosX(len(values))
		for i, x := range values {
			v[bit].share[0][i] = byte(x.Bit(bit))
		}
	}
	return v
}
func coxRepeatedX(n, width int, x *big.Int) coxXorWord {
	v := make([]*big.Int, n)
	for i := range v {
		v[i] = x
	}
	return coxConstantX(v, width)
}
func coxInputX(values GuardShares, width int, modulus *big.Int) [3]coxXorWord {
	var out [3]coxXorWord
	for owner := 0; owner < 3; owner++ {
		out[owner] = make(coxXorWord, width)
		for bit := range out[owner] {
			out[owner][bit] = coxZerosX(len(values[owner]))
		}
		for i, x := range values[owner] {
			v := new(big.Int).Mod(x, modulus)
			for bit := 0; bit < width; bit++ {
				out[owner][bit].share[owner][i] = byte(v.Bit(bit))
			}
		}
	}
	return out
}
func (g *coxGmw) add(a, b coxXorWord) coxXorWord {
	out := make(coxXorWord, len(a))
	carry := coxZerosX(len(a[0].share[0]))
	for bit := range a {
		out[bit] = coxXorX(coxXorX(a[bit], b[bit]), carry)
		if bit+1 < len(a) {
			carry = g.majority(a[bit], b[bit], carry)
		}
	}
	return out
}
func (g *coxGmw) less(a, b coxXorWord) coxXorBits {
	carry := coxZerosX(len(a[0].share[0]))
	for bit := range a {
		carry = g.majority(coxNotX(a[bit]), b[bit], carry)
	}
	return carry
}

// All selection bits are independent at one depth and travel as one tiled batch.
func (g *coxGmw) selectWord(choice coxXorBits, a, b coxXorWord) coxXorWord {
	n := len(choice.share[0])
	aa, bb := coxZerosX(n*len(a)), coxZerosX(n*len(a))
	aa.depth = choice.depth
	for bit := range a {
		bb.depth = max(bb.depth, a[bit].depth, b[bit].depth)
		for o := 0; o < 3; o++ {
			copy(aa.share[o][bit*n:], choice.share[o])
			for i := 0; i < n; i++ {
				bb.share[o][bit*n+i] = a[bit].share[o][i] ^ b[bit].share[o][i]
			}
		}
	}
	delta := g.and(aa, bb)
	out := make(coxXorWord, len(a))
	for bit := range out {
		v := coxZerosX(n)
		v.depth = delta.depth
		for o := 0; o < 3; o++ {
			copy(v.share[o], delta.share[o][bit*n:(bit+1)*n])
		}
		out[bit] = coxXorX(b[bit], v)
	}
	return out
}
func (g *coxGmw) fieldAdd(a, b coxXorWord, P *big.Int) coxXorWord {
	sum := g.add(a, b)
	n := len(a[0].share[0])
	under := g.less(sum, coxRepeatedX(n, len(a), P))
	neg := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(len(a))), P)
	return g.selectWord(under, sum, g.add(sum, coxRepeatedX(n, len(a), neg)))
}

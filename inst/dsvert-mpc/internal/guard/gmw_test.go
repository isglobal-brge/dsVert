//go:build dsvert_p5_test

package guard

// K1-K4: vectorised GMW gates over three independent XOR shares. The harness
// contains the three owner states; only openRoot reconstructs a circuit wire.
import (
	"crypto/rand"
	"fmt"
	"math/big"
	"math/bits"
	"sort"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	checked "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"
)

type xorBits struct {
	share [3][]byte
	depth int
}
type xorWord []xorBits
type gmw struct {
	t                             *testing.T
	bases                         [3][3]base
	nonce                         [32]byte
	serial, depth, ands, messages int
	bytes, baseBytes              uint64
}

func newGMW(t *testing.T) *gmw {
	g := &gmw{t: t}
	if _, e := rand.Read(g.nonce[:]); e != nil {
		t.Fatal(e)
	}
	for a := 0; a < 3; a++ {
		for b := 0; b < 3; b++ {
			if a != b {
				g.bases[a][b] = newBase(t)
				g.baseBytes += g.bases[a][b].bytes
			}
		}
	}
	// Piggyback the public session nonce on the first base-OT message to each peer.
	g.bytes = g.baseBytes + 2*32
	g.messages = 18
	return g
}
func zerosX(n int) xorBits {
	v := xorBits{}
	for o := range v.share {
		v.share[o] = make([]byte, n)
	}
	return v
}
func xorX(a, b xorBits) xorBits {
	v := zerosX(len(a.share[0]))
	v.depth = max(a.depth, b.depth)
	for o := range v.share {
		for i := range v.share[o] {
			v.share[o][i] = a.share[o][i] ^ b.share[o][i]
		}
	}
	return v
}
func notX(a xorBits) xorBits {
	v := zerosX(len(a.share[0]))
	v.depth = a.depth
	for o := range v.share {
		copy(v.share[o], a.share[o])
	}
	for i := range v.share[0] {
		v.share[0][i] ^= 1
	}
	return v
}
func (g *gmw) and(a, b xorBits) xorBits {
	n := len(a.share[0])
	out := zerosX(n)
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
				domain := fmt.Sprintf("guard-gmw/%x/%d/%d/%d/%d", g.nonce, sender, receiver, g.serial, start)
				recv, u, check, e := checked.ExtendReceiver(bs.wires, choices, count, "guard-gmw", domain)
				if e != nil {
					g.t.Fatal(e)
				}
				send, e := checked.ExtendSender(bs.selected, bs.delta, u, count, count, "guard-gmw", domain, check)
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
func (g *gmw) majority(a, b, c xorBits) xorBits { return xorX(a, g.and(xorX(a, b), xorX(a, c))) }
func constantX(values []*big.Int, width int) xorWord {
	v := make(xorWord, width)
	for bit := range v {
		v[bit] = zerosX(len(values))
		for i, x := range values {
			v[bit].share[0][i] = byte(x.Bit(bit))
		}
	}
	return v
}
func repeatedX(n, width int, x *big.Int) xorWord {
	v := make([]*big.Int, n)
	for i := range v {
		v[i] = x
	}
	return constantX(v, width)
}
func inputX(values cross.GuardShares, width int, modulus *big.Int) [3]xorWord {
	var out [3]xorWord
	for owner := 0; owner < 3; owner++ {
		out[owner] = make(xorWord, width)
		for bit := range out[owner] {
			out[owner][bit] = zerosX(len(values[owner]))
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
func (g *gmw) add(a, b xorWord) xorWord {
	out := make(xorWord, len(a))
	carry := zerosX(len(a[0].share[0]))
	for bit := range a {
		out[bit] = xorX(xorX(a[bit], b[bit]), carry)
		if bit+1 < len(a) {
			carry = g.majority(a[bit], b[bit], carry)
		}
	}
	return out
}
func (g *gmw) less(a, b xorWord) xorBits {
	carry := zerosX(len(a[0].share[0]))
	for bit := range a {
		carry = g.majority(notX(a[bit]), b[bit], carry)
	}
	return carry
}

// All selection bits are independent at one depth and travel as one tiled batch.
func (g *gmw) selectWord(choice xorBits, a, b xorWord) xorWord {
	n := len(choice.share[0])
	aa, bb := zerosX(n*len(a)), zerosX(n*len(a))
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
	out := make(xorWord, len(a))
	for bit := range out {
		v := zerosX(n)
		v.depth = delta.depth
		for o := 0; o < 3; o++ {
			copy(v.share[o], delta.share[o][bit*n:(bit+1)*n])
		}
		out[bit] = xorX(b[bit], v)
	}
	return out
}
func otherWord(hi, a, b xorWord) xorWord {
	out := make(xorWord, len(hi))
	for i := range out {
		out[i] = xorX(hi[i], xorX(a[i], b[i]))
	}
	return out
}
func (g *gmw) maximum(a, b xorWord) xorWord { return g.selectWord(g.less(a, b), b, a) }
func (g *gmw) fieldAdd(a, b xorWord, P *big.Int) xorWord {
	sum := g.add(a, b)
	n := len(a[0].share[0])
	under := g.less(sum, repeatedX(n, len(a), P))
	neg := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(len(a))), P)
	return g.selectWord(under, sum, g.add(sum, repeatedX(n, len(a), neg)))
}
func (g *gmw) all(v xorBits) xorBits {
	for len(v.share[0]) > 1 {
		n := (len(v.share[0]) + 1) / 2
		a, b := zerosX(n), zerosX(n)
		a.depth = v.depth
		b.depth = v.depth
		for i := 0; i < n; i++ {
			for o := 0; o < 3; o++ {
				a.share[o][i] = v.share[o][2*i]
				if 2*i+1 < len(v.share[0]) {
					b.share[o][i] = v.share[o][2*i+1]
				} else if o == 0 {
					b.share[o][i] = 1
				}
			}
		}
		v = g.and(a, b)
	}
	return v
}
func (g *gmw) certificate(d budget, P *big.Int, x, r cross.GuardShares) xorBits {
	values := make(cross.GuardShares, 3)
	for o := 0; o < 3; o++ {
		values[o] = append(append([]*big.Int{}, x[o]...), r[o]...)
	}
	fw := P.BitLen() + 1
	in := inputX(values, fw, P)
	v := g.fieldAdd(g.fieldAdd(in[0], in[1], P), in[2], P)
	low, high := make([]*big.Int, 2*d.P*d.P), make([]*big.Int, 2*d.P*d.P)
	for i := range low {
		bound := new(big.Int).Lsh(big.NewInt(1), 56)
		if i >= d.P*d.P {
			bound.SetUint64(d.ResidualUnits)
		}
		low[i] = new(big.Int).Add(bound, big.NewInt(1))
		high[i] = new(big.Int).Sub(P, bound)
	}
	positive := g.less(v, constantX(low, fw))
	negative := notX(g.less(v, constantX(high, fw)))
	return g.all(notX(g.and(notX(positive), notX(negative))))
}
func takeX(a xorWord, parity int) xorWord {
	n := (len(a[0].share[0]) + 1 - parity) / 2
	out := make(xorWord, len(a))
	for bit := range a {
		out[bit] = zerosX(n)
		out[bit].depth = a[bit].depth
		for o := 0; o < 3; o++ {
			for i := 0; i < n; i++ {
				out[bit].share[o][i] = a[bit].share[o][2*i+parity]
			}
		}
	}
	return out
}
func padX(a xorWord, n int) xorWord {
	out := make(xorWord, len(a))
	for bit := range a {
		out[bit] = zerosX(n)
		out[bit].depth = a[bit].depth
		for o := 0; o < 3; o++ {
			copy(out[bit].share[o], a[bit].share[o])
		}
	}
	return out
}
func (g *gmw) top(d budget, h cross.GuardShares) ([]xorWord, xorBits) {
	in := inputX(h, 12, new(big.Int).Lsh(big.NewInt(1), 12))
	v := g.add(g.add(in[0], in[1]), in[2])
	v = g.add(v, repeatedX(d.N, 12, big.NewInt(1024)))
	valid := g.all(g.less(v, repeatedX(d.N, 12, big.NewInt(3073))))
	tops := []xorWord{v}
	for n := d.N; n > 1; n = (n + 1) / 2 {
		nextN := (n + 1) / 2
		left, right := make([]xorWord, len(tops)), make([]xorWord, len(tops))
		for i := range tops {
			left[i] = takeX(tops[i], 0)
			right[i] = padX(takeX(tops[i], 1), nextN)
		}
		if d.K == 3 && len(tops) == 2 {
			swap := g.less(left[0], right[0])
			hi := g.selectWord(swap, right[0], left[0])
			lo := otherWord(hi, left[0], right[0])
			tops = []xorWord{hi, g.maximum(lo, g.maximum(left[1], right[1]))}
		} else {
			// Public insertion merge for general k; children already retain only k-1.
			tops = append([]xorWord{}, left...)
			for _, candidate := range right {
				for i := range tops {
					swap := g.less(tops[i], candidate)
					hi := g.selectWord(swap, candidate, tops[i])
					candidate = otherWord(hi, tops[i], candidate)
					tops[i] = hi
				}
				if len(tops) < d.K-1 {
					tops = append(tops, candidate)
				}
			}
		}
	}
	return tops, valid
}
func (g *gmw) openRoot(v xorBits) bool {
	if len(v.share[0]) != 1 {
		g.t.Fatal("root shape")
	}
	g.bytes += 6
	g.messages += 6
	return v.share[0][0]^v.share[1][0]^v.share[2][0] != 0
}
func gmwDecision(t *testing.T, d budget, P *big.Int, rho string, x, r, h cross.GuardShares) (bool, map[string]any) {
	start := time.Now()
	g := newGMW(t)
	top, valid := g.top(d, h)
	width := 12 + bits.Len(uint(d.K-1))
	sum := repeatedX(1, width, new(big.Int))
	for _, word := range top {
		sum = g.add(sum, append(word, repeatedX(1, width-12, new(big.Int))...))
	}
	limit, e := d.limit(rho)
	if e != nil {
		t.Fatal(e)
	}
	valid = g.and(valid, g.less(sum, repeatedX(1, width, new(big.Int).SetUint64(limit))))
	valid = g.and(valid, g.certificate(d, P, x, r))
	pass := g.openRoot(valid)
	return pass, map[string]any{"pass": pass, "output_bits": 1, "backend": "GMW", "and_gates": g.ands, "ots": 6 * g.ands, "base_ot_bytes": g.baseBytes, "native_payload_bytes": g.bytes, "scheduled_rounds": 3 + 2*g.depth + 1, "and_depth": g.depth, "payload_messages": g.messages, "elapsed_seconds": time.Since(start).Seconds(), "tile_ots": 32768}
}

func TestGMWGateAndTournament(t *testing.T) {
	g := newGMW(t)
	a, b := zerosX(64), zerosX(64)
	for i := 0; i < 64; i++ {
		for o := 0; o < 3; o++ {
			a.share[o][i] = byte((i >> o) & 1)
			b.share[o][i] = byte((i >> (o + 3)) & 1)
		}
	}
	out := g.and(a, b)
	for i := 0; i < 64; i++ {
		var av, bv, ov byte
		for o := 0; o < 3; o++ {
			av ^= a.share[o][i]
			bv ^= b.share[o][i]
			ov ^= out.share[o][i]
		}
		if ov != av&bv {
			t.Fatal("GMW truth table")
		}
	}
	for _, k := range []int{2, 3, 5} {
		d, _ := publicBudget(17, 2, 3, k)
		h := cross.GuardEmpty(d.N, 3)
		want := make([]int, d.N)
		for i := range want {
			want[i] = (i*719)%2000 - 1000
			h[0][i].SetInt64(int64(want[i] - 3819))
			h[1][i].SetInt64(891)
			h[2][i].SetInt64(2928)
		}
		tops, _ := g.top(d, h)
		sort.Sort(sort.Reverse(sort.IntSlice(want)))
		for j, word := range tops {
			value := 0
			for bit, v := range word {
				value |= int(v.share[0][0]^v.share[1][0]^v.share[2][0]) << bit
			}
			if value != want[j]+1024 {
				t.Fatalf("top k=%d index=%d got=%d want=%d", k, j, value, want[j]+1024)
			}
		}
	}
}
func TestGMWCertificate(t *testing.T) {
	d, _ := publicBudget(8, 2, 3, 3)
	P := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 211), big.NewInt(1))
	for _, tc := range []struct {
		which int
		value int64
		want  bool
	}{{0, 1 << 56, true}, {0, -1 << 56, true}, {0, 1<<56 + 1, false}, {0, -1<<56 - 1, false}, {1, 1021, true}, {1, -1021, true}, {1, 1022, false}, {1, -1022, false}} {
		x, r := cross.GuardEmpty(4, 3), cross.GuardEmpty(4, 3)
		dst := []cross.GuardShares{x, r}[tc.which]
		dst[0][0].SetInt64(tc.value - 731)
		dst[1][0].SetInt64(841)
		dst[2][0].SetInt64(-110)
		g := newGMW(t)
		if got := g.openRoot(g.certificate(d, P, x, r)); got != tc.want {
			t.Fatalf("GMW certificate %+v got %v", tc, got)
		}
	}
}

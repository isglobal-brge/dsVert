//go:build dsvert_p5_test

package cross

import (
	"crypto/rand"
	"fmt"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	checked "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"
	"math/big"
	"testing"
)

// Only the named sort comparison caller opens a result. Equality/count
// predicates return one XOR share to each holder, including all three owners.
func coxPredicate(t *testing.T, r *coxRouter, a, b ScaleValue, skip int, op string, k int) [][]byte {
	constants := make([]int, a.Len())
	for i := range constants {
		constants[i] = k
	}
	return coxPredicates(t, r, a, b, skip, op, constants)
}
func coxPredicates(t *testing.T, r *coxRouter, a, b ScaleValue, skip int, op string, constants []int) [][]byte {
	f := r.f
	n := a.Len()
	width := f.he.P.BitLen() + 1
	word := coxWordWidth(f.he.P)
	if word > 0 {
		width = word
	}
	out := make([][]byte, f.Plan.Owners)
	for o := range out {
		out[o] = make([]byte, n)
	}
	if f.Plan.Owners == 2 {
		for start := 0; start < n; start += 32 {
			end := min(n, start+32)
			var input [2][]bool
			for o := range input {
				for i := start; i < end; i++ {
					for _, v := range []*big.Int{a.shares[o][i], b.shares[o][i]} {
						for bit := 0; bit < width; bit++ {
							input[o] = append(input[o], v.Bit(bit) != 0)
						}
					}
				}
			}
			c := coxCircuit(f.he.P, 2, end-start, skip, op, constants[start:end])
			v := coxYao(t, r, c, input)
			for o := range out {
				copy(out[o][start:end], v[o])
			}
		}
		return out
	}
	if n > 1024 {
		for start := 0; start < n; start += 1024 {
			end := min(n, start+1024)
			idx := make([]int, end-start)
			for i := range idx {
				idx[i] = start + i
			}
			v := coxPredicates(t, r, f.Gather(t, a, idx), f.Gather(t, b, idx), skip, op, constants[start:end])
			for o := range out {
				copy(out[o][start:end], v[o])
			}
		}
		return out
	}
	g := coxNewGMW(t)
	input := coxInputX(a.shares, width, f.he.P)
	var av coxXorWord
	if word > 0 {
		av = g.add(g.add(input[0], input[1]), input[2])
	} else {
		av = g.fieldAdd(g.fieldAdd(input[0], input[1], f.he.P), input[2], f.he.P)
	}
	var value coxXorBits
	if op == "lessconst" {
		values := make([]*big.Int, n)
		for i, k := range constants {
			values[i] = big.NewInt(int64(k))
		}
		value = g.less(av[skip:], coxConstantX(values, width-skip))
	} else if op == "constant" {
		value = coxNotX(coxZerosX(n))
		for bit := skip; bit < width; bit++ {
			expected := coxZerosX(n)
			for i, k := range constants {
				if bit-skip < 63 && uint64(k)>>uint(bit-skip)&1 != 0 {
					expected.share[0][i] = 1
				}
			}
			v := coxNotX(coxXorX(av[bit], expected))
			value = g.and(value, v)
		}
	} else {
		input = coxInputX(b.shares, width, f.he.P)
		var bv coxXorWord
		if word > 0 {
			bv = g.add(g.add(input[0], input[1]), input[2])
		} else {
			bv = g.fieldAdd(g.fieldAdd(input[0], input[1], f.he.P), input[2], f.he.P)
		}
		if op == "less" {
			value = g.less(av, bv)
		} else {
			value = coxNotX(coxZerosX(n))
			for bit := skip; bit < width; bit++ {
				value = g.and(value, coxNotX(coxXorX(av[bit], bv[bit])))
			}
		}
	}
	for o := range out {
		copy(out[o], value.share[o])
	}
	f.he.Cost.Bytes += g.bytes
	f.he.Cost.Rounds += g.messages
	return out
}

// Gilboa bit-to-arithmetic conversion. A holder's XOR bit selects a or -a
// with a fresh field mask, then adds its bit. No predicate is reconstructed.
func coxArithmeticBit(t *testing.T, r *coxRouter, bits [][]byte) ScaleValue {
	return coxArithmeticBits(t, r, bits, true)
}
func coxArithmeticBits(t *testing.T, r *coxRouter, bits [][]byte, scaled bool) ScaleValue {
	f := r.f
	n := len(bits[0])
	s := f.he.empty(n)
	width := (f.he.P.BitLen() + 7) / 8
	for i, b := range bits[0] {
		s[0][i].SetInt64(int64(b))
	}
	for owner := 1; owner < f.Plan.Owners; owner++ {
		for i, b := range bits[owner] {
			s[owner][i].SetInt64(int64(b))
		}
		for peer := 0; peer < owner; peer++ {
			base := coxNewBase(t)
			choices := make([]bool, n)
			for i := range choices {
				choices[i] = bits[owner][i] != 0
			}
			var nonce [32]byte
			_, e := rand.Read(nonce[:])
			fixtureRequire(t, e)
			domain := fmt.Sprintf("cox-bit/%x/%d/%d", nonce, owner, peer)
			recv, u, check, e := checked.ExtendReceiver(base.wires, choices, n, "cox-bit", domain)
			fixtureRequire(t, e)
			send, e := checked.ExtendSender(base.selected, base.delta, u, n, n, "cox-bit", domain, check)
			fixtureRequire(t, e)
			for i, choice := range choices {
				mask, e := rand.Int(rand.Reader, f.he.P)
				fixtureRequire(t, e)
				messages := [2][]byte{}
				for branch := 0; branch < 2; branch++ {
					v := new(big.Int).Set(s[peer][i])
					if branch == 1 {
						v.Neg(v)
					}
					v.Sub(v, mask).Mod(v, f.he.P)
					messages[branch] = make([]byte, width)
					v.FillBytes(messages[branch])
					seed := send[i]
					if branch == 1 {
						seed.Xor(base.delta)
					}
					coxPad(seed, byte(branch), messages[branch])
				}
				branch := 0
				if choice {
					branch = 1
				}
				selected := messages[branch]
				coxPad(recv[i], byte(branch), selected)
				s[owner][i].Add(s[owner][i], new(big.Int).SetBytes(selected)).Mod(s[owner][i], f.he.P)
				s[peer][i] = mask
			}
			f.he.Cost.Bytes += base.bytes + uint64(len(u)+len(check)+n*2*width+32)
			f.he.Cost.Rounds += 5
		}
	}
	hi := fixed.ULP(f.Plan.Fraction)
	if scaled {
		hi = scaleRat(1)
		for o := range s {
			for _, v := range s[o] {
				v.Mul(v, scalePow(f.Plan.Fraction)).Mod(v, f.he.P)
			}
		}
	}
	return f.value(s, scaleBound(t, scaleRat(0), hi, scaleRat(0), f.Plan.Fraction))
}

func coxCountMasks(t *testing.T, r *coxRouter, count ScaleValue, cap int) []ScaleValue {
	f := r.f
	if count.bound.Error().Cmp(big.NewRat(1, 4)) >= 0 {
		t.Fatal("count integer enclosure requires precision refinement")
	}
	rounded := f.Add(t, count, f.Constant(t, big.NewRat(1, 2), count.Len()))
	masks := make([]ScaleValue, cap+1)
	n := count.Len()
	index, constants := make([]int, (cap+1)*n), make([]int, (cap+1)*n)
	for k := range masks {
		for i := 0; i < n; i++ {
			index[k*n+i] = i
			constants[k*n+i] = k
		}
	}
	expanded := f.Gather(t, rounded, index)
	values := coxArithmeticBit(t, r, coxPredicates(t, r, expanded, expanded, int(f.Plan.Fraction), "constant", constants))
	for k := range masks {
		for i := 0; i < n; i++ {
			index[i] = k*n + i
		}
		masks[k] = f.Gather(t, values, index[:n])
	}
	return masks
}

func coxOpenBit(t *testing.T, r *coxRouter, v [][]byte) bool {
	if len(v[0]) != 1 {
		t.Fatal("only an aggregate decision may open here")
	}
	r.decisions++
	bit := byte(0)
	for _, a := range v {
		bit ^= a[0]
	}
	r.f.he.Cost.Bytes += uint64(len(v))
	r.f.he.Cost.Rounds++
	return bit != 0
}
func coxSum(t *testing.T, f *ScaleFixture, v ScaleValue) ScaleValue {
	return f.Group(t, v, make([]int, v.Len()), 1)
}

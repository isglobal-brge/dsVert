//go:build dsvert_p5_test

package cross

// Mohassel--Sadeghian, EUROCRYPT 2013, section 4: a Waksman
// permutation, adjacent duplication switches, and a second permutation.
// Synthetic roles coexist in this test executable; no worker API is added.
import (
	"bufio"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"math/big"
	"sort"
	"testing"

	checked "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"
	"github.com/markkurossi/mpc/ot"
)

type coxSwitch struct {
	a, b         int
	copy, choice bool
}
type coxNetwork struct {
	width    int
	switches []coxSwitch
	output   []int
}

// The topology depends only on the public size. Alternating colors on the
// input/output pair graph determine the owner's private switch choices.
func coxWaksman(wires, permutation []int, switches *[]coxSwitch) []int {
	n := len(wires)
	if n == 1 {
		return append([]int(nil), wires...)
	}
	if n == 2 {
		*switches = append(*switches, coxSwitch{a: wires[0], b: wires[1], choice: permutation[0] == 1})
		return append([]int(nil), wires...)
	}
	inverse := make([]int, n)
	for out, in := range permutation {
		inverse[in] = out
	}
	color := make([]int, n)
	for i := range color {
		color[i] = -1
	}
	var paint func(int, int)
	paint = func(start, c int) {
		stack := [][2]int{{start, c}}
		for len(stack) > 0 {
			z := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			i, c := z[0], z[1]
			if color[i] >= 0 {
				if color[i] != c {
					panic("Waksman coloring")
				}
				continue
			}
			color[i] = c
			stack = append(stack, [2]int{i ^ 1, 1 - c})
			out := inverse[i]
			if out < n-2 {
				stack = append(stack, [2]int{permutation[out^1], 1 - c})
			}
		}
	}
	paint(permutation[n-2], 0)
	paint(permutation[n-1], 1)
	for i := range color {
		if color[i] < 0 {
			paint(i, 0)
		}
	}
	top, bottom := make([]int, n/2), make([]int, n/2)
	pt, pb := make([]int, n/2), make([]int, n/2)
	for i := 0; i < n/2; i++ {
		*switches = append(*switches, coxSwitch{a: wires[2*i], b: wires[2*i+1], choice: color[2*i] == 1})
		top[i], bottom[i] = wires[2*i], wires[2*i+1]
		x, y := permutation[2*i], permutation[2*i+1]
		if color[x] == 1 {
			x, y = y, x
		}
		pt[i], pb[i] = x/2, y/2
	}
	top = coxWaksman(top, pt, switches)
	bottom = coxWaksman(bottom, pb, switches)
	output := make([]int, n)
	for i := 0; i < n/2; i++ {
		if i < n/2-1 {
			*switches = append(*switches, coxSwitch{a: top[i], b: bottom[i], choice: color[permutation[2*i]] == 1})
		}
		output[2*i], output[2*i+1] = top[i], bottom[i]
	}
	return output
}

// A negative index selects the added zero wire. Every selection/replication
// has the same two-permutation topology at this public input/output size.
func coxRouting(n int, index []int) (coxNetwork, error) {
	if n < 1 || len(index) < 1 {
		return coxNetwork{}, fmt.Errorf("empty routing")
	}
	width := 1
	for width < max(n+1, len(index)) {
		width *= 2
	}
	groups := make([][]int, width)
	for i, j := range index {
		if j < -1 || j >= n {
			return coxNetwork{}, fmt.Errorf("routing index")
		}
		if j < 0 {
			j = n
		}
		groups[j] = append(groups[j], i)
	}
	first, last := make([]int, width), make([]int, width)
	for i := range first {
		first[i] = -1
		last[i] = -1
	}
	used := make([]bool, width)
	dup := make([]bool, width)
	pos := 0
	for j, g := range groups {
		if len(g) == 0 {
			continue
		}
		first[pos] = j
		used[j] = true
		for k, o := range g {
			last[o] = pos + k
			dup[pos+k] = k > 0
		}
		pos += len(g)
	}
	rest := 0
	for i := range first {
		if first[i] < 0 {
			for used[rest] {
				rest++
			}
			first[i] = rest
			used[rest] = true
		}
	}
	for i := len(index); i < width; i++ {
		last[i] = pos
		pos++
	}
	wires := make([]int, width)
	for i := range wires {
		wires[i] = i
	}
	net := coxNetwork{width: width}
	wires = coxWaksman(wires, first, &net.switches)
	for i := 1; i < width; i++ {
		net.switches = append(net.switches, coxSwitch{a: wires[i-1], b: wires[i], copy: true, choice: dup[i]})
	}
	wires = coxWaksman(wires, last, &net.switches)
	net.output = wires[:len(index)]
	return net, nil
}

type coxBase struct {
	wires    []ot.Wire
	selected []ot.Label
	delta    ot.Label
	bytes    uint64
}

func coxNewBase(t *testing.T) coxBase {
	curve := elliptic.P256()
	setup, e := ot.GenerateCOSenderSetup(rand.Reader, curve)
	fixtureRequire(t, e)
	wires, e := checked.RandomBaseWires()
	fixtureRequire(t, e)
	delta, e := ot.NewLabel(rand.Reader)
	fixtureRequire(t, e)
	choices := make([]bool, checked.Security)
	for i := range choices {
		choices[i] = delta.Bit(i) == 1
	}
	bundle, points, e := ot.BuildCOChoices(rand.Reader, curve, setup.Ax, setup.Ay, choices)
	fixtureRequire(t, e)
	encrypted, e := ot.EncryptCOCiphertexts(curve, setup, points, wires)
	fixtureRequire(t, e)
	selected, e := ot.DecryptCOCiphertexts(curve, bundle, encrypted)
	fixtureRequire(t, e)
	size := 33
	for i := range points {
		size += 33 + len(encrypted[i].Zero) + len(encrypted[i].One)
	}
	setup.Scalar.SetInt64(0)
	for _, v := range bundle.Scalars {
		v.SetInt64(0)
	}
	clear(bundle.Bits)
	clear(choices)
	return coxBase{wires, selected, delta, uint64(size)}
}

// Expand the package's existing OT pad in distinct 16-byte blocks. Each
// message is two canonical field elements, one correction per outgoing wire.
func coxPad(label ot.Label, branch byte, data []byte) {
	var raw ot.LabelData
	for offset := 0; offset < len(data); offset += 16 {
		pad := checked.Pad(label, offset/16, branch)
		p := pad.Bytes(&raw)
		for j := offset; j < min(offset+16, len(data)); j++ {
			data[j] ^= p[j-offset]
		}
	}
}

type coxRouter struct {
	comparisons, decisions uint64
	gap                    *coxGapPlan
	f                      *ScaleFixture
	bases                  map[[2]int]coxBase
	serial                 uint64
	routes, ots            uint64
	first, last            int
	skipScore, skipLog     bool
	center                 []ScaleTotal
}

func (r *coxRouter) route(t *testing.T, a ScaleValue, index []int, owner int) ScaleValue {
	net, e := coxRouting(a.Len(), index)
	fixtureRequire(t, e)
	return r.apply(t, a, index, owner, net)
}

// A declared permutation (including one public zero sentinel) needs only
// one Waksman network. This choice depends on the operation, never tie sizes.
func (r *coxRouter) permutation(t *testing.T, a ScaleValue, index []int, owner int) ScaleValue {
	if len(index) != a.Len()+1 {
		t.Fatal("permutation shape")
	}
	width := 1
	for width < len(index) {
		width *= 2
	}
	p, w := make([]int, width), make([]int, width)
	seen := make([]bool, len(index))
	for i := range p {
		p[i] = i
		w[i] = i
	}
	for i, j := range index {
		if j == -1 {
			j = a.Len()
		}
		if j < 0 || j >= len(index) || seen[j] {
			t.Fatal("permutation index")
		}
		p[i] = j
		seen[j] = true
	}
	net := coxNetwork{width: width}
	net.output = coxWaksman(w, p, &net.switches)[:len(index)]
	return r.apply(t, a, index, owner, net)
}
func (r *coxRouter) apply(t *testing.T, a ScaleValue, index []int, owner int, net coxNetwork) ScaleValue {
	f := r.f
	f.check(t, a)
	if owner < 0 || owner >= f.Plan.Owners {
		t.Fatal("routing owner")
	}
	var e error
	r.routes++
	r.serial++
	out := f.he.empty(len(index))
	for i, j := range index {
		if j >= 0 {
			out[owner][i].Set(a.shares[owner][j])
		}
	}
	width := (f.he.P.BitLen() + 7) / 8
	random := bufio.NewReaderSize(rand.Reader, 65536)
	for peer := 0; peer < f.Plan.Owners; peer++ {
		if peer == owner {
			continue
		}
		if r.bases == nil {
			r.bases = make(map[[2]int]coxBase)
		}
		key := [2]int{owner, peer}
		base, ok := r.bases[key]
		if !ok {
			base = coxNewBase(t)
			r.bases[key] = base
			f.he.Cost.Bytes += base.bytes
			f.he.Cost.Rounds += 3
		}
		// Sender owns masks, receiver owns masked wires; neither reconstructs a slot.
		masks, masked := guardZeros(net.width), guardZeros(net.width)
		for i := range masks {
			masks[i], e = rand.Int(random, f.he.P)
			fixtureRequire(t, e)
			masked[i].Set(masks[i])
			if i < a.Len() {
				masked[i].Add(masked[i], a.shares[peer][i])
			}
			masked[i].Mod(masked[i], f.he.P)
		}
		f.he.Cost.Bytes += uint64(net.width * width)
		f.he.Cost.Rounds++
		const tile = 16384
		for start := 0; start < len(net.switches); start += tile {
			end := min(start+tile, len(net.switches))
			choices := make([]bool, end-start)
			for i := range choices {
				choices[i] = net.switches[start+i].choice
			}
			var nonce [32]byte
			_, e = rand.Read(nonce[:])
			fixtureRequire(t, e)
			domain := fmt.Sprintf("cox-osn/%x/%d/%d/%d/%d", nonce, r.serial, owner, peer, start)
			recv, u, check, e := checked.ExtendReceiver(base.wires, choices, len(choices), "cox-osn", domain)
			fixtureRequire(t, e)
			send, e := checked.ExtendSender(base.selected, base.delta, u, len(choices), len(choices), "cox-osn", domain, check)
			fixtureRequire(t, e)
			f.he.Cost.Bytes += uint64(len(u) + len(check) + len(choices)*4*width + 32)
			f.he.Cost.Rounds += 2
			r.ots += uint64(len(choices))
			for i, sw := range net.switches[start:end] {
				fresh := [2]*big.Int{}
				for j := range fresh {
					fresh[j], e = rand.Int(random, f.he.P)
					fixtureRequire(t, e)
				}
				messages := [2][]byte{}
				for b := 0; b < 2; b++ {
					messages[b] = make([]byte, 2*width)
					source := [2]int{sw.a, sw.b}
					if b == 1 {
						if sw.copy {
							source[1] = sw.a
						} else {
							source[0], source[1] = source[1], source[0]
						}
					}
					for j := 0; j < 2; j++ {
						v := new(big.Int).Sub(fresh[j], masks[source[j]])
						v.Mod(v, f.he.P).FillBytes(messages[b][j*width : (j+1)*width])
					}
					seed := send[i]
					if b == 1 {
						seed.Xor(base.delta)
					}
					coxPad(seed, byte(b), messages[b])
				}
				b := 0
				if choices[i] {
					b = 1
				}
				selected := messages[b]
				coxPad(recv[i], byte(b), selected)
				x, y := new(big.Int).Set(masked[sw.a]), new(big.Int).Set(masked[sw.b])
				if b == 1 {
					if sw.copy {
						y.Set(x)
					} else {
						x, y = y, x
					}
				}
				masked[sw.a].Add(x, new(big.Int).SetBytes(selected[:width])).Mod(masked[sw.a], f.he.P)
				masked[sw.b].Add(y, new(big.Int).SetBytes(selected[width:])).Mod(masked[sw.b], f.he.P)
				masks[sw.a], masks[sw.b] = fresh[0], fresh[1]
			}
			clear(recv)
			clear(send)
			clear(choices)
		}
		for i, j := range net.output {
			out[peer][i].Neg(masks[j]).Mod(out[peer][i], f.he.P)
			out[owner][i].Add(out[owner][i], masked[j]).Mod(out[owner][i], f.he.P)
		}
	}
	lo, hi := a.bound.Range()
	if lo.Sign() > 0 {
		lo.SetInt64(0)
	}
	if hi.Sign() < 0 {
		hi.SetInt64(0)
	}
	return f.value(out, scaleBound(t, lo, hi, a.bound.Error(), f.Plan.Fraction))
}

func TestCoxRoutingTopology(t *testing.T) {
	for n := 1; n <= 32; n++ {
		for trial := 0; trial < 20; trial++ {
			index := make([]int, n+trial%7)
			for i := range index {
				v, e := rand.Int(rand.Reader, big.NewInt(int64(n+1)))
				fixtureRequire(t, e)
				index[i] = int(v.Int64()) - 1
			}
			net, e := coxRouting(n, index)
			fixtureRequire(t, e)
			v := make([]int, net.width)
			for i := range v {
				v[i] = i
			}
			v[n] = -1
			for _, s := range net.switches {
				if s.choice {
					if s.copy {
						v[s.b] = v[s.a]
					} else {
						v[s.a], v[s.b] = v[s.b], v[s.a]
					}
				}
			}
			for i, j := range index {
				if v[net.output[i]] != j {
					t.Fatalf("routing n=%d output=%d", n, i)
				}
			}
			// Independent permutation count, including the fixed bypass in Waksman.
			w := make([]int, net.width)
			p := make([]int, net.width)
			for i := range w {
				w[i] = i
				p[i] = i
			}
			sort.Sort(sort.Reverse(sort.IntSlice(p)))
			var s []coxSwitch
			coxWaksman(w, p, &s)
			log := 0
			for k := net.width; k > 1; k /= 2 {
				log++
			}
			if len(s) != net.width*log-net.width+1 {
				t.Fatal("Waksman switch count")
			}
		}
	}
	if _, e := coxRouting(2, []int{2}); e == nil {
		t.Fatal("bad routing accepted")
	}
}
func TestCoxRoutingShares(t *testing.T) {
	for _, owners := range []int{2, 3} {
		f := NewScaleFixture(t, ScalePlan{owners, 64, 32, 100000})
		r := coxRouter{f: f}
		values := []*big.Rat{scaleRat(-3), scaleRat(2), scaleRat(7), scaleRat(1)}
		a := f.Input(t, values, owners-1, scaleRat(-3), scaleRat(7))
		for owner := 0; owner < owners; owner++ {
			b := r.route(t, a, []int{2, 0, 2, -1, 1}, owner)
			scaleAssert(t, f.Total(t, b), scaleRat(13))
			for i, want := range []int64{7, -3, 7, 0, 2} {
				// Observer assertion only, not a ScaleValue opening API.
				q := new(big.Int)
				for h := range b.shares {
					q.Add(q, b.shares[h][i])
				}
				q.Mod(q, f.he.P)
				expected := scaleRound(scaleRat(want), f.Plan.Fraction)
				expected.Mod(expected, f.he.P)
				if q.Cmp(expected) != 0 {
					t.Fatal("routed slot differs")
				}
			}
			c := r.permutation(t, a, []int{3, 1, -1, 2, 0}, owner)
			scaleAssert(t, f.Total(t, c), scaleRat(7))
		}
		if r.ots == 0 {
			t.Fatal("routing bypassed OT")
		}
	}
}

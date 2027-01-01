//go:build dsvert_p5_test

package cross

import "testing"

// Selection of distinct block starts is one extended-size permutation.
// Allocate one public zero input per output so padding needs no duplication
// switch and cannot change the public topology. Efron uses the general OEP.
func (r *coxRouter) selection(t *testing.T, a ScaleValue, index []int, zero int, owner int) ScaleValue {
	width := 1
	for width < a.Len()+len(index) {
		width *= 2
	}
	p, w := make([]int, width), make([]int, width)
	used := make([]bool, width)
	local := append([]int(nil), index...)
	for i, j := range index {
		if j == zero {
			j = a.Len() + i
			local[i] = -1
		}
		if j < 0 || j >= width || used[j] {
			t.Fatal("distinct selection index")
		}
		p[i] = j
		used[j] = true
	}
	next := 0
	for i := len(index); i < width; i++ {
		for used[next] {
			next++
		}
		p[i] = next
		used[next] = true
	}
	for i := range w {
		w[i] = i
	}
	net := coxNetwork{width: width}
	net.output = coxWaksman(w, p, &net.switches)[:len(index)]
	return r.apply(t, a, local, owner, net)
}

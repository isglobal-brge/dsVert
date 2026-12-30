package main

// Parameters of PSImple's approximate random K-out-of-N OT (Ben-Efraim,
// Nissenbaum, Omri, Paskin-Cherniavsky, AsiaCCS 2022, Section 4, Figure 6 and
// Claim C.1), at statistical security 40 and computational security 128.
//
// The constraints are the paper's as written: N1 and N are rounded up,
// Nmaxones down and Nmaxhonest and N_delta up, N1OT = ceil(alpha * N_OT), and
// a tuple is admissible only when Nmaxones - Nmaxhonest > 0. The search covers
// the paper's region, k in [sigma, 2 sigma] and N_BF in [n k, 3 n k], and keeps
// the admissible tuple with the fewest random OTs (ties: smaller k, then
// smaller N_BF). It evaluates the exact integer constraints only where a
// continuous lower bound on N_OT does not already exceed the best tuple found.

import (
	"errors"
	"math"
)

const (
	psiSigma  = 128
	psiLambda = 40
)

type psiParams struct {
	N, K, NBF, NOT, N1OT, Ncc, MaxOnes int
}

type psiPoint struct {
	n, al, mm, q, lo, hi float64
	ok                   bool
}

func psiAt(n, k, nbf int) psiPoint {
	nk := float64(n) * float64(k)
	fb := float64(nbf)
	l := float64(psiLambda) * math.Ln2
	n1 := math.Ceil(fb*(1-math.Exp(-nk/fb)) + math.Sqrt(nk*l/2))
	all := math.Ceil(fb + math.Sqrt(2*nk*l))
	al := n1 / all
	mm := math.Min(al, 1-al)
	if !(al > 0 && al < 1) {
		return psiPoint{}
	}
	a := al / mm * math.Sqrt(l/2)
	q := math.Pow(2, -float64(psiSigma)/float64(k)) * math.Pow(1+float64(k)*float64(k-1)/(2*fb)*(1/al-1), -1/float64(k))
	b := fb*q - al*all - l/mm
	c := math.Sqrt(2*l) * all
	d := b*b - 4*a*c
	if d <= 0 || b <= math.Sqrt(d) {
		return psiPoint{}
	}
	return psiPoint{all, al, mm, fb * q, math.Pow(b-math.Sqrt(d), 2) / (4 * a * a), math.Pow(b+math.Sqrt(d), 2) / (4 * a * a), true}
}

// Continuous Nmaxones - Nmaxhonest; the integer value never exceeds it.
func (p psiPoint) slack(x float64) float64 {
	y := math.Sqrt(float64(psiLambda) * math.Ln2 * x / 2)
	return p.q*x/(p.n+y/p.mm) - 2*y - p.al*x
}

// A lower bound on N_OT at this point: the smallest admissible Ncc is at
// least the lower root of the paper's inequality (8).
func (p psiPoint) bound() float64 {
	if !p.ok {
		return math.Inf(1)
	}
	return p.n + math.Sqrt(float64(psiLambda)*math.Ln2*p.lo/2)/p.mm + p.lo
}

// Steps 4-8 of Figure 6 for one (k, N_BF): the smallest admissible Ncc.
func psiExact(n, k, nbf int) (psiParams, bool) {
	p := psiAt(n, k, nbf)
	if !p.ok {
		return psiParams{}, false
	}
	l := float64(psiLambda) * math.Ln2
	start := math.Max(1, math.Ceil(p.lo))
	if p.slack(start+32) < 1 {
		// The integer condition needs slack >= 1, and slack increases up to its
		// peak: find the first point where it reaches 1.
		lo, hi, step := start, start, 64.0
		for hi <= p.hi && p.slack(hi) < 1 {
			lo, hi, step = hi, hi+step, step*2
		}
		if hi > p.hi {
			a, b := start, p.hi
			for i := 0; i < 200; i++ {
				m1, m2 := a+(b-a)/3, b-(b-a)/3
				if p.slack(m1) < p.slack(m2) {
					a = m1
				} else {
					b = m2
				}
			}
			if p.slack((a+b)/2) < 1 {
				return psiParams{}, false
			}
			hi = math.Floor((a + b) / 2)
		}
		for hi-lo > 1 {
			m := math.Floor((lo + hi) / 2)
			if p.slack(m) >= 1 {
				hi = m
			} else {
				lo = m
			}
		}
		start = math.Max(start, lo)
	}
	for x := start; x <= p.hi; x++ {
		y := math.Sqrt(l * x / 2)
		delta := math.Ceil(y / p.mm)
		maxOnes := math.Floor(p.q*x/(p.n+delta) - y)
		honest := math.Ceil(p.al*x + y)
		if maxOnes-honest > 0 {
			not := int(p.n) + int(delta) + int(x)
			return psiParams{n, k, nbf, not, int(math.Ceil(p.al * float64(not))), int(x), int(maxOnes)}, true
		}
		if x > p.lo+64 && p.slack(x) < 1 && p.slack(x) < p.slack(x-1) {
			break
		}
	}
	return psiParams{}, false
}

func psiBetter(a, b psiParams) bool {
	return a.NOT < b.NOT || (a.NOT == b.NOT && (a.K < b.K || (a.K == b.K && a.NBF < b.NBF)))
}

func psiSearch(n int) (psiParams, bool) {
	type candidate struct {
		k, nbf int
		bound  float64
	}
	bound := func(k, nbf int) float64 { return psiAt(n, k, nbf).bound() }
	var candidates []candidate
	least := math.Inf(1)
	for k := psiSigma; k <= 2*psiSigma; k++ {
		lo, hi := n*k, 3*n*k
		const grid = 512
		best, value := -1, math.Inf(1)
		for i := 0; i <= grid; i++ {
			if v := bound(k, lo+(hi-lo)*i/grid); v < value {
				best, value = i, v
			}
		}
		if best < 0 {
			continue
		}
		a, b := lo+(hi-lo)*max(best-1, 0)/grid, lo+(hi-lo)*min(best+1, grid)/grid
		for b-a > 2 {
			m1, m2 := a+(b-a)/3, b-(b-a)/3
			if bound(k, m1) < bound(k, m2) {
				b = m2
			} else {
				a = m1
			}
		}
		m := a
		for x := a; x <= b; x++ {
			if bound(k, x) < bound(k, m) {
				m = x
			}
		}
		candidates = append(candidates, candidate{k, m, bound(k, m)})
		least = math.Min(least, bound(k, m))
	}
	var found psiParams
	ok := false
	for _, c := range candidates {
		if c.bound != least {
			continue
		}
		for x := max(c.nbf-2000, n*c.k); x <= min(c.nbf+2000, 3*n*c.k); x++ {
			if t, feasible := psiExact(n, c.k, x); feasible && (!ok || psiBetter(t, found)) {
				found, ok = t, true
			}
		}
	}
	for _, c := range candidates {
		if !ok {
			break
		}
		limit := float64(found.NOT)
		if c.bound > limit {
			continue
		}
		lo, hi := n*c.k, c.nbf
		for lo < hi {
			if m := (lo + hi) / 2; bound(c.k, m) <= limit {
				hi = m
			} else {
				lo = m + 1
			}
		}
		left := lo
		lo, hi = c.nbf, 3*n*c.k
		for lo < hi {
			if m := (lo + hi + 1) / 2; bound(c.k, m) <= limit {
				lo = m
			} else {
				hi = m - 1
			}
		}
		for x := left; x <= lo; x++ {
			if t, feasible := psiExact(n, c.k, x); feasible && psiBetter(t, found) {
				found = t
			}
		}
	}
	return found, ok
}

// psimpleParameters returns the parameters for the largest declared size. A
// size whose region holds no admissible tuple (only below two people) is
// raised, which is always allowed: every owner pads its filter with dummies.
func psimpleParameters(n int) (psiParams, error) {
	if n < 1 || n > 1<<24 {
		return psiParams{}, errors.New("Matching sizes must be between 1 and 16,777,216 people")
	}
	for size := n; size <= n+64; size++ {
		if p, ok := psiSearch(size); ok {
			if p.NOT >= 1<<31 {
				return psiParams{}, errors.New("This matching needs more random OTs than the engine supports")
			}
			return p, nil
		}
	}
	return psiParams{}, errors.New("No matching parameters exist for this size")
}

//go:build amd64 && gc && !purego

package main

// The feature test runs once; older x86-64 CPUs use the portable routine.
var gf128HasCLMUL = gf128CLMULAvailable()

//go:noescape
func gf128CLMULAvailable() bool

// gf128Product computes the unreduced polynomial product. gfElem's two
// little-endian uint64 limbs already have the instruction's polynomial basis.
//
//go:noescape
func gf128Product(a, b *gfElem, low, high *gfElem)

func gfMul(a, b gfElem) gfElem {
	if !gf128HasCLMUL {
		return gfMulPortable(a, b)
	}
	var low, high gfElem
	gf128Product(&a, &b, &low, &high)
	return gf128Reduce(low, high)
}

// Fold the high half with x^128 = x^7+x^2+x+1, then fold the at-most
// seven overflow bits once more. This is the existing KOS field, unchanged.
func gf128Reduce(low, high gfElem) gfElem {
	overflow := (high.hi >> 63) ^ (high.hi >> 62) ^ (high.hi >> 57)
	return gfElem{
		lo: low.lo ^ high.lo ^ (high.lo << 1) ^ (high.lo << 2) ^ (high.lo << 7) ^
			overflow ^ (overflow << 1) ^ (overflow << 2) ^ (overflow << 7),
		hi: low.hi ^ high.hi ^ (high.hi << 1) ^ (high.lo >> 63) ^
			(high.hi << 2) ^ (high.lo >> 62) ^ (high.hi << 7) ^ (high.lo >> 57),
	}
}

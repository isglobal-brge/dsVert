//go:build amd64 && gc && !purego

package ot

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
	overflow := (high.Hi >> 63) ^ (high.Hi >> 62) ^ (high.Hi >> 57)
	return gfElem{
		Lo: low.Lo ^ high.Lo ^ (high.Lo << 1) ^ (high.Lo << 2) ^ (high.Lo << 7) ^
			overflow ^ (overflow << 1) ^ (overflow << 2) ^ (overflow << 7),
		Hi: low.Hi ^ high.Hi ^ (high.Hi << 1) ^ (high.Lo >> 63) ^
			(high.Hi << 2) ^ (high.Lo >> 62) ^ (high.Hi << 7) ^ (high.Lo >> 57),
	}
}

//go:build !amd64 || !gc || purego

package ot

func gfMul(a, b gfElem) gfElem { return gfMulPortable(a, b) }

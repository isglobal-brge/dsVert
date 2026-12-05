//go:build !amd64 || !gc || purego

package main

func gfMul(a, b gfElem) gfElem { return gfMulPortable(a, b) }

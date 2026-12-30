package main

import checkedot "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"

type gfElem = checkedot.CheckElement

var (
	iknpKOSSeed   = checkedot.CheckSeed
	iknpKOSChi    = checkedot.CheckWeight
	gfAdd         = checkedot.CheckAdd
	gfMul         = checkedot.CheckMul
	gfMulPortable = checkedot.CheckMulPortable
	labelToGf     = checkedot.CheckLabel
)

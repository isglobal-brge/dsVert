package main

import (
	"errors"
	"math"
	"math/big"

	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
)

type crossPackingChoice struct {
	Direct      bool   `json:"direct"`
	Stride      int    `json:"stride"`
	Lanes       int    `json:"lanes"`
	Width       uint64 `json:"width"`
	Uploads     int    `json:"uploads"`
	Polynomials int64  `json:"polynomials"`
	Resident    int64  `json:"resident"`
}

const crossResidentBudget int64 = 384 << 20

// Match the exact public norm used by the R producer and native session.
// Ring state remains below the same planning target; it is not an RSS proof.
func chooseCrossPacking(rows, inputs, outputs, fraction, terms int) (crossPackingChoice, error) {
	if rows < 1 || inputs < 1 || outputs < 1 || outputs >= 8192 || fraction < 0 || fraction > (math.MaxInt-2)/2 || terms < 1 ||
		rows > math.MaxInt/inputs {
		return crossPackingChoice{}, errors.New("invalid public packing dimensions")
	}
	bound := new(big.Int).Lsh(big.NewInt(int64(rows)), uint(2*fraction+2))
	bound.Mul(bound, big.NewInt(int64(terms)))
	var best *crossPackingChoice
	consider := func(stride int, direct bool) {
		uploads := (rows*inputs-1)/(8192/stride) + 1
		layout := xsum.Layout{Uploads: uploads, Targets: outputs + 1, Direct: direct}
		if stride > 1 {
			layout.Packing = stride
		}
		width, lanes, err := xsum.ProfileCapacity(bound, layout)
		if err != nil {
			return
		}
		groups := (outputs-1)/stride + 1
		polynomials := int64(1) + 2*(int64(uploads)+int64(groups)+1)
		resident := int64(8192*4*8) * int64(lanes) * int64(4*(groups+1)+2+64)
		if !direct {
			polynomials = 169 + 2*(int64(uploads)+1)
			resident = int64(8192*4*8) * int64(lanes) * int64(4*(outputs+1)+2*169+64)
		}
		c := crossPackingChoice{direct, stride, lanes, width, uploads, polynomials * int64(lanes), resident}
		allowed := resident <= crossResidentBudget
		if best == nil || (allowed && best.Resident > crossResidentBudget) ||
			(allowed && best.Resident <= crossResidentBudget && c.Polynomials < best.Polynomials) ||
			(!allowed && best.Resident > crossResidentBudget && (resident < best.Resident ||
				(resident == best.Resident && c.Polynomials < best.Polynomials))) {
			best = &c
		}
	}
	for stride := 1; stride <= 8192; stride *= 2 {
		consider(stride, true)
	}
	consider(1, false)
	if best == nil {
		return crossPackingChoice{}, errors.New("cross-sum tile exceeds ciphertext correctness budget")
	}
	return *best, nil
}

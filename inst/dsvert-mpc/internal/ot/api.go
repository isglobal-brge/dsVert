package ot

import (
	"errors"
	"github.com/markkurossi/mpc/ot"
)

const Security = iknpK

// Kernel bindings preserve the existing handlers and byte transcripts.
// SenderLabels is a kernel only; callers must verify its KOS opener. New
// consumers use ExtendSender, which returns no labels before verification.
var (
	RandomBaseWires     = iknpRandomBaseWires
	ReceiverExtend      = iknpReceiverExtend
	SenderLabels        = iknpSenderLabels
	Pad                 = iknpPad
	ReceiverCheck       = iknpReceiverKOSCheck
	VerifyCheck         = iknpSenderKOSVerify
	EncodeCheck         = iknpKOSEncode
	DecodeCheckRequired = iknpKOSDecodeRequired
)

func ExtendReceiver(wires []ot.Wire, choices []bool, batch int, kind, domain string) ([]ot.Label, []byte, string, error) {
	if len(wires) != Security || len(choices) == 0 || batch < 1 || kind == "" || domain == "" {
		return nil, nil, "", errors.New("invalid OT extension shape or domain")
	}
	labels, u, err := iknpReceiverExtend(wires, choices, domain)
	if err != nil {
		return nil, nil, "", err
	}
	x, t := iknpReceiverKOSCheck(labels, choices, u, batch, kind, domain)
	return labels, u, iknpKOSEncode(x, t), nil
}

func ExtendSender(base []ot.Label, increment ot.Label, u []byte, count, batch int, kind, domain, check string) ([]ot.Label, error) {
	if len(base) != Security || count < 1 || batch < 1 || kind == "" || domain == "" {
		return nil, errors.New("invalid OT extension shape or domain")
	}
	x, t, err := iknpKOSDecodeRequired(check)
	if err != nil {
		return nil, err
	}
	labels, err := iknpSenderLabels(base, increment, u, count, domain)
	if err != nil {
		return nil, err
	}
	if !iknpSenderKOSVerify(labels, increment, u, batch, kind, domain, x, t) {
		return nil, errors.New("OT consistency check failed")
	}
	return labels, nil
}

// Field-kernel bindings retain existing test oracles. These are binary OT
// check elements, distinct from the MPC prime field.
type CheckElement = gfElem

var (
	CheckSeed        = iknpKOSSeed
	CheckWeight      = iknpKOSChi
	CheckAdd         = gfAdd
	CheckMul         = gfMul
	CheckMulPortable = gfMulPortable
	CheckLabel       = labelToGf
)

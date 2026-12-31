package mpc

import "math/big"

// DefaultBitBackend selects only completed native measurement profiles. Those
// observations include both mask widths and cold setup for 1,024 requests.
// This is an internal test-engine choice, not a registered model endpoint or
// a DSI price. Mixed/unmeasured schedules keep the arithmetic baseline.
func DefaultBitBackend(p Plan) string {
	prime, ok := new(big.Int).SetString(p.Prime, 10)
	if !ok || len(p.Owners) != 2 || p.MaskBits != 64 || p.CheckBits != 40 || p.OTBits != 128 {
		return "arithmetic"
	}
	trunc, compare := 0, 0
	for _, w := range p.Wires {
		switch w.Op {
		case "input", "add", "mul", "scale", "affine":
		case "truncpr":
			if w.Fraction != 40 || w.Drop != 40 || w.IntegerBits != 83 || prime.BitLen() != 152 {
				return "arithmetic"
			}
			trunc++
		case "ltz":
			if w.IntegerBits != 43 || prime.BitLen() != 128 {
				return "arithmetic"
			}
			compare++
		default:
			return "arithmetic"
		}
	}
	if trunc >= edaCount || compare >= edaCount {
		return "edabits"
	}
	return "arithmetic"
}

// NewMASCOTForPlan leaves explicit backend constructors available for
// calibration of profiles that have not yet completed a measurement.
func NewMASCOTForPlan(p Plan, transport PeerTransport, journal Journal) *mascot {
	if DefaultBitBackend(p) == "edabits" {
		return NewMASCOTEdaBits(transport, journal)
	}
	return NewMASCOT(transport, journal)
}

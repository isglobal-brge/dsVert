//go:build !dsvert_p5_test || !dsvert_p5_softspoken

package mpc

import "github.com/markkurossi/mpc/ot"

func mascotExtension(m *mascot, label string, choices []bool) (map[string][][2]ot.Label, map[string][]ot.Label, error) {
	return m.rotIKNP(label, choices)
}

func measuredOT() string { return "iknp" }

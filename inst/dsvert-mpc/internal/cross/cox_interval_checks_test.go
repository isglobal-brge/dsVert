//go:build dsvert_p5_test

package cross

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"testing"
)

// Named invalid-interval fixture. It changes owner data, not protocol messages.
func TestCoxSplitIntervalRefusal(t *testing.T) {
	for _, owners := range []int{2, 3} {
		t.Run(fmt.Sprint(owners), func(t *testing.T) {
			command := exec.Command(os.Args[0], "-test.run=^TestCoxSplitIntervalChild$", "-test.timeout=120s")
			command.Env = append(os.Environ(), "DSVERT_COX_INTERVAL_OWNERS="+fmt.Sprint(owners))
			out, err := command.CombinedOutput()
			if err == nil || !bytes.Contains(out, []byte("Cox entry must precede stop")) {
				t.Fatal("joint invalid interval was not refused")
			}
		})
	}
}
func TestCoxSplitIntervalChild(t *testing.T) {
	value := os.Getenv("DSVERT_COX_INTERVAL_OWNERS")
	if value == "" {
		t.Skip("named refusal child")
	}
	owners, err := strconv.Atoi(value)
	fixtureRequire(t, err)
	d := coxCheckData(owners)
	d.EntryOwner = owners - 1
	d.Entry = make([]float64, len(d.X))
	d.Entry[0] = d.Time[0]
	fixtureRequire(t, d.validate()) // cross-owner inequality belongs in the circuit
	coxFit(t, d)
}

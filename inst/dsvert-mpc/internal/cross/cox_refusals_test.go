//go:build dsvert_p5_test

package cross

import (
	"bytes"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Named admission/numerical/continuation fixtures, not altered protocol
// transcripts. Existing checked-OT tests cover their own rejection boundary.
func TestCoxNamedRefusals(t *testing.T) {
	for _, name := range []string{"rare-events", "stale-continuation"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCoxRefusalChild$")
		cmd.Env = append(os.Environ(), "DSVERT_COX_REFUSAL="+name)
		out, e := cmd.CombinedOutput()
		if e == nil || !bytes.Contains(out, []byte("FAIL")) {
			t.Fatalf("named refusal %s was not enforced", name)
		}
	}
	d := coxCheckData(2)
	d.Ties = "exact"
	d.Cap = 2
	result := coxFit(t, d)
	if result["route"] != "engine: exact tie above public cap" || result["completed"] != false {
		t.Fatal("above-cap engine route lost")
	}
	zero := ScaleTotal{scaleRat(0), scaleRat(0)}
	_, e := coxFinish(d, []*big.Rat{scaleRat(0), scaleRat(0)}, coxEvaluation{Score: []ScaleTotal{zero, zero}, Information: [][]ScaleTotal{{zero, zero}, {zero, zero}}, Loglik: zero})
	if e == nil {
		t.Fatal("singular information accepted")
	}
}
func TestCoxRefusalChild(t *testing.T) {
	name := os.Getenv("DSVERT_COX_REFUSAL")
	if name == "" {
		t.Skip("named refusal child")
	}
	d := coxCheckData(2)
	switch name {
	case "rare-events":
		d.Status[4] = 0
		d.Status[5] = 0
		d.Events = 4
	case "stale-continuation":
		path := filepath.Join(t.TempDir(), "state.json")
		fixtureRequire(t, os.WriteFile(path, []byte(`{"Input":"changed","Binary":"changed"}`), 0600))
		t.Setenv("DSVERT_COX_STATE", path)
	default:
		t.Fatal("unknown named refusal")
	}
	coxFit(t, d)
}

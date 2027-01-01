//go:build dsvert_p5_test

package cross

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A checkpoint suspends this very call stack. Only public progress goes to
// disk; all owner state stays in the test process. Losing the process loses
// this session. The ordinary public-state restart path remains separate.
var unitSession struct {
	sequence int
	timer    *time.Timer
}

func unitLive() bool { return os.Getenv("DSVERT_UNIT_CONTROL") != "" }

func unitStart(t *testing.T) {
	if !unitLive() {
		return
	}
	unitSession.sequence = 0
	unitSession.timer = time.AfterFunc(850*time.Second, func() { os.Exit(124) })
	t.Cleanup(func() { unitSession.timer.Stop() })
}

func unitCheckpoint(t *testing.T, f *ScaleFixture, phase string) {
	t.Helper()
	if !unitLive() {
		return
	}
	unitSession.timer.Stop()
	unitSession.sequence++
	control := os.Getenv("DSVERT_UNIT_CONTROL")
	progress := map[string]any{"sequence": unitSession.sequence, "phase": phase,
		"status": "continuation", "continuation": true, "completed": false,
		"passes": unitSession.sequence, "cost": f.he.Cost, "production_release": false,
		"whole_fit_certificate": false, "live_session": true}
	raw, err := json.Marshal(progress)
	fixtureRequire(t, err)
	path := filepath.Join(filepath.Dir(control), "checkpoint.json")
	fixtureRequire(t, os.WriteFile(path+".tmp", raw, 0600))
	fixtureRequire(t, os.Rename(path+".tmp", path))
	// An abandoned controller cannot leave a fixture resident indefinitely.
	idle := time.AfterFunc(850*time.Second, func() { os.Exit(125) })
	command, err := os.ReadFile(control)
	idle.Stop()
	fixtureRequire(t, err)
	if strings.TrimSpace(string(command)) != fmt.Sprint(unitSession.sequence) {
		t.Fatal("live continuation checkpoint changed")
	}
	unitSession.timer.Reset(850 * time.Second)
}

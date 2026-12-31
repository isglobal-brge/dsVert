//go:build dsvert_p5_test

package mpc

// Benchmark-only, resident continuation. No share, mask, seed, session key or
// preprocessing material is serialized. All owners remain in the same live
// session while the external controller accounts each bounded active segment.
import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

var coxSegmentStarted = time.Now()
var coxSegmentNumber int
var coxSegmentLock sync.Mutex

func coxSegment(t *testing.T) {
	root := os.Getenv("DSVERT_P5_SEGMENT_ROOT")
	if root == "" {
		return
	}
	coxSegmentLock.Lock()
	defer coxSegmentLock.Unlock()
	seconds, err := strconv.Atoi(os.Getenv("DSVERT_P5_SEGMENT_SECONDS"))
	if err != nil || seconds < 1 || seconds > 600 {
		t.Fatal("invalid benchmark segment duration")
	}
	if time.Since(coxSegmentStarted) < time.Duration(seconds)*time.Second {
		return
	}
	coxSegmentNumber++
	state, _ := json.Marshal(map[string]any{"segment": coxSegmentNumber, "pid": os.Getpid(), "status": "paused", "secret_state_saved": false})
	path := filepath.Join(root, "paused.json")
	if err := os.WriteFile(path+".tmp", state, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
	resume := filepath.Join(root, fmt.Sprintf("resume-%d", coxSegmentNumber))
	for {
		if _, err := os.Stat(resume); err == nil {
			break
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := os.Remove(resume); err != nil {
		t.Fatal(err)
	}
	coxSegmentStarted = time.Now()
}

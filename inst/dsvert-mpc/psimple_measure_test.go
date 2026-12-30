package main

import (
	"fmt"
	"os"
	"runtime"
	"testing"
	"time"
)

// Measures one alignment in-process: all owners in this process, the client's
// relay replaced by FIFO queues, one core. Reports engine seconds, bytes
// between servers (sealed packets as base64url text, and raw), packets and the
// Go heap's high-water mark for all owners together.
//
//	DSVERT_PSI_MEASURE=4,10000 go test -run TestPSImpleMeasure -v
//
// A third and fourth field force rows to be sent again (1) and set the filter
// positions held at once, to price the layouts used for large sizes.
func TestPSImpleMeasure(t *testing.T) {
	spec := os.Getenv("DSVERT_PSI_MEASURE")
	if spec == "" {
		t.Skip("set DSVERT_PSI_MEASURE=owners,people[,resend,chunk] to measure an alignment")
	}
	var m, n, resend, chunk int
	if k, _ := fmt.Sscanf(spec, "%d,%d,%d,%d", &m, &n, &resend, &chunk); k < 2 || m < 3 || n < 100 {
		t.Fatal("DSVERT_PSI_MEASURE must be owners,people[,resend,chunk]")
	}
	psiLayout(t, resend == 1, chunk)
	// As tests/multi-owner-matching.R: 60 % in common, 10 % shared with each
	// neighbour, the rest own; owner i holds n - i people.
	sets := make([][]string, m)
	common := 6 * n / 10
	for i := range sets {
		for c := 0; c < common; c++ {
			sets[i] = append(sets[i], fmt.Sprintf("v8:c%07d", c))
		}
		for _, p := range []int{i, (i + m - 1) % m} {
			for c := 0; c < n/10; c++ {
				sets[i] = append(sets[i], fmt.Sprintf("v9:p%d-%06d", p, c))
			}
		}
		for c := 0; len(sets[i]) < n-i; c++ {
			sets[i] = append(sets[i], fmt.Sprintf("v9:o%d-%06d", i, c))
		}
	}
	fs := psiFixture(t, sets)
	var peak uint64
	stop := make(chan bool)
	go func() {
		var s runtime.MemStats
		for {
			runtime.ReadMemStats(&s)
			peak = max(peak, s.HeapInuse+s.StackInuse)
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	start := time.Now()
	wires, err := psiRelay(t, fs, nil)
	seconds := time.Since(start).Seconds()
	close(stop)
	if err != nil {
		t.Fatal(err)
	}
	text := 0
	for _, w := range wires {
		text += w.bytes
	}
	for _, f := range fs {
		if len(f.match.rows) != common {
			t.Fatalf("%d rows in common, want %d", len(f.match.rows), common)
		}
	}
	p, _ := psimpleParameters(n)
	t.Logf("owners=%d n=%d resend=%v chunks=%d engine_seconds=%.1f packets=%d text_bytes=%d raw_bytes=%d heap_peak_all_owners=%d model_need_one_owner=%d",
		m, n, psiResend(p, m), (p.NBF+min(p.NBF, psiChunkMax)-1)/min(p.NBF, psiChunkMax), seconds, len(wires), text, text*3/4, peak, psiMemoryNeed(p, m))
}

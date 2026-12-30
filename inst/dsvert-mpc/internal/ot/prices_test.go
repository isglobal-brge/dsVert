package ot

import (
	"crypto/elliptic"
	crand "crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/markkurossi/mpc/ot"
)

// Supplemental native kernel prices only. No triples, edaBits or transport
// prices are inferred from OT label timing. This is absent from production.
type priceBase struct {
	wires     []ot.Wire
	base      []ot.Label
	increment ot.Label
}

func priceNewBase(t *testing.T) priceBase {
	t.Helper()
	curve := elliptic.P256()
	setup, err := ot.GenerateCOSenderSetup(crand.Reader, curve)
	if err != nil {
		t.Fatal(err)
	}
	wires, err := iknpRandomBaseWires()
	if err != nil {
		t.Fatal(err)
	}
	increment, err := ot.NewLabel(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	choices := make([]bool, Security)
	for i := range choices {
		choices[i] = increment.Bit(i) == 1
	}
	bundle, points, err := ot.BuildCOChoices(crand.Reader, curve, setup.Ax, setup.Ay, choices)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := ot.EncryptCOCiphertexts(curve, setup, points, wires)
	if err != nil {
		t.Fatal(err)
	}
	base, err := ot.DecryptCOCiphertexts(curve, bundle, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	return priceBase{wires, base, increment}
}
func priceCore() float64 {
	var r syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &r); err != nil {
		panic(err)
	}
	return float64(r.Utime.Sec+r.Stime.Sec) + float64(r.Utime.Usec+r.Stime.Usec)/1e6
}
func TestOTPrices(t *testing.T) {
	if os.Getenv("DSVERT_P5_OT_PRICE") != "1" {
		t.Skip("explicit bounded benchmark only")
	}
	count, err := strconv.Atoi(os.Getenv("DSVERT_P5_BATCH"))
	if err != nil || count < 1 {
		t.Fatal("invalid public batch")
	}
	owners, err := strconv.Atoi(os.Getenv("DSVERT_P5_OWNERS"))
	if err != nil || (owners != 2 && owners != 3) {
		t.Fatal("invalid benchmark roster")
	}
	workers := 1
	if v := os.Getenv("DSVERT_P5_WORKERS"); v != "" {
		workers, err = strconv.Atoi(v)
		if err != nil {
			t.Fatal(err)
		}
	}
	if workers < 1 || workers > 2 || runtime.GOMAXPROCS(0) != workers {
		t.Fatal("invalid worker benchmark budget")
	}
	parallel := func(count int, run func(int)) {
		var wg sync.WaitGroup
		jobs := make(chan int, count)
		for i := 0; i < count; i++ {
			jobs <- i
		}
		close(jobs)
		for worker := 0; worker < workers; worker++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range jobs {
					run(i)
				}
			}()
		}
		wg.Wait()
	}
	for trial := 1; trial <= 3; trial++ {
		start, cpu := time.Now(), priceCore()
		pairs := [][2]int{}
		for i := 0; i < owners; i++ {
			for j := 0; j < owners; j++ {
				if i != j {
					pairs = append(pairs, [2]int{i, j})
				}
			}
		}
		bases := make([]priceBase, len(pairs))
		parallel(len(pairs), func(i int) { bases[i] = priceNewBase(t) })
		baseWall, baseCPU := time.Since(start).Seconds(), priceCore()-cpu
		for _, phase := range []string{"first-extension", "reused-base-extension"} {
			start, cpu = time.Now(), priceCore()
			raws := make([]int, len(bases))
			parallel(len(bases), func(pair int) {
				b := bases[pair]
				choices := make([]bool, count)
				for i := range choices {
					choices[i] = (i+pair)%3 == 0
				}
				domain := fmt.Sprintf("p5-fixture-%d-%d-%s", trial, pair, phase)
				recv, u, check, err := ExtendReceiver(b.wires, choices, count, "field-256", domain)
				if err != nil {
					t.Fatal(err)
				}
				send, err := ExtendSender(b.base, b.increment, u, count, count, "field-256", domain, check)
				if err != nil {
					t.Fatal(err)
				}
				for i, got := range send {
					want := recv[i]
					if choices[i] {
						want.Xor(b.increment)
					}
					if want != got {
						t.Fatal("OT correlation mismatch")
					}
				}
				raws[pair] = len(u) + 32
			})
			raw := 0
			for _, size := range raws {
				raw += size
			}
			wall, core := time.Since(start).Seconds(), priceCore()-cpu
			row := map[string]any{"primitive": "checked_ot_seed_label", "scope": "native-kernel-only",
				"owners": owners, "workers": workers, "batch": count, "trial": trial, "phase": phase, "units": count * len(bases),
				"base_ot_wall_seconds": baseWall, "base_ot_core_seconds": baseCPU, "extension_wall_seconds": wall,
				"extension_core_seconds": core, "raw_extension_bytes": raw, "authenticated_envelope_bytes": nil,
				"dsi_request_bytes": nil, "dsi_reply_bytes": nil, "relay_rounds": nil,
				"field_bits": 256, "fraction": 40, "mask_bits": 64, "check_bits": 40, "ot_bits": 128}
			encoded, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Printf("P5_PRICE %s\n", encoded)
		}
	}
}

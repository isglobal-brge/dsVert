package main

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// psiFixture binds m owners and prepares their identifier columns.
func psiFixture(t *testing.T, sets [][]string) []*federation {
	t.Helper()
	fs, hs, plan, trust := federationFixture(t, len(sets))
	for _, f := range fs {
		if err := f.bind(hs, plan, trust); err != nil {
			t.Fatal(err)
		}
		f.ready = true
	}
	// Owners in the plan's key order hold the sets in the given order.
	ordered := []*federation{}
	for _, key := range fs[0].keys() {
		for _, f := range fs {
			if f.self.Body.Key == key {
				ordered = append(ordered, f)
			}
		}
	}
	for i, f := range ordered {
		ids := append([]string(nil), sets[i]...)
		rows := make([]int, len(ids))
		for j := range rows {
			rows[j] = j + 1
		}
		d := sha256.Sum256(canonical(ids))
		f.match = &alignment{ids: ids, eligible: rows, fingerprint: d[:], minimum: 3}
	}
	return ordered
}

type psiWire struct {
	from, to int
	step     string
	bytes    int
}

func psiRelay(t *testing.T, fs []*federation, tamper func(n int, to int, token string) []string) ([]psiWire, error) {
	return psiRelayWith(t, fs, tamper)
}

// psiRelayWith plays the client: FIFO delivery per recipient, bounded pulls.
// A tamper function may replace a packet by several, or send it to "@owner".
func psiRelayWith(t *testing.T, fs []*federation, tamper func(n int, to int, token string) []string) ([]psiWire, error) {
	t.Helper()
	index := map[string]int{}
	for i, f := range fs {
		index[f.self.Body.Key] = i
	}
	queues := make([][]string, len(fs))
	var wires []psiWire
	route := func(from int, out interface{}) {
		o := out.(map[string]interface{})
		to, packets := o["to"].([]string), o["packets"].([]string)
		for i, p := range packets {
			var pk packet
			if err := untoken(p, &pk); err != nil {
				t.Fatal(err)
			}
			j := index[to[i]]
			wires = append(wires, psiWire{from, j, pk.Step, len(p)})
			out := []string{p}
			if tamper != nil {
				out = tamper(len(wires), j, p)
			}
			if len(out) == 2 && strings.HasPrefix(out[0], "@") {
				j, _ = strconv.Atoi(out[0][1:])
				out = out[1:]
			}
			queues[j] = append(queues[j], out...)
		}
	}
	status := make([]string, len(fs))
	for i, f := range fs {
		if err := f.psiStart(); err != nil {
			return wires, err
		}
		out, err := f.psiStep(nil, 1<<20)
		if err != nil {
			return wires, err
		}
		route(i, out)
		status[i] = out.(map[string]interface{})["status"].(string)
	}
	for round := 0; ; round++ {
		moved := false
		for i, f := range fs {
			if status[i] == "done" && len(queues[i]) == 0 {
				continue
			}
			batch := queues[i]
			queues[i] = nil
			out, err := f.psiStep(batch, 1<<20)
			if err != nil {
				return wires, err
			}
			before := len(wires)
			route(i, out)
			status[i] = out.(map[string]interface{})["status"].(string)
			moved = moved || len(batch) > 0 || len(wires) > before
		}
		done := true
		for i := range fs {
			done = done && status[i] == "done" && len(queues[i]) == 0
		}
		if done {
			return wires, nil
		}
		if !moved {
			return wires, fmt.Errorf("matching stalled after %d rounds", round)
		}
	}
}

func psiSets(m, common, extra, pair int) ([][]string, []string) {
	sets := make([][]string, m)
	var want []string
	for i := 0; i < common; i++ {
		id := fmt.Sprintf("v6:c%05d", i)
		want = append(want, id)
		for j := range sets {
			sets[j] = append(sets[j], id)
		}
	}
	for j := range sets {
		for i := 0; i < extra; i++ {
			sets[j] = append(sets[j], fmt.Sprintf("v9:o%d-%05d", j, i))
		}
		// Pairwise overlaps: owners j and j+1 share `pair` people that the
		// others lack.
		for i := 0; i < pair; i++ {
			sets[j] = append(sets[j], fmt.Sprintf("v9:p%d-%05d", j, i))
			sets[(j+1)%m] = append(sets[(j+1)%m], fmt.Sprintf("v9:p%d-%05d", j, i))
		}
	}
	for j := range sets {
		perm := append([]string(nil), sets[j]...)
		sort.Slice(perm, func(a, b int) bool {
			ha, hb := sha256.Sum256([]byte(fmt.Sprint(j, perm[a]))), sha256.Sum256([]byte(fmt.Sprint(j, perm[b])))
			return string(ha[:]) < string(hb[:])
		})
		sets[j] = perm
	}
	sort.Strings(want)
	return sets, want
}

func psiCheckResult(t *testing.T, fs []*federation, sets [][]string, want []string) {
	t.Helper()
	var order []string
	for i, f := range fs {
		if f.match.psi != nil || len(f.match.rows) != len(want) || f.match.id == "" || f.match.id != fs[0].match.id {
			t.Fatalf("owner %d: %d rows, id %q", i, len(f.match.rows), f.match.id)
		}
		got := make([]string, len(f.match.rows))
		for r, row := range f.match.rows {
			got[r] = sets[i][row-1]
		}
		if i == 0 {
			order = got
		} else if !slices.Equal(order, got) {
			t.Fatalf("owner %d orders the common people differently", i)
		}
		sorted := append([]string(nil), got...)
		sort.Strings(sorted)
		if !slices.Equal(sorted, want) {
			t.Fatalf("owner %d: wrong common set", i)
		}
	}
}

// psiLayout sets the two sizes that adapt by themselves: whether senders keep
// their strings and how many filter positions an owner holds at once.
func psiLayout(t *testing.T, resend bool, chunk int) {
	t.Helper()
	rows, positions := psiRowBudget, psiChunkMax
	t.Cleanup(func() { psiRowBudget, psiChunkMax = rows, positions })
	if resend {
		psiRowBudget = 0
	}
	if chunk > 0 {
		psiChunkMax = chunk
	}
}

func TestPSImpleThreeAndFourOwners(t *testing.T) {
	for _, layout := range []struct {
		resend bool
		chunk  int
	}{{false, 0}, {true, 0}, {false, 4096}, {true, 4096}} {
		t.Run(fmt.Sprintf("resend=%v,chunk=%d", layout.resend, layout.chunk), func(t *testing.T) {
			psiLayout(t, layout.resend, layout.chunk)
			psiThreeAndFour(t)
		})
	}
}

func psiThreeAndFour(t *testing.T) {
	for _, m := range []int{3, 4} {
		sets, want := psiSets(m, 40, 15, 9)
		// Unequal sizes: dummies fill the smaller filters.
		sets[1] = append(sets[1], "v9:only-one-more")
		fs := psiFixture(t, sets)
		if _, err := psiRelay(t, fs, nil); err != nil {
			t.Fatal(err)
		}
		psiCheckResult(t, fs, sets, want)
		receipts := map[string]map[string]string{}
		for _, f := range fs {
			r, err := f.receipt("aligned", true)
			if err != nil {
				t.Fatal(err)
			}
			receipts[f.self.Body.Key] = r
		}
		for _, f := range fs {
			in := map[string]string{}
			for _, g := range fs {
				if g != f {
					in[g.self.Body.Key] = receipts[g.self.Body.Key][f.self.Body.Key]
				}
			}
			if ok, err := f.acknowledge("aligned", in); err != nil || !ok {
				t.Fatal("owners did not confirm the same people", err)
			}
		}
	}
}

func TestPSImpleEmptyIntersectionStops(t *testing.T) {
	sets, _ := psiSets(3, 0, 20, 6)
	fs := psiFixture(t, sets)
	_, err := psiRelay(t, fs, nil)
	if err == nil || err.Error() != "Too few people are in common for nfilter.subset" {
		t.Fatalf("got %v", err)
	}
}

func TestPSImpleOldRingRefusedForThreeOwners(t *testing.T) {
	sets, _ := psiSets(3, 5, 1, 0)
	fs := psiFixture(t, sets)
	if _, err := fs[0].mask(); err == nil {
		t.Fatal("the collecting protocol still runs with three owners")
	}
}

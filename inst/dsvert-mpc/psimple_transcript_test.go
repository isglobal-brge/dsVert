package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/markkurossi/mpc/ot"
)

type psiTranscript struct {
	client  []psiWire
	owners  [][]string
	filters map[[2]int][]ot.Label // (leader, sender) -> received GBF_i*
	base    map[int][]ot.Label    // leader -> codewords of its items in GBF_0
	hash    map[int]psiHash
	items   map[int][][]byte
}

func psiCapture(t *testing.T, sets [][]string) (psiTranscript, []*federation) {
	t.Helper()
	tr := psiTranscript{owners: make([][]string, len(sets)), filters: map[[2]int][]ot.Label{}, base: map[int][]ot.Label{}, hash: map[int]psiHash{}, items: map[int][][]byte{}}
	psiObserve = func(owner, from int, step string, plain []byte) {
		tr.owners[owner] = append(tr.owners[owner], fmt.Sprintf("%d %s %d", from, step, len(plain)))
		if strings.HasSuffix(step, "/filter") {
			for i := 0; i+16 <= len(plain); i += 16 {
				var l ot.Label
				l.SetBytes(plain[i:])
				tr.filters[[2]int{owner, from}] = append(tr.filters[[2]int{owner, from}], l)
			}
		}
	}
	psiObserveOutput = func(owner int, base []ot.Label, h psiHash, items [][]byte) {
		tr.base[owner], tr.hash[owner], tr.items[owner] = base, h, items
	}
	defer func() { psiObserve, psiObserveOutput = nil, nil }()
	fs := psiFixture(t, sets)
	wires, err := psiRelay(t, fs, nil)
	if err != nil {
		t.Fatal(err)
	}
	tr.client = wires
	return tr, fs
}

// A functional check of every message each party receives (not an attack): two
// inputs with the same sizes and the same people in common, one with large
// pairwise overlaps and one with none, give the client and every owner the
// same messages in the same order and of the same lengths; the only content
// that depends on the sets is the leader's complete filter, whose codewords
// vanish exactly on the people that every owner holds; without any one
// owner's filter no codeword vanishes, pairwise overlaps included.
func TestPSImpleTranscriptShowsNoPairwiseOverlap(t *testing.T) {
	for _, resend := range []bool{false, true} {
		psiLayout(t, resend, 4096)
		psiTranscriptCheck(t)
	}
}

func psiTranscriptCheck(t *testing.T) {
	for _, m := range []int{3, 4} {
		pairwise, want := psiSets(m, 30, 12, 8)
		disjoint, _ := psiSets(m, 30, 28, 0)
		a, fs := psiCapture(t, pairwise)
		b, _ := psiCapture(t, disjoint)
		if !slices.Equal(a.client, b.client) {
			t.Fatalf("m=%d: the client's view depends on the pairwise overlaps", m)
		}
		for i := range a.owners {
			if !slices.Equal(a.owners[i], b.owners[i]) {
				t.Fatalf("m=%d: owner %d receives different messages", m, i)
			}
			for _, line := range a.owners[i] {
				if strings.Contains(line, "/filter") && !strings.HasPrefix(strings.SplitN(line, " ", 2)[1], fmt.Sprintf("psi/%d/", i)) {
					t.Fatalf("m=%d: owner %d received a filter of a run it does not lead", m, i)
				}
			}
		}
		common := map[string]bool{}
		for _, id := range want {
			common[id] = true
		}
		for leader := 0; leader < m; leader++ {
			h, items := a.hash[leader], a.items[leader]
			var senders []int
			for j := 0; j < m; j++ {
				if j != leader {
					senders = append(senders, j)
				}
			}
			for subset := 0; subset < 1<<len(senders); subset++ {
				all := subset == 1<<len(senders)-1
				zeros := 0
				var idx []uint32
				for x, item := range items {
					y := a.base[leader][x]
					idx = h.indices(item, idx)
					for bit, j := range senders {
						if subset>>bit&1 == 1 {
							y.Xor(psiCodeword(a.filters[[2]int{leader, j}], idx))
						}
					}
					if y.D0 == 0 && y.D1 == 0 {
						zeros++
						if !all || !common[pairwise[leader][x]] {
							t.Fatalf("m=%d: leader %d finds %s with filters %b", m, leader, pairwise[leader][x], subset)
						}
					}
				}
				if all && zeros != len(want) {
					t.Fatalf("m=%d: leader %d finds %d of %d", m, leader, zeros, len(want))
				}
			}
		}
		psiCheckResult(t, fs, pairwise, want)
	}
}

// A changed, replayed or misdelivered packet does not open; the recipient
// records an incident with the claimed sender and ends its session.
func TestPSImpleChangedOrReplayedPacketIsAnIncident(t *testing.T) {
	for _, mode := range []string{"changed", "replayed", "misdelivered"} {
		for _, at := range []int{5, 40, 120} {
			sets, _ := psiSets(3, 20, 5, 3)
			fs := psiFixture(t, sets)
			victim, sender := -1, ""
			_, err := psiRelayWith(t, fs, func(n, to int, token string) []string {
				if n != at {
					return []string{token}
				}
				var p packet
				if untoken(token, &p) != nil {
					t.Fatal("unreadable packet")
				}
				victim, sender = to, p.Sender
				switch mode {
				case "changed":
					b := []byte(token)
					i := len(b) - 10
					if b[i] == 'A' {
						b[i] = 'B'
					} else {
						b[i] = 'A'
					}
					return []string{string(b)}
				case "replayed":
					return []string{token, token}
				}
				victim = (to + 1) % 3
				if fs[victim].self.Body.Key == p.Sender {
					victim = (to + 2) % 3
				}
				return []string{"@" + fmt.Sprint(victim), token}
			})
			if err == nil || !strings.Contains(err.Error(), "locked until its administrator clears the incident") {
				t.Fatalf("%s packet %d: got %v", mode, at, err)
			}
			if _, statErr := os.Lstat(incidentPath(fs[victim], sender)); statErr != nil {
				t.Fatalf("%s packet %d: no incident recorded at owner %d", mode, at, victim)
			}
			if fs[victim].match.psi != nil {
				t.Fatalf("%s packet %d: matching state kept after the incident", mode, at)
			}
		}
	}
}

// The protocol's own checks refuse inconsistent authenticated content: the
// recipient opens the packet as usual, the test changes the plaintext, and
// the check that guards that message must fail.
func TestPSImpleChecksRefuseInconsistentContent(t *testing.T) {
	cases := map[string]func([]byte) []byte{
		// A wrong proof of the opened zeros (Figure 4, step 3).
		"response": func(b []byte) []byte { b[len(b)-1] ^= 1; return b },
		// An extension tile that fails the KOS consistency check.
		"ext": func(b []byte) []byte { b[7] ^= 4; return b },
		// A permutation that repeats an OT index (width set below).
		"perm": nil,
		// A coin opening that does not match its commitment.
		"open": func(b []byte) []byte { b[0] ^= 1; return b },
		// A matrix row sent again that is not the committed one.
		"perm+rows": func(b []byte) []byte { b[len(b)-3] ^= 8; return b },
	}
	for name, change := range cases {
		suffix := strings.TrimSuffix(name, "+rows")
		psiLayout(t, suffix != name, 0)
		sets, _ := psiSets(3, 20, 5, 3)
		fs := psiFixture(t, sets)
		index := map[string]int{}
		for i, f := range fs {
			index[f.self.Body.Key] = i
		}
		queues := make([][]string, len(fs))
		route := func(out interface{}) {
			o := out.(map[string]interface{})
			for i, p := range o["packets"].([]string) {
				j := index[o["to"].([]string)[i]]
				queues[j] = append(queues[j], p)
			}
		}
		for _, f := range fs {
			if err := f.psiStart(); err != nil {
				t.Fatal(err)
			}
			out, err := f.psiStep(nil, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			route(out)
		}
		var refused error
	relay:
		for round := 0; round < 1000; round++ {
			for i, f := range fs {
				batch := queues[i]
				queues[i] = nil
				for _, token := range batch {
					var p packet
					if err := untoken(token, &p); err != nil {
						t.Fatal(err)
					}
					if strings.HasSuffix(p.Step, "/"+suffix) {
						plain, err := f.open(p.Sender, p.Step, token)
						if err != nil {
							t.Fatal(err)
						}
						if change == nil {
							// The second position repeats the first position's OT.
							w := f.match.psi.width()
							v := psiGet(plain[12:], 0, w)
							for b := w; b < 2*w; b++ {
								plain[12+b>>3] &^= 1 << uint(b&7)
							}
							psiPut(plain[12:], w, w, v)
						} else {
							plain = change(plain)
						}
						refused = f.match.psi.receive(index[p.Sender], p.Step, plain)
						break relay
					}
					out, err := f.psiStep([]string{token}, 1<<20)
					if err != nil {
						t.Fatal(err)
					}
					route(out)
				}
			}
		}
		if refused == nil {
			t.Fatalf("a changed %s message was accepted", name)
		}
		t.Logf("%s: %v", name, refused)
		var plain psiPlain
		if errors.As(refused, &plain) {
			t.Fatalf("a changed %s message ended as a plain refusal: %v", name, refused)
		}
	}
}

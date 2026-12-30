package main

import "testing"

// Table 4 of the PSImple paper (lambda 40, sigma 128): k, N_BF, N_OT, N1OT,
// Ncc, Nmaxones for n = 2^8 ... 2^20.
var psiTable4 = map[int][6]int{
	8:  {147, 64733, 74379, 32885, 7473, 3627},
	10: {139, 229055, 250684, 116132, 17748, 8719},
	12: {134, 851085, 901106, 428425, 42882, 21160},
	14: {132, 3253782, 3373092, 1637989, 105863, 52620},
	16: {131, 12660342, 12948963, 6376614, 262924, 131385},
	18: {130, 49786942, 50491817, 25026621, 655322, 327830},
	20: {129, 197052485, 198793103, 98728744, 1644397, 821450},
}

func TestPSImpleParametersReproduceTable4(t *testing.T) {
	for e, want := range psiTable4 {
		got, err := psimpleParameters(1 << e)
		if err != nil {
			t.Fatal(err)
		}
		switch e {
		case 16, 18:
			// The written roundings (floor on Nmaxones, ceilings on Nmaxhonest and
			// N_delta) admit a neighbouring tuple; the table's own tuple needs four
			// more opened OTs under them. Both lie on the flat minimum.
			if d := got.NOT - want[2]; d < -1 || d > 1 || got.K != want[0] {
				t.Fatalf("2^%d: %+v against table %v", e, got, want)
			}
			if p, ok := psiExact(1<<e, want[0], want[1]); !ok || p.NOT < got.NOT {
				t.Fatalf("2^%d: the table tuple %+v beats the search %+v", e, p, got)
			}
		default:
			if got.K != want[0] || got.NBF != want[1] || got.NOT != want[2] || got.Ncc != want[4] || got.MaxOnes != want[5] {
				t.Fatalf("2^%d: %+v against table %v", e, got, want)
			}
			// N1OT = ceil(alpha * N_OT) as written in Figure 6 and (5); the
			// table lists the value one below it.
			if got.N1OT != want[3]+1 {
				t.Fatalf("2^%d: N1OT %d against %d", e, got.N1OT, want[3])
			}
		}
	}
}

func TestPSImpleParametersAgreeWithExhaustiveSearch(t *testing.T) {
	for _, n := range []int{3, 37, 256} {
		best := psiParams{}
		ok := false
		for k := psiSigma; k <= 2*psiSigma; k++ {
			for nbf := n * k; nbf <= 3*n*k; nbf++ {
				if p, feasible := psiExact(n, k, nbf); feasible && (!ok || psiBetter(p, best)) {
					best, ok = p, true
				}
			}
		}
		got, err := psimpleParameters(n)
		if err != nil || !ok || got != best {
			t.Fatalf("n=%d: search %+v against exhaustive %+v (%v)", n, got, best, err)
		}
	}
}

func TestPSImpleParametersSatisfyClaimC1(t *testing.T) {
	for _, n := range []int{2, 3, 10, 1000, 10000, 100000} {
		p, err := psimpleParameters(n)
		if err != nil {
			t.Fatal(err)
		}
		q, ok := psiExact(p.N, p.K, p.NBF)
		if !ok || q != p || p.NOT <= p.NBF || p.N1OT >= p.NOT || p.MaxOnes >= p.Ncc || p.NBF < p.N*p.K || p.NBF > 3*p.N*p.K {
			t.Fatalf("n=%d: %+v", n, p)
		}
	}
	if _, err := psimpleParameters(0); err == nil {
		t.Fatal("empty size accepted")
	}
}

// Whatever the number of owners, the largest owner state stays within the
// budget at 100,000 and 1,000,000 people; at 100,000 senders keep their
// strings with up to four owners and receive rows again with five.
func TestPSImpleMemoryBudget(t *testing.T) {
	for _, n := range []int{100000, 1000000} {
		p, err := psimpleParameters(n)
		if err != nil {
			t.Fatal(err)
		}
		for owners := 3; owners <= 10; owners++ {
			if need := psiMemoryNeed(p, owners); need > psiMemory {
				t.Fatalf("n=%d, %d owners: %d bytes against the %d budget", n, owners, need, psiMemory)
			}
		}
	}
	p, _ := psimpleParameters(100000)
	if psiResend(p, 4) || !psiResend(p, 5) {
		t.Fatal("unexpected row layout at n = 100,000")
	}
}

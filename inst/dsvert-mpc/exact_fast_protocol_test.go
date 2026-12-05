package main

import (
	"crypto/elliptic"
	crand "crypto/rand"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/markkurossi/mpc/ot"
)

// Test-only baseline. Production has no switch for disabling or replacing KOS.
func exactFastKOSBefore(labels []ot.Label, choices []bool, u []byte, n int, ring, domain string) (gfElem, gfElem) {
	seed := iknpKOSSeed(u, n, ring, domain)
	var x, y gfElem
	for i, label := range labels {
		chi := exactFastChiReference(seed, i)
		if choices[i] {
			x = gfAdd(x, chi)
		}
		y = gfAdd(y, exactFastGFReference(chi, labelToGf(label)))
	}
	return x, y
}

func exactFastVerifyBefore(labels []ot.Label, increment ot.Label, u []byte, n int, ring, domain string, x, y gfElem) bool {
	seed := iknpKOSSeed(u, n, ring, domain)
	var q gfElem
	for i, label := range labels {
		q = gfAdd(q, exactFastGFReference(exactFastChiReference(seed, i), labelToGf(label)))
	}
	return q == gfAdd(y, exactFastGFReference(x, labelToGf(increment)))
}

type exactFastOTMeasurement struct {
	Kind            string  `json:"kind"`
	Mode            string  `json:"mode"`
	Parties         int     `json:"compute_parties"`
	Rows            int     `json:"n"`
	Columns         int     `json:"p"`
	Products        int     `json:"products"`
	OfflineSeconds  float64 `json:"base_ot_seconds"`
	OnlineSeconds   float64 `json:"online_seconds"`
	WireBytes       int64   `json:"online_wire_bytes"`
	LocalStateBytes int64   `json:"local_state_bytes"`
	Flights         int     `json:"online_one_way_flights"`
	MaxError        int     `json:"max_ring_error"`
}

// This exercises both real cryptographic roles in one Go test process. It is
// a protocol benchmark, not a network/DataSHIELD or model-fitting benchmark.
// Only the test oracle reconstructs product shares. Production openings are
// unchanged. Reuse is limited to the base OT seeds; every extension batch has
// a distinct domain, and every arithmetic masking wire is freshly generated.
func exactFastMeasureOT(t *testing.T, n, p int, mode string) exactFastOTMeasurement {
	t.Helper()
	result := exactFastOTMeasurement{Kind: "two-party-iknp-cross-products", Mode: mode, Parties: 2, Rows: n, Columns: p, Products: n * p}
	start := time.Now()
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
	flags := make([]bool, iknpK)
	for i := range flags {
		flags[i] = increment.Bit(i) == 1
	}
	bundle, points, err := ot.BuildCOChoices(crand.Reader, curve, setup.Ax, setup.Ay, flags)
	if err != nil {
		t.Fatal(err)
	}
	ciphertexts, err := ot.EncryptCOCiphertexts(curve, setup, points, wires)
	if err != nil {
		t.Fatal(err)
	}
	base, err := ot.DecryptCOCiphertexts(curve, bundle, ciphertexts)
	if err != nil {
		t.Fatal(err)
	}
	result.OfflineSeconds = time.Since(start).Seconds()
	pad, encode, check, verify := iknpPad, iknpEncodeCiphertexts, iknpReceiverKOSCheck, iknpSenderKOSVerify
	switch mode {
	case "before":
		pad, encode, check, verify = exactFastPadReference, exactFastLegacyCiphertexts, exactFastKOSBefore, exactFastVerifyBefore
	case "after":
	default:
		t.Fatalf("unknown benchmark mode %q", mode)
	}
	rng := rand.New(rand.NewSource(20261205))
	for offset := 0; offset < n*p; offset += 10000 {
		count := n*p - offset
		if count > 10000 {
			count = 10000
		}
		x, y := make([]Uint128, count), make([]Uint128, count)
		for i := range x {
			x[i] = Uint128{Hi: rng.Uint64() >> 1, Lo: rng.Uint64()}
			y[i] = Uint128{Hi: rng.Uint64() >> 1, Lo: rng.Uint64()}
		}
		xWire, yWire := Uint128VecToB64(x), Uint128VecToB64(y)
		domain := fmt.Sprintf("exact-fast-benchmark-%d", offset)
		start = time.Now()
		choices, err := otChoiceBits(yWire, count, "ring127")
		if err != nil {
			t.Fatal(err)
		}
		labels, u, err := iknpReceiverExtend(wires, choices, domain)
		if err != nil {
			t.Fatal(err)
		}
		xHat, tHat := check(labels, choices, u, count, "ring127", domain)
		// Serialize the actual local worker state and the first public flight.
		state := encodeJSONB64(iknpReceiverExtendStateWire{Labels: iknpEncodeLabels(labels), Choices: packBoolsB64(choices), Count: len(choices), N: count, Ring: "ring127"})
		uWire, kosWire := bytesToBase64(u), iknpKOSEncode(xHat, tHat)
		result.LocalStateBytes += int64(len(state))
		result.WireBytes += int64(len(uWire) + len(kosWire))
		result.Flights++
		// The sender learns U and the consistency opener, never y or choices.
		xHat, tHat, err = iknpKOSDecodeRequired(kosWire)
		if err != nil {
			t.Fatal(err)
		}
		u = base64ToBytes(uWire)
		aw, share, err := otArithmeticWires(xWire, count, "ring127")
		if err != nil {
			t.Fatal(err)
		}
		q, err := iknpSenderLabels(base, increment, u, len(aw), domain)
		if err != nil {
			t.Fatal(err)
		}
		if !verify(q, increment, u, count, "ring127", domain, xHat, tHat) {
			t.Fatal("KOS failed")
		}
		c0, c1 := make([]ot.Label, len(aw)), make([]ot.Label, len(aw))
		for i := range aw {
			q1 := q[i]
			q1.Xor(increment)
			c0[i] = aw[i].L0
			c0[i].Xor(pad(q[i], i, 0))
			c1[i] = aw[i].L1
			c1[i].Xor(pad(q1, i, 1))
		}
		ctWire := encode(c0, c1)
		result.WireBytes += int64(len(ctWire))
		result.Flights++
		// The receiver sees only the encrypted pairs and its own private state.
		st, err := iknpDecodeReceiverExtendState(state)
		if err != nil {
			t.Fatal(err)
		}
		labels, err = iknpDecodeLabels(st.Labels, st.Count)
		if err != nil {
			t.Fatal(err)
		}
		choices, err = unpackBoolsB64(st.Choices, st.Count)
		if err != nil {
			t.Fatal(err)
		}
		c0, c1, err = iknpDecodeCiphertexts(ctWire, st.Count)
		if err != nil {
			t.Fatal(err)
		}
		messages := make([]ot.Label, st.Count)
		for i := range messages {
			branch := byte(0)
			messages[i] = c0[i]
			if choices[i] {
				branch = 1
				messages[i] = c1[i]
			}
			messages[i].Xor(pad(labels[i], i, branch))
		}
		other, err := otLabelsToRingShare(messages, count, "ring127")
		if err != nil {
			t.Fatal(err)
		}
		result.OnlineSeconds += time.Since(start).Seconds()
		a, b := share.([]Uint128), other.([]Uint128)
		for i := range x {
			if a[i].Add(b[i]).ModPow127() != x[i].Mul(y[i]).ModPow127() {
				t.Fatalf("product mismatch at %d", offset+i)
			}
		}
	}
	return result
}

func TestExactFastTwoPartyProtocol(t *testing.T) {
	for _, mode := range []string{"before", "after"} {
		t.Run(mode, func(t *testing.T) { exactFastMeasureOT(t, 31, 2, mode) })
	}
}

func TestExactFastProtocolBenchmark(t *testing.T) {
	if os.Getenv("DSVERT_BENCH_OT") != "1" {
		t.Skip("explicit bounded benchmark only")
	}
	n, err := strconv.Atoi(os.Getenv("DSVERT_BENCH_N"))
	if err != nil || n < 1 || n > 100000 {
		t.Fatal("invalid benchmark n")
	}
	p, err := strconv.Atoi(os.Getenv("DSVERT_BENCH_P"))
	if err != nil || p < 1 || p > 20 {
		t.Fatal("invalid benchmark p")
	}
	result := exactFastMeasureOT(t, n, p, os.Getenv("DSVERT_BENCH_MODE"))
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("MEASUREMENT %s\n", data)
}

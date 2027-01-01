//go:build dsvert_p5_test

package cross

import (
	"encoding/json"
	"math"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

func scaleBalancedData(owners int) scaleData {
	d := scaleData{Owners: owners, Classes: 2, Family: "multinomial", Box: 1, ColumnOwners: []int{0}, Y: make([]float64, 12), X: make([][]float64, 12)}
	for i := range d.Y {
		d.Y[i] = float64(i % 2)
		d.X[i] = []float64{1}
	}
	return d
}
func TestScaleWholeContinuation(t *testing.T) {
	for _, owners := range []int{2, 3} {
		t.Run(big.NewInt(int64(owners)).String(), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "public-state.json")
			t.Setenv("DSVERT_SCALE_FIT_STATE", path)
			t.Setenv("DSVERT_SCALE_FIT_PASSES", "1")
			d := scaleBalancedData(owners)
			a := scaleFit(t, d)
			if a["status"] != "continuation" {
				t.Fatal("missing final continuation boundary")
			}
			raw, e := os.ReadFile(path)
			fixtureRequire(t, e)
			var state scaleFitState
			fixtureRequire(t, json.Unmarshal(raw, &state))
			if state.Final == nil || state.Cost.Bytes == 0 {
				t.Fatal("public final state")
			}
			r := scaleFit(t, d)
			if r["whole_fit_certificate"] != true || r["information_evaluations"] != 1 {
				t.Fatal("continued certificate")
			}
			b := r["coefficients"].([]float64)
			se := r["se"].([]float64)
			if math.Abs(b[0]) > 1e-8 || math.Abs(se[0]-math.Sqrt(1.0/3)) > 1e-8 || math.Abs(r["loglik"].(float64)+12*math.Log(2)) > 1e-8 {
				t.Fatal("balanced whole fit")
			}
			if r["share_layer"].(map[string]any)["cost"].(GuardCost).Bytes <= state.Cost.Bytes {
				t.Fatal("continuation omitted previous traffic")
			}
		})
	}
}
func TestScaleWholeRefusals(t *testing.T) {
	cases := map[string]string{"iteration-cap": "iteration cap", "stale-input": "continuation input or executable changed", "separation-band": "predictor band exceeded"}
	for name, want := range cases {
		cmd := exec.Command(os.Args[0], "-test.run=^TestScaleWholeRefusalChild$")
		cmd.Env = append(os.Environ(), "DSVERT_SCALE_WHOLE_REFUSAL="+name)
		out, e := cmd.CombinedOutput()
		if e == nil || !strings.Contains(string(out), want) {
			t.Fatalf("%s did not reach its named refusal: %s", name, out)
		}
	}
	// Public final matrices must certify an interior, conditioned root.
	if _, e := srinverse(fixed.Matrix{{scaleRat(1), scaleRat(1)}, {scaleRat(1), scaleRat(1)}}); e == nil {
		t.Fatal("aliased information accepted")
	}
	d := scaleBalancedData(2)
	d.Beta = []float64{0}
	d.ExactBeta = []*big.Rat{scaleRat(0)}
	r := map[string]any{"score": []ScaleTotal{{scaleRat(10), scaleRat(0)}}, "information": [][]ScaleTotal{{{scaleRat(1), scaleRat(0)}}}, "loglik": ScaleTotal{scaleRat(-1), scaleRat(0)}}
	if _, e := scaleMultiFinish(t, d, r); e == nil {
		t.Fatal("failed whole-root contraction accepted")
	}
}

func TestScaleWholeFinalChunks(t *testing.T) {
	for _, owners := range []int{2, 3} {
		t.Run(big.NewInt(int64(owners)).String(), func(t *testing.T) {
			t.Setenv("DSVERT_SCALE_FIT_STATE", filepath.Join(t.TempDir(), "public-state.json"))
			t.Setenv("DSVERT_SCALE_FIT_PASSES", "1")
			d := scaleData{Owners: owners, Classes: 4, Family: "multinomial", Box: 1,
				ColumnOwners: []int{0, 1, 2 % owners}, Y: make([]float64, 32), X: make([][]float64, 32)}
			for i := range d.Y {
				pattern := i / 4
				d.Y[i] = float64(i % 4)
				d.X[i] = []float64{1, float64(2*(pattern%2)-1) / 2, float64(2*((pattern/2)%2)-1) / 2}
			}
			var r map[string]any
			for stage := 0; stage < 10; stage++ {
				r = scaleFit(t, d)
			}
			if r["whole_fit_certificate"] != true || r["information_evaluations"] != 1 || r["information_chunks"] != 6 {
				t.Fatal("score blocks and six information blocks did not certify")
			}
			for j, b := range r["coefficients"].([]float64) {
				want := 1.0
				if j%3 == 0 {
					want = .5
				}
				if math.Abs(b) > 1e-8 || math.Abs(r["se"].([]float64)[j]-want) > 1e-8 {
					t.Fatal("balanced categorical covariance")
				}
			}
			// Nine optimizer scores, 45 upper-triangle information entries
			// and one likelihood; reuse the terminating score enclosure.
			if r["share_layer"].(map[string]any)["totals_opened"] != uint64(55) {
				t.Fatal("unexpected final total openings", r["share_layer"].(map[string]any)["totals_opened"])
			}
			if math.Abs(r["loglik"].(float64)+32*math.Log(4)) > 1e-8 {
				t.Fatal("balanced categorical likelihood")
			}
		})
	}
}

func TestScaleWholeGaussianStages(t *testing.T) {
	for _, owners := range []int{2, 3} {
		t.Run(big.NewInt(int64(owners)).String(), func(t *testing.T) {
			t.Setenv("DSVERT_SCALE_FIT_STATE", filepath.Join(t.TempDir(), "public-state.json"))
			t.Setenv("DSVERT_SCALE_FIT_PASSES", "1")
			d := scaleData{Owners: owners, Family: "gaussian", Correlation: "independence", Box: 1,
				ColumnOwners: []int{0, owners - 1}, PublicPattern: true}
			for i := 0; i < 16; i++ {
				d.X = append(d.X, []float64{1, float64(2*(i%2)-1) / 2})
				d.Y = append(d.Y, float64(2*((i/2)%2)-1))
				d.Cluster = append(d.Cluster, i)
				d.Wave = append(d.Wave, 0)
			}
			var r map[string]any
			for stage := 0; stage < 4; stage++ {
				r = scaleFit(t, d)
			}
			if r["whole_fit_certificate"] != true || r["information_evaluations"] != 1 || r["information_chunks"] != 2 {
				t.Fatal("separate bread and meat did not certify")
			}
			if math.Abs(r["scale"].(float64)-1) > 1e-8 || len(r["alpha"].([]float64)) != 0 {
				t.Fatal("independence scale or correlation")
			}
			for j, b := range r["coefficients"].([]float64) {
				if math.Abs(b) > 1e-8 || math.Abs(r["se"].([]float64)[j]-.25*float64(j+1)) > 1e-8 {
					t.Fatal("independent singleton-cluster sandwich")
				}
			}
			// Four score/moment totals per evaluation, three bread entries,
			// and three meat entries; each information entry is opened once.
			if r["share_layer"].(map[string]any)["totals_opened"] != uint64(18) {
				t.Fatal("unexpected staged Gaussian total openings")
			}
		})
	}
}
func TestScaleWholeRefusalChild(t *testing.T) {
	name := os.Getenv("DSVERT_SCALE_WHOLE_REFUSAL")
	if name == "" {
		t.Skip("named functional refusal")
	}
	d := scaleBalancedData(2)
	switch name {
	case "iteration-cap":
		d.Y[0] = 1
		t.Setenv("DSVERT_SCALE_FIT_CAP", "1")
		scaleFit(t, d)
	case "stale-input":
		p := filepath.Join(t.TempDir(), "state.json")
		raw, e := json.Marshal(scaleFitState{Input: "different frozen fixture", Binary: "different executable"})
		fixtureRequire(t, e)
		fixtureRequire(t, os.WriteFile(p, raw, 0600))
		t.Setenv("DSVERT_SCALE_FIT_STATE", p)
		scaleFit(t, d)
	case "separation-band":
		f := NewScaleFixture(t, scaleFitPlan(d, 0))
		scaleFitAt(t, f, d, []*big.Rat{scaleRat(1)}, false)
	default:
		t.Fatal("unknown named refusal")
	}
}

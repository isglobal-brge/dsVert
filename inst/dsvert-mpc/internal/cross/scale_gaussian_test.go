//go:build dsvert_p5_test

package cross

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

// A supplied-parameter memory check at the whole-fit plan. This does not
// resume a fit, relax continuation identity, or produce a whole-fit price.
func TestScaleGaussianFinalFile(t *testing.T) {
	path := os.Getenv("DSVERT_SCALE_GAUSSIAN_FINAL_INPUT")
	if path == "" {
		t.Skip("explicit final-matrix component request")
	}
	raw, err := os.ReadFile(path)
	fixtureRequire(t, err)
	var d scaleData
	fixtureRequire(t, json.Unmarshal(raw, &d))
	if scaleGaussianComplete(d) == 0 || !d.Final || d.FinalRowEnd <= d.FinalRowStart {
		t.Fatal("complete Gaussian final component shape")
	}
	stage := os.Getenv("DSVERT_SCALE_GAUSSIAN_FINAL_STAGE")
	switch stage {
	case "bread":
		d.SkipFinalMeat = true
	case "meat":
		d.SkipFinalBread = true
	case "":
	default:
		t.Fatal("unknown final matrix component")
	}
	f := NewScaleFixture(t, scaleFitPlan(d, 0))
	r := scaleGEE(t, f, d)
	r["scope"] = "one final matrix chunk with whole-fit precision; not a whole fit"
	r["matrix_stage"] = stage
	raw, err = json.Marshal(r)
	fixtureRequire(t, err)
	fixtureRequire(t, os.WriteFile(os.Getenv("DSVERT_SCALE_GAUSSIAN_FINAL_OUTPUT"), raw, 0600))
}

// A complete public Gaussian frame permits exact client differentiation of
// A3/A5. Equal exchangeable cluster sizes make b common to all clusters.
func scaleGaussianComplete(d scaleData) int {
	if d.Family != "gaussian" || d.Eligibility != nil {
		return 0
	}
	if d.Correlation == "independence" {
		return 1
	}
	if d.Correlation != "exchangeable" {
		return 0
	}
	counts := map[int]int{}
	for _, c := range d.Cluster {
		counts[c]++
	}
	m := 0
	for _, n := range counts {
		if m != 0 && m != n {
			return 0
		}
		m = n
	}
	if m < 2 {
		return 0
	}
	return m
}
func scaleTotalLinear(x ScaleTotal, a *big.Rat, y ScaleTotal, b *big.Rat) ScaleTotal {
	return ScaleTotal{sradd(srmul(a, x.Value), srmul(b, y.Value)), sradd(srmul(srabs(a), x.Error), srmul(srabs(b), y.Error))}
}
func scaleGaussianJacobian(t *testing.T, f *ScaleFixture, d scaleData, theta []*big.Rat, score []ScaleTotal, bread [][]ScaleTotal) (fixed.Matrix, *big.Rat, int) {
	p, q, m := len(d.ColumnOwners), len(theta), scaleGaussianComplete(d)
	if m == 0 {
		t.Fatal("Gaussian public-complete Jacobian domain")
	}
	J := make(fixed.Matrix, q)
	errors := make([]*big.Rat, q)
	for i := range J {
		J[i] = make([]*big.Rat, q)
		errors[i] = scaleRat(0)
		for j := range J[i] {
			J[i][j] = scaleRat(0)
		}
	}
	for i := 0; i < p; i++ {
		for j := 0; j < p; j++ {
			J[i][j] = bread[i][j].Value
			errors[i].Add(errors[i], bread[i][j].Error)
		}
	}
	U, V := score, make([]ScaleTotal, p)
	probes := 0
	if d.Correlation == "exchangeable" {
		alpha := theta[p+1]
		// Public alpha selects a distinct, well-separated score probe. No row or
		// cluster moment is released: both observations are ordinary A5 scores.
		probe := scaleRat(0)
		if srabs(alpha).Cmp(big.NewRat(1, int64(8*m))) < 0 {
			probe = big.NewRat(1, int64(4*m))
		}
		x := append([]*big.Rat{}, theta...)
		x[p+1] = probe
		r, _, _ := scaleFitAt(t, f, d, x, false)
		s := r["score"].([]ScaleTotal)
		probes = 1
		factors := func(a *big.Rat) (*big.Rat, *big.Rat) {
			A := srdiv(scaleRat(1), srsub(scaleRat(1), a))
			B := srdiv(srmul(a, A), sradd(scaleRat(1), srmul(scaleRat(int64(m-1)), a)))
			return A, B
		}
		a0, b0 := factors(alpha)
		a1, b1 := factors(probe)
		det := srsub(srmul(a1, b0), srmul(a0, b1))
		U = make([]ScaleTotal, p)
		for j := range U {
			U[j] = scaleTotalLinear(score[j], srdiv(new(big.Rat).Neg(b1), det), s[j], srdiv(b0, det))
			V[j] = scaleTotalLinear(score[j], srdiv(new(big.Rat).Neg(a1), det), s[j], srdiv(a0, det))
		}
		aprime := srmul(a0, a0)
		den := srmul(srsub(scaleRat(1), alpha), sradd(scaleRat(1), srmul(scaleRat(int64(m-1)), alpha)))
		bprime := srdiv(sradd(scaleRat(1), srmul(scaleRat(int64(m-1)), srmul(alpha, alpha))), srmul(den, den))
		for j := 0; j < p; j++ {
			v := scaleTotalLinear(U[j], new(big.Rat).Neg(aprime), V[j], bprime)
			J[j][p+1] = v.Value
			errors[j].Add(errors[j], v.Error)
			v = scaleTotalLinear(V[j], scaleRat(2), U[j], scaleRat(-2))
			J[p+1][j] = v.Value
			errors[p+1].Add(errors[p+1], v.Error)
		}
		N := scaleRat(int64(len(d.Y) * (m - 1)))
		J[p+1][p] = srmul(alpha, N)
		J[p+1][p+1] = srmul(theta[p], N)
	}
	for j := 0; j < p; j++ {
		J[p][j] = srmul(scaleRat(2), U[j].Value)
		errors[p].Add(errors[p], srmul(scaleRat(2), U[j].Error))
	}
	J[p][p] = scaleRat(int64(len(d.Y)))
	return J, srvecnorm(errors), probes
}

func TestScaleGaussianJacobian(t *testing.T) {
	for _, owners := range []int{2, 3} {
		for _, alpha := range []*big.Rat{scaleRat(0), big.NewRat(1, 10)} {
			d := scaleData{Owners: owners, Family: "gaussian", Correlation: "exchangeable", ColumnOwners: []int{0, 1}, Box: 1, PublicPattern: true}
			for i := 0; i < 12; i++ {
				d.X = append(d.X, []float64{1, float64(i%3-1) / 2})
				d.Y = append(d.Y, float64(i%7-3)/4)
				d.Cluster = append(d.Cluster, i/3)
				d.Wave = append(d.Wave, i%3)
			}
			theta := []*big.Rat{big.NewRat(3, 100), big.NewRat(-1, 20), big.NewRat(7, 10), alpha}
			f := NewScaleFixture(t, ScalePlan{owners, 192, 96, 10000000})
			r, F, e := scaleFitAt(t, f, d, theta, true)
			for _, row := range r["meat"].([][]ScaleTotal) {
				for _, value := range row {
					if value.Value == nil || value.Error == nil {
						t.Fatal("complete final sandwich matrix")
					}
				}
			}
			J, je, _ := scaleGaussianJacobian(t, f, d, theta, r["score"].([]ScaleTotal), r["bread"].([][]ScaleTotal))
			h := fixed.ULP(80)
			L := scaleRat(25_000_000_000_000) // exceeds 2^25 * 12 * 3^6 * 4^2
			for j := range theta {
				x := append([]*big.Rat{}, theta...)
				x[j] = sradd(x[j], h)
				_, v, ve := scaleFitAt(t, f, d, x, false)
				bound := sradd(je, sradd(srdiv(sradd(e, ve), h), srmul(L, h)))
				if bound.Cmp(big.NewRat(1, 100000000)) >= 0 {
					t.Fatal("Jacobian check precision")
				}
				for i := range F {
					if srabs(srsub(srdiv(srsub(v[i], F[i]), h), J[i][j])).Cmp(bound) > 0 {
						t.Fatalf("Gaussian Jacobian row %d column %d", i, j)
					}
				}
			}
		}
	}
}

func TestScaleGaussianFinalBatch(t *testing.T) {
	const p = 5 // Cross the four-column row-product batch boundary.
	for _, owners := range []int{2, 3} {
		d := scaleData{Owners: owners, Family: "gaussian", Correlation: "exchangeable", Box: 1, PublicPattern: true}
		for j := 0; j < p; j++ {
			d.ColumnOwners = append(d.ColumnOwners, j%owners)
		}
		for i := 0; i < 15; i++ {
			x := make([]float64, p)
			x[0] = 1
			for j := 1; j < p; j++ {
				x[j] = float64((i*(j+1)+i/3+j*j)%9-4) / 8
			}
			d.X = append(d.X, x)
			d.Y = append(d.Y, float64(i%7-3)/4)
			d.Cluster = append(d.Cluster, i/3)
			d.Wave = append(d.Wave, i%3)
		}
		theta := []*big.Rat{big.NewRat(3, 100), big.NewRat(-1, 20), big.NewRat(1, 50), big.NewRat(1, 100), big.NewRat(-1, 40), big.NewRat(7, 10), big.NewRat(1, 10)}
		wantScore := make([]*big.Rat, p)
		wantBread, wantMeat := make(fixed.Matrix, p), make(fixed.Matrix, p)
		for j := 0; j < p; j++ {
			wantScore[j] = scaleRat(0)
			wantBread[j], wantMeat[j] = make([]*big.Rat, p), make([]*big.Rat, p)
			for k := 0; k < p; k++ {
				wantBread[j][k], wantMeat[j][k] = scaleRat(0), scaleRat(0)
			}
		}
		// Independent plaintext A5/A7 calculation: R^-1 = (10/9)I-(5/54)J.
		for c := 0; c < 5; c++ {
			x := make(fixed.Matrix, 3)
			e := make([]*big.Rat, 3)
			for i := 0; i < 3; i++ {
				x[i] = make([]*big.Rat, p)
				e[i] = new(big.Rat).SetFloat64(d.Y[3*c+i])
				for j := 0; j < p; j++ {
					x[i][j] = new(big.Rat).SetFloat64(d.X[3*c+i][j])
					e[i].Sub(e[i], srmul(x[i][j], theta[j]))
				}
			}
			u := make([]*big.Rat, p)
			for j := 0; j < p; j++ {
				u[j] = scaleRat(0)
				for i := 0; i < 3; i++ {
					for l := 0; l < 3; l++ {
						w := big.NewRat(-5, 54)
						if i == l {
							w.Add(w, big.NewRat(10, 9))
						}
						u[j].Add(u[j], srmul(srmul(x[i][j], w), e[l]))
						for k := 0; k < p; k++ {
							wantBread[j][k].Add(wantBread[j][k], srmul(srmul(x[i][j], w), x[l][k]))
						}
					}
				}
				wantScore[j].Add(wantScore[j], u[j])
			}
			for j := 0; j < p; j++ {
				for k := 0; k < p; k++ {
					wantMeat[j][k].Add(wantMeat[j][k], srmul(u[j], u[k]))
				}
			}
		}
		for _, first := range []int{0, 4} {
			d.FinalRowStart, d.FinalRowEnd = first, p
			f := NewScaleFixture(t, ScalePlan{owners, 112, 64, 1000000})
			r, _, _ := scaleFitAt(t, f, d, theta, true)
			for j, score := range r["score"].([]ScaleTotal) {
				scaleAssert(t, score, wantScore[j])
			}
			for j := first; j < p; j++ {
				for k := j; k < p; k++ {
					scaleAssert(t, r["bread"].([][]ScaleTotal)[j][k], wantBread[j][k])
					scaleAssert(t, r["meat"].([][]ScaleTotal)[j][k], wantMeat[j][k])
				}
			}
		}
	}
}

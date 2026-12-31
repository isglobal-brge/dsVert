//go:build dsvert_p5_test

package mpc

// Synthetic canonical-link independence GEE. Every score, bread and sandwich
// total travels through C1-C5. No cluster score is reconstructed. The nonlinear
// link is a certified separable series; it requires no engine product.
import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

const geeFraction uint = 72
const geeTerms = 16

type geeData struct {
	X          [][2]int64
	Y, Cluster []int64
	Owners     int
	Family     string
	Backend    string
}

func geeRatPow(x *big.Rat, n int) *big.Rat {
	return new(big.Rat).SetFrac(new(big.Int).Exp(x.Num(), big.NewInt(int64(n)), nil), new(big.Int).Exp(x.Denom(), big.NewInt(int64(n)), nil))
}
func geeCoefficients() []*big.Rat {
	c := make([]*big.Rat, geeTerms+1)
	for k := range c {
		c[k] = new(big.Rat)
		for j := k; j <= geeTerms; j++ {
			v := new(big.Rat).SetFrac(new(big.Int).Binomial(int64(j), int64(k)), pow2(uint(j+1)))
			c[k].Add(c[k], v)
		}
		if k%2 != 0 {
			c[k].Neg(c[k])
		}
	}
	return c
}
func geeMatrixNorm(a fixed.Matrix) *big.Rat {
	out := new(big.Rat)
	for _, row := range a {
		sum := new(big.Rat)
		for _, v := range row {
			sum.Add(sum, new(big.Rat).Abs(v))
		}
		if sum.Cmp(out) > 0 {
			out.Set(sum)
		}
	}
	return out
}
func geeMatrixProduct(a, b fixed.Matrix) fixed.Matrix {
	out := make(fixed.Matrix, len(a))
	for i := range out {
		out[i] = make([]*big.Rat, len(b[0]))
		for j := range out[i] {
			out[i][j] = new(big.Rat)
			for k := range b {
				out[i][j].Add(out[i][j], new(big.Rat).Mul(a[i][k], b[k][j]))
			}
		}
	}
	return out
}
func geeSeriesErrors(family string) (*big.Rat, *big.Rat) {
	u := fixed.ULP(geeFraction)
	A := new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(3), big.NewInt(2), nil))
	relative := new(big.Rat).Add(big.NewRat(1, 1), new(big.Rat).Mul(big.NewRat(2, 1), u))
	delta := new(big.Rat).Mul(A, new(big.Rat).Sub(geeRatPow(relative, 2*geeTerms), big.NewRat(1, 1)))
	delta.Add(delta, new(big.Rat).Mul(new(big.Rat).Mul(big.NewRat(2, 1), A), new(big.Rat).Mul(geeRatPow(relative, geeTerms), u)))
	delta.Add(delta, new(big.Rat).Mul(u, u))
	if family == "poisson" {
		return delta, new(big.Rat).Set(delta)
	}
	// |eta|<=1/8 gives |(1-exp(eta))/2|<1/14 and exp(eta)<8/7.
	// Exact dyadic coefficients come from the finite geometric series. The
	// following are its function and derivative tails on that whole band.
	q := big.NewRat(1, 14)
	tail := new(big.Rat).Mul(big.NewRat(7, 13), geeRatPow(q, geeTerms+1))
	dtail := new(big.Rat).Mul(big.NewRat(2, 7), new(big.Rat).Add(new(big.Rat).Mul(big.NewRat(int64(14*(geeTerms+1)), 13), geeRatPow(q, geeTerms)), new(big.Rat).Mul(big.NewRat(196, 169), geeRatPow(q, geeTerms+1))))
	return new(big.Rat).Add(tail, new(big.Rat).Mul(big.NewRat(geeTerms+1, 1), delta)), new(big.Rat).Add(dtail, new(big.Rat).Mul(big.NewRat(geeTerms*(geeTerms+1), 1), delta))
}

func runGEEEngine(t *testing.T, D geeData) map[string]any {
	t.Helper()
	start := time.Now()
	if D.Backend == "" {
		D.Backend = "MASCOT"
	}
	if D.Backend != "MASCOT" && D.Backend != "dealer" {
		t.Fatal("GEE guard preprocessing backend")
	}
	n := len(D.X)
	owners := D.Owners
	if owners < 2 || owners > 3 || len(D.Y) != n || len(D.Cluster) != n || (D.Family != "binomial" && D.Family != "poisson") {
		t.Fatal("GEE fixture shape")
	}
	clusters := 0
	maxCluster := 0
	counts := map[int64]int{}
	for i, x := range D.X {
		if x[0] < -1 || x[0] > 1 || x[1] < -1 || x[1] > 1 || D.Y[i] < 0 || D.Y[i] > 2 || D.Family == "binomial" && D.Y[i] > 1 || D.Cluster[i] < 0 {
			t.Fatal("GEE fixture domain")
		}
		clusters = max(clusters, int(D.Cluster[i])+1)
		counts[D.Cluster[i]]++
		maxCluster = max(maxCluster, counts[D.Cluster[i]])
	}
	if len(counts) != clusters {
		t.Fatal("GEE cluster layout")
	}
	band, bandName, ratio := .125, "1/8", big.NewRat(15, 14)
	if D.Family == "poisson" {
		band, bandName, ratio = .0625, "1/16", big.NewRat(256, 225)
	}
	S := pow2(geeFraction)
	F := 3 * geeFraction
	bound := pow2(2*F + 64)
	chain := cross.NewSyntheticShares(t, owners, 1, bound)
	publicOne := func(size int) []cross.LaneShare {
		parts := make([][]*big.Int, owners)
		for owner := range parts {
			parts[owner] = make([]*big.Int, size)
			for i := range parts[owner] {
				parts[owner][i] = new(big.Int)
				if owner == owners-1 {
					parts[owner][i].SetInt64(1)
				}
			}
		}
		return chain.IntegerFactors(parts)
	}
	coeff := geeCoefficients()
	beta := []float64{0, 0}
	B := [2][2]float64{{1 / float64(n), 0}, {0, 1 / float64(n)}}
	var U [2][]cross.LaneShare
	var alphas [2][]uint64
	var scoreRat []*big.Rat
	var factors [][][]*big.Int
	makeFactors := func() {
		if math.Abs(beta[0])+math.Abs(beta[1]) > band {
			t.Fatal("GEE public predictor band exceeded")
		}
		factors = make([][][]*big.Int, owners)
		for owner := range factors {
			factors[owner] = make([][]*big.Int, 2*geeTerms+1)
			for k := range factors[owner] {
				factors[owner][k] = make([]*big.Int, n)
			}
			cache := map[int64]*big.Int{}
			for row, x := range D.X {
				own := int64(0)
				if owner < 2 {
					own = x[owner]
				}
				q, ok := cache[own]
				if !ok {
					eta := new(big.Rat)
					if owner < 2 {
						eta.Mul(new(big.Rat).SetFloat64(beta[owner]), big.NewRat(own, 1))
					}
					v, e := transcendentalReference(eta, "exp")
					if e.Cmp(fixed.ULP(geeFraction)) > 0 {
						t.Fatal("GEE local exponential enclosure")
					}
					q = roundRat(v, geeFraction)
					rounding := new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).SetFrac(q, S), v))
					if rounding.Add(rounding, e).Cmp(fixed.ULP(geeFraction)) > 0 {
						t.Fatal("GEE local factor rounding enclosure")
					}
					cache[own] = q
				}
				for k := 0; k <= 2*geeTerms; k++ {
					if owner >= 2 {
						factors[owner][k][row] = big.NewInt(1)
						continue
					}
					if k == 0 {
						factors[owner][k][row] = new(big.Int).Set(S)
					} else {
						power := new(big.Int).Exp(q, big.NewInt(int64(k)), nil)
						factors[owner][k][row] = roundRat(new(big.Rat).SetFrac(power, pow2(uint(k)*geeFraction)), geeFraction)
					}
				}
			}
		}
	}
	// Public layout packs member-by-cluster slots; no per-cluster value exits C.
	vector := func(columns []int, weight bool) ([]cross.LaneShare, []uint64) {
		terms := [][][]*big.Int{}
		add := func(power int, coefficient *big.Rat, outcome bool) {
			q := roundRat(coefficient, geeFraction)
			for member := 0; member < maxCluster; member++ {
				term := make([][]*big.Int, owners)
				for owner := range term {
					term[owner] = make([]*big.Int, clusters)
					for c := range term[owner] {
						term[owner][c] = new(big.Int)
					}
				}
				seen := map[int64]int{}
				for row, x := range D.X {
					c := D.Cluster[row]
					position := seen[c]
					seen[c]++
					if position != member {
						continue
					}
					for owner := range term {
						term[owner][c].Set(factors[owner][power][row])
						for _, col := range columns {
							if owner == col {
								term[owner][c].Mul(term[owner][c], big.NewInt(x[col]))
							}
						}
					}
					multiplier := new(big.Int).Set(q)
					if outcome {
						y := D.Y[row]
						if D.Family == "binomial" {
							y--
						}
						multiplier.Mul(multiplier, big.NewInt(y))
					}
					term[owners-1][c].Mul(term[owners-1][c], multiplier)
				}
				terms = append(terms, term)
			}
		}
		if !weight {
			add(0, big.NewRat(1, 1), true)
		}
		if D.Family == "poisson" {
			sign := int64(-1)
			if weight {
				sign = 1
			}
			add(1, big.NewRat(sign, 1), false)
		} else {
			for k, c := range coeff {
				v := new(big.Rat).Set(c)
				if weight {
					v.Mul(v, big.NewRat(int64(-k), 1))
				}
				if v.Sign() != 0 {
					add(k, v, false)
				}
			}
		}
		return chain.Convert(t, terms)
	}
	pass := func(iter int) []float64 {
		chain.ForgetUploads()
		makeFactors()
		scoreRat = make([]*big.Rat, 2)
		score := make([]float64, 2)
		for j := range score {
			U[j], alphas[j] = vector([]int{j}, false)
			label := fmt.Sprintf("gee/pass%d/U%d", iter, j)
			total := chain.Product(t, U[j], publicOne(clusters), alphas[j], bound, label, label)
			scoreRat[j] = new(big.Rat).SetFrac(total, pow2(F))
			score[j] = toFloat(scoreRat[j])
		}
		t.Logf("GEE %s owners=%d pass=%d score=%.3g", D.Family, owners, iter, maxAbs(score))
		return score
	}
	// At beta=0 both canonical families have uniform weights, so unit-weight
	// leverages are identical. Poisson on |eta|<=1/16 has ratio <256/225;
	// binomial on |eta|<=1/8 has ratio <15/14 (weights between 7/30 and 1/4).
	// The stronger S test covers every later iterate before any score is sent.
	startGuard := runGuardStart(t, owners, D.X, ratio, true, D.Backend)
	if startGuard["pass"] != true {
		t.Fatal("GEE start guard refused")
	}
	current := pass(0)
	iteration := 0
	for maxAbs(current) > 1e-12 && iteration < 63 {
		step := []float64{B[0][0]*current[0] + B[0][1]*current[1], B[1][0]*current[0] + B[1][1]*current[1]}
		damp := math.Max(1, 8*(math.Abs(step[0])+math.Abs(step[1])))
		for j := range step {
			step[j] /= damp
			beta[j] += step[j]
		}
		iteration++
		next := pass(iteration)
		y := []float64{current[0] - next[0], current[1] - next[1]}
		sy := step[0]*y[0] + step[1]*y[1]
		if sy > 0 {
			V := [2][2]float64{{1 - step[0]*y[0]/sy, -step[0] * y[1] / sy}, {-step[1] * y[0] / sy, 1 - step[1]*y[1]/sy}}
			var updated [2][2]float64
			for i := 0; i < 2; i++ {
				for j := 0; j < 2; j++ {
					updated[i][j] = step[i] * step[j] / sy
					for k := 0; k < 2; k++ {
						for l := 0; l < 2; l++ {
							updated[i][j] += V[i][k] * B[k][l] * V[j][l]
						}
					}
				}
			}
			B = updated
		}
		current = next
	}
	if maxAbs(current) > 1e-12 {
		t.Fatal("GEE score did not converge")
	}
	finalGuard := runGEEGuard(t, D, factors, chain, bound)
	if finalGuard["pass"] != true {
		t.Fatal("GEE final guard refused")
	}
	information, meat := make(fixed.Matrix, 2), make(fixed.Matrix, 2)
	var infoFloat [2][2]float64
	for j := 0; j < 2; j++ {
		information[j] = make([]*big.Rat, 2)
		meat[j] = make([]*big.Rat, 2)
	}
	for j := 0; j < 2; j++ {
		for k := j; k < 2; k++ {
			v, a := vector([]int{j, k}, true)
			label := fmt.Sprintf("gee/bread%d%d", j, k)
			I := chain.Product(t, v, publicOne(clusters), a, bound, label, label)
			information[j][k] = new(big.Rat).SetFrac(I, pow2(F))
			information[k][j] = new(big.Rat).Set(information[j][k])
			infoFloat[j][k] = toFloat(information[j][k])
			infoFloat[k][j] = infoFloat[j][k]
			M := chain.Product(t, U[j], U[k], alphas[j], bound, fmt.Sprintf("gee/pass%d/U%d", iteration, j), fmt.Sprintf("gee/meat%d%d", j, k))
			meat[j][k] = new(big.Rat).SetFrac(M, pow2(2*F))
			meat[k][j] = new(big.Rat).Set(meat[j][k])
		}
	}
	inverse := ratMatrix(inverse2(infoFloat))
	covariance := geeMatrixProduct(geeMatrixProduct(inverse, meat), inverse)
	se := []float64{math.Sqrt(toFloat(covariance[0][0])), math.Sqrt(toFloat(covariance[1][1]))}
	rowError, weightError := geeSeriesErrors(D.Family)
	scoreError := new(big.Rat).Mul(big.NewRat(int64(n), 1), rowError)
	matrixError := new(big.Rat).Mul(big.NewRat(int64(2*n), 1), weightError)
	radius := big.NewRat(1, 10000000000)
	variation := new(big.Rat).Mul(big.NewRat(int64(8*n), 1), radius)
	root, err := fixed.NonlinearCertificate(information, inverse, scoreRat, matrixError, scoreError, variation, radius)
	if err != nil {
		t.Fatal(err)
	}
	matrixAtRoot := new(big.Rat).Add(matrixError, new(big.Rat).Mul(big.NewRat(int64(8*n), 1), root.Coefficient))
	zero := []*big.Rat{new(big.Rat), new(big.Rat)}
	bread, err := fixed.LinearCertificate(information, inverse, zero, zero, matrixAtRoot, new(big.Rat))
	if err != nil {
		t.Fatal(err)
	}
	du := new(big.Rat).Mul(big.NewRat(int64(maxCluster), 1), new(big.Rat).Add(rowError, new(big.Rat).Mul(big.NewRat(4, 1), root.Coefficient)))
	umax := big.NewRat(int64(4*maxCluster), 1)
	meatError := new(big.Rat).Mul(big.NewRat(int64(2*clusters), 1), new(big.Rat).Add(new(big.Rat).Mul(new(big.Rat).Mul(big.NewRat(2, 1), umax), du), new(big.Rat).Mul(du, du)))
	bnorm := geeMatrixNorm(inverse)
	be := bread.Covariance
	bn := new(big.Rat).Add(bnorm, be)
	covarianceError := new(big.Rat).Mul(new(big.Rat).Mul(be, geeMatrixNorm(meat)), new(big.Rat).Add(new(big.Rat).Mul(big.NewRat(2, 1), bnorm), be))
	covarianceError.Add(covarianceError, new(big.Rat).Mul(new(big.Rat).Mul(bn, bn), meatError))
	seError := new(big.Rat)
	for j, zf := range se {
		z := new(big.Rat).SetFloat64(zf)
		if z == nil || z.Sign() <= 0 {
			t.Fatal("GEE standard error")
		}
		lower := new(big.Rat).Sub(covariance[j][j], covarianceError)
		z2 := new(big.Rat).Mul(z, z)
		if z2.Cmp(new(big.Rat).Mul(big.NewRat(4, 1), lower)) > 0 {
			t.Fatal("GEE covariance certificate crosses zero")
		}
		rounding := new(big.Rat).Abs(new(big.Rat).Sub(z2, covariance[j][j]))
		e := new(big.Rat).Quo(new(big.Rat).Add(covarianceError, rounding), z)
		if e.Cmp(seError) > 0 {
			seError.Set(e)
		}
	}
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "solver-conditioning", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: root.Coefficient, StandardError: seError, Objective: new(big.Rat)}
	}
	cert, err := fixed.Assemble(components, new(big.Rat))
	if err != nil || !cert.Complete || !cert.Pass {
		t.Fatal("GEE numerical certificate failed", err)
	}
	combinedChain := chain.Measurement()
	startChain := startGuard["chain"].(map[string]any)
	combinedChain["serialized_payload_bytes"] = combinedChain["serialized_payload_bytes"].(int64) + startChain["serialized_payload_bytes"].(int64)
	for _, key := range []string{"scheduled_rounds", "uploads", "cross_sums"} {
		combinedChain[key] = combinedChain[key].(int) + startChain[key].(int)
	}
	return map[string]any{"family": D.Family, "correlation": "independence", "owners": owners, "n": n, "clusters": clusters, "coefficients": beta, "se": se, "passes": iteration + 1, "certificate": cert, "certificate_upper": map[string]float64{"coefficient": math.Nextafter(toFloat(cert.Coefficient), math.Inf(1)), "se": math.Nextafter(toFloat(cert.StandardError), math.Inf(1))}, "chain": combinedChain, "fraction": geeFraction, "terms": geeTerms, "predictor_band": bandName, "engine_peer_bytes": startGuard["engine_peer_bytes"].(uint64) + finalGuard["engine_peer_bytes"].(uint64), "engine_rounds": startGuard["engine_rounds"].(uint64) + finalGuard["engine_rounds"].(uint64), "guards": map[string]any{"start": startGuard, "final": finalGuard}, "wall_seconds": time.Since(start).Seconds(), "bulk_engine_products": 0, "production_release": false, "guard_integrated": true, "preprocessing": map[string]any{"backend": D.Backend, "dealer_entry_only": D.Backend == "MASCOT"}, "scope": "synthetic two-column independence GEE with start-band and current-weight final guards; production admission remains pending"}
}
func TestGEEEngineFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_GEE_INPUT")
	if path == "" {
		t.Skip("explicit GEE fixture")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var D geeData
	if err = decodeDesignFixture(data, &D); err != nil {
		t.Fatal(err)
	}
	result := runGEEEngine(t, D)
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("DSVERT_P5_GEE_OUTPUT"), encoded, 0600); err != nil {
		t.Fatal(err)
	}
}

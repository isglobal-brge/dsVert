//go:build dsvert_p5_test

package mpc

// Step 27: a two-dimensional exponential tensor for log(1+exp(u)+exp(v)).
// Synthetic owner states only; no worker dispatch or production admission.
import (
	"encoding/json"
	"fmt"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
	"math"
	"math/big"
	"os"
	"testing"
	"time"
)

const multiFraction uint = 72
const multiDegree = 14

type multiData struct {
	X               [][]int64
	ColumnOwners    []int
	Y               []int
	Owners, Classes int
}
type multiTerm struct {
	a, b int
	c    *big.Rat
}

// A fixed 32-term local Taylor schedule on |eta|<=2. Taylor's integral
// remainder is <=exp(2)*|eta|^33/33! < 9*|eta|^33/33!; quantization
// plus that bound is checked before a factor enters the chain.
func multiExp(t *testing.T, x *big.Rat) *big.Int {
	t.Helper()
	if new(big.Rat).Abs(x).Cmp(big.NewRat(2, 1)) > 0 {
		t.Fatal("tensor local exponential band")
	}
	sum, term := big.NewRat(1, 1), big.NewRat(1, 1)
	for i := 1; i <= 32; i++ {
		term.Mul(term, x)
		term.Quo(term, big.NewRat(int64(i), 1))
		sum.Add(sum, term)
	}
	term.Mul(term, x)
	term.Quo(term, big.NewRat(33, 1))
	error := new(big.Rat).Mul(big.NewRat(9, 1), new(big.Rat).Abs(term))
	q := roundRat(sum, multiFraction)
	error.Add(error, new(big.Rat).Abs(new(big.Rat).Sub(sum, new(big.Rat).SetFrac(q, pow2(multiFraction)))))
	if error.Cmp(fixed.ULP(multiFraction)) > 0 {
		t.Fatal("tensor factor rounding enclosure")
	}
	return q
}

func multiTensor() []multiTerm {
	terms := []multiTerm{}
	log3, _ := transcendentalReference(big.NewRat(3, 1), "log")
	for a := 0; a <= multiDegree; a++ {
		for b := 0; b <= multiDegree-a; b++ {
			c := new(big.Rat)
			if a+b == 0 {
				c.Set(log3)
			}
			for k := max(1, a+b); k <= multiDegree; k++ {
				z := new(big.Int).Mul(new(big.Int).Binomial(int64(k), int64(a)), new(big.Int).Binomial(int64(k-a), int64(b)))
				z.Mul(z, pow2(uint(k-a-b)))
				d := new(big.Int).Mul(big.NewInt(int64(k)), new(big.Int).Exp(big.NewInt(3), big.NewInt(int64(k)), nil))
				v := new(big.Rat).SetFrac(z, d)
				if (a+b)%2 == 0 {
					v.Neg(v)
				}
				c.Add(c, v)
			}
			terms = append(terms, multiTerm{a, b, c})
		}
	}
	return terms
}

func TestMultinomialTensorEnclosure(t *testing.T) {
	for _, x := range []*big.Rat{big.NewRat(-2, 1), big.NewRat(-1, 16), big.NewRat(0, 1), big.NewRat(1, 16), big.NewRat(2, 1)} {
		q := multiExp(t, x)
		v, e := transcendentalReference(x, "exp")
		if new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).SetFrac(q, pow2(multiFraction)), v)).Cmp(new(big.Rat).Add(fixed.ULP(multiFraction), e)) > 0 {
			t.Fatal("local exponential enclosure")
		}
	}
	terms := multiTensor()
	e0, e1, e2 := multiErrors(terms)
	for _, a := range []int64{-1, 0, 1} {
		for _, b := range []int64{-1, 0, 1} {
			u := []*big.Rat{big.NewRat(7, 8), big.NewRat(1, 1), big.NewRat(8, 7)}[a+1]
			v := []*big.Rat{big.NewRat(7, 8), big.NewRat(1, 1), big.NewRat(8, 7)}[b+1]
			den := new(big.Rat).Add(big.NewRat(1, 1), new(big.Rat).Add(u, v))
			log, refError := transcendentalReference(den, "log")
			p := new(big.Rat).Quo(u, den)
			w := new(big.Rat).Mul(p, new(big.Rat).Sub(big.NewRat(1, 1), p))
			values := []*big.Rat{new(big.Rat), new(big.Rat), new(big.Rat)}
			for _, term := range terms {
				z := new(big.Rat).Mul(term.c, new(big.Rat).Mul(geeRatPow(u, term.a), geeRatPow(v, term.b)))
				for order := range values {
					values[order].Add(values[order], new(big.Rat).Mul(z, new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(int64(term.a)), big.NewInt(int64(order)), nil))))
				}
			}
			for j, want := range []*big.Rat{log, p, w} {
				bound := new(big.Rat).Add([]*big.Rat{e0, e1, e2}[j], refError)
				if new(big.Rat).Abs(new(big.Rat).Sub(values[j], want)).Cmp(bound) > 0 {
					t.Fatal("tensor coefficient/derivative identity", a, b, j)
				}
			}
		}
	}
}

// All bounds are on the entire |u|,|v|<=1/8 box, not sampled grids.
func multiErrors(terms []multiTerm) (e0, e1, e2 *big.Rat) {
	return multiOwnerErrors(terms, 2)
}
func multiOwnerErrors(terms []multiTerm, owners int) (e0, e1, e2 *big.Rat) {
	q := big.NewRat(2, 21)
	one := big.NewRat(1, 1)
	d := new(big.Rat).Sub(one, q)
	e0 = new(big.Rat).Quo(geeRatPow(q, multiDegree+1), new(big.Rat).Mul(big.NewRat(multiDegree+1, 1), d))
	e1 = new(big.Rat).Mul(big.NewRat(8, 21), new(big.Rat).Quo(geeRatPow(q, multiDegree), d))
	e2 = new(big.Rat).Add(new(big.Rat).Quo(new(big.Rat).Mul(big.NewRat(multiDegree, 1), geeRatPow(q, multiDegree-1)), d), new(big.Rat).Quo(geeRatPow(q, multiDegree), new(big.Rat).Mul(d, d)))
	e2.Mul(e2, big.NewRat(64, 441))
	e2.Add(e2, e1)
	// Each rounded owner factor is at most exp(K/8)<3^ceil(K/8).
	// Exact lane sums have zero reduction error; coefficient rounding is included.
	u := fixed.ULP(multiFraction)
	maxFactor := new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(3), big.NewInt((multiDegree+7)/8), nil))
	maxProduct := geeRatPow(maxFactor, owners)
	factorError := new(big.Rat).Sub(geeRatPow(new(big.Rat).Add(maxFactor, u), owners), maxProduct)
	for _, term := range terms {
		err := new(big.Rat).Mul(new(big.Rat).Add(new(big.Rat).Abs(term.c), u), factorError)
		err.Add(err, new(big.Rat).Mul(u, maxProduct))
		e0.Add(e0, err)
		e1.Add(e1, new(big.Rat).Mul(big.NewRat(int64(max(term.a, term.b)), 1), err))
		e2.Add(e2, new(big.Rat).Mul(big.NewRat(int64(max(term.a, term.b)*max(term.a, term.b)), 1), err))
	}
	// Independent rational log(3) oracle remainder is below 2^-200.
	e0.Add(e0, new(big.Rat).SetFrac(big.NewInt(1), pow2(200)))
	return
}
func multiInverse(a fixed.Matrix) fixed.Matrix {
	n := len(a)
	rows := make([][]float64, n)
	for i := range rows {
		rows[i] = make([]float64, 2*n)
		for j := range a[i] {
			rows[i][j] = toFloat(a[i][j])
		}
		rows[i][n+i] = 1
	}
	for j := 0; j < n; j++ {
		pivot := j
		for i := j + 1; i < n; i++ {
			if math.Abs(rows[i][j]) > math.Abs(rows[pivot][j]) {
				pivot = i
			}
		}
		rows[j], rows[pivot] = rows[pivot], rows[j]
		d := rows[j][j]
		for k := range rows[j] {
			rows[j][k] /= d
		}
		for i := range rows {
			if i != j {
				d = rows[i][j]
				for k := range rows[i] {
					rows[i][k] -= d * rows[j][k]
				}
			}
		}
	}
	out := make(fixed.Matrix, n)
	for i := range out {
		out[i] = make([]*big.Rat, n)
		for j := range out[i] {
			out[i][j] = new(big.Rat).SetFloat64(rows[i][n+j])
		}
	}
	return out
}
func multiCertificate(t *testing.T, info fixed.Matrix, score []*big.Rat, objective *big.Rat, e0, e1, e2 *big.Rat, n int) (fixed.Certificate, []float64) {
	t.Helper()
	p := len(score)
	inverse := multiInverse(info)
	radius := big.NewRat(1, 1000000000000)
	// Third derivatives are central moments of bounded one-hot covariates.
	// |v_j-Ev_j|<=2, hence |d I_jk / d beta_l|<=8n.
	root, err := fixed.NonlinearCertificate(info, inverse, score, new(big.Rat).Mul(big.NewRat(int64(p*n), 1), e2), new(big.Rat).Mul(big.NewRat(int64(n), 1), e1), new(big.Rat).Mul(big.NewRat(int64(8*n*p*p), 1), radius), radius)
	if err != nil {
		t.Fatal(err)
	}
	objerr, err := fixed.NonlinearObjectiveError(score, new(big.Rat).Mul(big.NewRat(int64(n*p), 1), e1), big.NewRat(int64(4*n*p*p), 1), root.Coefficient, new(big.Rat).Mul(big.NewRat(int64(n), 1), e0))
	if err != nil {
		t.Fatal(err)
	}
	objerr.Add(objerr, new(big.Rat).Abs(new(big.Rat).Sub(objective, new(big.Rat).SetFloat64(toFloat(objective)))))
	se := make([]float64, p)
	seError := new(big.Rat).Set(root.StandardError)
	for j := range se {
		se[j] = math.Sqrt(toFloat(inverse[j][j]))
		z := new(big.Rat).SetFloat64(se[j])
		round := new(big.Rat).Quo(new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).Mul(z, z), inverse[j][j])), z)
		seError.Add(seError, round)
	}
	components := map[string]fixed.ErrorComponent{}
	for _, name := range []string{"input-quantization", "local-factor-evaluation", "chain-reduction", "mpc-arithmetic", "approximation", "release-conversion"} {
		components[name] = fixed.ErrorComponent{Coefficient: new(big.Rat), StandardError: new(big.Rat), Objective: new(big.Rat)}
	}
	// The combined enclosure above already includes all six evaluation sources;
	// charging it once avoids counting the same root perturbation repeatedly.
	components["solver-conditioning"] = fixed.ErrorComponent{Coefficient: root.Coefficient, StandardError: seError, Objective: objerr}
	cert, err := fixed.Assemble(components, new(big.Rat).Abs(objective))
	if err != nil || !cert.Pass || !cert.Complete {
		t.Fatal("multinomial certificate", err, cert)
	}
	return cert, se
}
func runMultiTensor(t *testing.T, D multiData) map[string]any {
	t.Helper()
	start := time.Now()
	n := len(D.X)
	if D.Classes != 3 || D.Owners < 2 || D.Owners > 3 || len(D.Y) != n || n == 0 || len(D.X[0]) == 0 {
		t.Fatal("tensor fixture shape")
	}
	p := len(D.X[0])
	q := 2 * p
	columns := append([]int{}, D.ColumnOwners...)
	if len(columns) == 0 {
		for j := 0; j < p; j++ {
			columns = append(columns, j%D.Owners)
		}
	}
	if len(columns) != p {
		t.Fatal("tensor column ownership")
	}
	for _, o := range columns {
		if o < 0 || o >= D.Owners {
			t.Fatal("tensor column owner")
		}
	}
	varying := make([]bool, D.Owners)
	active := make([]bool, D.Owners)
	for _, o := range columns {
		active[o] = true
	}
	activeCount := 0
	for _, v := range active {
		if v {
			activeCount++
		}
	}
	for i, x := range D.X {
		if len(x) != p || D.Y[i] < 0 || D.Y[i] >= 3 {
			t.Fatal("tensor fixture domain")
		}
		for j, v := range x {
			if v < -1 || v > 1 {
				t.Fatal("tensor fixture covariate band")
			}
			if v != D.X[0][j] {
				varying[columns[j]] = true
			}
		}
	}
	varyingOwner, varyingCount := 0, 0
	for o, v := range varying {
		if v {
			varyingOwner = o
			varyingCount++
		}
	}
	terms := multiTensor()
	F := uint(activeCount+1) * multiFraction
	bound := pow2(F + 64)
	blocks := len(terms)
	if varyingCount > 1 {
		blocks *= n
	}
	chain := cross.NewSyntheticTotals(t, D.Owners, max(n, blocks), bound)
	outcomes := make([]*big.Rat, q)
	for j := range outcomes {
		input := make([][][]*big.Int, n)
		for r, x := range D.X {
			row := make([][]*big.Int, D.Owners)
			for o := range row {
				z := big.NewInt(1)
				if o == columns[j%p] {
					z.SetInt64(x[j%p])
				}
				if o == D.Owners-1 && D.Y[r] != j/p+1 {
					z.SetInt64(0)
				}
				row[o] = []*big.Int{z}
			}
			input[r] = row
		}
		outcomes[j] = new(big.Rat).SetInt(chain.Total(t, input, bound))
	}
	beta := make([]float64, q)
	var score []*big.Rat
	var info fixed.Matrix
	var objective *big.Rat
	pass := func(iter int, final bool) {
		for c := 0; c < 2; c++ {
			size := 0.0
			for j := 0; j < p; j++ {
				size += math.Abs(beta[c*p+j])
			}
			if size > 0.125 {
				t.Fatal("tensor predictor band exceeded")
			}
		}
		// Cache only identical owner-local designs. Products across varying
		// owners stay on the keyed chain; a lone varying owner can reduce locally.
		factors := make([][][]*big.Int, len(terms))
		for h, term := range terms {
			factors[h] = make([][]*big.Int, D.Owners)
			for o := 0; o < D.Owners; o++ {
				factors[h][o] = make([]*big.Int, n)
				cache := map[string]*big.Int{}
				for r, x := range D.X {
					local := []int64{}
					for j, v := range x {
						if columns[j] == o {
							local = append(local, v)
						}
					}
					key := fmt.Sprint(local)
					v, ok := cache[key]
					if !ok {
						eta := new(big.Rat)
						for j, xj := range x {
							if columns[j] == o {
								c := new(big.Rat).Add(new(big.Rat).Mul(new(big.Rat).SetFloat64(beta[j]), big.NewRat(int64(term.a), 1)), new(big.Rat).Mul(new(big.Rat).SetFloat64(beta[p+j]), big.NewRat(int64(term.b), 1)))
								eta.Add(eta, new(big.Rat).Mul(c, big.NewRat(xj, 1)))
							}
						}
						v = big.NewInt(1)
						if active[o] {
							v = multiExp(t, eta)
						}
						cache[key] = v
					}
					factors[h][o][r] = v
				}
			}
		}
		total := func(derivatives []int) *big.Rat {
			input := make([][][]*big.Int, 0, len(terms)*n)
			for h, term := range terms {
				c := new(big.Rat).Set(term.c)
				for _, j := range derivatives {
					power := term.a
					if j/p == 1 {
						power = term.b
					}
					c.Mul(c, big.NewRat(int64(power), 1))
				}
				if c.Sign() == 0 {
					continue
				}
				q := roundRat(c, multiFraction)
				localFactor := func(o, r int) *big.Int {
					z := new(big.Int).Set(factors[h][o][r])
					for _, j := range derivatives {
						if columns[j%p] == o {
							z.Mul(z, big.NewInt(D.X[r][j%p]))
						}
					}
					if o == D.Owners-1 {
						z.Mul(z, q)
					}
					return z
				}
				if varyingCount <= 1 {
					row := make([][]*big.Int, D.Owners)
					for o := range row {
						z := localFactor(o, 0)
						if o == varyingOwner {
							z.SetInt64(0)
							for r := range D.X {
								z.Add(z, localFactor(o, r))
							}
						}
						row[o] = []*big.Int{z}
					}
					input = append(input, row)
				} else {
					for r := range D.X {
						row := make([][]*big.Int, D.Owners)
						for o := range row {
							row[o] = []*big.Int{localFactor(o, r)}
						}
						input = append(input, row)
					}
				}
			}
			return new(big.Rat).SetFrac(chain.Total(t, input, bound), pow2(F))
		}
		score = make([]*big.Rat, q)
		info = make(fixed.Matrix, q)
		for j := range score {
			score[j] = new(big.Rat).Neg(total([]int{j}))
			score[j].Add(score[j], outcomes[j])
			info[j] = make([]*big.Rat, q)
		}
		if !final {
			return
		}
		for j := range info {
			for k := j; k < q; k++ {
				info[j][k] = total([]int{j, k})
				info[k][j] = new(big.Rat).Set(info[j][k])
			}
		}
		objective = new(big.Rat).Neg(total(nil))
		for j := range beta {
			objective.Add(objective, new(big.Rat).Mul(new(big.Rat).SetFloat64(beta[j]), outcomes[j]))
		}
	}
	B := make([][]float64, q)
	for i := range B {
		B[i] = make([]float64, q)
		B[i][i] = 6 / float64(n)
		B[i][(i+p)%q] = 3 / float64(n)
	}
	iter := 0
	pass(iter, false)
	for {
		residual := 0.0
		current := make([]float64, q)
		for j, v := range score {
			current[j] = toFloat(v)
			residual = math.Max(residual, math.Abs(current[j]))
		}
		t.Logf("multinomial tensor owners=%d pass=%d residual=%g", D.Owners, iter, residual)
		if residual < 1e-12 {
			break
		}
		if iter >= 31 {
			t.Fatal("tensor score optimizer did not converge")
		}
		step := make([]float64, q)
		for j := range step {
			for k := range step {
				step[j] += B[j][k] * current[k]
			}
		}
		damp := 1.0
		for c := 0; c < 2; c++ {
			size := 0.0
			for j := 0; j < p; j++ {
				size += math.Abs(step[c*p+j])
			}
			damp = math.Max(damp, 16*size)
		}
		for j := range beta {
			step[j] /= damp
			beta[j] += step[j]
		}
		iter++
		pass(iter, false)
		y := make([]float64, q)
		sy := 0.0
		for j := range y {
			y[j] = current[j] - toFloat(score[j])
			sy += step[j] * y[j]
		}
		if sy > 0 {
			V := make([][]float64, q)
			for j := range V {
				V[j] = make([]float64, q)
				for k := range V[j] {
					V[j][k] = -step[j] * y[k] / sy
					if j == k {
						V[j][k]++
					}
				}
			}
			updated := make([][]float64, q)
			for j := range updated {
				updated[j] = make([]float64, q)
				for k := range updated[j] {
					updated[j][k] = step[j] * step[k] / sy
					for a := 0; a < q; a++ {
						for b := 0; b < q; b++ {
							updated[j][k] += V[j][a] * B[a][b] * V[k][b]
						}
					}
				}
			}
			B = updated
		}
	}
	pass(iter, true)

	for c := 0; c < 2; c++ {
		size := float64(p) * 1e-12
		for j := 0; j < p; j++ {
			size += math.Abs(beta[c*p+j])
		}
		if size >= 0.125 {
			t.Fatal("certificate ball leaves tensor box")
		}
	}
	e0, e1, e2 := multiOwnerErrors(terms, activeCount)
	cert, se := multiCertificate(t, info, score, objective, e0, e1, e2, n)
	return map[string]any{"family": "multinomial", "classes": 3, "columns": p, "column_owners": columns, "owners": D.Owners, "n": n, "coefficients": beta, "se": se, "loglik": toFloat(objective), "certificate": cert, "chain": chain.Measurement(), "passes": iter + 1, "terms": len(terms), "degree": multiDegree, "fraction": multiFraction, "predictor_band": "1/8", "engine_reciprocals": 0, "final_information_passes": 1, "production_release": false, "guard_integrated": false, "wall_seconds": time.Since(start).Seconds(), "scope": "synthetic tensor fit with covariates across owners; admission and influence guard pending"}
}
func TestMultinomEngineFile(t *testing.T) {
	path := os.Getenv("DSVERT_P5_MULTINOM_INPUT")
	if path == "" {
		t.Skip("explicit multinomial fixture")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var D multiData
	if err = decodeDesignFixture(data, &D); err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if D.Classes == 3 {
		result = runMultiTensor(t, D)
	} else {
		result = runMultiRows(t, D)
	}
	out, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("DSVERT_P5_MULTINOM_OUTPUT"), out, 0600); err != nil {
		t.Fatal(err)
	}
}

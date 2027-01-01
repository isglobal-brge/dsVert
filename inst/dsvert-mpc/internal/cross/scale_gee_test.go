//go:build dsvert_p5_test

package cross

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"sort"
	"testing"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

// Public route selection never moves private cluster labels or a private AR1/
// unstructured visit pattern into the share fixture. The engine is retained.
func scaleGEERoute(d scaleData) string {
	if len(d.Cluster) != len(d.Y) || len(d.Wave) != len(d.Y) {
		return "engine"
	}
	if d.Correlation == "ar1" || d.Correlation == "unstructured" {
		if !d.PublicPattern {
			return "engine"
		}
	}
	return "share"
}
func scaleInverse(t *testing.T, a [][]*big.Rat) [][]*big.Rat {
	n := len(a)
	v := make([][]*big.Rat, n)
	for i := range v {
		v[i] = make([]*big.Rat, 2*n)
		for j := range v[i] {
			v[i][j] = new(big.Rat)
			if j < n {
				v[i][j].Set(a[i][j])
			}
		}
		v[i][n+i].SetInt64(1)
	}
	for j := 0; j < n; j++ {
		// Public correlation matrices must be positive definite. LDL positivity
		// follows from the Schur pivots of this symmetric elimination.
		if v[j][j].Sign() <= 0 {
			t.Fatal("public correlation matrix is not positive definite")
		}
		pivot := new(big.Rat).Set(v[j][j])
		for k := j; k < 2*n; k++ {
			v[j][k].Quo(v[j][k], pivot)
		}
		for i := 0; i < n; i++ {
			if i == j {
				continue
			}
			c := new(big.Rat).Set(v[i][j])
			for k := j; k < 2*n; k++ {
				v[i][k].Sub(v[i][k], new(big.Rat).Mul(c, v[j][k]))
			}
		}
	}
	out := make([][]*big.Rat, n)
	for i := range out {
		out[i] = v[i][n:]
	}
	return out
}

// A4's unique degree-T polynomial on the public integers 0,...,T. Exact
// rational interpolation; coefficients depend only on public alpha and T.
func scaleExchangePolynomial(t *testing.T, alpha *big.Rat, T int) []*big.Rat {
	coeff := make([]*big.Rat, T+1)
	for i := range coeff {
		coeff[i] = new(big.Rat)
	}
	oneMinus := new(big.Rat).Sub(scaleRat(1), alpha)
	if oneMinus.Sign() <= 0 {
		t.Fatal("exchangeable domain")
	}
	for n := 0; n <= T; n++ {
		den := new(big.Rat).Mul(oneMinus, new(big.Rat).Add(scaleRat(1), new(big.Rat).Mul(scaleRat(int64(n-1)), alpha)))
		if den.Sign() <= 0 {
			t.Fatal("exchangeable size domain")
		}
		poly := []*big.Rat{new(big.Rat).Quo(alpha, den)}
		for m := 0; m <= T; m++ {
			if m == n {
				continue
			}
			next := make([]*big.Rat, len(poly)+1)
			for i := range next {
				next[i] = new(big.Rat)
			}
			for i, v := range poly {
				next[i].Add(next[i], new(big.Rat).Mul(v, big.NewRat(int64(-m), int64(n-m))))
				next[i+1].Add(next[i+1], new(big.Rat).Quo(v, scaleRat(int64(n-m))))
			}
			poly = next
		}
		for i, v := range poly {
			coeff[i].Add(coeff[i], v)
		}
	}
	return coeff
}
func scalePolynomial(t *testing.T, f *ScaleFixture, x ScaleValue, c []*big.Rat) ScaleValue {
	y := f.Constant(t, c[len(c)-1], x.Len())
	for j := len(c) - 2; j >= 0; j-- {
		if j == len(c)-2 {
			y = f.Scale(t, x, c[len(c)-1])
		} else {
			y = f.Mul(t, y, x)
		}
		y = f.Add(t, y, f.Constant(t, c[j], x.Len()))
	}
	return y
}

// A2: exp(eta/2)/(1+exp(eta)), using the existing finite geometric
// separable-series pattern. Exact rational coefficients and an analytic tail
// cover the entire public predictor interval, never a grid of sampled rows.
func scaleBinomialDerivative(t *testing.T, f *ScaleFixture, d scaleData, cols [][]*big.Rat) ScaleValue {
	band := new(big.Rat)
	for _, b := range d.betaRats() {
		band.Add(band, new(big.Rat).Abs(b))
	}
	if band.Sign() == 0 {
		return f.Constant(t, big.NewRat(1, 2), len(d.Y))
	}
	// This first compiler uses the same narrow separable-series domain as the
	// previous numerical GEE compiler; wider cases retain their engine route.
	if band.Cmp(big.NewRat(1, 2)) > 0 {
		t.Fatal("binomial derivative needs engine range compiler")
	}
	// exp(1/2)<5/3 and exp(-1/2)>3/5. With c=2, |(1-exp(eta))/2|<1/3.
	degree := 0
	tail := big.NewRat(3, 4)
	target := fixed.ULP(f.Plan.Fraction / 2)
	for tail.Cmp(target) > 0 {
		degree++
		tail.Quo(tail, scaleRat(3))
	}
	coefficients := make([]*big.Rat, degree+1)
	for k := range coefficients {
		coefficients[k] = new(big.Rat)
		for j := k; j <= degree; j++ {
			v := new(big.Rat).SetFrac(new(big.Int).Binomial(int64(j), int64(k)), scalePow(uint(j+1)))
			coefficients[k].Add(coefficients[k], v)
		}
		if k%2 != 0 {
			coefficients[k].Neg(coefficients[k])
		}
	}
	active := []int{}
	for o, b := range scaleLocalBoxes(d, d.betaRats(), scaleRat(1)) {
		if b != 0 {
			active = append(active, o)
		}
	}
	if len(active) <= 2 && f.he.Profile.Chain.Terms >= len(coefficients) {
		if len(active) == 1 {
			active = append(active, (active[0]+1)%d.Owners)
		}
		return scaleDerivativeSum(t, f, d, cols, coefficients, tail, active[0], active[1])
	}
	out := f.Constant(t, scaleRat(0), len(d.Y))
	for k, c := range coefficients {
		multiplier := big.NewRat(int64(2*k+1), 2)
		boxes := make([]int, d.Owners)
		for o := range boxes {
			norm := new(big.Rat)
			for j, b := range d.betaRats() {
				if d.ColumnOwners[j] == o {
					norm.Add(norm, new(big.Rat).Abs(b))
				}
			}
			norm.Mul(norm, multiplier)
			q, r := new(big.Int).QuoRem(norm.Num(), norm.Denom(), new(big.Int))
			if r.Sign() > 0 {
				q.Add(q, big.NewInt(1))
			}
			boxes[o] = int(q.Int64())
		}
		term := f.exp(t, scaleEta(d, cols, d.betaRats(), multiplier), 1, boxes)
		out = f.Add(t, out, f.Scale(t, term, c))
	}
	// exp(eta/2)<=4/3 times the geometric tail <=(3/4)*(1/3)^(L+1).
	error := new(big.Rat).Add(out.bound.Error(), tail)
	out.bound = scaleBound(t, scaleRat(0), big.NewRat(1, 2), error, f.Plan.Fraction)
	return out
}

// A2 batches the existing S1 sum-of-products return when at most two owner
// coefficient blocks are active. Three active blocks retain the S1/S2 route;
// no owner share is folded. The profile charges the full public term count.
func scaleDerivativeSum(t *testing.T, f *ScaleFixture, d scaleData, cols [][]*big.Rat, coeff []*big.Rat, tail *big.Rat, left, right int) ScaleValue {
	n := len(d.Y)
	out := f.he.empty(n)
	var bound fixed.Bound
	slots := f.he.Profile.Params[0].N()
	for start := 0; start < n; start += slots {
		end := min(n, start+slots)
		uploads := []GuardUpload{}
		factors := [][]*big.Int{}
		for k, c := range coeff {
			mult := big.NewRat(int64(2*k+1), 2)
			eta := scaleEta(d, cols, d.betaRats(), mult)
			boxes := scaleLocalBoxes(d, d.betaRats(), mult)
			arrays := [2][]*big.Int{}
			bounds := [2]fixed.Bound{}
			for side, o := range []int{left, right} {
				arrays[side] = make([]*big.Int, end-start)
				lo, hi := scaleRat(1), scaleRat(1)
				err := scaleRat(0)
				if boxes[o] > 0 {
					hi = new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(3), big.NewInt(int64(boxes[o])), nil))
					lo = new(big.Rat).Inv(hi)
					err = new(big.Rat).Mul(scaleRat(2), fixed.ULP(f.Plan.Fraction))
				}
				if side == 1 {
					lo.Mul(lo, c)
					hi.Mul(hi, c)
					if lo.Cmp(hi) > 0 {
						lo, hi = hi, lo
					}
					err.Mul(err, new(big.Rat).Abs(c))
					err.Add(err, fixed.ULP(f.Plan.Fraction))
				}
				bounds[side] = scaleBound(t, lo, hi, err, f.Plan.Fraction)
				cache := map[string]*big.Int{}
				for i := start; i < end; i++ {
					key := eta[o][i].RatString()
					value, ok := cache[key]
					if !ok {
						v := scaleRat(1)
						if boxes[o] > 0 {
							v = scaleExpLocal(t, eta[o][i], boxes[o], f.Plan.Fraction)
						}
						if side == 1 {
							v = new(big.Rat).Mul(v, c)
						}
						value = scaleRound(v, f.Plan.Fraction)
						cache[key] = value
					}
					arrays[side][i-start] = value
				}
			}
			if start == 0 {
				b := fixed.Multiply(bounds[0], bounds[1])
				if k == 0 {
					bound = b
				} else {
					var e error
					bound, e = fixed.Add(bound, b)
					fixtureRequire(t, e)
				}
			}
			uploads = append(uploads, f.he.Upload(t, left, arrays[0]))
			factors = append(factors, arrays[1])
		}
		v := f.he.Return(t, uploads, factors, right)
		for o := range out {
			for i := start; i < end; i++ {
				out[o][i].Set(v[o][i-start])
			}
		}
	}
	f.he.Cost.Rounds += 2
	v := f.cut(t, out, bound)
	v.bound = scaleBound(t, scaleRat(0), big.NewRat(1, 2), new(big.Rat).Add(v.bound.Error(), tail), f.Plan.Fraction)
	return v
}

func scaleGEE(t *testing.T, f *ScaleFixture, d scaleData) map[string]any {
	if scaleGEERoute(d) != "share" {
		return map[string]any{"route": "engine", "production_release": false}
	}
	if d.Correlation == "ar1" || d.Correlation == "unstructured" {
		for _, v := range d.Eligibility {
			for _, e := range v {
				if e != 1 {
					return map[string]any{"route": "engine", "production_release": false}
				}
			}
		}
	}

	cols := scaleColumns(t, d)
	n, p := len(d.Y), len(cols)
	if len(d.Beta) != p {
		t.Fatal("GEE coefficients")
	}
	if d.Family != "gaussian" && d.Family != "binomial" && d.Family != "poisson" {
		t.Fatal("GEE family")
	}
	if d.Correlation != "independence" && d.Correlation != "exchangeable" && d.Correlation != "ar1" && d.Correlation != "unstructured" {
		t.Fatal("GEE correlation")
	}
	keys := map[int]bool{}
	T := 0
	seen := map[[2]int]bool{}
	for i, c := range d.Cluster {
		key := [2]int{c, d.Wave[i]}
		if c < 0 || d.Wave[i] < 0 || seen[key] {
			t.Fatal("cluster/visit key must be unique")
		}
		seen[key] = true
		keys[c] = true
		T = max(T, d.Wave[i]+1)
	}
	ids := make([]int, 0, len(keys))
	for c := range keys {
		ids = append(ids, c)
	}
	sort.Ints(ids)
	positions := map[int]int{}
	for j, c := range ids {
		positions[c] = j
	}
	group := make([]int, n)
	rows := make([][]int, len(ids))
	for i, c := range d.Cluster {
		group[i] = positions[c]
		rows[group[i]] = append(rows[group[i]], i)
	}
	eligible := scaleEligible(t, f, d)
	yr := make([]*big.Rat, n)
	ym := make([]*big.Rat, n)
	for i, y := range d.Y {
		if math.IsNaN(y) || math.IsInf(y, 0) || math.Abs(y) > 4 || d.Family == "binomial" && (y != 0 && y != 1) || d.Family == "poisson" && (y < 0 || y != math.Trunc(y)) {
			t.Fatal("declared response box")
		}
		yr[i] = new(big.Rat).SetFloat64(y)
		ym[i] = new(big.Rat).Sub(yr[i], scaleRat(1))
	}
	var residual, root ScaleValue
	if d.Family == "gaussian" {
		partial := scaleEta(d, cols, d.betaRats(), scaleRat(1))
		eta := f.Constant(t, scaleRat(0), n)
		for o, v := range partial {
			eta = f.Add(t, eta, f.Input(t, v, o, scaleRat(-int64(d.Box)), scaleRat(int64(d.Box))))
		}
		residual = f.Sub(t, f.Input(t, yr, 0, scaleRat(-4), scaleRat(4)), eta)
		root = f.Constant(t, scaleRat(1), n)
	} else {
		ex := f.exp(t, scaleEta(d, cols, d.betaRats(), big.NewRat(1, 2)), d.Box, scaleLocalBoxes(d, d.betaRats(), big.NewRat(1, 2)))
		inverse := f.exp(t, scaleEta(d, cols, d.betaRats(), big.NewRat(-1, 2)), d.Box, scaleLocalBoxes(d, d.betaRats(), big.NewRat(-1, 2)))
		residual = f.TimesOwner(t, inverse, yr, 0, scaleRat(0), scaleRat(4))
		if d.Family == "binomial" {
			residual = f.Add(t, residual, f.TimesOwner(t, ex, ym, 0, scaleRat(-1), scaleRat(0)))
			root = scaleBinomialDerivative(t, f, d, cols)
		} else {
			residual = f.Sub(t, residual, ex)
			root = ex
		}
	}
	if d.Eligibility != nil {
		residual = f.Mul(t, residual, eligible)
		root = f.Mul(t, root, eligible)
	}
	// A2/A5: with Gaussian variance one and a public complete frame, design
	// factors are clear at their owners. No shared row product is needed.
	localGaussian := d.Family == "gaussian" && d.Eligibility == nil && (d.Correlation == "independence" || d.Correlation == "exchangeable")
	if (d.SkipFinalBread || d.SkipFinalMeat) && scaleGaussianComplete(d) == 0 {
		t.Fatal("split final matrices require the complete Gaussian frame")
	}
	var derivative []ScaleValue
	if !localGaussian {
		derivative = f.OwnerProducts(t, root, cols, d.ColumnOwners, scaleRat(-1), scaleRat(1), false)
	}
	square := f.TotalProduct(t, residual, residual)
	count := f.Total(t, eligible)
	score := make([]ScaleTotal, p)
	clusterScores := make([]ScaleValue, p)
	bread, meat := make([][]ScaleTotal, p), make([][]ScaleTotal, p)
	for j := range bread {
		bread[j] = make([]ScaleTotal, p)
		meat[j] = make([]ScaleTotal, p)
	}
	result := map[string]any{"route": "share", "family": d.Family, "correlation": d.Correlation, "pearson_square": square, "count": count, "whole_fit_certificate": false, "guard_integrated": false, "production_release": false}
	if d.Correlation == "independence" || d.Correlation == "exchangeable" {
		Q := f.Group(t, residual, group, len(ids))
		nc := f.Group(t, eligible, group, len(ids))
		P := make([]ScaleValue, p)
		a := scaleRat(1)
		b := f.Constant(t, scaleRat(0), len(ids))
		if d.Correlation == "exchangeable" {
			if len(d.Alpha) != 1 {
				t.Fatal("exchangeable parameter")
			}
			alpha := d.alphaRat(0)
			a.Inv(new(big.Rat).Sub(scaleRat(1), alpha))
			b = scalePolynomial(t, f, nc, scaleExchangePolynomial(t, alpha, T))
		}
		if d.Correlation == "exchangeable" {
			result["cluster_square"] = f.TotalProduct(t, Q, Q)
			result["pair_count_twice"] = f.Total(t, f.Mul(t, nc, f.Sub(t, nc, f.Constant(t, scaleRat(1), len(ids)))))
		}
		bQ := f.Mul(t, b, Q)
		groupCols := make([][]*big.Rat, p)
		if localGaussian {
			for j, col := range cols {
				groupCols[j] = make([]*big.Rat, len(ids))
				for c := range ids {
					groupCols[j][c] = scaleRat(0)
				}
				for i, v := range col {
					groupCols[j][group[i]].Add(groupCols[j][group[i]], v)
				}
			}
		} else {
			for j := range P {
				P[j] = f.Group(t, derivative[j], group, len(ids))
			}
		}
		if !d.Final || d.SkipFinalMeat {
			var base, correction []ScaleValue
			if localGaussian {
				base = f.OwnerProducts(t, residual, cols, d.ColumnOwners, scaleRat(-1), scaleRat(1), true)
				correction = f.OwnerProducts(t, bQ, groupCols, d.ColumnOwners, scaleRat(-int64(T)), scaleRat(int64(T)), true)
			} else {
				base = f.ProductSums(t, residual, derivative)
				correction = f.ProductSums(t, bQ, P)
			}
			for j := range P {
				score[j] = f.linearTotal(t, []ScaleValue{base[j], correction[j]}, []*big.Rat{a, scaleRat(-1)})
			}
		} else {
			if localGaussian {
				// Group each bounded column batch immediately. Keeping every
				// row product until all p columns finish can exceed the fit's
				// memory budget even when final information has only one row.
				// OwnerProducts still reuses the immutable residual uploads.
				for first := 0; first < p; first += 4 {
					end := min(p, first+4)
					products := f.OwnerProducts(t, residual, cols[first:end], d.ColumnOwners[first:end], scaleRat(-1), scaleRat(1), false)
					correction := f.OwnerProducts(t, bQ, groupCols[first:end], d.ColumnOwners[first:end], scaleRat(-int64(T)), scaleRat(int64(T)), false)
					for j := first; j < end; j++ {
						clusterScores[j] = f.Sub(t, f.Scale(t, f.Group(t, products[j-first], group, len(ids)), a), correction[j-first])
						score[j] = f.Total(t, clusterScores[j])
					}
				}
			} else {
				for j := range P {
					local := f.Group(t, f.Mul(t, derivative[j], residual), group, len(ids))
					clusterScores[j] = f.Sub(t, f.Scale(t, local, a), f.Mul(t, P[j], bQ))
					score[j] = f.Total(t, clusterScores[j])
				}
			}
		}
		if d.Final && !d.SkipFinalBread {
			for j := range P {
				if d.FinalRowEnd > 0 && (j < d.FinalRowStart || j >= d.FinalRowEnd) {
					continue
				}
				var diagonal, correction []ScaleValue
				if localGaussian {
					column := f.Input(t, cols[j], d.ColumnOwners[j], scaleRat(-1), scaleRat(1))
					diagonal = f.OwnerProducts(t, column, cols[j:], d.ColumnOwners[j:], scaleRat(-1), scaleRat(1), true)
					bP := f.TimesOwner(t, b, groupCols[j], d.ColumnOwners[j], scaleRat(-int64(T)), scaleRat(int64(T)))
					correction = f.OwnerProducts(t, bP, groupCols[j:], d.ColumnOwners[j:], scaleRat(-int64(T)), scaleRat(int64(T)), true)
				} else {
					diagonal = f.ProductSums(t, derivative[j], derivative[j:])
					bP := f.Mul(t, b, P[j])
					correction = f.ProductSums(t, bP, P[j:])
				}
				for k := j; k < p; k++ {
					bread[j][k] = f.linearTotal(t, []ScaleValue{diagonal[k-j], correction[k-j]}, []*big.Rat{a, scaleRat(-1)})
					bread[k][j] = bread[j][k]
				}
				unitCheckpoint(t, f, fmt.Sprintf("bread-%d", j))
			}
		}
	} else {
		// Public patterns: assemble the corresponding inverse submatrix locally.
		// Private eligibility beyond that pattern must retain the engine route.
		R := make([][]*big.Rat, T)
		for j := range R {
			R[j] = make([]*big.Rat, T)
			for k := range R[j] {
				R[j][k] = scaleRat(0)
			}
			R[j][j] = scaleRat(1)
		}
		pair := 0
		for j := 0; j < T; j++ {
			for k := j + 1; k < T; k++ {
				var v *big.Rat
				if d.Correlation == "ar1" {
					if len(d.Alpha) != 1 {
						t.Fatal("AR1 parameter")
					}
					v = scaleRat(1)
					for l := j; l < k; l++ {
						v.Mul(v, d.alphaRat(0))
					}
				} else {
					if len(d.Alpha) != T*(T-1)/2 {
						t.Fatal("unstructured parameters")
					}
					v = d.alphaRat(pair)
				}
				R[j][k] = v
				R[k][j] = v
				pair++
			}
		}
		// Build only actual public pairs, including diagonals, in cluster order.
		left, right, index := []int{}, []int{}, []int{}
		weights := []*big.Rat{}
		for c, rr := range rows {
			matrix := make([][]*big.Rat, len(rr))
			for j, i := range rr {
				matrix[j] = make([]*big.Rat, len(rr))
				for k, l := range rr {
					matrix[j][k] = R[d.Wave[i]][d.Wave[l]]
				}
			}
			inverse := scaleInverse(t, matrix)
			for j, i := range rr {
				for k, l := range rr {
					left = append(left, i)
					right = append(right, l)
					index = append(index, c)
					weights = append(weights, inverse[j][k])
				}
			}
		}
		wr := f.PublicProduct(t, f.Gather(t, residual, right), weights)
		for j := range derivative {
			leftD := f.Gather(t, derivative[j], left)
			if d.Final {
				clusterScores[j] = f.Group(t, f.Mul(t, leftD, wr), index, len(ids))
				score[j] = f.Total(t, clusterScores[j])
			} else {
				score[j] = f.TotalProduct(t, leftD, wr)
			}
		}
		if d.Final {
			for j := range derivative {
				if d.FinalRowEnd > 0 && (j < d.FinalRowStart || j >= d.FinalRowEnd) {
					continue
				}
				for k := j; k < p; k++ {
					bread[j][k] = f.Total(t, f.PublicProduct(t, f.Mul(t, f.Gather(t, derivative[j], left), f.Gather(t, derivative[k], right)), weights))
					bread[k][j] = bread[j][k]
				}
			}
		}
		pairs := []map[string]any{}
		lagLeft, lagRight := make([][]int, T), make([][]int, T)
		for j := 0; j < T; j++ {
			for k := j + 1; k < T; k++ {
				l, r := []int{}, []int{}
				for _, rr := range rows {
					a, b := -1, -1
					for _, i := range rr {
						if d.Wave[i] == j {
							a = i
						}
						if d.Wave[i] == k {
							b = i
						}
					}
					if a >= 0 && b >= 0 {
						l = append(l, a)
						r = append(r, b)
					}
				}
				if len(l) > 0 {
					if d.Correlation == "ar1" {
						lagLeft[k-j] = append(lagLeft[k-j], l...)
						lagRight[k-j] = append(lagRight[k-j], r...)
					} else {
						pairs = append(pairs, map[string]any{"visits": []int{j, k}, "count": len(l), "total": f.TotalProduct(t, f.Gather(t, residual, l), f.Gather(t, residual, r))})
					}
				}
			}
		}
		if d.Correlation == "ar1" {
			for lag := 1; lag < T; lag++ {
				if len(lagLeft[lag]) > 0 {
					pairs = append(pairs, map[string]any{"lag": lag, "count": len(lagLeft[lag]), "total": f.TotalProduct(t, f.Gather(t, residual, lagLeft[lag]), f.Gather(t, residual, lagRight[lag]))})
				}
			}
		}
		result["correlation_pairs"] = pairs

	}
	if d.Final {
		if !d.SkipFinalMeat {
			for j := range clusterScores {
				if d.FinalRowEnd > 0 && (j < d.FinalRowStart || j >= d.FinalRowEnd) {
					continue
				}
				for k := j; k < p; k++ {
					meat[j][k] = f.TotalProduct(t, clusterScores[j], clusterScores[k])
					meat[k][j] = meat[j][k]
				}
				unitCheckpoint(t, f, fmt.Sprintf("meat-%d", j))
			}
		}
		result["bread"] = bread
		result["meat"] = meat
	}
	result["score"] = score
	result["share_layer"] = f.Measurement()
	return result
}
func TestScaleGEEFile(t *testing.T) {
	path := os.Getenv("DSVERT_SCALE_INPUT")
	if path == "" {
		t.Skip("synthetic fixture only")
	}
	raw, e := os.ReadFile(path)
	fixtureRequire(t, e)
	var d scaleData
	fixtureRequire(t, json.Unmarshal(raw, &d))
	if d.Fraction == 0 {
		d.Fraction = 80
	}
	n, p := len(d.Y), len(d.ColumnOwners)
	magnitude := uint(64)
	f := NewScaleFixture(t, ScalePlan{d.Owners, d.Fraction, magnitude, uint64(n) * uint64(2000+100*p*p)})
	result := scaleGEE(t, f, d)
	out, e := json.Marshal(result)
	fixtureRequire(t, e)
	fixtureRequire(t, os.WriteFile(os.Getenv("DSVERT_SCALE_OUTPUT"), out, 0600))
}
func TestScaleExchangePolynomial(t *testing.T) {
	for _, T := range []int{1, 2, 5, 10} {
		for _, alpha := range []*big.Rat{big.NewRat(-1, 20), scaleRat(0), big.NewRat(2, 5)} {
			c := scaleExchangePolynomial(t, alpha, T)
			for n := 0; n <= T; n++ {
				v := new(big.Rat).Set(c[T])
				for j := T - 1; j >= 0; j-- {
					v.Mul(v, scaleRat(int64(n)))
					v.Add(v, c[j])
				}
				want := new(big.Rat).Quo(alpha, new(big.Rat).Mul(new(big.Rat).Sub(scaleRat(1), alpha), new(big.Rat).Add(scaleRat(1), new(big.Rat).Mul(scaleRat(int64(n-1)), alpha))))
				if v.Cmp(want) != 0 {
					t.Fatal("unequal cluster polynomial")
				}
			}
		}
	}
}
func TestScaleGEERoutes(t *testing.T) {
	d := scaleData{Y: []float64{0, 1}, Correlation: "exchangeable"}
	if scaleGEERoute(d) != "engine" {
		t.Fatal("private cluster routed to shares")
	}
	d.Cluster = []int{0, 0}
	d.Wave = []int{0, 1}
	if scaleGEERoute(d) != "share" {
		t.Fatal("aligned cluster not routed")
	}
	for _, c := range []string{"ar1", "unstructured"} {
		d.Correlation = c
		if scaleGEERoute(d) != "engine" {
			t.Fatal("private pattern routed")
		}
		d.PublicPattern = true
		if scaleGEERoute(d) != "share" {
			t.Fatal("public pattern refused")
		}
		d.PublicPattern = false
	}
}

func TestScalePatternPreflight(t *testing.T) {
	for _, owners := range []int{2, 3} {
		f := NewScaleFixture(t, ScalePlan{owners, 48, 30, 100})
		d := scaleData{Owners: owners, Y: []float64{0, 1}, Cluster: []int{0, 0}, Wave: []int{0, 1}, Correlation: "ar1", PublicPattern: true, Eligibility: [][]int{{1, 0}}}
		result := scaleGEE(t, f, d)
		if result["route"] != "engine" || f.Totals != 0 || f.Cuts != 0 {
			t.Fatal("private eligibility left totals before engine fallback")
		}
	}
}

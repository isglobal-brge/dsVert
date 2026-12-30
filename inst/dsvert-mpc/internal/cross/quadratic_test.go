package cross

import (
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// Test-only algebra oracle. No flooding radius, consistency proof or accepted
// release case is inferred from this equality. In particular these shares must
// not be used by the registered linear-chain release implementation.
func quadraticTotalForTest(t *testing.T, p Profile, o *Owner, row *QuadraticSlots) *big.Int {
	t.Helper()
	if row.name != o.name {
		t.Fatal("wrong test key holder")
	}
	residues := make([]uint64, len(p.Params))
	for lane, par := range p.Params {
		var decoded [2]uint64
		for check, ct := range []*rlwe.Ciphertext{row.main[lane], row.check[lane]} {
			if ct.Degree() != 2 {
				t.Fatal("expected unrelinearised degree two")
			}
			request := bgv.NewCiphertext(par, 2, ct.Level())
			*request.MetaData = *ct.MetaData
			// The owner gets c1,c2 only, and returns the constant coefficient
			// of c1*s+c2*s^2. Lattigo implements the secret powers.
			for j := 1; j <= 2; j++ {
				var err error
				request.Value[j], err = unpack(par, pack(par, ct.Value[j]))
				require(t, err)
			}
			pt := rlwe.NewDecryptor(par, o.secret[lane]).DecryptNew(request)
			rq := par.RingQ().AtLevel(ct.Level())
			rq.INTT(pt.Value, pt.Value)
			left := ct.Value[0].CopyNew()
			rq.INTT(*left, *left)
			x, y := make([]uint64, ct.Level()+1), make([]uint64, ct.Level()+1)
			for j := range x {
				x[j], y[j] = left.Coeffs[j][0], pt.Value.Coeffs[j][0]
			}
			var err error
			decoded[check], err = DecodeScalar(par, coefficient(par, x), coefficient(par, y), ct.Scale.Uint64())
			require(t, err)
		}
		alphaSquared := mulMod(o.alpha[lane], o.alpha[lane], par.PlaintextModulus())
		if decoded[1] != mulMod(decoded[0], alphaSquared, par.PlaintextModulus()) {
			t.Fatal("quadratic check-lane algebra differs")
		}
		residues[lane] = mulMod(decoded[0], uint64(par.N()), par.PlaintextModulus())
	}
	value, err := Reconstruct(p, residues, big.NewInt(100000000))
	require(t, err)
	return value
}

func quadraticFixture(t *testing.T) (Profile, *Owner, func([]int64) *KeyedRow) {
	t.Helper()
	// Existing published-rule profile, for functional tests only. The linear
	// chain noise budget is not asserted to cover a degree-two release.
	p, err := profileAtWidth(big.NewInt(100000000), 31)
	require(t, err)
	context := sha256.Sum256([]byte(t.Name()))
	o, err := NewOwner(p, context, "key-owner")
	require(t, err)
	t.Cleanup(o.Close)
	keys, err := o.Keys(false)
	require(t, err)
	e, err := NewEvaluator(p, context, o.name, keys)
	require(t, err)
	var id uint64
	return p, o, func(values []int64) *KeyedRow {
		u, err := o.EncryptSlots(id, integerVector(values))
		require(t, err)
		id++
		row, err := e.Slots(u)
		require(t, err)
		return row
	}
}
func integerVector(values []int64) []*big.Int {
	out := make([]*big.Int, len(values))
	for i, v := range values {
		out[i] = big.NewInt(v)
	}
	return out
}
func constantVector(n int, value int64) []int64 {
	out := make([]int64, n)
	for i := range out {
		out[i] = value
	}
	return out
}

func TestQuadraticGEESandwichClusterLayout(t *testing.T) {
	p, o, upload := quadraticFixture(t)
	const clusters, members, columns = 7, 3, 2
	unit := upload(constantVector(clusters, 1))
	scores := make([]*KeyedRow, columns)
	clearScores := make([][]int64, columns)
	for col := 0; col < columns; col++ {
		local := make([]int64, clusters)
		for c := range local {
			local[c] = int64(c - col)
		}
		clearScores[col] = append([]int64(nil), local...)
		rows, weights := []*KeyedRow{unit}, [][]*big.Int{integerVector(local)}
		// Slot c holds the jth member of cluster c: the evaluator's cross
		// sums never move slots or reveal an individual cluster score.
		for j := 0; j < members; j++ {
			link, multiplier := make([]int64, clusters), make([]int64, clusters)
			for c := range link {
				link[c], multiplier[c] = int64((c+j)%5-2), int64(col+j+1)
				clearScores[col][c] += link[c] * multiplier[c]
			}
			rows = append(rows, upload(link))
			weights = append(weights, integerVector(multiplier))
		}
		var err error
		scores[col], err = LinearSlots(p, rows, weights)
		require(t, err)
	}
	for j := 0; j < columns; j++ {
		for k := j; k < columns; k++ {
			product, err := ProductSlots(p, scores[j], scores[k])
			require(t, err)
			var want int64
			for c := 0; c < clusters; c++ {
				want += clearScores[j][c] * clearScores[k][c]
			}
			if quadraticTotalForTest(t, p, o, product).Cmp(big.NewInt(want)) != 0 {
				t.Fatal("cluster sandwich total differs")
			}
		}
	}
}

func TestQuadraticCoxScoreAndFinalOuterProducts(t *testing.T) {
	p, o, upload := quadraticFixture(t)
	const n, events = 9, 3
	unit := upload(constantVector(n, 1))
	rows := []*KeyedRow{unit}
	localLambda, lambda := make([]int64, n), make([]int64, n)
	weights := [][]*big.Int{integerVector(localLambda)}
	// These are explicit synthetic integer exit shares. This fixture does
	// not claim a conversion from modular engine shares to integer shares.
	for e := 0; e < events; e++ {
		mask := make([]int64, n)
		for i := range mask {
			if i >= 2*e && i%3 != 2 { // outcome-owner risk/stratum masks
				mask[i] = 1
				localLambda[i] -= int64(e + 1)
				lambda[i] += int64(e + 2)
			}
		}
		rows = append(rows, upload(constantVector(n, int64(2*e+3))))
		weights = append(weights, integerVector(mask))
	}
	weights[0] = integerVector(localLambda)
	protectedLambda, err := LinearSlots(p, rows, weights)
	require(t, err)
	// x*v and x*x'*v differ only in the uploaded/local factors. Score and
	// the H/R contribution each need zero engine products.
	for degree := 1; degree <= 2; degree++ {
		factor, local := make([]int64, n), make([]int64, n)
		var want int64
		for i := range factor {
			factor[i], local[i] = int64(i%4+1), int64(i%5-2)
			if degree == 2 {
				local[i] *= local[i]
			}
			want += factor[i] * local[i] * lambda[i]
		}
		row, err := LinearSlots(p, []*KeyedRow{upload(factor)}, [][]*big.Int{integerVector(local)})
		require(t, err)
		product, err := ProductSlots(p, row, protectedLambda)
		require(t, err)
		if quadraticTotalForTest(t, p, o, product).Cmp(big.NewInt(want)) != 0 {
			t.Fatal("Cox chain contribution differs")
		}
	}
	// Once E*p protected first moments have been multiplied by reciprocals,
	// their outer products are sums on the chain, with no truncation here.
	meanA, meanB := []int64{-2, 1, 3}, []int64{1, 4, -1}
	product, err := ProductSlots(p, upload(meanA), upload(meanB))
	require(t, err)
	if quadraticTotalForTest(t, p, o, product).Cmp(big.NewInt(-1)) != 0 {
		t.Fatal("Cox final outer product differs")
	}
}

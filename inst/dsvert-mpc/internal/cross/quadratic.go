package cross

// Functional kernels for cost-addendum A1--A3. These are deliberately separate
// from KeyedRow: its components denote distinct keys, never powers of one key.
// There is no degree-two release endpoint or profile selector. Composition of
// the check lane, degree-two flooding and engine exit still require the outside
// specification. No registered worker calls these kernels.
import (
	"errors"
	"math/big"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// QuadraticSlots contains c0,c1,c2 under one key. No relinearisation key is used.
// Its check lane is the product of the two input check lanes (alpha squared).
// This type cannot enter the separate-key chain or its decryption methods.
type QuadraticSlots struct {
	name        string
	main, check []*rlwe.Ciphertext
}

func singleKeyRows(p Profile, rows []*KeyedRow) error {
	if len(rows) == 0 {
		return errors.New("missing same-key rows")
	}
	for _, row := range rows {
		if err := chainShape(p, row); err != nil {
			return err
		}
		if len(row.Names) != 1 || row.Names[0] != rows[0].Names[0] {
			return errors.New("quadratic kernels require one common key")
		}
		for lane := range row.Main {
			if row.Main[lane].Level() != rows[0].Main[lane].Level() || !row.Main[lane].Scale.Equal(rows[0].Main[lane].Scale) {
				return errors.New("same-key row level or scale differs")
			}
		}
	}
	return nil
}

// LinearSlots forms cluster sums or event-mask sums in their existing slots.
// An encrypted unit row permits a clear local term without exposing alpha or
// mixing check powers. It is an ordinary ciphertext-plaintext linear map.
func LinearSlots(p Profile, rows []*KeyedRow, weights [][]*big.Int) (*KeyedRow, error) {
	if err := singleKeyRows(p, rows); err != nil {
		return nil, err
	}
	if len(rows) != len(weights) {
		return nil, errors.New("same-key linear shape differs")
	}
	out := &KeyedRow{Names: append([]string(nil), rows[0].Names...)}
	for lane, par := range p.Params {
		var sum [2]*rlwe.Ciphertext
		for i, row := range rows {
			if len(weights[i]) > par.N() {
				return nil, errors.New("same-key linear tile is too large")
			}
			v := make([]uint64, par.N())
			for j, x := range weights[i] {
				if x == nil {
					return nil, errors.New("missing same-key multiplier")
				}
				v[j] = residue(x, par.PlaintextModulus())
			}
			pt := bgv.NewPlaintext(par, row.Main[lane].Level())
			if err := bgv.NewEncoder(par).Encode(v, pt); err != nil {
				return nil, err
			}
			eval := bgv.NewEvaluator(par, nil)
			for check, ct := range []*rlwe.Ciphertext{row.Main[lane], row.Check[lane]} {
				product, err := eval.MulNew(ct, pt)
				if err != nil {
					return nil, err
				}
				if sum[check] == nil {
					sum[check] = product
				} else if err = eval.Add(sum[check], product, sum[check]); err != nil {
					return nil, err
				}
			}
		}
		out.Main = append(out.Main, sum[0])
		out.Check = append(out.Check, sum[1])
	}
	return out, nil
}

// ProductSlots is exactly one Lattigo BGV ciphertext-ciphertext multiplication.
// It neither truncates nor releases the result, and accepts no multi-key row.
func ProductSlots(p Profile, a, b *KeyedRow) (*QuadraticSlots, error) {
	if err := singleKeyRows(p, []*KeyedRow{a, b}); err != nil {
		return nil, err
	}
	out := &QuadraticSlots{name: a.Names[0]}
	for lane, par := range p.Params {
		eval := bgv.NewEvaluator(par, nil)
		main, err := eval.MulNew(a.Main[lane], b.Main[lane])
		if err != nil {
			return nil, err
		}
		check, err := eval.MulNew(a.Check[lane], b.Check[lane])
		if err != nil {
			return nil, err
		}
		out.main = append(out.main, main)
		out.check = append(out.check, check)
	}
	return out, nil
}

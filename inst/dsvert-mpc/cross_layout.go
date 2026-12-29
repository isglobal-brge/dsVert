package main

import (
	"errors"
	"fmt"
	xsum "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/cross"
	"math/big"
)

// A packed input is a slice of the column-major stream. Layout is derived
// from the committed plan, never from an unauthenticated upload description.
type crossSpan struct{ input, row, offset, length int }

func (s *crossSession) spans() []crossSpan {
	capacity := 8192 / s.spec.Packing
	start := s.count * capacity
	end := min(start+capacity, s.spec.Rows*len(s.spec.Inputs))
	spans := []crossSpan{}
	for at := start; at < end; {
		row := at % s.spec.Rows
		length := min(end-at, s.spec.Rows-row)
		spans = append(spans, crossSpan{at / s.spec.Rows, row, at - start, length})
		at += length
	}
	return spans
}
func (s *crossSession) checkSpan(values []*big.Int, span crossSpan, label string) error {
	if len(values) != span.length {
		return errors.New("Local vector does not match the packed plan")
	}
	total := s.norms[label]
	if total == nil {
		total = new(big.Int)
	}
	for _, v := range values {
		if v == nil || new(big.Int).Abs(v).Cmp(s.maximum) > 0 {
			return errors.New("Local vector exceeds the committed integer bound")
		}
		if s.norm != nil {
			total.Add(total, new(big.Int).Mul(v, v))
		}
	}
	if s.norm != nil {
		if total.Cmp(s.norm) > 0 {
			return errors.New("Local vector exceeds the committed squared-norm bound")
		}
		s.norms[label] = total
		if span.row+span.length == s.spec.Rows {
			delete(s.norms, label)
		}
	}
	return nil
}
func (s *crossSession) uploadPacked(values []*big.Int) (string, error) {
	spans := s.spans()
	if len(spans) == 0 || len(values) != spans[len(spans)-1].offset+spans[len(spans)-1].length {
		return "", errors.New("Invalid packed input length")
	}
	for _, span := range spans {
		if err := s.checkSpan(values[span.offset:span.offset+span.length], span, s.spec.Inputs[span.input]); err != nil {
			return "", err
		}
	}
	u, err := s.owner.EncryptPacked(uint64(s.count), values, s.spec.Packing)
	if err != nil {
		return "", err
	}
	message, err := s.seal("input", u)
	if err == nil {
		s.count++
	}
	return message, err
}
func (s *crossSession) addPacked(u xsum.Upload, weights map[string][]*big.Int) error {
	w, err := s.packedWeights(weights)
	if err != nil {
		return err
	}
	if err := s.batch.Add(u, w); err != nil {
		return err
	}
	s.count++
	return nil
}

func (s *crossSession) packedWeights(weights map[string][]*big.Int) ([][]*big.Int, error) {
	spans := s.spans()
	length := spans[len(spans)-1].offset + spans[len(spans)-1].length
	w := make([][]*big.Int, len(s.spec.Totals))
	checked := map[string]bool{}
	zero := new(big.Int)
	for i, out := range s.spec.Totals {
		for _, span := range spans {
			name := out.Weights[span.input]
			if name == "" {
				continue
			}
			// An empty multiplier is already the core's zero polynomial. This
			// omission depends only on the committed layout, never local values.
			if w[i] == nil {
				w[i] = make([]*big.Int, length)
				for j := range w[i] {
					w[i][j] = zero
				}
			}
			v := weights[name]
			if len(v) != length {
				return nil, errors.New("Invalid packed multiplier length")
			}
			label := fmt.Sprintf("%d/%s", span.input, name)
			segment := v[span.offset : span.offset+span.length]
			if !checked[label] {
				if err := s.checkSpan(segment, span, label); err != nil {
					return nil, err
				}
				checked[label] = true
			}
			copy(w[i][span.offset:], segment)
		}
	}
	return w, nil
}

//go:build dsvert_p5_test

package mpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"testing"
)

// Unsupported design requests must not be silently reduced to an older
// fixture. This decoder is used only by the unregistered numerical harnesses.
func decodeDesignFixture(data []byte, target any) error {
	if _, ok := target.(*geeData); ok {
		// encoding/json otherwise discards excess entries of a fixed array.
		var shape struct{ X [][]int64 }
		if e := json.Unmarshal(data, &shape); e != nil {
			return e
		}
		for _, row := range shape.X {
			if len(row) != 2 {
				return errors.New("independence GEE fixture requires two columns")
			}
		}
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if e := d.Decode(target); e != nil {
		return e
	}
	var extra any
	if e := d.Decode(&extra); e != io.EOF {
		return errors.New("expected one numerical fixture")
	}
	return nil
}

type glmmFitData struct {
	Slope, Y []int64
	Group    []int
	Owners   int
	Family   string
}

func multiRowsDesign(d multiData) error {
	if len(d.X) != len(d.Y) {
		return errors.New("row multinomial design shape")
	}
	for _, row := range d.X {
		if len(row) == 0 || row[0] != 1 {
			return errors.New("row multinomial currently requires an intercept")
		}
		for _, v := range row[1:] {
			if v != 0 {
				return errors.New("row multinomial covariates are not implemented")
			}
		}
	}
	return nil
}

func TestNumericalFixtureDesignRequests(t *testing.T) {
	cases := []struct {
		name, input string
		target      any
	}{
		{"glmm covariates", `{"X":[[1,0.2]]}`, new(glmmFitData)},
		{"glmm supplied start", `{"Beta":0.2}`, new(glmmFitData)},
		{"pql matrix", `{"Design":[[1,0.2]]}`, new(pqlData)},
		{"private multinomial covariates", `{"X":[[1,0.2]]}`, new(privateMultiData)},
		{"Cox owner mapping", `{"ColumnOwners":[0,1,2]}`, new(coxData)},
		{"GEE correlation", `{"Corstr":"exchangeable"}`, new(geeData)},
		{"GEE extra column", `{"X":[[1,0,1]]}`, new(geeData)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if decodeDesignFixture([]byte(c.input), c.target) == nil {
				t.Fatal("unsupported design was ignored")
			}
		})
	}
	var known mixedDesign
	if e := decodeDesignFixture([]byte(`{"X":[[1,0.25]],"ColumnOwners":[0,1],"Structure":"slope"}`), &known); e != nil {
		t.Fatal(e)
	}
	if len(known.X[0]) != 2 || known.X[0][1] != .25 {
		t.Fatal("supported matrix changed")
	}
	if decodeDesignFixture([]byte(`{} {}`), &known) == nil {
		t.Fatal("extra fixture ignored")
	}
	base := multiData{Y: []int{0, 1}, X: [][]int64{{1, 0}, {1, 0}}}
	if e := multiRowsDesign(base); e != nil {
		t.Fatal(e)
	}
	base.X[1][1] = 1
	if multiRowsDesign(base) == nil {
		t.Fatal("four-class varying covariate ignored")
	}
}

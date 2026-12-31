package mpc

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/isglobal-brge/dsVert/dsvert-mpc/internal/fixed"
)

// The graph is public, derived solely from the plan, and fully checked before
// preprocessing. Values, signs, mantissas and exponents remain secret.
type numericNode struct {
	op       string
	a, b     int
	bound    fixed.Bound
	constant *big.Int
	k, drop  uint
}
type numericGraph struct {
	nodes    []numericNode
	err      error
	fraction uint
	output   int
}

func (g *numericGraph) node(n numericNode) int  { g.nodes = append(g.nodes, n); return len(g.nodes) - 1 }
func (g *numericGraph) bound(i int) fixed.Bound { return g.nodes[i].bound }
func exactBound(lo, hi *big.Rat, f uint) fixed.Bound {
	b, _ := fixed.New(lo, hi, fixed.R(0, 1), f)
	return b
}
func (g *numericGraph) public(c *big.Rat, f uint) int {
	scaled := new(big.Rat).Mul(c, rat2(int(f)))
	scaled.Add(scaled, fixed.R(1, 2))
	q, r := new(big.Int).QuoRem(scaled.Num(), scaled.Denom(), new(big.Int))
	if r.Sign() < 0 {
		q.Sub(q, big.NewInt(1))
	}
	error := new(big.Rat).Abs(new(big.Rat).Sub(new(big.Rat).Mul(new(big.Rat).SetInt(q), fixed.ULP(f)), c))
	b, _ := fixed.New(c, c, error, f)
	return g.node(numericNode{op: "constant", bound: b, constant: q})
}
func (g *numericGraph) rebound(a int, b fixed.Bound) int {
	return g.node(numericNode{op: "alias", a: a, bound: b})
}
func (g *numericGraph) add(a, b int) int {
	bound, e := fixed.Add(g.bound(a), g.bound(b))
	if e != nil {
		g.err = e
	}
	return g.node(numericNode{op: "add", a: a, b: b, bound: bound})
}
func (g *numericGraph) neg(a int) int {
	b := g.bound(a)
	lo, hi := b.Range()
	out, _ := fixed.New(new(big.Rat).Neg(hi), new(big.Rat).Neg(lo), b.Error(), b.Fraction())
	return g.node(numericNode{op: "neg", a: a, bound: out})
}
func (g *numericGraph) sub(a, b int) int { return g.add(a, g.neg(b)) }
func (g *numericGraph) mul(a, b int) int {
	if g.nodes[a].op == "constant" {
		return g.node(numericNode{op: "scale", a: b, bound: fixed.Multiply(g.bound(a), g.bound(b)), constant: g.nodes[a].constant})
	}
	if g.nodes[b].op == "constant" {
		return g.node(numericNode{op: "scale", a: a, bound: fixed.Multiply(g.bound(a), g.bound(b)), constant: g.nodes[b].constant})
	}
	return g.node(numericNode{op: "mul", a: a, b: b, bound: fixed.Multiply(g.bound(a), g.bound(b))})
}
func (g *numericGraph) cut(a int, f uint) int {
	in := g.bound(a)
	if in.Fraction() == f {
		return a
	}
	b, e := fixed.Rescale(in, f)
	if e != nil {
		g.err = e
	}
	drop := in.Fraction() - f
	// Small polynomial terms may lie below one output ulp. TruncPr still
	// needs a signed mask width strictly larger than the number of dropped bits.
	k := max(uint(in.IntegerBound().BitLen()+1), drop+1)
	return g.node(numericNode{op: "cut", a: a, bound: b, k: k, drop: drop})
}
func (g *numericGraph) product(a, b int) int { return g.cut(g.mul(a, b), g.fraction) }
func (g *numericGraph) shift(a int, power int) int {
	b := g.bound(a)
	lo, hi := b.Range()
	factor := rat2(-power)
	error := new(big.Rat).Mul(b.Error(), factor)
	if power > 0 {
		error.Add(error, fixed.ULP(b.Fraction()))
	}
	out, _ := fixed.New(new(big.Rat).Mul(lo, factor), new(big.Rat).Mul(hi, factor), error, b.Fraction())
	if power <= 0 {
		return g.node(numericNode{op: "scale", a: a, bound: out, constant: pow2(uint(-power))})
	}
	return g.node(numericNode{op: "cut", a: a, bound: out, k: max(uint(b.IntegerBound().BitLen()+1), uint(power)+1), drop: uint(power)})
}
func (g *numericGraph) decompose(a int) []int {
	k := max(uint(2), uint(g.bound(a).IntegerBound().BitLen()+1))
	parent := g.node(numericNode{op: "decompose", a: a, k: k, bound: g.bound(a)})
	out := make([]int, k)
	for i := range out {
		out[i] = g.node(numericNode{op: "bit", a: parent, b: i, bound: exactBound(fixed.R(0, 1), fixed.R(1, 1), 0)})
	}
	return out
}
func (g *numericGraph) horner(x int, kind string) int {
	p, e := fixed.KernelCoefficients(kind)
	if e != nil {
		g.err = e
		return x
	}
	return g.polynomial(x, p)
}
func (g *numericGraph) polynomial(x int, p []*big.Rat) int {
	y := g.public(p[len(p)-1], g.fraction)
	for i := len(p) - 2; i >= 0; i-- {
		y = g.add(g.product(y, x), g.public(p[i], g.fraction))
	}
	return y
}
func ceilLog2(x *big.Rat) int {
	p := x.Num().BitLen() - x.Denom().BitLen()
	for rat2(p).Cmp(x) < 0 {
		p++
	}
	for rat2(p-1).Cmp(x) >= 0 {
		p--
	}
	return p
}

// One FC 2010 Goldschmidt schedule handles declared inputs and certified
// intermediate denominators. Field sizing traverses these same bounded nodes.
func (g *numericGraph) inverse(a int, steps uint) int {
	_, hi := g.bound(a).Range()
	return g.inverseAtPower(a, steps, ceilLog2(hi))
}
func (g *numericGraph) inverseAtPower(a int, steps uint, power int) int {
	f := g.fraction
	input := g.bound(a)
	lo, hi := input.Range()
	if lo.Sign() <= 0 {
		g.err = errors.New("nonpositive internal denominator")
		return a
	}
	b := g.shift(a, power)
	norm := g.bound(b)
	lower, upper := norm.Range()
	profile, e := fixed.GoldschmidtBand(f, steps, lower, upper, norm.Error())
	if e != nil {
		g.err = e
		return a
	}
	y := g.sub(g.public(fixed.R(14571, 5000), f), g.mul(b, g.public(fixed.R(2, 1), 0)))
	x := g.sub(g.public(fixed.R(1, 1), 2*f), g.mul(b, y))
	by := exactBound(new(big.Rat).Neg(profile.MaxY), profile.MaxY, f)
	bx := exactBound(new(big.Rat).Neg(profile.MaxX), profile.MaxX, 2*f)
	y = g.rebound(y, by)
	x = g.rebound(x, bx)
	for i := uint(0); i < steps; i++ {
		y = g.cut(g.mul(y, g.add(g.public(fixed.R(1, 1), 2*f), x)), f)
		y = g.rebound(y, by)
		if i+1 < steps {
			x = g.cut(g.mul(x, x), 2*f)
			x = g.rebound(x, bx)
		}
	}
	y = g.shift(y, power)
	errBound := new(big.Rat).Mul(profile.Error, rat2(-power))
	if power > 0 {
		errBound.Add(errBound, fixed.ULP(f))
	}
	result, _ := fixed.New(new(big.Rat).Inv(hi), new(big.Rat).Inv(lo), errBound, f)
	return g.rebound(y, result)
}

func (g *numericGraph) fits(p Plan) error {
	if g.err != nil {
		return g.err
	}
	prime, _ := new(big.Int).SetString(p.Prime, 10)
	if uint64(len(g.nodes))*1024 > p.MemoryBytes {
		return errors.New("numerical graph exceeds its working budget")
	}
	for _, n := range g.nodes {
		if !n.bound.Fits(prime, p.MaskBits) {
			return errors.New("numerical intermediate requires a larger field")
		}
		if n.op == "cut" || n.op == "decompose" {
			if n.k < 2 || new(big.Int).Add(pow2(n.k+p.MaskBits), pow2(n.k)).Cmp(prime) >= 0 {
				return errors.New("numerical integer mask requires a larger field")
			}
		}
	}
	return nil
}
func (g *numericGraph) evaluate(s *Session, label string, input value) (value, error) {
	outputs, err := g.evaluateOutputs(s, label, input, []int{g.output})
	if err != nil {
		return value{}, err
	}
	return outputs[0], nil
}

func (g *numericGraph) evaluateOutputs(s *Session, label string, input value, outputs []int) ([]value, error) {
	return g.evaluateInputs(s, label, []value{input}, outputs)
}

func (g *numericGraph) evaluateInputs(s *Session, label string, inputs []value, outputs []int) ([]value, error) {
	for _, n := range g.nodes {
		if n.op == "input" && (n.a < 0 || n.a >= len(inputs)) {
			return nil, ErrSchedule
		}
	}

	for _, i := range outputs {
		if i < 0 || i >= len(g.nodes) {
			return nil, ErrSchedule
		}
	}
	values := make([]value, len(g.nodes))
	decomposed := map[int][]value{}
	done := make([]bool, len(g.nodes))
	remaining := len(done)
	for level := 0; remaining > 0; level++ {
		ready := []int{}
		progress := false
		for i, n := range g.nodes {
			if done[i] {
				continue
			}
			needsA := n.op != "input" && n.op != "constant"
			needsB := n.op == "add" || n.op == "mul"
			if needsA && !done[n.a] || needsB && !done[n.b] {
				continue
			}
			if n.op == "mul" {
				ready = append(ready, i)
				continue
			}
			id := fmt.Sprintf("%s/node/%d", label, i)
			var err error
			switch n.op {
			case "input":
				values[i] = inputs[n.a]
			case "constant":
				values[i] = s.public(n.constant)
			case "alias":
				values[i] = values[n.a]
			case "add":
				values[i] = s.plus(values[n.a], values[n.b])
			case "neg":
				values[i] = s.times(values[n.a], big.NewInt(-1))
			case "scale":
				values[i] = s.times(values[n.a], n.constant)
			case "cut":
				values[i], err = s.cut(id, values[n.a], n.k, n.drop)
			case "decompose":
				decomposed[i], err = s.integerDecomposition(id, values[n.a], n.k)
			case "bit":
				values[i] = decomposed[n.a][n.b]
			default:
				err = ErrSchedule
			}
			if err != nil {
				return nil, err
			}
			done[i] = true
			remaining--
			progress = true
		}
		if len(ready) > 0 {
			left, right := make([]value, len(ready)), make([]value, len(ready))
			for i, j := range ready {
				n := g.nodes[j]
				left[i] = values[n.a]
				right[i] = values[n.b]
			}
			product, err := s.products(fmt.Sprintf("%s/level/%d", label, level), left, right)
			if err != nil {
				return nil, err
			}
			for i, j := range ready {
				values[j] = product[i]
				done[j] = true
				remaining--
			}
			progress = true
		}
		if !progress {
			return nil, ErrSchedule
		}
	}

	result := make([]value, len(outputs))
	for i, j := range outputs {
		result[i] = value{new(big.Int).Set(values[j].x), new(big.Int).Set(values[j].mac)}
	}
	// Aliases share pointers; wiping repeated references is safe. Input belongs
	// to the session, so retain it while clearing generated temporaries.
	retained := map[*big.Int]bool{}
	for _, input := range inputs {
		retained[input.x] = true
		retained[input.mac] = true
	}
	for _, v := range values {
		if !retained[v.x] {
			wipe(v.x)
		}
		if !retained[v.mac] {
			wipe(v.mac)
		}
	}
	for _, v := range decomposed {
		clearValues(v)
	}
	return result, nil
}

// SCN 2010 masked bit decomposition: subtract the authenticated mask bits
// from the public low-k opening. The final XOR removes the signed offset.
func (s *Session) integerDecomposition(label string, a value, k uint) ([]value, error) {
	c, low, r, err := s.maskedArithmeticInteger(label, a, k, k)
	if err != nil {
		return nil, err
	}
	defer clearValues([]value{low})
	defer clearValues(r)
	c.Mod(c, pow2(k))
	borrow := s.public(new(big.Int))
	out := make([]value, k)
	one := s.public(big.NewInt(1))
	for i := uint(0); i < k; i++ {
		product, e := s.products(fmt.Sprintf("%s/borrow/%d", label, i), []value{r[i]}, []value{borrow})
		if e != nil {
			return nil, e
		}
		parity := s.minus(s.plus(r[i], borrow), s.times(product[0], big.NewInt(2)))
		out[i] = parity
		if c.Bit(int(i)) != 0 {
			out[i] = s.minus(one, parity)
			borrow = product[0]
		} else {
			borrow = s.minus(s.plus(r[i], borrow), product[0])
		}
	}
	out[k-1] = s.minus(one, out[k-1])
	return out, nil
}

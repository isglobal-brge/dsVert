package mpc

import (
	"errors"
	"fmt"

	checked "github.com/isglobal-brge/dsVert/dsvert-mpc/internal/ot"
)

// MP-SPDZ Tinier's OTMultiplier::multiplyForTriples and
// TinierMultiplier::after_correlation: ROT products, then authenticate x,y,z
// separately. Hashing touches only product labels, never MAC labels.
func (t *tiny) rawTriples(n int) ([][3]binaryValue, error) {
	x, e := randomBinary(n)
	if e != nil {
		return nil, e
	}
	defer clear(x)
	y, e := randomBinary(n)
	if e != nil {
		return nil, e
	}
	defer clear(y)
	a, e := t.authenticate(x)
	if e != nil {
		return nil, e
	}
	send, recv, e := t.cot(t.product, x)
	if e != nil {
		return nil, e
	}
	z := make([]byte, n)
	defer clear(z)
	out := map[string][]byte{}
	for i := range z {
		z[i] = x[i] & y[i]
	}
	for peer, q := range send {
		corr := make([]byte, n)
		for i, v := range q {
			other := v
			other.Xor(t.product.bases[peer].delta)
			zero := byte(checked.Pad(v, i, 0).D0 & 1)
			one := byte(checked.Pad(other, i, 1).D0 & 1)
			corr[i] = zero ^ one ^ y[i]
			z[i] ^= zero
		}
		out[peer] = binaryPack(corr)
		clear(corr)
	}
	incoming, e := t.m.peers(t.label("product-correlation"), out)
	if e != nil {
		return nil, e
	}
	for peer, v := range recv {
		corr, e := binaryUnpack(incoming[peer], n)
		if e != nil {
			return nil, e
		}
		for i, l := range v {
			z[i] ^= byte(checked.Pad(l, i, x[i]).D0&1) ^ (x[i] & corr[i])
		}
		clear(corr)
		clear(v)
		clear(send[peer])
	}
	yz := append(append([]byte(nil), y...), z...)
	authenticated, e := t.authenticate(yz)
	clear(yz)
	if e != nil {
		return nil, e
	}
	triples := make([][3]binaryValue, n)
	for i := range triples {
		triples[i] = [3]binaryValue{a[i], authenticated[i], authenticated[n+i]}
	}
	clear(a)
	clear(authenticated)
	return triples, nil
}

// Table 2, s=40: 1,024 outputs and bucket sizes T=T'=5. Cut-and-choose
// uses c=ceil(3 log2(5*1024))=37 (Figure 23). No small unchecked fallback.
func (t *tiny) generate() error {
	const count, bucket, opened = 1024, 5, 37
	const raw = count*bucket*bucket + opened
	if uint64(raw)*uint64(512+256*len(t.m.s.plan.Owners)) > t.m.s.plan.MemoryBytes {
		return errors.New("binary preprocessing exceeds its working budget")
	}
	values, err := t.rawTriples(raw)
	if err != nil {
		return err
	}
	defer clear(values)
	perm, err := t.permute(raw)
	if err != nil {
		return err
	}
	reveal := make([]binaryValue, 0, 3*opened)
	for _, j := range perm[:opened] {
		reveal = append(reveal, values[j][:]...)
	}
	cleartext, err := t.open(reveal)
	clear(reveal)
	if err != nil {
		return err
	}
	for i := 0; i < len(cleartext); i += 3 {
		if cleartext[i]&cleartext[i+1] != cleartext[i+2] {
			return t.m.s.fail(errors.New("binary triple check failed"))
		}
	}
	clear(cleartext)
	order := perm[opened:]
	// Random permutation of the remaining entries is already uniform conditional
	// on the sampled opened set (Figure 23 phases I and II).
	heads := make([][3]binaryValue, count*bucket)
	diff := make([]binaryValue, 0, len(heads)*(bucket-1)*2)
	for i := range heads {
		heads[i] = values[order[i*bucket]]
		for j := 1; j < bucket; j++ {
			v := values[order[i*bucket+j]]
			diff = append(diff, binaryXOR(heads[i][0], v[0]), binaryXOR(heads[i][1], v[1]))
		}
	}
	de, err := t.open(diff)
	clear(diff)
	if err != nil {
		return err
	}
	checks := make([]binaryValue, 0, len(de)/2)
	pos := 0
	for i, h := range heads {
		for j := 1; j < bucket; j++ {
			v := values[order[i*bucket+j]]
			d, e := de[pos], de[pos+1]
			pos += 2
			z := binaryXOR(binaryXOR(h[2], v[2]), binaryXOR(binaryScale(v[1], d), binaryScale(v[0], e)))
			checks = append(checks, binaryXOR(z, t.public(d&e)))
		}
	}
	check, err := t.open(checks)
	clear(checks)
	clear(de)
	if err != nil {
		return err
	}
	for _, b := range check {
		if b != 0 {
			return t.m.s.fail(errors.New("binary triple sacrifice failed"))
		}
	}
	clear(check)
	perm, err = t.permute(len(heads))
	if err != nil {
		return err
	}
	combined := make([][3]binaryValue, count)
	diff = nil
	for i := range combined {
		combined[i] = heads[perm[i*bucket]]
		for j := 1; j < bucket; j++ {
			diff = append(diff, binaryXOR(combined[i][1], heads[perm[i*bucket+j]][1]))
		}
	}
	d, err := t.open(diff)
	clear(diff)
	if err != nil {
		return err
	}
	pos = 0
	for i := range combined {
		for j := 1; j < bucket; j++ {
			v := heads[perm[i*bucket+j]]
			combined[i][0] = binaryXOR(combined[i][0], v[0])
			combined[i][2] = binaryXOR(combined[i][2], binaryXOR(v[2], binaryScale(v[0], d[pos])))
			pos++
		}
	}
	clear(d)
	clear(heads)
	if err = t.check(); err != nil {
		clear(combined)
		return err
	}
	t.triples = combined
	return nil
}
func (t *tiny) and(a, b []binaryValue) ([]binaryValue, error) {
	if len(a) == 0 || len(a) != len(b) {
		return nil, errors.New("binary AND shape differs")
	}
	out := make([]binaryValue, len(a))
	firstOwner := t.m.s.owner == t.m.s.plan.Owners[0]
	for start := 0; start < len(a); {
		if len(t.triples) == 0 {
			if err := t.generate(); err != nil {
				return nil, err
			}
		}
		n := min(len(a)-start, len(t.triples))
		triples := t.triples[:n]
		diff := make([]binaryValue, 2*n)
		for i, v := range triples {
			diff[2*i] = binaryXOR(a[start+i], v[0])
			diff[2*i+1] = binaryXOR(b[start+i], v[1])
		}
		de, err := t.open(diff)
		clear(diff)
		if err != nil {
			return nil, err
		}
		for i, v := range triples {
			d, e := de[2*i], de[2*i+1]
			public := binaryScale(binaryValue{0, t.key}, d&e)
			if firstOwner {
				public.bit = d & e
			}
			out[start+i] = binaryXOR(v[2], binaryXOR(binaryScale(v[1], d), binaryXOR(binaryScale(v[0], e), public)))
		}
		clear(de)
		clear(triples)
		t.triples = t.triples[n:]
		start += n
	}
	return out, nil
}

// Keep binary values out of formatting/logging, as for arithmetic material.
func (binaryValue) String() string             { return "<local binary share>" }
func (binaryValue) GoString() string           { return "<local binary share>" }
func (binaryValue) Format(s fmt.State, _ rune) { fmt.Fprint(s, "<local binary share>") }

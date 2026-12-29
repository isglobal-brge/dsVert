package main

import (
	"errors"

	"github.com/bytemare/ecc"
)

// Keep the deployed domain and suite. The pinned ecc implementation uses
// fixed-width Fiat field arithmetic for SSWU and nistec for P-256 points.
// No identifier-dependent field arithmetic or coordinate conversion uses
// math/big. Work still depends on the message length, as in RFC 9380 §10.3.
func hashToP256PointBytes(msg []byte) (*ecc.Element, error) {
	return ecc.P256Sha256.HashToGroup(msg, []byte(psiDST))
}

// Keep the clear hash point in the library through masking and encoding.
func maskP256PointBytes(msg, scalar []byte) ([]byte, error) {
	if len(scalar) > 32 {
		return nil, errors.New("Invalid P-256 masking scalar")
	}
	var fixed [32]byte
	copy(fixed[32-len(scalar):], scalar)
	s := ecc.P256Sha256.NewScalar()
	if err := s.Decode(fixed[:]); err != nil || s.IsZero() {
		return nil, errors.New("Invalid P-256 masking scalar")
	}
	defer s.Zero()
	defer clear(fixed[:])
	p, err := hashToP256PointBytes(msg)
	if err != nil {
		return nil, err
	}
	return p.Multiply(s).Encode(), nil
}

//go:build dsvert_p5_test && dsvert_p5_softspoken

// Package softspoken is a tests-only libOTe adapter. It has no production build.
package softspoken

/*
#cgo CXXFLAGS: -std=c++20 -O3 -maes -msse4.1 -mpclmul -mavx2
#cgo LDFLAGS: -lstdc++
#include "bridge.h"
*/
import "C"

import (
	"crypto/rand"
	"errors"
	"unsafe"
)

var errProtocol = errors.New("SoftSpoken library operation failed")

type Endpoint struct{ ptr unsafe.Pointer }

func pointer(v []byte) *C.uint8_t {
	if len(v) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&v[0]))
}
func New(sender bool, bases, delta []byte) (*Endpoint, error) {
	n, flag := 128*32, C.int(0)
	if sender {
		n = 128 * 16
		flag = 1
	}
	if len(bases) != n || len(delta) != 16 {
		return nil, errProtocol
	}
	seed := make([]byte, 16)
	defer clear(seed)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	p := C.ds_soft_new(flag, pointer(bases), pointer(delta), pointer(seed))
	if p == nil {
		return nil, errProtocol
	}
	return &Endpoint{p}, nil
}
func (e *Endpoint) Close() error {
	if e.ptr != nil {
		C.ds_soft_delete(e.ptr)
		e.ptr = nil
	}
	return nil
}
func (e *Endpoint) Start(n int, choices []byte) error {
	if e.ptr == nil || n < 1 || len(choices) != (n+7)/8 {
		return errProtocol
	}
	if C.ds_soft_start(e.ptr, C.size_t(n), pointer(choices)) != 0 {
		return errProtocol
	}
	return nil
}
func (e *Endpoint) In(v []byte) error {
	if C.ds_soft_in(e.ptr, pointer(v), C.size_t(len(v))) != 0 {
		return errProtocol
	}
	return nil
}
func (e *Endpoint) Out() ([]byte, error) {
	var p *C.uint8_t
	var n C.size_t
	if C.ds_soft_out(e.ptr, &p, &n) != 0 {
		return nil, errProtocol
	}
	return C.GoBytes(unsafe.Pointer(p), C.int(n)), nil
}
func (e *Endpoint) Result() ([]byte, bool, error) {
	var p *C.uint8_t
	var n C.size_t
	r := C.ds_soft_result(e.ptr, &p, &n)
	if r < 0 {
		return nil, false, errProtocol
	}
	if r == 0 {
		return nil, false, nil
	}
	return C.GoBytes(unsafe.Pointer(p), C.int(n)), true, nil
}

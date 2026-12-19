package pir

/*
#cgo CXXFLAGS: -I${SRCDIR}/../../../build-e2e/_deps/dpf-src -std=c++14 -O3 -maes -msse2 -msse4.1 -mavx2 -mpclmul -fPIC -Wno-ignored-attributes
#cgo LDFLAGS: -lcrypto -lstdc++

#include "dpf_wrapper.h"
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"
)

func DPFKeySize(logn int) int {
	return int(C.dpf_key_size(C.int(logn)))
}

func DPFEvalSize(logn int) int {
	return int(C.dpf_eval_size(C.int(logn)))
}

func DPFGen(alpha uint64, logn int) (keyA, keyB []byte) {
	sz := DPFKeySize(logn)
	keyA = make([]byte, sz)
	keyB = make([]byte, sz)
	C.dpf_gen(C.ulong(alpha), C.int(logn),
		(*C.uchar)(unsafe.Pointer(&keyA[0])),
		(*C.uchar)(unsafe.Pointer(&keyB[0])))
	return
}

func DPFEvalFull8(key []byte, logn int) []byte {
	out := make([]byte, DPFEvalSize(logn))
	C.dpf_evalfull8(
		(*C.uchar)(unsafe.Pointer(&key[0])),
		C.int(len(key)),
		C.int(logn),
		(*C.uchar)(unsafe.Pointer(&out[0])))
	return out
}

package main

/*
#cgo LDFLAGS: -lssl -lcrypto
#include <openssl/evp.h>
#include <stdlib.h>

static void do_sha3_256(const unsigned char *in, size_t inlen, unsigned char out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha3_256(), NULL);
    if (inlen > 0) EVP_DigestUpdate(ctx, in, inlen);
    unsigned int outlen = 32;
    EVP_DigestFinal_ex(ctx, out, &outlen);
    EVP_MD_CTX_free(ctx);
}
*/
import "C"
import "unsafe"

func sha3_256(data []byte) [32]byte {
	var out [32]byte
	if len(data) == 0 {
		C.do_sha3_256(nil, 0, (*C.uchar)(unsafe.Pointer(&out[0])))
	} else {
		C.do_sha3_256((*C.uchar)(unsafe.Pointer(&data[0])), C.size_t(len(data)), (*C.uchar)(unsafe.Pointer(&out[0])))
	}
	return out
}

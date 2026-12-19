#ifndef DPF_WRAPPER_H
#define DPF_WRAPPER_H

#ifdef __cplusplus
extern "C" {
#endif

int dpf_key_size(int logn);

int dpf_eval_size(int logn);

void dpf_gen(unsigned long alpha, int logn,
             unsigned char *keyA, unsigned char *keyB);

void dpf_evalfull8(const unsigned char *key, int key_len, int logn,
                   unsigned char *eval_out);

#ifdef __cplusplus
}
#endif

#endif

#include "dpf_wrapper.h"

#include <cstring>
#include <utility>
#include <vector>

#include "dpf.h"

#include "AES.cpp"
#include "Defines.cpp"
#include "Log.cpp"
#include "PRNG.cpp"
#include "dpf.cpp"

extern "C" {

int dpf_key_size(int logn) {

    int stop = (logn >= 7) ? (logn - 7) : 0;
    return 16 + 1 + stop * 18 + 16;
}

int dpf_eval_size(int logn) {
    if (logn < 3) return 1;
    return 1 << (logn - 3);
}

void dpf_gen(unsigned long alpha, int logn,
             unsigned char *keyA, unsigned char *keyB) {
    auto pair = DPF::Gen((size_t)alpha, (size_t)logn);
    std::memcpy(keyA, pair.first.data(),  pair.first.size());
    std::memcpy(keyB, pair.second.data(), pair.second.size());
}

void dpf_evalfull8(const unsigned char *key, int key_len, int logn,
                   unsigned char *eval_out) {
    std::vector<uint8_t> k(key, key + key_len);
    auto eval = DPF::EvalFull8(k, (size_t)logn);
    std::memcpy(eval_out, eval.data(), eval.size());
}

}

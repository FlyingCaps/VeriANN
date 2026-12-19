#ifndef EMP_CIRCUIT_CRYPTO_LOWMC128_H__
#define EMP_CIRCUIT_CRYPTO_LOWMC128_H__

#include "emp-tool/ir/context/concept.h"
#include "emp-tool/circuits/bitvec.h"
#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

namespace emp {
namespace circuit {
namespace crypto {

namespace lowmc_detail {

constexpr int N = 128;
constexpr int R = 20;
constexpr int M = 10;

struct Row { uint64_t lo, hi; };
static inline int rowbit(const Row& r, int i) {
    return (i < 64) ? int((r.lo >> i) & 1) : int((r.hi >> (i - 64)) & 1);
}

struct Mat { std::vector<std::vector<uint16_t>> taps; };

struct Params {
    std::vector<Mat> L;
    std::vector<Mat> K;
    std::vector<Row> RC;
};

struct SM64 {
    uint64_t s;
    uint64_t next() {
        uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
};

static inline Mat gen_invertible(SM64& rng) {
    std::array<Row, N> M;
    for (;;) {
        for (int i = 0; i < N; ++i) M[i] = Row{rng.next(), rng.next()};

        std::array<Row, N> C = M;
        int rank = 0;
        for (int col = 0; col < N && rank < N; ++col) {
            int piv = -1;
            for (int r = rank; r < N; ++r) if (rowbit(C[r], col)) { piv = r; break; }
            if (piv < 0) continue;
            std::swap(C[rank], C[piv]);
            for (int r = 0; r < N; ++r)
                if (r != rank && rowbit(C[r], col)) { C[r].lo ^= C[rank].lo; C[r].hi ^= C[rank].hi; }
            ++rank;
        }
        if (rank == N) break;
    }
    Mat mat; mat.taps.resize(N);
    for (int i = 0; i < N; ++i)
        for (int j = 0; j < N; ++j)
            if (rowbit(M[i], j)) mat.taps[i].push_back((uint16_t)j);
    return mat;
}

static inline Params gen_params() {
    SM64 rng{0xA5A5A5A5DEADBEEFULL};
    Params P;
    P.K.push_back(gen_invertible(rng));
    for (int r = 0; r < R; ++r) {
        P.L.push_back(gen_invertible(rng));
        P.RC.push_back(Row{rng.next(), rng.next()});
        P.K.push_back(gen_invertible(rng));
    }
    return P;
}

static inline const Params& params() { static const Params P = gen_params(); return P; }

}

#ifndef LOWMC128_4R
#define LOWMC128_4R 0
#endif
#if LOWMC128_4R
namespace lowmc_detail {
constexpr int T4R128 = 5;
template <BooleanContext Ctx>
inline void matmul4r(Ctx& ctx, const Mat& m, const typename Ctx::Wire* x,
                     typename Ctx::Wire* y) {
    using W = typename Ctx::Wire;
    const int ROWS = (int)m.taps.size();
    const int TW = T4R128, G = (N + TW - 1) / TW, STRIDE = 1 << TW;
    const W zero = ctx.public_bit(false);
    static thread_local std::vector<W> tab;
    if ((int)tab.size() < G * STRIDE) tab.resize((size_t)G * STRIDE, zero);
    for (int g = 0; g < G; ++g) {
        const int lo = g * TW, hi = std::min(N, lo + TW), w = hi - lo;
        for (int msk = 1; msk < (1 << w); ++msk) {
            const int lb = msk & -msk, rest = msk ^ lb;
            const int bit = __builtin_ctz((unsigned)lb);
            tab[(size_t)g * STRIDE + msk] =
                rest ? ctx.xor_gate(tab[(size_t)g * STRIDE + rest], x[lo + bit])
                     : x[lo + bit];
        }
    }
    std::vector<int> mask((size_t)G);
    for (int i = 0; i < ROWS; ++i) {
        std::fill(mask.begin(), mask.end(), 0);
        for (uint16_t j : m.taps[i]) mask[(size_t)(j / TW)] |= 1 << (j % TW);
        W acc; bool have = false;
        for (int g = 0; g < G; ++g) {
            if (!mask[(size_t)g]) continue;
            const W v = tab[(size_t)g * STRIDE + mask[(size_t)g]];
            acc = have ? ctx.xor_gate(acc, v) : v;
            have = true;
        }
        y[i] = have ? acc : zero;
    }
}
}
#endif

template <BooleanContext Ctx>
using LowMCRoundKeys = std::vector<std::array<typename Ctx::Wire, lowmc_detail::N>>;

template <BooleanContext Ctx>
inline LowMCRoundKeys<Ctx> lowmc128_expand_wires(Ctx& ctx, const typename Ctx::Wire key[128]) {
    using namespace lowmc_detail;
    LowMCRoundKeys<Ctx> rk(R + 1);
    for (int r = 0; r <= R; ++r) {
#if LOWMC128_4R
        matmul4r<Ctx>(ctx, params().K[r], key, rk[r].data());
#else
        const auto& taps = params().K[r].taps;
        for (int i = 0; i < N; ++i) {
            typename Ctx::Wire acc = key[taps[i][0]];
            for (size_t t = 1; t < taps[i].size(); ++t) acc = ctx.xor_gate(acc, key[taps[i][t]]);
            rk[r][i] = acc;
        }
#endif
    }
    return rk;
}

template <BooleanContext Ctx>
inline void lowmc128_encrypt_core(Ctx& ctx, const typename Ctx::Wire pt[128],
                                  const LowMCRoundKeys<Ctx>& rk, typename Ctx::Wire out[128]) {
    using namespace lowmc_detail;
    using W = typename Ctx::Wire;
    W st[N];
    for (int i = 0; i < N; ++i) st[i] = ctx.xor_gate(pt[i], rk[0][i]);
    for (int r = 0; r < R; ++r) {

        for (int sb = 0; sb < M; ++sb) {
            int o = 3 * sb;
            W a = st[o], b = st[o + 1], c = st[o + 2];
            W bc = ctx.and_gate(b, c), ac = ctx.and_gate(a, c), ab = ctx.and_gate(a, b);
            st[o]     = ctx.xor_gate(a, bc);
            st[o + 1] = ctx.xor_gate(ctx.xor_gate(a, b), ac);
            st[o + 2] = ctx.xor_gate(ctx.xor_gate(ctx.xor_gate(a, b), c), ab);
        }

        W ns[N];
#if LOWMC128_4R
        matmul4r<Ctx>(ctx, params().L[r], st, ns);
#else
        const auto& taps = params().L[r].taps;
        for (int i = 0; i < N; ++i) {
            W acc = st[taps[i][0]];
            for (size_t t = 1; t < taps[i].size(); ++t) acc = ctx.xor_gate(acc, st[taps[i][t]]);
            ns[i] = acc;
        }
#endif

        const Row& rc = params().RC[r];
        for (int i = 0; i < N; ++i) if (rowbit(rc, i)) ns[i] = ctx.not_gate(ns[i]);

        for (int i = 0; i < N; ++i) st[i] = ctx.xor_gate(ns[i], rk[r + 1][i]);
    }
    for (int i = 0; i < N; ++i) out[i] = st[i];
}

template <BooleanContext Ctx>
inline LowMCRoundKeys<Ctx> lowmc128_expand(Ctx& ctx, const BitVec_T<Ctx, 128>& key) {
    typename Ctx::Wire k[128];
    for (int i = 0; i < 128; ++i) k[i] = key.w[i];
    return lowmc128_expand_wires<Ctx>(ctx, k);
}

template <BooleanContext Ctx>
inline BitVec_T<Ctx, 128> lowmc128_encrypt_block(Ctx& ctx, const BitVec_T<Ctx, 128>& pt,
                                                 const LowMCRoundKeys<Ctx>& rk) {
    typename Ctx::Wire p[128], o[128];
    for (int i = 0; i < 128; ++i) p[i] = pt.w[i];
    lowmc128_encrypt_core<Ctx>(ctx, p, rk, o);
    return BitVec_T<Ctx, 128>::from_wires(ctx, o);
}

template <BooleanContext Ctx>
inline BitVec_T<Ctx, 128> lowmc128_encrypt(Ctx& ctx, const BitVec_T<Ctx, 128>& pt,
                                           const BitVec_T<Ctx, 128>& key) {
    return lowmc128_encrypt_block<Ctx>(ctx, pt, lowmc128_expand<Ctx>(ctx, key));
}

template <BooleanContext Ctx, int NBITS>
inline BitVec_T<Ctx, NBITS> lowmc128_ctr(Ctx& ctx, const BitVec_T<Ctx, 128>& key,
                                         const BitVec_T<Ctx, 128>& iv,
                                         const BitVec_T<Ctx, NBITS>& data, uint64_t start) {
    using W = typename Ctx::Wire;
    auto rk = lowmc128_expand<Ctx>(ctx, key);
    const int nblk = (NBITS + 127) / 128;
    std::vector<W> ks(nblk * 128);
    for (int t = 0; t < nblk; ++t) {
        W ctr[128];
        for (int i = 0; i < 128; ++i) ctr[i] = iv.w[i];
        uint64_t cval = start + (uint64_t)t;
        for (int b = 0; b < 64; ++b) if ((cval >> b) & 1) ctr[b] = ctx.not_gate(ctr[b]);
        W blk[128];
        lowmc128_encrypt_core<Ctx>(ctx, ctr, rk, blk);
        for (int i = 0; i < 128; ++i) ks[t * 128 + i] = blk[i];
    }
    BitVec_T<Ctx, NBITS> out(ctx);
    for (int i = 0; i < NBITS; ++i) out.w[i] = ctx.xor_gate(data.w[i], ks[i]);
    return out;
}

namespace lowmc_detail {

static inline void bytes_to_bits128(const uint8_t in[16], uint8_t b[128]) {
    for (int i = 0; i < 128; ++i) b[i] = (in[i >> 3] >> (i & 7)) & 1;
}
static inline void bits128_to_bytes(const uint8_t b[128], uint8_t out[16]) {
    std::memset(out, 0, 16);
    for (int i = 0; i < 128; ++i) out[i >> 3] |= (uint8_t)(b[i] << (i & 7));
}

static inline void block_bits(const uint8_t keyb[128], const uint8_t ptb[128], uint8_t outb[128]) {
    const Params& P = params();

    static const int NR = R + 1;
    std::vector<std::array<uint8_t, N>> rk(NR);
    for (int r = 0; r < NR; ++r) {
        const auto& taps = P.K[r].taps;
        for (int i = 0; i < N; ++i) { uint8_t acc = 0; for (uint16_t j : taps[i]) acc ^= keyb[j]; rk[r][i] = acc; }
    }
    uint8_t st[N];
    for (int i = 0; i < N; ++i) st[i] = ptb[i] ^ rk[0][i];
    for (int r = 0; r < R; ++r) {
        for (int sb = 0; sb < M; ++sb) {
            int o = 3 * sb;
            uint8_t a = st[o], b = st[o + 1], c = st[o + 2];
            st[o]     = a ^ (b & c);
            st[o + 1] = a ^ b ^ (a & c);
            st[o + 2] = a ^ b ^ c ^ (a & b);
        }
        uint8_t ns[N];
        const auto& taps = P.L[r].taps;
        for (int i = 0; i < N; ++i) { uint8_t acc = 0; for (uint16_t j : taps[i]) acc ^= st[j]; ns[i] = acc; }
        const Row& rc = P.RC[r];
        for (int i = 0; i < N; ++i) ns[i] ^= (uint8_t)rowbit(rc, i);
        for (int i = 0; i < N; ++i) st[i] = ns[i] ^ rk[r + 1][i];
    }
    for (int i = 0; i < N; ++i) outb[i] = st[i];
}

}

static inline void lowmc128_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t kb[128], pb[128], ob[128];
    lowmc_detail::bytes_to_bits128(key, kb);
    lowmc_detail::bytes_to_bits128(in, pb);
    lowmc_detail::block_bits(kb, pb, ob);
    lowmc_detail::bits128_to_bytes(ob, out);
}

static inline void lowmc128_ctr_oracle(const uint8_t key[16], const uint8_t iv[16],
                                       const uint8_t* data, int nbytes, uint8_t* out,
                                       uint64_t start = 0) {
    uint8_t kb[128];
    lowmc_detail::bytes_to_bits128(key, kb);
    for (int t = 0; t * 16 < nbytes; ++t) {
        uint8_t ctrb[128];
        lowmc_detail::bytes_to_bits128(iv, ctrb);
        uint64_t cval = start + (uint64_t)t;
        for (int b = 0; b < 64; ++b) if ((cval >> b) & 1) ctrb[b] ^= 1;
        uint8_t ksb[128], ks[16];
        lowmc_detail::block_bits(kb, ctrb, ksb);
        lowmc_detail::bits128_to_bytes(ksb, ks);
        for (int j = 0; j < 16 && t * 16 + j < nbytes; ++j) out[t * 16 + j] = data[t * 16 + j] ^ ks[j];
    }
}

}
}
}

#endif

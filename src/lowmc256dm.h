#ifndef VERIANN_LOWMC256_DM_H__
#define VERIANN_LOWMC256_DM_H__

#include "emp-tool/emp-tool.h"
#include <array>
#include <cstdint>
#include <cstring>
#include <vector>
#include <algorithm>

namespace veriann {
namespace lowmc256 {

constexpr int N = 256;
constexpr int R = 38;
constexpr int M = 10;

using Row = std::array<uint64_t, 4>;
static inline int rowbit(const Row& r, int i) { return int((r[i >> 6] >> (i & 63)) & 1); }
static inline void rowxor(Row& a, const Row& b) { for (int i = 0; i < 4; ++i) a[i] ^= b[i]; }

struct Mat { std::vector<std::vector<uint16_t>> taps; };
struct Params {
    std::vector<Mat> L, K; std::vector<Row> RC;

    Mat              K0red;
    std::vector<Mat> NK;

    Mat              Z0;
    Mat              K0z;
    std::vector<Mat> Mtop;
    std::vector<Mat> Mbot;
    std::vector<Row> RCz;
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

static inline bool tail_invertible(const std::array<Row, N>& Mx) {
    constexpr int NL = 3 * M, W = N - NL;
    std::vector<std::array<uint64_t, 4>> C((size_t)W);
    for (int i = 0; i < W; ++i) {
        std::array<uint64_t, 4> r{};
        for (int j = 0; j < W; ++j)
            if ((Mx[(size_t)NL + i][(NL + j) >> 6] >> ((NL + j) & 63)) & 1)
                r[j >> 6] |= 1ULL << (j & 63);
        C[(size_t)i] = r;
    }
    int rank = 0;
    for (int col = 0; col < W && rank < W; ++col) {
        int piv = -1;
        for (int r = rank; r < W; ++r) if ((C[(size_t)r][col >> 6] >> (col & 63)) & 1) { piv = r; break; }
        if (piv < 0) continue;
        std::swap(C[(size_t)rank], C[(size_t)piv]);
        for (int r = 0; r < W; ++r)
            if (r != rank && ((C[(size_t)r][col >> 6] >> (col & 63)) & 1))
                for (int w = 0; w < 4; ++w) C[(size_t)r][w] ^= C[(size_t)rank][w];
        ++rank;
    }
    return rank == W;
}

static inline Mat gen_invertible(SM64& rng, bool need_tail = false) {
    std::array<Row, N> Mx;
    for (;;) {
        for (int i = 0; i < N; ++i) Mx[i] = Row{rng.next(), rng.next(), rng.next(), rng.next()};
        std::array<Row, N> C = Mx;
        int rank = 0;
        for (int col = 0; col < N && rank < N; ++col) {
            int piv = -1;
            for (int r = rank; r < N; ++r) if (rowbit(C[r], col)) { piv = r; break; }
            if (piv < 0) continue;
            std::swap(C[rank], C[piv]);
            for (int r = 0; r < N; ++r)
                if (r != rank && rowbit(C[r], col)) rowxor(C[r], C[rank]);
            ++rank;
        }
        if (rank == N && (!need_tail || tail_invertible(Mx))) break;
    }
    Mat mat; mat.taps.resize(N);
    for (int i = 0; i < N; ++i)
        for (int j = 0; j < N; ++j)
            if (rowbit(Mx[i], j)) mat.taps[i].push_back((uint16_t)j);
    return mat;
}

using Dense = std::array<Row, N>;

static inline Dense dense_of(const Mat& m, int rows = N) {
    Dense d{};
    for (int i = 0; i < rows; ++i)
        for (uint16_t j : m.taps[(size_t)i]) d[(size_t)i][j >> 6] |= 1ULL << (j & 63);
    return d;
}
static inline Mat mat_of(const Dense& d, int rows = N) {
    Mat m; m.taps.resize((size_t)rows);
    for (int i = 0; i < rows; ++i)
        for (int j = 0; j < N; ++j)
            if (rowbit(d[(size_t)i], j)) m.taps[(size_t)i].push_back((uint16_t)j);
    return m;
}
static inline Dense mat_mul(const Dense& A, const Dense& B) {
    Dense C{};
    for (int i = 0; i < N; ++i)
        for (int k = 0; k < N; ++k)
            if (rowbit(A[(size_t)i], k)) rowxor(C[(size_t)i], B[(size_t)k]);
    return C;
}
static inline Dense mat_add(const Dense& A, const Dense& B) {
    Dense C = A;
    for (int i = 0; i < N; ++i) rowxor(C[(size_t)i], B[(size_t)i]);
    return C;
}
static inline Dense mat_inv(const Dense& A) {
    Dense M = A, I{};
    for (int i = 0; i < N; ++i) I[(size_t)i][i >> 6] |= 1ULL << (i & 63);
    for (int col = 0; col < N; ++col) {
        int piv = -1;
        for (int r = col; r < N; ++r) if (rowbit(M[(size_t)r], col)) { piv = r; break; }
        if (piv < 0) { std::fprintf(stderr, "lowmc256: singular matrix\n"); std::abort(); }
        std::swap(M[(size_t)col], M[(size_t)piv]); std::swap(I[(size_t)col], I[(size_t)piv]);
        for (int r = 0; r < N; ++r)
            if (r != col && rowbit(M[(size_t)r], col)) {
                rowxor(M[(size_t)r], M[(size_t)col]); rowxor(I[(size_t)r], I[(size_t)col]);
            }
    }
    return I;
}

static inline Params gen_params() {
    SM64 rng{0x5EEDF00DC0FFEE01ULL};
    Params P;
    P.K.push_back(gen_invertible(rng));
    for (int r = 0; r < R; ++r) {
        P.L.push_back(gen_invertible(rng,  true));
        P.RC.push_back(Row{rng.next(), rng.next(), rng.next(), rng.next()});
        P.K.push_back(gen_invertible(rng));
    }

    constexpr int NL = 3 * M;
    std::vector<Dense> Lv(R), Linv(R);
    for (int r = 0; r < R; ++r) { Lv[(size_t)r] = dense_of(P.L[(size_t)r]); Linv[(size_t)r] = mat_inv(Lv[(size_t)r]); }

    Dense pend{};
    std::vector<Dense> a_of(R);
    for (int r = R - 1; r >= 0; --r) {
        Dense V = mat_add(dense_of(P.K[(size_t)r + 1]), pend);
        Dense W = mat_mul(Linv[(size_t)r], V);
        Dense a{}, b{};
        for (int i = 0; i < NL; ++i) a[(size_t)i] = W[(size_t)i];
        for (int i = NL; i < N; ++i) b[(size_t)i] = W[(size_t)i];
        a_of[(size_t)r] = a;
        pend = b;
    }
    P.K0red = mat_of(mat_add(dense_of(P.K[0]), pend));
    P.NK.resize(R);
    for (int r = 0; r < R; ++r) P.NK[(size_t)r] = mat_of(a_of[(size_t)r], NL);

    auto emb_tail = [](const Dense& src) {
        Dense T{};
        for (int i = 0; i < NL; ++i) T[(size_t)i][i >> 6] |= 1ULL << (i & 63);
        for (int i = NL; i < N; ++i)
            for (int j = NL; j < N; ++j)
                if (rowbit(src[(size_t)i], j)) T[(size_t)i][j >> 6] |= 1ULL << (j & 63);
        return T;
    };
    std::vector<Dense> U((size_t)R + 1);
    U[(size_t)R] = Dense{};
    for (int i = 0; i < N; ++i) U[(size_t)R][(size_t)i][i >> 6] |= 1ULL << (i & 63);
    for (int r = R - 1; r >= 0; --r)
        U[(size_t)r] = mat_mul(U[(size_t)r + 1], emb_tail(Lv[(size_t)r]));

    P.Mtop.resize(R); P.Mbot.resize(R); P.RCz.resize(R);
    for (int r = 0; r < R; ++r) {
        Dense Mi = mat_mul(mat_mul(U[(size_t)r + 1], Lv[(size_t)r]), mat_inv(U[(size_t)r]));
        Dense top{}, bot{};
        for (int i = 0; i < NL; ++i) top[(size_t)i] = Mi[(size_t)i];
        for (int i = NL; i < N; ++i)
            for (int j = 0; j < NL; ++j)
                if (rowbit(Mi[(size_t)i], j)) bot[(size_t)(i - NL)][j >> 6] |= 1ULL << (j & 63);
        P.Mtop[(size_t)r] = mat_of(top, NL);
        P.Mbot[(size_t)r] = mat_of(bot, N - NL);

        Row rz{};
        for (int i = 0; i < N; ++i) {
            int acc = 0;
            for (int j = 0; j < N; ++j) if (rowbit(U[(size_t)r + 1][(size_t)i], j)) acc ^= rowbit(P.RC[(size_t)r], j);
            if (acc) rz[i >> 6] |= 1ULL << (i & 63);
        }
        P.RCz[(size_t)r] = rz;
    }
    P.Z0  = mat_of(U[0]);
    P.K0z = mat_of(mat_mul(U[0], dense_of(P.K0red)));
    return P;
}
static inline const Params& params() { static const Params P = gen_params(); return P; }

static inline int t4r_for(int rows) {
    for (int T = 2; T <= 8; ++T)
        if ((1 << T) * (T - 1) >= rows) return T;
    return 8;
}

#ifndef LOWMC_T4R_PERSHAPE
#define LOWMC_T4R_PERSHAPE 1
#endif
constexpr int T4R = 6;

#ifndef LOWMC_STAGE
#define LOWMC_STAGE 3
#endif

template <emp::BooleanContext Ctx>
inline void matmul_plain(Ctx& ctx, const Mat& m, const typename Ctx::Wire* x,
                         typename Ctx::Wire* y) {
    using W = typename Ctx::Wire;
    const int ROWS = (int)m.taps.size();
    const W zero = ctx.public_bit(false);
    for (int i = 0; i < ROWS; ++i) {
        W acc; bool have = false;
        for (uint16_t j : m.taps[i]) { acc = have ? ctx.xor_gate(acc, x[j]) : x[j]; have = true; }
        y[i] = have ? acc : zero;
    }
}

template <emp::BooleanContext Ctx>
inline void matmul(Ctx& ctx, const Mat& m, const typename Ctx::Wire* x,
                   typename Ctx::Wire* y) {
    using W = typename Ctx::Wire;
    const int ROWS = (int)m.taps.size();
#if LOWMC_T4R_PERSHAPE
    const int TW = t4r_for(ROWS);
#else
    const int TW = T4R;
#endif
    const int G = (N + TW - 1) / TW;
    const W zero = ctx.public_bit(false);

#if LOWMC_FLATTAB
    const int STRIDE = 1 << TW;
    static thread_local std::vector<W> tab;
    if ((int)tab.size() < G * STRIDE) tab.resize((size_t)G * STRIDE, zero);
    static thread_local std::vector<int> mask;
    if ((int)mask.size() < G) mask.resize((size_t)G, 0);
    auto TAB = [&](int g, int k) -> W& { return tab[(size_t)g * STRIDE + k]; };
#else
    std::vector<std::vector<W>> tabv((size_t)G);
    std::vector<int> mask((size_t)G);
    auto TAB = [&](int g, int k) -> W& { return tabv[(size_t)g][(size_t)k]; };
#endif
    for (int g = 0; g < G; ++g) {
        const int lo = g * TW, hi = std::min(N, lo + TW), w = hi - lo;
#if !LOWMC_FLATTAB
        tabv[(size_t)g].assign((size_t)1 << w, zero);
#endif
        for (int msk = 1; msk < (1 << w); ++msk) {
            const int lb = msk & -msk;
            const int rest = msk ^ lb;
            const int bit = __builtin_ctz((unsigned)lb);
            TAB(g, msk) = rest ? ctx.xor_gate(TAB(g, rest), x[lo + bit])
                               : x[lo + bit];
        }
    }

    for (int i = 0; i < ROWS; ++i) {
        std::fill_n(mask.begin(), G, 0);
        for (uint16_t j : m.taps[i]) mask[(size_t)(j / TW)] |= 1 << (j % TW);
        W acc; bool have = false;
        for (int g = 0; g < G; ++g) {
            if (!mask[(size_t)g]) continue;
            const W v = TAB(g, mask[(size_t)g]);
            acc = have ? ctx.xor_gate(acc, v) : v;
            have = true;
        }
        y[i] = have ? acc : zero;
    }
}

#if LOWMC_STAGE == 0
#define LM_MM matmul_plain
#else
#define LM_MM matmul
#endif

#ifndef LOWMC_FLATTAB
#define LOWMC_FLATTAB 1
#endif

#ifndef LOWMC_NO4R
#define LOWMC_NO4R 0
#endif
#if LOWMC_NO4R
#define LM_MM2 matmul_plain
#else
#define LM_MM2 matmul
#endif

#if LOWMC_STAGE <= 1

template <emp::BooleanContext Ctx>
inline void encrypt_wires(Ctx& ctx, const typename Ctx::Wire key[N],
                          const typename Ctx::Wire pt[N], typename Ctx::Wire out[N]) {
    using W = typename Ctx::Wire;
    W rk[N]; LM_MM<Ctx>(ctx, params().K[0], key, rk);
    W st[N]; for (int i = 0; i < N; ++i) st[i] = ctx.xor_gate(pt[i], rk[i]);
    for (int r = 0; r < R; ++r) {
        for (int sb = 0; sb < M; ++sb) {
            int o = 3 * sb;
            W a = st[o], b = st[o + 1], c = st[o + 2];
            W bc = ctx.and_gate(b, c), ac = ctx.and_gate(a, c), ab = ctx.and_gate(a, b);
            st[o]     = ctx.xor_gate(a, bc);
            st[o + 1] = ctx.xor_gate(ctx.xor_gate(a, b), ac);
            st[o + 2] = ctx.xor_gate(ctx.xor_gate(ctx.xor_gate(a, b), c), ab);
        }
        W ns[N]; LM_MM<Ctx>(ctx, params().L[(size_t)r], st, ns);
        const Row& rc = params().RC[(size_t)r];
        for (int i = 0; i < N; ++i) if (rowbit(rc, i)) ns[i] = ctx.not_gate(ns[i]);
        LM_MM<Ctx>(ctx, params().K[(size_t)r + 1], key, rk);
        for (int i = 0; i < N; ++i) st[i] = ctx.xor_gate(ns[i], rk[i]);
    }
    for (int i = 0; i < N; ++i) out[i] = st[i];
}

#elif LOWMC_STAGE == 2

template <emp::BooleanContext Ctx>
inline void encrypt_wires(Ctx& ctx, const typename Ctx::Wire key[N],
                          const typename Ctx::Wire pt[N], typename Ctx::Wire out[N]) {
    using W = typename Ctx::Wire;
    constexpr int NL = 3 * M;
    W k0[N]; LM_MM2<Ctx>(ctx, params().K0red, key, k0);
    W st[N]; for (int i = 0; i < N; ++i) st[i] = ctx.xor_gate(pt[i], k0[i]);
    for (int r = 0; r < R; ++r) {
        for (int sb = 0; sb < M; ++sb) {
            int o = 3 * sb;
            W a = st[o], b = st[o + 1], c = st[o + 2];
            W bc = ctx.and_gate(b, c), ac = ctx.and_gate(a, c), ab = ctx.and_gate(a, b);
            st[o]     = ctx.xor_gate(a, bc);
            st[o + 1] = ctx.xor_gate(ctx.xor_gate(a, b), ac);
            st[o + 2] = ctx.xor_gate(ctx.xor_gate(ctx.xor_gate(a, b), c), ab);
        }
        W nk[NL]; LM_MM2<Ctx>(ctx, params().NK[(size_t)r], key, nk);
        for (int i = 0; i < NL; ++i) st[i] = ctx.xor_gate(st[i], nk[i]);
        W ns[N]; LM_MM2<Ctx>(ctx, params().L[(size_t)r], st, ns);
        const Row& rc = params().RC[(size_t)r];
        for (int i = 0; i < N; ++i) if (rowbit(rc, i)) ns[i] = ctx.not_gate(ns[i]);
        for (int i = 0; i < N; ++i) st[i] = ns[i];
    }
    for (int i = 0; i < N; ++i) out[i] = st[i];
}

#else
template <emp::BooleanContext Ctx>
inline void encrypt_wires(Ctx& ctx, const typename Ctx::Wire key[N],
                          const typename Ctx::Wire pt[N], typename Ctx::Wire out[N]) {
    using W = typename Ctx::Wire;

    constexpr int NL = 3 * M;

    W k0[N];
    LM_MM2<Ctx>(ctx, params().K0z, key, k0);
    W z0[N];
    LM_MM2<Ctx>(ctx, params().Z0, pt, z0);
    W st[N];
    for (int i = 0; i < N; ++i) st[i] = ctx.xor_gate(z0[i], k0[i]);
    for (int r = 0; r < R; ++r) {
        for (int sb = 0; sb < M; ++sb) {
            int o = 3 * sb;
            W a = st[o], b = st[o + 1], c = st[o + 2];
            W bc = ctx.and_gate(b, c), ac = ctx.and_gate(a, c), ab = ctx.and_gate(a, b);
            st[o]     = ctx.xor_gate(a, bc);
            st[o + 1] = ctx.xor_gate(ctx.xor_gate(a, b), ac);
            st[o + 2] = ctx.xor_gate(ctx.xor_gate(ctx.xor_gate(a, b), c), ab);
        }
        W nk[NL];
        LM_MM2<Ctx>(ctx, params().NK[(size_t)r], key, nk);
        for (int i = 0; i < NL; ++i) st[i] = ctx.xor_gate(st[i], nk[i]);

        W top[NL], bot[N - NL];
        LM_MM2<Ctx>(ctx, params().Mtop[(size_t)r], st, top);
        LM_MM2<Ctx>(ctx, params().Mbot[(size_t)r], st, bot);
        W ns[N];
        for (int i = 0; i < NL; ++i)     ns[i] = top[i];
        for (int i = NL; i < N; ++i)     ns[i] = ctx.xor_gate(bot[i - NL], st[i]);
        const Row& rc = params().RCz[(size_t)r];
        for (int i = 0; i < N; ++i) if (rowbit(rc, i)) ns[i] = ctx.not_gate(ns[i]);
        for (int i = 0; i < N; ++i) st[i] = ns[i];
    }
    for (int i = 0; i < N; ++i) out[i] = st[i];
}
#endif

template <emp::BooleanContext Ctx>
inline emp::BitVec_T<Ctx, 256> dm512(Ctx& ctx, const emp::BitVec_T<Ctx, 512>& in) {
    using W = typename Ctx::Wire;
    W key[N], blk[N], enc[N];
    for (int i = 0; i < N; ++i) { key[i] = in.w[i]; blk[i] = in.w[N + i]; }
    encrypt_wires<Ctx>(ctx, key, blk, enc);
    emp::BitVec_T<Ctx, 256> out(ctx);
    for (int i = 0; i < N; ++i) out.w[i] = ctx.xor_gate(enc[i], blk[i]);
    return out;
}

static inline void apply(const Mat& m, const uint8_t* x, uint8_t* y) {
    for (size_t i = 0; i < m.taps.size(); ++i) {
        uint8_t acc = 0;
        for (uint16_t t : m.taps[i]) acc ^= x[t];
        y[i] = acc;
    }
}
static inline void sbox_bits(uint8_t* st) {
    for (int sb = 0; sb < M; ++sb) {
        int o = 3 * sb;
        uint8_t a = st[o], b = st[o + 1], c = st[o + 2];
        st[o]     = a ^ (b & c);
        st[o + 1] = a ^ b ^ (a & c);
        st[o + 2] = a ^ b ^ c ^ (a & b);
    }
}

static inline void encrypt_bits_naive(const uint8_t key[N], const uint8_t pt[N], uint8_t out[N]) {
    uint8_t rk[N], st[N];
    apply(params().K[0], key, rk);
    for (int i = 0; i < N; ++i) st[i] = pt[i] ^ rk[i];
    for (int r = 0; r < R; ++r) {
        sbox_bits(st);
        uint8_t ns[N]; apply(params().L[(size_t)r], st, ns);
        const Row& rc = params().RC[(size_t)r];
        for (int i = 0; i < N; ++i) ns[i] ^= (uint8_t)rowbit(rc, i);
        apply(params().K[(size_t)r + 1], key, rk);
        for (int i = 0; i < N; ++i) st[i] = ns[i] ^ rk[i];
    }
    std::memcpy(out, st, N);
}

static inline void encrypt_bits(const uint8_t key[N], const uint8_t pt[N], uint8_t out[N]) {
    constexpr int NL = 3 * M;
    uint8_t st[N], k0[N], z0[N];
    apply(params().K0z, key, k0);
    apply(params().Z0,  pt,  z0);
    for (int i = 0; i < N; ++i) st[i] = z0[i] ^ k0[i];
    for (int r = 0; r < R; ++r) {
        sbox_bits(st);
        uint8_t nk[NL]; apply(params().NK[(size_t)r], key, nk);
        for (int i = 0; i < NL; ++i) st[i] ^= nk[i];
        uint8_t top[NL], bot[N - NL];
        apply(params().Mtop[(size_t)r], st, top);
        apply(params().Mbot[(size_t)r], st, bot);
        uint8_t ns[N];
        for (int i = 0; i < NL; ++i) ns[i] = top[i];
        for (int i = NL; i < N; ++i) ns[i] = bot[i - NL] ^ st[i];
        const Row& rc = params().RCz[(size_t)r];
        for (int i = 0; i < N; ++i) ns[i] ^= (uint8_t)rowbit(rc, i);
        for (int i = 0; i < N; ++i) st[i] = ns[i];
    }
    std::memcpy(out, st, N);
}

static inline bool selftest(int trials = 32) {
    SM64 rng{0x1234ABCDULL};
    for (int t = 0; t < trials; ++t) {
        uint8_t k[N], p[N], a[N], b[N];
        for (int i = 0; i < N; ++i) { k[i] = (uint8_t)(rng.next() & 1); p[i] = (uint8_t)(rng.next() & 1); }
        encrypt_bits_naive(k, p, a);
        encrypt_bits(k, p, b);
        if (std::memcmp(a, b, N) != 0) return false;
    }
    return true;
}

static inline void dm512_oracle(const uint8_t in64[64], uint8_t out32[32]) {
    uint8_t key[N], blk[N], enc[N];
    for (int i = 0; i < N; ++i) {
        key[i] = (in64[i >> 3] >> (i & 7)) & 1;
        int j = N + i;
        blk[i] = (in64[j >> 3] >> (j & 7)) & 1;
    }
    encrypt_bits(key, blk, enc);
    std::memset(out32, 0, 32);
    for (int i = 0; i < N; ++i)
        if (enc[i] ^ blk[i]) out32[i >> 3] |= (uint8_t)(1u << (i & 7));
}

constexpr uint64_t IV_LEAF[4] = {
    0x6c65616630303031ULL, 0x56657269414e4e00ULL,
    0x4d44444d4c6f774dULL, 0x4332353620763100ULL};

static inline bool md_pad_bit(int p, int nbits, int padded) {
    if (p < nbits)             return false;
    if (p == nbits)            return true;
    if (p < padded - 64)       return false;
    uint64_t len = (uint64_t)nbits;
    return (len >> (p - (padded - 64))) & 1ULL;
}

template <emp::BooleanContext Ctx, int NBITS>
inline emp::BitVec_T<Ctx, 256> md_dm(Ctx& ctx, const emp::BitVec_T<Ctx, NBITS>& in) {
    constexpr int PADDED = ((NBITS + 1 + 64 + 255) / 256) * 256;
    constexpr int NBLK   = PADDED / 256;
    emp::BitVec_T<Ctx, 256> h(ctx);
    for (int i = 0; i < 256; ++i)
        h.w[i] = ctx.public_bit((IV_LEAF[i >> 6] >> (i & 63)) & 1ULL);
    for (int b = 0; b < NBLK; ++b) {
        emp::BitVec_T<Ctx, 512> hin(ctx);
        for (int i = 0; i < 256; ++i) {
            int p = b * 256 + i;
            hin.w[i] = (p < NBITS) ? in.w[p]
                                   : ctx.public_bit(md_pad_bit(p, NBITS, PADDED));
            hin.w[256 + i] = h.w[i];
        }
        h = dm512<Ctx>(ctx, hin);
    }
    return h;
}

static inline void md_dm_oracle(const uint8_t* in, int nbits, uint8_t out32[32]) {
    const int padded = ((nbits + 1 + 64 + 255) / 256) * 256;
    const int nblk   = padded / 256;
    uint8_t h[32];
    for (int i = 0; i < 256; ++i) {
        int bit = (int)((IV_LEAF[i >> 6] >> (i & 63)) & 1ULL);
        if (bit) h[i >> 3] |= (uint8_t)(1u << (i & 7)); else h[i >> 3] &= (uint8_t)~(1u << (i & 7));
    }
    for (int b = 0; b < nblk; ++b) {
        uint8_t blk[64];
        std::memset(blk, 0, 64);
        for (int i = 0; i < 256; ++i) {
            int p = b * 256 + i;
            bool bit = (p < nbits) ? (((in[p >> 3] >> (p & 7)) & 1) != 0)
                                   : md_pad_bit(p, nbits, padded);
            if (bit) blk[i >> 3] |= (uint8_t)(1u << (i & 7));
        }
        std::memcpy(blk + 32, h, 32);
        dm512_oracle(blk, h);
    }
    std::memcpy(out32, h, 32);
}

}
}
#endif

#ifndef VERIANN_CIRCUIT_H__
#define VERIANN_CIRCUIT_H__

#ifdef VERIANN_COUNT_ONLY
#include "emp-tool/emp-tool.h"
#include "emp-tool/ir/context/count.h"
#elif defined(VERIANN_SH2PC)
#include "emp-sh2pc/emp-sh2pc.h"
#else
#include "emp-ag2pc/emp-ag2pc.h"
#endif
#include "emp-tool/circuits/crypto/aes128.h"
#include "emp-tool/circuits/crypto/keccak.h"
#include "emp-tool/circuits/crypto/lowmc128.h"
#if AUTH_MERKLE && MERKLE_LOWMC

#include "lowmc256dm.h"
#endif

#include <openssl/evp.h>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>
#include <algorithm>

using namespace emp;
using namespace emp::circuit::crypto;
#ifdef VERIANN_COUNT_ONLY
using Ctx = CountCtx;
#elif defined(VERIANN_SH2PC)
using Ctx = SH2PCSession::ctx_t;
#else
using Ctx = AG2PCSession::ctx_t;
#endif
using Wire = Ctx::Wire;
using Bit  = Bit_T<Ctx>;
template <int N> using BV = BitVec_T<Ctx, N>;

#ifndef CFG_L
#define CFG_L 8
#endif
#ifndef CFG_P
#define CFG_P 2
#endif
#ifndef CFG_S
#define CFG_S 64
#endif
#ifndef CFG_K
#define CFG_K 10
#endif
#ifndef CFG_D
#define CFG_D 16
#endif

static constexpr int clog2(int x) { int c = 0; while ((1 << c) < x) ++c; return c; }
static constexpr bool is_pow2(int x) { return x > 0 && (x & (x - 1)) == 0; }

constexpr int L = CFG_L, P = CFG_P, S = CFG_S, K = CFG_K, D = CFG_D;
constexpr int NR = L * P;
constexpr int NN = NR * S;

#ifndef CFG_ID_BITS
#define CFG_ID_BITS 32
#endif
constexpr int ID_BITS = CFG_ID_BITS;

#ifndef CFG_FREQ_BITS
#define CFG_FREQ_BITS 0
#endif
constexpr int FREQ_SAFE_BITS = clog2(NR + 1);
constexpr int FREQ_BITS = (CFG_FREQ_BITS > 0) ? CFG_FREQ_BITS : clog2(NN + 1);
constexpr int FREQ_MAX  = (1 << FREQ_BITS) - 1;
constexpr int MW        = 1 << clog2(K);
constexpr int NLEAF     = NN / MW;

static_assert(is_pow2(L) && is_pow2(S) && is_pow2(NR) && is_pow2(NN),
              "l, s, l*p and n must be powers of two (bitonic networks)");
static_assert(is_pow2(NLEAF), "n/M must be a power of two (merge tree)");
static_assert(K <= MW && MW <= NN, "need k <= M <= n");

using ID = UInt_T<Ctx, ID_BITS>;
using FR = UInt_T<Ctx, FREQ_BITS>;

constexpr int ROWC   = S * 4;
#if VERIANN_NO_VERIFY
constexpr int ROWBITS = S * 32;
constexpr int ROWB    = ROWC;
#elif AUTH_MERKLE

constexpr int ROWBITS = S * 32 + D * 256 + D;
constexpr int ROWB    = (ROWBITS + 7) / 8;
#else
constexpr int ROWBITS = S * 32 + 128;
constexpr int ROWB    = ROWC + 16;
#endif
constexpr int MACMSG = 128 + 32 + 32 + S * 32 + 128;
constexpr int MACBLK = (MACMSG + 127) / 128;

constexpr int LEAFIN = 8 + 32 + S * 32;

#ifndef LEAF_LOWMC
#define LEAF_LOWMC MERKLE_LOWMC
#endif
#if AUTH_MERKLE
constexpr int HKEYIN = 8 + 128 + L * 128;
#else
constexpr int HKEYIN = 8 + 128 + 128;
#endif
constexpr int CMIN   = 8 + K * ID_BITS + NR * 64 + 128 + 128 + 256 + 8
#if AUTH_MERKLE
                       + 256
#endif
                       ;

#ifndef VERIANN_MERKLE_ONLY
#define VERIANN_MERKLE_ONLY 0
#endif

#ifndef VERIANN_NO_VERIFY
#define VERIANN_NO_VERIFY 0
#endif
#if VERIANN_MERKLE_ONLY
constexpr int OUTW   = 256;
#elif VERIANN_NO_VERIFY
constexpr int OUTW   = K * ID_BITS;
#else
constexpr int OUTW   = K * ID_BITS + 256;
#endif

static_assert(HKEYIN % 8 == 0 && CMIN % 8 == 0 && OUTW % 8 == 0,
              "SHA3 inputs and the output blob must be byte-granular");

constexpr uint32_t BOT_ID =
    (ID_BITS >= 32) ? 0xFFFFFFFFu : (uint32_t)((1u << ID_BITS) - 1u);

#if VERIANN_NO_VERIFY
constexpr int AUTHBITS = 0;
#elif AUTH_MERKLE
constexpr int AUTHBITS = D * 256 + D;
#else
constexpr int AUTHBITS = 128;
#endif
constexpr int TIN   = NR * (S * 32 + AUTHBITS + 32 + 32) + 128 + L * 128 + 128;
constexpr int TMASK = K * ID_BITS + 256;
constexpr int TPUB  = 128 + 256;

static long g_cmp_merge = 0, g_cmp_topk = 0;
static long* g_cmp = &g_cmp_merge;

static inline uint32_t rand_u32() { return ((uint32_t)rand() << 16) ^ (uint32_t)rand(); }
static inline uint8_t  rand_u8()  { return (uint8_t)(rand() & 0xFF); }

template <int N> static std::array<bool, N> bits_of(const uint8_t* b) {
    std::array<bool, N> a{};
    for (int i = 0; i < N; ++i) a[i] = (b[i >> 3] >> (i & 7)) & 1;
    return a;
}
static inline void bytes_of(const bool* a, int nbits, uint8_t* out) {
    std::memset(out, 0, (nbits + 7) / 8);
    for (int i = 0; i < nbits; ++i) if (a[i]) out[i >> 3] |= (1u << (i & 7));
}
static inline void sha3o(const uint8_t* in, size_t len, uint8_t out[32]) {
    unsigned int ol = 0; EVP_Digest(in, len, out, &ol, EVP_sha3_256(), nullptr);
}
static inline void aes_ecb_block_o(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_aes_128_ecb(), nullptr, key, nullptr);
    EVP_CIPHER_CTX_set_padding(c, 0);
    int ol = 0; EVP_EncryptUpdate(c, out, &ol, in, 16); EVP_EncryptFinal_ex(c, out + ol, &ol);
    EVP_CIPHER_CTX_free(c);
}
static inline void aes_ctr_o(const uint8_t key[16], const uint8_t iv[16],
                             const uint8_t* in, int n, uint8_t* out) {
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_aes_128_ctr(), nullptr, key, iv);
    int ol = 0; EVP_EncryptUpdate(c, out, &ol, in, n); EVP_EncryptFinal_ex(c, out + ol, &ol);
    EVP_CIPHER_CTX_free(c);
}

struct BitPacker {
    std::vector<uint8_t>& buf; int bp = 0;
    explicit BitPacker(std::vector<uint8_t>& b) : buf(b) {}
    void put(uint64_t v, int w) {
        for (int i = 0; i < w; ++i) { if ((v >> i) & 1) buf[bp >> 3] |= 1u << (bp & 7); ++bp; }
    }
    void put_bytes(const uint8_t* p, int nbytes) { for (int i = 0; i < nbytes; ++i) put(p[i], 8); }
};

static inline void owner_ck(const uint8_t bid[16], const uint8_t kmac[16], uint8_t ck[32],
                            const std::array<uint8_t, 16>* skT = nullptr) {
    std::vector<uint8_t> b(HKEYIN / 8, 0);
    BitPacker pk(b);
#if AUTH_MERKLE

    (void)kmac;
    pk.put(0x00, 8); pk.put_bytes(bid, 16);
    if (!skT) { fprintf(stderr, "owner_ck: AUTH_MERKLE needs the table keys\n"); abort(); }
    for (int m = 0; m < L; ++m) pk.put_bytes(skT[m].data(), 16);
#else
    (void)skT;
    pk.put(0x00, 8); pk.put_bytes(bid, 16); pk.put_bytes(kmac, 16);
#endif
    sha3o(b.data(), b.size(), ck);
}

static inline void owner_mac(const uint8_t kmac[16], const uint8_t bid[16],
                             uint32_t m, uint32_t b, const uint8_t* Cbytes,
                             const uint8_t sk[16], uint8_t tau[16]) {
    std::vector<uint8_t> M(MACBLK * 16, 0);
    { BitPacker pk(M);
      pk.put_bytes(bid, 16); pk.put(m, 32); pk.put(b, 32);
      pk.put_bytes(Cbytes, ROWC); pk.put_bytes(sk, 16); }
    uint8_t acc[16] = {0};
    for (int blk = 0; blk < MACBLK; ++blk) {
        uint8_t in[16];
        for (int j = 0; j < 16; ++j) in[j] = M[blk * 16 + j] ^ (blk == 0 ? 0 : acc[j]);
#if MAC_AES
        aes_ecb_block_o(kmac, in, acc);
#else
        lowmc128_block(kmac, in, acc);
#endif
    }
    std::memcpy(tau, acc, 16);
}

static inline void owner_enc(const uint8_t sk[16], uint32_t b,
                             const uint8_t* pt, uint8_t* ct) {
    uint8_t iv[16] = {0};
    for (int x = 0; x < 4; ++x) iv[x] = (b >> (8 * x)) & 0xFF;
#if DEC_AES
    aes_ctr_o(sk, iv, pt, ROWC, ct);
#else
    lowmc128_ctr_oracle(sk, iv, pt, ROWC, ct);
#endif
}

static inline void oracle_cm(const std::vector<uint32_t>& y,
                             const std::vector<std::pair<uint32_t, uint32_t>>& a,
                             const uint8_t r[16], const uint8_t bid[16],
                             const uint8_t ck[32], bool valid, uint8_t cm[32]) {
    std::vector<uint8_t> b(CMIN / 8, 0);
    BitPacker pk(b);
    pk.put(0x01, 8);
    for (int j = 0; j < K; ++j) pk.put(y[j], ID_BITS);
    for (int t = 0; t < NR; ++t) { pk.put(a[t].first, 32); pk.put(a[t].second, 32); }
    pk.put_bytes(r, 16);
    pk.put_bytes(bid, 16);
    pk.put_bytes(ck, 32);
    pk.put(valid ? 1 : 0, 8);
    sha3o(b.data(), b.size(), cm);
}

static inline void oracle_cm_rt(const std::vector<uint32_t>& y,
                                const std::vector<std::pair<uint32_t, uint32_t>>& a,
                                const uint8_t r[16], const uint8_t bid[16],
                                const uint8_t ck[32], bool valid,
                                const uint8_t rt[32], uint8_t cm[32]) {
    std::vector<uint8_t> b(CMIN / 8, 0);
    BitPacker pk(b);
    pk.put(0x01, 8);
    for (int j = 0; j < (int)y.size(); ++j) pk.put(y[j], ID_BITS);
    for (size_t t = 0; t < a.size(); ++t) { pk.put(a[t].first, 32); pk.put(a[t].second, 32); }
    pk.put_bytes(r, 16);
    pk.put_bytes(bid, 16);
    pk.put_bytes(ck, 32);
    pk.put(valid ? 1 : 0, 8);
    pk.put_bytes(rt, 32);
    sha3o(b.data(), b.size(), cm);
}

template <class Ctx>
struct VeriCircuit {
  using Wirev = typename Ctx::Wire;

  using Bitv  = Bit_T<Ctx>;
  template <int N> using BVv = BitVec_T<Ctx, N>;
  using IDv = UInt_T<Ctx, ID_BITS>;
  using FRv = UInt_T<Ctx, FREQ_BITS>;

  static void cs_id(std::vector<IDv>& a, int i, int j, bool asc) {
    Bitv sw = asc ? (a[i] > a[j]) : (a[j] > a[i]);
    IDv z = a[i] ^ a[i];
    IDv t = z.select(sw, a[i] ^ a[j]);
    a[i] = a[i] ^ t; a[j] = a[j] ^ t;
    ++*g_cmp;
  }
  static void cs_fr(std::vector<FRv>& k, std::vector<IDv>& d, int i, int j, bool asc) {
    Bitv sw = asc ? (k[i] > k[j]) : (k[j] > k[i]);
    FRv zk = k[i] ^ k[i]; FRv tk = zk.select(sw, k[i] ^ k[j]);
    k[i] = k[i] ^ tk; k[j] = k[j] ^ tk;
    IDv zd = d[i] ^ d[i]; IDv td = zd.select(sw, d[i] ^ d[j]);
    d[i] = d[i] ^ td; d[j] = d[j] ^ td;
    ++*g_cmp;
  }
  static void bmerge_id(std::vector<IDv>& a, int lo, int n, bool asc) {
    if (n <= 1) return;
    int m = n / 2;
    for (int i = lo; i < lo + m; ++i) cs_id(a, i, i + m, asc);
    bmerge_id(a, lo, m, asc);
    bmerge_id(a, lo + m, m, asc);
  }
  static void bmerge_fr(std::vector<FRv>& k, std::vector<IDv>& d, int lo, int n, bool asc) {
    if (n <= 1) return;
    int m = n / 2;
    for (int i = lo; i < lo + m; ++i) cs_fr(k, d, i, i + m, asc);
    bmerge_fr(k, d, lo, m, asc);
    bmerge_fr(k, d, lo + m, m, asc);
  }
  static void bsort_fr(std::vector<FRv>& k, std::vector<IDv>& d, int lo, int n, bool asc) {
    if (n <= 1) return;
    int m = n / 2;
    bsort_fr(k, d, lo, m, !asc);
    bsort_fr(k, d, lo + m, m, asc);
    bmerge_fr(k, d, lo, n, asc);
  }

  static void bitonic_merge_reduce(std::vector<IDv>& id) {
    int len = S, cnt = NR;
    while (cnt > 1) {
        for (int j = 0; j < cnt / 2; ++j) {
            int lo = j * 2 * len;
            for (int x = 0; x < len / 2; ++x)
                std::swap(id[lo + len + x], id[lo + 2 * len - 1 - x]);
            bmerge_id(id, lo, 2 * len, true);
        }
        len *= 2; cnt /= 2;
    }
  }

  static void freq_scan(Ctx& ctx, const std::vector<IDv>& id, std::vector<FRv>& freq) {
    IDv bot  = IDv::constant(ctx, 0);
    FRv zero = FRv::constant(ctx, 0);
    FRv one  = FRv::constant(ctx, 1);

    freq.resize(NN);
    freq[0] = zero.select(id[0] != bot, one);
    for (int j = 1; j < NN; ++j) {
        Bitv valid = id[j] != bot;
        Bitv same  = valid & (id[j] == id[j - 1]);
        FRv   c    = one.select(same, freq[j - 1] + one);
        freq[j - 1] = freq[j - 1].select(same, zero);
        freq[j]     = zero.select(valid, c);
    }
  }

  static void topm_merge(std::vector<FRv>& ka, std::vector<IDv>& da,
                       std::vector<FRv>& kb, std::vector<IDv>& db) {
    for (int i = 0; i < MW; ++i) {
        Bitv sw = kb[MW - 1 - i] > ka[i];
        FRv zk = ka[i] ^ ka[i]; FRv tk = zk.select(sw, ka[i] ^ kb[MW - 1 - i]);
        ka[i] = ka[i] ^ tk; kb[MW - 1 - i] = kb[MW - 1 - i] ^ tk;
        IDv zd = da[i] ^ da[i]; IDv td = zd.select(sw, da[i] ^ db[MW - 1 - i]);
        da[i] = da[i] ^ td; db[MW - 1 - i] = db[MW - 1 - i] ^ td;
        ++*g_cmp;
    }
    bmerge_fr(ka, da, 0, MW, false);
  }

  struct Inputs {

    std::vector<BVv<S * 32>> C;
#if AUTH_MERKLE
    std::vector<BVv<D * 256>> Path;
    std::vector<BVv<D>>       Dir;
#else
    std::vector<BVv<128>>    Tau;
#endif

    std::vector<BVv<32>>     Am, Ab;
    BVv<128>                 Rn;

    BVv<128>                 MacKey;
    std::vector<BVv<128>>    SkT;

    BVv<128>                 Bid;
    BVv<256>                 Ck;

    std::vector<IDv>         OmaskId;
    BVv<256>                 OmaskCm;
  };

  static BVv<OUTW> search(Ctx& ctx, const Inputs& in) {
  #if MAC_AES
    auto mrk = aes128_key_schedule<Ctx>(ctx, in.MacKey);
  #else
    auto mrk = lowmc128_expand<Ctx>(ctx, in.MacKey);
  #endif

    auto pub_bv32 = [&](uint32_t v) {
        std::array<bool, 32> a{};
        for (int i = 0; i < 32; ++i) a[i] = (v >> i) & 1;
        return BVv<32>::constant(ctx, a);
    };

#if VERIANN_NO_VERIFY
    Bitv keyValid = Bitv::constant(ctx, true);
#else
    Bitv keyValid;
    {
        BVv<HKEYIN> h(ctx); int o = 0;
        for (int i = 0; i < 8; ++i)   h.w[o++] = ctx.public_bit(false);
        for (int i = 0; i < 128; ++i) h.w[o++] = in.Bid.w[i];
#if AUTH_MERKLE

        for (int m = 0; m < L; ++m)
            for (int i = 0; i < 128; ++i) h.w[o++] = in.SkT[m].w[i];
#else
        for (int i = 0; i < 128; ++i) h.w[o++] = in.MacKey.w[i];
#endif
        keyValid = (sha3_256<Ctx, HKEYIN>(ctx, h) == in.Ck);
    }
#endif

    std::vector<std::vector<IDv>> B(NR, std::vector<IDv>(S));
#if AUTH_MERKLE && !VERIANN_NO_VERIFY
    std::vector<BVv<256>> roots(NR);
#endif
    Bitv valid = keyValid;
    for (int t = 0; t < NR; ++t) {
        const int tbl = t / P;
        const BVv<128>& sk = in.SkT[tbl];

  #if VERIANN_NO_VERIFY

  #elif AUTH_MERKLE

        BVv<LEAFIN> lin(ctx);
        { int o = 0;
          for (int i = 0; i < 8; ++i)      lin.w[o++] = ctx.public_bit(false);
          for (int i = 0; i < 32; ++i)     lin.w[o++] = in.Ab[t].w[i];
          for (int i = 0; i < S * 32; ++i) lin.w[o++] = in.C[t].w[i]; }
    #if LEAF_LOWMC
        BVv<256> cur = veriann::lowmc256::md_dm<Ctx, LEAFIN>(ctx, lin);
    #else
        BVv<256> cur = sha3_256<Ctx, LEAFIN>(ctx, lin);
    #endif
        for (int lv = 0; lv < D; ++lv) {
            Bitv d(ctx, in.Dir[t].w[lv]);
            BVv<512> hin(ctx);
            for (int i = 0; i < 256; ++i) {
                Wirev sib = in.Path[t].w[lv * 256 + i];
                Bitv c(ctx, cur.w[i]), sb(ctx, sib);
                hin.w[i]       = c.select(d, sb).w;
                hin.w[256 + i] = sb.select(d, c).w;
            }
    #if MERKLE_LOWMC
            cur = veriann::lowmc256::dm512<Ctx>(ctx, hin);
    #else
            cur = sha3_256<Ctx, 512>(ctx, hin);
    #endif
        }
        roots[t] = cur;
        Bitv tblOk = (in.Am[t] == pub_bv32((uint32_t)tbl));
        valid = valid & tblOk;
  #else
        std::vector<Wirev> mw; mw.reserve(MACBLK * 128);
        for (int i = 0; i < 128; ++i)    mw.push_back(in.Bid.w[i]);
        for (int i = 0; i < 32; ++i)     mw.push_back(in.Am[t].w[i]);
        for (int i = 0; i < 32; ++i)     mw.push_back(in.Ab[t].w[i]);
        for (int i = 0; i < S * 32; ++i) mw.push_back(in.C[t].w[i]);
        for (int i = 0; i < 128; ++i)    mw.push_back(sk.w[i]);
        while ((int)mw.size() < MACBLK * 128) mw.push_back(ctx.public_bit(false));
        BVv<128> acc;
        for (int blk = 0; blk < MACBLK; ++blk) {
            BVv<128> blkv = BVv<128>::from_wires(ctx, &mw[blk * 128]);
    #if MAC_AES
            acc = (blk == 0) ? aes128_encrypt_block<Ctx>(ctx, blkv, mrk)
                             : aes128_encrypt_block<Ctx>(ctx, blkv ^ acc, mrk);
    #else
            acc = (blk == 0) ? lowmc128_encrypt_block<Ctx>(ctx, blkv, mrk)
                             : lowmc128_encrypt_block<Ctx>(ctx, blkv ^ acc, mrk);
    #endif
        }
        Bitv macOk = (acc == in.Tau[t]);
        Bitv tblOk = (in.Am[t] == pub_bv32((uint32_t)tbl));
        valid = valid & macOk & tblOk;
  #endif

#if !VERIANN_MERKLE_ONLY

        BVv<128> iv(ctx);
        for (int i = 0; i < 32; ++i)   iv.w[i] = in.Ab[t].w[i];
        for (int i = 32; i < 128; ++i) iv.w[i] = ctx.public_bit(false);
  #if DEC_AES
        BVv<S * 32> ptv = aes128_ctr<Ctx, S * 32>(ctx, sk, iv, in.C[t], 0);
  #else
        BVv<S * 32> ptv = lowmc128_ctr<Ctx, S * 32>(ctx, sk, iv, in.C[t], 0);
  #endif
        for (int j = 0; j < S; ++j) B[t][j] = IDv::from_wires(ctx, &ptv.w[j * 32]);
#endif
    }

#if !VERIANN_MERKLE_ONLY

    std::vector<IDv> id; id.reserve(NN);
    for (int t = 0; t < NR; ++t) id.insert(id.end(), B[t].begin(), B[t].end());

    g_cmp = &g_cmp_merge;
    bitonic_merge_reduce(id);

    std::vector<FRv> freq;
    freq_scan(ctx, id, freq);

    g_cmp = &g_cmp_topk;
    std::vector<std::vector<FRv>> lk(NLEAF);
    std::vector<std::vector<IDv>> ld(NLEAF);
    for (int j = 0; j < NLEAF; ++j) {
        lk[j].assign(freq.begin() + j * MW, freq.begin() + (j + 1) * MW);
        ld[j].assign(id.begin()   + j * MW, id.begin()   + (j + 1) * MW);
        bsort_fr(lk[j], ld[j], 0, MW, false);
    }
    int cnt = NLEAF;
    while (cnt > 1) {
        for (int j = 0; j < cnt / 2; ++j) {
            topm_merge(lk[2 * j], ld[2 * j], lk[2 * j + 1], ld[2 * j + 1]);
            lk[j] = lk[2 * j]; ld[j] = ld[2 * j];
        }
        cnt /= 2;
    }
    std::vector<IDv> ybar(ld[0].begin(), ld[0].begin() + K);

#if VERIANN_NO_VERIFY
    std::vector<IDv> y(ybar.begin(), ybar.end());
#else
    IDv BOT = IDv::constant(ctx, BOT_ID);
    Bitv notValid = !valid;
    std::vector<IDv> y(K);
    for (int j = 0; j < K; ++j) y[j] = ybar[j].select(notValid, BOT);
#endif

#endif
#if AUTH_MERKLE && !VERIANN_NO_VERIFY

    BVv<L * 256> rin(ctx);
    for (int m = 0; m < L; ++m) {
        BVv<256> tr = roots[m * P];
        for (int j = 1; j < P; ++j)
            for (int i = 0; i < 256; ++i)
                tr.w[i] = ctx.and_gate(tr.w[i], roots[m * P + j].w[i]);
        for (int i = 0; i < 256; ++i) rin.w[m * 256 + i] = tr.w[i];
    }
    BVv<256> rt = sha3_256<Ctx, L * 256>(ctx, rin);
#endif

#if VERIANN_MERKLE_ONLY
    BVv<OUTW> blob(ctx);
    { BVv<256> mrt = rt ^ in.OmaskCm;
      for (int i = 0; i < 256; ++i) blob.w[i] = mrt.w[i]; }
    return blob;
#elif VERIANN_NO_VERIFY

    BVv<OUTW> blob(ctx);
    for (int j = 0; j < K; ++j) {
        IDv m = y[j] ^ in.OmaskId[j];
        for (int i = 0; i < ID_BITS; ++i) blob.w[j * ID_BITS + i] = m.w[i];
    }
    (void)keyValid; (void)valid;
    return blob;
#else

    BVv<CMIN> cin(ctx); int o = 0;
    cin.w[o++] = ctx.public_bit(true);
    for (int i = 1; i < 8; ++i) cin.w[o++] = ctx.public_bit(false);
    for (int j = 0; j < K; ++j) for (int i = 0; i < ID_BITS; ++i) cin.w[o++] = y[j].w[i];
    for (int t = 0; t < NR; ++t) {
        for (int i = 0; i < 32; ++i) cin.w[o++] = in.Am[t].w[i];
        for (int i = 0; i < 32; ++i) cin.w[o++] = in.Ab[t].w[i];
    }
    for (int i = 0; i < 128; ++i) cin.w[o++] = in.Rn.w[i];
    for (int i = 0; i < 128; ++i) cin.w[o++] = in.Bid.w[i];
    for (int i = 0; i < 256; ++i) cin.w[o++] = in.Ck.w[i];
    cin.w[o++] = valid.w;
    for (int i = 1; i < 8; ++i) cin.w[o++] = ctx.public_bit(false);
#if AUTH_MERKLE
    for (int i = 0; i < 256; ++i) cin.w[o++] = rt.w[i];
#endif
    BVv<256> cm = sha3_256<Ctx, CMIN>(ctx, cin);

    BVv<OUTW> blob(ctx);
    for (int j = 0; j < K; ++j) {
        IDv m = y[j] ^ in.OmaskId[j];
        for (int i = 0; i < ID_BITS; ++i) blob.w[j * ID_BITS + i] = m.w[i];
    }
    BVv<256> mcm = cm ^ in.OmaskCm;
    for (int i = 0; i < 256; ++i) blob.w[K * ID_BITS + i] = mcm.w[i];
    return blob;
#endif
  }

  static Inputs unpack(Ctx& ctx, const BVv<TIN>& shared,
                       const BVv<TMASK>& mask, const BVv<TPUB>& pub) {
    Inputs in;
    in.C.resize(NR); in.Am.resize(NR); in.Ab.resize(NR);
#if VERIANN_NO_VERIFY

#elif AUTH_MERKLE
    in.Path.resize(NR); in.Dir.resize(NR);
#else
    in.Tau.resize(NR);
#endif
    in.SkT.resize(L); in.OmaskId.resize(K);
    int o = 0;
    auto take = [&]<int N>(BVv<N>& dst) {
      dst = BVv<N>::from_wires(ctx, shared.w.data() + o); o += N;
    };
    for (int t = 0; t < NR; ++t) {
      take.template operator()<S * 32>(in.C[t]);
#if VERIANN_NO_VERIFY

#elif AUTH_MERKLE
      take.template operator()<D * 256>(in.Path[t]);
      take.template operator()<D>(in.Dir[t]);
#else
      take.template operator()<128>(in.Tau[t]);
#endif
      take.template operator()<32>(in.Am[t]);
      take.template operator()<32>(in.Ab[t]);
    }
    take.template operator()<128>(in.MacKey);
    for (int m = 0; m < L; ++m) take.template operator()<128>(in.SkT[m]);
    take.template operator()<128>(in.Rn);

    int mo = 0;
    for (int j = 0; j < K; ++j) {
      in.OmaskId[j] = IDv::from_wires(ctx, mask.w.data() + mo); mo += ID_BITS;
    }
    in.OmaskCm = BVv<256>::from_wires(ctx, mask.w.data() + mo);

    in.Bid = BVv<128>::from_wires(ctx, pub.w.data());
    in.Ck  = BVv<256>::from_wires(ctx, pub.w.data() + 128);
    return in;
  }

  static BVv<OUTW> run_packed(Ctx& ctx, const BVv<TIN>& sa, const BVv<TIN>& sb,
                              const BVv<TMASK>& mask, const BVv<TPUB>& pub) {
    return search(ctx, unpack(ctx, sa ^ sb, mask, pub));
  }
};

static long o_cmp_merge = 0, o_cmp_topk = 0;
static long* o_cmp = &o_cmp_merge;
static void ocs_id(std::vector<uint32_t>& a, int i, int j, bool asc) {
    bool sw = asc ? (a[i] > a[j]) : (a[j] > a[i]);
    if (sw) std::swap(a[i], a[j]);
    ++*o_cmp;
}
static void ocs_fr(std::vector<uint32_t>& k, std::vector<uint32_t>& d, int i, int j, bool asc) {
    bool sw = asc ? (k[i] > k[j]) : (k[j] > k[i]);
    if (sw) { std::swap(k[i], k[j]); std::swap(d[i], d[j]); }
    ++*o_cmp;
}
static void obmerge_id(std::vector<uint32_t>& a, int lo, int n, bool asc) {
    if (n <= 1) return;
    int m = n / 2;
    for (int i = lo; i < lo + m; ++i) ocs_id(a, i, i + m, asc);
    obmerge_id(a, lo, m, asc); obmerge_id(a, lo + m, m, asc);
}
static void obmerge_fr(std::vector<uint32_t>& k, std::vector<uint32_t>& d, int lo, int n, bool asc) {
    if (n <= 1) return;
    int m = n / 2;
    for (int i = lo; i < lo + m; ++i) ocs_fr(k, d, i, i + m, asc);
    obmerge_fr(k, d, lo, m, asc); obmerge_fr(k, d, lo + m, m, asc);
}
static void obsort_fr(std::vector<uint32_t>& k, std::vector<uint32_t>& d, int lo, int n, bool asc) {
    if (n <= 1) return;
    int m = n / 2;
    obsort_fr(k, d, lo, m, !asc); obsort_fr(k, d, lo + m, m, asc);
    obmerge_fr(k, d, lo, n, asc);
}
static void obitonic_merge_reduce(std::vector<uint32_t>& id) {
    int len = S, cnt = NR;
    while (cnt > 1) {
        for (int j = 0; j < cnt / 2; ++j) {
            int lo = j * 2 * len;
            for (int x = 0; x < len / 2; ++x)
                std::swap(id[lo + len + x], id[lo + 2 * len - 1 - x]);
            obmerge_id(id, lo, 2 * len, true);
        }
        len *= 2; cnt /= 2;
    }
}
static void otopm_merge(std::vector<uint32_t>& ka, std::vector<uint32_t>& da,
                        std::vector<uint32_t>& kb, std::vector<uint32_t>& db) {
    for (int i = 0; i < MW; ++i) {
        if (kb[MW - 1 - i] > ka[i]) {
            std::swap(ka[i], kb[MW - 1 - i]);
            std::swap(da[i], db[MW - 1 - i]);
        }
        ++*o_cmp;
    }
    obmerge_fr(ka, da, 0, MW, false);
}

static std::vector<uint32_t> oracle_F(const std::vector<std::vector<uint32_t>>& buckets) {
    std::vector<uint32_t> id; id.reserve(NN);
    for (int t = 0; t < NR; ++t) id.insert(id.end(), buckets[t].begin(), buckets[t].end());
    o_cmp = &o_cmp_merge;
    obitonic_merge_reduce(id);

    std::vector<uint32_t> freq(NN, 0);
    freq[0] = (id[0] != 0) ? 1u : 0u;
    for (int j = 1; j < NN; ++j) {
        bool valid = id[j] != 0;
        bool same  = valid && (id[j] == id[j - 1]);
        uint32_t c = same ? freq[j - 1] + 1u : 1u;
        freq[j - 1] = same ? 0u : freq[j - 1];
        freq[j]     = valid ? c : 0u;
    }

    o_cmp = &o_cmp_topk;
    std::vector<std::vector<uint32_t>> lk(NLEAF), ld(NLEAF);
    for (int j = 0; j < NLEAF; ++j) {
        lk[j].assign(freq.begin() + j * MW, freq.begin() + (j + 1) * MW);
        ld[j].assign(id.begin()   + j * MW, id.begin()   + (j + 1) * MW);
        obsort_fr(lk[j], ld[j], 0, MW, false);
    }
    int cnt = NLEAF;
    while (cnt > 1) {
        for (int j = 0; j < cnt / 2; ++j) {
            otopm_merge(lk[2 * j], ld[2 * j], lk[2 * j + 1], ld[2 * j + 1]);
            lk[j] = lk[2 * j]; ld[j] = ld[2 * j];
        }
        cnt /= 2;
    }
    return std::vector<uint32_t>(ld[0].begin(), ld[0].begin() + K);
}

using VC = VeriCircuit<Ctx>;
using VeriInputs = VC::Inputs;
static inline BV<OUTW> veriann_search(Ctx& c, const VeriInputs& in) {
    return VC::search(c, in);
}

static inline void report_complexity(long merge, long topk) {
    long full_sort = (long)NN / 4 * clog2(NN) * (clog2(NN) + 1);
    long saved     = full_sort - merge;
    printf("  Algorithm 1 comparators:\n");
    printf("    merge-reduce (presorted) : %ld\n", merge);
    printf("    full bitonic sort would be: %ld   -> saving %ld (%.1f%%)\n",
           full_sort, saved, 100.0 * saved / full_sort);
    printf("    top-k stage              : %ld\n", topk);
}

#endif

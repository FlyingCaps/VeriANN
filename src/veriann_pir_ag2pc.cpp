#include "veriann_circuit.h"
#include "dpf_wrapper.h"
#include "emp-tool/circuits/frontend/frontend.h"

#include <chrono>
#include <omp.h>

static_assert(D >= 10, "dpf_evalfull8 requires logn >= 10");

using Clock = std::chrono::steady_clock;
static double ms_since(Clock::time_point t0) {
    return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

constexpr uint32_t ID_UNIVERSE = 4096;

static inline uint64_t splitmix64(uint64_t& s) {
    uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
static void bucket_ids(uint64_t seed, uint32_t m, uint32_t b, uint32_t* out) {
    uint64_t s = seed ^ (0x9E3779B97F4A7C15ULL * ((uint64_t)m + 1))
                      ^ (0xC2B2AE3D27D4EB4FULL * ((uint64_t)b + 1));
    splitmix64(s);
    for (int j = 0; j < S; ++j) out[j] = (uint32_t)(splitmix64(s) % ID_UNIVERSE) + 1u;
    std::sort(out, out + S);
}

static void make_row(uint64_t sd, const uint8_t bid[16], const uint8_t kmac[16],
                     const uint8_t sk[16], uint32_t m, uint32_t b, uint8_t* rowp) {
    uint32_t ids[S];
    bucket_ids(sd, m, b, ids);
    uint8_t pt[ROWC];
    for (int j = 0; j < S; ++j)
        for (int x = 0; x < 4; ++x) pt[j * 4 + x] = (ids[j] >> (8 * x)) & 0xFF;
    owner_enc(sk, b, pt, rowp);
#if AUTH_MERKLE
    (void)kmac; (void)bid;
#else
    owner_mac(kmac, bid, m, b, rowp, sk, rowp + ROWC);
#endif
}

int main(int argc, char** argv) {
    int party = parse_party(argv);
    if (party > BOB) return 0;
    bool full_build = (argc >= 3 && std::string(argv[2]) == "--full-build");

    const uint64_t N_BUCKETS = 1ULL << D;

    uint64_t sd = 0x5EED1234ABCD0001ULL;
    srand(20260726);
    uint8_t bid[16], K_mac[16], ck[32];
    for (int i = 0; i < 16; ++i) { bid[i] = rand_u8(); K_mac[i] = rand_u8(); }
    std::vector<std::array<uint8_t, 16>> skT(L);
    for (int m = 0; m < L; ++m) for (int j = 0; j < 16; ++j) skT[m][j] = rand_u8();

    owner_ck(bid, K_mac, ck, skT.data());

    std::vector<std::pair<uint32_t, uint32_t>> addr(NR);
    for (int t = 0; t < NR; ++t) {
        uint64_t s = sd ^ (0xA5A5A5A5ULL * (uint64_t)(t + 1));
        addr[t] = { (uint32_t)(t / P), (uint32_t)(splitmix64(s) & (N_BUCKETS - 1)) };
    }
    uint8_t rnonce[16]; for (int j = 0; j < 16; ++j) rnonce[j] = rand_u8();

    { uint8_t warm_k[16] = {0}, warm_i[16] = {0}, warm_o[16];
      lowmc128_block(warm_k, warm_i, warm_o); }

    auto t0 = Clock::now();
    std::vector<std::vector<uint8_t>> Iauth(L);
    for (int m = 0; m < L; ++m) {
        Iauth[m].resize(N_BUCKETS * ROWB);
        if (full_build) {
            #pragma omp parallel for schedule(static)
            for (long long b = 0; b < (long long)N_BUCKETS; ++b)
                make_row(sd, bid, K_mac, skT[m].data(), (uint32_t)m, (uint32_t)b,
                         &Iauth[m][(size_t)b * ROWB]);
        } else {
            #pragma omp parallel for schedule(static)
            for (long long b = 0; b < (long long)N_BUCKETS; ++b) {
                uint64_t s = 0xF11EDULL ^ (0x9E3779B97F4A7C15ULL * ((uint64_t)m + 1))
                                        ^ (0xC2B2AE3D27D4EB4FULL * ((uint64_t)b + 1));
                uint8_t* rowp = &Iauth[m][(size_t)b * ROWB];
                for (int x = 0; x < ROWB; x += 8) {
                    uint64_t v = splitmix64(s);
                    std::memcpy(rowp + x, &v, (ROWB - x >= 8) ? 8 : (ROWB - x));
                }
            }
        }
    }
    if (!full_build)
        for (int t = 0; t < NR; ++t)
            make_row(sd, bid, K_mac, skT[addr[t].first].data(),
                     addr[t].first, addr[t].second,
                     &Iauth[addr[t].first][(size_t)addr[t].second * ROWB]);
#if AUTH_MERKLE

    std::vector<std::array<uint8_t,32>> rt(L);
    std::vector<std::vector<uint8_t>> rowpath(NR, std::vector<uint8_t>((size_t)D * 32));
    auto t_tree = Clock::now();
    for (int m = 0; m < L; ++m) {
        std::vector<uint8_t> cur((size_t)N_BUCKETS * 32);
        #pragma omp parallel for schedule(static)
        for (long long b = 0; b < (long long)N_BUCKETS; ++b) {
            std::vector<uint8_t> li(LEAFIN / 8, 0);
            BitPacker pk(li);
            pk.put(0x00, 8);
            pk.put((uint64_t)b, 32);
            pk.put_bytes(&Iauth[m][(size_t)b * ROWB], ROWC);
#if LEAF_LOWMC
            veriann::lowmc256::md_dm_oracle(li.data(), LEAFIN, &cur[(size_t)b * 32]);
#else
            sha3o(li.data(), li.size(), &cur[(size_t)b * 32]);
#endif
        }
        size_t width = N_BUCKETS;
        for (int lv = 0; lv < D; ++lv) {
            for (int t = 0; t < NR; ++t) {
                if (addr[t].first != (uint32_t)m) continue;
                size_t idx = (size_t)addr[t].second >> lv;
                std::memcpy(&rowpath[t][(size_t)lv * 32], &cur[(idx ^ 1) * 32], 32);
            }
            std::vector<uint8_t> nxt((width / 2) * 32);
            #pragma omp parallel for schedule(static)
            for (long long i = 0; i < (long long)(width / 2); ++i) {
                uint8_t hh[64];
                std::memcpy(hh,      &cur[(size_t)(2 * i)     * 32], 32);
                std::memcpy(hh + 32, &cur[(size_t)(2 * i + 1) * 32], 32);
#if MERKLE_LOWMC
                veriann::lowmc256::dm512_oracle(hh, &nxt[(size_t)i * 32]);
#else
                sha3o(hh, 64, &nxt[(size_t)i * 32]);
#endif
            }
            cur.swap(nxt); width /= 2;
        }
        std::memcpy(rt[m].data(), cur.data(), 32);
    }
    fprintf(stderr, "[phase] merkle trees done %.0f ms\n", ms_since(t_tree));
    for (int t = 0; t < NR; ++t) {
        uint8_t* rowp = &Iauth[addr[t].first][(size_t)addr[t].second * ROWB];
        std::vector<uint8_t> rb(ROWB, 0);
        BitPacker pk(rb);
        pk.put_bytes(rowp, ROWC);
        pk.put_bytes(rowpath[t].data(), D * 32);
        for (int lv = 0; lv < D; ++lv) pk.put((addr[t].second >> lv) & 1, 1);
        std::memcpy(rowp, rb.data(), ROWB);
    }
#endif
    double build_ms = ms_since(t0);
    fprintf(stderr, "[phase] index done %.0f ms\n", build_ms);

    double per_bucket_ms;
    {
        std::vector<uint8_t> tmp(ROWB);
        auto tb = Clock::now();
        const int reps = 20;
        for (int i = 0; i < reps; ++i)
            make_row(sd, bid, K_mac, skT[0].data(), 0, (uint32_t)i, tmp.data());
        per_bucket_ms = ms_since(tb) / reps;
    }
    fprintf(stderr, "[phase] per-bucket probe done\n");

    fprintf(stderr, "[phase] dpf gen start\n");
    const int keylen = dpf_key_size(D);
    const int evlen  = dpf_eval_size(D);
    std::vector<std::vector<uint8_t>> myKey(NR, std::vector<uint8_t>(keylen));
    for (int t = 0; t < NR; ++t) {
        std::vector<uint8_t> kA(keylen), kB(keylen);
        dpf_gen(addr[t].second, D, kA.data(), kB.data());
        myKey[t] = (party == ALICE) ? kA : kB;
    }

    fprintf(stderr, "[phase] dpf gen done, pir start\n");

    std::vector<int> tsweep;
    if (const char* e = getenv("PIR_THREAD_SWEEP")) {
        for (const char* q = e; *q; ) { tsweep.push_back(atoi(q));
            while (*q && *q != ',') ++q; if (*q) ++q; }
    }
    if (tsweep.empty()) tsweep.push_back(omp_get_max_threads());
    double pir_ms = 0;
    std::vector<std::vector<uint8_t>> ans(NR, std::vector<uint8_t>(ROWB, 0));
    const uint64_t nwords = 1ULL << (D - 6);
  for (size_t tw = 0; tw < tsweep.size(); ++tw) {
    omp_set_num_threads(tsweep[tw]);
    for (auto& a : ans) std::fill(a.begin(), a.end(), 0);
    t0 = Clock::now();
    for (int t = 0; t < NR; ++t) {
        std::vector<uint8_t> ev(evlen);
        dpf_evalfull8(myKey[t].data(), keylen, D, ev.data());
        const uint8_t* db = Iauth[addr[t].first].data();
        uint8_t* acc = ans[t].data();
        #pragma omp parallel
        {
            std::vector<uint8_t> local(ROWB, 0);
            #pragma omp for schedule(static) nowait
            for (long long w = 0; w < (long long)nwords; ++w) {
                uint64_t word;
                std::memcpy(&word, ev.data() + w * 8, 8);
                uint64_t base = (uint64_t)w * 64;
                while (word) {
                    int bit = __builtin_ctzll(word);
                    const uint8_t* row = db + (base + bit) * ROWB;
                    for (int x = 0; x < ROWB; ++x) local[x] ^= row[x];
                    word &= word - 1;
                }
            }
            #pragma omp critical
            for (int x = 0; x < ROWB; ++x) acc[x] ^= local[x];
        }
    }
    pir_ms = ms_since(t0);
    printf("    PIR eval threads=%-3d      : %8.1f ms\n", tsweep[tw], pir_ms);
    fflush(stdout);
  }
    fprintf(stderr, "[phase] pir done %.0f ms\n", pir_ms);

    std::vector<uint32_t> omask_id(K); uint8_t omask_cm[32];

    const uint32_t IDMASK = (ID_BITS >= 32) ? 0xFFFFFFFFu : ((1u << ID_BITS) - 1u);
    for (int j = 0; j < K; ++j) omask_id[j] = rand_u32() & IDMASK;
    for (int j = 0; j < 32; ++j) omask_cm[j] = rand_u8();

    fprintf(stderr, "[phase] connecting\n");
    auto io = (party == ALICE) ? NetIO::listen(peer_port())
                               : NetIO::connect(peer_ip(), peer_port());
    ThreadPool pool(8);
    AG2PCSession sess(io.get(), &pool, party);

    auto pad_at = [](size_t i) { return (uint8_t)(0x5A + i * 11); };
    std::vector<uint8_t> mine; mine.reserve(TIN / 8);
    size_t po = 0;
    auto put_share = [&](const uint8_t* actual, int n) {
        for (int i = 0; i < n; ++i, ++po) {
            uint8_t pad = pad_at(po);
            mine.push_back(party == ALICE ? pad : (uint8_t)(pad ^ actual[i]));
        }
    };
    auto put_raw = [&](const uint8_t* p, int n) {
        mine.insert(mine.end(), p, p + n); po += n;
    };

#if AUTH_MERKLE
    std::vector<uint8_t> mineb((TIN + 7) / 8, 0);
    { BitPacker pk(mineb);
      size_t sh = 0;
      auto put_share_b = [&](const uint8_t* actual, int n) {
          for (int i = 0; i < n; ++i, ++sh) {
              uint8_t pad = pad_at(sh);
              pk.put(party == ALICE ? pad : (uint8_t)(pad ^ actual[i]), 8);
          }
      };
      auto put_raw_bits = [&](const uint8_t* p, int nbits) {
          for (int i = 0; i < nbits; ++i) pk.put((p[i >> 3] >> (i & 7)) & 1, 1);
      };
      for (int t = 0; t < NR; ++t) {
          put_raw_bits(ans[t].data(), ROWBITS);
          uint8_t mb[4], bb[4];
          for (int x = 0; x < 4; ++x) { mb[x] = (addr[t].first  >> (8 * x)) & 0xFF;
                                        bb[x] = (addr[t].second >> (8 * x)) & 0xFF; }
          put_share_b(mb, 4);
          put_share_b(bb, 4);
      }
      put_share_b(K_mac, 16);
      for (int m = 0; m < L; ++m) put_share_b(skT[m].data(), 16);
      put_share_b(rnonce, 16);
      if (pk.bp != TIN) { printf("pack %d bits != TIN %d\n", pk.bp, TIN); return 2; }
    }
    mine.swap(mineb);
    (void)put_raw; (void)put_share; (void)po;
#else
    for (int t = 0; t < NR; ++t) {
        put_raw(ans[t].data(), ROWC);
        put_raw(ans[t].data() + ROWC, 16);
        uint8_t mb[4], bb[4];
        for (int x = 0; x < 4; ++x) { mb[x] = (addr[t].first  >> (8 * x)) & 0xFF;
                                      bb[x] = (addr[t].second >> (8 * x)) & 0xFF; }
        put_share(mb, 4);
        put_share(bb, 4);
    }
    put_share(K_mac, 16);
    for (int m = 0; m < L; ++m) put_share(skT[m].data(), 16);
    put_share(rnonce, 16);
    if ((int)mine.size() * 8 != TIN) { printf("pack %zu*8 != TIN %d\n", mine.size(), TIN); return 2; }
#endif

    std::vector<uint8_t> mbuf(TMASK / 8, 0);
    { BitPacker pk(mbuf);
      for (int j = 0; j < K; ++j) pk.put(omask_id[j], ID_BITS);
      pk.put_bytes(omask_cm, 32); }
    std::vector<uint8_t> pbuf(bid, bid + 16);
    pbuf.insert(pbuf.end(), ck, ck + 32);

    auto t_c = Clock::now();
    auto body = [](auto& c, auto sa, auto sb, auto mask, auto pub) {
        using C = std::decay_t<decltype(c)>;
        return VeriCircuit<C>::run_packed(c, sa, sb, mask, pub);
    };
    auto circ = frontend::compile<rec::BitVec<TIN>, rec::BitVec<TIN>,
                                  rec::BitVec<TMASK>, rec::BitVec<TPUB>>(body);
    double compile_ms = ms_since(t_c);

    auto batch = sess.input_batch();
    auto sa = batch.add<BV<TIN>>(ALICE,
        party == ALICE ? bits_of<TIN>(mine.data()) : std::array<bool, TIN>{});
    auto sb = batch.add<BV<TIN>>(BOB,
        party == BOB ? bits_of<TIN>(mine.data()) : std::array<bool, TIN>{});
    auto mk = batch.add<BV<TMASK>>(ALICE,
        party == ALICE ? bits_of<TMASK>(mbuf.data()) : std::array<bool, TMASK>{});
    auto pb = batch.add<BV<TPUB>>(PUBLIC, bits_of<TPUB>(pbuf.data()));
    batch.finish();

    t0 = Clock::now();
    BV<OUTW> blob = sess.run(circ, sa, sb, mk, pb);
    auto rblob = sess.reveal(blob, ALICE);
    double gc_ms = ms_since(t0);
    if (party != ALICE) return 0;
    const auto& bits = rblob.value();

    std::vector<uint32_t> y(K);
    for (int j = 0; j < K; ++j) {
        uint32_t v = 0;
        for (int i = 0; i < ID_BITS; ++i) if (bits[j * ID_BITS + i]) v |= 1u << i;
        y[j] = v ^ omask_id[j];
    }
    uint8_t cm[32];
    for (int i = 0; i < 32; ++i) {
        uint8_t v = 0;
        for (int b = 0; b < 8; ++b) if (bits[K * ID_BITS + i * 8 + b]) v |= 1u << b;
        cm[i] = v ^ omask_cm[i];
    }
    uint8_t cm_hat[32];
#if AUTH_MERKLE

    uint8_t rt_agg[32];
    { std::vector<uint8_t> rin((size_t)L * 32);
      for (int m = 0; m < L; ++m) std::memcpy(&rin[(size_t)m * 32], rt[m].data(), 32);
      sha3o(rin.data(), rin.size(), rt_agg); }
    oracle_cm_rt(y, addr, rnonce, bid, ck,  true, rt_agg, cm_hat);
#else
    oracle_cm(y, addr, rnonce, bid, ck,  true, cm_hat);
#endif
    bool verify_ok = std::memcmp(cm, cm_hat, 32) == 0;

    std::vector<std::vector<uint32_t>> ob(NR, std::vector<uint32_t>(S));
    for (int t = 0; t < NR; ++t)
        bucket_ids(sd, addr[t].first, addr[t].second, ob[t].data());
    std::vector<uint32_t> topk_o = oracle_F(ob);
    bool ann_ok = std::equal(y.begin(), y.end(), topk_o.begin());

    const long merkle_row = ROWC + (long)D * 32 + 4;
    printf("\n=== VeriANN full pipeline (DPF-PIR -> AuthGC) ===\n");
    printf("  l=%d p=%d s=%d k=%d  D=%d (%llu buckets/table)\n",
           L, P, S, K, D, (unsigned long long)N_BUCKETS);
    printf("  n_R=%d  n=%d  M=%d  freq_bits=%d  MAC blocks/row=%d\n",
           NR, NN, MW, FREQ_BITS, MACBLK);
    printf("  row cipher: %s   MAC: LowMC-128 CBC-MAC\n",
#if DEC_AES
           "AES-128-CTR"
#else
           "LowMC-128-CTR"
#endif
    );
    printf("\n  --- index / PIR ---\n");
    printf("    I_auth per server   : %.1f MB  (%d tables x 2^%d x %d B)\n",
           (double)L * N_BUCKETS * ROWB / 1e6, L, D, ROWB);
    printf("    PIR row fetched     : %d B  (C %d || tau 16)\n", ROWB, ROWC);
    printf("    shipped Merkle layer: %ld B  (C %d || path %d || dir/idx 4)"
           "  -> %.2fx more\n", merkle_row, ROWC, D * 32, (double)merkle_row / ROWB);
    printf("    in-circuit SHA3/row : 0   (shipped layer: %d)\n", D + 1);
    printf("    DPF key             : %d B x %d queries = %.1f KB per server\n",
           keylen, NR, (double)keylen * NR / 1024.0);
    printf("    client -> servers   : %.1f KB  (2 x DPF keys + address/nonce shares)\n",
           (2.0 * keylen * NR + 2.0 * (NR * 8 + 16)) / 1024.0);
    printf("\n  --- timing (this host, %d threads) ---\n", omp_get_max_threads());
    printf("    index materialization : %8.1f ms   (%s)\n", build_ms,
           full_build ? "--full-build: every bucket authenticated"
                      : "PRG filler + authenticated probed rows");
    printf("    one authenticated bucket: %6.3f ms  -> full Build(D) = %.0f core-s\n",
           per_bucket_ms, per_bucket_ms * (double)L * N_BUCKETS / 1000.0);
    printf("    PIR eval (all %d queries): %7.1f ms\n", NR, pir_ms);
    printf("    AuthGC compile (ONE-TIME): %6.1f ms\n", compile_ms);
    printf("    AuthGC run (PER QUERY): %8.1f ms\n", gc_ms);
    report_complexity(g_cmp_merge, g_cmp_topk);
    printf("\n  --- Verify ---\n");
    printf("    top-k y      : ");
    for (int j = 0; j < K && j < 6; ++j) printf("%u ", y[j]);
    printf("...\n");
    printf("    plaintext ANN: ");
    for (int j = 0; j < K && j < 6; ++j) printf("%u ", topk_o[j]);
    printf("...\n");
    printf("    y == plaintext ANN result : %s\n", ann_ok ? "YES" : "NO");
    printf("    cm == H_out(y||a||r||bid||ck||1) : %s\n", verify_ok ? "YES" : "NO");
    printf("  RESULT: %s\n", (verify_ok && ann_ok) ? "GOOD!" : "BAD!");
    return (verify_ok && ann_ok) ? 0 : 1;
}

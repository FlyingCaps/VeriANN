#define VERIANN_SH2PC 1
#include "veriann_circuit.h"
#include "emp-tool/circuits/frontend/frontend.h"
#include "emp-tool/circuits/frontend/circuit_fn.h"
#include <chrono>

using Clk = std::chrono::steady_clock;
static double msq(Clk::time_point t) {
    return std::chrono::duration<double, std::milli>(Clk::now() - t).count();
}

struct Pack {
    std::vector<uint8_t> b;
    void put(const uint8_t* p, int n) { b.insert(b.end(), p, p + n); }
    void put_u32(uint32_t v) { for (int i = 0; i < 4; ++i) b.push_back((v >> (8 * i)) & 0xFF); }
};

int main(int argc, char** argv) {
    (void)argc;
    int party = parse_party(argv);
    if (party > BOB) return 0;
    srand(20260726);

    uint8_t bid[16], K_mac[16], ck[32];
    for (int i = 0; i < 16; ++i) { bid[i] = rand_u8(); K_mac[i] = rand_u8(); }
    std::vector<std::array<uint8_t, 16>> skT(L);
    for (int m = 0; m < L; ++m) for (int j = 0; j < 16; ++j) skT[m][j] = rand_u8();
    owner_ck(bid, K_mac, ck, skT.data());

    struct Row { uint32_t m, b; std::vector<uint32_t> ids;
                 std::vector<uint8_t> C; uint8_t tau[16];
                 std::vector<uint8_t> path;
                 uint8_t root[32]; };
    std::vector<Row> row(NR);
    for (int t = 0; t < NR; ++t) {
        row[t].m = (uint32_t)(t / P);
        row[t].b = rand_u32() & ((1u << D) - 1u);
        row[t].ids.resize(S);
        for (int j = 0; j < S; ++j) row[t].ids[j] = (rand_u32() % 4096u) + 1u;
        std::sort(row[t].ids.begin(), row[t].ids.end());
        std::vector<uint8_t> pt(ROWC);
        for (int j = 0; j < S; ++j)
            for (int x = 0; x < 4; ++x) pt[j * 4 + x] = (row[t].ids[j] >> (8 * x)) & 0xFF;
        row[t].C.resize(ROWC);
        owner_enc(skT[row[t].m].data(), row[t].b, pt.data(), row[t].C.data());
        owner_mac(K_mac, bid, row[t].m, row[t].b, row[t].C.data(),
                  skT[row[t].m].data(), row[t].tau);
#if AUTH_MERKLE

        row[t].path.resize((size_t)D * 32);
        for (size_t x = 0; x < row[t].path.size(); ++x) row[t].path[x] = rand_u8();
        {
            std::vector<uint8_t> li(LEAFIN / 8, 0);
            BitPacker pk(li);
            pk.put(0x00, 8);
            pk.put(row[t].b, 32);
            pk.put_bytes(row[t].C.data(), ROWC);
            uint8_t cur[32];
#if LEAF_LOWMC
            veriann::lowmc256::md_dm_oracle(li.data(), LEAFIN, cur);
#else
            sha3o(li.data(), li.size(), cur);
#endif
            for (int lv = 0; lv < D; ++lv) {
                bool d = (row[t].b >> lv) & 1;
                uint8_t h[64];
                const uint8_t* sib = row[t].path.data() + (size_t)lv * 32;
                std::memcpy(h,      d ? sib : cur, 32);
                std::memcpy(h + 32, d ? cur : sib, 32);
#if MERKLE_LOWMC
                veriann::lowmc256::dm512_oracle(h, cur);
#else
                sha3o(h, 64, cur);
#endif
            }
            std::memcpy(row[t].root, cur, 32);
        }
#endif
    }
    uint8_t rnonce[16]; for (int j = 0; j < 16; ++j) rnonce[j] = rand_u8();
    std::vector<uint32_t> omask_id(K); uint8_t omask_cm[32];
    for (int j = 0; j < K; ++j) omask_id[j] = rand_u32();
    for (int j = 0; j < 32; ++j) omask_cm[j] = rand_u8();

    std::vector<uint8_t> fullb((TIN + 7) / 8, 0);
    {
        BitPacker pk(fullb);
        for (int t = 0; t < NR; ++t) {
            pk.put_bytes(row[t].C.data(), ROWC);
#if VERIANN_NO_VERIFY

#elif AUTH_MERKLE
            pk.put_bytes(row[t].path.data(), D * 32);
            for (int lv = 0; lv < D; ++lv) pk.put((row[t].b >> lv) & 1, 1);
#else
            pk.put_bytes(row[t].tau, 16);
#endif
            pk.put(row[t].m, 32);
            pk.put(row[t].b, 32);
        }
        pk.put_bytes(K_mac, 16);
        for (int m = 0; m < L; ++m) pk.put_bytes(skT[m].data(), 16);
        pk.put_bytes(rnonce, 16);
        if (pk.bp != TIN) { printf("pack %d bits != TIN %d\n", pk.bp, TIN); return 2; }
    }

    std::vector<uint8_t> mine(fullb.size());
    for (size_t i = 0; i < fullb.size(); ++i) {
        uint8_t pad = (uint8_t)(0x5A + i * 11);
        mine[i] = (party == ALICE) ? pad : (uint8_t)(pad ^ fullb[i]);
    }

    std::vector<uint8_t> mbuf(TMASK / 8, 0);
    { BitPacker pk(mbuf);
      for (int j = 0; j < K; ++j) pk.put(omask_id[j], ID_BITS);
      pk.put_bytes(omask_cm, 32); }
    Pack mp; mp.b = mbuf;
    Pack pp; pp.put(bid, 16); pp.put(ck, 32);

    auto io = (party == ALICE) ? NetIO::listen(peer_port())
                               : NetIO::connect(peer_ip(), peer_port());

    SH2PCSession sess(io.get(), party);

    auto t_c = Clk::now();
    auto body = [](auto& ctx, auto sa, auto sb, auto mask, auto pub) {
        using C = std::decay_t<decltype(ctx)>;
        return VeriCircuit<C>::run_packed(ctx, sa, sb, mask, pub);
    };
    auto circ = frontend::compile<rec::BitVec<TIN>, rec::BitVec<TIN>,
                                  rec::BitVec<TMASK>, rec::BitVec<TPUB>>(body);
    double compile_ms = msq(t_c);

    auto sa = sess.input<BV<TIN>>(ALICE,
        party == ALICE ? bits_of<TIN>(mine.data()) : std::array<bool, TIN>{});
    auto sb = sess.input<BV<TIN>>(BOB,
        party == BOB ? bits_of<TIN>(mine.data()) : std::array<bool, TIN>{});
    auto mk = sess.input<BV<TMASK>>(ALICE,
        party == ALICE ? bits_of<TMASK>(mp.b.data()) : std::array<bool, TMASK>{});
    auto pb = sess.input<BV<TPUB>>(PUBLIC, bits_of<TPUB>(pp.b.data()));

    auto t_r = Clk::now();
    auto out = frontend::run(sess.ctx(), circ, sa, sb, mk, pb);
    double run_ms = msq(t_r);
    auto t_v = Clk::now();
    auto rblob = sess.reveal(out, ALICE);
    double reveal_ms = msq(t_v);
    if (party != ALICE) return 0;
    const auto& bits = rblob.value();

    std::vector<std::vector<uint32_t>> ob(NR);
    for (int t = 0; t < NR; ++t) ob[t] = row[t].ids;
    std::vector<uint32_t> topk_o = oracle_F(ob);
    std::vector<std::pair<uint32_t, uint32_t>> addrs(NR);
    for (int t = 0; t < NR; ++t) addrs[t] = {row[t].m, row[t].b};
    uint8_t cm_o[32];
#if AUTH_MERKLE
    uint8_t rt_o[32];
    {
        std::vector<uint8_t> ri((size_t)L * 32, 0);
        for (int m = 0; m < L; ++m) {
            uint8_t tr[32]; std::memcpy(tr, row[m * P].root, 32);
            for (int j = 1; j < P; ++j)
                for (int i = 0; i < 32; ++i) tr[i] &= row[m * P + j].root[i];
            std::memcpy(&ri[(size_t)m * 32], tr, 32);
        }
        sha3o(ri.data(), ri.size(), rt_o);
    }
    oracle_cm_rt(topk_o, addrs, rnonce, bid, ck, true, rt_o, cm_o);
#else
    oracle_cm(topk_o, addrs, rnonce, bid, ck, true, cm_o);
#endif
#if VERIANN_MERKLE_ONLY
    std::vector<uint8_t> out_o(OUTW / 8, 0);
    for (int i = 0; i < 32; ++i) out_o[i] = (uint8_t)(rt_o[i] ^ omask_cm[i]);
#elif VERIANN_NO_VERIFY
    std::vector<uint8_t> out_o(OUTW / 8, 0);
    { BitPacker pk(out_o);
      for (int j = 0; j < K; ++j) pk.put(topk_o[j] ^ omask_id[j], ID_BITS); }
#else
    std::vector<uint8_t> out_o(OUTW / 8, 0);
    { BitPacker pk(out_o);
      for (int j = 0; j < K; ++j) pk.put(topk_o[j] ^ omask_id[j], ID_BITS);
      for (int i = 0; i < 32; ++i) pk.put((uint8_t)(cm_o[i] ^ omask_cm[i]), 8); }
#endif
    uint8_t out_gc[OUTW / 8];
    { bool tb[OUTW]; for (int i = 0; i < OUTW; ++i) tb[i] = bits[i];
      bytes_of(tb, OUTW, out_gc); }
    bool ok = std::memcmp(out_gc, out_o.data(), OUTW / 8) == 0;

    printf("\n=== VeriANN SEMI-HONEST (w/o Verif.), COMPILED REPLAY  (l=%d p=%d s=%d k=%d) ===\n", L, P, S, K);
    size_t nand = 0, nxor = 0;
    for (const auto& g : circ.program().gates) { if (g.is_and()) ++nand; else if (g.is_xor()) ++nxor; }
    printf("  ands= %zu xors= %zu\n", nand, nxor);
    printf("  program: %zu gates, %u inputs, %zu outputs\n",
           circ.program().gates.size(), circ.program().num_inputs,
           circ.program().outputs.size());
    printf("  packed input: TIN=%d TMASK=%d TPUB=%d bits\n", TIN, TMASK, TPUB);
    printf("  compile (ONE-TIME, per circuit config) : %9.0f ms\n", compile_ms);
    printf("  run     (PER QUERY, no offline phase)   : %9.0f ms\n", run_ms);
    printf("  reveal                                 : %9.0f ms\n", reveal_ms);
    printf("  blob (%d bytes): %s\n", OUTW / 8, ok ? "MATCH" : "MISMATCH");
    printf("  RESULT: %s\n", ok ? "GOOD!" : "BAD!");
    return ok ? 0 : 1;
}

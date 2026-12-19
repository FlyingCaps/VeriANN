#ifndef TRIPLE_POOL_H__
#define TRIPLE_POOL_H__
#include "emp-ag2pc/backend/helper.h"
#include "emp-ag2pc/backend/secure_wires.h"
#include "emp-ag2pc/backend/profiling.h"
#include "emp-tool/runtime/io/net_io_channel.h"
#include "emp-tool/runtime/crypto/mitccrh.h"
#include "emp-tool/runtime/crypto/prp.h"
#include "emp-ot/ot_extension/iknp.h"
#include "emp-ot/ot_extension/ferret/ferret.h"
#include "emp-ot/ot_extension/ferret/silent_ferret.h"
#include "emp-ot/ot_extension/softspoken/softspoken.h"
#include <atomic>
#include <cmath>
#include <memory>
#include <thread>

using namespace emp;

using OTExt = emp::SilentFerret;

class TriplePool {
public:
  ThreadPool *pool;
  int party;

  int ssp;

  NetIO *io, *sib, *send_io, *recv_io;

  PRG prg;
  std::unique_ptr<OTExt> abit1, abit2;
  NetIO *io_abit1, *io_abit2;
  block Delta;

  bool cots_minted_since_check_ = false;

  TriplePool(NetIO *io, NetIO *sib, ThreadPool *pool, int party, int ssp = 40)
      : pool(pool), party(party), ssp(ssp), io(io), sib(sib),
        send_io(party == 1 ? io : sib), recv_io(party == 1 ? sib : io) {
    init_abit_();
  }

  ~TriplePool() {
    parallel_abit_([](OTExt *abit, NetIO *io) { abit->end(); io->flush(); });
  }

  template <typename F>
  void parallel_abit_(F per_abit) {
    std::vector<future<void>> res;
    res.push_back(pool->enqueue([this, per_abit]() { per_abit(abit1.get(), io_abit1); }));
    res.push_back(pool->enqueue([this, per_abit]() { per_abit(abit2.get(), io_abit2); }));
    joinNclean(res);
  }

  void init_abit_() {
    if (!io->fs_enabled())  io->enable_fs( party == 1);
    if (!sib->fs_enabled()) sib->enable_fs( party == 1);

    bool tmp[128];
    prg.random_bool(tmp, 128);
    tmp[0] = true;
    tmp[1] = (party == 1);
    io_abit1 = OTExt::kSenderSendsOnExtend ? send_io : recv_io;
    io_abit2 = OTExt::kSenderSendsOnExtend ? recv_io : send_io;
    abit1 = std::make_unique<OTExt>(ALICE, io_abit1);
    abit2 = std::make_unique<OTExt>(BOB,   io_abit2);
    abit1->set_delta(tmp);
    Delta = abit1->Delta;

    parallel_abit_([](OTExt *abit, NetIO *io) { abit->begin(); io->flush(); });
  }

  void gen_cot_shares(block *mac, block *key, int count) {
#ifdef AG2PC_PROFILE
    int64_t _cot0 = io_count(send_io, recv_io);
    uint64_t _ct0 = tp_now_ns();
#endif
    cots_minted_since_check_ = true;
    std::vector<future<void>> res;
    res.push_back(pool->enqueue([this, key, count]() {
      abit1->next_n(key, count);
      io_abit1->flush();
    }));
    res.push_back(pool->enqueue([this, mac, count]() {
      abit2->next_n(mac, count);
      io_abit2->flush();
    }));
    joinNclean(res);
#ifdef AG2PC_PROFILE
    g_tp_cot_ns += tp_now_ns() - _ct0;
    g_ag2pc_cot_bytes += (uint64_t)(io_count(send_io, recv_io) - _cot0);
#endif
  }

  void flush_cot_check() {
    cots_minted_since_check_ = false;
    parallel_abit_([](OTExt *abit, NetIO *io) {
      abit->end(); io->flush(); abit->begin();
    });
  }

  void maybe_flush_cot_check() {
    if (cots_minted_since_check_) flush_cot_check();
  }

  void draw(int n, AShareBundleVec &out_bundle) {
    BlockVec tmac(n), tkey(n);
    gen_cot_shares(tmac.data(), tkey.data(), n);
    out_bundle.resize(n);
    for (int i = 0; i < n; ++i) {
      out_bundle[i].mac = tmac[i];
      out_bundle[i].key = tkey[i];
    }
  }

  int get_bucket_size(int size) const {
    size = std::max(size, 1024);
    const double log2_L = std::log2((double)size);
    int B = 2;
    while (log2_L * (B - 1) <= (double)ssp) ++B;
    return B;
  }

  void leaky_and_halfgate(block *mac, block *key, int L,
                          MITCCRH<8> &gmitc, MITCCRH<8> &emitc, Hash &feq) {
    BlockVec Sout(L);
    std::vector<future<void>> res;
#ifdef AG2PC_PROFILE
    uint64_t _hg0 = tp_now_ns();
#endif

    res.push_back(pool->enqueue([&, this]() {
      block pad[16], g8[8];
      for (int k0 = 0; k0 < L; k0 += 8) {
        int batch = std::min(8, L - k0);
        for (int j = 0; j < 8; ++j) {
          block kk = (j < batch) ? key[k0 + j] : zero_block;
          pad[2 * j] = kk;
          pad[2 * j + 1] = kk ^ Delta;
        }
        gmitc.hash<8, 2>(pad);
        for (int j = 0; j < batch; ++j) {
          int k = k0 + j;
          block C = (select_mask[LSB(mac[L + k])] & Delta) ^ key[L + k] ^ mac[L + k];
          g8[j] = pad[2 * j] ^ pad[2 * j + 1] ^ C;
        }
        send_io->send_data(g8, (size_t)batch * sizeof(block));
      }
      send_io->flush();
    }));
    res.push_back(pool->enqueue([&, this]() {
      block pad[16], w8[8];
      for (int k0 = 0; k0 < L; k0 += 8) {
        int batch = std::min(8, L - k0);
        recv_io->recv_data(w8, (size_t)batch * sizeof(block));
        for (int j = 0; j < 8; ++j) {
          pad[2 * j]     = (j < batch) ? mac[k0 + j] : zero_block;
          pad[2 * j + 1] = (j < batch) ? key[k0 + j] : zero_block;
        }
        emitc.hash<8, 2>(pad);
        for (int j = 0; j < batch; ++j) {
          int k = k0 + j;
          block HM = pad[2 * j], HK = pad[2 * j + 1];
          block E = HM ^ (w8[j] & select_mask[LSB(mac[k])]);
          block C = (select_mask[LSB(mac[L + k])] & Delta) ^ key[L + k] ^ mac[L + k];
          Sout[k] = HK ^ E ^ key[2 * L + k] ^ mac[2 * L + k]
                  ^ (C & select_mask[LSB(mac[k])])
                  ^ (Delta & select_mask[LSB(mac[2 * L + k])]);
        }
      }
    }));
    joinNclean(res);
#ifdef AG2PC_PROFILE
    g_tp_hg_ns += tp_now_ns() - _hg0;
    uint64_t _so0 = tp_now_ns();
#endif

    std::vector<unsigned char> s_me(L), s_peer(L);
    for (int k = 0; k < L; ++k) s_me[k] = LSB1(Sout[k]);
    res.push_back(pool->enqueue([&, this]() {
      send_io->send_bool((const bool *)s_me.data(), L);
      send_io->flush();
    }));
    res.push_back(pool->enqueue([&, this]() {
      recv_io->recv_bool((bool *)s_peer.data(), L);
    }));
    joinNclean(res);
    {
      block dxor = Delta ^ bit0_mask;
      for (int k = 0; k < L; ++k) {
        unsigned char d = (s_me[k] != s_peer[k]);
        block mask_s = select_mask[d];
        if (party == 1) {
          mac[2 * L + k] = mac[2 * L + k] ^ (bit0_mask & mask_s);
        } else {
          key[2 * L + k] = key[2 * L + k] ^ (dxor & mask_s);
        }
        Sout[k] = Sout[k] ^ (Delta & mask_s);
      }
    }
#ifdef AG2PC_PROFILE
    g_tp_sopen_ns += tp_now_ns() - _so0;
    uint64_t _fq0 = tp_now_ns();
#endif

    feq.put(Sout.data(), (size_t)L * sizeof(block));
#ifdef AG2PC_PROFILE
    g_tp_feq_ns += tp_now_ns() - _fq0;
#endif
  }

  void bucket_one_layer(block *am, block *ak,
                        const block *lm, const block *lk,
                        int L, int r) {
#ifdef AG2PC_PROFILE
    uint64_t _b0 = tp_now_ns();
#endif
    std::vector<unsigned char> d_me(L), d_peer(L);
    const int cut = L - r;
    for (int i = 0; i < L; ++i) {
      int src = (i < cut) ? i + r : i + r - L;
      am[i]         = am[i]         ^ lm[src];
      am[2 * L + i] = am[2 * L + i] ^ lm[2 * L + src];
      ak[i]         = ak[i]         ^ lk[src];
      ak[2 * L + i] = ak[2 * L + i] ^ lk[2 * L + src];
      d_me[i] = LSB(am[L + i]) ^ LSB(lm[L + src]);
    }
    std::vector<future<void>> res;
    res.push_back(pool->enqueue([&, this]() {
      send_io->send_bool((const bool *)d_me.data(), L);
      send_io->flush();
    }));
    res.push_back(pool->enqueue([&, this]() {
      recv_io->recv_bool((bool *)d_peer.data(), L);
    }));
    joinNclean(res);
    for (int i = 0; i < L; ++i) {
      int src = (i < cut) ? i + r : i + r - L;
      block m = select_mask[(unsigned char)(d_me[i] ^ d_peer[i])];
      am[2 * L + i] = am[2 * L + i] ^ (lm[src] & m);
      ak[2 * L + i] = ak[2 * L + i] ^ (lk[src] & m);
    }
#ifdef AG2PC_PROFILE
    g_tp_bkt_ns += tp_now_ns() - _b0;
#endif
  }

  void layered_bucket_into_acc(block *am, block *ak, int B,
                               int L, MITCCRH<8> &gmitc, MITCCRH<8> &emitc,
                               Hash &feq) {
    BlockVec sac_mac((size_t)3 * L), sac_key((size_t)3 * L);
    for (int k = 0; k < B - 1; ++k) {
      gen_cot_shares(sac_mac.data(), sac_key.data(), 3 * L);
      leaky_and_halfgate(sac_mac.data(), sac_key.data(), L, gmitc, emitc, feq);

      block S = RO("AG2PC RO", zero_block)
                    .absorb(io->get_digest()).absorb(sib->get_digest()).squeeze_block();
      uint32_t raw;
      { PRG prg2(&S); prg2.random_data_unaligned(&raw, sizeof(uint32_t)); }
      int r_k = (int)(raw % (uint32_t)L);
      bucket_one_layer(am, ak, sac_mac.data(), sac_key.data(), L, r_k);
    }
  }

  void compute_inplace(const AShareBundleVec &rep_a, const AShareBundleVec &rep_b,
                       int num_ands, AShareBundleVec &out_sigma) {
    out_sigma.clear();
    if (num_ands == 0) return;
    const int B = get_bucket_size(num_ands);
    const int L = num_ands;
    const block pair_seed = makeBlock((uint64_t)std::min(party, 3 - party),
                                      (uint64_t)std::max(party, 3 - party));
    MITCCRH<8> gmitc, emitc;
    gmitc.setS(pair_seed);
    emitc.setS(pair_seed);
    AG2PC_TP_BEGIN();
#ifdef AG2PC_PROFILE
    g_tp_cot_ns = g_tp_hg_ns = 0;
    g_tp_sopen_ns = g_tp_feq_ns = g_tp_bkt_ns = 0;
#endif

    BlockVec acc_mac((size_t)3 * L), acc_key((size_t)3 * L);
    for (int i = 0; i < L; ++i) {
      acc_mac[i]     = rep_a[i].mac;  acc_key[i]     = rep_a[i].key;
      acc_mac[L + i] = rep_b[i].mac;  acc_key[L + i] = rep_b[i].key;
    }

    Hash feq;
    gen_cot_shares(acc_mac.data() + 2 * L, acc_key.data() + 2 * L, L);
    leaky_and_halfgate(acc_mac.data(), acc_key.data(), L, gmitc, emitc, feq);
    AG2PC_TP("in-place layer 0 (rep + r + leaky)");
    layered_bucket_into_acc(acc_mac.data(), acc_key.data(), B, L, gmitc, emitc, feq);
    AG2PC_TP("sacrifice layers + bucket");

    {
#ifdef AG2PC_PROFILE
      uint64_t _fq = tp_now_ns();
#endif
      char Dme[Hash::DIGEST_SIZE]; feq.digest(Dme);
      feq_check(io, party, Dme, "LaAND F_eq: leaky-AND check failed");
#ifdef AG2PC_PROFILE
      g_tp_feq_ns += tp_now_ns() - _fq;
#endif
    }
    AG2PC_TP("F_eq (batched)");

    std::vector<unsigned char> xb_me(L), yb_me(L), xb_pe(L), yb_pe(L);
    for (int i = 0; i < L; ++i) {
      xb_me[i] = (unsigned char)(LSB(rep_a[i].mac) ^ LSB(acc_mac[i]));
      yb_me[i] = (unsigned char)(LSB(rep_b[i].mac) ^ LSB(acc_mac[L + i]));
    }
    {
      std::vector<future<void>> res;
      res.push_back(pool->enqueue([&, this]() {
        send_io->send_bool((const bool *)xb_me.data(), L);
        send_io->send_bool((const bool *)yb_me.data(), L);
        send_io->flush();
      }));
      res.push_back(pool->enqueue([&, this]() {
        recv_io->recv_bool((bool *)xb_pe.data(), L);
        recv_io->recv_bool((bool *)yb_pe.data(), L);
      }));
      joinNclean(res);
    }
    out_sigma.resize(L);
    {
      block dxor = Delta ^ bit0_mask;
      for (int i = 0; i < L; ++i) {
        unsigned char xb = xb_me[i] ^ xb_pe[i];
        unsigned char yb = yb_me[i] ^ yb_pe[i];
        AShareBundle &sb = out_sigma[i];
        sb.mac = acc_mac[2 * L + i] ^ (select_mask[xb] & acc_mac[L + i])
                                    ^ (select_mask[yb] & acc_mac[i]);
        sb.key = acc_key[2 * L + i] ^ (select_mask[xb] & acc_key[L + i])
                                    ^ (select_mask[yb] & acc_key[i]);
        block both = select_mask[xb & yb];
        if (party != 1) sb.key = sb.key ^ (both & dxor);
        else            sb.mac = sb.mac ^ (both & bit0_mask);
      }
    }
    AG2PC_TP("a-side reconcile (sigma)");
#ifdef AG2PC_PROFILE
    if (party == 1) {
      auto ms = [](uint64_t ns) { return ns / 1e6; };
      printf("[ag2pc-tp]   -- inplace_triples breakdown (B=%d layers) --\n", B);
      printf("[ag2pc-tp]     COT extend       %8.1f ms  (%llu B)\n",
             ms(g_tp_cot_ns), (unsigned long long)g_ag2pc_cot_bytes);
      printf("[ag2pc-tp]     half-gate join   %8.1f ms\n", ms(g_tp_hg_ns));
      printf("[ag2pc-tp]     s-open + combine %8.1f ms\n", ms(g_tp_sopen_ns));
      printf("[ag2pc-tp]     F_eq             %8.1f ms\n", ms(g_tp_feq_ns));
      printf("[ag2pc-tp]     bucket layers    %8.1f ms\n", ms(g_tp_bkt_ns));
    }
#endif
  }

};
#endif

#ifndef EMP_AG2PC_LAYERED_H__
#define EMP_AG2PC_LAYERED_H__

#include "emp-tool/runtime/runtime.h"
#include "emp-tool/ir/program.h"
#include "emp-ag2pc/backend/run_state.h"
#include "emp-ag2pc/backend/secure_wires.h"
#include "emp-ag2pc/backend/triple_pool.h"
#include "emp-ag2pc/backend/helper.h"
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <vector>
#include <deque>
#include <chrono>
#include <cstdio>
#include <climits>

#ifdef _OPENMP
#include <omp.h>
#endif

namespace emp {
namespace ag2pc_detail {

inline double ag2pc_now_ms() {
  return std::chrono::duration<double, std::milli>(
             std::chrono::steady_clock::now().time_since_epoch()).count();
}

inline bool light_online_enabled() {
  static const bool on = [] {
    const char* e = std::getenv("AG2PC_LIGHT_ONLINE");
    return e != nullptr && e[0] != '0' && e[0] != '\0';
  }();
  return on;
}

inline bool layered_enabled() {
  static const bool on = [] {
    const char* e = std::getenv("AG2PC_LAYERED");
    return e != nullptr && e[0] != '0' && e[0] != '\0';
  }();
  return on;
}

struct LayeredPlan {
  int num_inputs = 0;
  int num_wires  = 0;
  int num_ands   = 0;
  int num_levels = 0;
  std::vector<uint32_t> order;
  std::vector<int>      lvl_start;
  std::vector<int>      and_of;
  std::vector<uint32_t> consts;

  std::vector<int>      phys;
  int                   num_slots = 0;
};

inline void verify_layered_plan(const circuit::BooleanProgram& p, const LayeredPlan& lp);

inline LayeredPlan build_layered_plan(const circuit::BooleanProgram& p) {
  LayeredPlan lp;
  const auto& gs = p.gates;
  const int ni = (int)p.num_inputs;
  const size_t NG = gs.size();
  lp.num_inputs = ni;
  lp.num_wires  = ni + (int)NG;
  lp.and_of.assign(NG, -1);

  std::vector<int>  last_use((size_t)lp.num_wires, -1);
  std::vector<char> persist((size_t)lp.num_wires, 0);
  for (int i = 0; i < ni; ++i) persist[i] = 1;
  {
    int gi = 0, na = 0;
    for (size_t i = 0; i < NG; ++i) {
      const auto& g = gs[i];
      const size_t id = (size_t)ni + i;
      if (g.is_const()) { persist[id] = 0; continue; }
      persist[id] = g.is_and() ? 1 : 0;
      last_use[g.in0] = gi;
      if (!g.is_not()) last_use[g.in1] = gi;
      ++gi;
      if (g.is_and()) lp.and_of[i] = na++;
    }
    lp.num_ands = na;
  }
  for (uint32_t w : p.outputs) if (w < (uint32_t)lp.num_wires) persist[w] = 1;

  lp.phys.assign((size_t)lp.num_wires, -1);
  for (int i = 0; i < ni; ++i) lp.phys[i] = i;
  lp.num_slots = ni;

  std::vector<int> lvl((size_t)lp.num_wires, 0);
  std::vector<int> reader_lvl((size_t)ni + 1, 0);

  const int RESERVE = light_online_enabled() ? INT_MAX : [] {
    const char* e = std::getenv("AG2PC_SLOT_RESERVE");
    return e ? atoi(e) : 0;
  }();

  const bool decouple = [] {
    const char* e = std::getenv("AG2PC_DECOUPLE");
    return e != nullptr && e[0] != '0' && e[0] != '\0';
  }();
#ifdef _OPENMP
  if (decouple) omp_set_num_threads(1);
#endif
  std::deque<int> freelist;
  int maxlvl = 0, gi = 0;

  auto alloc_slot = [&](size_t id) {
    int slot;
    if (!persist[id] && (int)freelist.size() > RESERVE) { slot = freelist.front(); freelist.pop_front(); }
    else { slot = lp.num_slots++; if ((int)reader_lvl.size() < lp.num_slots) reader_lvl.resize((size_t)lp.num_slots, 0); }
    lp.phys[id] = slot;
    return slot;
  };
  auto free_if_dead = [&](uint32_t w) {
    if (!persist[w] && last_use[w] == gi) freelist.push_back(lp.phys[w]);
  };

  for (size_t i = 0; i < NG; ++i) {
    const auto& g = gs[i];
    const size_t id = (size_t)ni + i;
    if (g.is_const()) { lp.consts.push_back((uint32_t)i); alloc_slot(id); lvl[id] = 0; continue; }

    int l = 1 + (g.is_not() ? lvl[g.in0] : std::max(lvl[g.in0], lvl[g.in1]));

    const int slot = alloc_slot(id);
    if (decouple) {
      l = 1;
    } else {

      static const bool truedepth = getenv("AG2PC_TRUE_DEPTH") != nullptr;
      if (!truedepth) l = std::max(l, reader_lvl[slot] + 1);
    }
    lvl[id] = l;
    if (l > maxlvl) maxlvl = l;

    reader_lvl[lp.phys[g.in0]] = std::max(reader_lvl[lp.phys[g.in0]], l);
    if (!g.is_not()) reader_lvl[lp.phys[g.in1]] = std::max(reader_lvl[lp.phys[g.in1]], l);
    reader_lvl[slot] = 0;

    free_if_dead(g.in0);
    if (!g.is_not() && g.in1 != g.in0) free_if_dead(g.in1);
    ++gi;
  }
  lp.num_levels = maxlvl;

  std::vector<int> cnt((size_t)maxlvl + 2, 0);
  for (size_t i = 0; i < NG; ++i)
    if (!gs[i].is_const()) cnt[lvl[(size_t)ni + i] + 1]++;
  for (size_t l = 1; l < cnt.size(); ++l) cnt[l] += cnt[l - 1];
  lp.lvl_start = cnt;
  lp.order.resize(cnt.back());
  std::vector<int> cur = cnt;
  for (size_t i = 0; i < NG; ++i)
    if (!gs[i].is_const()) lp.order[cur[lvl[(size_t)ni + i]]++] = (uint32_t)i;
  if (const char* e = std::getenv("AG2PC_LAYERED_VERIFY"); e && e[0] != '0' && e[0] != '\0')
    verify_layered_plan(p, lp);

  return lp;
}

inline void verify_layered_plan(const circuit::BooleanProgram& p, const LayeredPlan& lp) {
  const auto& gs = p.gates;
  const int ni = lp.num_inputs;
  std::vector<int> occupant((size_t)lp.num_slots, -1);
  for (int i = 0; i < ni; ++i) occupant[i] = i;
  for (uint32_t gi : lp.consts) occupant[lp.phys[(size_t)ni + gi]] = ni + (int)gi;

  std::vector<int> read_here((size_t)lp.num_slots, -1);
  long bad_read = 0, bad_war = 0;
  for (int l = 1; l <= lp.num_levels; ++l) {
    const int b = lp.lvl_start[l], e = lp.lvl_start[l + 1];
    for (int t = b; t < e; ++t) {
      const uint32_t gi = lp.order[t];
      const auto& g = gs[gi];
      auto chk = [&](uint32_t w) {
        if (occupant[lp.phys[w]] != (int)w) {
          if (bad_read++ == 0)
            fprintf(stderr, "[layered-verify] level %d gate %u reads wire %u in slot %d, "
                            "but slot holds wire %d\n", l, gi, w, lp.phys[w], occupant[lp.phys[w]]);
        }
        read_here[lp.phys[w]] = l;
      };
      chk(g.in0);
      if (!g.is_not()) chk(g.in1);
    }
    for (int t = b; t < e; ++t) {
      const uint32_t gi = lp.order[t];
      const size_t id = (size_t)ni + gi;
      const int s = lp.phys[id];
      if (read_here[s] == l && occupant[s] != (int)id) {
        if (bad_war++ == 0)
          fprintf(stderr, "[layered-verify] level %d gate %u writes slot %d that is READ at the "
                          "same level (previous occupant %d)\n", l, gi, s, occupant[s]);
      }
      occupant[s] = (int)id;
    }
  }
  fprintf(stderr, "[layered-verify] %d levels, %d slots: %ld stale reads, %ld WAR violations -> %s\n",
          lp.num_levels, lp.num_slots, bad_read, bad_war,
          (bad_read == 0 && bad_war == 0) ? "SCHEDULE OK" : "SCHEDULE BROKEN");
}

inline void layered_prepare_state(AG2PCRunState& st, const LayeredPlan& lp) {
  st.num_wires = lp.num_wires;
  st.num_ands  = lp.num_ands;
  st.num_slots = lp.num_slots;
  st.phys      = lp.phys;
  st.last_use.assign((size_t)lp.num_wires, -1);
  st.persist.assign((size_t)lp.num_wires, 1);
}

inline void layered_slotmask(AG2PCRunState& st, const circuit::BooleanProgram& p,
                             const LayeredPlan& lp, TriplePool* fpre) {
  const auto& gs = p.gates;
  const int ni = lp.num_inputs;

  st.wire_slot.resize((size_t)lp.num_slots);
  st.mask_input.resize((size_t)lp.num_slots);
  st.rep_a.resize((size_t)std::max(1, lp.num_ands));
  st.rep_b.resize((size_t)std::max(1, lp.num_ands));

  AShareBundleVec lg;
  if (lp.num_ands > 0) fpre->draw(lp.num_ands, lg);

  for (uint32_t gi : lp.consts) {
    st.wire_slot[st.phys[(size_t)ni + gi]] = AShareBundle{};
    st.mask_input[st.phys[(size_t)ni + gi]] = (gs[gi].op == circuit::Op::Const1) ? 1 : 0;
  }

  for (int l = 1; l <= lp.num_levels; ++l) {
    const int b = lp.lvl_start[l], e = lp.lvl_start[l + 1];
    #pragma omp parallel for schedule(static)
    for (int t = b; t < e; ++t) {
      const uint32_t gi = lp.order[t];
      const auto& g = gs[gi];
      const size_t id = (size_t)ni + gi;
      if (g.is_and()) {
        const int ai = lp.and_of[gi];
        st.rep_a[ai] = st.wire_slot[st.phys[g.in0]];
        st.rep_b[ai] = st.wire_slot[st.phys[g.in1]];
        st.wire_slot[st.phys[id]] = lg[ai];
        st.mask_input[st.phys[id]] = 0;
      } else if (g.is_not()) {
        st.wire_slot[st.phys[id]] = st.wire_slot[st.phys[g.in0]];
        st.mask_input[st.phys[id]] = 0;
      } else {
        AShareBundle r;
        r.mac = st.wire_slot[st.phys[g.in0]].mac ^ st.wire_slot[st.phys[g.in1]].mac;
        r.key = st.wire_slot[st.phys[g.in0]].key ^ st.wire_slot[st.phys[g.in1]].key;
        st.wire_slot[st.phys[id]] = r;
        st.mask_input[st.phys[id]] = 0;
      }
    }
  }
  st.sigma.resize((size_t)std::max(1, st.num_ands));
  if (st.party == 1) st.label_slot.resize((size_t)st.num_slots);
  else               st.eval_slot.resize((size_t)st.num_slots);
}

struct LocalMITC {
  MITCCRH<8> m;
  explicit LocalMITC(block start) { m.start_point = start; m.scheduled_bucket = ~0ull; }
  void bucket_for(int ai) {
    const uint64_t want = (uint64_t)ai >> 3;
    if (m.scheduled_bucket != want) m.renew_ks((uint64_t)ai & ~7ull);
    m.key_used = 0;
  }
};

inline void layered_garble(AG2PCRunState& st, const circuit::BooleanProgram& p,
                           const LayeredPlan& lp, NetIO* send_io) {
  const auto& gs = p.gates;
  const int ni = lp.num_inputs;
  const int na = lp.num_ands;

  const double t_begin = ag2pc_now_ms();
  BlockVec G((size_t)std::max(1, 2 * na));
  std::vector<unsigned char> bbit((size_t)std::max(1, na), 0);

  for (uint32_t gi : lp.consts) {
    const size_t id = (size_t)ni + gi;
    st.wire_slot[st.phys[id]] = AShareBundle{};
    st.label_slot[st.phys[id]] = (gs[gi].op == circuit::Op::Const1) ? st.Delta : zero_block;
  }

  const bool light = light_online_enabled();
  const block S = st.mitc.start_point;
  for (int l = 1; l <= lp.num_levels; ++l) {
    const int b = lp.lvl_start[l], e = lp.lvl_start[l + 1];
    #pragma omp parallel
    {
      LocalMITC lm(S);
      #pragma omp for schedule(static)
      for (int t = b; t < e; ++t) {
        const uint32_t gi = lp.order[t];
        const auto& g = gs[gi];
        const size_t id = (size_t)ni + gi;
        if (g.is_xor()) {
          if (!light) {
            AShareBundle sh;
            sh.mac = st.wire_slot[st.phys[g.in0]].mac ^ st.wire_slot[st.phys[g.in1]].mac;
            sh.key = st.wire_slot[st.phys[g.in0]].key ^ st.wire_slot[st.phys[g.in1]].key;
            st.wire_slot[st.phys[id]] = sh;
          }
          st.label_slot[st.phys[id]] = st.label_slot[st.phys[g.in0]] ^ st.label_slot[st.phys[g.in1]];
        } else if (g.is_not()) {
          if (!light) st.wire_slot[st.phys[id]] = st.wire_slot[st.phys[g.in0]];
          st.label_slot[st.phys[id]] = st.label_slot[st.phys[g.in0]] ^ st.Delta;
        } else {
          const int ai = lp.and_of[gi];
          const uint32_t in0 = g.in0, in1 = g.in1;
          block ml_a0 = st.label_slot[st.phys[in0]], ml_a1 = ml_a0 ^ st.Delta;
          block ml_b0 = st.label_slot[st.phys[in1]], ml_b1 = ml_b0 ^ st.Delta;
          block buf[4] = {ml_a0, ml_a1, ml_b0, ml_b1};
          lm.bucket_for(ai);
          lm.m.template hash_cir<1, 4>(buf);

          const AShareBundle& wb_in0 = st.wire_slot[st.phys[in0]];
          const AShareBundle& wb_in1 = st.wire_slot[st.phys[in1]];
          const AShareBundle& wb_out = st.wire_slot[st.phys[id]];
          const AShareBundle& sb     = st.sigma[ai];

          block sumK_a = wb_in0.key, sumK_b = wb_in1.key;
          block sumK_ab = sb.key,    sumK_g = wb_out.key;
          block la_dot  = select_mask[LSB(wb_in0.mac)] & st.Delta;
          block lb_dot  = select_mask[LSB(wb_in1.mac)] & st.Delta;
          block lab_dot = select_mask[LSB(sb.mac)]     & st.Delta;
          block lg_dot  = select_mask[LSB(wb_out.mac)] & st.Delta;

          block G0 = buf[0] ^ buf[1] ^ sumK_b ^ lb_dot;
          block G1 = buf[2] ^ buf[3] ^ ml_a0 ^ sumK_a ^ la_dot;
          block ml_g0 = buf[0] ^ buf[2] ^ sumK_ab ^ lab_dot ^ sumK_g ^ lg_dot;

          st.label_slot[st.phys[id]] = ml_g0;
          G[(size_t)2 * ai]     = G0;
          G[(size_t)2 * ai + 1] = G1;
          bbit[(size_t)ai] = (unsigned char)LSB1(ml_g0);
        }
      }
    }
  }

  const double t_compute = ag2pc_now_ms() - t_begin;

  const double t_send0 = ag2pc_now_ms();
  constexpr int kBatch = 1 << 16;
  for (int base = 0; base < na; base += kBatch) {
    const int n = std::min(kBatch, na - base);
    send_io->send_data(G.data() + (size_t)2 * base, (size_t)2 * n * sizeof(block));
    send_io->send_data(bbit.data() + base, (size_t)n);
    send_io->flush();
  }
  fprintf(stderr, "[ag2pc-split] garbler: garble %.1f ms | send G %.1f ms\n",
          t_compute, ag2pc_now_ms() - t_send0);
}

inline void layered_evaluate(AG2PCRunState& st, const circuit::BooleanProgram& p,
                             const LayeredPlan& lp, NetIO* recv_io) {
  const auto& gs = p.gates;
  const int ni = lp.num_inputs;
  const int na = lp.num_ands;

  const double t_recv0 = ag2pc_now_ms();
  BlockVec G((size_t)std::max(1, 2 * na));
  std::vector<unsigned char> bbit((size_t)std::max(1, na), 0);
  constexpr int kBatch = 1 << 16;
  for (int base = 0; base < na; base += kBatch) {
    const int n = std::min(kBatch, na - base);
    recv_io->recv_data(G.data() + (size_t)2 * base, (size_t)2 * n * sizeof(block));
    recv_io->recv_data(bbit.data() + base, (size_t)n);
  }
  const double t_recv = ag2pc_now_ms() - t_recv0;
  const double t_eval0 = ag2pc_now_ms();

  for (uint32_t gi : lp.consts) {
    const size_t id = (size_t)ni + gi;
    st.wire_slot[st.phys[id]] = AShareBundle{};
    st.eval_slot[st.phys[id]] = zero_block;
    st.mask_input[st.phys[id]] = (gs[gi].op == circuit::Op::Const1) ? 1 : 0;
  }

  const bool light = light_online_enabled();
  const block S = st.mitc.start_point;
  for (int l = 1; l <= lp.num_levels; ++l) {
    const int b = lp.lvl_start[l], e = lp.lvl_start[l + 1];
    #pragma omp parallel
    {
      LocalMITC lm(S);
      #pragma omp for schedule(static)
      for (int t = b; t < e; ++t) {
        const uint32_t gi = lp.order[t];
        const auto& g = gs[gi];
        const size_t id = (size_t)ni + gi;
        if (g.is_xor()) {
          if (!light) {
            AShareBundle sh;
            sh.mac = st.wire_slot[st.phys[g.in0]].mac ^ st.wire_slot[st.phys[g.in1]].mac;
            sh.key = st.wire_slot[st.phys[g.in0]].key ^ st.wire_slot[st.phys[g.in1]].key;
            st.wire_slot[st.phys[id]] = sh;
          }
          st.eval_slot[st.phys[id]]  = st.eval_slot[st.phys[g.in0]] ^ st.eval_slot[st.phys[g.in1]];
          st.mask_input[st.phys[id]] = st.mask_input[st.phys[g.in0]] ^ st.mask_input[st.phys[g.in1]];
        } else if (g.is_not()) {
          if (!light) st.wire_slot[st.phys[id]] = st.wire_slot[st.phys[g.in0]];
          st.eval_slot[st.phys[id]]  = st.eval_slot[st.phys[g.in0]];
          st.mask_input[st.phys[id]] = st.mask_input[st.phys[g.in0]] ^ 1;
        } else {
          const int ai = lp.and_of[gi];
          const uint32_t in0 = g.in0, in1 = g.in1;
          const bool La = st.mask_input[st.phys[in0]], Lb = st.mask_input[st.phys[in1]];
          const AShareBundle& wb_in0 = st.wire_slot[st.phys[in0]];
          const AShareBundle& wb_in1 = st.wire_slot[st.phys[in1]];
          const AShareBundle& wb_out = st.wire_slot[st.phys[id]];
          const AShareBundle& sb     = st.sigma[ai];

          block Mr = sb.mac ^ wb_out.mac;
          Mr = Mr ^ (select_mask[La] & wb_in1.mac);
          Mr = Mr ^ (select_mask[Lb] & wb_in0.mac);

          block buf[2] = {st.eval_slot[st.phys[in0]], st.eval_slot[st.phys[in1]]};
          lm.bucket_for(ai);
          lm.m.template hash_cir<1, 2>(buf);

          block t2 = buf[0] ^ buf[1];
          t2 = t2 ^ (select_mask[La] & G[(size_t)2 * ai]);
          t2 = t2 ^ (select_mask[Lb] & (G[(size_t)2 * ai + 1] ^ st.eval_slot[st.phys[in0]]));
          t2 = t2 ^ Mr;
          st.eval_slot[st.phys[id]] = t2;
          const bool Lg = (bool)(bbit[(size_t)ai] ^ LSB1(t2));
          st.mask_input[st.phys[id]] = (unsigned char)Lg;

          st.Lambda_AND[ai] = (unsigned char)Lg;
          {
            bool v_in0 = (bool)LSB(wb_in0.mac);
            bool v_in1 = (bool)LSB(wb_in1.mac);
            bool v_out = (bool)LSB(wb_out.mac);
            bool v_sig = (bool)LSB(sb.mac);
            bool t1 = (La & Lb) ^ Lg ^ (La & v_in1) ^ (Lb & v_in0) ^ v_sig ^ v_out;
            block m = select_mask[t1] & st.Delta;
            m = m ^ (select_mask[La] & wb_in1.key);
            m = m ^ (select_mask[Lb] & wb_in0.key);
            m = m ^ sb.key ^ wb_out.key;
            st.M1_t[ai] = m;
          }
        }
      }
    }
  }
  fprintf(stderr, "[ag2pc-split] evaluator: recv G %.1f ms | evaluate %.1f ms\n",
          t_recv, ag2pc_now_ms() - t_eval0);
}

inline void layered_gamma(AG2PCRunState& st, const circuit::BooleanProgram& p,
                          const LayeredPlan& lp) {
  const double t_g0 = ag2pc_now_ms();
  const auto& gs = p.gates;
  const int ni = lp.num_inputs;

  for (uint32_t gi : lp.consts)
    st.mask_input[st.phys[(size_t)ni + gi]] = (gs[gi].op == circuit::Op::Const1) ? 1 : 0;

  for (int l = 1; l <= lp.num_levels; ++l) {
    const int b = lp.lvl_start[l], e = lp.lvl_start[l + 1];
    #pragma omp parallel for schedule(static)
    for (int t = b; t < e; ++t) {
      const uint32_t gi = lp.order[t];
      const auto& g = gs[gi];
      const size_t id = (size_t)ni + gi;
      if (g.is_xor()) {

        AShareBundle sh;
        sh.mac = st.wire_slot[st.phys[g.in0]].mac ^ st.wire_slot[st.phys[g.in1]].mac;
        sh.key = st.wire_slot[st.phys[g.in0]].key ^ st.wire_slot[st.phys[g.in1]].key;
        const unsigned char mi =
            st.mask_input[st.phys[g.in0]] ^ st.mask_input[st.phys[g.in1]];
        st.wire_slot[st.phys[id]]  = sh;
        st.mask_input[st.phys[id]] = mi;
      } else if (g.is_not()) {
        const AShareBundle sh = st.wire_slot[st.phys[g.in0]];
        const unsigned char mi = st.mask_input[st.phys[g.in0]] ^ 1;
        st.wire_slot[st.phys[id]]  = sh;
        st.mask_input[st.phys[id]] = mi;
      } else {
        const int ai = lp.and_of[gi];
        st.mask_input[st.phys[id]] = st.Lambda_AND[ai];
        const bool La = st.mask_input[st.phys[g.in0]], Lb = st.mask_input[st.phys[g.in1]];
        block m = st.sigma[ai].mac ^ st.wire_slot[st.phys[id]].mac;
        m = m ^ (select_mask[La] & st.wire_slot[st.phys[g.in1]].mac);
        m = m ^ (select_mask[Lb] & st.wire_slot[st.phys[g.in0]].mac);
        st.M1_t[ai] = m;
      }
    }
  }
  fprintf(stderr, "[ag2pc-split] garbler: gamma check %.1f ms  (%d levels)\n",
          ag2pc_now_ms() - t_g0, lp.num_levels);
}

}
}
#endif

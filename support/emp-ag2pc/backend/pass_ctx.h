#ifndef EMP_AG2PC_PASS_CTX_H__
#define EMP_AG2PC_PASS_CTX_H__

#include "emp-tool/runtime/runtime.h"
#include "emp-ag2pc/backend/secure_wires.h"
#include "emp-ag2pc/backend/triple_pool.h"
#include "emp-ag2pc/backend/helper.h"
#include "emp-ag2pc/backend/run_state.h"
#include <algorithm>
#include <cstdint>
#include <future>
#include <vector>

namespace emp {

struct AG2PCLivenessPass {
  using Wire = uint32_t;
  AG2PCRunState& s;
  uint32_t wid;
  int gi = 0;
  int ai = 0;
  std::vector<int> last_use;
  std::vector<char> persist;
  int64_t c0_ = -1, c1_ = -1;

  explicit AG2PCLivenessPass(AG2PCRunState& st) : s(st), wid((uint32_t)st.num_inputs) {
    last_use.assign(st.num_inputs, -1);
    persist.assign(st.num_inputs, 1);
  }

  uint32_t emit_(bool is_persist) {
    uint32_t id = wid++;
    last_use.push_back(-1);
    persist.push_back(is_persist ? 1 : 0);
    return id;
  }

  Wire public_bit(bool v) {
    int64_t& c = v ? c1_ : c0_;
    if (c < 0) c = (int64_t)emit_( false);
    return (Wire)c;
  }
  Wire and_gate(Wire i0, Wire i1) {
    uint32_t id = emit_( true);
    last_use[i0] = gi; last_use[i1] = gi; ++gi; ++ai;
    return id;
  }
  Wire xor_gate(Wire i0, Wire i1) {
    uint32_t id = emit_( false);
    last_use[i0] = gi; last_use[i1] = gi; ++gi;
    return id;
  }
  Wire not_gate(Wire i) {
    uint32_t id = emit_( false);
    last_use[i] = gi; ++gi;
    return id;
  }

  void commit(const std::vector<uint32_t>& out_ids) {
    s.num_wires = (int)wid;
    s.num_ands  = ai;
    for (uint32_t id : out_ids)
      if (id < wid) persist[id] = 1;
    s.last_use = std::move(last_use);
    s.persist  = std::move(persist);
  }
};

struct AG2PCSlotMaskPass {
  using Wire = uint32_t;
  AG2PCRunState& s;
  TriplePool* fpre;
  uint32_t wid;
  int ai = 0;
  int gi = 0;
  std::vector<int> freelist;
  AShareBundleVec lg_buf;
  int lg_off = 0;
  static constexpr int kLgBatch = 1 << 14;
  int64_t c0_ = -1, c1_ = -1;

  AG2PCSlotMaskPass(AG2PCRunState& st, TriplePool* f)
      : s(st), fpre(f), wid((uint32_t)st.num_inputs) {
    s.rep_a.clear();
    s.rep_b.clear();

    s.rep_a.reserve((size_t)st.num_ands);
    s.rep_b.reserve((size_t)st.num_ands);

  }

  AShareBundle next_lambda_gamma() {
    if (lg_off >= (int)lg_buf.size()) {
      lg_buf.clear();
      fpre->draw(kLgBatch, lg_buf);
      lg_off = 0;
    }
    return lg_buf[lg_off++];
  }

  int alloc_slot(uint32_t id) {
    int slot;
    if (!s.persist[id] && !freelist.empty()) {
      slot = freelist.back();
      freelist.pop_back();
    } else {
      slot = s.num_slots++;
      s.wire_slot.resize(s.num_slots);
      s.mask_input.resize(s.num_slots, 0);
    }
    s.phys[id] = slot;
    return slot;
  }

  void free_if_dead(uint32_t w) {
    if (!s.persist[w] && s.last_use[w] == gi) freelist.push_back(s.phys[w]);
  }

  Wire public_bit(bool v) {
    int64_t& c = v ? c1_ : c0_;
    if (c < 0) {
      uint32_t id = wid++;
      int slot = alloc_slot(id);
      s.wire_slot[slot] = AShareBundle{};
      s.mask_input[slot] = v ? 1 : 0;
      c = (int64_t)id;
    }
    return (Wire)c;
  }
  Wire and_gate(Wire i0, Wire i1) {
    uint32_t id = wid++;

    AShareBundle a = s.wslot(i0);
    AShareBundle b = s.wslot(i1);
    s.rep_a.push_back(a);
    s.rep_b.push_back(b);
    AShareBundle lg = next_lambda_gamma();
    int slot = alloc_slot(id);
    s.wire_slot[slot] = lg;
    s.mask_input[slot] = 0;
    free_if_dead(i0);
    if (i1 != i0) free_if_dead(i1);
    ++gi; ++ai;
    return id;
  }
  Wire xor_gate(Wire i0, Wire i1) {
    uint32_t id = wid++;

    AShareBundle r_out;
    r_out.mac = s.wslot(i0).mac ^ s.wslot(i1).mac;
    r_out.key = s.wslot(i0).key ^ s.wslot(i1).key;
    int slot = alloc_slot(id);
    s.wire_slot[slot] = r_out;
    s.mask_input[slot] = 0;
    free_if_dead(i0);
    if (i1 != i0) free_if_dead(i1);
    ++gi;
    return id;
  }
  Wire not_gate(Wire i) {
    uint32_t id = wid++;
    AShareBundle tmp = s.wslot(i);
    int slot = alloc_slot(id);
    s.wire_slot[slot] = tmp;
    s.mask_input[slot] = 0;
    free_if_dead(i);
    ++gi;
    return id;
  }

  void commit_sizes() {
    s.num_ands = ai;
    s.sigma.resize(std::max(1, s.num_ands));
    if (s.party == 1) s.label_slot.resize(s.num_slots);
    else              s.eval_slot.resize(s.num_slots);
  }
};

struct AG2PCGarblePass {
  using Wire = uint32_t;
  AG2PCRunState& s;
  uint32_t wid;
  int ai = 0;
  static constexpr int kBatch = 1 << 16;
  ThreadPool* pool;
  NetIO* send_io;
  chunk_pipe<AG2PCStreamChunk> pipe;
  std::future<void> sender_fut;
  AG2PCStreamChunk* cur = nullptr;
  int64_t c0_ = -1, c1_ = -1;

  AG2PCGarblePass(AG2PCRunState& st, NetIO* sio, ThreadPool* p)
      : s(st), wid((uint32_t)st.num_inputs), pool(p), send_io(sio),
        pipe(2, [&st](AG2PCStreamChunk& c) {
          int cap = std::min(kBatch, std::max(1, st.num_ands));
          c.G.resize(2 * cap);
          c.b.resize(cap);
        }) {}

  void begin() {
    sender_fut = pool->enqueue([this] {
      while (auto* slot = pipe.consumer_slot()) {
        send_io->send_data(slot->G.data(), (size_t)2 * slot->n * sizeof(block));
        send_io->send_data(slot->b.data(), (size_t)slot->n);
        send_io->flush();
        pipe.consumer_release();
      }
    });
    cur = &pipe.producer_slot();
    cur->n = 0;
  }
  void end() {
    if (cur != nullptr && cur->n > 0) pipe.producer_publish();
    pipe.producer_close();
    sender_fut.get();
  }

  Wire public_bit(bool v) {
    int64_t& c = v ? c1_ : c0_;
    if (c < 0) {
      uint32_t id = wid++;
      s.wslot(id) = AShareBundle{};

      s.lbl(id) = v ? s.Delta : zero_block;
      c = (int64_t)id;
    }
    return (Wire)c;
  }
  Wire xor_gate(Wire i0, Wire i1) {
    uint32_t id = wid++;
    AShareBundle sh;
    sh.mac = s.wslot(i0).mac ^ s.wslot(i1).mac;
    sh.key = s.wslot(i0).key ^ s.wslot(i1).key;
    block lb = s.lbl(i0) ^ s.lbl(i1);
    s.wslot(id) = sh;
    s.lbl(id) = lb;
    return id;
  }
  Wire not_gate(Wire i) {
    uint32_t id = wid++;
    AShareBundle sh = s.wslot(i);
    block lb = s.lbl(i) ^ s.Delta;
    s.wslot(id) = sh;
    s.lbl(id) = lb;
    return id;
  }
  Wire and_gate(Wire in0, Wire in1) {
    uint32_t id = wid++;
    int my_ai = ai++;

    block ml_a0 = s.lbl(in0), ml_a1 = ml_a0 ^ s.Delta;
    block ml_b0 = s.lbl(in1), ml_b1 = ml_b0 ^ s.Delta;
    block buf[4] = {ml_a0, ml_a1, ml_b0, ml_b1};
    s.mitc.template hash_cir<1, 4>(buf);

    const AShareBundle& wb_in0 = s.wslot(in0);
    const AShareBundle& wb_in1 = s.wslot(in1);
    const AShareBundle& wb_out = s.wslot(id);
    const AShareBundle& sb     = s.sigma[my_ai];

    block H_a0_self = buf[0], H_a1_self = buf[1];
    block H_b0_self = buf[2], H_b1_self = buf[3];

    block sumK_a  = wb_in0.key;
    block sumK_b  = wb_in1.key;
    block sumK_ab = sb.key;
    block sumK_g  = wb_out.key;
    block la_dot  = select_mask[LSB(wb_in0.mac)] & s.Delta;
    block lb_dot  = select_mask[LSB(wb_in1.mac)] & s.Delta;
    block lab_dot = select_mask[LSB(sb.mac)]     & s.Delta;
    block lg_dot  = select_mask[LSB(wb_out.mac)] & s.Delta;

    block G0 = H_a0_self ^ H_a1_self ^ sumK_b ^ lb_dot;
    block G1 = H_b0_self ^ H_b1_self ^ ml_a0 ^ sumK_a ^ la_dot;
    block ml_g0 = H_a0_self ^ H_b0_self ^ sumK_ab ^ lab_dot ^ sumK_g ^ lg_dot;

    s.lbl(id) = ml_g0;
    cur->G[2 * cur->n]     = G0;
    cur->G[2 * cur->n + 1] = G1;
    cur->b[cur->n] = (unsigned char)LSB1(ml_g0);
    if (++cur->n == kBatch) {
      pipe.producer_publish();
      cur = &pipe.producer_slot();
      cur->n = 0;
    }
    return id;
  }
};

struct AG2PCEvaluatePass {
  using Wire = uint32_t;
  AG2PCRunState& s;
  uint32_t wid;
  int ai = 0;
  static constexpr int kBatch = 1 << 16;
  ThreadPool* pool;
  NetIO* recv_io;
  chunk_pipe<AG2PCStreamChunk> pipe;
  std::future<void> recv_fut;
  AG2PCStreamChunk* cur = nullptr;
  int loc = 0;
  int64_t c0_ = -1, c1_ = -1;

  AG2PCEvaluatePass(AG2PCRunState& st, NetIO* rio, ThreadPool* p)
      : s(st), wid((uint32_t)st.num_inputs), pool(p), recv_io(rio),
        pipe(2, [&st](AG2PCStreamChunk& c) {
          int cap = std::min(kBatch, std::max(1, st.num_ands));
          c.G.resize(2 * cap);
          c.b.resize(cap);
        }) {}

  void begin() {
    recv_fut = pool->enqueue([this] {
      int recv_base = 0;
      while (recv_base < s.num_ands) {
        AG2PCStreamChunk& slot = pipe.producer_slot();
        slot.n = std::min(kBatch, s.num_ands - recv_base);
        recv_io->recv_data(slot.G.data(), (size_t)2 * slot.n * sizeof(block));
        recv_io->recv_data(slot.b.data(), (size_t)slot.n);
        pipe.producer_publish();
        recv_base += slot.n;
      }
      pipe.producer_close();
    });
  }
  void end() {
    if (cur != nullptr) pipe.consumer_release();
    recv_fut.get();
  }

  Wire public_bit(bool v) {
    int64_t& c = v ? c1_ : c0_;
    if (c < 0) {
      uint32_t id = wid++;
      s.wslot(id) = AShareBundle{};
      s.evl(id) = zero_block;
      s.minp(id) = v ? 1 : 0;
      c = (int64_t)id;
    }
    return (Wire)c;
  }
  Wire xor_gate(Wire i0, Wire i1) {
    uint32_t id = wid++;
    AShareBundle sh;
    sh.mac = s.wslot(i0).mac ^ s.wslot(i1).mac;
    sh.key = s.wslot(i0).key ^ s.wslot(i1).key;
    block ev = s.evl(i0) ^ s.evl(i1);
    unsigned char mi = s.minp(i0) ^ s.minp(i1);
    s.wslot(id) = sh;
    s.evl(id) = ev;
    s.minp(id) = mi;
    return id;
  }
  Wire not_gate(Wire i) {
    uint32_t id = wid++;
    AShareBundle sh = s.wslot(i);
    block ev = s.evl(i);
    unsigned char mi = s.minp(i) ^ 1;
    s.wslot(id) = sh;
    s.evl(id) = ev;
    s.minp(id) = mi;
    return id;
  }
  Wire and_gate(Wire in0, Wire in1) {
    uint32_t id = wid++;
    int my_ai = ai++;
    if (cur == nullptr || loc == cur->n) {
      if (cur != nullptr) pipe.consumer_release();
      cur = pipe.consumer_slot();
      loc = 0;
    }
    bool La = s.minp(in0), Lb = s.minp(in1);
    const AShareBundle& wb_in0 = s.wslot(in0);
    const AShareBundle& wb_in1 = s.wslot(in1);
    const AShareBundle& wb_out = s.wslot(id);
    const AShareBundle& sb     = s.sigma[my_ai];

    block Mr;
    { block t = sb.mac ^ wb_out.mac;
      t = t ^ (select_mask[La] & wb_in1.mac);
      t = t ^ (select_mask[Lb] & wb_in0.mac);
      Mr = t; }
    block self_Ha, self_Hb;
    { block buf[2] = {s.evl(in0), s.evl(in1)};
      s.mitc.template hash_cir<1, 2>(buf);
      self_Ha = buf[0];
      self_Hb = buf[1]; }
    block t = self_Ha ^ self_Hb;
    t = t ^ (select_mask[La] & cur->G[2 * loc]);
    t = t ^ (select_mask[Lb] & (cur->G[2 * loc + 1] ^ s.evl(in0)));
    t = t ^ Mr;
    s.evl(id) = t;
    bool Lg = (bool)(cur->b[loc] ^ LSB1(t));
    s.minp(id) = (unsigned char)Lg;

    s.Lambda_AND[my_ai] = (unsigned char)Lg;
    {
      bool v_in0 = (bool)LSB(wb_in0.mac);
      bool v_in1 = (bool)LSB(wb_in1.mac);
      bool v_out = (bool)LSB(wb_out.mac);
      bool v_sig = (bool)LSB(sb.mac);
      bool t1 = (La & Lb) ^ Lg ^ (La & v_in1) ^ (Lb & v_in0) ^ v_sig ^ v_out;
      block m = select_mask[t1] & s.Delta;
      m = m ^ (select_mask[La] & wb_in1.key);
      m = m ^ (select_mask[Lb] & wb_in0.key);
      m = m ^ sb.key ^ wb_out.key;
      s.M1_t[my_ai] = m;
    }
    ++loc;
    return id;
  }
};

struct AG2PCGammaCheckPass {
  using Wire = uint32_t;
  AG2PCRunState& s;
  uint32_t wid;
  int ai = 0;
  int64_t c0_ = -1, c1_ = -1;

  explicit AG2PCGammaCheckPass(AG2PCRunState& st) : s(st), wid((uint32_t)st.num_inputs) {}

  Wire public_bit(bool v) {
    int64_t& c = v ? c1_ : c0_;
    if (c < 0) {
      uint32_t id = wid++;
      s.wslot(id) = AShareBundle{};
      s.minp(id) = v ? 1 : 0;
      c = (int64_t)id;
    }
    return (Wire)c;
  }
  Wire xor_gate(Wire i0, Wire i1) {
    uint32_t id = wid++;
    AShareBundle sh;
    sh.mac = s.wslot(i0).mac ^ s.wslot(i1).mac;
    sh.key = s.wslot(i0).key ^ s.wslot(i1).key;
    unsigned char mi = s.minp(i0) ^ s.minp(i1);
    s.wslot(id) = sh;
    s.minp(id) = mi;
    return id;
  }
  Wire not_gate(Wire i) {
    uint32_t id = wid++;
    AShareBundle sh = s.wslot(i);
    unsigned char mi = s.minp(i) ^ 1;
    s.wslot(id) = sh;
    s.minp(id) = mi;
    return id;
  }
  Wire and_gate(Wire in0, Wire in1) {
    uint32_t id = wid++;
    int my_ai = ai++;
    s.minp(id) = s.Lambda_AND[my_ai];
    bool La = s.minp(in0), Lb = s.minp(in1);
    block m = s.sigma[my_ai].mac ^ s.wslot(id).mac;
    m = m ^ (select_mask[La] & s.wslot(in1).mac);
    m = m ^ (select_mask[Lb] & s.wslot(in0).mac);
    s.M1_t[my_ai] = m;
    return id;
  }
};

}
#endif

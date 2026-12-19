#ifndef EMP_AG2PC_SESSION_H__
#define EMP_AG2PC_SESSION_H__

#include "emp-tool/emp-tool.h"
#include "emp-tool/ir/context/context.h"
#include "emp-tool/ir/program.h"
#include "emp-tool/circuits/typed.h"
#include "emp-tool/circuits/frontend/circuit_fn.h"
#include "emp-tool/ir/session/session_io.h"
#include "emp-ag2pc/session/ag2pc_ctx.h"
#include "emp-ag2pc/backend/protocol.h"
#include "emp-ag2pc/backend/engine.h"
#include "emp-ag2pc/backend/secure_wires.h"
#include "emp-ag2pc/backend/flush_plan.h"
#include <chrono>

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace emp {

class AG2PCSession {
public:
  using ctx_t = AG2PCCtx;

  template <class V> using reveal_t = std::optional<typename V::clear_t>;

  AG2PCSession(NetIO* io, ThreadPool* pool, int party, int ssp = 40)
      : proto_(io, pool, party, ssp), engine_{&proto_} {}
  AG2PCSession(const AG2PCSession&) = delete;
  AG2PCSession& operator=(const AG2PCSession&) = delete;

  ctx_t& ctx() { return ctx_; }

  int party() const { return proto_.party; }

  uint64_t num_and() const { return engine_.total_ands; }
  int process_input_calls() const { return proto_.process_input_calls; }

  AG2PCProtocol& protocol() { return proto_; }

  template <WireValue V>
  V input(int owner, const typename V::clear_t& clear) {
    static_assert(std::same_as<typename V::context_type, ctx_t>,
        "AG2PCSession::input<V>: V must be a value over this session's ctx_t");
    const auto eb = V::encode(clear);
    std::vector<uint8_t> bits(eb.begin(), eb.end());
    SecureWires bundle = authenticate_(owner, bits);
    std::vector<uint32_t> ids = materialize_(bundle);
    return V::from_wires(ctx_, ids.data());
  }

  class InputBatch {
  public:
    template <WireValue V>
    V add(int owner, const typename V::clear_t& clear) {
      if (finished_) error("AG2PCSession::input_batch: add() after finish()");
      static_assert(std::same_as<typename V::context_type, ctx_t>,
          "AG2PCSession::input_batch add<V>: V must be a value over this session's ctx_t");
      const auto eb = V::encode(clear);
      std::vector<uint8_t> bits(eb.begin(), eb.end());
      std::vector<uint32_t> ids = sess_->ctx_.reserve_ids(bits.size());
      owners_.push_back(owner);
      bits_.push_back(std::move(bits));
      ids_.push_back(ids);
      return V::from_wires(sess_->ctx_, ids.data());
    }
    void finish() {
      if (finished_) error("AG2PCSession::input_batch: finish() called twice");
      finished_ = true;
      sess_->batch_finish_(owners_, bits_, ids_);
    }
  private:
    friend class AG2PCSession;
    explicit InputBatch(AG2PCSession* s) : sess_(s) {}
    AG2PCSession* sess_;
    std::vector<int> owners_;
    std::vector<std::vector<uint8_t>> bits_;
    std::vector<std::vector<uint32_t>> ids_;
    bool finished_ = false;
  };
  InputBatch input_batch() { return InputBatch(this); }

  template <WireValue V, class... Keep>
  reveal_t<V> reveal(const V& v, int recipient, const Keep&... keep) {
    static_assert(std::same_as<typename V::context_type, ctx_t>,
        "AG2PCSession::reveal<V>: V must be a value over this session's ctx_t");
    if (recipient != PUBLIC && recipient != ALICE && recipient != BOB)
      error("AG2PCSession::reveal: recipient must be PUBLIC, ALICE, or BOB (XOR-share reveal is not supported)");
#if EMP_CONTEXT_CHECKS
    if (v.context() != &ctx_) error("AG2PCSession::reveal: value is bound to a different context");
#endif
    std::vector<uint32_t> keep_ids = value_ids_(v);
    (append_ids_(keep_ids, keep), ...);
    flush_(keep_ids);
    SecureWires bundle = gather_carried_(value_ids_(v));
    std::vector<uint8_t> bits = proto_.decode(bundle, recipient);
    constexpr int W = V::width();
    if ((int)bits.size() != W) return std::nullopt;
    std::array<bool, (std::size_t)W> bb{};
    for (int i = 0; i < W; ++i) bb[(std::size_t)i] = (bool)bits[(std::size_t)i];
    return V::decode(bb.data());
  }

  template <class... Keep>
  void checkpoint(const Keep&... keep) {
    std::vector<uint32_t> keep_ids;
    (append_ids_(keep_ids, keep), ...);
    flush_(keep_ids);
    std::unordered_set<uint32_t> keepset(keep_ids.begin(), keep_ids.end());
    for (auto it = carried_.begin(); it != carried_.end(); ) {
      if (!keepset.count(it->first)) it = carried_.erase(it);
      else ++it;
    }
  }

  template <frontend::RecordValue RetV, frontend::RecordValue... ArgVs>
  typename RetV::template rebind<ctx_t>
  run(const frontend::Circuit<RetV, ArgVs...>& c,
      const typename ArgVs::template rebind<ctx_t>&... args) {
    SecureWires bundle;
    (append_arg_(bundle, args), ...);
    if ((uint32_t)bundle.size() != c.program().num_inputs)
      error("AG2PCSession::run: total argument width != circuit input count");
    SecureWires out = engine_.run_program(c.program(), bundle);
    return wrap_output_<typename RetV::template rebind<ctx_t>>(out);
  }

  template <class F, class... Args,
            std::enable_if_t<!frontend::is_circuit_v<std::decay_t<F>>, int> = 0>
  auto run(F&& body, const Args&... args) {
    static_assert(
        (frontend::RecordValue<typename std::decay_t<Args>::template rebind<RecordCtx>> && ...),
        "AG2PCSession::run: each argument must be a WireValue (Bit_T/UInt_T/Int_T/Float_T/BitVec_T)");
    using Tr = frontend::circuit_fn_traits<
        RecordCtx, std::decay_t<F>,
        typename std::decay_t<Args>::template rebind<RecordCtx>...>;
    (void)sizeof(frontend::circuit_contract<Tr>);
    if constexpr (Tr::ok) {
      SecureWires bundle;
      (append_arg_(bundle, args), ...);
      auto source = [&body](auto& pass) -> std::vector<uint32_t> {
        return ag2pc_detail::body_replay<
            typename std::decay_t<Args>::template rebind<RecordCtx>...>(pass, body);
      };
      SecureWires out = engine_.run_source(bundle, source);
      using RetV = typename Tr::value_return;
      return wrap_output_<typename RetV::template rebind<ctx_t>>(out);
    } else {
      return frontend::invalid_circuit_fn{};
    }
  }

  template <WireValue V>
  SecureWires export_wires(const V& v) {
    std::vector<uint32_t> ids = value_ids_(v);
    flush_(ids);
    return gather_carried_(ids);
  }
  template <WireValue V>
  V import_wires(const SecureWires& bundle) {
    std::vector<uint32_t> ids = materialize_(bundle);
    return V::from_wires(ctx_, ids.data());
  }

  SecureWires fresh_wires(int owner, int n) {
    return authenticate_(owner, std::vector<uint8_t>((size_t)n, 0));
  }

  template <WireValue RetV, class... Args>
  RetV run_artifact(const circuit::BooleanProgram& prog, const Args&... args) {
    static_assert(std::same_as<typename RetV::context_type, ctx_t>,
        "AG2PCSession::run_artifact<RetV>: RetV must be a value over this session's ctx_t");
    SecureWires bundle;
    (append_arg_(bundle, args), ...);
    if ((uint32_t)bundle.size() != prog.num_inputs)
      error("AG2PCSession::run_artifact: total argument width != program num_inputs");
    if ((uint32_t)RetV::width() != prog.outputs.size())
      error("AG2PCSession::run_artifact: RetV width != program output count");
    SecureWires out = engine_.run_program(prog, bundle);
    return wrap_output_<RetV>(out);
  }

private:

  struct CarriedState {
    AShareBundle bundle;
    unsigned char Lambda = 0;
    block label0 = zero_block;
    block evlbl  = zero_block;
  };

  AG2PCProtocol proto_;
  AG2PCCtx ctx_;
  AG2PCEngine engine_;
  std::unordered_map<uint32_t, CarriedState> carried_;

  SecureWires authenticate_(int owner, const std::vector<uint8_t>& bits) {
    if (owner == PUBLIC) return proto_.public_wires(bits);
    if (owner != ALICE && owner != BOB)
      error("AG2PCSession::input: owner must be ALICE, BOB, or PUBLIC");
    std::vector<SecureWires> subs =
        proto_.process_inputs(std::vector<int>{owner},
                              std::vector<std::vector<uint8_t>>{bits});
    return std::move(subs[0]);
  }

  void batch_finish_(const std::vector<int>& owners,
                     const std::vector<std::vector<uint8_t>>& bits,
                     const std::vector<std::vector<uint32_t>>& ids) {
    std::vector<int> sec_owners;
    std::vector<std::vector<uint8_t>> sec_bits;
    std::vector<int> sec_add;
    for (size_t a = 0; a < owners.size(); ++a) {
      if (owners[a] == PUBLIC) {
        materialize_into_(ids[a], proto_.public_wires(bits[a]));
      } else if (owners[a] == ALICE || owners[a] == BOB) {
        sec_owners.push_back(owners[a]);
        sec_bits.push_back(bits[a]);
        sec_add.push_back((int)a);
      } else {
        error("AG2PCSession::input_batch: owner must be ALICE, BOB, or PUBLIC");
      }
    }
    if (!sec_owners.empty()) {
      std::vector<SecureWires> subs = proto_.process_inputs(sec_owners, sec_bits);
      for (size_t j = 0; j < sec_add.size(); ++j)
        materialize_into_(ids[sec_add[j]], subs[j]);
    }
  }

  void carry_load_(CarriedState& c, const SecureWires& s, size_t i, bool is_eval) const {
    c.Lambda = s.Lambda[i];
    c.bundle = s.wire_bundle[i];
    if (is_eval) c.evlbl = s.eval_label[i];
    else         c.label0 = s.label0[i];
  }
  void carry_store_(const CarriedState& c, SecureWires& s, size_t i, bool is_eval) const {
    s.Lambda[i] = c.Lambda;
    s.wire_bundle[i] = c.bundle;
    if (is_eval) s.eval_label[i] = c.evlbl;
    else         s.label0[i] = c.label0;
  }

  void materialize_into_(const std::vector<uint32_t>& ids, const SecureWires& bundle) {
    const bool is_eval = proto_.is_evaluator();
    if (bundle.size() != ids.size()) error("AG2PCSession: materialize width mismatch");
    for (size_t i = 0; i < ids.size(); ++i)
      carry_load_(carried_[ids[i]], bundle, i, is_eval);
  }

  std::vector<uint32_t> materialize_(const SecureWires& bundle) {
    std::vector<uint32_t> ids = ctx_.reserve_ids(bundle.size());
    materialize_into_(ids, bundle);
    return ids;
  }

  SecureWires gather_carried_(const std::vector<uint32_t>& ids) const {
    SecureWires s;
    const bool is_eval = proto_.is_evaluator();
    s.Lambda.resize(ids.size());
    s.wire_bundle.resize(ids.size());
    if (is_eval) s.eval_label.resize(ids.size());
    else         s.label0.resize(ids.size());
    for (size_t i = 0; i < ids.size(); ++i) {
      auto it = carried_.find(ids[i]);
      if (it == carried_.end())
        error("AG2PCSession: wire has no carried state (stale, or unflushed pending wire)");
      carry_store_(it->second, s, i, is_eval);
    }
    return s;
  }

  template <class V>
  std::vector<uint32_t> value_ids_(const V& v) const {
    std::vector<uint32_t> ids((size_t)V::width());
    v.pack_wires(ids.data());
    return ids;
  }
  template <class V>
  void append_ids_(std::vector<uint32_t>& dst, const V& v) const {
#if EMP_CONTEXT_CHECKS

    if (v.context() != &ctx_) error("AG2PCSession: keep value is bound to a different context");
#endif
    std::vector<uint32_t> ids = value_ids_(v);
    dst.insert(dst.end(), ids.begin(), ids.end());
  }

  template <class A>
  void append_arg_(SecureWires& bundle, const A& a) {
    static_assert(std::is_same_v<typename A::context_type, ctx_t>,
        "AG2PCSession::run: argument must be a value over AG2PCSession::ctx_t");
#if EMP_CONTEXT_CHECKS
    if (a.context() != &ctx_) error("AG2PCSession::run: argument belongs to a different context");
#endif
    std::vector<uint32_t> ids = value_ids_(a);
    for (uint32_t id : ids)
      if (!carried_.count(id))
        error("AG2PCSession::run: argument is unflushed — checkpoint it first; cross-mode mixing not yet supported");
    ag2pc_detail::append_bundle(bundle, gather_carried_(ids));
  }

  template <class RetV>
  RetV wrap_output_(const SecureWires& out) {
    std::vector<uint32_t> ids = materialize_(out);
    return RetV::from_wires(ctx_, ids.data());
  }

  void flush_(const std::vector<uint32_t>& keep_ids) {
    for (uint32_t id : keep_ids)
      if (!ctx_.is_pending(id) && !carried_.count(id))
        error("AG2PCSession: keep/reveal wire is stale");

    bool any_pending = false;
    for (uint32_t id : keep_ids) if (ctx_.is_pending(id)) { any_pending = true; break; }
    if (!any_pending) { ctx_.drop_chunk(); return; }

#ifdef AG2PC_PROFILE
    auto t_plan = std::chrono::steady_clock::now();
    const size_t n_chunk_gates = ctx_.chunk_gates().size();
#endif
    ag2pc_detail::FlushPlan plan = ag2pc_detail::plan_flush(
        ctx_.chunk_gates(), keep_ids,
        [this](uint32_t id) { return carried_.count(id) != 0; });
    if (!plan.ok)
      error("AG2PCSession::flush: gate operand has no carried state (stale wire)");
#ifdef AG2PC_PROFILE
    fprintf(stderr, "[ag2pc] plan_flush (DCE+compaction) %10.3f ms   %zu chunk gates -> %zu program gates\n",
            std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - t_plan).count(),
            n_chunk_gates, plan.prog.gates.size());

    {
      const auto& gs = plan.prog.gates;
      const int ni = plan.prog.num_inputs;
      const size_t NW = (size_t)ni + gs.size();
      std::vector<int> lvl(NW, 0);
      long n_and = 0, n_xor = 0, n_not = 0;
      int maxlvl = 0;
      for (size_t i = 0; i < gs.size(); ++i) {
        const auto& g = gs[i];
        int L2 = 0;
        if (!g.is_const()) {
          int l0 = lvl[g.in0];
          int l1 = g.is_not() ? l0 : lvl[g.in1];
          L2 = std::max(l0, l1) + 1;
        }
        lvl[(size_t)ni + i] = L2;
        if (L2 > maxlvl) maxlvl = L2;
        if (g.is_and())      ++n_and;
        else if (g.is_not()) ++n_not;
        else                 ++n_xor;
      }
      std::vector<long> per(maxlvl + 1, 0);
      for (size_t i = 0; i < gs.size(); ++i) per[lvl[(size_t)ni + i]]++;
      long wide = 0; int nwide = 0;
      for (int l = 1; l <= maxlvl; ++l) if (per[l] >= 64) { wide += per[l]; ++nwide; }
      fprintf(stderr,
        "[ag2pc] level census: %d levels, %zu gates (AND %ld / XOR %ld / NOT %ld)\n"
        "[ag2pc]   mean gates/level %.1f ; levels with >=64 gates: %d (%.1f%% of gates)\n"
        "[ag2pc]   wires %zu vs slots-with-recycling (see below)\n",
        maxlvl, gs.size(), n_and, n_xor, n_not,
        (double)gs.size() / std::max(1, maxlvl), nwide,
        100.0 * (double)wide / (double)gs.size(), NW);
    }
#endif

    SecureWires input_bundle = gather_carried_(plan.input_ids);
    SecureWires result = engine_.run_program(plan.prog, input_bundle);

    const bool is_eval = proto_.is_evaluator();
    for (size_t i = 0; i < plan.output_ids.size(); ++i)
      carry_load_(carried_[plan.output_ids[i]], result, i, is_eval);

    ctx_.drop_chunk();
  }
};

static_assert(Session<AG2PCSession>);
static_assert(DirectSession<AG2PCSession>);
static_assert(SessionIO<AG2PCSession, UInt_T<AG2PCSession::ctx_t, 32>>);
static_assert(CheckpointingSession<AG2PCSession>);

}
#endif

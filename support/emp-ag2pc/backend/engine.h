#ifndef EMP_AG2PC_ENGINE_H__
#define EMP_AG2PC_ENGINE_H__

#include "emp-tool/runtime/runtime.h"
#include "emp-ag2pc/backend/layered.h"
#include "emp-tool/ir/context/context.h"
#include "emp-tool/circuits/value_traits.h"
#include "emp-tool/circuits/frontend/circuit_fn.h"
#include "emp-ag2pc/backend/pass_ctx.h"
#include "emp-ag2pc/backend/canonical.h"
#include "emp-ag2pc/backend/protocol.h"
#include "emp-ag2pc/backend/secure_wires.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace emp {
namespace ag2pc_detail {

inline void append_bundle(SecureWires& dst, const SecureWires& s) {
  dst.Lambda.insert(dst.Lambda.end(), s.Lambda.begin(), s.Lambda.end());
  dst.wire_bundle.insert(dst.wire_bundle.end(), s.wire_bundle.begin(),
                         s.wire_bundle.end());
  if (!s.label0.empty())
    dst.label0.insert(dst.label0.end(), s.label0.begin(), s.label0.end());
  if (!s.eval_label.empty())
    dst.eval_label.insert(dst.eval_label.end(), s.eval_label.begin(),
                          s.eval_label.end());
}

template <class Pass, class Source>
inline std::vector<uint32_t> run_pass(Pass& pass, Source& source) {
  if constexpr (requires { pass.begin(); }) pass.begin();
  struct EndGuard {
    Pass& p;
    ~EndGuard() { if constexpr (requires { p.end(); }) p.end(); }
  } guard{pass};
  return source(pass);
}

template <class F, class Pass, class... AS, std::size_t... I>
inline std::vector<uint32_t> body_replay_impl(Pass& pass, F& body,
                                              std::index_sequence<I...>) {
  using W = typename Pass::Wire;
  const std::array<int, sizeof...(AS)> widths{{(int)value_traits<AS>::width()...}};
  std::array<int, sizeof...(AS)> base{};
  uint32_t total = 0;
  for (std::size_t k = 0; k < sizeof...(AS); ++k) { base[k] = (int)total; total += (uint32_t)widths[k]; }
  std::vector<W> ids((size_t)total);
  for (uint32_t i = 0; i < total; ++i) ids[i] = (W)i;

  using PassTr = frontend::circuit_fn_traits<Pass, F, typename AS::template rebind<Pass>...>;
  (void)sizeof(frontend::circuit_contract<PassTr>);
  if constexpr (PassTr::ok) {
    std::tuple<typename AS::template rebind<Pass>...> targs{
        AS::template rebind<Pass>::from_wires(pass, ids.data() + base[I])...};
    auto ret = [&] {
      if constexpr (PassTr::wants_ctx)
        return std::apply([&](auto&&... a) { return body(pass, std::move(a)...); }, targs);
      else
        return std::apply([&](auto&&... a) { return body(std::move(a)...); }, targs);
    }();
    using Ret = std::decay_t<decltype(ret)>;
    std::array<W, (std::size_t)Ret::width()> ow{};
    ret.pack_wires(ow.data());
    return std::vector<uint32_t>(ow.begin(), ow.end());
  } else {
    return {};
  }
}
template <class... AS, class F, class Pass>
inline std::vector<uint32_t> body_replay(Pass& pass, F& body) {
  return body_replay_impl<F, Pass, AS...>(pass, body, std::index_sequence_for<AS...>{});
}

}

struct AG2PCEngine {
  AG2PCProtocol* proto = nullptr;
  uint64_t total_ands = 0;

  template <class Source>
  SecureWires run_source(const SecureWires& in_wires, Source& source) {
    AG2PCProtocol* mpc = proto;
    int num_in = (int)in_wires.size();

    AG2PCRunState st;
    st.party = mpc->party;
    st.Delta = mpc->Delta;
    st.num_inputs = num_in;

#ifdef AG2PC_PROFILE

    NetIO* send_io = mpc->send_io, *recv_io = mpc->recv_io;
    int party = st.party;
#endif
    AG2PC_PHASE_BEGIN();

    std::vector<uint32_t> out_ids;
    {
      AG2PCLivenessPass lp(st);
      out_ids = ag2pc_detail::run_pass(lp, source);
      lp.commit(out_ids);
    }
    const int n_out = (int)out_ids.size();

    st.phys.assign(st.num_wires, -1);
    for (int i = 0; i < num_in; ++i) st.phys[i] = i;
    st.num_slots = num_in;
    st.wire_slot.assign(num_in, AShareBundle{});
    st.mask_input.assign(num_in, 0);
    if (st.party == 1) st.label_slot.assign(num_in, zero_block);
    else               st.eval_slot.assign(num_in, zero_block);
    for (int i = 0; i < num_in; ++i) {
      st.wire_slot[i] = in_wires.wire_bundle[i];
      st.mask_input[i] = in_wires.Lambda[i];
      if (st.party == 1) st.label_slot[i] = in_wires.label0[i];
      else               st.eval_slot[i] = in_wires.eval_label[i];
    }
    AG2PC_PHASE("liveness+load_inputs");

    {
      AG2PCSlotMaskPass sp(st, mpc->fpre.get());
      ag2pc_detail::run_pass(sp, source);
      sp.commit_sizes();
    }
    AG2PC_PHASE("fused[size+collect_masks]");
#ifdef AG2PC_PROFILE
    fprintf(stderr, "[ag2pc]   slot recycling: %d logical wires -> %d physical slots (%.1fx saving)\n",
            st.num_wires, st.num_slots,
            st.num_slots ? (double)st.num_wires / (double)st.num_slots : 0.0);
#endif

    st.M1_t.resize(std::max(1, st.num_ands));
    st.Lambda_AND.assign(std::max(1, st.num_ands), 0);

    mpc->fpre->compute_inplace(st.rep_a, st.rep_b, st.num_ands, st.sigma);
    AG2PC_PHASE("inplace_triples[step5b]");

    st.mitc.setS(RO("AG2PC half-gate", zero_block)
                     .absorb(mpc->io->get_digest())
                     .absorb(mpc->sib->get_digest())
                     .squeeze_block());

    if (st.party == 1) garbler_path_(st, source, mpc);
    else               evaluator_path_(st, source, mpc);
    AG2PC_PHASE("garble_evaluate+c_gamma[step6-10]");

    mpc->flush_cot_check();
    AG2PC_PHASE("cot_check");

    SecureWires out;
    out.Lambda.resize(n_out);
    out.wire_bundle.resize(n_out);
    if (st.party == 1) out.label0.resize(n_out);
    else               out.eval_label.resize(n_out);
    for (int i = 0; i < n_out; ++i) {
      uint32_t id = out_ids[i];
      out.Lambda[i] = st.minp(id);
      out.wire_bundle[i] = st.wslot(id);
      if (st.party == 1) out.label0[i] = st.lbl(id);
      else               out.eval_label[i] = st.evl(id);
    }
    AG2PC_PHASE("gather_outputs");

    total_ands += (uint64_t)st.num_ands;
    return out;
  }

  SecureWires run_program(const emp::circuit::BooleanProgram& prog,
                          const SecureWires& inputs) {
    ag2pc_require_record_canonical(prog);
    check_secure_wires(inputs, proto->party, "run_program inputs");
    const uint32_t num_inputs = (uint32_t)inputs.size();
    if (num_inputs != prog.num_inputs)
      error("run_program: input bundle width != program num_inputs");

    if (ag2pc_detail::layered_enabled()) return run_program_layered_(prog, inputs);

    auto source = [&prog, num_inputs](auto& pass) -> std::vector<uint32_t> {
      using Pass = std::decay_t<decltype(pass)>;
      using W = typename Pass::Wire;
      std::vector<W> in((size_t)num_inputs);
      for (uint32_t i = 0; i < num_inputs; ++i) in[i] = (W)i;
      ProgramWorkspace<W> ws;
      const std::vector<W>& ow = emp::execute_program(
          pass, prog, std::span<const W>(in.data(), in.size()), ws);
      return std::vector<uint32_t>(ow.begin(), ow.end());
    };
    return run_source(inputs, source);
  }

 private:

  SecureWires run_program_layered_(const emp::circuit::BooleanProgram& prog,
                                   const SecureWires& inputs) {
    AG2PCProtocol* mpc = proto;
    AG2PCRunState st;
    st.party = mpc->party;
    st.Delta = mpc->Delta;
    const int num_in = (int)inputs.size();
    st.num_inputs = num_in;

#ifdef AG2PC_PROFILE
    NetIO* send_io = mpc->send_io, *recv_io = mpc->recv_io;
    int party = st.party;
#endif
    AG2PC_PHASE_BEGIN();

    ag2pc_detail::LayeredPlan lp = ag2pc_detail::build_layered_plan(prog);
    if (const char* v = std::getenv("AG2PC_LAYERED_VERIFY"); v && v[0] != '0')
      ag2pc_detail::verify_layered_plan(prog, lp);
    ag2pc_detail::layered_prepare_state(st, lp);

    st.wire_slot.assign((size_t)st.num_slots, AShareBundle{});
    st.mask_input.assign((size_t)st.num_slots, 0);
    if (st.party == 1) st.label_slot.assign((size_t)st.num_slots, zero_block);
    else               st.eval_slot.assign((size_t)st.num_slots, zero_block);
    for (int i = 0; i < num_in; ++i) {
      st.wire_slot[i]  = inputs.wire_bundle[i];
      st.mask_input[i] = inputs.Lambda[i];
      if (st.party == 1) st.label_slot[i] = inputs.label0[i];
      else               st.eval_slot[i]  = inputs.eval_label[i];
    }
    AG2PC_PHASE("layered: plan+prepare");

    ag2pc_detail::layered_slotmask(st, prog, lp, mpc->fpre.get());
    AG2PC_PHASE("layered: slotmask");

    st.M1_t.resize((size_t)std::max(1, st.num_ands));
    st.Lambda_AND.assign((size_t)std::max(1, st.num_ands), 0);

    mpc->fpre->compute_inplace(st.rep_a, st.rep_b, st.num_ands, st.sigma);
    AG2PC_PHASE("inplace_triples[step5b]");

    st.mitc.setS(RO("AG2PC half-gate", zero_block)
                     .absorb(mpc->io->get_digest())
                     .absorb(mpc->sib->get_digest())
                     .squeeze_block());

    if (st.party == 1) {
      ag2pc_detail::layered_garble(st, prog, lp, mpc->send_io);
      if (st.num_ands > 0) {
        mpc->io->recv_bool((bool*)st.Lambda_AND.data(), st.num_ands);
        ag2pc_detail::layered_gamma(st, prog, lp);
        char D2[Hash::DIGEST_SIZE];
        Hash::hash_once(D2, st.M1_t.data(), (size_t)st.num_ands * sizeof(block));
        mpc->io->send_data(D2, Hash::DIGEST_SIZE);
        mpc->io->flush();
      }
    } else {
      ag2pc_detail::layered_evaluate(st, prog, lp, mpc->recv_io);
      if (st.num_ands > 0) {
        mpc->io->send_bool((const bool*)st.Lambda_AND.data(), st.num_ands);
        mpc->io->flush();
        char D1[Hash::DIGEST_SIZE], D2[Hash::DIGEST_SIZE];
        Hash::hash_once(D1, st.M1_t.data(), (size_t)st.num_ands * sizeof(block));
        mpc->io->recv_data(D2, Hash::DIGEST_SIZE);
        if (memcmp(D1, D2, Hash::DIGEST_SIZE) != 0)
          error("lambda c_gamma check failed");
      }
    }
    AG2PC_PHASE("layered: garble_evaluate+c_gamma");

    mpc->flush_cot_check();
    AG2PC_PHASE("cot_check");

    const int n_out = (int)prog.outputs.size();
    SecureWires out;
    out.Lambda.resize(n_out);
    out.wire_bundle.resize(n_out);
    if (st.party == 1) out.label0.resize(n_out);
    else               out.eval_label.resize(n_out);
    for (int i = 0; i < n_out; ++i) {
      uint32_t id = prog.outputs[i];
      out.Lambda[i]       = st.minp(id);
      out.wire_bundle[i]  = st.wslot(id);
      if (st.party == 1) out.label0[i]     = st.lbl(id);
      else               out.eval_label[i] = st.evl(id);
    }
    AG2PC_PHASE("gather_outputs");
    total_ands += (uint64_t)st.num_ands;
    return out;
  }

  template <class Source>
  void garbler_path_(AG2PCRunState& st, Source& source, AG2PCProtocol* mpc) {
    { AG2PCGarblePass gp(st, mpc->send_io, mpc->pool); ag2pc_detail::run_pass(gp, source); }
    if (st.num_ands > 0) {
      mpc->io->recv_bool((bool*)st.Lambda_AND.data(), st.num_ands);
      AG2PCGammaCheckPass pp(st);
      ag2pc_detail::run_pass(pp, source);
      char D2[Hash::DIGEST_SIZE];
      Hash::hash_once(D2, st.M1_t.data(), (size_t)st.num_ands * sizeof(block));
      mpc->io->send_data(D2, Hash::DIGEST_SIZE);
      mpc->io->flush();
    }
  }

  template <class Source>
  void evaluator_path_(AG2PCRunState& st, Source& source, AG2PCProtocol* mpc) {
    { AG2PCEvaluatePass ep(st, mpc->recv_io, mpc->pool); ag2pc_detail::run_pass(ep, source); }
    if (st.num_ands > 0) {
      mpc->io->send_bool((const bool*)st.Lambda_AND.data(), st.num_ands);
      mpc->io->flush();
      char D1[Hash::DIGEST_SIZE], D2[Hash::DIGEST_SIZE];
      Hash::hash_once(D1, st.M1_t.data(), (size_t)st.num_ands * sizeof(block));
      mpc->io->recv_data(D2, Hash::DIGEST_SIZE);
      if (memcmp(D1, D2, Hash::DIGEST_SIZE) != 0)
        error("lambda c_gamma check failed");
    }
  }
};

}
#endif

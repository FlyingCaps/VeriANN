#ifndef EMP_AG2PC_FLUSH_PLAN_H__
#define EMP_AG2PC_FLUSH_PLAN_H__

#include "emp-tool/ir/program.h"
#include <cstdint>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace emp {

namespace ag2pc_detail {

struct FlushPlan {
  circuit::BooleanProgram prog;
  std::vector<uint32_t> input_ids;
  std::vector<uint32_t> output_ids;
  bool ok = true;
};

template <class IsMaterialized>
inline FlushPlan plan_flush(const std::vector<circuit::Gate>& chunk_gates,
                            const std::vector<uint32_t>& keep_ids,
                            IsMaterialized&& is_materialized) {
  FlushPlan plan;
  const int G = (int)chunk_gates.size();
  std::unordered_map<uint32_t, int> wire_to_gate;
  wire_to_gate.reserve((size_t)G * 2);
  for (int gi = 0; gi < G; ++gi) wire_to_gate[chunk_gates[gi].out] = gi;

  std::vector<char> needed((size_t)G, 0);
  std::vector<uint32_t> stack;
  for (uint32_t id : keep_ids)
    if (wire_to_gate.count(id)) stack.push_back(id);
  while (!stack.empty()) {
    uint32_t w = stack.back(); stack.pop_back();
    auto it = wire_to_gate.find(w);
    if (it == wire_to_gate.end()) continue;
    int gi = it->second;
    if (needed[gi]) continue;
    needed[gi] = 1;
    const circuit::Gate& g = chunk_gates[gi];
    if (!g.is_const()) {
      stack.push_back(g.in0);
      if (!g.is_not()) stack.push_back(g.in1);
    }
  }

  std::unordered_map<uint32_t, uint32_t> remap;
  auto note_input = [&](uint32_t v) {
    if (wire_to_gate.count(v)) return;
    if (remap.count(v)) return;
    if (!is_materialized(v)) { plan.ok = false; return; }
    remap[v] = (uint32_t)plan.input_ids.size();
    plan.input_ids.push_back(v);
  };
  for (int gi = 0; gi < G; ++gi) {
    if (!needed[gi]) continue;
    const circuit::Gate& g = chunk_gates[gi];
    if (!g.is_const()) { note_input(g.in0); if (!g.is_not()) note_input(g.in1); }
  }
  const uint32_t num_inputs = (uint32_t)plan.input_ids.size();

  uint32_t cid = num_inputs;
  for (int gi = 0; gi < G; ++gi) {
    if (!needed[gi]) continue;
    const circuit::Gate& g = chunk_gates[gi];
    uint32_t out_c = cid++;
    remap[g.out] = out_c;
    uint32_t ni0 = g.is_const() ? 0u : remap[g.in0];
    uint32_t ni1 = (g.is_const() || g.is_not()) ? 0u : remap[g.in1];
    plan.prog.gates.push_back({ni0, ni1, out_c, g.op});
  }
  plan.prog.num_inputs = num_inputs;
  plan.prog.num_wires  = cid;

  std::unordered_set<uint32_t> emitted;
  for (uint32_t id : keep_ids) {
    if (!wire_to_gate.count(id)) continue;
    if (!emitted.insert(id).second) continue;
    plan.prog.outputs.push_back(remap[id]);
    plan.output_ids.push_back(id);
  }
  return plan;
}

}

}
#endif

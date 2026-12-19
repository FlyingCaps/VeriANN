#ifndef EMP_AG2PC_SESSION_CTX_H__
#define EMP_AG2PC_SESSION_CTX_H__

#include "emp-tool/ir/program.h"
#include "emp-tool/ir/context/concept.h"
#include "emp-tool/runtime/core/utils.h"
#include <cstddef>
#include <cstdint>
#include <unordered_set>
#include <vector>

namespace emp {

class AG2PCCtx {
public:
  using Wire = uint32_t;
  AG2PCCtx() = default;

  Wire public_bit(bool v) {
    int idx = v ? 1 : 0;
    if (const_wire_[idx] < 0) {
      uint32_t o = alloc_id_();
      chunk_gates_.push_back({0, 0, o, v ? circuit::Op::Const1 : circuit::Op::Const0});
      pending_.insert(o);
      const_wire_[idx] = (int64_t)o;
    }
    return (Wire)const_wire_[idx];
  }
  Wire and_gate(Wire a, Wire b) { require_allocated_(a); require_allocated_(b); return record_(a, b, circuit::Op::And); }
  Wire xor_gate(Wire a, Wire b) { require_allocated_(a); require_allocated_(b); return record_(a, b, circuit::Op::Xor); }
  Wire not_gate(Wire a)         { require_allocated_(a); return record_(a, 0, circuit::Op::Not); }

  std::vector<uint32_t> reserve_ids(std::size_t n) {
    std::vector<uint32_t> ids(n);
    for (std::size_t i = 0; i < n; ++i) ids[i] = alloc_id_();
    return ids;
  }
  bool is_pending(uint32_t id) const { return pending_.count(id) != 0; }
  const std::vector<circuit::Gate>& chunk_gates() const { return chunk_gates_; }
  void drop_chunk() {
    chunk_gates_.clear();
    pending_.clear();
    const_wire_[0] = const_wire_[1] = -1;
  }

private:
  uint32_t next_id_ = 0;
  std::vector<circuit::Gate> chunk_gates_;
  std::unordered_set<uint32_t> pending_;
  int64_t const_wire_[2] = {-1, -1};

  uint32_t alloc_id_() {
    if (next_id_ == UINT32_MAX) error("AG2PCCtx: recorder wire id overflow");
    return next_id_++;
  }

  void require_allocated_(Wire a) const {
    if (a >= next_id_) error("AG2PCCtx: operand id was never allocated (corrupt wire)");
  }
  Wire record_(Wire a, Wire b, circuit::Op op) {
    uint32_t o = alloc_id_();
    chunk_gates_.push_back({a, b, o, op});
    pending_.insert(o);
    return o;
  }
};

static_assert(BooleanContext<AG2PCCtx>);

}
#endif

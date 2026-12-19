#ifndef EMP_AG2PC_CANONICAL_H__
#define EMP_AG2PC_CANONICAL_H__

#include "emp-tool/ir/program.h"
#include "emp-tool/ir/validate.h"

namespace emp {

inline void ag2pc_require_record_canonical(const emp::circuit::BooleanProgram& p) {
  emp::circuit::validate_program(p);
  int n_c0 = 0, n_c1 = 0;
  for (size_t i = 0; i < p.gates.size(); ++i) {
    if (p.gates[i].out != p.num_inputs + (uint32_t)i)
      error("ag2pc: program is not RecordContext-canonical (gate out != num_inputs + i)");
    if (p.gates[i].op == emp::circuit::Op::Const0) ++n_c0;
    if (p.gates[i].op == emp::circuit::Op::Const1) ++n_c1;
  }
  if (n_c0 > 1 || n_c1 > 1)
    error("ag2pc: program has duplicate constant gates (pass contexts dedup public_bit)");
}

}
#endif

#ifndef EMP_AG2PC_RUN_STATE_H__
#define EMP_AG2PC_RUN_STATE_H__

#include "emp-tool/runtime/runtime.h"
#include "emp-ag2pc/backend/secure_wires.h"
#include <cstdint>
#include <vector>

namespace emp {

struct AG2PCRunState {
  int party = 0;
  block Delta = zero_block;
  int num_inputs = 0;
  int num_ands = 0;
  int num_wires = 0;
  int num_slots = 0;

  std::vector<int> phys;
  std::vector<int> last_use;
  std::vector<char> persist;

  AShareBundleVec wire_slot;
  std::vector<unsigned char> mask_input;
  BlockVec label_slot;
  BlockVec eval_slot;

  AShareBundleVec rep_a, rep_b;
  AShareBundleVec sigma;

  BlockVec M1_t;
  std::vector<unsigned char> Lambda_AND;

  MITCCRH<8> mitc;

  AShareBundle&  wslot(int w) { return wire_slot[phys[w]]; }
  unsigned char& minp(int w)  { return mask_input[phys[w]]; }
  block&         lbl(int w)   { return label_slot[phys[w]]; }
  block&         evl(int w)   { return eval_slot[phys[w]]; }
};

struct AG2PCStreamChunk {
  BlockVec G;
  std::vector<unsigned char> b;
  int n = 0;
};

}
#endif

#ifndef SHARE_BUNDLE_H__
#define SHARE_BUNDLE_H__
#include "emp-tool/runtime/core/block.h"
#include <vector>

namespace emp {

struct AShareBundle {
  block mac;
  block key;
};

using AShareBundleVec =
    std::vector<AShareBundle, default_init_allocator<AShareBundle>>;

struct SecureWires {
  std::vector<unsigned char> Lambda;
  AShareBundleVec wire_bundle;
  BlockVec label0;
  BlockVec eval_label;

  size_t size() const { return Lambda.size(); }

  SecureWires slice(size_t lo, size_t hi) const {
    SecureWires r;
    r.Lambda.assign(Lambda.begin() + lo, Lambda.begin() + hi);
    if (!wire_bundle.empty())
      r.wire_bundle.assign(wire_bundle.begin() + lo, wire_bundle.begin() + hi);
    if (!eval_label.empty())
      r.eval_label.assign(eval_label.begin() + lo, eval_label.begin() + hi);
    if (!label0.empty())
      r.label0.assign(label0.begin() + lo, label0.begin() + hi);
    return r;
  }
};

}
#endif

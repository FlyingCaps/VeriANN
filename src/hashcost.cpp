#define VERIANN_COUNT_ONLY 1
#include "veriann_circuit.h"

int main() {
    Ctx c;
    auto snap = [&]{ return std::pair<long,long>((long)c.ands, (long)c.xors); };
    BV<512> in(c);
    for (int i = 0; i < 512; ++i) in.w[i] = c.public_bit(false);

    auto a0 = snap();
    { auto d = sha3_256<Ctx, 512>(c, in); (void)d; }
    auto a1 = snap();
    { auto d = veriann::lowmc256::dm512<Ctx>(c, in); (void)d; }
    auto a2 = snap();

    printf("sha3_512to256   AND %8ld  XOR %10ld  total %10ld\n",
           a1.first-a0.first, a1.second-a0.second,
           (a1.first-a0.first)+(a1.second-a0.second));
    printf("lowmc_dm_512    AND %8ld  XOR %10ld  total %10ld\n",
           a2.first-a1.first, a2.second-a1.second,
           (a2.first-a1.first)+(a2.second-a1.second));
    return 0;
}

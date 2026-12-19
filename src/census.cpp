#define VERIANN_COUNT_ONLY 1
#include "veriann_circuit.h"

int main() {
    Ctx c;
    using VC = VeriCircuit<Ctx>;
    VC::BVv<TIN>   shared(c);
    VC::BVv<TMASK> mask(c);
    VC::BVv<TPUB>  pub(c);
    for (int i = 0; i < TIN;   ++i) shared.w[i] = c.public_bit(false);
    for (int i = 0; i < TMASK; ++i) mask.w[i]   = c.public_bit(false);
    for (int i = 0; i < TPUB;  ++i) pub.w[i]    = c.public_bit(false);

    long a0 = (long)c.ands, x0 = (long)c.xors;
    auto in  = VC::unpack(c, shared, mask, pub);
    auto out = VC::search(c, in);
    (void)out;
    long a = (long)c.ands - a0, x = (long)c.xors - x0;
    printf("l=%d p=%d s=%d D=%d id=%d freq=%d  AND %10ld  XOR %12ld  total %12ld\n",
           L, P, S, D, ID_BITS, FREQ_BITS, a, x, a + x);
    return 0;
}

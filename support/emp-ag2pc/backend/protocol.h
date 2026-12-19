#ifndef EMP_AG2PC_PROTOCOL_H__
#define EMP_AG2PC_PROTOCOL_H__
#include "emp-ag2pc/backend/triple_pool.h"
#include "emp-ag2pc/backend/profiling.h"
#include "emp-tool/runtime/io/net_io_channel.h"
#include "emp-ag2pc/backend/secure_wires.h"
#include <string>
#include <vector>
using namespace emp;

namespace emp {

inline void check_secure_wires(const SecureWires &w, int party, const char *where) {
  const size_t n = w.Lambda.size();
  if (w.wire_bundle.size() != n)
    error((std::string("AG2PC ") + where + ": SecureWires wire_bundle length != Lambda length").c_str());
  if (party == 1) {
    if (w.label0.size() != n)
      error((std::string("AG2PC ") + where + ": garbler SecureWires label0 length != Lambda length").c_str());
  } else {
    if (w.eval_label.size() != n)
      error((std::string("AG2PC ") + where + ": evaluator SecureWires eval_label length != Lambda length").c_str());
  }
}
}

class AG2PCProtocol {
public:

  std::unique_ptr<TriplePool> fpre;

  NetIO *io;
  std::unique_ptr<NetIO> sib_owned;
  NetIO *sib, *send_io, *recv_io;
  ThreadPool *pool;
  int party;
  block Delta;
  PRG prg;

  int process_input_calls = 0;

  AG2PCProtocol(NetIO *io, ThreadPool *pool_, int party_, int ssp = 40)
      : io(io), sib_owned(io->make_sibling()), sib(sib_owned.get()),
        send_io(party_ == ALICE ? io : sib_owned.get()),
        recv_io(party_ == ALICE ? sib_owned.get() : io),
        pool(pool_), party(party_) {
    fpre = std::make_unique<TriplePool>(io, sib_owned.get(), pool_, party_, ssp);
    Delta = fpre->Delta;
  }

  ~AG2PCProtocol() {
    fpre.reset();

    fprintf(stderr, "[comm-oldstyle] party=%d send=%llu recv=%llu (io+sib)\n",
            party, (unsigned long long)(io->send_counter + sib->send_counter),
            (unsigned long long)(io->recv_counter + sib->recv_counter));
  }

  bool is_garbler()   const { return party == ALICE; }
  bool is_evaluator() const { return party != ALICE; }

  void flush_cot_check() { fpre->maybe_flush_cot_check(); }

  std::vector<SecureWires> process_inputs(
      const std::vector<int> &owners,
      const std::vector<std::vector<uint8_t>> &bits_per_owner);

  std::vector<uint8_t> decode(const SecureWires &wires, int recipient);

  std::vector<uint8_t> reveal(const SecureWires &wires, int recipient) {
    return decode(wires, recipient);
  }

  SecureWires public_wires(const std::vector<uint8_t> &bits) {
    int n = (int)bits.size();
    SecureWires sw;
    sw.Lambda.resize(n);
    sw.wire_bundle.assign(n, AShareBundle{});
    if (party == 1) sw.label0.resize(n);
    else            sw.eval_label.resize(n);
    for (int i = 0; i < n; ++i) {
      sw.Lambda[i] = bits[i] ? 1 : 0;
      if (party == 1) sw.label0[i] = bits[i] ? Delta : zero_block;
      else            sw.eval_label[i] = zero_block;
    }
    return sw;
  }
};

std::vector<SecureWires> AG2PCProtocol::process_inputs(
    const std::vector<int> &owners,
    const std::vector<std::vector<uint8_t>> &bits_per_owner) {
  AG2PC_PHASE_BEGIN();
  ++process_input_calls;

  if (owners.size() != bits_per_owner.size())
    error("process_inputs: owners.size() != bits_per_owner.size()");
  for (int o : owners)
    if (o != ALICE && o != BOB)
      error("process_inputs: owner must be ALICE or BOB (use public_wires for PUBLIC)");
  const int K = (int)owners.size();
  int n_total = 0;
  std::vector<int> off_per_owner(K);
  for (int k = 0; k < K; ++k) {
    off_per_owner[k] = n_total;
    n_total += (int)bits_per_owner[k].size();
  }
  if (n_total == 0) {
    AG2PC_PHASE("process_inputs");
    return std::vector<SecureWires>(K);
  }

  SecureWires sw;
  sw.Lambda.resize(n_total);
  sw.wire_bundle.resize(n_total);
  if (party == 1) sw.label0.resize(n_total);
  else            sw.eval_label.resize(n_total);

  fpre->draw(n_total, sw.wire_bundle);

  if (party == 1) prg.random_block(sw.label0.data(), n_total);

  std::vector<int> owner_of_wire(n_total);
  std::vector<unsigned char> own_x_bits(n_total, 0);
  for (int k = 0; k < K; ++k) {
    int o = owners[k];
    bool i_own = (o == party);
    for (size_t i = 0; i < bits_per_owner[k].size(); ++i) {
      int idx = off_per_owner[k] + (int)i;
      owner_of_wire[idx] = o;
      if (i_own) own_x_bits[idx] = (unsigned char)bits_per_owner[k][i];
    }
  }

  std::vector<unsigned char> share_msg(n_total);
  BlockVec my_macs(n_total);
  for (int i = 0; i < n_total; ++i) {
    share_msg[i] = (unsigned char)LSB(sw.wire_bundle[i].mac);
    my_macs[i]   = sw.wire_bundle[i].mac;
  }
  char D_me[Hash::DIGEST_SIZE];
  Hash::hash_once(D_me, my_macs.data(), (size_t)n_total * sizeof(block));

  std::vector<unsigned char> own_x_packed;
  std::vector<int> peer_idx_list;
  for (int i = 0; i < n_total; ++i) {
    if (owner_of_wire[i] == party) own_x_packed.push_back(own_x_bits[i]);
    else                            peer_idx_list.push_back(i);
  }

  std::vector<unsigned char> peer_share(n_total);
  char D_peer[Hash::DIGEST_SIZE];
  std::vector<unsigned char> peer_x_packed(peer_idx_list.size());
  {
    std::vector<std::future<void>> res;
    res.push_back(pool->enqueue([&]() {
      send_io->send_data(share_msg.data(), n_total);
      send_io->send_data(D_me, Hash::DIGEST_SIZE);
      if (!own_x_packed.empty())
        send_io->send_data(own_x_packed.data(), own_x_packed.size());
      send_io->flush();
    }));
    res.push_back(pool->enqueue([&]() {
      recv_io->recv_data(peer_share.data(), n_total);
      recv_io->recv_data(D_peer, Hash::DIGEST_SIZE);
      if (!peer_x_packed.empty())
        recv_io->recv_data(peer_x_packed.data(), peer_x_packed.size());
    }));
    joinNclean(res);
  }

  BlockVec exp_macs(n_total);
  for (int i = 0; i < n_total; ++i)
    exp_macs[i] = sw.wire_bundle[i].key ^ (select_mask[peer_share[i]] & Delta);
  char D_exp[Hash::DIGEST_SIZE];
  Hash::hash_once(D_exp, exp_macs.data(), (size_t)n_total * sizeof(block));
  if (memcmp(D_exp, D_peer, Hash::DIGEST_SIZE) != 0)
    error("process_inputs: peer share-MAC hash mismatch");

  for (int i = 0; i < n_total; ++i)
    sw.Lambda[i] = (unsigned char)(share_msg[i] ^ peer_share[i] ^ own_x_bits[i]);

  for (size_t i = 0; i < peer_idx_list.size(); ++i)
    sw.Lambda[peer_idx_list[i]] ^= peer_x_packed[i];

  if (party == 1) {
    BlockVec labels(n_total);
    for (int i = 0; i < n_total; ++i)
      labels[i] = sw.label0[i] ^ (select_mask[sw.Lambda[i]] & Delta);
    io->send_data(labels.data(), (size_t)n_total * sizeof(block));
    io->flush();
  } else {
    io->recv_data(sw.eval_label.data(), (size_t)n_total * sizeof(block));
  }
  AG2PC_PHASE("process_inputs");

  std::vector<SecureWires> result(K);
  for (int k = 0; k < K; ++k) {
    int off = off_per_owner[k];
    int n = (int)bits_per_owner[k].size();
    result[k] = sw.slice((size_t)off, (size_t)(off + n));
  }
  return result;
}

std::vector<uint8_t> AG2PCProtocol::decode(const SecureWires &wires,
                                        int recipient) {
  check_secure_wires(wires, party, "decode");
  int n = (int)wires.size();
  AG2PC_PHASE_BEGIN();

  if (recipient == PUBLIC) {
    std::vector<uint8_t> v = decode(wires, 2);
    std::vector<unsigned char> buf(n);
    if (party != 1) {
      for (int i = 0; i < n; ++i) buf[i] = v[i];
      io->send_data(buf.data(), n);
      io->flush();
      return v;
    }
    io->recv_data(buf.data(), n);
    std::vector<uint8_t> out(n);
    for (int i = 0; i < n; ++i) out[i] = (buf[i] & 1);
    return out;
  }
  std::vector<uint8_t> result;

  std::vector<unsigned char> my_share(n);
  BlockVec my_macs(n);
  for (int i = 0; i < n; ++i) {
    my_share[i] = (unsigned char)LSB(wires.wire_bundle[i].mac);
    my_macs[i]  = wires.wire_bundle[i].mac;
  }
  if (party != recipient) {
    char D[Hash::DIGEST_SIZE];
    Hash::hash_once(D, my_macs.data(), (size_t)n * sizeof(block));
    io->send_data(my_share.data(), n);
    io->send_data(D, Hash::DIGEST_SIZE);
    io->flush();
  } else {
    result.resize(n);
    std::vector<unsigned char> tmp(n);
    char D_peer[Hash::DIGEST_SIZE];
    io->recv_data(tmp.data(), n);
    io->recv_data(D_peer, Hash::DIGEST_SIZE);
    BlockVec exp_macs(n);
    for (int i = 0; i < n; ++i)
      exp_macs[i] = wires.wire_bundle[i].key ^ (select_mask[tmp[i]] & Delta);
    char D_exp[Hash::DIGEST_SIZE];
    Hash::hash_once(D_exp, exp_macs.data(), (size_t)n * sizeof(block));
    if (memcmp(D_exp, D_peer, Hash::DIGEST_SIZE) != 0)
      error("decode: peer share-MAC hash mismatch");
    for (int i = 0; i < n; ++i) {
      unsigned char v = my_share[i] ^ wires.Lambda[i] ^ tmp[i];
      result[i] = (v & 1);
    }
  }
  AG2PC_PHASE("decode[step14]");
  return result;
}

#endif

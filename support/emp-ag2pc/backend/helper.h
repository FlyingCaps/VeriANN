#ifndef __HELPER
#define __HELPER
#include "emp-tool/runtime/io/net_io_channel.h"
#include "emp-tool/runtime/crypto/ro.h"
#include "emp-tool/runtime/crypto/prg.h"
#include <condition_variable>
#include <future>
#include <memory>
#include <mutex>
#include <type_traits>
#include <utility>
#include <vector>
using namespace emp;
using std::future;

inline constexpr block bit0_mask = makeBlock(0, 1);
inline constexpr block bit1_mask = makeBlock(0, 2);

inline int64_t io_count(NetIO *send_io, NetIO *recv_io) {
  return send_io->send_counter + send_io->recv_counter +
         recv_io->send_counter + recv_io->recv_counter;
}

template <typename T>
class chunk_pipe {
public:
  template <typename Init>
  chunk_pipe(size_t depth, Init init) : slots_(depth) {
    for (auto &s : slots_) init(s);
  }

  T &producer_slot() {
    std::unique_lock<std::mutex> lk(mu_);
    cv_free_.wait(lk, [&] { return count_ < slots_.size(); });
    return slots_[(consumer_head_ + count_) % slots_.size()];
  }
  void producer_publish() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      ++count_;
    }
    cv_full_.notify_one();
  }
  void producer_close() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      closed_ = true;
    }
    cv_full_.notify_one();
  }

  T *consumer_slot() {
    std::unique_lock<std::mutex> lk(mu_);
    cv_full_.wait(lk, [&] { return count_ > 0 || closed_; });
    if (count_ == 0) return nullptr;
    return &slots_[consumer_head_];
  }
  void consumer_release() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      consumer_head_ = (consumer_head_ + 1) % slots_.size();
      --count_;
    }
    cv_free_.notify_one();
  }

private:
  std::vector<T> slots_;
  size_t consumer_head_ = 0;
  size_t count_ = 0;
  bool closed_ = false;
  std::mutex mu_;
  std::condition_variable cv_full_, cv_free_;
};

template <typename T> void joinNclean(std::vector<future<T>> &res) {
  for (auto &v : res)
    v.get();
  res.clear();
}

inline uint8_t LSB(const block &b) { return _mm_extract_epi8(b, 0) & 0x1; }

inline uint8_t LSB1(const block &b) { return (_mm_extract_epi8(b, 0) >> 1) & 0x1; }

inline void feq_check(NetIO *io, int party, const char *Dme,
                      const char *fail_msg) {
  char Dpeer[Hash::DIGEST_SIZE];
  if (party == 1) {
    block r; PRG().random_block(&r, 1);
    char com[Hash::DIGEST_SIZE];
    { Hash h; h.put(Dme, Hash::DIGEST_SIZE); h.put(&r, sizeof(block)); h.digest(com); }
    io->send_data(com, Hash::DIGEST_SIZE);
    io->recv_data(Dpeer, Hash::DIGEST_SIZE);
    io->send_data(Dme, Hash::DIGEST_SIZE);
    io->send_data(&r, sizeof(block)); io->flush();
  } else {
    char com[Hash::DIGEST_SIZE], chk[Hash::DIGEST_SIZE];
    block r;
    io->recv_data(com, Hash::DIGEST_SIZE);
    io->send_data(Dme, Hash::DIGEST_SIZE);
    io->recv_data(Dpeer, Hash::DIGEST_SIZE);
    io->recv_data(&r, sizeof(block));
    { Hash h; h.put(Dpeer, Hash::DIGEST_SIZE); h.put(&r, sizeof(block)); h.digest(chk); }
    if (memcmp(chk, com, Hash::DIGEST_SIZE) != 0)
      error("F_eq: commit-open mismatch");
  }
  if (memcmp(Dme, Dpeer, Hash::DIGEST_SIZE) != 0)
    error(fail_msg);
}

#endif

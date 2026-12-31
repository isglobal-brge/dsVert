//go:build dsvert_p5_test && dsvert_p5_softspoken

// Test-only adapter to the MP-SPDZ libOTe fork. The library owns the complete
// malicious SoftSpoken protocol, including its checks and output hash.
#include "bridge.h"
#include <libOTe/TwoChooseOne/SoftSpokenOT/SoftSpokenMalOtExt.h>
#include <coproto/Socket/BufferingSocket.h>
#include <macoro/sync_wait.h>
#include <optional>
#include <cstring>

namespace {
using namespace osuCrypto;
block seedBlock(const uint8_t* seed) { block b; std::memcpy(&b, seed, 16); return b; }
struct State {
    bool sender;
    SoftSpokenMalOtSender tx{2};
    SoftSpokenMalOtReceiver rx{2};
    PRNG rng;
    coproto::BufferingSocket socket;
    AlignedUnVector<std::array<block, 2>> sent;
    AlignedUnVector<block> received;
    BitVector choices;
    std::vector<uint8_t> outgoing;
    std::optional<macoro::eager_task<void>> task;
    bool consumed = false;

    State(bool s, const uint8_t* seed) : sender(s), rng(seedBlock(seed)) {}
    macoro::task<> run() {
        if (sender) co_await tx.send(sent, rng, socket);
        else co_await rx.receive(choices, received, rng, socket);
        co_await socket.flush();
    }
    ~State() {
        try {
            macoro::sync_wait(socket.close());
            if (task && !consumed) macoro::sync_wait(std::move(*task));
        } catch (...) {}
        for (auto& x : sent) x = {};
        for (auto& x : received) x = {};
        std::fill(outgoing.begin(), outgoing.end(), 0);
    }
};
}
extern "C" void* ds_soft_new(int sender, const uint8_t* bases, const uint8_t* delta, const uint8_t* seed) {
    try {
        auto s = std::make_unique<State>(sender, seed);
        if (s->tx.baseOtCount() != 128 || s->rx.baseOtCount() != 128) return nullptr;
        if (sender) {
            AlignedUnVector<block> v(128);
            std::memcpy(v.data(), bases, 128 * 16);
            BitVector bits(const_cast<uint8_t*>(delta), 128);
            s->tx.setBaseOts(v, bits);
            for (auto& x : v) x = {};
        } else {
            AlignedUnVector<std::array<block, 2>> v(128);
            std::memcpy(v.data(), bases, 128 * 32);
            s->rx.setBaseOts(v);
            for (auto& x : v) x = {};
        }
        return s.release();
    } catch (...) { return nullptr; }
}
extern "C" int ds_soft_start(void* p, size_t count, const uint8_t* choices) {
    try {
        auto& s = *static_cast<State*>(p);
        if (!count || (s.task && !s.consumed)) return -1;
        s.task.reset(); s.consumed = false;
        if (s.sender) s.sent.resize(count);
        else { s.received.resize(count); s.choices = BitVector(const_cast<uint8_t*>(choices), count); }
        s.task.emplace(macoro::make_eager(s.run()));
        return 0;
    } catch (...) { return -1; }
}
extern "C" int ds_soft_in(void* p, const uint8_t* data, size_t size) {
    try {
        auto& s = *static_cast<State*>(p);
        if (size) s.socket.processInbound({const_cast<uint8_t*>(data), size});
        return 0;
    } catch (...) { return -1; }
}
extern "C" int ds_soft_out(void* p, const uint8_t** data, size_t* size) {
    try {
        auto& s = *static_cast<State*>(p);
        std::fill(s.outgoing.begin(), s.outgoing.end(), 0);
        auto b = s.socket.getOutbound();
        s.outgoing = b ? std::move(*b) : std::vector<uint8_t>{};
        *data = s.outgoing.data(); *size = s.outgoing.size();
        return 0;
    } catch (...) { return -1; }
}
extern "C" int ds_soft_result(void* p, const uint8_t** data, size_t* size) {
    try {
        auto& s = *static_cast<State*>(p);
        if (!s.task || (!s.consumed && !s.task->is_ready())) return 0;
        if (!s.consumed) { s.consumed = true; macoro::sync_wait(std::move(*s.task)); }
        if (s.sender) { *data = reinterpret_cast<const uint8_t*>(s.sent.data()); *size = s.sent.size()*32; }
        else { *data = reinterpret_cast<const uint8_t*>(s.received.data()); *size = s.received.size()*16; }
        return 1;
    } catch (...) { return -1; }
}
extern "C" void ds_soft_delete(void* p) { delete static_cast<State*>(p); }

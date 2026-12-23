#include "arith.h"
#include <emp-tool/emp-tool.h>
#include <emp-ot/base_ot/bmm.h>
#include <openssl/crypto.h>
#include <cstring>
#include <memory>
#include <new>

struct arith_net {
    std::unique_ptr<emp::NetIO> io;
};
namespace {
int send_bytes(void *ctx, const void *p, size_t n) {
    static_cast<arith_net *>(ctx)->io->send_data(p,static_cast<int64_t>(n));
    return 1;
}
int recv_bytes(void *ctx, void *p, size_t n) {
    static_cast<arith_net *>(ctx)->io->recv_data(p,static_cast<int64_t>(n));
    return 1;
}
int flush(void *ctx) {
    static_cast<arith_net *>(ctx)->io->flush(); return 1;
}
int send_ot(void *ctx, const uint8_t sid[16], const uint8_t seeds[72][2][16]) {
    emp::block a[72], b[72], id;
    std::memcpy(&id,sid,16);
    for (unsigned p = 0; p < 72; ++p) {
        std::memcpy(a+p,seeds[p][0],16);
        std::memcpy(b+p,seeds[p][1],16);
    }
    emp::BMM ot(static_cast<arith_net *>(ctx)->io.get());
    ot.set_sid(id); ot.send(a,b,72);
    OPENSSL_cleanse(a,sizeof(a)); OPENSSL_cleanse(b,sizeof(b));
    return 1;
}
int recv_ot(void *ctx, const uint8_t sid[16], const uint8_t choices[72],
            uint8_t seeds[72][16]) {
    emp::block a[72], id;
    bool bits[72];
    std::memcpy(&id,sid,16);
    for (unsigned p = 0; p < 72; ++p) bits[p] = choices[p] != 0;
    emp::BMM ot(static_cast<arith_net *>(ctx)->io.get());
    ot.set_sid(id); ot.recv(a,bits,72);
    std::memcpy(seeds,a,sizeof(a));
    OPENSSL_cleanse(a,sizeof(a)); OPENSSL_cleanse(bits,sizeof(bits));
    return 1;
}
}
extern "C" arith_net *arith_net_connect(unsigned party, const char *address,
                                        int port) {
    if (party > 1 || port < 1 || port > 65535 || (party && !address)) return nullptr;
    try {
        auto net = std::make_unique<arith_net>();
        net->io = std::make_unique<emp::NetIO>(party == 0 ? nullptr : address,
                                             port,true);
        return net.release();
    } catch (...) { return nullptr; }
}
extern "C" arith_channel arith_net_channel(arith_net *n) {
    return {n,send_bytes,recv_bytes,flush,send_ot,recv_ot};
}
extern "C" void arith_net_counters(const arith_net *n, uint64_t *sent,
                                    uint64_t *received) {
    if (sent) *sent = n->io->send_counter;
    if (received) *received = n->io->recv_counter;
}
extern "C" void arith_net_close(arith_net *n) { delete n; }

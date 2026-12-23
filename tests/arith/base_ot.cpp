#include <emp-tool/emp-tool.h>
#include <emp-ot/base_ot/bmm.h>
#include <emp-ot/base_ot/mlkem/mlkem.h>
#include <cassert>
#include <cstring>
#include <iostream>
#include <vector>

/* A scripted receiver with both independently generated secret keys tries
 * to substitute its two public keys for the correlation-breaker message.
 * This is a regression for that concrete attack, not a security proof. */
class Script final : public emp::IOChannel {
public:
    std::vector<uint8_t> input, output;
    size_t cursor = 0;
protected:
    void recv_data_internal(void *p, int64_t n) override {
        assert(n >= 0 && cursor+static_cast<size_t>(n) <= input.size());
        std::memcpy(p,input.data()+cursor,static_cast<size_t>(n));
        cursor += static_cast<size_t>(n);
    }
    void send_data_internal(const void *p, int64_t n) override {
        auto b = static_cast<const uint8_t *>(p);
        output.insert(output.end(),b,b+n);
    }
};
int main() {
    constexpr unsigned count = 72;
    emp::block sid = emp::makeBlock(0x1234,0x5678), m0[count], m1[count];
    uint8_t sk[count][2][768];
    emp::PRG prg;
    prg.random_block(m0,count); prg.random_block(m1,count);
    Script io;
    for (unsigned i = 0; i < count; ++i) {
        uint8_t matrix_input[25], rho[32], noise[32], pk[2][768];
        matrix_input[0] = 3;
        std::memcpy(matrix_input+1,&sid,16);
        uint64_t index = i; std::memcpy(matrix_input+17,&index,8);
        emp_mlkem_shake256(rho,32,matrix_input,sizeof(matrix_input));
        for (unsigned branch = 0; branch < 2; ++branch) {
            prg.random_data_unaligned(noise,sizeof(noise));
            assert(emp_mlkem512_aesop_ot_keygen(pk[branch],sk[i][branch],rho,noise) == 0);
        }
        // Both honest public keys are known to the attacker. The wire only
        // admits one ring vector and two correlation-breaker strings.
        io.input.insert(io.input.end(),pk[0],pk[0]+768);
        io.input.insert(io.input.end(),pk[1],pk[1]+64);
    }
    emp::BMM sender(&io);
    assert(sender.is_malicious_secure());
    sender.set_sid(sid); sender.send(m0,m1,count);
    assert(io.cursor == count*832 && io.output.size() == count*1536);
    unsigned both = 0;
    for (unsigned i = 0; i < count; ++i) {
        uint8_t plaintext[2][32];
        for (unsigned branch = 0; branch < 2; ++branch)
            assert(emp_mlkem512_decrypt(plaintext[branch],
                     io.output.data()+i*1536+branch*768,sk[i][branch]) == 0);
        both += !std::memcmp(plaintext[0],m0+i,16) &&
                !std::memcmp(plaintext[1],m1+i,16);
    }
    assert(both == 0);
    std::cout << "two-generated-key receiver: " << both << "/72 seed pairs recovered\n";
}

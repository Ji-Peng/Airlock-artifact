#include <emp-ot/ot_extension/ferret/silent_ferret.h>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

using namespace emp;
static unsigned char *observed_output;
static constexpr size_t observed_bytes = 1 << 20;

static void require(bool condition, const char *message) {
    if (!condition) {
        std::fprintf(stderr, "%s\n", message);
        std::exit(2);
    }
}

class SocketIO : public IOChannel {
public:
    explicit SocketIO(int fd) : fd_(fd) {}
    ~SocketIO() override { ::close(fd_); }
    void flush() override {}
    void send_data_internal(const void *data, int64_t n) override {
        const char *p = static_cast<const char *>(data);
        while (n) {
            const auto done = ::send(fd_, p, n, MSG_NOSIGNAL);
            if (done < 0 && errno == EINTR) continue;
            require(done > 0, "peer closed during send");
            p += done;
            n -= done;
        }
    }
    void recv_data_internal(void *data, int64_t n) override {
        char *p = static_cast<char *>(data);
        while (n) {
            const auto done = ::read(fd_, p, n);
            if (done < 0 && errno == EINTR) continue;
            require(done > 0, "peer closed during receive");
            p += done;
            n -= done;
        }
    }
private:
    int fd_;
};

// Mutate before the transcript absorbs the bytes: both parties derive the
// same challenge even when the sender intentionally sends a bad correction.
class FaultIO : public IOChannel {
public:
    FaultIO(SocketIO &wire, bool sender, std::string fault, int64_t t,
            int64_t depth, int64_t target_round)
        : wire_(wire), sender_(sender), fault_(std::move(fault)), t_(t),
          correction_bytes_(depth * sizeof(block)), target_round_(target_round) {
        use_transcript_of(&wire_);
    }
    bool injected = false;
    int64_t corrections = 0;
    int64_t replies = 0;
    void flush() override { wire_.flush(); }
    void send_data_internal(const void *data, int64_t n) override {
        bool corrupt = false;
        if (sender_ && n == correction_bytes_) {
            corrupt = fault_ == "correction" &&
                      corrections == target_round_ * t_ + 1;
            ++corrections;
        }
        if (!sender_ && n == sizeof(block) && corrections >= t_) {
            corrupt = (fault_ == "xprime0" || fault_ == "xprime1") &&
                      replies == 2 * (target_round_ * t_ + 1) +
                                     (fault_ == "xprime1" ? 1 : 0);
            ++replies;
        }
        if (corrupt) {
            std::vector<unsigned char> changed(n);
            std::memcpy(changed.data(), data, n);
            changed[0] ^= 2;
            wire_.send_data(changed.data(), n);
            injected = true;
            std::fprintf(stderr, "fault injected\n");
        } else {
            wire_.send_data(data, n);
        }
    }
    void recv_data_internal(void *data, int64_t n) override {
        wire_.recv_data(data, n);
        if (!sender_ && n == correction_bytes_) ++corrections;
    }
private:
    SocketIO &wire_;
    bool sender_;
    std::string fault_;
    int64_t t_, correction_bytes_, target_round_;
};

static void party_run(int fd, int party, const std::string &kind,
                      const std::string &fault, int target_round) {
    alarm(40);
    SocketIO wire(fd);
    const bool nested = kind == "nested";
    const bool b13 = kind == "silent_b13";
    const bool plain = kind == "plain" || kind == "nested" || kind == "semi" || kind == "one_shot" || kind == "exhaust_plain";
    const bool malicious = kind != "semi" && kind != "silent_semi";
    const auto param = nested ? tuning::ferret_b12 :
                       (b13 ? tuning::ferret_b13 : PrimalLPNParameter(12, 5, 10));
    const auto attacked = nested ? tuning::ferret_b9 : param;
    FaultIO io(wire, party == ALICE, fault, attacked.t,
               attacked.tree_depth, target_round);
    if (kind == "cancel") {
        // Equal errors in two tree values would cancel in an XOR aggregate.
        std::vector<block> masks(2 * kFerretCheckCotNum, zero_block);
        if (party == ALICE) {
            MPCOT_Sender gadget(2, 9, &io);
            gadget.set_sid(makeBlock(0, 19));
            gadget.set_malicious();
            gadget.set_cggm_delta(all_one_block);
            gadget.run_begin();
            gadget.consist_check_VW[0] = makeBlock(0, 2);
            gadget.consist_check_VW[kFerretCheckRepetitions] = makeBlock(0, 2);
            std::fprintf(stderr, "fault injected\n");
            gadget.run_end_packed(masks.data());
        } else {
            MPCOT_Receiver gadget(2, 9, &io);
            gadget.set_sid(makeBlock(0, 19));
            gadget.set_malicious();
            gadget.run_begin();
            gadget.run_end_packed(masks.data());
        }
        require(false, "unchecked begin returned");
    }
    std::unique_ptr<Ferret> cot;
    if (plain)
        cot = std::make_unique<Ferret>(party, &io, malicious, nullptr, param);
    else
        cot = std::make_unique<SilentFerret>(party, &io, malicious, param, nullptr, 2);
    cot->set_sid(makeBlock(0, 17));
    const bool seeded = kind == "seeded";
    const block choice_seed = makeBlock(3, 7), lpn_seed = makeBlock(4, 9);
    if (seeded)
        cot->set_choice_seed(party == ALICE ? nullptr : &choice_seed, lpn_seed);
    // A fixed nonzero delta makes every changed x' bit detectable.
    bool delta_bits[128];
    std::fill_n(delta_bits, 128, true);
    if (party == ALICE) cot->set_delta(delta_bits);
    const int64_t capacity = (cot->param.t - cot->param.refill_trees) * cot->chunk_size();
    const int64_t count = kind.rfind("exhaust_", 0) == 0 ? capacity :
                          (nested ? 513 : (b13 ? capacity + 17 : 2 * capacity + 17));
    std::vector<block> output;
    if (b13) {
        // Verify two prepaid b13 rounds including round rollover without
        // shipping the full 34.6M-block array over the test socketpair.
        cot->begin(count);
        require(fault.empty(), "unchecked begin returned");
        const int64_t chunk = cot->chunk_size();
        const int64_t trees = cot->param.t - cot->param.refill_trees;
        std::vector<block> head(chunk), tail(chunk);
        cot->next(head.data());
        for (int64_t i = 1; i < trees; ++i) cot->next(tail.data());
        // Cross into round 1 (saved_bases_ rollover).
        cot->next(tail.data());
        cot->check();
        cot->end();
        output.resize(2 * chunk);
        std::copy(head.begin(), head.end(), output.begin());
        std::copy(tail.begin(), tail.end(), output.begin() + chunk);
    } else if (kind.rfind("one_shot", 0) == 0) {
        output.resize(count);
        require(count * sizeof(block) <= observed_bytes, "observation buffer too small");
        auto *mine = observed_output + (party == ALICE ? 0 : observed_bytes);
        cot->rcot(reinterpret_cast<block *>(mine), count);
        require(fault.empty(), "unchecked begin returned");
        std::memcpy(output.data(), mine, count * sizeof(block));
    } else {
        output.resize(count);
        cot->begin(count);
        // Even a fault in the last prepaid round must precede every draw.
        require(fault.empty(), "unchecked begin returned");
        cot->next_n(output.data(), count);
        if (kind.rfind("exhaust_", 0) == 0) {
            cot->next(output.data());
            require(false, "prepaid overdraw returned");
        }
        cot->check();
        cot->end();
    }
    const int64_t check_count = static_cast<int64_t>(output.size());
    if (party == ALICE) {
        io.send_block(output.data(), check_count);
        io.flush();
    } else {
        std::vector<block> keys(check_count);
        io.recv_block(keys.data(), check_count);
        const block delta = bool_to_block(delta_bits);
        for (int64_t i = 0; i < check_count; ++i) {
            const block expected = keys[i] ^ (getLSB(output[i]) ? delta : zero_block);
            require(cmpBlock(&expected, &output[i], 1), "COT relation failed");
        }
    }
}

int main(int argc, char **argv) {
    require(argc >= 2, "usage: ferret_check KIND [FAULT [ROUND]]");
    FsChallenge coin{};
    block chi0[2], chi1[2];
    AuthValueFerret::expand_chi(coin, chi0, 2);
    AuthValueFerret::expand_chi(coin, chi1, 2, 1);
    require(!cmpBlock(chi0, chi1, 2), "coefficient domains overlap");
    coin.bytes.back() = 1;
    AuthValueFerret::expand_chi(coin, chi1, 2);
    require(!cmpBlock(chi0, chi1, 2), "coefficient PRG ignored high seed bits");
    const std::string kind = argv[1], fault = argc > 2 ? argv[2] : "";
    const int round = argc > 3 ? std::stoi(argv[3]) : 0;
    observed_output = static_cast<unsigned char *>(mmap(nullptr, 2 * observed_bytes,
        PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    require(observed_output != MAP_FAILED, "mmap failed");
    std::memset(observed_output, 0xa5, 2 * observed_bytes);
    int sockets[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair failed");
    // Each party has a separate process so an emp abort cannot kill the test
    // supervisor. Capture diagnostics and reject crashes or timeout exits.
    int logs[2][2];
    pid_t children[2];
    for (int p = 0; p < 2; ++p) {
        require(pipe(logs[p]) == 0, "pipe failed");
        children[p] = fork();
        require(children[p] >= 0, "fork failed");
        if (!children[p]) {
            close(logs[p][0]);
            dup2(logs[p][1], STDERR_FILENO);
            close(logs[p][1]);
            close(sockets[1 - p]);
            party_run(sockets[p], p == 0 ? ALICE : BOB, kind, fault, round);
            std::exit(0);
        }
        close(logs[p][1]);
    }
    close(sockets[0]);
    close(sockets[1]);
    std::string diagnostics[2];
    int status[2];
    for (int p = 0; p < 2; ++p) {
        require(waitpid(children[p], &status[p], 0) == children[p], "wait failed");
        std::array<char, 4096> buf;
        ssize_t n;
        while ((n = read(logs[p][0], buf.data(), buf.size())) > 0)
            diagnostics[p].append(buf.data(), n);
        close(logs[p][0]);
        require(WIFEXITED(status[p]), "party crashed or timed out");
    }
    if (kind.rfind("exhaust_", 0) == 0) {
        for (int p = 0; p < 2; ++p) {
            require(WEXITSTATUS(status[p]) != 0 &&
                    diagnostics[p].find("prepaid stream exhausted") != std::string::npos,
                    "prepaid overdraw did not stop at the stream boundary");
        }
    } else if (fault.empty()) {
        for (int p = 0; p < 2; ++p) {
            std::fputs(diagnostics[p].c_str(), stderr);
            require(WEXITSTATUS(status[p]) == 0, "honest party failed");
        }
    } else {
        const int corrupt_party = fault.rfind("xprime", 0) == 0 ? 1 : 0;
        require(diagnostics[corrupt_party].find("fault injected") != std::string::npos,
                "fault was not exercised");
        require(diagnostics[1].find("MultiPointGadget consistency check fails") !=
                    std::string::npos, "receiver did not reject the check");
        require(diagnostics[0].find("unchecked begin returned") == std::string::npos &&
                    diagnostics[1].find("unchecked begin returned") == std::string::npos,
                "outputs released before verification");
        require(WEXITSTATUS(status[0]) != 0 && WEXITSTATUS(status[1]) != 0,
                "corrupted protocol did not abort both parties");
    }
    if (kind.rfind("one_shot", 0) == 0 && !fault.empty())
        for (size_t i = 0; i < 2 * observed_bytes; ++i)
            require(observed_output[i] == 0xa5, "one-shot exposed output before abort");
    munmap(observed_output, 2 * observed_bytes);
    std::puts("Ferret check passed");
}

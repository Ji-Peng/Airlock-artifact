#include <chrono>
#include <cstdio>
#include <ctime>
#include <string_view>

namespace bench {
inline double now(clockid_t clock) {
  timespec ts{};
  clock_gettime(clock, &ts);
  return double(ts.tv_sec) + double(ts.tv_nsec) * 1e-9;
}
struct KernelTime { double wall = 0, thread_cpu = 0; };
inline KernelTime garble, evaluate;
struct KernelScope {
  KernelTime &target;
  double wall = now(CLOCK_MONOTONIC), cpu = now(CLOCK_THREAD_CPUTIME_ID);
  explicit KernelScope(std::string_view name) : target(name == "garble" ? garble : evaluate) {}
  ~KernelScope() {
    target.wall += now(CLOCK_MONOTONIC) - wall;
    target.thread_cpu += now(CLOCK_THREAD_CPUTIME_ID) - cpu;
  }
};
}

#include "emp-ag/emp-ag.h"
#include "emp-tool/ir/transform.h"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <sys/resource.h>

using namespace emp;
using BenchSession = AGMPCSession<2>;

static std::vector<uint8_t> read_bytes(const std::string &path) {
  std::ifstream f(path, std::ios::binary);
  if (!f) throw std::runtime_error("Cannot read fixture");
  return {std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}

static auto load_circuit(const std::string &path, int batch) {
  std::ifstream f(path);
  uint32_t ng, nw, bundles, n1, n2, no;
  if (!(f >> ng >> nw >> bundles >> n1 >> n2) || bundles != 2)
    throw std::runtime_error("Invalid Bristol input header");
  if (!(f >> bundles >> no) || bundles != 1 || n1+n2 != 1600u*batch || no != n1+n2)
    throw std::runtime_error("Invalid Bristol dimensions");
  circuit::BooleanProgram p;
  p.num_inputs = n1+n2;
  p.num_wires = nw;
  uint64_t ands = 0;
  for (uint32_t i = 0; i < ng; ++i) {
    unsigned ni, out_count;
    circuit::Gate g;
    std::string op;
    f >> ni >> out_count >> g.in0;
    if (ni == 2) f >> g.in1;
    f >> g.out >> op;
    if (!f || out_count != 1) throw std::runtime_error("Invalid Bristol gate");
    if (op == "AND" && ni == 2) { g.op = circuit::Op::And; ++ands; }
    else if (op == "XOR" && ni == 2) g.op = circuit::Op::Xor;
    else if (op == "INV" && ni == 1) g.op = circuit::Op::Not;
    else throw std::runtime_error("Unknown Bristol operation");
    p.gates.push_back(g);
  }
  if (ands != uint64_t(batch)*38400) throw std::runtime_error("Wrong AND count");
  for (uint32_t i = nw-no; i < nw; ++i) p.outputs.push_back(i);
  circuit::validate_program(p);
  // Preserve AND output slots across preprocessing passes, reuse dead linear wires.
  auto compact = circuit::make_compact(p, circuit::WireReuse::Linear);
  auto a = std::make_shared<circuit::ComputationArtifact>();
  a->program = std::make_shared<circuit::BooleanProgram>(std::move(compact.prog));
  a->io.inputs = {{n1, circuit::InputKind::Party, 1}, {n2, circuit::InputKind::Party, 2}};
  a->io.outputs = {{no, circuit::OutputKind::Public, PUBLIC}};
  circuit::validate_computation(*a);
  return a;
}

struct Snapshot {
  double wall = bench::now(CLOCK_MONOTONIC);
  double cpu = bench::now(CLOCK_PROCESS_CPUTIME_ID);
  NetTraffic traffic{};
  long peak_rss_kib = 0;
  explicit Snapshot(NetTraffic t = {}) : traffic(t) {
    rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
    peak_rss_kib = ru.ru_maxrss;
  }
};

static void emit(const char *phase, const Snapshot &begin, const Snapshot &end,
                 int party, int batch, int ssp, const std::string &auth,
                 const std::string &base, const std::string &prep_name, int64_t plan) {
  auto k = std::string_view(phase) == "preprocessing" ? bench::garble :
           (std::string_view(phase) == "online" ? bench::evaluate : bench::KernelTime{});
  // Machine-readable rows are parsed by the foreground supervisor.
  std::printf("RESULT,%d,%d,%d,%s,%s,%s,%lld,%llu,%llu,%.9f,%.9f,%ld,%.9f,%.9f,%s\n",
    party, batch, ssp, auth.c_str(), base.c_str(), phase, (long long)plan,
    (unsigned long long)(end.traffic.sent-begin.traffic.sent),
    (unsigned long long)(end.traffic.received-begin.traffic.received),
    end.wall-begin.wall, end.cpu-begin.cpu, end.peak_rss_kib, k.wall, k.thread_cpu, prep_name.c_str());
  std::fflush(stdout);
}

int main(int argc, char **argv) {
  try {
    if (argc != 9) throw std::runtime_error("Usage: emp_ag_keccak party port batch ssp KRRW|WRK BMM|CSW leaky|cut fixture_dir");
    int party = std::stoi(argv[1]), port = std::stoi(argv[2]);
    int batch = std::stoi(argv[3]), ssp = std::stoi(argv[4]);
    std::string auth = argv[5], base = argv[6], prep_name = argv[7], dir = argv[8];
    if ((party != 1 && party != 2) || (batch != 1 && batch != 17) ||
        (ssp != 40 && ssp != 64) || (auth != "KRRW" && auth != "WRK") ||
        (base != "BMM" && base != "CSW") || (prep_name != "leaky" && prep_name != "cut")) throw std::runtime_error("Invalid configuration");
    auto art = load_circuit(dir+"/keccak.txt", batch);
    auto input = read_bytes(dir+"/input.bin"), expected = read_bytes(dir+"/expected.bin");
    if (input.size() != 1600u*batch || expected.size() != input.size())
      throw std::runtime_error("Invalid fixture length");
    session::RawBindings binding;
    binding.inputs.resize(2);
    auto half = input.size()/2;
    binding.inputs[party-1] = session::Bits(input.begin()+(party-1)*half, input.begin()+party*half);
    ag::ProtocolOptions options;
    options.auth = auth == "WRK" ? ag::Auth::WRK : ag::Auth::KRRW;
    auto prep = prep_name == "cut" ? ag::cut_and_choose_prep<2>(38400LL*batch, 1)
                                   : ag::AndPrepFactory<2>{};
    const int64_t plan = BenchSession::planned_cots(*art, ssp, prep, {}, options);
    ThreadPool pool(4);
    Snapshot t0;
    BenchSession sess(party, port, nullptr, &pool, options, ssp, 1, std::nullopt,
                 base == "BMM" ? BaseOtKind::BMM : BaseOtKind::CSW, plan, plan, prep);
    Snapshot t1(sess.traffic());
    auto job = sess.prepare_computation(art);
    Snapshot t2(sess.traffic());
    auto result = sess.run_computation(std::move(job), binding);
    Snapshot t3(sess.traffic());
    if (result.outputs.size() != 1 || !result.outputs[0] || *result.outputs[0] != expected)
      throw std::runtime_error("Secure evaluation differs from independent reference");
    emit("setup", t0, t1, party, batch, ssp, auth, base, prep_name, plan);
    emit("preprocessing", t1, t2, party, batch, ssp, auth, base, prep_name, plan);
    emit("online", t2, t3, party, batch, ssp, auth, base, prep_name, plan);
    std::printf("CHECK,party=%d,output=PASS,ands=%llu,cot=SilentFerret,lpn=B12,lanes=1,pool=4,ferret_threads=2\n",
                party, (unsigned long long)sess.num_and());
    return 0;
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}

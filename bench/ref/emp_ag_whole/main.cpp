#include <chrono>
#include <cstdio>
#include <ctime>
#include <functional>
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
inline std::function<void(int)> prep_hook;
inline void mark_prep(int id) {
  if (prep_hook) prep_hook(id);
}
}

#include "emp-ag/emp-ag.h"
#include "emp-tool/ir/transform.h"
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/resource.h>
#include <vector>

using namespace emp;
using BenchSession = AGMPCSession<2>;

struct RoleSpec {
  std::string name;
  uint32_t offset = 0;
  uint32_t width = 0;
  circuit::InputKind kind = circuit::InputKind::Public;
  int owner = PUBLIC;
};

static std::vector<RoleSpec> read_roles(const std::string &path) {
  std::ifstream f(path);
  if (!f) throw std::runtime_error("Cannot open roles file: " + path);
  std::vector<RoleSpec> roles;
  std::string line;
  while (std::getline(f, line)) {
    if (line.empty() || line[0] == '#') continue;
    std::istringstream iss(line);
    RoleSpec r;
    std::string cls;
    if (!(iss >> r.name >> r.offset >> r.width >> cls))
      throw std::runtime_error("Malformed roles line: " + line);
    if (cls == "party0") {
      r.kind = circuit::InputKind::Party;
      r.owner = 1;
    } else if (cls == "party1") {
      r.kind = circuit::InputKind::Party;
      r.owner = 2;
    } else if (cls == "public_online" || cls == "public_const") {
      r.kind = circuit::InputKind::Public;
      r.owner = PUBLIC;
    } else {
      throw std::runtime_error("Unknown input class in roles file: " + cls);
    }
    roles.push_back(std::move(r));
  }
  if (roles.empty()) throw std::runtime_error("Empty roles file: " + path);
  return roles;
}

struct VectorData {
  std::string header;
  std::vector<uint8_t> inputs;
  std::vector<uint8_t> outputs;
};

static VectorData read_vector(const std::string &path) {
  std::ifstream f(path);
  if (!f) throw std::runtime_error("Cannot open vector file: " + path);
  VectorData v;
  std::string line;
  while (std::getline(f, line)) {
    if (line.empty()) continue;
    if (line[0] == '#') {
      v.header = line;
      continue;
    }
    std::istringstream iss(line);
    std::string tag;
    size_t n = 0;
    if (!(iss >> tag >> n)) throw std::runtime_error("Malformed vector header: " + line);
    std::string bits;
    if (!std::getline(f, bits)) throw std::runtime_error("Missing bitstring for " + tag);
    while (!bits.empty() && std::isspace((unsigned char)bits.back())) bits.pop_back();
    if (bits.size() != n)
      throw std::runtime_error("Bitstring length mismatch for " + tag);
    std::vector<uint8_t> out(n);
    for (size_t i = 0; i < n; ++i) {
      if (bits[i] == '0') out[i] = 0;
      else if (bits[i] == '1') out[i] = 1;
      else throw std::runtime_error("Non-binary character in vector file");
    }
    if (tag == "inputs") v.inputs = std::move(out);
    else if (tag == "outputs") v.outputs = std::move(out);
    else throw std::runtime_error("Unknown vector section: " + tag);
  }
  if (v.inputs.empty() || v.outputs.empty())
    throw std::runtime_error("Incomplete vector file: " + path);
  return v;
}

static inline bool parse_u32(const char *&p, uint32_t &out) {
  while (*p == ' ' || *p == '\t') ++p;
  if (*p < '0' || *p > '9') return false;
  uint64_t val = 0;
  while (*p >= '0' && *p <= '9') {
    val = val * 10 + (uint64_t)(*p - '0');
    ++p;
  }
  if (val > UINT32_MAX) return false;
  out = (uint32_t)val;
  return true;
}

struct LoadedCircuit {
  std::shared_ptr<circuit::ComputationArtifact> artifact;
  uint64_t raw_gates = 0;
  uint64_t raw_wires = 0;
  uint64_t compact_gates = 0;
  uint64_t compact_wires = 0;
  uint64_t and_gates = 0;
  uint64_t xor_gates = 0;
  uint64_t not_gates = 0;
  uint64_t eqw_folded = 0;
};

static LoadedCircuit load_bristol_circuit(const std::string &path,
                                          const std::vector<RoleSpec> &roles) {
  FILE *fp = std::fopen(path.c_str(), "rb");
  if (!fp) throw std::runtime_error("Cannot open Bristol file: " + path);
  std::vector<char> io_buf(1 << 20);
  std::setvbuf(fp, io_buf.data(), _IOFBF, io_buf.size());

  char line[4096];
  auto next_nonempty = [&]() -> bool {
    while (std::fgets(line, sizeof(line), fp)) {
      const char *p = line;
      while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
      if (*p != '\0' && *p != '#') return true;
    }
    return false;
  };

  if (!next_nonempty()) {
    std::fclose(fp);
    throw std::runtime_error("Empty Bristol file");
  }
  const char *p = line;
  uint32_t ng = 0, nw = 0;
  if (!parse_u32(p, ng) || !parse_u32(p, nw)) {
    std::fclose(fp);
    throw std::runtime_error("Invalid Bristol line 1");
  }

  if (!next_nonempty()) {
    std::fclose(fp);
    throw std::runtime_error("Missing Bristol input header");
  }
  p = line;
  uint32_t n_in_groups = 0;
  if (!parse_u32(p, n_in_groups)) {
    std::fclose(fp);
    throw std::runtime_error("Invalid Bristol input group count");
  }
  uint64_t total_in = 0;
  for (uint32_t i = 0; i < n_in_groups; ++i) {
    uint32_t w = 0;
    if (!parse_u32(p, w)) {
      std::fclose(fp);
      throw std::runtime_error("Invalid Bristol input group width");
    }
    total_in += w;
  }

  if (!next_nonempty()) {
    std::fclose(fp);
    throw std::runtime_error("Missing Bristol output header");
  }
  p = line;
  uint32_t n_out_groups = 0;
  if (!parse_u32(p, n_out_groups)) {
    std::fclose(fp);
    throw std::runtime_error("Invalid Bristol output group count");
  }
  uint64_t total_out = 0;
  for (uint32_t i = 0; i < n_out_groups; ++i) {
    uint32_t w = 0;
    if (!parse_u32(p, w)) {
      std::fclose(fp);
      throw std::runtime_error("Invalid Bristol output group width");
    }
    total_out += w;
  }

  uint64_t role_in = 0;
  for (const auto &r : roles) {
    if (r.offset != role_in)
      throw std::runtime_error("Non-contiguous roles offsets");
    role_in += r.width;
  }
  if (role_in != total_in)
    throw std::runtime_error("Roles total width does not match Bristol total_in");

  LoadedCircuit res;
  res.raw_gates = ng;
  res.raw_wires = nw;

  std::vector<uint32_t> alias(nw, UINT32_MAX);
  for (uint32_t i = 0; i < total_in; ++i) alias[i] = i;
  uint32_t next_id = (uint32_t)total_in;

  circuit::BooleanProgram prog;
  prog.num_inputs = (uint32_t)total_in;
  prog.gates.reserve(ng);

  for (uint32_t i = 0; i < ng; ++i) {
    if (!next_nonempty()) {
      std::fclose(fp);
      throw std::runtime_error("Unexpected EOF in Bristol gates at gate " + std::to_string(i));
    }
    p = line;
    uint32_t ni = 0, no = 0, a0 = 0, a1 = 0, out_w = 0;
    if (!parse_u32(p, ni) || !parse_u32(p, no) || no != 1) {
      std::fclose(fp);
      throw std::runtime_error("Invalid gate arity");
    }
    if (!parse_u32(p, a0)) {
      std::fclose(fp);
      throw std::runtime_error("Missing gate in0");
    }
    if (ni == 2 && !parse_u32(p, a1)) {
      std::fclose(fp);
      throw std::runtime_error("Missing gate in1");
    }
    if (!parse_u32(p, out_w) || out_w >= nw) {
      std::fclose(fp);
      throw std::runtime_error("Invalid gate output wire");
    }
    while (*p == ' ' || *p == '\t') ++p;
    if (ni == 2 && std::strncmp(p, "AND", 3) == 0) {
      uint32_t m0 = alias[a0], m1 = alias[a1];
      if (m0 == UINT32_MAX || m1 == UINT32_MAX) throw std::runtime_error("Unassigned AND input");
      prog.gates.push_back(circuit::Gate{m0, m1, next_id, circuit::Op::And});
      alias[out_w] = next_id++;
      ++res.and_gates;
    } else if (ni == 2 && std::strncmp(p, "XOR", 3) == 0) {
      uint32_t m0 = alias[a0], m1 = alias[a1];
      if (m0 == UINT32_MAX || m1 == UINT32_MAX) throw std::runtime_error("Unassigned XOR input");
      prog.gates.push_back(circuit::Gate{m0, m1, next_id, circuit::Op::Xor});
      alias[out_w] = next_id++;
      ++res.xor_gates;
    } else if (ni == 1 && std::strncmp(p, "INV", 3) == 0) {
      uint32_t m0 = alias[a0];
      if (m0 == UINT32_MAX) throw std::runtime_error("Unassigned INV input");
      prog.gates.push_back(circuit::Gate{m0, 0, next_id, circuit::Op::Not});
      alias[out_w] = next_id++;
      ++res.not_gates;
    } else if (ni == 1 && std::strncmp(p, "EQW", 3) == 0) {
      uint32_t m0 = alias[a0];
      if (m0 == UINT32_MAX) throw std::runtime_error("Unassigned EQW input");
      alias[out_w] = m0;
      ++res.eqw_folded;
    } else {
      std::fclose(fp);
      throw std::runtime_error(std::string("Unsupported Bristol op: ") + p);
    }
  }
  std::fclose(fp);

  prog.num_wires = next_id;
  prog.outputs.reserve(total_out);
  for (uint32_t i = nw - (uint32_t)total_out; i < nw; ++i) {
    if (alias[i] == UINT32_MAX) throw std::runtime_error("Unassigned output wire");
    prog.outputs.push_back(alias[i]);
  }
  std::vector<uint32_t>().swap(alias);

  circuit::validate_program(prog);
  auto compact = circuit::make_compact(prog, circuit::WireReuse::Linear);
  prog = {};
  std::vector<uint32_t>().swap(compact.nid);

  res.compact_gates = compact.prog.gates.size();
  res.compact_wires = compact.prog.num_wires;

  auto art = std::make_shared<circuit::ComputationArtifact>();
  art->program = std::make_shared<circuit::BooleanProgram>(std::move(compact.prog));
  for (const auto &r : roles) {
    art->io.inputs.push_back({r.width, r.kind, r.owner});
  }
  art->io.outputs = {{(uint32_t)total_out, circuit::OutputKind::Public, PUBLIC}};
  circuit::validate_computation(*art);
  res.artifact = std::move(art);
  return res;
}

static std::string bits_to_hex(const std::vector<uint8_t> &bits) {
  static const char *hex = "0123456789abcdef";
  std::string s;
  s.reserve((bits.size() + 7) / 8 * 2);
  for (size_t i = 0; i < bits.size(); i += 8) {
    uint8_t b = 0;
    for (size_t j = 0; j < 8 && i + j < bits.size(); ++j) {
      if (bits[i + j] & 1) b |= (uint8_t)(1u << j);
    }
    s.push_back(hex[b >> 4]);
    s.push_back(hex[b & 0xf]);
  }
  return s;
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
                 int party, int ssp, const std::string &auth,
                 const std::string &base, const std::string &prep_name,
                 int64_t plan, uint64_t ands) {
  auto k = (std::string_view(phase) == "preprocessing" ||
            std::string_view(phase) == "prep_garble_ship")
               ? bench::garble
               : (std::string_view(phase) == "online" ? bench::evaluate
                                                      : bench::KernelTime{});
  std::printf("RESULT,%d,%d,%s,%s,%s,%s,%lld,%llu,%llu,%llu,%.9f,%.9f,%ld,%.9f,%.9f\n",
              party, ssp, auth.c_str(), base.c_str(), prep_name.c_str(), phase,
              (long long)plan, (unsigned long long)ands,
              (unsigned long long)(end.traffic.sent - begin.traffic.sent),
              (unsigned long long)(end.traffic.received - begin.traffic.received),
              end.wall - begin.wall, end.cpu - begin.cpu, end.peak_rss_kib,
              k.wall, k.thread_cpu);
  std::fflush(stdout);
}

int main(int argc, char **argv) {
  try {
    if (argc != 11) {
      throw std::runtime_error(
          "Usage: emp_ag_whole party port ssp KRRW|WRK BMM|CSW leaky|cut cut_batch "
          "bristol_path roles_path vector_path");
    }
    int party = std::stoi(argv[1]);
    int port = std::stoi(argv[2]);
    int ssp = std::stoi(argv[3]);
    std::string auth = argv[4];
    std::string base = argv[5];
    std::string prep_name = argv[6];
    int64_t cut_batch = std::stoll(argv[7]);
    std::string bristol_path = argv[8];
    std::string roles_path = argv[9];
    std::string vector_path = argv[10];

    if ((party != 1 && party != 2) || ssp < 1 || ssp > 126 ||
        (auth != "KRRW" && auth != "WRK") || (base != "BMM" && base != "CSW") ||
        (prep_name != "leaky" && prep_name != "cut")) {
      throw std::runtime_error("Invalid configuration");
    }

    Snapshot t_load0;
    auto roles = read_roles(roles_path);
    auto loaded = load_bristol_circuit(bristol_path, roles);
    auto vec = read_vector(vector_path);
    Snapshot t_load1;

    if (vec.inputs.size() != loaded.artifact->program->num_inputs)
      throw std::runtime_error("Vector input bit count mismatch");
    if (vec.outputs.size() != loaded.artifact->program->outputs.size())
      throw std::runtime_error("Vector output bit count mismatch");

    std::printf("CIRCUIT,party=%d,raw_gates=%llu,raw_wires=%llu,compact_gates=%llu,"
                "compact_wires=%llu,ands=%llu,xors=%llu,nots=%llu,eqw_folded=%llu,"
                "inputs=%u,outputs=%zu,load_wall_s=%.6f,load_rss_kib=%ld\n",
                party, (unsigned long long)loaded.raw_gates, (unsigned long long)loaded.raw_wires,
                (unsigned long long)loaded.compact_gates, (unsigned long long)loaded.compact_wires,
                (unsigned long long)loaded.and_gates, (unsigned long long)loaded.xor_gates,
                (unsigned long long)loaded.not_gates, (unsigned long long)loaded.eqw_folded,
                loaded.artifact->program->num_inputs, loaded.artifact->program->outputs.size(),
                t_load1.wall - t_load0.wall, t_load1.peak_rss_kib);
    std::fflush(stdout);

    session::RawBindings binding;
    binding.inputs.resize(roles.size());
    for (size_t i = 0; i < roles.size(); ++i) {
      const auto &r = roles[i];
      if (r.kind == circuit::InputKind::Public || r.owner == party) {
        binding.inputs[i] = session::Bits(vec.inputs.begin() + r.offset,
                                          vec.inputs.begin() + r.offset + r.width);
      }
    }

    ag::ProtocolOptions options;
    options.auth = (auth == "WRK") ? ag::Auth::WRK : ag::Auth::KRRW;

    ag::AndPrepFactory<2> prep{};
    if (prep_name == "cut") {
      int64_t bsz = cut_batch > 0 ? cut_batch : (int64_t)loaded.and_gates;
      int64_t nb = ((int64_t)loaded.and_gates + bsz - 1) / bsz;
      prep = ag::cut_and_choose_prep<2>(bsz, nb);
    }

    const int64_t plan = BenchSession::planned_cots(*loaded.artifact, ssp, prep, {}, options);
    ThreadPool pool(4);

    Snapshot t0;
    BenchSession sess(party, port, nullptr, &pool, options, ssp, 1, std::nullopt,
                      (base == "BMM") ? BaseOtKind::BMM : BaseOtKind::CSW,
                      plan, plan, prep);
    Snapshot t1(sess.traffic());

    Snapshot t_after_produce, t_after_garble;
    bool got_m0 = false, got_m1 = false;
    bench::prep_hook = [&](int id) {
      if (id == 0) {
        t_after_produce = Snapshot(sess.traffic());
        got_m0 = true;
      } else if (id == 1) {
        t_after_garble = Snapshot(sess.traffic());
        got_m1 = true;
      }
    };
    auto job = sess.prepare_computation(loaded.artifact);
    bench::prep_hook = nullptr;
    Snapshot t2(sess.traffic());

    if (!got_m0 || !got_m1)
      throw std::runtime_error("Missing preprocessing sub-phase marks");

    auto result = sess.run_computation(std::move(job), binding);
    Snapshot t3(sess.traffic());

    if (result.outputs.size() != 1 || !result.outputs[0])
      throw std::runtime_error("Missing public output");
    const bool match = (*result.outputs[0] == vec.outputs);
    std::string got_hex = bits_to_hex(*result.outputs[0]);
    std::string exp_hex = bits_to_hex(vec.outputs);
    if (!match) {
      throw std::runtime_error("Output K mismatch: got=" + got_hex + " expected=" + exp_hex);
    }

    emit("setup", t0, t1, party, ssp, auth, base, prep_name, plan, loaded.and_gates);
    emit("prep_and_triples", t1, t_after_produce, party, ssp, auth, base, prep_name, plan, loaded.and_gates);
    emit("prep_garble_ship", t_after_produce, t_after_garble, party, ssp, auth, base, prep_name, plan, loaded.and_gates);
    emit("prep_open_masks", t_after_garble, t2, party, ssp, auth, base, prep_name, plan, loaded.and_gates);
    emit("preprocessing", t1, t2, party, ssp, auth, base, prep_name, plan, loaded.and_gates);
    emit("online", t2, t3, party, ssp, auth, base, prep_name, plan, loaded.and_gates);

    std::printf("CHECK,party=%d,output=PASS,ands=%llu,k_hex=%s,cot=SilentFerret,lpn=B12,lanes=1,pool=4,ferret_threads=2\n",
                party, (unsigned long long)sess.num_and(), got_hex.c_str());
    std::fflush(stdout);
    return 0;
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}

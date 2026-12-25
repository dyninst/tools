// pydyn_core: the only code in pydyn that touches Dyninst objects.
// Everything leaves this layer as JSON Lines text (one record per line), so the
// pybind11 module, the standalone probe and the Python side share one schema.
#pragma once

#include <cstdint>
#include <iosfwd>
#include <map>
#include <string>
#include <vector>

namespace pydyn {

// Compile-time facts about the Dyninst install this core was built against.
std::map<std::string, std::string> build_info();

struct ParseOptions {
  int threads = 1;          // <=0: leave the OpenMP default alone
  bool count_insns = false; // decode every block to count instructions (slow on huge inputs)
};

struct LiveOptions {
  bool after = false;
  std::string rules = "master";      // reference rules: master | tailcall-2625
  bool why = false;                  // provenance per live register
  std::vector<std::string> regs;     // only these register names (empty: all)
};

struct SliceOptions {
  bool forward = false;
  std::string reg;                   // pick the assignment whose output names this register
  bool all = false;                  // every assignment of the instruction
  bool follow_calls = false;
  int max_nodes = 2000;
};

// Owns Symtab -> SymtabCodeSource -> CodeObject (DESIGN.md §5.2). Not copyable.
class Session {
public:
  explicit Session(const std::string &path);
  // Byte fixture: code laid out at base, one hint per (name, address) (DESIGN.md §7.8).
  Session(const std::string &arch, const std::vector<uint8_t> &bytes, uint64_t base,
          const std::vector<std::pair<std::string, uint64_t>> &funcs);
  ~Session();
  Session(const Session &) = delete;
  Session &operator=(const Session &) = delete;

  void parse(const ParseOptions &opts);
  bool parsed() const { return parsed_; }
  const std::string &path() const { return path_; }
  std::map<std::string, double> timings() const { return timings_; }
  std::map<std::string, std::string> meta() const;

  // Canonical CFG records, JSON Lines (no meta line; the caller adds it).
  void write_cfg(std::ostream &out) const;

  // Instruction reports for code in this binary (JSON Lines).
  void write_insns_at(std::ostream &out, uint64_t addr, int count, bool check_context) const;
  void write_insns_func(std::ostream &out, const std::string &name_or_addr, bool check_context) const;
  // Decode [start, end) as one stream (e.g. a block), tagged with `tag`.
  void write_insns_range(std::ostream &out, uint64_t start, uint64_t end, bool check_context,
                         const std::string &tag) const;

  // Symbol views (DESIGN.md §7.3): what = plt | versions | entry | vars | funcs.
  // deps: already-resolved paths of DT_NEEDED libraries, for binding PLT slots.
  // sizes: vars adds section, type size and BPatch_variableExpr size; funcs adds the parsed
  // extent (needs parse() first).
  void write_syms(std::ostream &out, const std::string &what, const std::vector<std::string> &deps,
                  bool sizes = false) const;

  // Dataflow (DESIGN.md §7.4, §7.5); all need parse() first.
  void write_live(std::ostream &out, uint64_t addr, const LiveOptions &o) const;
  void write_live_check(std::ostream &out, const std::string &func, const std::string &rules, int max_mismatch,
                        bool shared_analyzer) const;
  void write_ipa_ra(std::ostream &out, const std::string &func) const;
  void write_slice(std::ostream &out, uint64_t addr, const SliceOptions &o) const;
  void write_jt(std::ostream &out, uint64_t addr, bool all = false) const;

  struct Impl;

private:
  std::string path_;
  Impl *impl_;
  bool parsed_ = false;
  ParseOptions opts_;
  std::map<std::string, double> timings_;
};

// Decode raw bytes for an architecture name (x86_64, i386, aarch64, ppc64le, riscv64, ...).
void write_insns_bytes(std::ostream &out, const std::string &arch, const std::vector<uint8_t> &bytes,
                       uint64_t base, bool check_context);

std::vector<std::string> arch_names();

// Rewrite spec (DESIGN.md §7.7), built by the Python spec parser.
struct SnipExpr {
  std::string kind;            // int | id | str | param | retval | op | call | incr | seq
  long long ival = 0;          // int value / param index
  std::string sval;            // string constant / operator / callee / counter name
  std::vector<SnipExpr> args;  // operands / call arguments / sequence items
};

struct PointSpec {
  std::string where;           // entry | exit | call | addr
  std::string func;            // exact name, or "re:<regex>"
  uint64_t addr = 0;           // for where == "addr"
  SnipExpr snip;
};

// BPatch static rewrite of in_path to out_path (needs the bpatch feature).
// liveness=false is BPatch::setLivenessAnalysis(false): every register is saved in each tramp.
void write_rewrite(std::ostream &out, const std::string &in_path, const std::string &out_path,
                   const std::vector<PointSpec> &points, const std::vector<std::string> &libs,
                   bool liveness = true);

// Springboards and relocated code of a rewritten binary, per instrumented function.
void write_tramps(std::ostream &out, const std::string &path, const std::vector<uint64_t> &func_addrs,
                  const std::vector<std::string> &func_names);

// ABI register sets of an architecture, by register name.
void write_abi(std::ostream &out, const std::string &arch);

// On SIGSEGV/SIGBUS/SIGABRT/SIGILL/SIGFPE: write "pydyn-crash <pid> <sig>" to stderr and stop
// with SIGSTOP so the parent can attach gdb; on SIGCONT the default action proceeds.
void install_crash_stop();

} // namespace pydyn

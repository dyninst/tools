// Dataflow views (DESIGN.md §7.4, §7.5): liveness (Dyninst's answer and a reference solver
// with provenance), ipa-ra audit, ABI sets, recording slicer, jump tables. JSON Lines.
#include "jsonw.h"
#include "pydyn_core.h"
#include "session_impl.h"

#include <ABI.h>
#include "pydyn_features.h"
#if PYDYN_HAVE_LIVENESS_SET
#include <registers/abi.h>
#endif
#include <AbslocInterface.h>
#include <CFG.h>
#include <CodeObject.h>
#include <Graph.h>
#include <Instruction.h>
#include <InstructionDecoder.h>
#include <Location.h>
#include <Node.h>
#include <Edge.h>
#include <SymEval.h>
#include <bitArray.h>
#include <liveness.h>
#include <registers/x86_64_regs.h>
#include <registers/x86_regs.h>
#include <slicing.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <memory>
#include <mutex>
#include <ostream>
#include <set>
#include <stdexcept>

using namespace Dyninst;
using namespace Dyninst::ParseAPI;
using namespace Dyninst::InstructionAPI;

namespace pydyn {
namespace {

// Dyninst's isArchitectureAMDGPU was removed from Architecture.h after 525ae8084d; keep our own.
bool is_amdgpu(Architecture a) {
  return a == Arch_amdgpu_gfx908 || a == Arch_amdgpu_gfx90a || a == Arch_amdgpu_gfx940 || a == Arch_amdgpu_gfx950;
}

// ------------------------------------------------------------------ ABI view
// Master's ABI (ABI::getABI(width), bitArray sets, getIndexMap) and #2535's
// (Dyninst::ABI::get(arch), LivenessSet sets over one bit per base register) seen the same way:
// a register layout, an index lookup, and every calling-convention set as a bitArray.

struct AbiView {
  Architecture arch = Arch_none;
  size_t n = 0;
  std::vector<std::vector<MachRegister>> regs_at;  // index -> registers with that bit
  bitArray callRead, callWritten, returnRead, returns, params, syscallRead, syscallWritten, all;
#if PYDYN_HAVE_LIVENESS_SET
  const Dyninst::ABI *abi = nullptr;
  explicit AbiView(const Dyninst::ABI *a) : abi(a) {
    arch = a->getArchitecture();
    n = a->size();
    regs_at.resize(n);
    for (size_t i = 0; i < n; ++i) regs_at[i].push_back(a->getRegister(i));
    callRead = a->getCallReadRegisters().bits();
    callWritten = a->getCallWrittenRegisters().bits();
    returnRead = a->getReturnReadRegisters().bits();
    returns = a->getReturnRegisters().bits();
    params = a->getParameterRegisters().bits();
    syscallRead = a->getSyscallReadRegisters().bits();
    syscallWritten = a->getSyscallWrittenRegisters().bits();
    all = a->getAllRegs().bits();
  }
  int getIndex(MachRegister r) const { return abi->getIndex(r); }
#else
  ABI *abi = nullptr;
  explicit AbiView(ABI *a) : abi(a) {
    auto *m = a->getIndexMap();
    n = a->getBitArray().size();
    regs_at.resize(n);
    for (auto &kv : *m)
      if (kv.second >= 0 && static_cast<size_t>(kv.second) < n) regs_at[kv.second].push_back(kv.first);
    arch = (m && !m->empty()) ? m->begin()->first.getArchitecture() : Arch_none;
    callRead = a->getCallReadRegisters();
    callWritten = a->getCallWrittenRegisters();
    returnRead = a->getReturnReadRegisters();
    returns = a->getReturnRegisters();
    params = a->getParameterRegisters();
    syscallRead = a->getSyscallReadRegisters();
    syscallWritten = a->getSyscallWrittenRegisters();
    all = a->getAllRegs();
  }
  int getIndex(MachRegister r) const { return abi->getIndex(r); }
#endif
  bitArray empty() const { return bitArray(n); }
};

// ------------------------------------------------------------------ register names

struct RegNames {
  std::vector<std::string> by_index;
  explicit RegNames(const AbiView &abi) {
    by_index.assign(abi.n, "");
    for (size_t i = 0; i < abi.n; ++i)
      for (auto &r : abi.regs_at[i]) {
        std::string nm = r.name();
        auto p = nm.rfind("::");
        if (p != std::string::npos) nm = nm.substr(p + 2);
        std::string &slot = by_index[i];
        // Several registers can share an index; keep the shortest name, then the first in order.
        if (slot.empty() || nm.size() < slot.size()) slot = nm;
      }
  }
  std::string name(size_t i) const {
    return i < by_index.size() && !by_index[i].empty() ? by_index[i] : "#" + std::to_string(i);
  }
  std::vector<std::string> names(const bitArray &b) const {
    std::vector<std::string> v;
    for (size_t i = 0; i < b.size(); ++i)
      if (b[i]) v.push_back(name(i));
    return v;
  }
};

bool keep_reg(const std::vector<std::string> &filter, const std::string &n) {
  return filter.empty() || std::find(filter.begin(), filter.end(), n) != filter.end();
}

// ------------------------------------------------------------------ reference rules

// Mirrors dataflowAPI/src/liveness.C. "master" = master 525ae8084d; "tailcall-2625" = the
// #2625 change (a branch into a function entry reads call-read | return-read).
struct Rules {
  bool tailcall_2625 = false;
  // dyninst/dyninst#2535: an architecture's syscall sets apply only to its own
  // syscall instruction (x86_64 syscall, i386 int 0x80, riscv64 ecall); every other trap reads
  // every register and kills none. Each MMX register has its own bit; registers are indexed
  // through the ABI (no ppc64 -> ppc32 remap, no mm -> mm0 collapse).
  bool liveset_2535 = false;
  static Rules parse(const std::string &s) {
    Rules r;
    if (s == "master" || s == "master-525ae80" || s.empty()) return r;
    if (s == "tailcall-2625") {
      r.tailcall_2625 = true;
      return r;
    }
    if (s == "liveset-2535") {
#if !PYDYN_HAVE_LIVENESS_SET
      throw std::runtime_error("rules liveset-2535 need a Dyninst with registers/LivenessSet.h (#2535); "
                               "this build has master's ABI: use --rules master");
#endif
      r.liveset_2535 = true;
      return r;
    }
    throw std::runtime_error("unknown liveness rules: " + s + " (master | tailcall-2625 | liveset-2535)");
  }
};

struct RW {
  bitArray read, written;
  std::vector<std::string> why;  // per read bit: the rule that made it read (index = bit)
  unsigned size = 0;
};

bool is_mmx(MachRegister r) {
  auto a = r.getArchitecture();
  if (a == Arch_x86) return r.regClass() == x86::MMX;
  if (a == Arch_x86_64) return r.regClass() == x86_64::MMX;
  return false;
}

bool amdgpu_lane_vector(MachRegister r) {
  return is_amdgpu(r.getArchitecture()) && r.isVector() && !r.isControlStatus();
}

bool exit_block(Block *b) {
  bool inter = false, intra = false;
  for (ParseAPI::Edge *e : b->targets()) {
    if (e->type() == CATCH) continue;
    if (e->interproc()) inter = true; else intra = true;
  }
  return inter && !intra;
}

bool tail_call_edge(ParseAPI::Edge *e) {
  switch (e->type()) {
    case COND_TAKEN: case DIRECT: case INDIRECT: break;
    default: return false;
  }
  if (e->interproc()) return true;
  if (e->sinkEdge()) return false;
  Block *t = e->trg();
  return t->obj()->findFuncByEntry(t->region(), t->start()) != nullptr;
}

class RefLiveness {
public:
  RefLiveness(const AbiView *abi, int width, Rules rules) : abi_(abi), width_(width), rules_(rules) {}

  // Takes the Instruction by value, as liveness.C's calcRWSets does, so both see the same
  // implicit registers.
  // #2535's usesSyscallConvention.
  bool syscall_convention(const Instruction &in) const {
    switch (abi_->arch) {
      case Arch_x86_64: return in.getOperation().getID() == e_syscall;
      case Arch_x86: {
        if (in.getOperation().getID() != e_int) return false;
        Result v = in.getOperand(0).getValue()->eval();
        return v.defined && v.convert<uint8_t>() == 0x80;
      }
      case Arch_riscv64: return in.getOperation().getID() == riscv64_op_ecall;
      default: return false;
    }
  }

  RW rw(Instruction in, Block *blk, Address a) {
    RW r;
    r.read = abi_->empty();
    r.written = abi_->empty();
    r.why.assign(r.read.size(), "");
    r.size = in.size();
    std::string text = insn_text(in, a);
    auto mark_read = [&](int idx, const std::string &why) {
      if (idx < 0) return;
      if (!r.read[static_cast<size_t>(idx)]) r.why[static_cast<size_t>(idx)] = why;
      r.read[static_cast<size_t>(idx)] = true;
    };
    auto or_read = [&](const bitArray &b, const std::string &why) {
      for (size_t i = 0; i < b.size(); ++i)
        if (b[i]) mark_read(static_cast<int>(i), why);
    };
    auto flags = [&](bool rd, const std::string &why) {
      std::vector<MachRegister> fl;
      if (width_ == 4) fl = {x86::of, x86::cf, x86::pf, x86::af, x86::zf, x86::sf, x86::df, x86::tf, x86::nt_};
      else fl = {x86_64::of, x86_64::cf, x86_64::pf, x86_64::af, x86_64::zf, x86_64::sf, x86_64::df, x86_64::tf,
                 x86_64::nt_};
      for (auto f : fl) {
        int i = abi_->getIndex(f);
        if (i < 0) continue;
        if (rd) mark_read(i, why); else r.written[static_cast<size_t>(i)] = true;
      }
    };
    std::set<RegisterAST::Ptr> rd, wr;
    in.getReadSet(rd);
    in.getWriteSet(wr);
    for (auto &p : rd) {
      MachRegister cur = p->getID();
      if (rules_.liveset_2535) { mark_read(abi_->getIndex(cur), "read by " + text); continue; }
      if (cur.getArchitecture() == Arch_ppc64) cur = MachRegister((cur.val() & ~Arch_ppc64) | Arch_ppc32);
      MachRegister base = cur.getBaseRegister();
      if (base == x86::flags || base == x86_64::flags) { flags(true, "read by " + text); continue; }
      if (is_mmx(base)) base = width_ == 4 ? x86::mm0 : x86_64::mm0;
      mark_read(abi_->getIndex(base), "read by " + text);
    }
    for (auto &p : wr) {
      MachRegister cur = p->getID();
      if (rules_.liveset_2535) {
        int idx = abi_->getIndex(cur);
        if (idx < 0) continue;
        r.written[static_cast<size_t>(idx)] = true;
        MachRegister base = cur.getBaseRegister();
        bool fl = base == x86::flags || base == x86_64::flags;
        if ((!fl && cur != base && (cur.size() < 4 || is_mmx(cur))) || amdgpu_lane_vector(base))
          mark_read(idx, "partial write by " + text + " (keeps the other bits; rule liveset-2535)");
        continue;
      }
      if (cur.getArchitecture() == Arch_ppc64) cur = MachRegister((cur.val() & ~Arch_ppc64) | Arch_ppc32);
      MachRegister base = cur.getBaseRegister();
      if (base == x86::flags || base == x86_64::flags) { flags(false, ""); continue; }
      if (is_mmx(base)) base = width_ == 4 ? x86::mm0 : x86_64::mm0;
      int idx = abi_->getIndex(base);
      if (idx < 0) continue;
      r.written[static_cast<size_t>(idx)] = true;
      if ((cur != base && cur.size() < 4) || is_mmx(base) || amdgpu_lane_vector(base))
        mark_read(idx, "partial write by " + text + " (keeps the other bits)");
    }
    std::string at = hexaddr(a);
    if (in.isCall()) {
      or_read(abi_->callRead, "call-read at " + at + " (" + text + ")");
      if (blk->lastInsnAddr() == a) r.written |= abi_->callWritten;
    } else if (in.isReturn()) {
      or_read(abi_->returnRead, "return-read at " + at + " (" + text + ")");
    } else if (in.isBranch()) {
      bool tail = false;
      bool kills = !in.allowsFallThrough() && exit_block(blk);
      if (rules_.tailcall_2625) {
        for (ParseAPI::Edge *e : blk->targets())
          if (tail_call_edge(e)) tail = true;
      } else {
        tail = kills;
      }
      if (tail) {
        bitArray b = abi_->callRead | abi_->returnRead;
        or_read(b, std::string("tail-call ") + (rules_.tailcall_2625 ? "(rule tailcall-2625) " : "") +
                       "at " + at + " (" + text + "): call-read | return-read");
        if (kills) r.written |= abi_->callWritten;
      }
    } else if (in.isInterrupt() || in.isSyscall()) {
      if (!rules_.liveset_2535 || syscall_convention(in)) {
        or_read(abi_->syscallRead, "syscall-read at " + at + " (" + text + ")");
        r.written |= abi_->syscallWritten;
      } else {
        or_read(abi_->all, "trap at " + at + " (" + text + ") reads every register (rule liveset-2535)");
      }
    }
    return r;
  }

  // Per-instruction info of a block, decoded the way liveness.C's summary loop does.
  struct Insn { Address a; RW rw; };
  const std::vector<Insn> &insns(Block *b) {
    auto it = insns_.find(b);
    if (it != insns_.end()) return it->second;
    std::vector<Insn> &v = insns_[b];
    const unsigned char *p = static_cast<const unsigned char *>(b->region()->getPtrToInstruction(b->start()));
    if (!p) return v;
    InstructionDecoder dec(p, b->size(), b->obj()->cs()->getArch());
    Address cur = b->start();
    for (Instruction in = dec.decode(); in.isValid(); in = dec.decode()) {
      v.push_back({cur, rw(in, b, cur)});
      cur += in.size();
    }
    return v;
  }

  struct Origin {  // why a bit is in IN(block)
    std::string reason;   // use: the rule; via: ""
    Address site = 0;     // use site
    Block *via = nullptr; // successor block it came from (via)
    std::string edge;     // edge type it came over, or "sink"
  };
  struct BlockData {
    bitArray use, def, in, out;
    std::vector<Origin> use_why, in_why, out_why;
  };

  void analyze(Function *f) {
    if (done_.count(f)) return;
    done_.insert(f);
    bitArray all_def = abi_->callRead;
    std::vector<Block *> blocks(f->blocks().begin(), f->blocks().end());
    for (Block *b : blocks) summarize(b, all_def);
    all_def_[f] = all_def;
    bool change = true;
    while (change) {
      change = false;
      for (auto it = blocks.rbegin(); it != blocks.rend(); ++it) {
        Block *b = *it;
        BlockData &d = data_[b];
        bitArray out = abi_->empty();
        std::vector<Origin> out_why(out.size());
        for (ParseAPI::Edge *e : b->targets()) {
          if (e->type() == CALL || e->type() == RET || e->interproc() || e->type() == CATCH) continue;
          if (e->sinkEdge()) {
            for (size_t i = 0; i < out.size(); ++i)
              if (all_def[i] && !out[i]) {
                out[i] = true;
                out_why[i] = {"sink edge from block " + hexaddr(b->start()) +
                                  ": assumed live (call-read | every register this function defines)",
                              b->lastInsnAddr(), nullptr, "sink"};
              }
            continue;
          }
          Block *t = e->trg();
          if (!data_.count(t)) summarize(t, all_def);  // Dyninst would assert here
          BlockData &td = data_[t];
          for (size_t i = 0; i < out.size(); ++i)
            if (td.in[i] && !out[i]) {
              out[i] = true;
              out_why[i] = {"", 0, t, format(e->type())};
            }
        }
        bitArray in = d.use | (out - d.def);
        if (in != d.in || out != d.out) {
          for (size_t i = 0; i < in.size(); ++i)
            if (in[i] && !d.in[i]) d.in_why[i] = d.use[i] ? d.use_why[i] : out_why[i];
          d.in = in;
          d.out = out;
          d.out_why = out_why;
          change = true;
        }
      }
    }
  }

  void summarize(Block *b, bitArray &all_def) {
    if (data_.count(b)) return;
    BlockData &d = data_[b];
    d.use = d.def = d.in = d.out = abi_->empty();
    d.use_why.assign(d.use.size(), Origin());
    d.in_why.assign(d.use.size(), Origin());
    d.out_why.assign(d.use.size(), Origin());
    for (auto &ins : insns(b)) {
      for (size_t i = 0; i < d.use.size(); ++i)
        if (ins.rw.read[i] && !d.def[i] && !d.use[i]) {
          d.use[i] = true;
          d.use_why[i] = {ins.rw.why[i], ins.a, nullptr, ""};
        }
      d.def |= ins.rw.written;
    }
    all_def |= d.def;
  }

  // liveness.C's query() for an instruction location, plus provenance per live bit.
  bitArray at(Function *f, Block *b, Address a, bool after, std::vector<Origin> &why) {
    analyze(f);
    BlockData &d = data_[b];
    if (!after && a == b->start()) { why = d.in_why; return d.in; }
    if (after && a == b->lastInsnAddr()) { why = d.out_why; return d.out; }
    Address lim = after ? a : a - 1;
    bitArray w = d.out;
    why = d.out_why;
    auto &v = insns(b);
    for (auto it = v.rbegin(); it != v.rend() && it->a > lim; ++it) {
      for (size_t i = 0; i < w.size(); ++i) {
        if (it->rw.written[i]) w[i] = false;
        if (it->rw.read[i]) { w[i] = true; why[i] = {it->rw.why[i], it->a, nullptr, ""}; }
      }
    }
    return w;
  }

  // Follow provenance from (block, bit) to the use site; returns the reason and the path.
  std::string explain(Block *b, const Origin &o0, size_t bit, std::vector<std::string> &path, Address &site) {
    Origin o = o0;
    path.push_back(hexaddr(b->start()));
    for (int hop = 0; hop < 256; ++hop) {
      if (!o.reason.empty()) { site = o.site; return o.reason; }
      if (!o.via) return "(no provenance)";
      path.push_back(hexaddr(o.via->start()) + " [" + o.edge + "]");
      o = data_[o.via].in_why[bit];
      if (o.reason.empty() && !o.via) return "(no provenance)";
    }
    return "(path longer than 256 blocks)";
  }

  const bitArray &all_def(Function *f) { return all_def_[f]; }

private:
  const AbiView *abi_;
  int width_;
  Rules rules_;
  std::map<Block *, std::vector<Insn>> insns_;
  std::map<Block *, BlockData> data_;
  std::set<Function *> done_;
  std::map<Function *, bitArray> all_def_;
};

// ------------------------------------------------------------------ ABI choice

// On master, ABI::getABI(arch) supports only AMDGPU; for everything else the ABI (and its
// register index) is fixed when Dyninst is built (DYNINST_CODEGEN_ARCH_*), and selected by
// address width. Liveness of code for another architecture would index the wrong registers,
// so refuse it instead of printing nonsense.
std::string arch_str(Architecture a) {
  switch (a) {
    case Arch_x86: return "i386";
    case Arch_x86_64: return "x86_64";
    case Arch_ppc32: return "ppc32";
    case Arch_ppc64: return "ppc64";
    case Arch_aarch64: return "aarch64";
    case Arch_riscv64: return "riscv64";
    case Arch_none: return "none";
    default: return "arch#" + std::to_string(static_cast<unsigned>(a));
  }
}

bool same_family(Architecture a, Architecture b) {
  auto fam = [](Architecture x) {
    return (x == Arch_ppc32 || x == Arch_ppc64) ? Arch_ppc64 : x;
  };
  return fam(a) == fam(b);
}

#if PYDYN_HAVE_LIVENESS_SET
using AbiPtr = const Dyninst::ABI *;
#else
using AbiPtr = ABI *;
#endif

// One view per ABI object (ABIs are singletons on both APIs), so references stay valid.
const AbiView &view_of(AbiPtr a) {
  static std::mutex mu;
  static std::map<const void *, std::unique_ptr<AbiView>> views;
  std::lock_guard<std::mutex> lock(mu);
  auto &v = views[a];
  if (!v) v.reset(new AbiView(a));
  return *v;
}

#if PYDYN_HAVE_LIVENESS_SET
// #2535: one ABI per architecture, chosen at run time.
const AbiView &abi_for(Architecture code_arch, int /*width*/) {
  return view_of(&Dyninst::ABI::get(code_arch));
}

std::unique_ptr<LivenessAnalyzer> make_analyzer(Architecture code_arch, int width) {
  return std::unique_ptr<LivenessAnalyzer>(new LivenessAnalyzer(code_arch, width));
}
#else
const AbiView &abi_for(Architecture code_arch, int width) {
  ABI *abi = is_amdgpu(code_arch) ? ABI::getABI(code_arch) : ABI::getABI(width);
  const AbiView &v = view_of(abi);
  if (!same_family(v.arch, code_arch))
    throw std::runtime_error(std::string("liveness for ") + arch_str(code_arch) + " code needs a Dyninst built for " +
                             arch_str(code_arch) + ": this build's ABI is " + arch_str(v.arch) +
                             " (ABI::getABI(arch) supports only AMDGPU; the rest is chosen at build time)");
  return v;
}

std::unique_ptr<LivenessAnalyzer> make_analyzer(Architecture code_arch, int width) {
  abi_for(code_arch, width);  // throws when the ABI does not fit
  if (is_amdgpu(code_arch)) return std::unique_ptr<LivenessAnalyzer>(new LivenessAnalyzer(code_arch, width));
  return std::unique_ptr<LivenessAnalyzer>(new LivenessAnalyzer(width));
}
#endif

// ------------------------------------------------------------------ helpers

std::vector<std::pair<Function *, Block *>> owners_of(CodeObject *co, Address a) {
  std::vector<std::pair<Function *, Block *>> r;
  for (CodeRegion *reg : co->cs()->regions()) {
    if (!reg->contains(a)) continue;
    std::set<Block *> bs;
    co->findBlocks(reg, a, bs);
    for (Block *b : bs) {
      std::vector<Function *> fs;
      b->getFuncs(fs);
      for (Function *f : fs) r.emplace_back(f, b);
    }
  }
  std::sort(r.begin(), r.end(), [](const std::pair<Function *, Block *> &x, const std::pair<Function *, Block *> &y) {
    return std::make_pair(x.first->addr(), x.second->start()) < std::make_pair(y.first->addr(), y.second->start());
  });
  return r;
}

bool is_insn_start(Block *b, Address a, Instruction &out) {
  Block::Insns in;
  b->getInsns(in);
  auto it = in.find(a);
  if (it == in.end()) return false;
  out = it->second;
  return true;
}

std::vector<Function *> pick_funcs(CodeObject *co, const std::string &key) {
  std::vector<Function *> fs;
  char *end = nullptr;
  unsigned long long a = std::strtoull(key.c_str(), &end, 0);
  bool is_addr = !key.empty() && end && *end == '\0';
  for (Function *f : co->funcs())
    if (key.empty() || (is_addr ? f->addr() == a : f->name() == key)) fs.push_back(f);
  std::sort(fs.begin(), fs.end(), [](Function *x, Function *y) { return x->addr() < y->addr(); });
  if (fs.empty() && !key.empty()) throw std::runtime_error("no function " + key);
  return fs;
}

} // namespace

// ------------------------------------------------------------------ live

void Session::write_live(std::ostream &out, uint64_t addr, const LiveOptions &o) const {
  CodeObject *co = impl_->co;
  if (!co) throw std::runtime_error("live needs a parsed session");
  Architecture arch = co->cs()->getArch();
  int width = static_cast<int>(co->cs()->getAddressWidth());
  Rules rules = Rules::parse(o.rules);
  auto own = owners_of(co, addr);
  if (own.empty()) throw std::runtime_error("no parsed block contains " + hexaddr(addr));
  for (auto &fb : own) {
    Function *f = fb.first;
    Block *b = fb.second;
    Instruction in;
    if (!is_insn_start(b, addr, in))
      throw std::runtime_error(hexaddr(addr) + " is not an instruction start in block " + hexaddr(b->start()));
    auto lap = make_analyzer(arch, width);  // fresh per query: no state from other functions
    LivenessAnalyzer &la = *lap;
    RegNames names(view_of(la.getABI()));
    bitArray dy;
    Location loc(f, b, addr, in);
    bool ok = la.query(loc, o.after ? LivenessAnalyzer::After : LivenessAnalyzer::Before, dy);
    RefLiveness ref(&view_of(la.getABI()), width, rules);
    std::vector<RefLiveness::Origin> why;
    bitArray rf = ref.at(f, b, addr, o.after, why);
    std::vector<std::string> dn, rn, only_d, only_r;
    for (size_t i = 0; i < rf.size(); ++i) {
      std::string n = names.name(i);
      if (!keep_reg(o.regs, n)) continue;
      bool d = ok && i < dy.size() && dy[i];
      if (d) dn.push_back(n);
      if (rf[i]) rn.push_back(n);
      if (d && !rf[i]) only_d.push_back(n);
      if (rf[i] && !d) only_r.push_back(n);
    }
    {
      JsonObj j(out);
      j.s("r", "LIVE").a("a", addr).a("f", f->addr()).s("fname", f->name()).a("b", b->start())
          .s("when", o.after ? "after" : "before").s("rules", o.rules.empty() ? "master" : o.rules)
          .s("insn", insn_text(in, addr)).b("dyninst_ok", ok).list("dyninst", dn).list("ref", rn)
          .list("only_dyninst", only_d).list("only_ref", only_r);
    }
    if (!o.why) continue;
    for (size_t i = 0; i < rf.size(); ++i) {
      std::string n = names.name(i);
      bool d = ok && i < dy.size() && dy[i];
      if (!keep_reg(o.regs, n) || (!rf[i] && !d)) continue;
      JsonObj j(out);
      j.s("r", "WHY").a("a", addr).a("f", f->addr()).s("reg", n).b("dyninst", d).b("ref", rf[i]);
      if (rf[i]) {
        std::vector<std::string> path;
        Address site = 0;
        std::string reason;
        if (!why[i].reason.empty()) {
          reason = why[i].reason;
          site = why[i].site;
          path.push_back(hexaddr(b->start()));
        } else {
          reason = ref.explain(b, why[i], i, path, site);
        }
        j.s("reason", reason).a("site", site).list("path", path);
      } else {
        j.s("reason", "reference: dead (no read reaches this point under these rules)");
      }
    }
  }
}

void Session::write_live_check(std::ostream &out, const std::string &func, const std::string &rules_s,
                               int max_mismatch, bool shared_analyzer) const {
  CodeObject *co = impl_->co;
  if (!co) throw std::runtime_error("live check needs a parsed session");
  Architecture arch = co->cs()->getArch();
  int width = static_cast<int>(co->cs()->getAddressWidth());
  Rules rules = Rules::parse(rules_s);
  std::unique_ptr<LivenessAnalyzer> shared;
  if (shared_analyzer) shared = make_analyzer(arch, width);
  size_t nf = 0, npts = 0, nmis = 0, nfmis = 0, nskip = 0;
  std::unique_ptr<RegNames> names;
  for (Function *f : pick_funcs(co, func)) {
    ++nf;
    std::unique_ptr<LivenessAnalyzer> fresh;
    LivenessAnalyzer *la = shared.get();
    if (!la) { fresh = make_analyzer(arch, width); la = fresh.get(); }
    if (!names) names.reset(new RegNames(view_of(la->getABI())));
    RefLiveness ref(&view_of(la->getABI()), width, rules);
    std::vector<Block *> blocks(f->blocks().begin(), f->blocks().end());
    std::sort(blocks.begin(), blocks.end(), [](Block *x, Block *y) { return x->start() < y->start(); });
    bool fmis = false;
    for (Block *b : blocks) {
      // Dyninst asserts on an intraproc successor outside the function (shared code); skip those.
      bool odd = false;
      for (ParseAPI::Edge *e : b->targets())
        if (!(e->type() == CALL || e->type() == RET || e->interproc() || e->type() == CATCH || e->sinkEdge()) &&
            !f->contains(e->trg()))
          odd = true;
      if (odd) { ++nskip; continue; }
      Block::Insns ins;
      b->getInsns(ins);
      for (auto &kv : ins) {
        for (int after = 0; after < 2; ++after) {
          ++npts;
          bitArray dy;
          Location loc(f, b, kv.first, kv.second);
          bool ok = la->query(loc, after ? LivenessAnalyzer::After : LivenessAnalyzer::Before, dy);
          std::vector<RefLiveness::Origin> why;
          bitArray rf = ref.at(f, b, kv.first, after != 0, why);
          if (ok && dy == rf) continue;
          ++nmis;
          fmis = true;
          if (static_cast<int>(nmis) > max_mismatch) continue;
          std::vector<std::string> od, orf;
          for (size_t i = 0; i < rf.size(); ++i) {
            bool d = ok && i < dy.size() && dy[i];
            if (d && !rf[i]) od.push_back(names->name(i));
            if (rf[i] && !d) orf.push_back(names->name(i));
          }
          JsonObj j(out);
          j.s("r", "LMIS").a("a", kv.first).a("f", f->addr()).s("fname", f->name()).a("b", b->start())
              .s("when", after ? "after" : "before").b("dyninst_ok", ok).list("only_dyninst", od)
              .list("only_ref", orf).s("insn", insn_text(kv.second, kv.first));
        }
      }
    }
    nfmis += fmis;
  }
  JsonObj j(out);
  j.s("r", "LSUM").u("funcs", nf).u("points", npts).u("mismatches", nmis).u("mismatch_funcs", nfmis)
      .u("skipped_blocks", nskip).s("rules", rules_s.empty() ? "master" : rules_s)
      .s("analyzer", shared_analyzer ? "shared" : "fresh-per-function");
}

// ------------------------------------------------------------------ ipa-ra audit

void Session::write_ipa_ra(std::ostream &out, const std::string &func) const {
  CodeObject *co = impl_->co;
  if (!co) throw std::runtime_error("ipa-ra audit needs a parsed session");
  int width = static_cast<int>(co->cs()->getAddressWidth());
  const AbiView &abi = abi_for(co->cs()->getArch(), width);
  RegNames names(abi);
  bitArray clobber = abi.callWritten - abi.returns;
  RefLiveness ref(&abi, width, Rules());
  size_t ncalls = 0, nflag = 0;
  for (Function *f : pick_funcs(co, func)) {
    std::vector<Block *> blocks(f->blocks().begin(), f->blocks().end());
    std::sort(blocks.begin(), blocks.end(), [](Block *x, Block *y) { return x->start() < y->start(); });
    for (Block *b : blocks) {
      ParseAPI::Edge *call = nullptr, *ft = nullptr;
      for (ParseAPI::Edge *e : b->targets()) {
        if (e->type() == CALL) call = e;
        if (e->type() == CALL_FT) ft = e;
      }
      if (!call || !ft || ft->sinkEdge()) continue;
      // Only real calls follow the call ABI; a syscall also gets a CALL edge but clobbers its own set.
      Instruction last = b->getInsn(b->lastInsnAddr());
      if (!last.isValid() || !last.isCall()) continue;
      ++ncalls;
      // Read before written in the fall-through block (flags excluded: rarely meaningful here).
      bitArray written = abi.empty();
      std::map<size_t, Address> first;
      for (auto &ins : ref.insns(ft->trg())) {
        for (size_t i = 0; i < clobber.size(); ++i)
          if (clobber[i] && ins.rw.read[i] && !written[i] && !first.count(i) &&
              ins.rw.why[i].compare(0, 8, "read by ") == 0)
            first[i] = ins.a;
        written |= ins.rw.written;
      }
      std::vector<std::string> regs, sites;
      for (auto &kv : first) {
        std::string n = names.name(kv.first);
        if (n.size() == 2 && n[1] == 'f') continue;  // x86 flag bits
        regs.push_back(n);
        sites.push_back(hexaddr(kv.second));
      }
      if (regs.empty()) continue;
      ++nflag;
      std::string callee = call->sinkEdge() ? "?" : "";
      if (!call->sinkEdge()) {
        Function *cf = co->findFuncByEntry(call->trg()->region(), call->trg()->start());
        callee = cf ? cf->name() : hexaddr(call->trg()->start());
      }
      JsonObj j(out);
      j.s("r", "IPARA").a("f", f->addr()).s("fname", f->name()).a("call", b->lastInsnAddr()).s("callee", callee)
          .a("ft", ft->trg()->start()).list("regs", regs).list("first_read", sites);
    }
  }
  JsonObj j(out);
  j.s("r", "IPASUM").u("calls", ncalls).u("flagged", nflag);
}

// ------------------------------------------------------------------ ABI

void write_abi(std::ostream &out, const std::string &arch) {
  Architecture a = arch_of(arch);
  const AbiView &abi = abi_for(a, (a == Arch_x86 || a == Arch_ppc32) ? 4 : 8);
  RegNames names(abi);
  const std::pair<const char *, const bitArray *> sets[] = {
      {"call_read", &abi.callRead},     {"call_written", &abi.callWritten},
      {"return_read", &abi.returnRead}, {"return", &abi.returns},
      {"param", &abi.params},           {"syscall_read", &abi.syscallRead},
      {"syscall_written", &abi.syscallWritten}, {"all", &abi.all}};
  {
    JsonObj j(out);
    j.s("r", "ABIIDX").s("arch", arch).u("bits", abi.n).list("names", names.by_index);
  }
  for (auto &s : sets) {
    JsonObj j(out);
    j.s("r", "ABI").s("arch", arch).s("set", s.first).list("regs", names.names(*s.second));
  }
}

// ------------------------------------------------------------------ slice

namespace {
struct Decision {
  std::string cb;
  Address a;
  std::string what, decision;
};

class RecordingPredicates : public Slicer::Predicates {
public:
  RecordingPredicates(bool follow_calls, size_t max_nodes) : follow_(follow_calls), max_(max_nodes) {}
  std::vector<Decision> log;
  size_t nodes = 0;
  bool truncated = false;

  bool widenAtPoint(AssignmentPtr a) override { rec("widenAtPoint", a, false); return false; }
  bool endAtPoint(AssignmentPtr a) override { rec("endAtPoint", a, false); return false; }
  bool followCall(ParseAPI::Function *callee, CallStack_t &, AbsRegion arg) override {
    log.push_back({"followCall", callee ? callee->addr() : 0, (callee ? callee->name() : "?") + " " + arg.format(),
                   follow_ ? "follow" : "not followed"});
    return follow_;
  }
  std::vector<ParseAPI::Function *> followCallBackward(ParseAPI::Block *b, CallStack_t &cs,
                                                       AbsRegion arg) override {
    log.push_back({"followCallBackward", b ? b->start() : 0, arg.format(), follow_ ? "follow" : "not followed"});
    if (!follow_) return {};
    return Slicer::Predicates::followCallBackward(b, cs, arg);
  }
  bool addPredecessor(AbsRegion reg) override {
    log.push_back({"addPredecessor", 0, reg.format(), "yes"});
    return true;
  }
  bool widenAtAssignment(const AbsRegion &in, const AbsRegion &o) override {
    log.push_back({"widenAtAssignment", 0, in.format() + " -> " + o.format(), "no"});
    return false;
  }
  bool addNodeCallback(AssignmentPtr a, std::set<ParseAPI::Edge *> &) override {
    ++nodes;
    bool go = nodes <= max_;
    if (!go) truncated = true;
    rec("addNodeCallback", a, go);
    return go;
  }
  bool ignoreEdge(ParseAPI::Edge *e) override {
    (void)e;
    return false;
  }

private:
  void rec(const char *cb, const AssignmentPtr &a, bool v) {
    log.push_back({cb, a ? a->addr() : 0, a ? a->format() : "", v ? "true" : "false"});
  }
  bool follow_;
  size_t max_;
};
} // namespace

void Session::write_slice(std::ostream &out, uint64_t addr, const SliceOptions &o) const {
  CodeObject *co = impl_->co;
  if (!co) throw std::runtime_error("slice needs a parsed session");
  auto own = owners_of(co, addr);
  if (own.empty()) throw std::runtime_error("no parsed block contains " + hexaddr(addr));
  Function *f = own.front().first;
  Block *b = own.front().second;
  Instruction in;
  if (!is_insn_start(b, addr, in)) throw std::runtime_error(hexaddr(addr) + " is not an instruction start");
  AssignmentConverter conv(true, true);
  std::vector<Assignment::Ptr> as;
  conv.convert(in, addr, f, b, as);
  {
    JsonObj j(out);
    std::vector<std::string> outs;
    for (auto &x : as) outs.push_back(x->format());
    j.s("r", "SSTART").a("a", addr).a("f", f->addr()).s("fname", f->name()).s("insn", insn_text(in, addr))
        .s("dir", o.forward ? "forward" : "backward").list("assignments", outs);
  }
  std::vector<Assignment::Ptr> pick;
  for (auto &x : as) {
    std::string ob = x->out().format();
    bool match = o.reg.empty() || ob.find(o.reg) != std::string::npos;
    if (o.reg.empty() && !o.all && &x != &as.front()) match = false;
    if (match) pick.push_back(x);
  }
  if (pick.empty()) throw std::runtime_error("no assignment at " + hexaddr(addr) + " writes " + o.reg);
  for (auto &a : pick) {
    RecordingPredicates pred(o.follow_calls, static_cast<size_t>(o.max_nodes));
    Slicer s(a, b, f, true, true);
    GraphPtr g = o.forward ? s.forwardSlice(pred) : s.backwardSlice(pred);
    std::string root = a->format();
    std::map<Node::Ptr, int> indeg, outdeg;
    std::vector<SliceNode::Ptr> nodes;
    NodeIterator nb, ne;
    g->allNodes(nb, ne);
    for (; nb != ne; ++nb) {
      SliceNode::Ptr n = boost::dynamic_pointer_cast<SliceNode>(*nb);
      if (!n) continue;
      nodes.push_back(n);
      EdgeIterator eb, ee;
      n->outs(eb, ee);
      for (; eb != ee; ++eb) {
        SliceEdge::Ptr e = boost::dynamic_pointer_cast<SliceEdge>(*eb);
        ++outdeg[n];
        ++indeg[(*eb)->target()];
        SliceNode::Ptr t = boost::dynamic_pointer_cast<SliceNode>((*eb)->target());
        JsonObj j(out);
        j.s("r", "SE").s("root", root).a("src", n->addr()).a("trg", t ? t->addr() : 0)
            .s("data", e ? e->data().format() : "");
      }
    }
    std::sort(nodes.begin(), nodes.end(), [](const SliceNode::Ptr &x, const SliceNode::Ptr &y) {
      return x->addr() != y->addr() ? x->addr() < y->addr() : x->assign()->format() < y->assign()->format();
    });
    for (auto &n : nodes) {
      Assignment::Ptr na = n->assign();
      std::vector<std::string> ins;
      if (na)
        for (auto &r : na->inputs()) ins.push_back(r.format());
      JsonObj j(out);
      j.s("r", "SN").s("root", root).a("a", n->addr()).s("assign", na ? na->format() : "(widen)")
          .s("out", na ? na->out().format() : "").list("inputs", ins)
          .a("f", n->func() ? n->func()->addr() : 0).a("b", n->block() ? n->block()->start() : 0);
    }
    // Stops: frontier nodes (no predecessor in a backward slice, no successor in a forward one).
    for (auto &n : nodes) {
      bool frontier = o.forward ? outdeg[n] == 0 : indeg[n] == 0;
      // Edges run definition -> use, so in a backward slice the frontier has no incoming edge.
      if (!frontier || n->addr() == addr) continue;
      Assignment::Ptr na = n->assign();
      std::string reason;
      if (!na) reason = "widened";
      else if (!o.forward && na->inputs().empty()) reason = "no inputs (constant or immediate)";
      else {
        auto sem = DataflowAPI::SymEval::expand(na, false);
        if (!sem.first) reason = "no semantics for this instruction (SymEval could not expand it)";
        else if (n->block() && n->func() && n->block() == n->func()->entry() && !o.forward)
          reason = "reached the function entry (inputs come from the caller)";
        else reason = o.forward ? "no further use found" : "no predecessor defines its inputs here";
      }
      JsonObj j(out);
      j.s("r", "SSTOP").s("root", root).a("a", n->addr()).s("assign", na ? na->format() : "").s("reason", reason);
    }
    if (pred.truncated) {
      JsonObj j(out);
      j.s("r", "SSTOP").s("root", root).a("a", 0).s("assign", "").s("reason", "max-nodes reached (--max-nodes)");
    }
    for (auto &d : pred.log) {
      JsonObj j(out);
      j.s("r", "SD").s("root", root).s("cb", d.cb).a("a", d.a).s("what", d.what).s("decision", d.decision);
    }
  }
}

// ------------------------------------------------------------------ jump tables

void Session::write_jt(std::ostream &out, uint64_t addr, bool all) const {
  CodeObject *co = impl_->co;
  if (!co) throw std::runtime_error("jt needs a parsed session");
  std::vector<Address> starts;  // every table start in the binary, for over-read checks
  for (Function *f : co->funcs())
    for (auto &kv : f->getJumpTables()) starts.push_back(kv.second.tableStart);
  std::sort(starts.begin(), starts.end());
  starts.erase(std::unique(starts.begin(), starts.end()), starts.end());
  bool found = false;
  std::vector<Function *> fs(co->funcs().begin(), co->funcs().end());
  std::sort(fs.begin(), fs.end(), [](Function *x, Function *y) { return x->addr() < y->addr(); });
  for (Function *f : fs) {
    auto &jt = f->getJumpTables();
    for (auto &kv : jt) {
      Block *b = kv.second.block;
      bool match = all || kv.first == addr || (b && (b->lastInsnAddr() == addr || b->start() == addr));
      if (!match) continue;
      found = true;
      auto &t = kv.second;
      auto nx = std::upper_bound(starts.begin(), starts.end(), t.tableStart);
      {
        JsonObj j(out);
        j.s("r", "JT").a("key", kv.first).a("f", f->addr()).s("fname", f->name())
            .a("b", b ? b->start() : 0).a("jump", b ? b->lastInsnAddr() : 0).a("base", t.tableStart)
            .a("end", t.tableEnd).i("stride", t.indexStride).i("rsize", t.memoryReadSize)
            .b("zext", t.isZeroExtend).u("n", t.tableEntryMap.size())
            .s("expr", t.jumpTargetExpr ? t.jumpTargetExpr->format() : "");
        if (nx != starts.end()) {
          j.a("next_table", *nx).b("overlaps_next", t.tableEnd > *nx);
        }
      }
      for (auto &e : t.tableEntryMap) {
        JsonObj j(out);
        j.s("r", "JTE").a("key", kv.first).a("slot", e.first).a("trg", e.second);
      }
      if (b)
        for (ParseAPI::Edge *e : b->targets()) {
          JsonObj j(out);
          j.s("r", "JTOUT").a("key", kv.first).s("type", format(e->type())).b("interproc", e->interproc())
              .s("trg", e->sinkEdge() ? "sink" : hexaddr(e->trg()->start()));
        }
    }
  }
  if (all) {
    // Indirect jumps the parser left without a table: blocks whose indirect out-edge goes to the sink.
    std::set<Address> keyed;
    for (Function *f : fs)
      for (auto &kv : f->getJumpTables()) {
        keyed.insert(kv.first);
        if (kv.second.block) keyed.insert(kv.second.block->lastInsnAddr());
      }
    std::set<Address> done;
    for (Function *f : fs)
      for (Block *b : f->blocks()) {
        if (keyed.count(b->lastInsnAddr()) || done.count(b->lastInsnAddr())) continue;
        bool indirect_to_sink = false;
        for (ParseAPI::Edge *e : b->targets())
          if (e->type() == ParseAPI::INDIRECT && e->sinkEdge()) indirect_to_sink = true;
        if (!indirect_to_sink) continue;
        done.insert(b->lastInsnAddr());
        JsonObj j(out);
        // jmp *mem (PLT stubs, GOT tail calls) never uses a table; jmp *reg may have lost one.
        InstructionAPI::Instruction in = b->getInsn(b->lastInsnAddr());
        j.s("r", "JTUNRES").a("jump", b->lastInsnAddr()).a("f", f->addr()).s("fname", f->name()).a("b", b->start())
            .b("mem", in.isValid() && in.readsMemory());
      }
    return;
  }
  if (!found) {
    // Not a resolved table: show the block's out-edges so an unresolved jump is visible.
    for (auto &fb : owners_of(co, addr)) {
      {
        JsonObj j(out);
        j.s("r", "JTNONE").a("a", addr).a("f", fb.first->addr()).s("fname", fb.first->name())
            .a("b", fb.second->start()).a("last", fb.second->lastInsnAddr());
      }
      for (ParseAPI::Edge *e : fb.second->targets()) {
        JsonObj k(out);
        k.s("r", "JTOUT").a("key", addr).s("type", format(e->type())).b("interproc", e->interproc())
            .s("trg", e->sinkEdge() ? "sink" : hexaddr(e->trg()->start()));
      }
    }
  }
}

} // namespace pydyn

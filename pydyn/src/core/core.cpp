#include "pydyn_core.h"
#include "jsonw.h"
#include "pydyn_features.h"
#include "session_impl.h"
#include "memsrc.h"

#include <CFG.h>
#include <CodeObject.h>
#include <CodeSource.h>
#include <InstructionDecoder.h>
#include <Symtab.h>
#include <dyninstversion.h>

#include <omp.h>

#include <algorithm>
#include <chrono>
#include <ostream>
#include <set>
#include <stdexcept>

using namespace Dyninst;
using namespace Dyninst::ParseAPI;

namespace pydyn {

std::map<std::string, std::string> build_info() {
  std::map<std::string, std::string> m;
  m["dyninst_version"] = std::to_string(DYNINST_MAJOR_VERSION) + "." + std::to_string(DYNINST_MINOR_VERSION) +
                         "." + std::to_string(DYNINST_PATCH_VERSION);
  m["install_lib64"] = PYDYN_INSTALL_LIB64;
  m["identity"] = PYDYN_IDENTITY_ID;
  m["edge_flags"] = PYDYN_HAVE_EDGE_FLAGS ? "1" : "0";
  m["edge_kind_v2"] = PYDYN_HAVE_EDGE_KIND_V2 ? "1" : "0";
  m["cxx"] = PYDYN_CXX_ID;
  return m;
}

namespace {
using clk = std::chrono::steady_clock;
double secs(clk::time_point a) { return std::chrono::duration<double>(clk::now() - a).count(); }

const char *retname(FuncReturnStatus s) {
  switch (s) {
  case UNSET: return "UNSET";
  case NORETURN: return "NORETURN";
  case UNKNOWN: return "UNKNOWN";
  case RETURN: return "RETURN";
  }
  return "?";
}
const char *srcname(FuncSource s) {
  switch (s) {
  case RT: return "RT";
  case HINT: return "HINT";
  case GAP: return "GAP";
  case GAPRT: return "GAPRT";
  case ONDEMAND: return "ONDEMAND";
  case MODIFICATION: return "MODIFICATION";
  default: return "?";
  }
}

// DESIGN.md §6.2: normalize EdgeTypeEnum to kind + derived flags. Keyed on the
// format() string so the same source compiles against installs whose enum differs.
struct Derived {
  std::string kind;
  bool cond = false, ind = false, nt = false, branch = false;
};
Derived derive(const std::string &raw) {
  Derived d;
  if (raw == "call") d.kind = "CALL";
  else if (raw == "cond_taken") { d.kind = "BRANCH"; d.cond = true; d.branch = true; }
  else if (raw == "cond_not_taken") { d.kind = "FALLTHROUGH"; d.cond = true; d.nt = true; }
  else if (raw == "indirect") { d.kind = "BRANCH"; d.ind = true; d.branch = true; }
  else if (raw == "direct") { d.kind = "BRANCH"; d.branch = true; }
  else if (raw == "fallthrough") d.kind = "FALLTHROUGH";
  else if (raw == "catch") d.kind = "CATCH";
  else if (raw == "call_ft") d.kind = "CALL_FT";
  else if (raw == "ret") d.kind = "RET";
  else if (raw == "sys_call" || raw == "syscall") d.kind = "SYS_CALL";
  else if (raw == "branch") { d.kind = "BRANCH"; d.branch = true; }
  else {
    d.kind = raw;
    std::transform(d.kind.begin(), d.kind.end(), d.kind.begin(), ::toupper);
  }
  return d;
}

std::string bytes_at(CodeRegion *r, Address a, size_t n) {
  if (!r || !r->isValidAddress(a)) return "";
  size_t avail = r->high() > a ? static_cast<size_t>(r->high() - a) : 0;
  n = std::min(n, avail);
  auto *p = static_cast<const unsigned char *>(r->getPtrToInstruction(a));
  if (!p) return "";
  return hexbytes(p, n);
}
} // namespace

Session::Session(const std::string &arch, const std::vector<uint8_t> &bytes, uint64_t base,
                 const std::vector<std::pair<std::string, uint64_t>> &funcs)
    : path_("<fixture:" + arch + ">"), impl_(new Impl) {
  std::vector<std::pair<std::string, Address>> fs(funcs.begin(), funcs.end());
  impl_->cs = new MemSource(arch_of(arch), bytes, base, fs);
  impl_->arch_name = arch;
}

size_t code_bytes(const Session::Impl &im, uint64_t a, const unsigned char *&p) {
  p = nullptr;
  if (im.st) {
    std::vector<SymtabAPI::Region *> regs;
    im.st->getCodeRegions(regs);
    for (auto *r : regs) {
      if (a >= r->getMemOffset() && a < r->getMemOffset() + r->getDiskSize()) {
        p = static_cast<const unsigned char *>(r->getPtrToRawData()) + (a - r->getMemOffset());
        return static_cast<size_t>(r->getMemOffset() + r->getDiskSize() - a);
      }
    }
    return 0;
  }
  for (CodeRegion *r : im.cs->regions()) {
    if (r->isValidAddress(a)) {
      p = static_cast<const unsigned char *>(r->getPtrToInstruction(a));
      return static_cast<size_t>(r->high() - a);
    }
  }
  return 0;
}

Architecture session_arch(const Session::Impl &im) {
  if (im.st) return im.st->getArchitecture();
  return im.cs->getArch();
}

Session::Session(const std::string &path) : path_(path), impl_(new Impl) {
  auto t = clk::now();
  if (!SymtabAPI::Symtab::openFile(impl_->st, path) || !impl_->st) {
    delete impl_;
    throw std::runtime_error("Symtab::openFile failed: " + path);
  }
  timings_["open"] = secs(t);
}

Session::~Session() {
  // Reverse of construction; CodeObject does not own its CodeSource, and the
  // non-owning SymtabCodeSource(Symtab*) ctor leaves closeSymtab to us.
  delete impl_->co;
  delete impl_->cs;
  if (impl_->st) SymtabAPI::Symtab::closeSymtab(impl_->st);
  delete impl_;
}

void Session::parse(const ParseOptions &opts) {
  if (parsed_) return;
  opts_ = opts;
  if (opts.threads > 0) omp_set_num_threads(opts.threads);
  auto t = clk::now();
  if (!impl_->cs) impl_->cs = new SymtabCodeSource(impl_->st);
  impl_->co = new CodeObject(impl_->cs);
  timings_["codeobject"] = secs(t);
  t = clk::now();
  impl_->co->parse();
  timings_["parse"] = secs(t);
  t = clk::now();
  impl_->co->finalize();
  timings_["finalize"] = secs(t);
  parsed_ = true;
}

std::map<std::string, std::string> Session::meta() const {
  std::map<std::string, std::string> m;
  m["file"] = path_;
  if (impl_->st) {
    m["arch_width"] = std::to_string(impl_->st->getAddressWidth());
    m["stripped"] = impl_->st->isStripped() ? "yes" : "no";
  } else {
    m["arch_width"] = std::to_string(impl_->cs->getAddressWidth());
    m["fixture_arch"] = impl_->arch_name;
  }
  m["omp_max_threads"] = std::to_string(omp_get_max_threads());
  m["threads"] = std::to_string(opts_.threads);
  return m;
}

void Session::write_cfg(std::ostream &out) const {
  if (!parsed_) throw std::runtime_error("write_cfg before parse");
  CodeObject *co = impl_->co;

  // Blocks are shared between functions: collect once, with the containing functions.
  std::map<Block *, std::vector<Address>> owners;
  std::map<Address, std::pair<Function *, Function::JumpTableInstance *>> jts; // by jump-table key
  std::set<Address> entries;

  for (Function *f : co->funcs()) {
    entries.insert(f->addr());
    size_t nblk = 0;
    for (Block *b : f->blocks()) {
      owners[b].push_back(f->addr());
      ++nblk;
    }
    size_t nexit = 0;
    for (Block *b : f->exitBlocks()) { (void)b; ++nexit; }
    auto &fj = f->getJumpTables();
    for (auto &kv : fj) {
      auto it = jts.find(kv.first);
      if (it == jts.end() || f->addr() < it->second.first->addr()) jts[kv.first] = {f, &kv.second};
    }
    JsonObj o(out);
    o.s("r", "F").a("a", f->addr()).s("name", f->name()).s("ret", retname(f->retstatus()))
        .s("src", srcname(f->src())).u("nblk", nblk).u("nexit", nexit).u("njt", fj.size());
  }

  for (auto &kv : owners) {
    Block *b = kv.first;
    auto &fs = kv.second;
    std::sort(fs.begin(), fs.end());
    fs.erase(std::unique(fs.begin(), fs.end()), fs.end());
    Address owner = fs.front();
    {
      JsonObj o(out);
      o.s("r", "B").a("a", b->start()).a("end", b->end()).a("last", b->lastInsnAddr()).u("nf", fs.size())
          .a("f", owner);
      if (opts_.count_insns) {
        Block::Insns insns;
        b->getInsns(insns);
        o.u("ninsn", insns.size());
      }
    }

    // Undecodable instruction where the parse stopped (DESIGN.md §6.2 'X').
    InstructionAPI::Instruction last = b->getInsn(b->lastInsnAddr());
    if (!last.isValid()) {
      JsonObj o(out);
      o.s("r", "X").a("a", b->lastInsnAddr()).s("bytes", bytes_at(b->region(), b->lastInsnAddr(), 16))
          .a("f", owner).s("where", "last");
    } else if (b->targets().empty() && b->region()->isValidAddress(b->end())) {
      auto *p = static_cast<const unsigned char *>(b->region()->getPtrToInstruction(b->end()));
      size_t avail = b->region()->high() > b->end() ? static_cast<size_t>(b->region()->high() - b->end()) : 0;
      if (p && avail) {
        InstructionAPI::InstructionDecoder dec(p, std::min<size_t>(16, avail), b->region()->getArch());
        InstructionAPI::Instruction nx = dec.decode();
        if (!nx.isValid()) {
          JsonObj o(out);
          o.s("r", "X").a("a", b->end()).s("bytes", bytes_at(b->region(), b->end(), 16)).a("f", owner)
              .s("where", "after");
        }
      }
    }

    for (Edge *e : b->targets()) {
      std::string raw = ParseAPI::format(e->type());
      Derived d = derive(raw);
      bool sink = e->sinkEdge();
      bool tail = false;
      if (d.branch && e->interproc() && !sink) tail = co->findFuncByEntry(b->region(), e->trg_addr()) != nullptr;
      std::vector<std::string> df;
      if (d.cond) df.push_back("cond");
      if (d.ind) df.push_back("ind");
      if (d.nt) df.push_back("nt");
      if (tail) df.push_back("tail");
      if (e->interproc()) df.push_back("interproc");
      JsonObj o(out);
      o.s("r", "E").a("src", b->lastInsnAddr()).a("sb", b->start()).s("kind", d.kind).list("dflags", df);
#if PYDYN_HAVE_EDGE_FLAGS
      std::vector<std::string> pf;
      if (e->isConditional()) pf.push_back("cond");
      if (e->isIndirect()) pf.push_back("ind");
      if (e->isTailCall()) pf.push_back("tail");
      if (e->interproc()) pf.push_back("interproc");
      o.list("pflags", pf);
#endif
#if PYDYN_HAVE_EDGE_KIND_V2
      const char *pk = e->isCall() ? "CALL" : e->isSyscall() ? "SYS_CALL" : e->isReturn() ? "RET"
                     : e->isBranch() ? "BRANCH" : e->isFallthrough() ? "FALLTHROUGH"
                     : e->isCallFallthrough() ? "CALL_FT" : e->isCatch() ? "CATCH" : "?";
      o.s("pkind", pk);
#endif
      if (sink) o.s("trg", "sink");
      else o.a("trg", e->trg_addr());
      o.s("type", raw).a("f", owner);
      if (jts.count(b->lastInsnAddr()) && d.branch) o.a("jt", b->lastInsnAddr());
    }
  }

  for (auto &kv : jts) {
    auto *j = kv.second.second;
    JsonObj o(out);
    o.s("r", "J").a("a", kv.first).a("base", j->tableStart).a("end", j->tableEnd).i("stride", j->indexStride)
        .i("rsize", j->memoryReadSize).u("zext", j->isZeroExtend ? 1 : 0).u("n", j->tableEntryMap.size())
        .a("f", kv.second.first->addr());
    o.pairs("entries", j->tableEntryMap);
  }
}

} // namespace pydyn

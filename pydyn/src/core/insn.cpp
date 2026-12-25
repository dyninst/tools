// Instruction reports (DESIGN.md §7.2), shared by raw-bytes and in-binary queries.
#include "jsonw.h"
#include "pydyn_core.h"
#include "session_impl.h"

#include <CFG.h>
#include <CodeObject.h>
#include <CodeSource.h>
#include <Instruction.h>
#include <InstructionDecoder.h>
#include <Operand.h>
#include <Register.h>
#include <Symtab.h>

#include <algorithm>
#include <memory>
#include <cstdlib>
#include <set>
#include <sstream>
#include <stdexcept>

using namespace Dyninst;
using namespace Dyninst::InstructionAPI;

namespace pydyn {

namespace {

const char *catname(InsnCategory c) {
  switch (c) {
  case c_CallInsn: return "call";
  case c_ReturnInsn: return "return";
  case c_BranchInsn: return "branch";
  case c_ConditionalInsn: return "conditional";
  case c_CompareInsn: return "compare";
  case c_PrefetchInsn: return "prefetch";
  case c_SysEnterInsn: return "sysenter";
  case c_SyscallInsn: return "syscall";
  case c_InterruptInsn: return "interrupt";
  case c_VectorInsn: return "vector";
  case c_GPUKernelExitInsn: return "gpu_kernel_exit";
  case c_TransactionalInsn: return "transactional";
  case c_SoftwareExceptionInsn: return "software_exception";
  case c_NoCategory: return "none";
  }
  return "?";
}

std::vector<std::string> names(const std::set<RegisterAST::Ptr> &s) {
  std::vector<std::string> v;
  for (auto &r : s) v.push_back(r->getID().name());
  std::sort(v.begin(), v.end());
  v.erase(std::unique(v.begin(), v.end()), v.end());
  return v;
}

struct Summary {
  bool valid = false;
  size_t len = 0;
  std::string text, mnem, cat;
  std::vector<std::string> rd, wr, rdi, wri;
  bool rm = false, wm = false;
  std::string cft;
  std::string ops_json;
};

} // namespace (helpers above)

namespace {
bool uses_pc(const Expression::Ptr &e, MachRegister pc) {
  std::set<Expression::Ptr> u;
  e->getUses(u);
  for (auto &x : u) {
    auto r = boost::dynamic_pointer_cast<RegisterAST>(x);
    if (r && r->getID() == pc) return true;
  }
  return false;
}
bool is_cf(const Instruction &in) {
  auto c = in.getCategory();
  return c == c_BranchInsn || c == c_CallInsn || c == c_ReturnInsn;
}
} // namespace

std::vector<uint64_t> pc_rel_targets(const Instruction &in, uint64_t a) {
  std::vector<uint64_t> out;
  if (!in.isValid() || is_cf(in)) return out;
  Architecture arch = in.getArch();
  MachRegister pc = MachRegister::getPC(arch);
  bool x86 = arch == Arch_x86 || arch == Arch_x86_64;
  uint64_t pcv = x86 ? a + in.size() : a;
  std::set<Expression::Ptr> addrs;
  in.getMemoryReadOperands(addrs);
  in.getMemoryWriteOperands(addrs);
  for (auto &op : in.getAllOperands())
    if (!op.readsMemory() && !op.writesMemory() && !op.isImplicit()) addrs.insert(op.getValue());
  for (auto &e : addrs) {
    if (!uses_pc(e, pc)) continue;
    RegisterAST pr(pc);
    e->bind(&pr, Result(x86 && arch == Arch_x86 ? u32 : u64, pcv));
    Result r = e->eval();
    if (r.defined) {
      uint64_t v = r.convert<uint64_t>();
      if (arch == Arch_x86) v &= 0xffffffffu;
      if (std::find(out.begin(), out.end(), v) == out.end()) out.push_back(v);
    }
  }
  return out;
}

std::string insn_text(const Instruction &in, uint64_t a) {
  if (!in.isValid()) return "<invalid>";
  if (is_cf(in)) {
    if (a <= 0xffffffffull) return in.format(a);
    std::string t = in.format();
    if (auto e = in.getControlFlowTarget()) {
      RegisterAST pr(MachRegister::getPC(in.getArch()));
      e->bind(&pr, Result(u64, a));
      Result r = e->eval();
      if (r.defined) t += "  # " + hexaddr(r.convert<uint64_t>());
    }
    return t;
  }
  auto tg = pc_rel_targets(in, a);
  MachRegister pc = MachRegister::getPC(in.getArch());
  bool reads_pc = false;
  for (auto &op : in.getAllOperands())
    if (uses_pc(op.getValue(), pc)) reads_pc = true;
  if (!reads_pc || tg.empty()) return in.format(a);
  std::string t = in.format();
  for (size_t i = 0; i < tg.size(); ++i) t += (i ? ", " : "  # ") + hexaddr(tg[i]);
  return t;
}

namespace {

Summary summarize(const Instruction &in, Address a, Architecture arch) {
  Summary s;
  s.valid = in.isValid();
  s.len = in.size();
  if (!s.valid) return s;
  s.text = insn_text(in, a);
  s.mnem = in.getOperation().format();
  s.cat = catname(in.getCategory());
  std::set<RegisterAST::Ptr> r, w, ri, wi;
  in.getReadSet(r);
  in.getWriteSet(w);
  s.rd = names(r);
  s.wr = names(w);
  s.rm = in.readsMemory();
  s.wm = in.writesMemory();
  if (auto t = in.getControlFlowTarget()) s.cft = t->format(arch);
  const std::vector<Operand> &ops = in.getAllOperands();
  std::ostringstream oj;
  oj << '[';
  for (size_t n = 0; n < ops.size(); ++n) {
    const Operand &op = ops[n];
    if (op.isImplicit()) {
      op.getReadSet(ri);
      op.getWriteSet(wi);
    }
    if (n) oj << ',';
    std::string line;
    {
      std::ostringstream one;
      {
        JsonObj o(one);
        o.s("text", is_cf(in) ? op.format(arch, a) : op.format(arch, 0)).b("r", op.isRead()).b("w", op.isWritten()).b("imp", op.isImplicit())
            .b("rm", op.readsMemory()).b("wm", op.writesMemory());
      }
      line = one.str();
      if (!line.empty() && line.back() == '\n') line.pop_back();
    }
    oj << line;
  }
  oj << ']';
  s.ops_json = oj.str();
  s.rdi = names(ri);
  s.wri = names(wi);
  return s;
}

bool same(const Summary &x, const Summary &y) {
  return x.valid == y.valid && x.len == y.len && x.text == y.text && x.rd == y.rd && x.wr == y.wr &&
         x.cat == y.cat;
}

// Decode [p, p+n) as a stream with ONE decoder (as the parser does), and each
// instruction again with a FRESH decoder; differences reveal decoder state that
// leaks from one instruction to the next (#2653).
void emit_stream(std::ostream &out, const unsigned char *p, size_t n, Address base, Architecture arch,
                 bool check_context, int max_count, const char *where) {
  auto seq = std::make_unique<InstructionDecoder>(p, n, arch);
  size_t off = 0;
  int count = 0;
  std::string prev_bytes;
  // Reused through operator=, the way `insn = decoder.decode()` loops do; --check-context
  // compares its registers with a fresh copy's.
  Instruction reused;
  while (off < n && (max_count < 0 || count < max_count)) {
    Instruction in = seq->decode();
    Address a = base + off;
    Summary s = summarize(in, a, arch);
    size_t len = s.valid && s.len ? s.len : 1;
    len = std::min(len, n - off);
    std::string bytes = hexbytes(p + off, s.valid ? len : std::min<size_t>(16, n - off));
    JsonObj o(out);
    o.s("r", "I").a("a", a).u("len", s.valid ? s.len : 0).s("bytes", bytes).b("valid", s.valid);
    if (where) o.s("in", where);
    if (s.valid) {
      o.s("text", s.text).s("mnem", s.mnem).s("cat", s.cat).list("read", s.rd).list("write", s.wr)
          .list("read_imp", s.rdi).list("write_imp", s.wri).b("rmem", s.rm).b("wmem", s.wm).s("cft", s.cft)
          .raw("ops", s.ops_json);
    }
    if (check_context && s.valid) {
      reused = in;
      std::set<RegisterAST::Ptr> rr, rw, cr, cw;
      reused.getReadSet(rr);
      reused.getWriteSet(rw);
      Instruction copy(in);
      copy.getReadSet(cr);
      copy.getWriteSet(cw);
      auto names = [](const std::set<RegisterAST::Ptr> &x) {
        std::vector<std::string> v;
        for (auto &r : x) v.push_back(r->getID().name());
        std::sort(v.begin(), v.end());
        v.erase(std::unique(v.begin(), v.end()), v.end());
        return v;
      };
      auto a1 = names(rr), a2 = names(rw), c1 = names(cr), c2 = names(cw);
      if (a1 == c1 && a2 == c2) {
        o.s("assign", "clean");
      } else {
        o.s("assign", "stale").list("assigned_read", a1).list("assigned_write", a2).list("copy_read", c1)
            .list("copy_write", c2);
      }
    }
    if (check_context) {
      InstructionDecoder fresh(p + off, n - off, arch);
      Summary f = summarize(fresh.decode(), a, arch);
      if (same(s, f)) {
        o.s("ctx", "clean");
      } else {
        o.s("ctx", "leak").s("prev", prev_bytes).s("fresh_text", f.valid ? f.text : "<invalid>")
            .list("fresh_read", f.rd).list("fresh_write", f.wr).u("fresh_len", f.len);
      }
    }
    prev_bytes = bytes;
    off += len;
    ++count;
    if (!s.valid) break;  // like the parser: a stream ends at an undecodable instruction
  }
}

} // namespace

std::vector<std::string> arch_names() {
  return {"x86_64", "i386", "aarch64", "ppc64le", "ppc64", "riscv64",
          "amdgpu_gfx908", "amdgpu_gfx90a", "amdgpu_gfx940", "amdgpu_gfx950"};
}

Architecture arch_of(const std::string &s) {
  if (s == "x86_64" || s == "amd64") return Arch_x86_64;
  if (s == "i386" || s == "x86") return Arch_x86;
  if (s == "aarch64" || s == "arm64") return Arch_aarch64;
  if (s == "ppc64le" || s == "ppc64") return Arch_ppc64;
  if (s == "riscv64") return Arch_riscv64;
  if (s == "amdgpu_gfx908") return Arch_amdgpu_gfx908;
  if (s == "amdgpu_gfx90a") return Arch_amdgpu_gfx90a;
  if (s == "amdgpu_gfx940") return Arch_amdgpu_gfx940;
  if (s == "amdgpu_gfx950") return Arch_amdgpu_gfx950;
  throw std::runtime_error("unknown arch: " + s);
}

void write_insns_bytes(std::ostream &out, const std::string &arch, const std::vector<uint8_t> &bytes,
                       uint64_t base, bool check_context) {
  if (bytes.empty()) return;
  emit_stream(out, bytes.data(), bytes.size(), base, arch_of(arch), check_context, -1, nullptr);
}

void Session::write_insns_at(std::ostream &out, uint64_t addr, int count, bool check_context) const {
  // Linear decode straight from the code holding addr (no parse needed).
  const unsigned char *p = nullptr;
  size_t avail = code_bytes(*impl_, addr, p);
  if (!avail || !p) throw std::runtime_error("address not in a code region: " + hexaddr(addr));
  size_t n = std::min<size_t>(avail, 16u * static_cast<size_t>(count > 0 ? count : 1));
  emit_stream(out, p, n, addr, session_arch(*impl_), check_context, count, nullptr);
}

void Session::write_insns_range(std::ostream &out, uint64_t start, uint64_t end, bool check_context,
                                const std::string &tag) const {
  const unsigned char *p = nullptr;
  size_t avail = code_bytes(*impl_, start, p);
  if (!avail || !p || end <= start) throw std::runtime_error("bad code range " + hexaddr(start) + "-" + hexaddr(end));
  size_t n = std::min<size_t>(avail, static_cast<size_t>(end - start));
  emit_stream(out, p, n, start, session_arch(*impl_), check_context, -1, tag.empty() ? nullptr : tag.c_str());
}

void Session::write_insns_func(std::ostream &out, const std::string &key, bool check_context) const {
  if (!parsed_) throw std::runtime_error("write_insns_func before parse");
  ParseAPI::Function *fn = nullptr;
  char *end = nullptr;
  unsigned long long a = std::strtoull(key.c_str(), &end, 0);
  bool is_addr = end && *end == '\0' && !key.empty();
  for (ParseAPI::Function *f : impl_->co->funcs()) {
    if ((is_addr && f->addr() == a) || (!is_addr && f->name() == key)) {
      if (!fn || f->addr() < fn->addr()) fn = f;
    }
  }
  if (!fn) throw std::runtime_error("no such function: " + key);
  std::map<Address, ParseAPI::Block *> blocks;
  for (ParseAPI::Block *b : fn->blocks()) blocks[b->start()] = b;
  for (auto &kv : blocks) {
    ParseAPI::Block *b = kv.second;
    auto *p = static_cast<const unsigned char *>(b->region()->getPtrToInstruction(b->start()));
    if (!p) continue;
    std::string tag = hexaddr(b->start());
    emit_stream(out, p, b->size(), b->start(), b->region()->getArch(), check_context, -1, tag.c_str());
  }
}

} // namespace pydyn

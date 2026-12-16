// Trampoline listing of a rewritten binary (DESIGN.md §7.7 --tramps), with Symtab only (a fresh
// worker, §5.2 rule 4). For each instrumented function: the springboard at its original entry,
// then the relocated code in .dyninstInst, decoded linearly until the next relocated function
// or the end of the region. Memory operands are classified for the far-ref checker.
#include "jsonw.h"
#include "pydyn_core.h"
#include "session_impl.h"

#include <Expression.h>
#include <Instruction.h>
#include <InstructionDecoder.h>
#include <Register.h>
#include <Result.h>
#include <Symtab.h>
#include <Function.h>
#include <relocationEntry.h>

#include <algorithm>
#include <map>
#include <ostream>
#include <set>
#include <stdexcept>

using namespace Dyninst;
using namespace Dyninst::SymtabAPI;
using namespace Dyninst::InstructionAPI;

namespace pydyn {
namespace {

struct Regions {
  std::vector<Region *> all;
  Region *find(Address a) const {
    for (auto *r : all)
      if (r->getMemSize() && a >= r->getMemOffset() && a < r->getMemOffset() + r->getMemSize()) return r;
    return nullptr;
  }
};

const unsigned char *bytes_at(const Regions &rs, Address a, size_t &avail) {
  Region *r = rs.find(a);
  avail = 0;
  if (!r || a >= r->getMemOffset() + r->getDiskSize()) return nullptr;
  avail = static_cast<size_t>(r->getMemOffset() + r->getDiskSize() - a);
  return static_cast<const unsigned char *>(r->getPtrToRawData()) + (a - r->getMemOffset());
}

// Evaluate a memory-address expression: "rip" (only the PC), "abs" (no register) or "reg".
void classify(const Expression::Ptr &e, Address next, MachRegister pc, std::string &kind, bool &known,
              uint64_t &val) {
  std::set<Expression::Ptr> uses;
  e->getUses(uses);
  bool only_pc = !uses.empty();
  for (auto &u : uses) {
    auto r = boost::dynamic_pointer_cast<RegisterAST>(u);
    if (!r || r->getID() != pc) only_pc = false;
  }
  kind = uses.empty() ? "abs" : only_pc ? "rip" : "reg";
  known = false;
  if (kind == "reg") return;
  if (only_pc) {
    RegisterAST pcreg(pc);
    e->bind(&pcreg, Result(u64, next));
  }
  Result r = e->eval();
  if (r.defined) {
    known = true;
    val = r.convert<uint64_t>();
  }
}

} // namespace

void write_tramps(std::ostream &out, const std::string &path, const std::vector<uint64_t> &func_addrs,
                  const std::vector<std::string> &func_names) {
  Symtab *st = nullptr;
  if (!Symtab::openFile(st, path) || !st) throw std::runtime_error("cannot open " + path);
  struct Closer {
    Symtab *s;
    ~Closer() { Symtab::closeSymtab(s); }
  } closer{st};
  Regions rs;
  st->getAllRegions(rs.all);
  Region *inst = nullptr;
  for (auto *r : rs.all)
    if (r->getRegionName() == ".dyninstInst") inst = r;
  Architecture arch = st->getArchitecture();
  MachRegister pc = MachRegister::getPC(arch);
  bool pic = st->isSharedLibrary() || st->isPositionIndependent();
  {
    JsonObj j(out);
    j.s("r", "TOUT").s("path", path).b("pic", pic).a("inst", inst ? inst->getMemOffset() : 0)
        .a("inst_end", inst ? inst->getMemOffset() + inst->getMemSize() : 0);
  }
  if (!inst) throw std::runtime_error(path + " has no .dyninstInst region (not a Dyninst rewrite?)");
  Address ilo = inst->getMemOffset(), ihi = ilo + inst->getMemSize();

  // Call-target names: functions and PLT slots of OUT.
  std::map<Address, std::string> names;
  std::vector<Function *> fs;
  st->getAllFunctions(fs);
  for (auto *f : fs) names[f->getOffset()] = f->getName();
  // Any symbol, for aarch64 call slots (adr xR, slot; ldr xR, [xR]; blr xR): "check@Base".
  std::map<Address, std::string> any_sym;
  std::vector<Symbol *> syms;
  st->getAllSymbols(syms);
  for (auto *sy : syms)
    if (sy->getOffset() && !sy->getPrettyName().empty()) any_sym.emplace(sy->getOffset(), sy->getPrettyName());
  std::vector<relocationEntry> fbt;
  st->getFuncBindingTable(fbt);
  for (auto &r : fbt) {
    names[r.target_addr()] = r.name() + "@plt";
    if (r.rel_addr()) any_sym[r.rel_addr()] = r.name();  // its GOT/jump slot
  }
  for (auto *rg : rs.all) {
    for (auto &r : rg->getRelocations())
      if (r.rel_addr() && !r.name().empty()) any_sym.emplace(r.rel_addr(), r.name());
  }

  // Springboards first: they give each function's relocated start.
  std::vector<std::pair<uint64_t, Address>> starts;  // (orig func, relocated start)
  for (size_t k = 0; k < func_addrs.size(); ++k) {
    uint64_t fa = func_addrs[k];
    std::string fname = k < func_names.size() ? func_names[k] : "";
    // A rewritten shared library may have its original sections moved (by a page on x86_64):
    // find the function in OUT by name, and fall back to its original address.
    Address oa = fa;
    std::vector<Function *> byname;
    if (!fname.empty() && st->findFunctionsByName(byname, fname) && !byname.empty()) oa = byname.front()->getOffset();
    size_t avail = 0;
    const unsigned char *p = bytes_at(rs, oa, avail);
    JsonObj j(out);
    j.s("r", "TSB").a("fa", fa).a("out_a", oa).s("fname", !fname.empty() ? fname : names.count(fa) ? names[fa] : "?");
    if (!p) { j.s("insn", "<no bytes>"); continue; }
    InstructionDecoder d(p, std::min<size_t>(avail, 16), arch);
    Instruction in = d.decode();
    j.s("insn", insn_text(in, oa));
    Address trg = 0;
    std::string form = "jmp";
    // Far springboards (x86_64): push $lo; movl $hi,4(%rsp); ret  and  jmp *0(%rip); .quad T.
    auto le32 = [](const unsigned char *b) {
      return uint64_t(b[0]) | uint64_t(b[1]) << 8 | uint64_t(b[2]) << 16 | uint64_t(b[3]) << 24;
    };
    if (arch == Arch_x86_64 && avail >= 14 && p[0] == 0x68 && p[5] == 0xc7 && p[6] == 0x44 && p[7] == 0x24 &&
        p[8] == 0x04 && p[13] == 0xc3) {
      trg = le32(p + 1) | le32(p + 9) << 32;
      form = "push-ret";
    } else if (arch == Arch_x86_64 && avail >= 14 && p[0] == 0xff && p[1] == 0x25 && le32(p + 2) == 0) {
      trg = le32(p + 6) | le32(p + 10) << 32;
      form = "jmp-abs64";
    } else if (in.isValid() && in.getCategory() == c_BranchInsn) {
      Expression::Ptr t = in.getControlFlowTarget();
      if (t) {
        RegisterAST pcreg(pc);
        t->bind(&pcreg, Result(u64, oa));
        Result r = t->eval();
        if (r.defined) trg = r.convert<Address>();
      }
    }
    bool into = trg >= ilo && trg < ihi;
    j.a("trg", trg).s("form", form).b("into_inst", into);
    // An absolute target computed before OUT's sections were moved: show where it would land
    // with the function's own shift, and list the code from there.
    if (!into && trg && oa != fa) {
      Address shifted = trg + (oa - fa);
      if (shifted >= ilo && shifted < ihi) {
        j.a("trg_shifted", shifted);
        starts.emplace_back(fa, shifted);
      }
    }
    if (into) starts.emplace_back(fa, trg);
  }
  std::vector<Address> bounds;
  for (auto &s : starts) bounds.push_back(s.second);
  std::sort(bounds.begin(), bounds.end());

  for (auto &s : starts) {
    Address a = s.second;
    auto nb = std::upper_bound(bounds.begin(), bounds.end(), a);
    Address end = nb == bounds.end() ? ihi : *nb;
    size_t avail = 0;
    const unsigned char *p = bytes_at(rs, a, avail);
    if (!p) continue;
    size_t n = std::min<size_t>(avail, static_cast<size_t>(end - a));
    n = std::min<size_t>(n, 64 * 1024);
    size_t nz = n;  // decoding stops where only zero fill is left
    while (nz && p[nz - 1] == 0) --nz;
    InstructionDecoder d(p, n, arch);
    size_t off = 0, count = 0;
    std::map<unsigned, Address> adr_of;  // aarch64: xR -> address from the last adr/adrp
    while (off < nz && count < 4000) {
      Address ia = a + off;
      Instruction in = d.decode();
      if (!in.isValid()) break;
      size_t len = in.size();
      JsonObj j(out);
      j.s("r", "TI").a("fa", s.first).a("a", ia).s("bytes", hexbytes(p + off, len)).s("text", insn_text(in, ia));
      std::string cat = in.getCategory() == c_CallInsn ? "call" : in.getCategory() == c_ReturnInsn ? "return"
                        : in.getCategory() == c_BranchInsn ? "branch" : "";
      j.s("cat", cat);
      if (cat == "call" || cat == "branch") {
        Expression::Ptr t = in.getControlFlowTarget();
        if (t) {
          RegisterAST pcreg(pc);
          t->bind(&pcreg, Result(u64, ia));
          Result r = t->eval();
          if (r.defined) {
            Address trg = r.convert<Address>();
            j.a("trg", trg).b("trg_inst", trg >= ilo && trg < ihi);
            auto nm = names.find(trg);
            if (nm != names.end()) j.s("callee", nm->second);
          }
        }
      }
      // Memory operands: where they point, and whether that is mapped in OUT.
      std::set<Expression::Ptr> mem;
      in.getMemoryReadOperands(mem);
      in.getMemoryWriteOperands(mem);
      std::vector<std::string> ms;
      for (auto &e : mem) {
        std::string kind;
        bool known = false;
        uint64_t v = 0;
        classify(e, arch == Arch_x86_64 || arch == Arch_x86 ? ia + len : ia, pc, kind, known, v);
        std::string m = kind;
        if (known) m += ":" + hexaddr(v) + (rs.find(v) ? ":mapped" : ":unmapped");
        ms.push_back(m);
      }
      j.list("mem", ms);
      if (arch == Arch_aarch64 && len == 4) {
        uint32_t w = uint32_t(p[off]) | uint32_t(p[off + 1]) << 8 | uint32_t(p[off + 2]) << 16 |
                     uint32_t(p[off + 3]) << 24;
        unsigned rd = w & 31;
        if ((w & 0x9f000000u) == 0x10000000u) {  // adr xR, label
          int64_t imm = int64_t(((w >> 5) & 0x7ffff) << 2 | ((w >> 29) & 3));
          if (imm & (int64_t(1) << 20)) imm -= int64_t(1) << 21;
          adr_of[rd] = ia + imm;
        } else if ((w & 0xfffffc1fu) == 0xd63f0000u) {  // blr xR
          auto it = adr_of.find((w >> 5) & 31);
          if (it != adr_of.end()) {
            auto nm = any_sym.find(it->second);
            j.a("slot", it->second);
            if (nm != any_sym.end()) j.s("callee", nm->second);
          }
        } else if ((w & 0xffc00000u) != 0xf9400000u || ((w >> 5) & 31) != rd) {
          // anything but ldr xR, [xR, #imm] (which keeps the slot) forgets xR
          if ((w & 0x7f000000u) != 0x54000000u) adr_of.erase(rd);
        }
      }
      // aarch64 LDR/STR (immediate) with pre/post-index writeback on SP: Dyninst's text drops the
      // writeback (dyninst/dyninst#2523), so give the SP change from the encoding.
      if (arch == Arch_aarch64 && len == 4) {
        uint32_t w = uint32_t(p[off]) | uint32_t(p[off + 1]) << 8 | uint32_t(p[off + 2]) << 16 |
                     uint32_t(p[off + 3]) << 24;
        bool ldst_imm9 = (w & 0x3b200000u) == 0x38000000u;   // size 111 V 00 opc 0 imm9 idx Rn Rt
        unsigned idx = (w >> 10) & 3, rn = (w >> 5) & 31;
        if (ldst_imm9 && (idx == 1 || idx == 3) && rn == 31) {
          int imm9 = int((w >> 12) & 0x1ff);
          if (imm9 & 0x100) imm9 -= 0x200;
          j.i("sp_wb", imm9).s("wb", idx == 3 ? "pre" : "post").b("load", ((w >> 22) & 3) != 0);
        }
        // LDR/STR (unsigned offset) of a GPR at [sp, #imm]: a fixed frame slot.
        if ((w & 0x3f000000u) == 0x39000000u && ((w >> 5) & 31) == 31) {
          unsigned size = w >> 30;
          j.u("sp_off", ((w >> 10) & 0xfff) << size).b("load", ((w >> 22) & 3) != 0);
        }
      }
      // x86_64 movabs $imm64, %reg (REX.W B8+r): an absolute address constant if it lands in OUT.
      if (arch == Arch_x86_64 && len == 10 && (p[off] & 0xf8) == 0x48 && (p[off + 1] & 0xf8) == 0xb8) {
        uint64_t imm = 0;
        for (int k = 7; k >= 0; --k) imm = (imm << 8) | p[off + 2 + k];
        j.a("imm64", imm).b("imm64_mapped", rs.find(imm) != nullptr);
      }
      off += len;
      ++count;
      // After a ret or an unconditional jump, four zero bytes are padding, not code.
      bool ends = in.getCategory() == c_ReturnInsn ||
                  (in.getCategory() == c_BranchInsn && !in.allowsFallThrough());
      if (ends && off + 4 <= nz && !p[off] && !p[off + 1] && !p[off + 2] && !p[off + 3]) break;
    }
  }
}

} // namespace pydyn

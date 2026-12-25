// Symbol views (DESIGN.md §7.3). JSON Lines, one record per item, sorted by address/name.
#include "jsonw.h"
#include "pydyn_core.h"
#include "pydyn_features.h"
#include "session_impl.h"

#include <CFG.h>
#include <CodeObject.h>
#include <Function.h>
#include <InstructionDecoder.h>
#include <Region.h>
#include <Type.h>
#include <Symbol.h>
#include <Symtab.h>
#include <Variable.h>
#include <VariableLocation.h>
#include <relocationEntry.h>

#include <algorithm>
#include <map>
#include <memory>
#include <ostream>
#include <stdexcept>

using namespace Dyninst;
using namespace Dyninst::SymtabAPI;

namespace pydyn {

#if PYDYN_HAVE_BPATCH
// syms_bpatch.cpp: functions BPatch finds at addr (incl. synthesized "main" for stripped binaries).
void bpatch_entry_points(std::ostream &out, const std::string &path);
// Size BPatch_variableExpr::getSize reports for each global, keyed by address; err set if the
// binary could not be opened.
std::vector<long long> bpatch_var_sizes(const std::string &path,
                                        const std::vector<std::pair<uint64_t, std::vector<std::string>>> &vars,
                                        std::string &err);
#endif

namespace {

// Symbol's version accessors changed in dyninst#2574 (4d0d5d5633): they used to fill an
// out-parameter and return false when there was nothing; now they return the value, empty when
// there is nothing. The first overload of each pair wins where the new form compiles; the
// second serves installs built before #2574.
template <class S>
auto version_names(const S *s, int) -> decltype(std::vector<std::string>(s->getVersions())) {
  return s->getVersions();
}
template <class S>
std::vector<std::string> version_names(const S *s, long) {
  std::vector<std::string> *v = nullptr;
  if (s->getVersions(v) && v) return *v;
  return {};
}
template <class S>
auto version_file(const S *s, int) -> decltype(std::string(s->getVersionFileName())) {
  return s->getVersionFileName();
}
template <class S>
std::string version_file(const S *s, long) {
  std::string f;
  s->getVersionFileName(f);
  return f;
}

std::string version_file_of(const Symbol *s) { return version_file(s, 0); }

std::string versions_of(const Symbol *s) {
  std::string r;
  for (auto &x : version_names(s, 0)) r += (r.empty() ? "" : ",") + x;
  return r;
}

struct OpenedDep {
  std::string path;
  Symtab *st = nullptr;
  ~OpenedDep() {
    if (st) Symtab::closeSymtab(st);
  }
};

void plt(std::ostream &out, Symtab *st, const std::vector<std::string> &deps) {
  std::vector<std::unique_ptr<OpenedDep>> libs;
  for (auto &d : deps) {
    std::unique_ptr<OpenedDep> o(new OpenedDep);
    o->path = d;
    if (!Symtab::openFile(o->st, d)) o->st = nullptr;
    libs.push_back(std::move(o));
  }
  std::vector<relocationEntry> fbt;
  st->getFuncBindingTable(fbt);
  std::sort(fbt.begin(), fbt.end(),
            [](const relocationEntry &a, const relocationEntry &b) { return a.target_addr() < b.target_addr(); });
  for (auto &r : fbt) {
    JsonObj o(out);
    o.s("r", "PLT").a("a", r.target_addr()).a("got", r.rel_addr()).s("name", r.name());
    o.s("rtype", relocationEntry::relType2Str(r.getRelType(), st->getAddressWidth()));
    if (Symbol *ds = r.getDynSym()) {
      o.s("ver", versions_of(ds)).s("verfile", version_file_of(ds));
    }
    // Bind against the given dependencies, first definition wins (search order = deps order).
    std::string where = "-", how;
    for (auto &l : libs) {
      if (!l->st) continue;
      std::vector<Symbol *> hits;
      l->st->findSymbol(hits, r.name(), Symbol::ST_UNKNOWN, mangledName);
      for (auto *h : hits) {
        if (h->getOffset() == 0 || !h->isInDynSymtab()) continue;
        where = l->path;
        how = Symbol::symbolLinkage2Str(h->getLinkage());
        break;
      }
      if (where != "-") break;
    }
    o.s("bound", where);
    if (!how.empty()) o.s("blink", how);
  }
}

void versions(std::ostream &out, Symtab *st) {
  std::vector<Symbol *> syms;
  st->getAllSymbols(syms);
  std::vector<std::tuple<std::string, uint64_t, Symbol *>> rows;
  for (auto *s : syms) {
    std::string v = versions_of(s);
    if (!v.empty()) rows.emplace_back(s->getMangledName(), s->getOffset(), s);
  }
  std::sort(rows.begin(), rows.end(), [](const std::tuple<std::string, uint64_t, Symbol *> &a,
                                          const std::tuple<std::string, uint64_t, Symbol *> &b) {
    return std::make_pair(std::get<0>(a), std::get<1>(a)) < std::make_pair(std::get<0>(b), std::get<1>(b));
  });
  for (auto &t : rows) {
    Symbol *s = std::get<2>(t);
    std::string vf = version_file_of(s);
    JsonObj o(out);
    o.s("r", "VER").s("name", s->getMangledName()).a("a", s->getOffset()).s("ver", versions_of(s));
    o.s("verfile", vf).b("dyn", s->isInDynSymtab()).b("hidden", s->getVersionHidden());
    o.s("type", Symbol::symbolType2Str(s->getType())).s("link", Symbol::symbolLinkage2Str(s->getLinkage()));
  }
}

std::string section_of(Symtab *st, uint64_t a) {
  Region *r = st->findEnclosingRegion(a);
  return r ? r->getRegionName() : "-";
}

// Extent of the parsed function that starts at each address: lowest block start, highest block
// end, and the bytes its blocks cover (blocks shared with other functions count in each).
struct Extent {
  uint64_t lo, hi, bytes;
  size_t blocks;
};
std::map<uint64_t, Extent> parsed_extents(Dyninst::ParseAPI::CodeObject *co) {
  std::map<uint64_t, Extent> m;
  for (auto *f : co->funcs()) {
    Extent e{~0ULL, 0, 0, 0};
    for (auto *b : f->blocks()) {
      e.lo = std::min<uint64_t>(e.lo, b->start());
      e.hi = std::max<uint64_t>(e.hi, b->end());
      e.bytes += b->end() - b->start();
      ++e.blocks;
    }
    if (e.blocks) m.emplace(f->addr(), e);
  }
  return m;
}

// True if [a, a+n) holds only padding: zero bytes, or instructions that decode as nop or int3.
bool is_padding(const Session::Impl &im, uint64_t a, uint64_t n) {
  const unsigned char *p = nullptr;
  if (code_bytes(im, a, p) < n || !p) return false;
  if (std::all_of(p, p + n, [](unsigned char c) { return c == 0; })) return true;
  InstructionAPI::InstructionDecoder dec(p, n, session_arch(im));
  for (uint64_t off = 0; off < n;) {
    InstructionAPI::Instruction in = dec.decode();
    if (!in.isValid() || !in.size()) return false;
    std::string m = in.getOperation().format();
    if (m.compare(0, 3, "nop") != 0 && m != "int3") return false;
    off += in.size();
  }
  return true;
}

void funcs(std::ostream &out, const Session::Impl &im, Dyninst::ParseAPI::CodeObject *co) {
  Symtab *st = im.st;
  std::vector<Function *> fs;
  st->getAllFunctions(fs);
  std::sort(fs.begin(), fs.end(), [](Function *a, Function *b) { return a->getOffset() < b->getOffset(); });
  std::map<uint64_t, Extent> ext;
  if (co) ext = parsed_extents(co);
  for (auto *f : fs) {
    std::vector<std::string> names(f->mangled_names_begin(), f->mangled_names_end());
    std::sort(names.begin(), names.end());
    JsonObj o(out);
    o.s("r", "SF").a("a", f->getOffset()).u("size", f->getSize()).list("names", names);
    if (!co) continue;
    o.s("sec", section_of(st, f->getOffset()));
    // size is Function::getSize, which SymtabAPI computes for a symbol whose ELF size is 0;
    // ssize is what the symbol itself records.
    Symbol *fs0 = f->getFirstSymbol();
    uint64_t ssize = fs0 ? fs0->getSize() : 0;
    o.u("ssize", ssize);
    auto it = ext.find(f->getOffset());
    if (it == ext.end()) {
      o.s("parsed", "-").b("mismatch", true);
      continue;
    }
    const Extent &e = it->second;
    o.a("lo", e.lo).a("hi", e.hi).u("span", e.hi - e.lo).u("bytes", e.bytes).u("blocks", e.blocks);
    uint64_t size = ssize ? ssize : f->getSize(), span = e.hi - e.lo;
    bool mis = e.lo != f->getOffset() || (size && span > size);
    // The symbol often covers alignment padding after the last instruction; only a tail that is
    // not padding means ParseAPI stopped short of the symbol's end.
    if (!mis && size > span) {
      bool pad = is_padding(im, e.hi, size - span);
      o.u("tail", size - span).b("tail_pad", pad);
      mis = !pad;
    }
    o.b("mismatch", mis);
  }
}

void entry(std::ostream &out, Symtab *st, const std::string &path) {
  {
    JsonObj o(out);
    o.s("r", "ENTRY").a("a", st->getEntryOffset()).a("load", st->getLoadOffset());
    const char *interp = st->getInterpreterName();
    o.s("interp", interp ? interp : "").b("stripped", st->isStripped());
    Function *f = nullptr;
    o.s("func", st->findFuncByEntryOffset(f, st->getEntryOffset()) && f ? f->getName() : "-");
  }
  for (const char *n : {"main", "_start", "__libc_start_main"}) {
    std::vector<Function *> fs;
    st->findFunctionsByName(fs, n);
    for (auto *f : fs) {
      JsonObj o(out);
      o.s("r", "SYMMAIN").s("name", n).a("a", f->getOffset()).s("src", "symtab");
    }
  }
#if PYDYN_HAVE_BPATCH
  bpatch_entry_points(out, path);
#else
  (void)path;
#endif
}

void loc_fields(JsonObj &o, const std::vector<VariableLocation> &locs) {
  std::vector<std::string> v;
  for (auto &l : locs) {
    std::string s = std::string(storageClass2Str(l.stClass)) + "/" + storageRefClass2Str(l.refClass);
    if (l.mr_reg.isValid()) s += " " + l.mr_reg.name();
    s += " off=" + std::to_string(l.frameOffset);
    if (l.lowPC || l.hiPC) s += " [" + hexaddr(l.lowPC) + "," + hexaddr(l.hiPC) + ")";
    v.push_back(s);
  }
  o.list("loc", v);
}

void vars(std::ostream &out, Symtab *st, const std::string &path, bool sizes) {
  std::vector<Variable *> gv;
  st->getAllVariables(gv);
  auto first_name = [](Variable *v) {
    auto n = v->mangled_names_begin();
    return n != v->mangled_names_end() ? *n : std::string();
  };
  std::sort(gv.begin(), gv.end(), [&](Variable *a, Variable *b) {
    if (a->getOffset() != b->getOffset()) return a->getOffset() < b->getOffset();
    if (a->getSize() != b->getSize()) return a->getSize() < b->getSize();
    return first_name(a) < first_name(b);
  });
  std::vector<long long> bsize(gv.size(), -1);
  std::string berr = "built without BPatch";
#if PYDYN_HAVE_BPATCH
  if (sizes) {
    std::vector<std::pair<uint64_t, std::vector<std::string>>> want;
    for (auto *v : gv) {
      std::vector<std::string> ns(v->mangled_names_begin(), v->mangled_names_end());
      ns.insert(ns.end(), v->pretty_names_begin(), v->pretty_names_end());
      want.emplace_back(v->getOffset(), std::move(ns));
    }
    berr.clear();
    bsize = bpatch_var_sizes(path, want, berr);
  }
#else
  (void)path;
#endif
  if (sizes && !berr.empty()) {
    JsonObj o(out);
    o.s("r", "BPERR").s("err", berr);
  }
  for (size_t i = 0; i < gv.size(); ++i) {
    Variable *v = gv[i];
    std::vector<std::string> names(v->mangled_names_begin(), v->mangled_names_end());
    Type *t = v->getType();
    JsonObj o(out);
    o.s("r", "GVAR").a("a", v->getOffset()).u("size", v->getSize()).list("names", names);
    o.s("type", t ? t->getName() : "?");
    if (!sizes) continue;
    o.s("sec", section_of(st, v->getOffset()));
    if (t) o.u("tsize", t->getSize());
    long long bs = bsize[i];
    if (bs >= 0) o.u("bsize", static_cast<uint64_t>(bs));
    // A symbol size of 0 means the symbol does not record one; nothing to compare against.
    bool mis = v->getSize() && ((t && t->getSize() != v->getSize()) ||
                                (bs >= 0 && static_cast<uint64_t>(bs) != v->getSize()));
    o.b("mismatch", mis);
  }
  std::vector<Function *> fs;
  st->getAllFunctions(fs);
  std::sort(fs.begin(), fs.end(), [](Function *a, Function *b) { return a->getOffset() < b->getOffset(); });
  for (auto *f : fs) {
    std::vector<localVar *> ps, ls;
    f->getParams(ps);
    f->getLocalVariables(ls);
    for (auto kind : {0, 1}) {
      for (auto *lv : kind ? ls : ps) {
        Type *t = lv->getType();
        JsonObj o(out);
        o.s("r", kind ? "LVAR" : "PARAM").a("f", f->getOffset()).s("fname", f->getName()).s("name", lv->getName());
        o.s("type", t ? t->getName() : "?");
        loc_fields(o, lv->getLocationLists());
      }
    }
  }
}

} // namespace

void Session::write_syms(std::ostream &out, const std::string &what, const std::vector<std::string> &deps,
                         bool sizes) const {
  Symtab *st = impl_->st;
  if (!st) throw std::runtime_error("syms needs a binary, not a byte fixture");
  if (what == "plt") plt(out, st, deps);
  else if (what == "versions") versions(out, st);
  else if (what == "funcs") funcs(out, *impl_, sizes ? impl_->co : nullptr);
  else if (what == "entry") entry(out, st, path_);
  else if (what == "vars") vars(out, st, path_, sizes);
  else throw std::runtime_error("unknown syms view: " + what + " (plt|versions|funcs|entry|vars)");
}

} // namespace pydyn

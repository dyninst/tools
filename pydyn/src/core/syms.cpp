// Symbol views (DESIGN.md §7.3). JSON Lines, one record per item, sorted by address/name.
#include "jsonw.h"
#include "pydyn_core.h"
#include "pydyn_features.h"
#include "session_impl.h"

#include <Function.h>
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
#endif

namespace {

std::string versions_of(const Symbol *s) {
  std::vector<std::string> *v = nullptr;
  std::string r;
  if (s->getVersions(v) && v)
    for (auto &x : *v) r += (r.empty() ? "" : ",") + x;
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
      std::string vf;
      ds->getVersionFileName(vf);
      o.s("ver", versions_of(ds)).s("verfile", vf);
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
    std::string vf;
    s->getVersionFileName(vf);
    JsonObj o(out);
    o.s("r", "VER").s("name", s->getMangledName()).a("a", s->getOffset()).s("ver", versions_of(s));
    o.s("verfile", vf).b("dyn", s->isInDynSymtab()).b("hidden", s->getVersionHidden());
    o.s("type", Symbol::symbolType2Str(s->getType())).s("link", Symbol::symbolLinkage2Str(s->getLinkage()));
  }
}

void funcs(std::ostream &out, Symtab *st) {
  std::vector<Function *> fs;
  st->getAllFunctions(fs);
  std::sort(fs.begin(), fs.end(), [](Function *a, Function *b) { return a->getOffset() < b->getOffset(); });
  for (auto *f : fs) {
    std::vector<std::string> names(f->mangled_names_begin(), f->mangled_names_end());
    std::sort(names.begin(), names.end());
    JsonObj o(out);
    o.s("r", "SF").a("a", f->getOffset()).u("size", f->getSize()).list("names", names);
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

void vars(std::ostream &out, Symtab *st) {
  std::vector<Variable *> gv;
  st->getAllVariables(gv);
  std::sort(gv.begin(), gv.end(), [](Variable *a, Variable *b) { return a->getOffset() < b->getOffset(); });
  for (auto *v : gv) {
    std::vector<std::string> names(v->mangled_names_begin(), v->mangled_names_end());
    Type *t = v->getType();
    JsonObj o(out);
    o.s("r", "GVAR").a("a", v->getOffset()).u("size", v->getSize()).list("names", names);
    o.s("type", t ? t->getName() : "?");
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

void Session::write_syms(std::ostream &out, const std::string &what, const std::vector<std::string> &deps) const {
  Symtab *st = impl_->st;
  if (!st) throw std::runtime_error("syms needs a binary, not a byte fixture");
  if (what == "plt") plt(out, st, deps);
  else if (what == "versions") versions(out, st);
  else if (what == "funcs") funcs(out, st);
  else if (what == "entry") entry(out, st, path_);
  else if (what == "vars") vars(out, st);
  else throw std::runtime_error("unknown syms view: " + what + " (plt|versions|funcs|entry|vars)");
}

} // namespace pydyn

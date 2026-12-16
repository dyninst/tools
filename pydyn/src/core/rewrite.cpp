// Static rewrite driver (DESIGN.md §7.7): BPatch openBinary -> loadLibrary -> insertSnippet per
// point inside one insertion set -> writeFile. The point/snippet spec is parsed in Python.
#include "jsonw.h"
#include "pydyn_core.h"

#include <BPatch.h>
#include <BPatch_binaryEdit.h>
#include <BPatch_function.h>
#include <BPatch_image.h>
#include <BPatch_module.h>
#include <BPatch_object.h>
#include <BPatch_point.h>
#include <BPatch_snippet.h>

#include <algorithm>
#include <map>
#include <memory>
#include <ostream>
#include <regex>
#include <stdexcept>

namespace pydyn {
namespace {

struct Ctx {
  BPatch_binaryEdit *be;
  BPatch_image *img;
  std::vector<std::unique_ptr<BPatch_snippet>> keep;  // snippets referenced by others stay alive
  std::map<std::string, BPatch_variableExpr *> counters;
  std::map<std::string, BPatch_function *> callees;
};

BPatch_snippet *own(Ctx &c, BPatch_snippet *s) {
  c.keep.emplace_back(s);
  return s;
}

BPatch_function *callee(Ctx &c, const std::string &name) {
  auto it = c.callees.find(name);
  if (it != c.callees.end()) return it->second;
  BPatch_Vector<BPatch_function *> fs;
  c.img->findFunction(name.c_str(), fs, false);
  if (fs.empty()) throw std::runtime_error("callee not found: " + name + " (load its library with --lib)");
  return c.callees[name] = fs.front();
}

BPatch_snippet *build(Ctx &c, const SnipExpr &e, long long id) {
  if (e.kind == "int") return own(c, new BPatch_constExpr(static_cast<long long>(e.ival)));
  if (e.kind == "id") return own(c, new BPatch_constExpr(static_cast<long long>(id)));
  if (e.kind == "str") return own(c, new BPatch_constExpr(e.sval.c_str()));
  if (e.kind == "param") return own(c, new BPatch_paramExpr(static_cast<int>(e.ival)));
  if (e.kind == "retval") return own(c, new BPatch_retExpr());
  if (e.kind == "op") {
    if (e.args.size() != 2) throw std::runtime_error("operator needs two operands");
    BPatch_binOp op = e.sval == "+" ? BPatch_plus : e.sval == "-" ? BPatch_minus : e.sval == "*" ? BPatch_times
                                                                                                 : BPatch_plus;
    if (e.sval != "+" && e.sval != "-" && e.sval != "*") throw std::runtime_error("unknown operator " + e.sval);
    return own(c, new BPatch_arithExpr(op, *build(c, e.args[0], id), *build(c, e.args[1], id)));
  }
  if (e.kind == "call") {
    BPatch_Vector<BPatch_snippet *> args;
    for (auto &a : e.args) args.push_back(build(c, a, id));
    return own(c, new BPatch_funcCallExpr(*callee(c, e.sval), args));
  }
  if (e.kind == "incr") {
    auto it = c.counters.find(e.sval);
    if (it == c.counters.end()) {
      BPatch_type *t = c.img->findType("int");
      if (!t) throw std::runtime_error("no int type for counter " + e.sval);
      it = c.counters.emplace(e.sval, c.be->malloc(*t, e.sval)).first;
    }
    BPatch_variableExpr *v = it->second;
    BPatch_snippet *sum = own(c, new BPatch_arithExpr(BPatch_plus, *v, BPatch_constExpr(1)));
    return own(c, new BPatch_arithExpr(BPatch_assign, *v, *sum));
  }
  if (e.kind == "seq") {
    BPatch_Vector<BPatch_snippet *> items;
    for (auto &a : e.args) items.push_back(build(c, a, id));
    return own(c, new BPatch_sequence(items));
  }
  throw std::runtime_error("unknown snippet term " + e.kind);
}

std::string describe(const SnipExpr &e) {
  if (e.kind == "int") return std::to_string(e.ival);
  if (e.kind == "id") return "id";
  if (e.kind == "str") return "\"" + e.sval + "\"";
  if (e.kind == "param") return "param" + std::to_string(e.ival);
  if (e.kind == "retval") return "retval";
  if (e.kind == "incr") return "counter " + e.sval + "++";
  std::string s;
  for (auto &a : e.args) s += (s.empty() ? "" : e.kind == "op" ? " " + e.sval + " " : ", ") + describe(a);
  if (e.kind == "op") return "(" + s + ")";
  if (e.kind == "seq") return "{" + s + "}";
  return e.sval + "(" + s + ")";
}

BPatch_procedureLocation loc_of(const std::string &w) {
  if (w == "entry") return BPatch_entry;
  if (w == "exit") return BPatch_exit;
  if (w == "call") return BPatch_subroutine;
  throw std::runtime_error("unknown point kind " + w);
}

} // namespace

void write_rewrite(std::ostream &out, const std::string &in_path, const std::string &out_path,
                   const std::vector<PointSpec> &points, const std::vector<std::string> &libs, bool liveness) {
  BPatch bp;
  bp.setTypeChecking(false);
  bp.setLivenessAnalysis(liveness);
  BPatch_binaryEdit *be = bp.openBinary(in_path.c_str(), false);
  if (!be) throw std::runtime_error("openBinary failed: " + in_path);
  Ctx c{be, be->getImage(), {}, {}, {}};
  for (auto &l : libs) {
    bool ok = be->loadLibrary(l.c_str()) != nullptr;
    JsonObj j(out);
    j.s("r", "RWLIB").s("lib", l).b("ok", ok);
    if (!ok) throw std::runtime_error("loadLibrary failed: " + l);
  }
  // Functions of the binary itself (not of --lib libraries), by address.
  std::vector<BPatch_object *> objs;
  c.img->getObjects(objs);
  BPatch_object *main_obj = objs.empty() ? nullptr : objs.front();
  for (auto *o : objs)
    if (o->pathName() == in_path || o->name() == in_path) main_obj = o;
  std::vector<BPatch_function *> all;
  BPatch_Vector<BPatch_function *> procs;
  c.img->getProcedures(procs, false);
  for (auto *f : procs)
    if (f->getModule() && f->getModule()->getObject() == main_obj) all.push_back(f);
  std::sort(all.begin(), all.end(), [](BPatch_function *a, BPatch_function *b) {
    return reinterpret_cast<uint64_t>(a->getBaseAddr()) < reinterpret_cast<uint64_t>(b->getBaseAddr());
  });

  be->beginInsertionSet();
  long long id = 0;
  size_t inserted = 0;
  for (auto &ps : points) {
    std::vector<BPatch_function *> fs;
    if (ps.func.compare(0, 3, "re:") == 0) {
      std::regex re(ps.func.substr(3));
      for (auto *f : all)
        if (std::regex_search(f->getName(), re)) fs.push_back(f);
    } else {
      for (auto *f : all)
        if (f->getName() == ps.func || f->getMangledName() == ps.func) fs.push_back(f);
    }
    if (fs.empty()) throw std::runtime_error("no function matches " + ps.func);
    for (auto *f : fs) {
      std::vector<BPatch_point *> pts;
      if (ps.where == "addr") {
        BPatch_point *p = f->findPoint(static_cast<Dyninst::Address>(ps.addr));
        if (p) pts.push_back(p);
      } else {
        auto *v = f->findPoint(loc_of(ps.where));
        if (v) pts.assign(v->begin(), v->end());
      }
      std::sort(pts.begin(), pts.end(), [](BPatch_point *a, BPatch_point *b) {
        return reinterpret_cast<uint64_t>(a->getAddress()) < reinterpret_cast<uint64_t>(b->getAddress());
      });
      for (auto *p : pts) {
        BPatch_snippet *s = build(c, ps.snip, id);
        BPatch_callWhen when = ps.where == "exit" ? BPatch_callAfter : BPatch_callBefore;
        if (ps.where == "call") when = BPatch_callBefore;
        bool ok = be->insertSnippet(*s, *p, when) != nullptr;
        JsonObj j(out);
        j.s("r", "RWPT").i("id", id).s("where", ps.where).s("func", f->getName())
            .a("fa", reinterpret_cast<uint64_t>(f->getBaseAddr()))
            .a("a", reinterpret_cast<uint64_t>(p->getAddress())).s("snip", describe(ps.snip)).b("ok", ok);
        inserted += ok;
        ++id;
      }
    }
  }
  bool modified = false;
  bool fin = be->finalizeInsertionSet(false, &modified);
  bool wrote = fin && be->writeFile(out_path.c_str());
  JsonObj j(out);
  j.s("r", "RWDONE").s("out", out_path).u("points", inserted).b("finalized", fin).b("written", wrote);
  if (!wrote) throw std::runtime_error("rewrite failed (finalize=" + std::string(fin ? "ok" : "failed") + ")");
}

} // namespace pydyn

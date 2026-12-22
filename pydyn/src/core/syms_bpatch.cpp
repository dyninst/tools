// BPatch view of entry points: BPatch runs image::findMain, which names "main" in stripped
// binaries by decoding _start (stripped findMain test binaries). Kept in its own TU so only it
// needs libdyninstAPI.
#include "jsonw.h"

#include <BPatch.h>
#include <BPatch_binaryEdit.h>
#include <BPatch_function.h>
#include <BPatch_image.h>
#include <BPatch_snippet.h>

#include <map>
#include <vector>

#include <ostream>

namespace pydyn {

void bpatch_entry_points(std::ostream &out, const std::string &path) {
  BPatch bp;
  bp.setTypeChecking(false);
  BPatch_binaryEdit *be = bp.openBinary(path.c_str(), false);
  if (!be) {
    JsonObj o(out);
    o.s("r", "BPMAIN").s("name", "main").s("src", "bpatch").s("err", "openBinary failed");
    return;
  }
  for (const char *n : {"main", "_start"}) {
    BPatch_Vector<BPatch_function *> fs;
    be->getImage()->findFunction(n, fs, false);
    for (auto *f : fs) {
      JsonObj o(out);
      o.s("r", "BPMAIN").s("name", n).a("a", reinterpret_cast<uint64_t>(f->getBaseAddr())).s("src", "bpatch");
      o.s("mangled", f->getMangledName());
    }
  }
  // The BPatch object (and its binary edit) is torn down with bp; nothing is written out.
}

std::vector<long long> bpatch_var_sizes(const std::string &path,
                                        const std::vector<std::pair<uint64_t, std::vector<std::string>>> &vars,
                                        std::string &err) {
  std::vector<long long> r(vars.size(), -1);
  BPatch bp;
  bp.setTypeChecking(false);
  BPatch_binaryEdit *be = bp.openBinary(path.c_str(), false);
  if (!be) {
    err = "openBinary failed";
    return r;
  }
  BPatch_image *img = be->getImage();
  BPatch_Vector<BPatch_variableExpr *> all;
  img->getVariables(all);
  // Several variables can share an address (completed.N and __TMC_END__), each with its own
  // size, so a row is matched by address and one of its names, never by address alone.
  std::map<std::pair<uint64_t, std::string>, unsigned> by_name;
  for (auto *v : all)
    if (v->getName()) by_name.emplace(std::make_pair(reinterpret_cast<uint64_t>(v->getBaseAddr()), v->getName()), v->getSize());
  for (size_t i = 0; i < vars.size(); ++i) {
    const auto &w = vars[i];
    for (const auto &n : w.second) {
      auto it = by_name.find({w.first, n});
      if (it != by_name.end()) {
        r[i] = it->second;
        break;
      }
    }
    if (r[i] >= 0) continue;
    // Variables getVariables does not list (e.g. without debug info) are looked up by name.
    for (const auto &n : w.second) {
      BPatch_variableExpr *v = img->findVariable(n.c_str(), false);
      if (v && reinterpret_cast<uint64_t>(v->getBaseAddr()) == w.first) {
        r[i] = v->getSize();
        break;
      }
    }
  }
  return r;
}

} // namespace pydyn

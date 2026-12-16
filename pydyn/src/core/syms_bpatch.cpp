// BPatch view of entry points: BPatch runs image::findMain, which names "main" in stripped
// binaries by decoding _start (stripped findMain test binaries). Kept in its own TU so only it
// needs libdyninstAPI.
#include "jsonw.h"

#include <BPatch.h>
#include <BPatch_binaryEdit.h>
#include <BPatch_function.h>
#include <BPatch_image.h>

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

} // namespace pydyn

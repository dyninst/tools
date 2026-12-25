// Session internals shared by the core's translation units (one definition).
#pragma once
#include <Instruction.h>
#include "pydyn_core.h"
#include <CodeObject.h>
#include <CodeSource.h>
#include <Symtab.h>

namespace pydyn {
struct Session::Impl {
  Dyninst::SymtabAPI::Symtab *st = nullptr;          // null for byte fixtures
  Dyninst::ParseAPI::CodeSource *cs = nullptr;       // SymtabCodeSource or MemSource (owned)
  Dyninst::ParseAPI::CodeObject *co = nullptr;
  std::string arch_name;                             // fixtures only
};

// Pointer to n bytes at a, from the Symtab's code regions or the CodeSource. Returns the
// number of bytes available (0 if a is not code).
size_t code_bytes(const Session::Impl &im, uint64_t a, const unsigned char *&p);
Dyninst::Architecture session_arch(const Session::Impl &im);
Dyninst::Architecture arch_of(const std::string &name);   // insn.cpp; throws on unknown names

// Instruction text at address a. Control flow uses Instruction::format(a). PC-relative data
// operands are printed unevaluated, with a "# target" note computed the way dyninstAPI's
// relocation binds the PC (x86: the address of the next instruction).
std::string insn_text(const Dyninst::InstructionAPI::Instruction &in, uint64_t a);
// Where PC-relative operands of a non-branch instruction point (x86: from the next instruction).
std::vector<uint64_t> pc_rel_targets(const Dyninst::InstructionAPI::Instruction &in, uint64_t a);
} // namespace pydyn

"""Ground-truth jump tables of an x86_64 ELF linked with -Wl,--emit-relocs, and grading Dyninst's
tables against them.

A relative table (gcc and clang, -fPIC/-fPIE: `.long .Ltarget - .Ltable`) leaves one R_X86_64_PC32
per slot in a non-code section, against a code address; holes are slots too (they hold the
default target). The slots alone do not say where one table ends and the next begins, nor the
table's base, which every target depends on (the addend is target + (slot - base)). The base
comes from the code: the instruction that loads the table's address (`lea .Ltable(%rip)`) leaves
an R_X86_64_PC32 in the code section's relocations whose S + A + 4 is the base. So:
  bases  = code-section PC32 references that land on a slot,
  tables = runs of consecutive 4-byte slots, cut at each base and at gaps,
  target = base + the slot's 32-bit value, which must equal S + A - (slot - base).
Absolute tables (non-PIC `.quad .Ltarget`, R_X86_64_64) are not recognised: in relocations they
look like vtables and other function-pointer arrays.

Only relocations are trusted here, never Dyninst: this is the reference Dyninst is graded against.
"""

import bisect
import struct
from pathlib import Path
from typing import Dict, List, Optional

R_X86_64_PC32 = 2
EM_X86_64 = 62
SHT_SYMTAB = 2
SHT_RELA = 4
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4


class TruthError(Exception):
    pass


class _Elf:
    def __init__(self, path: Path):
        self.data = Path(path).read_bytes()
        d = self.data
        if d[:4] != b"\x7fELF" or d[4] != 2 or d[5] != 1:
            raise TruthError("%s: not a little-endian ELF64 file" % path)
        (self.machine,) = struct.unpack_from("<H", d, 18)
        shoff, = struct.unpack_from("<Q", d, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x3A)
        self.sections = []
        for i in range(shnum):
            name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(
                "<IIQQQQIIQQ", d, shoff + i * shentsize)
            self.sections.append({"name_off": name, "type": typ, "flags": flags, "addr": addr, "off": off,
                                  "size": size, "link": link, "info": info, "entsize": entsize})
        strtab = self.sections[shstrndx]
        for s in self.sections:
            end = d.index(b"\0", strtab["off"] + s["name_off"])
            s["name"] = d[strtab["off"] + s["name_off"]:end].decode(errors="replace")

    def symbols(self) -> List[tuple]:
        """(st_value, st_shndx) of every .symtab entry, by index (section symbols hold the section
        address)."""
        for s in self.sections:
            if s["type"] == SHT_SYMTAB:
                return [(struct.unpack_from("<Q", self.data, s["off"] + i * 24 + 8)[0],
                         struct.unpack_from("<H", self.data, s["off"] + i * 24 + 6)[0])
                        for i in range(s["size"] // 24)]
        raise TruthError("no .symtab (stripped?): relocations cannot be resolved")

    def relas(self):
        """(target section, [(offset, type, sym, addend)]) for every SHT_RELA section."""
        for s in self.sections:
            if s["type"] != SHT_RELA or not s["info"] or s["info"] >= len(self.sections):
                continue
            tgt = self.sections[s["info"]]
            if not tgt["flags"] & SHF_ALLOC:
                continue
            ents = []
            for i in range(s["size"] // 24):
                off, info, add = struct.unpack_from("<QQq", self.data, s["off"] + i * 24)
                ents.append((off, info & 0xffffffff, info >> 32, add))
            yield tgt, ents

    def read_i32(self, addr: int) -> Optional[int]:
        for s in self.sections:
            if s["flags"] & SHF_ALLOC and s["type"] != 8 and s["addr"] <= addr and addr + 4 <= s["addr"] + s["size"]:
                return struct.unpack_from("<i", self.data, s["off"] + addr - s["addr"])[0]
        return None

    def code_section(self, shndx: int) -> bool:
        return shndx < len(self.sections) and bool(self.sections[shndx]["flags"] & SHF_EXECINSTR)


def truth_tables(path: Path) -> Dict[int, dict]:
    """base -> {"base", "end", "slots": {slot: target}, "refs": [code addresses that load the base]}."""
    elf = _Elf(path)
    if elf.machine != EM_X86_64:
        raise TruthError("%s: --truth supports x86_64 only (on aarch64 and ppc64le the assembler "
                         "resolves table entries itself, so they leave no relocation)" % path)
    syms = elf.symbols()
    slots: Dict[int, int] = {}      # slot -> S + A
    code_refs: Dict[int, List[int]] = {}
    seen_rela = False
    for tgt, ents in elf.relas():
        code = bool(tgt["flags"] & SHF_EXECINSTR)
        seen_rela |= code       # .rela.plt and .rela.dyn exist anyway; relocations of code do not
        if tgt["name"].startswith((".eh_frame", ".gcc_except_table")):
            continue
        for off, typ, sym, add in ents:
            if typ != R_X86_64_PC32 or sym >= len(syms):
                continue
            value, shndx = syms[sym]
            sa = value + add
            if code:
                code_refs.setdefault(sa + 4, []).append(off)
            elif elf.code_section(shndx):
                # By the symbol's section, not the target address: clang points the holes of an
                # unreachable default at the end of .text, one past its last byte.
                slots[off] = sa
    if not seen_rela:
        raise TruthError("%s has no relocations of its code: link it with -Wl,--emit-relocs" % path)
    bases = sorted(b for b in code_refs if b in slots)
    tables: Dict[int, dict] = {}
    for i, base in enumerate(bases):
        stop = bases[i + 1] if i + 1 < len(bases) else None
        t = {"base": base, "slots": {}, "refs": sorted(code_refs[base]), "bad": 0}
        p = base
        while p in slots and (stop is None or p < stop):
            v = elf.read_i32(p)
            trg = base + v if v is not None else None
            if trg is None or trg != slots[p] - (p - base):
                t["bad"] += 1       # not a base-relative entry: the table ends before it
                break
            t["slots"][p] = trg
            p += 4
        t["end"] = p
        if t["slots"]:
            tables[base] = t
    return tables


def dyninst_tables(recs: List[dict]) -> Dict[int, dict]:
    """base -> Dyninst's table from jt --all records (JT + JTE)."""
    by_key = {}
    for r in recs:
        if r["r"] == "JT":
            by_key[r["key"]] = {"base": int(r["base"], 16), "end": int(r["end"], 16), "jump": r["jump"],
                                "fname": r["fname"], "slots": {}}
    for r in recs:
        if r["r"] == "JTE" and r["key"] in by_key:
            by_key[r["key"]]["slots"][int(r["slot"], 16)] = int(r["trg"], 16)
    out = {}
    for t in by_key.values():
        out.setdefault(t["base"], t)
    return out


GRADES = ("exact", "under-read", "over-read", "wrong-target", "missed", "no-truth")


def grade(truth: Dict[int, dict], dyn: Dict[int, dict]) -> List[dict]:
    """One record per table in either set: r=JTV, grade, and the slot counts behind it.
    A table can be both under- and over-read only if its slots differ in the middle; the first
    of wrong-target, under-read, over-read found is its grade."""
    # Dyninst records a table's start as the lowest slot it read, which is past the real base when
    # the bound it found starts above index 0: match it to the truth table that contains it.
    starts = sorted(truth)
    rekeyed = {}
    for b, d in dyn.items():
        i = bisect.bisect_right(starts, b) - 1
        key = starts[i] if i >= 0 and b < truth[starts[i]]["end"] else b
        if key in rekeyed:      # two Dyninst tables in one truth table: keep both slot sets
            rekeyed[key] = dict(rekeyed[key], slots=dict(rekeyed[key]["slots"], **d["slots"]))
        else:
            rekeyed[key] = d
    dyn = rekeyed
    out = []
    for base in sorted(set(truth) | set(dyn)):
        t, d = truth.get(base), dyn.get(base)
        rec = {"r": "JTV", "base": "0x%x" % base}
        if t is None:
            rec.update(grade="no-truth", jump=d["jump"], fname=d["fname"], dyn_n=len(d["slots"]))
        elif d is None:
            rec.update(grade="missed", truth_n=len(t["slots"]), refs=["0x%x" % a for a in t["refs"]])
        else:
            ts, ds = t["slots"], d["slots"]
            missing = sorted(set(ts) - set(ds))
            extra = sorted(set(ds) - set(ts))
            wrong = sorted(s for s in set(ts) & set(ds) if ts[s] != ds[s])
            g = "wrong-target" if wrong else "under-read" if missing else "over-read" if extra else "exact"
            rec.update(grade=g, jump=d["jump"], fname=d["fname"], truth_n=len(ts), dyn_n=len(ds),
                       missing=len(missing), extra=len(extra), wrong=len(wrong))
            if wrong:
                rec["first_wrong"] = "0x%x" % wrong[0]
        out.append(rec)
    return out

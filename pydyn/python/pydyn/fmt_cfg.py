"""Canonical CFG text format pydyn-cfg/1 (DESIGN.md §6.2-6.3).

Input: the core's JSON Lines (first line = {"schema", "meta"}). Output: one self-contained,
totally ordered record per line, so identical CFGs give byte-identical files.
"""

import bisect
import hashlib
import json
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

SCHEMA = "pydyn-cfg/1"
ORDER = {"F": 0, "B": 1, "E": 2, "J": 3, "X": 4}
HEADER_ORDER = ["file", "build", "id", "dyninst_version", "dyninst_src", "src_dirty", "install_stale",
                "cxx", "features", "edge_flags", "host", "threads", "omp_max_threads", "omp_wait", "aslr",
                "arch_width", "stripped", "key"]


def read_jsonl(path) -> Tuple[dict, List[dict]]:
    meta, recs = {}, []
    with open(str(path)) as f:
        for n, line in enumerate(f):
            if not line.strip():
                continue
            o = json.loads(line)
            if n == 0 and "schema" in o:
                meta = o.get("meta", {})
                continue
            recs.append(o)
    return meta, recs


class SymKeys:
    """Address -> '<func>+0xoff' using the dump's own blocks and functions (--key sym)."""

    def __init__(self, recs: List[dict]):
        self.fname = {}
        for r in recs:
            if r["r"] == "F":
                self.fname[int(r["a"], 16)] = r["name"]
        blocks = sorted((int(r["a"], 16), int(r["end"], 16), int(r["f"], 16)) for r in recs if r["r"] == "B")
        self.starts = [b[0] for b in blocks]
        self.blocks = blocks

    def func(self, a: int) -> str:
        return self.fname.get(a, "@abs%s" % hex(a))

    def addr(self, a: int) -> str:
        if a in self.fname:
            return self.fname[a] + "+0x0"
        i = bisect.bisect_right(self.starts, a) - 1
        if i >= 0 and self.blocks[i][0] <= a < self.blocks[i][1]:
            f = self.blocks[i][2]
            return "%s+%s" % (self.fname.get(f, "@abs%s" % hex(f)), hex(a - f))
        return "@abs%s" % hex(a)


def _flags(r: dict) -> str:
    out = []
    for f in r.get("dflags", []):
        out.append("tail?" if f == "tail" else f)
    return ",".join(out) if out else "-"


def record_lines(recs: Iterable[dict], key: str = "addr", sym: Optional[SymKeys] = None) -> List[str]:
    if key == "sym" and sym is None:
        recs = list(recs)
        sym = SymKeys(recs)

    def A(v: str) -> str:
        return v if key == "addr" or v in ("sink", "-") else sym.addr(int(v, 16))

    def Fn(v: str) -> str:
        return v if key == "addr" else sym.func(int(v, 16))

    rows = []
    for r in recs:
        t = r["r"]
        if t == "F":
            line = "F %s %s ret=%s src=%s nblk=%d nexit=%d njt=%d" % (
                Fn(r["a"]), r["name"], r["ret"], r["src"], r["nblk"], r["nexit"], r["njt"])
            sk = int(r["a"], 16)
        elif t == "B":
            line = "B %s %s last=%s nf=%d f=%s" % (A(r["a"]), A(r["end"]) if key == "addr" else
                                                  "+%s" % hex(int(r["end"], 16) - int(r["a"], 16)),
                                                  A(r["last"]), r["nf"], Fn(r["f"]))
            if "ninsn" in r:
                line += " ninsn=%d" % r["ninsn"]
            sk = int(r["a"], 16)
        elif t == "E":
            line = "E %s %s %s %s f=%s" % (A(r["src"]), r["kind"], _flags(r), A(r["trg"]), Fn(r["f"]))
            if "pflags" in r:
                line += " pf=%s" % (",".join(r["pflags"]) or "-")
            if "pkind" in r:
                line += " pk=%s" % r["pkind"]
            if "jt" in r:
                line += " jt=%s" % A(r["jt"])
            sk = int(r["src"], 16)
        elif t == "J":
            base = int(r["base"], 16)
            if key == "addr":
                ents = " ".join("%s:%s" % (s, d) for s, d in r["entries"])
                line = "J %s base=%s end=%s stride=%d rsize=%d zext=%d n=%d f=%s %s" % (
                    A(r["a"]), r["base"], r["end"], r["stride"], r["rsize"], r["zext"], r["n"], Fn(r["f"]), ents)
            else:
                ents = " ".join("+%s:%s" % (hex(int(s, 16) - base), A(d)) for s, d in r["entries"])
                line = "J %s len=%s stride=%d rsize=%d zext=%d n=%d f=%s %s" % (
                    A(r["a"]), hex(int(r["end"], 16) - base), r["stride"], r["rsize"], r["zext"], r["n"],
                    Fn(r["f"]), ents)
            sk = int(r["a"], 16)
        elif t == "X":
            line = "X %s %s bytes=%s f=%s" % (A(r["a"]), r.get("where", "last"), r.get("bytes", ""), Fn(r["f"]))
            sk = int(r["a"], 16)
        else:
            continue
        rows.append((ORDER[t], sk if key == "addr" else 0, line))
    rows.sort()
    return [r[2] for r in rows]


def header_lines(meta: dict) -> List[str]:
    keys = [k for k in HEADER_ORDER if k in meta] + sorted(k for k in meta if k not in HEADER_ORDER and k != "timing")
    out = ["# " + SCHEMA]
    line = []
    for k in keys:
        line.append("%s=%s" % (k, meta[k]))
    # wrap at ~6 fields per line for readability; diff ignores header layout
    for i in range(0, len(line), 6):
        out.append("# " + " ".join(line[i:i + 6]))
    if meta.get("timing"):
        out.append("# timing " + " ".join("%s=%s" % kv for kv in sorted(meta["timing"].items())))
    return out


def write_text(path, meta: dict, recs: List[dict], key: str = "addr") -> str:
    """Write the canonical text; returns the sha256 of the body (records only)."""
    body = record_lines(recs, key=key)
    meta = dict(meta)
    meta["key"] = key
    h = hashlib.sha256()
    with open(str(path), "w") as f:
        for l in header_lines(meta):
            f.write(l + "\n")
        for l in body:
            f.write(l + "\n")
            h.update(l.encode() + b"\n")
    return h.hexdigest()


def read_text(path) -> Tuple[dict, List[str]]:
    meta, body = {}, []
    with open(str(path)) as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#"):
                if line.startswith("# timing ") or line.startswith("# pydyn-cfg"):
                    continue
                for tok in line[1:].split():
                    k, _, v = tok.partition("=")
                    if v:
                        meta[k] = v
            elif line:
                body.append(line)
    return meta, body


def body_hash(lines: Iterable[str]) -> str:
    h = hashlib.sha256()
    for l in lines:
        h.update(l.encode() + b"\n")
    return h.hexdigest()

"""Checkers over a rewrite's trampoline listing (DESIGN.md §7.7). Pure Python.

Each checker takes the tramps records (TOUT/TSB/TI) and returns findings:
{"check", "severity": "error"|"warn"|"info", "fa", "a", "msg"}.
"""

import re
from collections import defaultdict
from pathlib import Path
from typing import Dict, List

CHECKS = ("far-ref", "redzone", "strconst", "spr", "args")


def _by_func(recs):
    d = defaultdict(list)
    for r in recs:
        if r["r"] == "TI":
            d[r["fa"]].append(r)
    return d


def far_ref(recs: List[dict], **_) -> List[dict]:
    """#2577: every RIP-relative/absolute reference must resolve into OUT; in PIC output there
    must be no absolute addresses (a rewrite does not run at its link addresses)."""
    out = []
    tout = next(r for r in recs if r["r"] == "TOUT")
    pic = tout["pic"]
    for r in recs:
        if r["r"] == "TSB":
            if r.get("form") in ("push-ret", "jmp-abs64") and pic:
                out.append({"check": "far-ref", "severity": "error", "fa": r["fa"], "a": r.get("out_a", r["fa"]),
                            "msg": "springboard jumps to absolute %s (%s) in PIC output" % (r["trg"], r["form"])})
            if r.get("form") == "trap":
                out.append({"check": "far-ref", "severity": "warn", "fa": r["fa"], "a": r.get("out_a", r["fa"]),
                            "msg": "trap springboard (int3): the function runs only if the RT library's trap "
                                   "handler is active in the rewritten program"})
                continue
            if not r.get("into_inst"):
                extra = (" (with the function's section shift it would be %s)" % r["trg_shifted"]
                         if r.get("trg_shifted") else "")
                out.append({"check": "far-ref", "severity": "error", "fa": r["fa"], "a": r.get("out_a", r["fa"]),
                            "msg": "springboard target %s is outside .dyninstInst%s" % (r.get("trg", "?"), extra)})
            continue
        if r["r"] != "TI":
            continue
        for m in r.get("mem", []):
            parts = m.split(":")
            kind = parts[0]
            if kind == "abs" and pic:
                out.append({"check": "far-ref", "severity": "error", "fa": r["fa"], "a": r["a"],
                            "msg": "absolute memory address %s in PIC output: %s" % (parts[1] if len(parts) > 1 else "?",
                                                                                 r["text"].strip())})
            elif kind in ("rip", "abs") and len(parts) == 3 and parts[2] == "unmapped":
                out.append({"check": "far-ref", "severity": "error", "fa": r["fa"], "a": r["a"],
                            "msg": "%s reference to unmapped %s: %s" % (kind, parts[1], r["text"].strip())})
        if pic and r.get("imm64") and r.get("imm64_mapped"):
            out.append({"check": "far-ref", "severity": "error", "fa": r["fa"], "a": r["a"],
                        "msg": "absolute address constant %s (inside OUT) in PIC output: %s" % (r["imm64"],
                                                                                              r["text"].strip())})
    return out


def redzone(recs: List[dict], **_) -> List[dict]:
    """#2577 A: modifyData case C, `push %R; movabs $t,%R; <insn using (%R)>; pop %R`, with no
    red-zone skip before the push: the push writes the 8 bytes below %rsp a leaf may own."""
    out = []
    for fa, ins in _by_func(recs).items():
        for i in range(1, len(ins) - 3):
            m = re.match(r"push %?(\w+)$", ins[i]["text"].strip())
            if not m or ins[i + 1].get("imm64") is None:
                continue
            reg = m.group(1)
            use, pop = ins[i + 2]["text"], ins[i + 3]["text"].strip()
            if "(%" + reg + ")" not in use or not re.match(r"pop %?" + reg + "$", pop):
                continue
            prev = ins[i - 1]["text"].strip()
            if re.match(r"lea -?0x[0-9a-f]+\(%rsp\),%rsp", prev):
                continue
            out.append({"check": "redzone", "severity": "error", "fa": fa, "a": ins[i]["a"],
                        "msg": "far access through pushed %%%s with no red-zone skip: %s ; %s ; %s ; %s"
                               % (reg, ins[i]["text"].strip(), ins[i + 1]["text"].strip(), use.strip(), pop)})
    return out


def strconst(recs: List[dict], strings=(), out_path=None, in_path=None, npoints=None, **_) -> List[dict]:
    """#2614: a string constant used at N points must be stored once in OUT, not N times."""
    res = []
    if not out_path or not strings:
        return res
    ob = Path(out_path).read_bytes()
    ib = Path(in_path).read_bytes() if in_path else b""
    for s in sorted(set(strings)):
        pat = s.encode() + b"\0"
        added = ob.count(pat) - ib.count(pat)
        uses = npoints.get(s, 0) if npoints else 0
        sev = "info" if added <= 1 else "error"
        res.append({"check": "strconst", "severity": sev, "fa": "-", "a": "-",
                    "msg": "%r: %d cop%s added for %d use%s" % (s, added, "y" if added == 1 else "ies", uses,
                                                               "" if uses == 1 else "s")})
    return res


def spr(recs: List[dict], **_) -> List[dict]:
    """#2534 (aarch64), within each instrumented function's relocated code:
    - system registers read in a tramp (mrs) are written back (msr);
    - once the tramp frame exists (the first `sub sp, sp, N`), no fixed-offset [sp, #imm] frame
      access happens while SP is moved by pushes (the snippet would read the wrong slot);
    - no post-indexed store with a negative step (`str xN, [sp], #-16` writes the slot at SP);
    - SP adjustments balance."""
    out = []
    for fa, ins in _by_func(recs).items():
        mrs, msr = defaultdict(int), defaultdict(int)
        net, depth = 0, None
        for r in ins:
            t = r["text"].strip().lower()
            m = re.match(r"mrs\s+\w+,\s*(\w+)", t)
            if m:
                mrs[m.group(1)] += 1
            m = re.match(r"msr\s+(\w+),", t)
            if m:
                msr[m.group(1)] += 1
            m = re.match(r"(sub|add)\s+sp,\s*sp,\s*#?(0x[0-9a-f]+|\d+)", t)
            if m:
                d = (-1 if m.group(1) == "sub" else 1) * int(m.group(2), 0)
                net += d
                if depth is None and d < 0:
                    depth = 0          # the tramp frame: offsets are relative to this SP
                elif depth is not None:
                    depth += d
                    if net == 0:
                        depth = None   # frame popped
            if r.get("sp_off") is not None and depth:
                out.append({"check": "spr", "severity": "error", "fa": fa, "a": r["a"],
                            "msg": "frame slot [sp, #%d] %s while SP is moved by %+d: %s"
                                   % (r["sp_off"], "read" if r.get("load") else "written", depth,
                                      r["text"].strip())})
            wb = r.get("sp_wb")
            if wb:
                if r.get("wb") == "post" and not r.get("load") and wb < 0:
                    out.append({"check": "spr", "severity": "error", "fa": fa, "a": r["a"],
                                "msg": "post-indexed push writes the slot at SP before moving it (sp %+d): %s"
                                       % (wb, r["text"].strip())})
                net += wb
                if depth is not None:
                    depth += wb
        for reg in sorted(set(mrs) | set(msr)):
            if mrs[reg] != msr[reg]:
                out.append({"check": "spr", "severity": "error", "fa": fa, "a": "-",
                            "msg": "%s: %d mrs vs %d msr" % (reg, mrs[reg], msr[reg])})
        if net:
            out.append({"check": "spr", "severity": "warn", "fa": fa, "a": "-",
                        "msg": "sp adjustments do not balance (net %+d)" % net})
    return out


def args(recs: List[dict], nargs: Dict[str, int] = None, **_) -> List[dict]:
    """#2596 (aarch64): before each call to a snippet callee taking n arguments, x0..x(n-1) are
    written since the previous call. (Registers x8-x15 written instead are named in the message.)"""
    out = []
    nargs = nargs or {}
    for fa, ins in _by_func(recs).items():
        written = []
        for r in ins:
            t = r["text"].strip().lower()
            if r.get("cat") == "call":
                callee = re.sub(r"@(plt|Base)$", "", r.get("callee") or "")
                n = nargs.get(callee)
                if n is not None:
                    need = {"x%d" % i for i in range(min(n, 8))}
                    have = set(written)
                    high = sorted({w for w in have if re.fullmatch(r"x(\d+)", w) and 8 <= int(w[1:]) <= 15})
                    if not need <= have:
                        out.append({"check": "args", "severity": "error", "fa": fa, "a": r["a"],
                                    "msg": "call %s(%d args): x0-x%d written: %s; x8-x15 written: %s"
                                           % (callee, n, min(n, 8) - 1,
                                              " ".join(sorted(have & need, key=lambda x: int(x[1:]))) or "-",
                                              " ".join(high) or "-")})
                written = []
                continue
            m = re.match(r"(\w+)\s+([xw]\d+)\b", t)
            if m and not re.match(r"(st|cmp|cmn|tst|cb|tb|b\b|br|blr|ret|msr)", m.group(1)):
                written.append("x" + m.group(2)[1:])
    return out


RUNNERS = {"far-ref": far_ref, "redzone": redzone, "strconst": strconst, "spr": spr, "args": args}


def run_checks(names: List[str], recs: List[dict], **ctx) -> List[dict]:
    out = []
    for n in names:
        if n not in RUNNERS:
            raise ValueError("unknown check %r (%s)" % (n, ", ".join(CHECKS)))
        out.extend(RUNNERS[n](recs, **ctx))
    return out

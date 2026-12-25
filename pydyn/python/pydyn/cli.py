"""pydyn command line (DESIGN.md §7). Exit codes: 0 ok/identical, 1 different, 2 error."""

import argparse
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import __version__, builds, diff, fixtures, fmt_cfg, insnfmt, jobs, rwcheck, rwspec

ARCH_ALIASES = {"x86_64": "x86_64", "amd64": "x86_64", "i386": "i386", "x86": "i386", "aarch64": "aarch64",
                "arm64": "aarch64", "ppc64le": "ppc64le", "ppc64": "ppc64le", "riscv64": "riscv64"}
# Dyninst has one decoder per AMDGPU family; gfx942 is decoded by the gfx940 one.
AMDGPU_ARCHES = {"gfx908": "amdgpu_gfx908", "gfx90a": "amdgpu_gfx90a", "gfx940": "amdgpu_gfx940",
                 "gfx942": "amdgpu_gfx940", "gfx950": "amdgpu_gfx950"}
ARCH_ALIASES.update(AMDGPU_ARCHES)
ARCH_ALIASES.update({"amdgpu_" + k: v for k, v in AMDGPU_ARCHES.items()})


def add_common(p, multi=False):
    g = p.add_argument_group("build and run")
    if multi:
        g.add_argument("--dyninst", action="append", metavar="SEL",
                       help="Dyninst build: workspace, ws:variant, path or alias (repeatable)")
    else:
        g.add_argument("--dyninst", metavar="SEL", help="Dyninst build: workspace, ws:variant, path or alias")
    g.add_argument("--threads", type=int, default=1, help="OpenMP threads for parsing (default 1)")
    g.add_argument("--omp-wait", choices=("passive", "active"), default="passive")
    g.add_argument("--aslr", choices=("inherit", "on", "off"), default="inherit")
    g.add_argument("--timeout", type=float, default=None)
    g.add_argument("--stall", type=float, default=300, help="report no-progress windows longer than this (s)")
    g.add_argument("--outdir", type=Path, default=Path("pydyn-out"))
    g.add_argument("--rebuild", action="store_true", help="rebuild the native cache entry")
    g.add_argument("--require-fresh", action="store_true", help="error if the install may be stale")
    g.add_argument("--verbose", "-v", action="store_true", help="echo worker stderr")
    g.add_argument("--no-gdb", action="store_true", help="no gdb backtrace on stall/crash")


def opts_from(a) -> jobs.JobOpts:
    if str(a.outdir).startswith(("/tmp", "/dev/shm")):
        raise SystemExit("pydyn: --outdir under /tmp or /dev/shm is not allowed; use a workspace dir")
    return jobs.JobOpts(threads=a.threads, omp_wait=a.omp_wait, aslr=a.aslr, timeout=a.timeout, stall=a.stall,
                        outdir=a.outdir, key=getattr(a, "key", "addr"), count_insns=getattr(a, "insns", False),
                        rebuild=a.rebuild, require_fresh=a.require_fresh, echo=a.verbose, gdb=not a.no_gdb)


def sels(a):
    v = a.dyninst
    if v is None:
        return [None]
    return v if isinstance(v, list) else [v]


# ---------------------------------------------------------------- builds / cache / doctor

def cmd_builds(a):
    if a.action == "ls":
        for i in builds.list_installs():
            print("%-40s %s" % (i.label, i.prefix))
        return 0
    inst = builds.resolve(a.sel)
    print("selector: %s\nlabel:    %s\ninstall:  %s\nworkspace:%s" % (inst.selector, inst.label, inst.prefix,
                                                                     inst.ws or "-"))
    if a.identity:
        ident = builds.identity(inst, check_changing=False)
        print(json.dumps(ident.to_json(), indent=1, sort_keys=True))
    return 0


def _fmt_size(n):
    for u in ("B", "K", "M", "G"):
        if n < 1024 or u == "G":
            return "%.1f%s" % (n, u) if u != "B" else "%d%s" % (n, u)
        n /= 1024.0


def cmd_cache(a):
    if a.action == "ls":
        rows = builds.cache_entries()
        total = 0
        print("%-44s %-11s %-9s %-19s %s" % ("entry", "status", "size", "last used", "in use"))
        for r in rows:
            total += r["size"]
            print("%-44s %-11s %-9s %-19s %s" % (r["entry"], r["status"], _fmt_size(r["size"]),
                                                 time.strftime("%Y-%m-%d %H:%M", time.localtime(r["last_used"])),
                                                 ",".join(map(str, r["inuse"])) or "-"))
        print("total %s in %s" % (_fmt_size(total), builds.cache_root()))
        return 0
    if a.action == "gc":
        acts = builds.gc(dry_run=not a.yes, keep=a.keep, older_than_days=a.older_than, max_size=a.max_size)
        for x in acts:
            print(x)
        if not acts:
            print("nothing to do")
        elif not a.yes:
            print("(dry run; pass --yes to delete)")
        return 0
    if a.action == "rm":
        print("removed", builds.cache_rm(a.key))
        return 0
    return 2


def cmd_doctor(a):
    opts = opts_from(a)
    for sel in sels(a):
        inst = builds.resolve(sel)
        entry = builds.ensure_entry(inst, rebuild=a.rebuild)
        res = jobs.info(entry, opts)
        bi = res["build_info"]
        print("build %s (%s)" % (entry.label, inst.prefix))
        print("  cache entry: %s" % entry.path)
        print("  identity:    %s  compiler: %s (%s)" % (entry.ident["id"][:12], entry.ident["compiler_version"],
                                                       entry.ident["compiler_source"]))
        lab = entry.ident.get("labels", {})
        print("  dyninst:     %s src=%s dirty=%s install-stale=%s" % (bi["dyninst_version"], lab.get("dyninst_src"),
                                                                     lab.get("src_dirty"), lab.get("install_stale")))
        print("  features:    %s" % json.dumps(entry.features, sort_keys=True))
        so = next(entry.python_dir.glob("_pydyn*.so"))
        ldd = subprocess.run(["ldd", str(so)], stdout=subprocess.PIPE, universal_newlines=True).stdout
        for line in ldd.splitlines():
            if re.search(r"lib(parseAPI|symtabAPI|instructionAPI|common|gomp|stdc\+\+|tbb)\.", line):
                print("  ldd: " + line.strip())
        print("  worker maps check: ok (lib64 %s)" % bi["install_lib64"])
    return 0


# ---------------------------------------------------------------- cfg

def cmd_cfg_dump(a):
    opts = opts_from(a)
    entry = jobs.entry_for(a.dyninst, opts)
    out = jobs.cfg_dump(entry, Path(a.binary), opts, out=a.output, json_out=a.json)
    print(out)
    return 0


def cmd_cfg_diff(a):
    opts = opts_from(a)
    sl = sels(a)
    inputs = [Path(x) for x in a.inputs]
    if len(inputs) == 1:
        if len(sl) != 2:
            raise SystemExit("pydyn cfg diff BIN needs two --dyninst builds (or give two inputs)")
        pa, pb = [jobs.cfg_dump(jobs.entry_for(s, opts), inputs[0], opts) for s in sl]
        la, lb = sl
    elif len(inputs) == 2:
        if len(sl) > 2:
            raise SystemExit("at most two --dyninst builds for two inputs")
        sa, sb = (sl[0], sl[-1])
        pa = inputs[0] if jobs.is_cfg_text(inputs[0]) else jobs.cfg_dump(jobs.entry_for(sa, opts), inputs[0], opts)
        pb = inputs[1] if jobs.is_cfg_text(inputs[1]) else jobs.cfg_dump(jobs.entry_for(sb, opts), inputs[1], opts)
        la, lb = "A", "B"
    else:
        raise SystemExit("pydyn cfg diff takes one binary (with two builds) or two inputs")
    d = diff.diff_files(pa, pb, flags=a.flags, label_a="A", label_b="B")
    text = json.dumps(d.to_json(), indent=1) if a.json else d.text(stat_only=a.stat)
    if a.output:
        Path(a.output).write_text(text)
        print(a.output)
    else:
        sys.stdout.write(text)
    return 0 if d.identical else 1


def cmd_cfg_repeat(a):
    opts = opts_from(a)
    binary = Path(a.binary)
    thread_list = [int(x) for x in a.thread_list.split(",")] if a.thread_list else [opts.threads]
    reps = {}
    status = 0
    for sel in sels(a):
        entry = jobs.entry_for(sel, opts)
        for th in thread_list:
            opts.threads = th
            res = jobs.cfg_repeat(entry, binary, a.n, opts)
            name = "%s threads=%d aslr=%s" % (entry.label, th, jobs.aslr_state(opts.aslr))
            cl = res["clusters"]
            print("%s: %d variant(s): %s" % (name, len(cl), " | ".join("%d/%d h=%s" % (c, a.n, h[:10]) for h, c in cl)))
            if len(cl) > 1:
                status = 1
                base = res["rep"][cl[0][0]]
                for h, _c in cl[1:]:
                    d = diff.diff_files(base, res["rep"][h])
                    lines = sum(v for s in d.summary.values() for v in s.values())
                    print("    h=%s vs h=%s: %d record changes (%s)" % (h[:10], cl[0][0][:10], lines,
                                                                      res["rep"][h]))
            reps[name] = res["rep"][cl[0][0]]
    if len(reps) > 1:
        names = list(reps)
        for other in names[1:]:
            d = diff.diff_files(reps[names[0]], reps[other])
            print("cross: [%s] vs [%s]: %s" % (names[0], other, "identical" if d.identical else
                                               d.text(stat_only=True).splitlines()[-1]))
            if not d.identical:
                status = 1
    return status


# ---------------------------------------------------------------- insn

_ATT_ALIASES = {"movzx": ("movzb", "movzw"), "movsx": ("movsb", "movsw"), "movsxd": ("movslq",),
                "cdqe": ("cltq",), "cqo": ("cqto",), "cdq": ("cltd",), "cwde": ("cwtl",)}


_OD_PREFIXES = {"notrack", "bnd", "lock", "rep", "repz", "repnz", "repe", "repne", "data16", "addr32",
                "cs", "ds", "es", "ss", "fs", "gs", "rex", "rex.w"}
_JCC = [("jnb", "jae", "jnc"), ("jb", "jc", "jnae"), ("jz", "je"), ("jnz", "jne"), ("jnbe", "ja"),
        ("jbe", "jna"), ("jnl", "jge"), ("jl", "jnge"), ("jnle", "jg"), ("jle", "jng"), ("jp", "jpe"),
        ("jnp", "jpo"), ("setnb", "setae"), ("setb", "setc"), ("setz", "sete"), ("setnz", "setne"),
        ("cmovnb", "cmovae"), ("cmovb", "cmovc"), ("cmovz", "cmove"), ("cmovnz", "cmovne"),
        ("cmovnbe", "cmova"), ("cmovbe", "cmovna")]
_SYN = {}
for _g in _JCC:
    for _x in _g:
        _SYN[_x] = set(_g)


def _norm_mnem(m: str) -> str:
    """Decoder mnemonic -> bare opcode name: drop prefixes (REP, LOCK) and 'near'/'far'."""
    toks = [t for t in m.lower().split() if t not in ("near", "far", "short")]
    return toks[-1] if toks else ""


def _same_mnem(dy: str, od: str) -> bool:
    dy, od = dy.lower(), od.lower().split(",")[0]
    if od in _SYN.get(dy, ()) or (dy == "nop" and od == "xchg"):
        return True
    if dy == od or od.startswith(dy) and len(od) - len(dy) == 1 and od[-1] in "bwlq":
        return True  # AT&T size suffix
    return any(od.startswith(x) for x in _ATT_ALIASES.get(dy, ()))


def _objdump_check(binary, recs, objdump):
    """Compare lengths/mnemonics with binutils objdump for the same addresses."""
    if not recs:
        return ""
    lo = int(recs[0]["a"], 16)
    hi = int(recs[-1]["a"], 16) + 32  # room for objdump to finish the last instruction
    r = subprocess.run([objdump, "-d", "--no-show-raw-insn", "--start-address=%#x" % lo, "--stop-address=%#x" % hi,
                        str(binary)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True)
    od = {}
    for line in r.stdout.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+(.*)$", line)
        if m:
            toks = [t for t in m.group(2).split() if t not in _OD_PREFIXES]
            od[int(m.group(1), 16)] = toks[0] if toks else m.group(2).strip()
    addrs = sorted(od)
    out = []
    for rec in recs:
        a = int(rec["a"], 16)
        if a not in od:
            out.append("objdump: %#x not an instruction start in objdump (dyninst len=%d)" % (a, rec.get("len", 0)))
            continue
        i = addrs.index(a)
        olen = (addrs[i + 1] - a) if i + 1 < len(addrs) else None
        mn = _norm_mnem(rec.get("mnem", "")) if rec.get("valid") else "<invalid>"
        if not rec.get("valid"):
            out.append("objdump: %#x dyninst <invalid> | objdump %s len=%s" % (a, od[a], olen))
        elif (olen is not None and olen != rec.get("len")) or not _same_mnem(mn, od[a]):
            out.append("objdump: %#x dyninst %s len=%s | objdump %s len=%s" % (a, mn, rec.get("len"), od[a], olen))
    return "\n".join(out) + ("\n" if out else "objdump: all %d agree\n" % len(recs))


def cmd_insn(a):
    opts = opts_from(a)
    per_build = {}
    arch = ""
    for sel in sels(a):
        entry = jobs.entry_for(sel, opts)
        tag = "insn.%s.%d" % (entry.label.replace(":", "_"), os.getpid())
        if a.arch:
            arch = ARCH_ALIASES.get(a.arch)
            if arch is None:
                raise SystemExit("unknown --arch %s; known: %s" % (a.arch, ", ".join(sorted(ARCH_ALIASES))))
            if arch == "riscv64" and not entry.features.get("capstone"):
                raise jobs.JobFailed("build %s cannot decode riscv64: its install was configured without "
                                     "DYNINST_ENABLE_CAPSTONE (Dyninst would assert)" % entry.label)
            hexs = re.sub(r"[^0-9a-fA-F]", "", "".join(a.target))
            recs = jobs.insn(entry, opts, tag, kind="insn_bytes", arch=arch, hex=hexs, base=int(a.base, 0),
                             ctx=a.check_context)
        else:
            if len(a.target) != 1:
                raise SystemExit("pydyn insn BIN needs exactly one binary")
            binary = str(Path(a.target[0]).resolve())
            if fixtures.is_fixture(binary) and a.vs_objdump:
                raise SystemExit("--vs-objdump needs an ELF binary, not a byte fixture")
            if a.addr:
                recs = jobs.insn(entry, opts, tag, kind="insn_at", binary=binary, addr=int(a.addr, 0),
                                 count=a.count, ctx=a.check_context)
            elif a.function:
                recs = jobs.insn(entry, opts, tag, kind="insn_func", binary=binary, func=a.function,
                                 ctx=a.check_context)
            else:
                raise SystemExit("pydyn insn BIN needs --addr or --func")
            arch = fixtures.load(binary)["arch"] if fixtures.is_fixture(binary) else _bin_arch(binary)
        per_build[entry.label if len(sels(a)) > 1 else "A"] = recs
    if len(per_build) > 1:
        sys.stdout.write(insnfmt.compare_table(per_build, diff_only=a.diff_only))
        sigs = insnfmt.compare_table(per_build, diff_only=True)
        return 1 if "!" in "".join(l[:1] for l in sigs.splitlines()[1:]) else 0
    recs = next(iter(per_build.values()))
    if a.json:
        for r in recs:
            print(json.dumps(r, sort_keys=True))
    else:
        sys.stdout.write(insnfmt.render(recs, arch=arch, verbose=not a.brief))
    if a.vs_objdump and not a.arch:
        sys.stdout.write(_objdump_check(a.target[0], recs, a.objdump))
    leaks = sum(1 for r in recs if r.get("ctx") == "leak")
    if a.check_context:
        print("decoder-context: %d leak(s) in %d instructions" % (leaks, len(recs)))
    return 1 if leaks else 0


def _bin_arch(binary):
    try:
        with open(binary, "rb") as f:
            hdr = f.read(20)
        mach = int.from_bytes(hdr[18:20], "little")
        return {62: "x86_64", 3: "i386", 183: "aarch64", 21: "ppc64le", 243: "riscv64"}.get(mach, "")
    except OSError:
        return ""


# ---------------------------------------------------------------- cfg explain

def _rec_cell(r):
    if r is None:
        return "-"
    if r.get("error"):
        return "<%s>" % r["error"]
    if not r.get("valid"):
        return "<invalid %s>" % r.get("bytes", "")
    t = "%s [%s]" % (r.get("text", "").strip(), r.get("cat", ""))
    if r.get("ctx") == "leak":
        t += " LEAK(fresh: %s)" % r.get("fresh_text", "").strip()
    return t


def render_explain(items, decoded, labels):
    out = ["# pydyn-explain/1 A=%s B=%s" % tuple(labels)]
    if not items:
        out.append("no CFG differences")
    for it in items:
        out.append("~F %s %s (%d changes) frontier %#x" % (it["owner"], it["name"], it["nchanges"],
                                                          it["frontier"]))
        for c in it["frontier_changes"]:
            out.append("  first: %s" % c)
        marks = set(it["addrs"])
        n_diff = 0
        for lo, hi in it["ranges"]:
            out.append("  block [%#x,%#x)" % (lo, hi))
            tag = "%#x-%#x" % (lo, hi)
            ra = {int(r["a"], 16): r for r in decoded[0] if r.get("in") == tag and "a" in r}
            rb = {int(r["a"], 16): r for r in decoded[1] if r.get("in") == tag and "a" in r}
            errs = [r["error"] for d in decoded for r in d if r.get("in") == tag and r.get("error")]
            for e in sorted(set(errs)):
                out.append("    ! %s" % e)
            for addr in sorted(set(ra) | set(rb)):
                xa, xb = ra.get(addr), rb.get(addr)
                ca, cb = _rec_cell(xa), _rec_cell(xb)
                same = ca == cb
                n_diff += not same
                out.append("  %s %#8x  %-20s %-44s %s" % (">" if addr in marks else " ", addr,
                                                           (xa or xb or {}).get("bytes", ""), ca,
                                                           "=" if same else "| B: " + cb))
        if it["ranges"]:
            out.append("  verdict: " + ("both builds decode these blocks the same; the difference is in "
                                        "parsing/classification, not decoding" if not n_diff else
                                        "the decoders differ on %d instruction(s) here (start with those)"
                                        % n_diff))
    return "\n".join(out) + "\n"


def cmd_cfg_explain(a):
    opts = opts_from(a)
    opts.key = "addr"
    sl = sels(a)
    if len(sl) != 2:
        raise SystemExit("pydyn cfg explain BIN needs two --dyninst builds")
    binary = Path(a.binary)
    entries = [jobs.entry_for(s, opts) for s in sl]
    dumps = [jobs.cfg_dump(e, binary, opts) for e in entries]
    (ma, ba), (mb, bb) = fmt_cfg.read_text(dumps[0]), fmt_cfg.read_text(dumps[1])
    d = diff.CfgDiff(ma, mb, ba, bb, flags=a.flags)
    items = jobs.explain(d, ba, bb, max_funcs=a.max_funcs)
    ranges = sorted({(lo, hi) for it in items for lo, hi in it["ranges"]})
    rl = [[lo, hi, "%#x-%#x" % (lo, hi)] for lo, hi in ranges]
    decoded = [[], []]
    if rl:
        for i, e in enumerate(entries):
            decoded[i] = jobs.insn_ranges(e, binary, rl, opts, tag="%s.%s.explain" % (
                binary.name, e.label.replace(":", "_")), ctx=not a.no_ctx)
    sys.stdout.write(d.text(stat_only=True))
    sys.stdout.write(render_explain(items, decoded, [e.label for e in entries]))
    return 0 if d.identical else 1


# ---------------------------------------------------------------- syms

SYMS_COLS = {
    "PLT": ("a", "name", "ver", "bound", "rtype", "got"),
    "VER": ("name", "a", "ver", "verfile", "dyn", "hidden", "type", "link"),
    "SF": ("a", "size", "names", "ssize", "sec", "lo", "hi", "span", "bytes", "blocks", "tail", "tail_pad", "parsed"),
    "ENTRY": ("a", "func", "interp", "stripped", "load"),
    "SYMMAIN": ("name", "a", "src"),
    "BPMAIN": ("name", "a", "src", "mangled", "err"),
    "GVAR": ("a", "size", "names", "type", "sec", "tsize", "bsize"),
    "BPERR": ("err",),
    "PARAM": ("fname", "name", "type", "loc"),
    "LVAR": ("fname", "name", "type", "loc"),
}


def syms_line(r):
    cols = SYMS_COLS.get(r.get("r"), sorted(k for k in r if k != "r"))
    parts = [r.get("r", "?")]
    for c in cols:
        if c not in r:
            continue
        v = r[c]
        if isinstance(v, list):
            v = ",".join(str(x) for x in v) or "-"
        elif isinstance(v, bool):
            v = "yes" if v else "no"
        parts.append("%s=%s" % (c, v) if c not in ("a", "name") else str(v))
    if r.get("mismatch"):
        parts.append("<-- SIZE MISMATCH")
    return " ".join(parts)


def cmd_syms(a):
    opts = opts_from(a)
    binary = Path(a.binary)
    deps = []
    if a.view == "plt":
        deps = a.dep or ([] if a.no_deps else jobs.needed_libs(binary.resolve()))
    sizes = a.sizes or a.mismatch
    if sizes and a.view not in ("vars", "funcs"):
        print("pydyn syms: --sizes and --mismatch apply to the vars and funcs views", file=sys.stderr)
        return 2
    recs, per = {}, {}
    for sel in sels(a):
        e = jobs.entry_for(sel, opts)
        rs = jobs.syms(e, binary, a.view, opts, deps=deps, sizes=sizes)
        if a.mismatch:
            rs = [r for r in rs if r.get("mismatch") or r["r"] == "BPERR"]
        recs[e.label] = rs
        per[e.label] = [syms_line(r) for r in rs]
    if a.view == "plt" and deps:
        print("# deps (search order): %s" % " ".join(deps))
    labels = list(per)
    if len(labels) == 1:
        if a.json:
            for r in recs[labels[0]]:
                print(json.dumps(r, sort_keys=True))
        else:
            for l in per[labels[0]]:
                print(l)
        return 0
    A, B = per[labels[0]], per[labels[1]]
    sa, sb = set(A), set(B)
    print("# A=%s B=%s view=%s: %d vs %d records" % (labels[0], labels[1], a.view, len(A), len(B)))
    for l in A:
        if l not in sb:
            print("-" + l)
    for l in B:
        if l not in sa:
            print("+" + l)
    return 0 if sa == sb else 1


# ---------------------------------------------------------------- live / slice / jt (Phase 3)

def _addr_list(v):
    return [int(x, 0) for x in v]


def render_live(recs):
    out = []
    for r in recs:
        if r["r"] == "LIVE":
            mis = r["only_dyninst"] or r["only_ref"]
            out.append("%s %-28s f=%s %s block=%s %s rules=%s" % (r["a"], r["insn"].strip(), r["f"], r["fname"],
                                                               r["b"], r["when"], r["rules"]))
            out.append("  dyninst: %s" % (" ".join(r["dyninst"]) or "-"))
            out.append("  ref:     %s" % (" ".join(r["ref"]) or "-"))
            if mis:
                out.append("  MISMATCH  only-dyninst: %s  only-ref: %s" % (" ".join(r["only_dyninst"]) or "-",
                                                                      " ".join(r["only_ref"]) or "-"))
            else:
                out.append("  agree")
        elif r["r"] == "WHY":
            state = "LIVE" if r["ref"] else "dead"
            flag = "" if r["ref"] == r["dyninst"] else "   <-- MISMATCH (Dyninst=%s)" % ("live" if r["dyninst"] else "dead")
            out.append("  %-6s %s  %s%s" % (r["reg"], state, r["reason"], flag))
            if r.get("path") and len(r["path"]) > 1:
                out.append("         path: %s" % " -> ".join(r["path"]))
    return "\n".join(out) + "\n"


def cmd_live(a):
    opts = opts_from(a)
    status = 0
    if a.abi:
        per = {}
        for sel in sels(a):
            e = jobs.entry_for(sel, opts)
            per[e.label] = jobs.abi(e, ARCH_ALIASES.get(a.abi, a.abi), opts)
        if a.vs:
            other = [json.loads(l) for l in Path(a.vs).read_text().splitlines() if l.strip()]
            per["vs:" + a.vs] = other
        labels = list(per)
        sets = {lab: {r["set"]: set(r["regs"]) for r in per[lab] if r["r"] == "ABI"} for lab in labels}
        if a.json and len(labels) == 1:
            for r in per[labels[0]]:
                print(json.dumps(r, sort_keys=True))
            return 0
        base = labels[0]
        for name in sorted(sets[base]):
            print("%-16s %s" % (name, " ".join(sorted(sets[base][name]))))
            for lab in labels[1:]:
                other = sets[lab].get(name, set())
                if other != sets[base][name]:
                    status = 1
                    print("  %s: +%s -%s" % (lab, " ".join(sorted(other - sets[base][name])) or "-",
                                             " ".join(sorted(sets[base][name] - other)) or "-"))
        return status
    if not a.binary:
        raise SystemExit("pydyn live needs a binary (or --abi ARCH)")
    binary = Path(a.binary)
    for sel in sels(a):
        e = jobs.entry_for(sel, opts)
        if len(sels(a)) > 1:
            print("== %s" % e.label)
        if a.check:
            recs = jobs.live_check(e, binary, opts, func=a.function or "", rules=a.rules, max_mismatch=a.max,
                                   shared=a.shared_analyzer)
            summ = recs[-1]
            print("live check %s: %d functions, %d points, %d mismatches in %d functions (rules=%s, analyzer=%s%s)"
                  % (binary.name, summ["funcs"], summ["points"], summ["mismatches"], summ["mismatch_funcs"],
                     summ["rules"], summ["analyzer"],
                     ", %d blocks skipped" % summ["skipped_blocks"] if summ["skipped_blocks"] else ""))
            for r in recs[:-1]:
                print("  %s %-7s %-24s %s  only-dyninst: %s  only-ref: %s" % (
                    r["a"], r["when"], r["fname"][:24], r["insn"].strip(), " ".join(r["only_dyninst"]) or "-",
                    " ".join(r["only_ref"]) or "-"))
            status |= 1 if summ["mismatches"] else 0
        elif a.audit_ipa_ra:
            recs = jobs.ipa_ra(e, binary, opts, func=a.function or "")
            for r in recs[:-1]:
                print("%s call %s -> %s: caller reads %s after the call before writing (first at %s)" % (
                    r["fname"], r["call"], r["callee"], " ".join(r["regs"]), " ".join(r["first_read"])))
            print("audited %d call sites, %d rely on caller-saved registers surviving the call"
                  % (recs[-1]["calls"], recs[-1]["flagged"]))
            status |= 1 if recs[-1]["flagged"] else 0
        else:
            if not a.addr:
                raise SystemExit("pydyn live BIN needs --addr A (or --check / --audit-ipa-ra)")
            recs = jobs.live(e, binary, _addr_list(a.addr), opts, after=a.after, rules=a.rules, why=a.why,
                             regs=a.reg)
            if a.json:
                for r in recs:
                    print(json.dumps(r, sort_keys=True))
            else:
                sys.stdout.write(render_live(recs))
            status |= 1 if any(r["r"] == "LIVE" and (r["only_ref"] or r["only_dyninst"]) for r in recs) else 0
    return status


def render_slice(recs, decisions=False):
    out = []
    from collections import Counter
    for r in recs:
        if r["r"] == "SSTART":
            out.append("slice %s from %s %s in %s; assignments: %s" % (r["dir"], r["a"], r["insn"].strip(),
                                                                      r["fname"], ", ".join(r["assignments"])))
        if r["r"] == "SERR":
            out.append("slice: %s" % r["error"])
    roots = []
    for r in recs:
        if r.get("root") and r["root"] not in roots:
            roots.append(r["root"])
    for root in roots:
        rs = [r for r in recs if r.get("root") == root]
        nodes = [r for r in rs if r["r"] == "SN"]
        out.append("root %s: %d nodes, %d edges" % (root, len(nodes), sum(1 for r in rs if r["r"] == "SE")))
        for n in nodes:
            out.append("  %s  %-40s <- %s" % (n["a"], n["assign"], " ".join(n["inputs"]) or "-"))
        stops = [r for r in rs if r["r"] == "SSTOP"]
        out.append("  stops:")
        for st in stops:
            out.append("    %s %-34s %s" % (st["a"], st["assign"], st["reason"]))
        dec = [r for r in rs if r["r"] == "SD"]
        cnt = Counter((d["cb"], d["decision"]) for d in dec)
        out.append("  predicate calls: " + ", ".join("%s=%s x%d" % (cb, de, n) for (cb, de), n in sorted(cnt.items())))
        if decisions:
            for d in dec:
                out.append("    %s %s %s -> %s" % (d["cb"], d["a"], d["what"], d["decision"]))
    return "\n".join(out) + "\n"


def cmd_slice(a):
    opts = opts_from(a)
    binary = Path(a.binary)
    for sel in sels(a):
        e = jobs.entry_for(sel, opts)
        if len(sels(a)) > 1:
            print("== %s" % e.label)
        recs = jobs.slice_(e, binary, int(a.addr, 0), opts, forward=a.forward, reg=a.reg or "", all=a.all,
                           follow_calls=a.follow_calls, max_nodes=a.max_nodes)
        if a.json:
            for r in recs:
                print(json.dumps(r, sort_keys=True))
        else:
            sys.stdout.write(render_slice(recs, decisions=a.decisions))
    return 0


def _jt_summary(label, recs):
    jts = [r for r in recs if r["r"] == "JT"]
    un = [r for r in recs if r["r"] == "JTUNRES"]
    print("%s: %d jump tables, %d entries; without a table: %d jmp *reg, %d jmp *mem (PLT/GOT)"
          % (label, len(jts), sum(r["n"] for r in jts), sum(not r["mem"] for r in un), sum(r["mem"] for r in un)))


def _jt_by_jump(recs):
    """jump address -> (base, end, sorted targets), or "unresolved"."""
    out = {}
    tg = {}
    for r in recs:
        if r["r"] == "JTE":
            tg.setdefault(r["key"], set()).add(r["trg"])
    for r in recs:
        if r["r"] == "JT":
            out[r["jump"]] = (r["base"], r["end"], tuple(sorted(tg.get(r["key"], ()), key=lambda x: int(x, 16))))
        elif r["r"] == "JTUNRES":
            out.setdefault(r["jump"], "unresolved")
    return out


def _show(v):
    if v is None:
        return "no indirect jump"
    if v == "unresolved":
        return "unresolved"
    return "table [%s, %s) %d targets" % (v[0], v[1], len(v[2]))


def cmd_jt_all(a, opts, binary):
    from . import jttruth
    truth = None
    if a.truth:
        try:
            truth = jttruth.truth_tables(binary)
        except jttruth.TruthError as e:
            raise SystemExit("pydyn: %s" % e)
        print("truth: %d relative jump tables, %d slots (from %s's relocations)"
              % (len(truth), sum(len(t["slots"]) for t in truth.values()), binary.name))
    per = []
    for sel in sels(a):
        e = jobs.entry_for(sel, opts)
        recs = jobs.jt_all(e, binary, opts)
        per.append((e.label, recs))
        if a.json:
            for r in recs:
                print(json.dumps(dict(r, build=e.label), sort_keys=True))
        else:
            _jt_summary(e.label, recs)
        if truth is not None:
            vs = jttruth.grade(truth, jttruth.dyninst_tables(recs))
            if a.json:
                for v in vs:
                    print(json.dumps(dict(v, build=e.label), sort_keys=True))
                continue
            counts = {g: sum(v["grade"] == g for v in vs) for g in jttruth.GRADES}
            print("  " + ", ".join("%s %d" % (g, n) for g, n in counts.items()))
            bad = [v for v in vs if v["grade"] != "exact"]
            for v in bad[:a.max_list]:
                where = "jump %s in %s" % (v["jump"], v["fname"]) if "jump" in v else "loaded at %s" % ", ".join(v["refs"])
                detail = ""
                if v["grade"] in ("under-read", "over-read", "wrong-target"):
                    detail = ": %d slots, Dyninst read %d (%d missing, %d extra, %d wrong)" % (
                        v["truth_n"], v["dyn_n"], v["missing"], v["extra"], v["wrong"])
                elif v["grade"] == "missed":
                    detail = ": %d slots, no Dyninst table at this base" % v["truth_n"]
                else:
                    detail = ": %d slots read; not a relative table in the relocations" % v["dyn_n"]
                print("  %-12s table %s, %s%s" % (v["grade"], v["base"], where, detail))
            if len(bad) > a.max_list:
                print("  ... %d more (--max-list, or --json for all)" % (len(bad) - a.max_list))
    if len(per) == 2 and not a.json:
        (la, ra), (lb, rb) = per
        ja, jb = _jt_by_jump(ra), _jt_by_jump(rb)
        diff = sorted((j for j in set(ja) | set(jb) if ja.get(j) != jb.get(j)), key=lambda x: int(x, 16))
        print("-- %d indirect jumps differ between %s and %s" % (len(diff), la, lb))
        for j in diff[:a.max_list]:
            print("  %s  %s: %s | %s: %s" % (j, la, _show(ja.get(j)), lb, _show(jb.get(j))))
        if len(diff) > a.max_list:
            print("  ... %d more (--max-list)" % (len(diff) - a.max_list))
    return 0


def cmd_jt(a):
    opts = opts_from(a)
    binary = Path(a.binary)
    if a.truth:
        a.all = True
    if a.all == bool(a.jump):
        raise SystemExit("pydyn jt: give either --jump ADDR or --all")
    if a.all:
        return cmd_jt_all(a, opts, binary)
    addr = int(a.jump, 0)
    for sel in sels(a):
        e = jobs.entry_for(sel, opts)
        if len(sels(a)) > 1:
            print("== %s" % e.label)
        recs, log = jobs.jt(e, binary, addr, opts, log=not a.no_log, with_slice=not a.no_slice)
        if a.json:
            for r in recs:
                print(json.dumps(r, sort_keys=True))
            continue
        for r in recs:
            if r["r"] == "JT":
                print("jump table %s in %s (%s): block %s, jump at %s" % (r["key"], r["fname"], r["f"], r["b"],
                                                                         r["jump"]))
                print("  table [%s, %s) stride=%d read=%d zext=%s entries=%d" % (r["base"], r["end"], r["stride"],
                                                                                r["rsize"], r["zext"], r["n"]))
                print("  target expr: %s" % r["expr"])
                if "next_table" in r:
                    print("  next table starts at %s%s" % (r["next_table"],
                                                          "  <-- OVERLAPS (over-read?)" if r["overlaps_next"] else ""))
            elif r["r"] == "JTE":
                print("    slot %s -> %s" % (r["slot"], r["trg"]))
            elif r["r"] == "JTOUT":
                print("  edge %-14s %s%s" % (r["type"], r["trg"], " (interproc)" if r["interproc"] else ""))
            elif r["r"] == "JTNONE":
                print("no resolved jump table at %s (block %s in %s); out-edges:" % (r["a"], r["b"], r["fname"]))
        sl = [r for r in recs if r["r"] in ("SSTART", "SN", "SE", "SSTOP", "SD", "SERR")]
        if sl:
            print("-- generic backward slice from the jump (an approximation; NOT the parser's own analysis):")
            sys.stdout.write("   " + render_slice(sl).replace("\n", "\n   ").rstrip() + "\n")
        if not a.no_log:
            print("-- parser log (DYNINST_DEBUG_PARSING) filtered to %s: %d lines kept, %d dropped; %s"
                  % (a.jump, log["kept"], log["dropped"], log["log"]))
            for l in log["lines"][:a.log_lines]:
                print("   | " + l)
            if log["kept"] > a.log_lines:
                print("   | ... (%d more in the log file)" % (log["kept"] - a.log_lines))
    return 0


# ---------------------------------------------------------------- rewrite (Phase 4)

def _render_tramps(recs, max_insns):
    out = []
    by = {}
    for r in recs:
        if r["r"] == "TI":
            by.setdefault(r["fa"], []).append(r)
    for r in recs:
        if r["r"] != "TSB":
            continue
        moved = " (at %s in OUT)" % r["out_a"] if r.get("out_a") not in (None, r["fa"]) else ""
        sb = r["insn"].strip() if r.get("form", "jmp") == "jmp" else r["form"]
        if r.get("form") == "reg-ret":
            sb += " (red-zone skip)" if r.get("rz_skip") else " (no red-zone skip)"
        dest = r.get("trg", "?") + (" (+shift: %s)" % r["trg_shifted"] if r.get("trg_shifted") else "")
        if r.get("form") == "trap":
            out.append("function %s %s%s: springboard trap (int3), redirected by the RT trap handler"
                       % (r["fname"], r["fa"], moved))
        else:
            out.append("function %s %s%s: springboard %s -> %s%s" % (r["fname"], r["fa"], moved, sb, dest,
                                                                  "" if r.get("into_inst") else "  (NOT into .dyninstInst)"))
        ins = by.get(r["fa"], [])
        for i in ins[:max_insns]:
            note = ""
            if i.get("callee"):
                note = "   ; -> %s" % i["callee"]
            elif i.get("trg") and not i.get("trg_inst") and i.get("cat") == "branch":
                note = "   ; back to original code"
            if i.get("sp_wb"):
                note += "   ; %s-index: sp %+d" % (i["wb"], i["sp_wb"])
            if i.get("imm64"):
                note += "   ; imm64 %s%s" % (i["imm64"], " (inside OUT)" if i.get("imm64_mapped") else "")
            out.append("    %s  %-40s%s" % (i["a"], i["text"].strip(), note))
        if len(ins) > max_insns:
            out.append("    ... %d more instructions" % (len(ins) - max_insns))
    return "\n".join(out) + "\n"


def cmd_rewrite(a):
    opts = opts_from(a)
    binary = Path(a.binary)
    for f in [binary] + [Path(l) for l in (a.lib or [])] + ([Path(a.run_exe)] if a.run_exe else []):
        if not f.is_file():
            raise SystemExit("pydyn: error: no such file: %s" % f)
    points = rwspec.build(a.at or [], a.call or [])
    if not points:
        raise SystemExit("pydyn rewrite needs at least one --at POINT --call SNIPPET")
    checks = [c for c in (a.check or "").split(",") if c]
    for c in checks:
        if c not in rwcheck.CHECKS:
            raise SystemExit("unknown --check %s (%s)" % (c, ", ".join(rwcheck.CHECKS)))
    strings = [x for p in points for x in rwspec.strings_of(p["snip"])]
    nargs = {}
    def walk(n):
        if n.get("kind") == "call":
            nargs[n["sval"]] = len(n.get("args", []))
        for x in n.get("args", []):
            walk(x)
    for p in points:
        walk(p["snip"])
    status = 0
    summary = []
    sl = sels(a)
    for sel in sl:
        e = jobs.entry_for(sel, opts)
        out = Path(a.output)
        if len(sl) > 1:
            out = out.with_name("%s.%s" % (out.name, e.label.replace(":", "_")))
        print("== rewrite %s with %s -> %s" % (binary.name, e.label, out))
        recs = jobs.rewrite(e, binary, out, points, a.lib or [], opts, liveness=not a.no_liveness)
        pts = [r for r in recs if r["r"] == "RWPT"]
        for r in pts:
            print("  point %-3d %-6s %-24s %s  %s%s" % (r["id"], r["where"], r["func"][:24], r["a"], r["snip"],
                                                     "" if r["ok"] else "  INSERT FAILED"))
        done = recs[-1]
        print("  wrote %s (%d points, %.1f KiB)" % (out, done["points"], out.stat().st_size / 1024.0))
        row = {"build": e.label, "points": done["points"], "errors": 0, "run": "-"}
        trecs = None
        if a.tramps or checks:
            fmap = {int(r["fa"], 16): r["func"] for r in pts}
            funcs = sorted(fmap)
            trecs = jobs.tramps(e, out, funcs, opts, [fmap[f] for f in funcs])
            if a.tramps:
                sys.stdout.write(_render_tramps(trecs, a.tramp_lines))
        if checks:
            npoints = {s: sum(1 for r in pts if '"%s"' % s in r["snip"]) for s in set(strings)}
            found = rwcheck.run_checks(checks, trecs, strings=strings, out_path=str(out), in_path=str(binary),
                                       npoints=npoints, nargs=nargs)
            for f in found:
                print("  [%s] %-5s %s %s: %s" % (f["check"], f["severity"], f["fa"], f["a"], f["msg"]))
            errs = sum(1 for f in found if f["severity"] == "error")
            print("  checks %s: %d error(s)" % (",".join(checks), errs))
            row["errors"] = errs
            status |= 1 if errs else 0
        if a.run is not None or a.run_exe:
            exe = Path(a.run_exe) if a.run_exe else out
            libdirs = [str(out.resolve().parent)] + [str(Path(l).resolve().parent) for l in (a.lib or [])]
            if a.run_exe and len(sl) > 1:
                # The program finds the rewritten library by its original name: stage it per build.
                stage = out.resolve().parent / ("stage-" + e.label.replace(":", "_"))
                stage.mkdir(exist_ok=True)
                tgt = stage / binary.name
                if tgt.exists() or tgt.is_symlink():
                    tgt.unlink()
                tgt.symlink_to(out.resolve())
                libdirs.insert(0, str(stage))
            elif a.run_exe:
                stage = out.resolve().parent
                if out.name != binary.name:
                    tgt = stage / binary.name
                    if tgt.exists() or tgt.is_symlink():
                        tgt.unlink()
                    tgt.symlink_to(out.resolve())
            expect = (binary.name, str(out.resolve())) if a.run_exe else None
            ropts = copy.copy(opts)
            ropts.timeout = a.run_timeout
            ropts.stall = min(opts.stall or a.run_timeout, a.run_timeout / 4.0)
            res = jobs.run_rewritten(e, exe, (a.run or "").split(), libdirs, ropts,
                                     tag="%s.%s.run" % (out.name, e.label.replace(":", "_")), expect_lib=expect)
            how = ("hung: killed after %ds" % a.run_timeout if res["timed_out"] else
                   "signal %d" % res["signal"] if res["signal"] else "exit %s" % res["exit"])
            ok = res["exit"] == a.expect_exit and not res["timed_out"]
            print("  run %s: %s in %.1fs (%s)" % (exe.name, how, res["wall"], "as expected" if ok else
                                                 "EXPECTED exit %d" % a.expect_exit))
            for l in res["stdout_tail"][-5:]:
                print("    stdout| " + l)
            for l in res["stderr_tail"][-5:]:
                print("    stderr| " + l)
            for l in res.get("crash", []):
                print("    gdb| " + l)
            for b in res["backtraces"]:
                print("    backtrace: " + b)
                try:
                    frames = [l for l in Path(b).read_text(errors="replace").splitlines() if l.startswith("#")]
                except OSError:
                    frames = []
                for l in frames[:4]:
                    print("      " + l[:150])
            row["run"] = how
            status |= 0 if ok else 1
        summary.append(row)
    if len(summary) > 1:
        print("== summary")
        for r in summary:
            print("  %-28s points=%d check-errors=%d run=%s" % (r["build"], r["points"], r["errors"], r["run"]))
    return status


# ---------------------------------------------------------------- main

def build_parser():
    p = argparse.ArgumentParser(prog="pydyn", description="Dyninst debugging front end")
    p.add_argument("--version", action="version", version="pydyn " + __version__)
    sub = p.add_subparsers(dest="cmd")

    b = sub.add_parser("builds", help="list or resolve Dyninst installs")
    b.add_argument("action", choices=("ls", "which"))
    b.add_argument("sel", nargs="?")
    b.add_argument("--identity", action="store_true")
    b.set_defaults(func=cmd_builds)

    c = sub.add_parser("cache", help="native build cache")
    c.add_argument("action", choices=("ls", "gc", "rm"))
    c.add_argument("key", nargs="?")
    c.add_argument("--yes", action="store_true")
    c.add_argument("--keep", type=int, default=1)
    c.add_argument("--older-than", type=float, default=30)
    c.add_argument("--max-size", default="5G")
    c.set_defaults(func=cmd_cache)

    d = sub.add_parser("doctor", help="build/check the native parts for a Dyninst build")
    add_common(d, multi=True)
    d.set_defaults(func=cmd_doctor)

    cfg = sub.add_parser("cfg", help="CFG dump / diff / repeat")
    cs = cfg.add_subparsers(dest="cfgcmd")
    dd = cs.add_parser("dump")
    dd.add_argument("binary", help="a binary or a byte fixture (.yaml)")
    dd.add_argument("-o", "--output", type=Path)
    dd.add_argument("--key", choices=("addr", "sym"), default="addr")
    dd.add_argument("--insns", action="store_true", help="count instructions per block")
    dd.add_argument("--json", action="store_true")
    add_common(dd)
    dd.set_defaults(func=cmd_cfg_dump)
    df = cs.add_parser("diff")
    df.add_argument("inputs", nargs="+", help="two .cfg dumps/binaries, or one binary with two --dyninst")
    df.add_argument("--key", choices=("addr", "sym"), default="addr")
    df.add_argument("--flags", choices=("common", "native"), default="common")
    df.add_argument("--stat", action="store_true")
    df.add_argument("--json", action="store_true")
    df.add_argument("-o", "--output")
    add_common(df, multi=True)
    df.set_defaults(func=cmd_cfg_diff)
    rp = cs.add_parser("repeat")
    rp.add_argument("binary")
    rp.add_argument("-n", type=int, default=5)
    rp.add_argument("--thread-list", help="e.g. 1,48")
    rp.add_argument("--key", choices=("addr", "sym"), default="addr")
    add_common(rp, multi=True)
    rp.set_defaults(func=cmd_cfg_repeat)

    ex = cs.add_parser("explain", help="where two builds' CFGs part, with boundary disassembly")
    ex.add_argument("binary", help="a binary or a byte fixture (.yaml)")
    ex.add_argument("--flags", choices=("common", "native"), default="common")
    ex.add_argument("--max-funcs", type=int, default=10)
    ex.add_argument("--no-ctx", action="store_true", help="skip the decoder-context check")
    add_common(ex, multi=True)
    ex.set_defaults(func=cmd_cfg_explain)

    sy = sub.add_parser("syms", help="symbol views: PLT binding, versions, entry points, variables, "
                                     "functions; --sizes compares sizes")
    sy.add_argument("view", choices=("plt", "versions", "entry", "vars", "funcs"))
    sy.add_argument("binary")
    sy.add_argument("--dep", action="append", help="dependency to bind PLT slots against (repeatable; "
                                                   "default: DT_NEEDED resolved by ldd)")
    sy.add_argument("--no-deps", action="store_true")
    sy.add_argument("--json", action="store_true")
    sy.add_argument("--sizes", action="store_true",
                    help="vars: add section, Dyninst type size and BPatch_variableExpr size (opens the binary "
                         "with BPatch); funcs: add the parsed extent (parses the binary)")
    sy.add_argument("--mismatch", action="store_true",
                    help="only rows whose sizes disagree with the symbol's (implies --sizes)")
    add_common(sy, multi=True)
    sy.set_defaults(func=cmd_syms)

    lv = sub.add_parser("live", help="register liveness: Dyninst vs a reference solver with provenance")
    lv.add_argument("binary", nargs="?", help="a binary or a byte fixture (.yaml)")
    lv.add_argument("--addr", action="append", help="instruction address (repeatable)")
    lv.add_argument("--after", action="store_true", help="liveness after the instruction (default: before)")
    lv.add_argument("--reg", action="append", help="only this register (repeatable)")
    lv.add_argument("--why", action="store_true", help="provenance for each live register")
    lv.add_argument("--rules", default="master", choices=("master", "tailcall-2625", "liveset-2535"),
                    help="reference rule set (default: master 525ae8084d)")
    lv.add_argument("--check", action="store_true", help="compare Dyninst and the reference at every instruction")
    lv.add_argument("--func", dest="function", help="restrict --check/--audit-ipa-ra to one function")
    lv.add_argument("--shared-analyzer", action="store_true",
                    help="--check with one LivenessAnalyzer for all functions (as dyninstAPI's instPoint does)")
    lv.add_argument("--max", type=int, default=50, help="mismatches to list (default 50)")
    lv.add_argument("--audit-ipa-ra", action="store_true",
                    help="call sites where the caller reads a caller-saved register after the call before writing it")
    lv.add_argument("--abi", metavar="ARCH", help="dump the ABI register sets of ARCH")
    lv.add_argument("--vs", metavar="FILE", help="with --abi: compare against a saved --abi --json dump")
    lv.add_argument("--json", action="store_true")
    add_common(lv, multi=True)
    lv.set_defaults(func=cmd_live)

    sl = sub.add_parser("slice", help="Slicer with recorded predicate decisions and a stops table")
    sl.add_argument("binary", help="a binary or a byte fixture (.yaml)")
    sl.add_argument("--addr", required=True)
    sl.add_argument("--reg", help="the assignment whose output names this register")
    sl.add_argument("--all", action="store_true", help="every assignment of the instruction")
    sl.add_argument("--forward", action="store_true")
    sl.add_argument("--follow-calls", action="store_true")
    sl.add_argument("--max-nodes", type=int, default=2000)
    sl.add_argument("--decisions", action="store_true", help="list every predicate call")
    sl.add_argument("--json", action="store_true")
    add_common(sl, multi=True)
    sl.set_defaults(func=cmd_slice)

    jt = sub.add_parser("jt", help="jump table at an indirect jump: parse data, slice, filtered parser log; "
                                   "or every table (--all), graded against relocations (--truth)")
    jt.add_argument("binary", help="a binary or a byte fixture (.yaml)")
    jt.add_argument("--jump", help="address of the indirect jump (or its block)")
    jt.add_argument("--all", action="store_true",
                    help="every jump table and every indirect jump without one; with two --dyninst builds, "
                         "the jumps whose result differs")
    jt.add_argument("--truth", action="store_true",
                    help="implies --all: grade each table against the binary's relocations (x86_64 ELF "
                         "linked with -Wl,--emit-relocs; relative tables only)")
    jt.add_argument("--max-list", type=int, default=50, help="--all: list at most this many tables or jumps")
    jt.add_argument("--no-log", action="store_true", help="skip the DYNINST_DEBUG_PARSING capture")
    jt.add_argument("--no-slice", action="store_true")
    jt.add_argument("--log-lines", type=int, default=40)
    jt.add_argument("--json", action="store_true")
    add_common(jt, multi=True)
    jt.set_defaults(func=cmd_jt)

    rw = sub.add_parser("rewrite", help="static rewrite with BPatch snippets, then run/inspect/check it")
    rw.add_argument("binary")
    rw.add_argument("-o", "--output", required=True)
    rw.add_argument("--at", action="append", help="entry:F | exit:F | call:F | addr:0xA[@F]; F may be re:REGEX")
    rw.add_argument("--call", action="append", help="snippet for the matching --at, e.g. 'check(id, id+0x100)'")
    rw.add_argument("--lib", action="append", help="library to load into the rewrite (snippet callees)")
    rw.add_argument("--run", nargs="?", const="", help="run the output (with these args) under the watchdog")
    rw.add_argument("--run-exe", help="run this program instead (for a rewritten library)")
    rw.add_argument("--expect-exit", type=int, default=0)
    rw.add_argument("--run-timeout", type=float, default=120, help="watchdog limit for --run/--run-exe (s)")
    rw.add_argument("--no-liveness", action="store_true",
                    help="BPatch::setLivenessAnalysis(false): tramps save every register (#2534 needs it)")
    rw.add_argument("--tramps", action="store_true", help="list springboards and relocated code")
    rw.add_argument("--tramp-lines", type=int, default=60)
    rw.add_argument("--check", help="comma list: " + ",".join(rwcheck.CHECKS))
    add_common(rw, multi=True)
    rw.set_defaults(func=cmd_rewrite)

    i = sub.add_parser("insn", help="decode and explain instructions")
    i.add_argument("target", nargs="+", help="HEX bytes (with --arch), a binary or a byte fixture (.yaml)")
    i.add_argument("--arch", help="decode HEX bytes as: " + ", ".join(sorted(ARCH_ALIASES)))
    i.add_argument("--base", default="0")
    i.add_argument("--addr")
    i.add_argument("--count", type=int, default=1)
    i.add_argument("--func", dest="function")
    i.add_argument("--check-context", action="store_true")
    i.add_argument("--diff-only", action="store_true")
    i.add_argument("--json", action="store_true")
    i.add_argument("--brief", action="store_true")
    i.add_argument("--vs-objdump", action="store_true")
    i.add_argument("--objdump", default=os.environ.get("PYDYN_OBJDUMP", shutil.which("objdump") or "objdump"))
    add_common(i, multi=True)
    i.set_defaults(func=cmd_insn)
    return p


def main(argv=None):
    p = build_parser()
    a = p.parse_args(argv)
    if not getattr(a, "func", None):
        p.print_help()
        return 2
    try:
        return a.func(a)
    except (builds.SelectorError, builds.InstallChanging, builds.BuildFailed, jobs.JobFailed,
            fixtures.FixtureError, rwspec.SpecError) as e:
        print("pydyn: error: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

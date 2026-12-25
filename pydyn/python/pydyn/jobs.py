"""Job orchestration: resolve builds, run workers, write canonical outputs."""

import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
from collections import Counter, OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from . import builds, diff, fixtures, fmt_cfg, run, rwcheck


@dataclass
class JobOpts:
    threads: int = 1
    omp_wait: str = "passive"
    aslr: str = "inherit"
    timeout: Optional[float] = None
    stall: Optional[float] = 300
    outdir: Path = Path("pydyn-out")
    key: str = "addr"
    count_insns: bool = False
    rebuild: bool = False
    require_fresh: bool = False
    echo: bool = False
    keep_jsonl: bool = False
    gdb: bool = True


class JobFailed(Exception):
    def __init__(self, msg, rr=None):
        super().__init__(msg)
        self.rr = rr


def entry_for(sel: Optional[str], opts: JobOpts) -> builds.Entry:
    inst = builds.resolve(sel)
    e = builds.ensure_entry(inst, rebuild=opts.rebuild, require_fresh=opts.require_fresh)
    lab = e.ident.get("labels", {})
    if lab.get("install_stale") == "maybe":
        print("pydyn: warning: install %s may be stale vs its source (%s newer than lib64%s)"
              % (inst.label, lab.get("install_stale_newest", "?"),
                 ", dirty tree" if lab.get("src_dirty") == "yes" else ""), file=sys.stderr)
    return e


def file_sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(str(p), "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def aslr_state(mode: str) -> str:
    if mode == "off":
        return "off"
    try:
        sysv = Path("/proc/sys/kernel/randomize_va_space").read_text().strip()
    except OSError:
        sysv = "?"
    return "on" if sysv != "0" else "off(system)"


def _fail(what: str, rr: "run.RunResult"):
    why = "signal %d" % rr.signal if rr.signal else ("timeout" if rr.timed_out else "exit %s" % rr.returncode)
    tail = "\n".join("    " + l for l in rr.stderr_tail[-15:])
    raise JobFailed("%s failed (%s); last stderr lines:\n%s" % (what, why, tail), rr)


def build_meta(entry: builds.Entry, opts: JobOpts) -> dict:
    ident = entry.ident
    lab = ident.get("labels", {})
    feats = entry.features
    flist = [k for k in ("edge_flags", "edge_kind_v2", "liveness_set", "zydis", "capstone") if feats.get(k)]
    return OrderedDict([
        ("build", ident.get("label")), ("id", ident.get("id", "")[:12]),
        ("dyninst_version", lab.get("dyninst_version", "?")), ("dyninst_src", lab.get("dyninst_src", "unknown")),
        ("src_dirty", lab.get("src_dirty", "unknown")), ("install_stale", lab.get("install_stale", "unknown")),
        ("cxx", feats.get("cxx", "?")), ("features", ",".join(flist) or "-"),
        ("edge_flags", "parser" if feats.get("edge_flags") else "derived"),
        ("host", builds.host()), ("omp_wait", opts.omp_wait), ("aslr", aslr_state(opts.aslr)),
        ("entry", "%s/%s" % (builds.host(), entry.path.name)),
    ])


def target(binary: Path) -> dict:
    """Job fields naming the input: a binary path, or a loaded byte fixture."""
    if fixtures.is_fixture(binary):
        return {"fixture": fixtures.load(binary)}
    return {"binary": str(binary)}


def cfg_dump(entry: builds.Entry, binary: Path, opts: JobOpts, out: Optional[Path] = None, tag: str = "",
             json_out: bool = False) -> Path:
    binary = binary.resolve()
    tag = tag or "%s.%s" % (binary.name, entry.label.replace(":", "_"))
    opts.outdir.mkdir(parents=True, exist_ok=True)
    jsonl = opts.outdir / (tag + ".jsonl")
    meta = build_meta(entry, opts)
    meta["file"] = str(binary)
    meta["sha256"] = file_sha256(binary)[:16]
    job = {"kind": "cfg", "out": str(jsonl), "count_insns": opts.count_insns, "meta": meta}
    job.update(target(binary))
    rr, result = run.run_worker(entry, job, opts.outdir, tag, threads=opts.threads, omp_wait=opts.omp_wait,
                                aslr=opts.aslr, timeout=opts.timeout, stall=opts.stall, echo=opts.echo, gdb=opts.gdb)
    if not rr.ok:
        _fail("cfg dump of %s with %s" % (binary.name, entry.label), rr)
    m, recs = fmt_cfg.read_jsonl(rr.out)
    Path(rr.out).unlink()
    m.update(meta)
    m["threads"] = result.get("meta", {}).get("threads", opts.threads)
    m["omp_max_threads"] = result.get("meta", {}).get("omp_max_threads", "?")
    tm = {k: "%.1fs" % v for k, v in result.get("timings", {}).items()}
    tm["wall"] = "%.1fs" % rr.wall
    tm["peak_rss"] = "%.0fMiB" % (rr.peak_rss_kb / 1024.0)
    m["timing"] = tm
    if json_out:
        out = out or opts.outdir / (tag + ".cfg.jsonl")
        with open(str(out), "w") as f:
            f.write(json.dumps({"schema": "pydyn.cfg/1", "meta": m}) + "\n")
            for r in recs:
                f.write(json.dumps(r) + "\n")
    else:
        out = out or opts.outdir / (tag + ".cfg")
        fmt_cfg.write_text(out, m, recs, key=opts.key)
    if not opts.keep_jsonl and jsonl != out:
        jsonl.unlink()
    return out


def is_cfg_text(p: Path) -> bool:
    try:
        with open(str(p), "rb") as f:
            return f.read(13) == b"# pydyn-cfg/1"
    except OSError:
        return False


def cfg_repeat(entry: builds.Entry, binary: Path, n: int, opts: JobOpts) -> dict:
    hashes = []
    paths = {}
    for i in range(n):
        p = cfg_dump(entry, binary, opts, tag="%s.%s.t%d.aslr-%s.run%02d" % (
            binary.name, entry.label.replace(":", "_"), opts.threads, opts.aslr, i))
        _m, body = fmt_cfg.read_text(p)
        h = fmt_cfg.body_hash(body)
        hashes.append(h)
        paths.setdefault(h, p)
    c = Counter(hashes)
    return {"n": n, "clusters": c.most_common(), "rep": {h: str(p) for h, p in paths.items()}}


def insn(entry: builds.Entry, opts: JobOpts, tag: str, **job) -> List[dict]:
    out = opts.outdir / (tag + ".insn.jsonl")
    job = dict(job)
    job["out"] = str(out)
    if "binary" in job and fixtures.is_fixture(job["binary"]):
        job.update(target(Path(job.pop("binary"))))
    rr, _ = run.run_worker(entry, job, opts.outdir, tag, threads=opts.threads, omp_wait=opts.omp_wait,
                           aslr=opts.aslr, timeout=opts.timeout, stall=opts.stall, echo=opts.echo, gdb=opts.gdb)
    if not rr.ok:
        _fail("insn query with %s" % entry.label, rr)
    recs = [json.loads(l) for l in run.take_out(rr).splitlines() if l.strip()]
    return recs


def info(entry: builds.Entry, opts: JobOpts) -> dict:
    rr, result = run.run_worker(entry, {"kind": "info"}, opts.outdir, "doctor.%s" % entry.path.name,
                                timeout=120, stall=None, echo=opts.echo, gdb=opts.gdb)
    if not rr.ok:
        _fail("doctor worker for %s" % entry.label, rr)
    return result


# ---------------------------------------------------------------- syms

def needed_libs(binary: Path) -> List[str]:
    """DT_NEEDED of `binary`, resolved the way the dynamic loader would here (via ldd, which only
    reads; it does not run the binary's code for ELF files with an interpreter)."""
    import subprocess
    r = subprocess.run(["ldd", str(binary)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       universal_newlines=True, timeout=60)
    out = []
    for line in r.stdout.splitlines():
        parts = line.split("=>")
        if len(parts) == 2:
            p = parts[1].strip().split(" (")[0].strip()
            if p.startswith("/"):
                out.append(p)
    return out


def syms(entry: builds.Entry, binary: Path, what: str, opts: JobOpts, deps: Optional[List[str]] = None,
         tag: str = "", sizes: bool = False) -> List[dict]:
    if fixtures.is_fixture(binary):
        raise JobFailed("syms needs an ELF binary, not a byte fixture")
    binary = binary.resolve()
    tag = tag or "%s.%s.syms-%s%s" % (binary.name, entry.label.replace(":", "_"), what, "-sizes" if sizes else "")
    out = opts.outdir / (tag + ".jsonl")
    job = {"kind": "syms", "binary": str(binary), "what": what, "out": str(out), "deps": deps or [],
           "sizes": sizes}
    env_extra = {}
    if (what == "entry" or (what == "vars" and sizes)) and entry.features.get("bpatch"):
        rt = install_libdir(entry) / "libdyninstAPI_RT.so"
        if rt.exists():
            job["rt_lib"] = str(rt)
    rr, _ = run.run_worker(entry, job, opts.outdir, tag, threads=opts.threads, omp_wait=opts.omp_wait,
                           aslr=opts.aslr, timeout=opts.timeout, stall=opts.stall, echo=opts.echo, gdb=opts.gdb)
    if not rr.ok:
        _fail("syms %s of %s with %s" % (what, binary.name, entry.label), rr)
    return [json.loads(l) for l in run.take_out(rr).splitlines() if l.strip()]


# ---------------------------------------------------------------- explain

def _blocks(body: List[str]) -> List[tuple]:
    bl = []
    for line in body:
        if line.startswith("B "):
            typ, key, fields, owner = diff.parse_line(line)
            bl.append((int(key, 16), int(fields["end"], 16), owner))
    bl.sort()
    return bl


def _containing(blocks: List[tuple], a: int) -> List[tuple]:
    return [b for b in blocks if b[0] <= a < b[1]]


def _change_addr(typ: str, line: str) -> Optional[int]:
    """First address a diff line is about: the record key (B/F/J/X) or the edge source."""
    t = line.split()
    try:
        return int(t[1], 16)
    except (IndexError, ValueError):
        return None


def explain(d: "diff.CfgDiff", body_a: List[str], body_b: List[str], max_funcs: int = 10) -> List[dict]:
    """For each changed function: the frontier (lowest changed address) and the blocks, from both
    sides, that contain any changed address. Pure Python; decoding happens in insn_ranges jobs."""
    ba, bb = _blocks(body_a), _blocks(body_b)
    items = []
    for owner, ch in d.groups.items():
        # Function-level records (F) point at the entry; prefer the block/edge addresses.
        addrs = sorted({a for _s, typ, line in ch if typ != "F" for a in [_change_addr(typ, line)]
                        if a is not None}) or \
            sorted({a for _s, typ, line in ch for a in [_change_addr(typ, line)] if a is not None})
        if not addrs:
            continue
        ranges = set()
        for a in addrs:
            for blk in _containing(ba, a) + _containing(bb, a):
                ranges.add((blk[0], blk[1]))
        first = [c for c in ch if _change_addr(c[1], c[2]) == addrs[0]]
        items.append({"owner": owner, "name": d.fnames.get(owner, "?"), "frontier": addrs[0],
                      "frontier_changes": ["%s%s" % (c[0], c[2]) for c in first], "nchanges": len(ch),
                      "addrs": addrs, "ranges": sorted(ranges)})
    items.sort(key=lambda it: (-it["nchanges"], it["frontier"]))
    return items[:max_funcs]


def insn_ranges(entry: builds.Entry, binary: Path, ranges: List[list], opts: JobOpts, tag: str,
                ctx: bool = True) -> List[dict]:
    out = opts.outdir / (tag + ".insn.jsonl")
    job = {"kind": "insn_ranges", "ranges": ranges, "ctx": ctx, "out": str(out)}
    job.update(target(binary))
    rr, _ = run.run_worker(entry, job, opts.outdir, tag, threads=opts.threads, omp_wait=opts.omp_wait,
                           aslr=opts.aslr, timeout=opts.timeout, stall=opts.stall, echo=opts.echo, gdb=opts.gdb)
    if not rr.ok:
        _fail("boundary decode with %s" % entry.label, rr)
    return [json.loads(l) for l in run.take_out(rr).splitlines() if l.strip()]


# ---------------------------------------------------------------- dataflow (Phase 3)

def _records(entry: builds.Entry, opts: JobOpts, tag: str, job: dict, what: str, binary: Optional[Path] = None,
             extra_env=None, line_filter=None):
    out = opts.outdir / (tag + ".jsonl")
    job = dict(job)
    job["out"] = str(out)
    if binary is not None:
        job.update(target(binary))
    rr, _ = run.run_worker(entry, job, opts.outdir, tag, threads=opts.threads, omp_wait=opts.omp_wait,
                           aslr=opts.aslr, timeout=opts.timeout, stall=opts.stall, echo=opts.echo, gdb=opts.gdb,
                           extra_env=extra_env, line_filter=line_filter)
    if not rr.ok:
        _fail("%s with %s" % (what, entry.label), rr)
    return [json.loads(l) for l in run.take_out(rr).splitlines() if l.strip()], rr


def _tag(binary: Path, entry: builds.Entry, what: str) -> str:
    return "%s.%s.%s" % (binary.name, entry.label.replace(":", "_"), what)


def live(entry, binary: Path, addrs: List[int], opts: JobOpts, after=False, rules="master", why=False,
         regs=None):
    return _records(entry, opts, _tag(binary, entry, "live"),
                    {"kind": "live", "addrs": addrs, "after": after, "rules": rules, "why": why,
                     "regs": regs or []}, "live", binary)[0]


def live_check(entry, binary: Path, opts: JobOpts, func="", rules="master", max_mismatch=200, shared=False):
    return _records(entry, opts, _tag(binary, entry, "livecheck"),
                    {"kind": "live_check", "func": func, "rules": rules, "max": max_mismatch, "shared": shared},
                    "live --check", binary)[0]


def ipa_ra(entry, binary: Path, opts: JobOpts, func=""):
    return _records(entry, opts, _tag(binary, entry, "ipara"), {"kind": "ipa_ra", "func": func},
                    "live --audit-ipa-ra", binary)[0]


def abi(entry, arch: str, opts: JobOpts):
    return _records(entry, opts, "abi.%s.%s" % (arch, entry.label.replace(":", "_")), {"kind": "abi", "arch": arch},
                    "live --abi")[0]


def slice_(entry, binary: Path, addr: int, opts: JobOpts, **kw):
    job = {"kind": "slice", "addr": addr}
    job.update(kw)
    return _records(entry, opts, _tag(binary, entry, "slice"), job, "slice", binary)[0]


class JtLogFilter:
    """Keeps the parser's indirect-jump analysis window for one jump, streaming: from
    "Apply indirect control flow analysis at <A>" up to the next analysis start, plus any other line
    naming <A>. At most `cap` lines are kept."""

    STARTS = ("Apply indirect control flow analysis at ", "Apply call target slicing at ")

    def __init__(self, addr: int, cap: int = 5000):
        import re
        self.hex = "%x" % addr
        self.token = re.compile(r"(?<![0-9a-fA-Fx])(0x)?%s(?![0-9a-fA-F])" % self.hex, re.I)
        self.inside = False
        self.kept = 0
        self.cap = cap
        self._needles = [st.lower().encode() for st in self.STARTS] + [b"pydyn-", self.hex.encode()]

    def __call__(self, line: str) -> bool:
        for st in self.STARTS:
            i = line.find(st)
            if i >= 0:
                rest = line[i + len(st):].split()
                self.inside = bool(rest) and rest[0].lower().replace("0x", "") == self.hex
                break
        keep = self.inside or bool(self.token.search(line))
        if keep and self.kept < self.cap:
            self.kept += 1
            return True
        return False

    def select(self, data: bytes):
        """The chunk form of __call__ for run_watched: data is whole lines. Returns (kept lines,
        number dropped). Only lines containing a start marker, "pydyn-" or the address's hex
        digits, and the lines inside the jump's window, are looked at in Python; the rest are
        skipped with bytes.find."""
        low = data.lower()
        starts = set()
        for needle in self._needles:
            i = low.find(needle)
            while i >= 0:
                ls = low.rfind(b"\n", 0, i) + 1
                starts.add(ls)
                i = low.find(needle, low.find(b"\n", i) + 1)
        kept = []
        cur = 0

        def span(a, b):
            # Lines between candidates: kept only inside the window and under the cap.
            if self.inside and self.kept < self.cap and a < b:
                for raw in data[a:b].split(b"\n")[:-1]:
                    line = raw.decode(errors="replace")
                    if self(line):
                        kept.append(line)

        for ls in sorted(starts):
            span(cur, ls)
            le = data.find(b"\n", ls)
            line = data[ls:le].decode(errors="replace")
            if line.startswith("pydyn-") or self(line):
                kept.append(line)
            cur = le + 1
        span(cur, len(data))
        return kept, data.count(b"\n") - len(kept)


def jt(entry, binary: Path, addr: int, opts: JobOpts, log: bool = True, with_slice: bool = True):
    """Jump-table view. Parses single-threaded so the debug log is not interleaved."""
    o = JobOpts(**dict(opts.__dict__))
    o.threads = 1
    tag = _tag(binary, entry, "jt-%x" % addr)
    flt = JtLogFilter(addr) if log else None
    env = {"DYNINST_DEBUG_PARSING": "1"} if log else None
    recs, rr = _records(entry, o, tag, {"kind": "jt", "addr": addr, "with_slice": with_slice}, "jt", binary,
                        extra_env=env, line_filter=flt)
    lines = []
    if log:
        for l in (o.outdir / (tag + ".log")).read_text().splitlines():
            body = l[10:]   # strip run_watched's "%9.3f " timestamp
            if not body.startswith("pydyn-"):
                lines.append(body)
    return recs, {"kept": len(lines), "dropped": rr.filtered_out, "lines": lines, "log": str(o.outdir / (tag + ".log"))}


def jt_all(entry, binary: Path, opts: JobOpts):
    """Every resolved jump table (JT, JTE, JTOUT) and every indirect jump left without one (JTUNRES)."""
    return _records(entry, opts, _tag(binary, entry, "jt-all"), {"kind": "jt", "all": True}, "jt --all", binary)[0]


# ---------------------------------------------------------------- rewrite (Phase 4)

def install_libdir(entry) -> Path:
    """The install's library dir as the native build found it (lib64 or lib)."""
    d = entry.features.get("install_lib64")
    return Path(d) if d else builds.libdir_of(Path(entry.ident.get("install", "")))


def rt_lib(entry) -> str:
    p = install_libdir(entry) / "libdyninstAPI_RT.so"
    if not p.exists():
        raise JobFailed("no libdyninstAPI_RT.so in %s" % p.parent)
    return str(p)


def rewrite(entry, binary: Path, output: Path, points: List[dict], libs: List[str], opts: JobOpts,
            liveness: bool = True) -> List[dict]:
    if not entry.features.get("bpatch"):
        raise JobFailed("build %s has no BPatch (dyninstAPI) - cannot rewrite" % entry.label)
    output.parent.mkdir(parents=True, exist_ok=True)
    binary = binary.resolve()
    tag = "%s.%s.rewrite" % (binary.name, entry.label.replace(":", "_"))
    job = {"kind": "rewrite", "binary": str(binary), "output": str(output.resolve()),
           "points": [{k: v for k, v in p.items() if k != "text"} for p in points],
           "libs": [str(Path(l).resolve()) for l in libs], "rt_lib": rt_lib(entry), "liveness": liveness}
    recs, _ = _records(entry, opts, tag, job, "rewrite of %s" % binary.name)
    err = [r for r in recs if r["r"] == "RWERR"]
    if err:
        raise JobFailed("rewrite of %s with %s: %s" % (binary.name, entry.label, err[0]["error"]))
    return recs


def tramps(entry, output: Path, funcs: List[int], opts: JobOpts, names: List[str] = ()) -> List[dict]:
    tag = "%s.%s.tramps" % (output.name, entry.label.replace(":", "_"))
    return _records(entry, opts, tag, {"kind": "tramps", "path": str(output.resolve()), "funcs": funcs,
                                          "names": list(names)},
                    "tramps of %s" % output.name)[0]


CRASH_SIGNALS = (4, 5, 6, 7, 8, 11)  # ILL TRAP ABRT BUS FPE SEGV


def run_rewritten(entry, exe: Path, args: List[str], libdirs: List[str], opts: JobOpts, tag: str,
                  expect_lib=None) -> dict:
    """Run a rewritten program under the watchdog. LD_LIBRARY_PATH: the given dirs, then the
    install's lib64 (for libdyninstAPI_RT.so). stdout goes to <tag>.stdout."""
    opts.outdir.mkdir(parents=True, exist_ok=True)
    lib64 = str(install_libdir(entry))
    env = {"LD_LIBRARY_PATH": ":".join(libdirs + [lib64] +
                                       [p for p in run.scrub_ld_path(os.environ.get("LD_LIBRARY_PATH", ""),
                                                                     Path(entry.ident.get("install", ""))).split(":")
                                        if p]),
           "DYNINSTAPI_RT_LIB": rt_lib(entry)}
    if expect_lib:
        # A DT_RPATH in the program is searched before LD_LIBRARY_PATH: make sure the loader
        # would pick the rewritten library, or the run silently tests the original one.
        want_name, want_path = expect_lib
        tr = subprocess.run([str(exe.resolve())], env=dict(os.environ, LD_TRACE_LOADED_OBJECTS="1", **env),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=60)
        got = None
        for l in tr.stdout.splitlines():
            parts = l.split()
            if parts and parts[0] == want_name and "=>" in parts:
                got = parts[parts.index("=>") + 1]
        if got is None or os.path.realpath(got) != os.path.realpath(want_path):
            raise JobFailed("%s would load %s from %s, not the rewritten %s (a DT_RPATH in the program wins over "
                            "LD_LIBRARY_PATH; relink it with -Wl,--enable-new-dtags)"
                            % (exe.name, want_name, got or "nowhere", want_path))
    stdout = opts.outdir / (tag + ".stdout")
    argv = ["/bin/sh", "-c", 'exec "$0" "$@" > "%s"' % stdout, str(exe.resolve())] + list(args)
    rr = run.run_watched(argv, env=env, timeout=opts.timeout or 600, stall=opts.stall,
                         log_path=opts.outdir / (tag + ".log"), gdb_dir=opts.outdir if opts.gdb else None,
                         gdb_tag=tag)
    crash = []
    if rr.signal in CRASH_SIGNALS and not rr.timed_out and opts.gdb:
        # A crash is deterministic: repeat the run once under gdb for the faulting pc and a
        # backtrace. gdb and its inferior get their own session, killed as a group on timeout.
        cmd = ["gdb", "-nx", "-batch", "-ex", "run", "-ex", "info registers rip", "-ex", "x/i $pc",
               "-ex", "bt 12", "--args", str(exe.resolve())] + list(args)
        g = subprocess.Popen(cmd, env=dict(os.environ, **env), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, universal_newlines=True, start_new_session=True)
        try:
            text, _ = g.communicate(timeout=min(opts.timeout or 120, 120))
        except subprocess.TimeoutExpired:
            os.killpg(g.pid, signal.SIGKILL)
            text, _ = g.communicate()
            text += "\n(gdb rerun timed out; the crash did not repeat)\n"
        crash = [l for l in text.splitlines()
                 if l.startswith(("Program received", "rip", "=>", "#", "(gdb rerun")) or "SIG" in l][:20]
        (opts.outdir / (tag + ".gdb.txt")).write_text(text)
    return {"exit": rr.returncode, "signal": rr.signal, "timed_out": rr.timed_out, "wall": round(rr.wall, 2),
            "crash": crash,
            "stdout_tail": stdout.read_text(errors="replace").splitlines()[-10:] if stdout.exists() else [],
            "stderr_tail": rr.stderr_tail[-10:], "backtraces": rr.backtraces}

"""Child process for one job under one Dyninst build (DESIGN.md §5, §9.4.5).

    python -m pydyn.worker JOB.json

The parent puts the cache entry's python/ dir on PYTHONPATH. Records go to the files named in
the job; progress lines go to stderr as `pydyn-progress <phase> ...`.
"""

import json
import os
import sys
import time
from pathlib import Path

CHECK_LIBS = ("libparseAPI.so", "libsymtabAPI.so", "libinstructionAPI.so", "libcommon.so")


def progress(phase: str, **kw):
    extra = " ".join("%s=%s" % kv for kv in sorted(kw.items()))
    print("pydyn-progress %s t=%.3f %s" % (phase, time.monotonic(), extra), file=sys.stderr, flush=True)


def check_maps(install_lib64: str):
    """DESIGN.md §5.2 rule 6: every Dyninst lib must come from this build's install."""
    want = os.path.realpath(install_lib64)
    seen = {}
    with open("/proc/self/maps") as f:
        for line in f:
            parts = line.split()
            if len(parts) < 6:
                continue
            path = parts[5]
            base = os.path.basename(path)
            for lib in CHECK_LIBS:
                if base.startswith(lib):
                    seen.setdefault(lib, set()).add(os.path.dirname(os.path.realpath(path)))
    bad = {lib: sorted(dirs) for lib, dirs in seen.items() if dirs != {want}}
    missing = [lib for lib in CHECK_LIBS if lib not in seen]
    if bad or missing:
        raise SystemExit("pydyn-worker: BuildConflict: expected Dyninst libs from %s, got %s (missing %s)"
                         % (want, bad, missing))


def open_session(_pydyn, job):
    fx = job.get("fixture")
    if fx:
        funcs = [(n, int(a)) for n, a in fx["funcs"]]
        return _pydyn.Session(fx["arch"], bytes.fromhex(fx["hex"]), int(fx["base"]), funcs)
    return _pydyn.Session(job["binary"])


def main(argv):
    job = json.loads(Path(argv[1]).read_text())
    progress("start", pid=os.getpid())
    import _pydyn  # noqa: E402 - must come from the entry on PYTHONPATH
    info = _pydyn.build_info()
    check_maps(info["install_lib64"])
    if job.get("expect_id") and not info["identity"].startswith(job["expect_id"]):
        raise SystemExit("pydyn-worker: BuildConflict: loaded identity %s, expected %s"
                         % (info["identity"][:12], job["expect_id"]))
    progress("loaded", build=job.get("label", "?"), id=info["identity"][:12])
    if job.get("rt_lib"):
        os.environ.setdefault("DYNINSTAPI_RT_LIB", job["rt_lib"])
    if job.get("crash_stop"):
        _pydyn.install_crash_stop()
    if job.get("test_hook") == "segv":          # tests only: a crash inside the worker
        import ctypes
        ctypes.string_at(0)
    if job.get("test_hook") == "hang":
        time.sleep(3600)
    if job.get("inuse_dir"):
        try:
            Path(job["inuse_dir"], str(os.getpid())).touch()
        except OSError:
            pass
    result = {"build_info": info, "pid": os.getpid()}
    kind = job["kind"]
    out = job.get("out")
    if kind == "cfg":
        t = time.monotonic()
        s = open_session(_pydyn, job)
        progress("open", s="%.3f" % (time.monotonic() - t))
        s.parse(threads=int(job.get("threads", 1)), count_insns=bool(job.get("count_insns")))
        progress("parsed")
        meta = dict(s.meta())
        meta.update(job.get("meta", {}))
        with open(out, "w") as f:
            f.write(json.dumps({"schema": "pydyn.cfg/1", "meta": meta}) + "\n")
        t = time.monotonic()
        s.write_cfg(out)
        tm = dict(s.timings())
        tm["snapshot"] = time.monotonic() - t
        progress("snapshot", s="%.3f" % tm["snapshot"])
        result["timings"] = tm
        result["meta"] = meta
    elif kind == "insn_bytes":
        text = _pydyn.insns_bytes(job["arch"], bytes.fromhex(job["hex"]), int(job.get("base", 0)),
                                  bool(job.get("ctx")))
        Path(out).write_text(text)
    elif kind == "insn_at":
        s = open_session(_pydyn, job)
        Path(out).write_text(s.insns_at(int(job["addr"]), int(job.get("count", 1)), bool(job.get("ctx"))))
    elif kind == "insn_func":
        s = open_session(_pydyn, job)
        s.parse(threads=int(job.get("threads", 1)))
        Path(out).write_text(s.insns_func(job["func"], bool(job.get("ctx"))))
    elif kind == "insn_ranges":
        s = open_session(_pydyn, job)
        with open(out, "w") as f:
            for start, end, tag in job["ranges"]:
                try:
                    f.write(s.insns_range(int(start), int(end), bool(job.get("ctx")), tag))
                except RuntimeError as e:
                    f.write(json.dumps({"r": "I", "in": tag, "error": str(e)}) + "\n")
    elif kind == "syms":
        s = open_session(_pydyn, job)
        sizes = bool(job.get("sizes"))
        if sizes and job["what"] == "funcs":
            s.parse(threads=int(job.get("threads", 1)))
        Path(out).write_text(s.syms(job["what"], job.get("deps", []), sizes=sizes))
    elif kind in ("live", "live_check", "ipa_ra", "slice", "jt"):
        s = open_session(_pydyn, job)
        s.parse(threads=int(job.get("threads", 1)))
        progress("parsed")
        if kind == "live":
            text = "".join(s.live(int(a), after=bool(job.get("after")), rules=job.get("rules", "master"),
                                  why=bool(job.get("why")), regs=job.get("regs", [])) for a in job["addrs"])
        elif kind == "live_check":
            text = s.live_check(job.get("func", ""), job.get("rules", "master"), int(job.get("max", 200)),
                                bool(job.get("shared")))
        elif kind == "ipa_ra":
            text = s.ipa_ra(job.get("func", ""))
        elif kind == "slice":
            text = s.slice(int(job["addr"]), forward=bool(job.get("forward")), reg=job.get("reg", ""),
                           all=bool(job.get("all")), follow_calls=bool(job.get("follow_calls")),
                           max_nodes=int(job.get("max_nodes", 2000)))
        else:
            text = s.jt(int(job.get("addr", 0)), all=bool(job.get("all")))
            if job.get("with_slice") and not job.get("all"):
                try:
                    text += s.slice(int(job["addr"]), max_nodes=int(job.get("max_nodes", 2000)))
                except RuntimeError as e:
                    text += json.dumps({"r": "SERR", "error": str(e)}) + "\n"
        Path(out).write_text(text)
    elif kind == "rewrite":
        if not hasattr(_pydyn, "rewrite"):
            raise SystemExit("pydyn-worker: this build has no BPatch (feature bpatch=0)")
        Path(out).write_text(_pydyn.rewrite(job["binary"], job["output"], job["points"], job.get("libs", []),
                                                 job.get("liveness", True)))
    elif kind == "tramps":
        Path(out).write_text(_pydyn.tramps(job["path"], [int(a) for a in job["funcs"]], job.get("names", [])))
    elif kind == "abi":
        Path(out).write_text(_pydyn.abi(job["arch"]))
    elif kind == "info":
        pass
    else:
        raise SystemExit("pydyn-worker: unknown job kind %r" % kind)
    Path(job["result"]).write_text(json.dumps(result, sort_keys=True))
    progress("done")
    if job.get("inuse_dir"):
        try:
            Path(job["inuse_dir"], str(os.getpid())).unlink()
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

"""Parent side: spawn a worker (or any command) and watch it (DESIGN.md §7.6).

Rules from past watcher failures: track only the PID we spawned, in its own session/process
group; elapsed time from time.monotonic(); CPU from /proc/<pid>/stat; progress from stderr lines
as they arrive; peak RSS from os.wait4() rusage of that child (plus VmHWM samples).
"""

import json
import os
import platform
import resource
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from . import builds

CLK_TCK = os.sysconf("SC_CLK_TCK")
REPO_PY = Path(__file__).resolve().parents[1]


@dataclass
class RunResult:
    argv: List[str]
    returncode: Optional[int] = None
    signal: Optional[int] = None
    wall: float = 0.0
    cpu: float = 0.0
    peak_rss_kb: int = 0
    max_threads: int = 0
    phases: List[dict] = field(default_factory=list)
    stalls: List[dict] = field(default_factory=list)
    backtraces: List[str] = field(default_factory=list)   # gdb output files
    crash: Optional[dict] = None
    filtered_out: int = 0
    timed_out: bool = False
    stderr_tail: List[str] = field(default_factory=list)
    env_diff: Dict[str, str] = field(default_factory=dict)
    out: Optional[str] = None   # this run's private copy of job["out"]; read it with take_out()

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    def to_json(self) -> dict:
        d = dict(self.__dict__)
        return d


def _proc_cpu(pid: int) -> Optional[float]:
    try:
        with open("/proc/%d/stat" % pid) as f:
            data = f.read()
    except OSError:
        return None
    rest = data[data.rindex(")") + 2:].split()
    # fields after ')' start at index 3 (state); utime=14, stime=15 -> rest[11], rest[12]
    return (int(rest[11]) + int(rest[12])) / CLK_TCK


def _proc_status(pid: int) -> Dict[str, int]:
    out = {}
    try:
        with open("/proc/%d/status" % pid) as f:
            for line in f:
                k, _, v = line.partition(":")
                if k in ("VmHWM", "VmRSS"):
                    out[k] = int(v.split()[0])
                elif k == "Threads":
                    out[k] = int(v)
    except OSError:
        pass
    return out


def classify_stall(cpu_delta: float, wall_delta: float) -> str:
    frac = cpu_delta / wall_delta if wall_delta > 0 else 0.0
    if frac < 0.05:
        return "blocked"          # near-zero CPU: waiting / deadlock
    if frac < 1.5:
        return "serial"           # about one core busy: a long serial phase
    return "spin"                 # many cores busy without progress: OpenMP overhead (#2403 shape)


GDB_TIMEOUT = 120
MAX_STALL_BT = 3


def find_gdb() -> Optional[str]:
    return os.environ.get("PYDYN_GDB") or shutil.which("gdb")


def gdb_backtrace(pid: int, out: Path, gdb: Optional[str] = None) -> Optional[Path]:
    """All-thread backtrace of OUR child `pid` (never anything else); the process is resumed by
    gdb's detach. Returns the output file, or None if gdb is unavailable."""
    gdb = gdb or find_gdb()
    if not gdb:
        return None
    cmd = [gdb, "-nx", "-batch", "-p", str(pid), "-ex", "set pagination off", "-ex", "info threads",
           "-ex", "thread apply all bt 40", "-ex", "detach"]
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=GDB_TIMEOUT,
                           universal_newlines=True)
        text = r.stdout
    except subprocess.TimeoutExpired as e:
        text = (e.stdout or "") + "\npydyn: gdb timed out after %ds\n" % GDB_TIMEOUT
    out.write_text("# gdb -p %d (%s)\n%s" % (pid, " ".join(cmd[3:]), text))
    return out


def _no_core():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _same_group(pid: int, pgid: int) -> bool:
    try:
        return os.getpgid(pid) == pgid
    except OSError:
        return False


def run_watched(argv: List[str], env: Optional[Dict[str, str]] = None, timeout: Optional[float] = None,
                stall: Optional[float] = None, log_path: Optional[Path] = None, echo: bool = False,
                sample_interval: float = 1.0, gdb_dir: Optional[Path] = None,
                gdb_tag: str = "job", line_filter=None) -> RunResult:
    """gdb_dir: if set, take a gdb backtrace on the first stall of each window (at most
    MAX_STALL_BT) and when the child announces `pydyn-crash <pid> <sig>` (crash_stop hook).
    line_filter(line) -> bool: stderr lines it rejects are counted but neither logged nor kept
    (for huge debug logs such as DYNINST_DEBUG_PARSING; pydyn-* lines always pass). If it also
    has select(data) -> (kept lines, number dropped), stderr is read in chunks of whole lines
    and select() decides instead; it must pass every line starting with pydyn-."""
    res = RunResult(argv=list(argv))
    base_env = dict(os.environ)
    full_env = dict(base_env)
    if env:
        full_env.update(env)
        res.env_diff = {k: v for k, v in env.items() if base_env.get(k) != v}
    t0 = time.monotonic()
    # No core files: crash evidence is the gdb backtrace (cores of big parses would be GBs).
    proc = subprocess.Popen(argv, env=full_env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            start_new_session=True, preexec_fn=_no_core)
    pid = proc.pid
    last_line = [time.monotonic()]
    tail: List[str] = []
    crash_box: List[tuple] = []
    logf = open(str(log_path), "w") if log_path else None
    lock = threading.Lock()

    def keep(line, now):
        with lock:
            last_line[0] = now
            tail.append(line)
            del tail[:-50]
            if line.startswith("pydyn-crash "):
                parts = line.split()
                try:
                    crash_box.append((int(parts[1]), int(parts[2])))
                except (IndexError, ValueError):
                    pass
            if line.startswith("pydyn-progress "):
                parts = line.split()
                res.phases.append({"phase": parts[1], "at": round(now - t0, 3),
                                   "rss_kb": _proc_status(pid).get("VmRSS", 0)})
        if logf:
            logf.write("%9.3f %s\n" % (now - t0, line))
            logf.flush()
        if echo:
            print(line, file=sys.stderr, flush=True)

    def reader():
        for raw in iter(proc.stderr.readline, b""):
            line = raw.decode(errors="replace").rstrip("\n")
            now = time.monotonic()
            if line_filter and not line.startswith("pydyn-") and not line_filter(line):
                with lock:
                    last_line[0] = now
                    res.filtered_out += 1
                continue
            keep(line, now)

    def chunk_reader():
        # A filter with select() sees whole chunks of complete lines, so a huge debug log
        # never goes through Python one line at a time.
        fd = proc.stderr.fileno()
        rest = b""
        while True:
            chunk = os.read(fd, 1 << 20)
            if chunk:
                data = rest + chunk
                cut = data.rfind(b"\n") + 1
                data, rest = data[:cut], data[cut:]
            else:
                data, rest = (rest + b"\n" if rest else b""), b""
            if data:
                kept, dropped = line_filter.select(data)
                now = time.monotonic()
                with lock:
                    last_line[0] = now
                    res.filtered_out += dropped
                for line in kept:
                    keep(line, now)
            if not chunk:
                break

    rt = threading.Thread(target=chunk_reader if hasattr(line_filter, "select") else reader, daemon=True)
    rt.start()

    done = threading.Event()
    status_box = {}

    def waiter():
        _, st, ru = os.wait4(pid, 0)
        status_box.update(status=st, rusage=ru)
        done.set()

    wt = threading.Thread(target=waiter, daemon=True)
    wt.start()

    stall_mark = None  # (wall, cpu) at the start of the current silent window
    n_bt = 0
    while not done.wait(sample_interval):
        now = time.monotonic()
        with lock:
            crashes = list(crash_box)
            del crash_box[:]
        for cpid, sig in crashes:
            # Only a process in our child's own process group (normally the child itself).
            res.crash = {"pid": cpid, "signal": sig, "at": round(now - t0, 1)}
            if gdb_dir and _same_group(cpid, pid):
                for _ in range(50):          # wait until it has stopped itself
                    try:
                        if open("/proc/%d/stat" % cpid).read().rsplit(")", 1)[1].split()[0] == "T":
                            break
                    except OSError:
                        break
                    time.sleep(0.05)
                f = gdb_backtrace(cpid, gdb_dir / ("%s.gdb-crash.txt" % gdb_tag))
                if f:
                    res.backtraces.append(str(f))
                    print("pydyn: crash: signal %d in pid %d, backtrace in %s" % (sig, cpid, f),
                          file=sys.stderr, flush=True)
            try:
                os.kill(cpid, signal.SIGCONT)
            except ProcessLookupError:
                pass
        s = _proc_status(pid)
        res.peak_rss_kb = max(res.peak_rss_kb, s.get("VmHWM", 0))
        res.max_threads = max(res.max_threads, s.get("Threads", 0))
        cpu = _proc_cpu(pid)
        if timeout and now - t0 > timeout:
            res.timed_out = True
            _kill_group(pid)
            break
        if stall:
            with lock:
                silent = now - last_line[0]
            if silent < stall:
                stall_mark = None
            elif stall_mark is None:
                stall_mark = (now, cpu or 0.0, last_line[0])
            elif now - stall_mark[0] >= min(stall, 10.0) and cpu is not None:
                kind = classify_stall(cpu - stall_mark[1], now - stall_mark[0])
                ev = {"at": round(now - t0, 1), "silent_s": round(silent, 1), "kind": kind,
                      "threads": s.get("Threads", 0), "rss_kb": s.get("VmRSS", 0)}
                if not res.stalls or res.stalls[-1].get("since") != stall_mark[2]:
                    ev["since"] = stall_mark[2]
                    res.stalls.append(ev)
                    print("pydyn: stall: no progress for %.0fs, %s (%d threads, cpu %.0f%%)"
                          % (silent, kind, ev["threads"],
                             100 * (cpu - stall_mark[1]) / max(now - stall_mark[0], 1e-9)),
                          file=sys.stderr, flush=True)
                    if gdb_dir and n_bt < MAX_STALL_BT:
                        n_bt += 1
                        f = gdb_backtrace(pid, gdb_dir / ("%s.gdb-stall%d.txt" % (gdb_tag, n_bt)))
                        if f:
                            ev["backtrace"] = str(f)
                            res.backtraces.append(str(f))
                            print("pydyn: stall backtrace: %s" % f, file=sys.stderr, flush=True)
                        now = time.monotonic()
                stall_mark = (now, cpu, stall_mark[2])
    done.wait()
    rt.join(timeout=5)
    if logf:
        logf.close()
    res.wall = time.monotonic() - t0
    st = status_box["status"]
    ru = status_box["rusage"]
    res.cpu = ru.ru_utime + ru.ru_stime
    res.peak_rss_kb = max(res.peak_rss_kb, ru.ru_maxrss)
    if os.WIFSIGNALED(st):
        res.signal = os.WTERMSIG(st)
        res.returncode = -res.signal
    else:
        res.returncode = os.WEXITSTATUS(st)
    for ev in res.stalls:
        ev.pop("since", None)
    res.stderr_tail = tail[-50:]
    return res


def _kill_group(pid: int):
    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    for _ in range(50):
        time.sleep(0.1)
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            return
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


# ---------------------------------------------------------------- workers per build

def scrub_ld_path(value: str, keep_prefix: Optional[Path]) -> str:
    """Drop library dirs of other Dyninst installs under the workspace root (DESIGN.md §9.4.5)."""
    out = []
    if builds.DYN_ROOT is None:
        return value
    root = str(builds.DYN_ROOT)
    keep = str(keep_prefix) if keep_prefix else None
    for d in value.split(":"):
        if not d:
            continue
        rd = os.path.realpath(d)
        if rd.startswith(root + "/") and "/install" in rd and not (keep and rd.startswith(keep)):
            continue
        out.append(d)
    return ":".join(out)


def worker_env(entry: "builds.Entry", threads: int, omp_wait: str, progress: bool) -> Dict[str, str]:
    env = {
        "PYTHONPATH": "%s:%s" % (entry.python_dir, REPO_PY),
        "OMP_NUM_THREADS": str(threads if threads > 0 else os.cpu_count()),
        "OMP_WAIT_POLICY": omp_wait.upper(),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if progress:
        env["DYNINST_DEBUG_PROGRESS"] = "1"
    if os.environ.get("DYNINST_REPORT_PROGRESS") and not os.environ.get("DYNINST_DEBUG_PROGRESS"):
        env["DYNINST_DEBUG_PROGRESS"] = "1"  # accepted alias (DESIGN.md §7.6)
    env["LD_LIBRARY_PATH"] = scrub_ld_path(os.environ.get("LD_LIBRARY_PATH", ""),
                                           Path(entry.ident.get("install", "")))
    return env


def aslr_prefix(mode: str) -> List[str]:
    if mode == "off":
        setarch = shutil.which("setarch")
        if not setarch:
            raise RuntimeError("--aslr off needs setarch(8)")
        return [setarch, platform.machine(), "-R"]
    return []


def run_worker(entry: "builds.Entry", job: dict, outdir: Path, tag: str, threads: int = 1,
               omp_wait: str = "passive", aslr: str = "inherit", timeout: Optional[float] = None,
               stall: Optional[float] = 300, echo: bool = False, gdb: bool = True, extra_env=None,
               line_filter=None):
    """Run one worker job. Its files are named after `tag`, which only says what was run
    (binary basename, build, view), so parallel runs into one outdir can share a tag. Each run
    therefore writes under private names and moves its files to the tagged names when it
    ends; the caller reads the output from its private copy (take_out), never the shared name."""
    outdir.mkdir(parents=True, exist_ok=True)
    run_id = ".run-%d-%s" % (os.getpid(), secrets.token_hex(4))
    public = {k: outdir / (tag + k) for k in (".job.json", ".result.json", ".log", ".triage.json")}
    private = {k: Path(str(p) + run_id) for k, p in public.items()}
    job = dict(job)
    out = Path(job["out"]) if job.get("out") else None
    if out:
        job["out"] = str(out) + run_id
    job.setdefault("label", entry.label)
    job["expect_id"] = entry.ident.get("id", "")[:12]
    job["inuse_dir"] = str(entry.path / "inuse")
    job["result"] = str(private[".result.json"])
    job["threads"] = threads
    gdb_dir = outdir if gdb and find_gdb() else None
    if gdb_dir:
        job["crash_stop"] = True
    private[".job.json"].write_text(json.dumps(job, indent=1))
    argv = aslr_prefix(aslr) + [sys.executable, "-m", "pydyn.worker", str(private[".job.json"])]
    env = worker_env(entry, threads, omp_wait, progress=True)
    env.update(extra_env or {})
    rr = run_watched(argv, env=env, timeout=timeout, stall=stall, log_path=private[".log"], echo=echo,
                     gdb_dir=gdb_dir, gdb_tag=tag, line_filter=line_filter)
    result = {}
    rp = private[".result.json"]
    if rr.ok and rp.exists():
        result = json.loads(rp.read_text())
    triage = rr.to_json()
    triage.update(job=tag, build=entry.label, id12=entry.id12, aslr=aslr, threads=threads, omp_wait=omp_wait)
    private[".triage.json"].write_text(json.dumps(triage, indent=1, default=str))
    for k, p in private.items():
        if p.exists():
            os.replace(str(p), str(public[k]))
    if out:
        mine = Path(job["out"])
        if mine.exists() and rr.ok:
            # The tagged name gets a hard link; the private name stays until take_out reads it.
            tmp = Path(str(mine) + ".pub")
            os.link(str(mine), str(tmp))
            os.replace(str(tmp), str(out))
            rr.out = str(mine)
        elif mine.exists():
            os.replace(str(mine), str(out))
    return rr, result


def take_out(rr: RunResult) -> str:
    """The text of this run's own output file, which is then removed (its tagged copy stays)."""
    if not rr.out:
        raise RuntimeError("the worker left no output file")
    p = Path(rr.out)
    try:
        return p.read_text()
    finally:
        p.unlink()

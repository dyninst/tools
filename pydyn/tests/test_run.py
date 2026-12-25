"""Watchdog behaviour with fake children (DESIGN.md §7.6)."""

import os
import signal
import sys
import time

from pydyn import run

PY = sys.executable


def test_exit_status_wall_and_progress():
    code = ("import sys,time\n"
            "for p in ('open','parse','done'):\n"
            "    print('pydyn-progress %s t=0' % p, file=sys.stderr, flush=True); time.sleep(0.2)\n"
            "sys.exit(3)\n")
    r = run.run_watched([PY, "-c", code], stall=None)
    assert r.returncode == 3 and not r.ok
    assert [p["phase"] for p in r.phases] == ["open", "parse", "done"]
    assert 0.5 < r.wall < 10


def test_signal_is_reported():
    r = run.run_watched([PY, "-c", "import os,signal; os.kill(os.getpid(), signal.SIGSEGV)"], stall=None)
    assert r.signal == signal.SIGSEGV and r.returncode == -signal.SIGSEGV


def test_peak_rss_from_wait4():
    r = run.run_watched([PY, "-c", "b = bytearray(200 * 1024 * 1024); b[::4096] = b'x' * len(b[::4096])"],
                        stall=None)
    assert r.ok and r.peak_rss_kb > 200 * 1024


def test_stall_blocked_vs_serial():
    blocked = run.run_watched([PY, "-c", "import time; time.sleep(4)"], stall=1.0, sample_interval=0.25)
    assert blocked.stalls and blocked.stalls[0]["kind"] == "blocked"
    busy = run.run_watched([PY, "-c", "import time\nt=time.time()\nwhile time.time()-t<4: pass"], stall=1.0,
                           sample_interval=0.25)
    assert busy.stalls and busy.stalls[0]["kind"] == "serial"


def test_classify_spin():
    assert run.classify_stall(cpu_delta=80.0, wall_delta=10.0) == "spin"
    assert run.classify_stall(cpu_delta=0.1, wall_delta=10.0) == "blocked"


def test_timeout_kills_whole_group(tmp_path):
    pidfile = tmp_path / "grandchild.pid"
    code = ("import subprocess,sys,time\n"
            "p = subprocess.Popen(['sleep','60']); open(sys.argv[1],'w').write(str(p.pid))\n"
            "time.sleep(60)\n")
    t = time.monotonic()
    r = run.run_watched([PY, "-c", code, str(pidfile)], timeout=1.5, stall=None, sample_interval=0.2)
    assert r.timed_out and time.monotonic() - t < 15
    gpid = int(pidfile.read_text())
    time.sleep(0.5)
    alive = os.path.exists("/proc/%d" % gpid) and "Z" not in open("/proc/%d/stat" % gpid).read().split()[2]
    assert not alive, "grandchild survived the process-group kill"


def test_scrub_ld_path(monkeypatch, tmp_path):
    from pydyn import builds
    monkeypatch.setattr(builds, "DYN_ROOT", tmp_path)
    (tmp_path / "pr-a/install/lib64").mkdir(parents=True)
    (tmp_path / "pr-b/install/lib64").mkdir(parents=True)
    v = "%s:/usr/lib64:%s" % (tmp_path / "pr-a/install/lib64", tmp_path / "pr-b/install/lib64")
    out = run.scrub_ld_path(v, tmp_path / "pr-b/install")
    assert out.split(":") == ["/usr/lib64", str(tmp_path / "pr-b/install/lib64")]


def _jt_log(n=20000, seed=7):
    """A fake DYNINST_DEBUG_PARSING log around jumps at 0x8ae4 and others, with near-miss hex."""
    import random
    rnd = random.Random(seed)
    out = []
    for i in range(n):
        r = rnd.random()
        if r < 0.002:
            out.append("[thread 0] Apply indirect control flow analysis at 0x%s" % rnd.choice(["8ae4", "8AE4", "8ae40", "18ae4", "4b20"]))
        elif r < 0.003:
            out.append("[thread 0] Apply call target slicing at %s" % rnd.choice(["8ae4", "0x9000"]))
        elif r < 0.01:
            out.append("curAddr %s: jmp" % rnd.choice(["0x8ae4", "0x8ae45", "0x18ae4", "8AE4", "x8ae4"]))
        elif r < 0.011:
            out.append("pydyn-progress parse t=%d" % i)
        elif r < 0.012:
            out.append("mentions pydyn- in the middle 8ae4")
        else:
            out.append("[thread 0] some line %d at 0x%x" % (i, rnd.randrange(1 << 20)))
    return out


def test_jt_log_filter_chunks_match_lines():
    from pydyn.jobs import JtLogFilter
    lines = _jt_log()
    ref, flt = [], JtLogFilter(0x8ae4, cap=300)
    for l in lines:
        if l.startswith("pydyn-") or flt(l):
            ref.append(l)
    data = "".join(l + "\n" for l in lines).encode()
    for size in (1, 97, 4096, len(data)):
        got, dropped, flt = [], 0, JtLogFilter(0x8ae4, cap=300)
        rest = b""
        for off in range(0, len(data), size):
            d = rest + data[off:off + size]
            cut = d.rfind(b"\n") + 1
            d, rest = d[:cut], d[cut:]
            if d:
                k, n = flt.select(d)
                got += k
                dropped += n
        assert got == ref, size
        assert dropped == len(lines) - len(ref)
    assert 300 < len(ref) < len(lines) // 4


def test_chunked_filter_in_run_watched(tmp_path):
    from pydyn.jobs import JtLogFilter
    lines = _jt_log(5000)
    src = tmp_path / "log.txt"
    src.write_text("".join(l + "\n" for l in lines))
    ref, flt = [], JtLogFilter(0x8ae4)
    for l in lines:
        if l.startswith("pydyn-") or flt(l):
            ref.append(l)
    log = tmp_path / "out.log"
    r = run.run_watched([PY, "-c", "import sys; sys.stderr.write(open(sys.argv[1]).read())", str(src)],
                        stall=None, log_path=log, line_filter=JtLogFilter(0x8ae4))
    assert r.returncode == 0
    assert [l[10:] for l in log.read_text().splitlines()] == ref
    assert r.filtered_out == len(lines) - len(ref)
    assert [p["phase"] for p in r.phases] == ["parse"] * sum(l.startswith("pydyn-progress") for l in lines)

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

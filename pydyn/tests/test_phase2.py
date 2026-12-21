"""Phase 2 end to end: fixtures, cfg explain, syms, gdb on crash/stall. Read-only installs."""

import json
import re
import os
from pathlib import Path

import pytest

from conftest import ROOT, BASE, needs_tb, needs_build, x86_host
from test_integration import FIX, TB, pydyn

pytestmark = pytest.mark.dyninst


def test_fixture_parses_like_the_elf(tmp_path):
    o = tmp_path / "o"
    a = pydyn("cfg", "dump", str(FIX / "ppc_cond.yaml"), "-o", str(tmp_path / "fx.cfg"), outdir=o)
    b = pydyn("cfg", "dump", str(FIX / "cond.o"), "-o", str(tmp_path / "elf.cfg"), outdir=o)
    r = pydyn("cfg", "diff", str(tmp_path / "fx.cfg"), str(tmp_path / "elf.cfg"), outdir=o)
    assert a.returncode == b.returncode == 0 and r.returncode == 0


@needs_build("edge-kind-2641")
def test_explain_edge_kind_on_fixture(tmp_path):
    r = pydyn("cfg", "explain", "--dyninst", BASE, "--dyninst", "edge-kind-2641",
              str(FIX / "ppc_cond.yaml"), outdir=tmp_path / "o")
    assert r.returncode == 1
    out = r.stdout
    assert "~F 0x14 cond_lr (2 changes) frontier 0x18" in out
    assert "first: ~E 0x18 BRANCH sink flags cond->cond,interproc" in out
    assert "block [0x14,0x1c)" in out and "verdict: both builds decode these blocks the same" in out


def test_explain_identical(tmp_path):
    r = pydyn("cfg", "explain", "--dyninst", BASE, "--dyninst", BASE, str(FIX / "a64_cbz.yaml"),
              outdir=tmp_path / "o")
    assert r.returncode == 0 and "no CFG differences" in r.stdout


def test_fixture_insn_context_clean(tmp_path):
    r = pydyn("insn", str(FIX / "x86_sticky.yaml"), "--func", "f", "--check-context", "--json",
              outdir=tmp_path / "o")
    recs = [json.loads(l) for l in r.stdout.splitlines() if l.startswith("{")]
    assert [x["a"] for x in recs] == ["0x1000", "0x1005", "0x1008", "0x100a", "0x100d"]
    assert all(x["ctx"] == "clean" for x in recs)   # leaked before dyninst c125715a8a (#2653)


@pytest.mark.parametrize("name,main,start", [("dyn.pie.stripped", "0x1149", "0x1060"),
                                             ("dyn.nopie.stripped", "0x401136", "0x401050")])
@needs_tb
@x86_host  # BPatch opens the x86_64 test binaries with the host's codegen
def test_syms_entry_bpatch_findmain(tmp_path, name, main, start):
    r = pydyn("syms", "entry", str(TB / "dyninstAPI/findMain/x86_64" / name), outdir=tmp_path / "o")
    assert r.returncode == 0
    assert "BPMAIN main %s src=bpatch" % main in r.stdout
    assert ("ENTRY %s func=- " % start) in r.stdout and "stripped=yes" in r.stdout
    assert "SYMMAIN" not in r.stdout


@needs_tb
def test_syms_plt_matches_expected(tmp_path):
    d = TB / "symtabAPI/plt_stubs/aarch64"
    r = pydyn("syms", "plt", "--no-deps", "--json", str(d / "dyn.bti-pac"), outdir=tmp_path / "o")
    got = {(int(x["a"], 16), x["name"]) for x in map(json.loads, r.stdout.splitlines()) if x.get("r") == "PLT"}
    want = set()
    for line in (d / "dyn.bti-pac.expected").read_text().splitlines():
        if line and not line.startswith("#"):
            a, n = line.split()
            want.add((int(a, 16), n))
    assert want and want <= got


@needs_tb
@x86_host  # binds the x86_64 test binary against the host's libraries
def test_syms_plt_binds_and_versions(tmp_path):
    r = pydyn("syms", "plt", str(TB / "dyninstAPI/findMain/x86_64/dyn.pie.nostripped"), outdir=tmp_path / "o")
    line = [l for l in r.stdout.splitlines() if l.startswith("PLT ") and " printf " in l][0]
    assert "ver=GLIBC_2.2.5" in line and "bound=/" in line and "libc.so.6" in line


@needs_tb
def test_syms_vars_dwarf(tmp_path):
    r = pydyn("syms", "vars", str(TB / "symtabAPI/DWARF/global_vars/gcc_dwarf5"), outdir=tmp_path / "o")
    assert "GVAR 0x404044 size=4 names=g_i32 type=int32_t" in r.stdout


@needs_tb
@needs_build("edge-kind-2641")
def test_syms_same_across_builds(tmp_path):
    r = pydyn("syms", "vars", "--dyninst", BASE, "--dyninst", "edge-kind-2641",
              str(TB / "symtabAPI/DWARF/global_vars/clang_dwarf5"), outdir=tmp_path / "o")
    assert r.returncode == 0 and not any(l[:1] in "+-" for l in r.stdout.splitlines()[1:])


def test_syms_refuses_fixture(tmp_path):
    r = pydyn("syms", "funcs", str(FIX / "a64_cbz.yaml"), outdir=tmp_path / "o", check=False)
    assert r.returncode == 2 and "byte fixture" in r.stderr


# ---------------------------------------------------------------- gdb on crash / stall

@pytest.fixture(scope="module")
def master_entry():
    from pydyn import builds
    return builds.ensure_entry(builds.resolve(BASE), quiet=True)


@x86_host  # gdb must unwind through the crash handler's signal frame
def test_gdb_backtrace_on_crash(tmp_path, master_entry):
    from pydyn import run
    if not run.find_gdb():
        pytest.skip("no gdb")
    rr, _ = run.run_worker(master_entry, {"kind": "info", "test_hook": "segv"}, tmp_path, "segv", stall=None,
                           timeout=200)
    assert rr.signal == 11 and rr.crash and rr.crash["signal"] == 11
    bt = Path(rr.backtraces[0]).read_text()
    assert "on_fatal" in bt
    # The fault is in ctypes.string_at: one of the frames between the signal handler and ctypes'
    # libffi call. Without debug symbols for _ctypes (Ubuntu 20.04's python3.8) gdb shows that frame
    # as "?? () from .../_ctypes...so" instead of by name.
    lines = bt.splitlines()
    i = next(n for n, l in enumerate(lines) if "<signal handler called>" in l)
    fault = []
    for l in lines[i + 1:]:
        if "libffi" in l or "ffi_call" in l or "_ctypes_callproc" in l:
            break
        fault.append(l)
    assert any("string_at" in l or re.search(r"\?\? \(\) from \S*/_ctypes[^/]*\.so", l) for l in fault), fault
    assert not list(tmp_path.glob("core*"))


def test_gdb_backtrace_on_stall(tmp_path, master_entry):
    from pydyn import run
    if not run.find_gdb():
        pytest.skip("no gdb")
    rr, _ = run.run_worker(master_entry, {"kind": "info", "test_hook": "hang"}, tmp_path, "hang", stall=2,
                           timeout=20)
    assert rr.timed_out and rr.stalls[0]["kind"] == "blocked"
    assert "Thread 1" in Path(rr.stalls[0]["backtrace"]).read_text()


def test_no_gdb_switch(tmp_path, master_entry):
    from pydyn import run
    rr, _ = run.run_worker(master_entry, {"kind": "info", "test_hook": "segv"}, tmp_path, "segv", stall=None,
                           timeout=60, gdb=False)
    assert rr.signal == 11 and rr.crash is None and not rr.backtraces

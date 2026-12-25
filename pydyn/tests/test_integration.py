"""End-to-end tests through bin/pydyn against real installs (see conftest.py), read only.

Expected values were recorded with dyninst master 525ae8084d; a Dyninst change that moves them
is a golden diff by design (DESIGN.md §10).
"""

import json
import os
import subprocess
from pathlib import Path

import pytest

from conftest import ROOT, BASE, TB, needs_tb, needs_build

PYDYN = str(ROOT / "bin" / "pydyn")
FIX = ROOT / "tests" / "fixtures"
pytestmark = pytest.mark.dyninst


def pydyn(*args, outdir, check=True):
    r = subprocess.run([PYDYN] + list(args) + ["--outdir", str(outdir)], stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, universal_newlines=True, cwd=str(outdir.parent))
    if check and r.returncode not in (0, 1):
        raise AssertionError("pydyn %s failed (%d):\n%s" % (" ".join(args), r.returncode, r.stderr))
    return r


def insn_json(arch, hexs, tmp_path, *extra):
    r = pydyn("insn", "--arch", arch, hexs, "--json", *extra, outdir=tmp_path / "o")
    return [json.loads(l) for l in r.stdout.splitlines() if l.startswith("{")]


GOLDEN = [
    ("x86_64", "c3", "ret near ", "return", ["rsp"]),
    ("aarch64", "c0035fd6", "ret x30", "return", ["x30"]),
    ("ppc64le", "2000804e", "bclr ", "return", ["ctr", "lr"]),
]


def test_riscv64_without_capstone_is_refused_cleanly(tmp_path):
    r = pydyn("insn", "--arch", "riscv64", "67800000", outdir=tmp_path / "o", check=False)
    assert r.returncode == 2 and "DYNINST_ENABLE_CAPSTONE" in r.stderr and "signal" not in r.stderr


@pytest.mark.parametrize("arch", ["gfx908", "gfx90a", "gfx940", "gfx942", "amdgpu_gfx950", "gfx950"])
def test_insn_amdgpu_arches(arch, tmp_path):
    # s_endpgm (0xbf810000) has the same encoding in every gfx9 family.
    (r,) = insn_json(arch, "000081bf", tmp_path)
    assert r["valid"] and r["len"] == 4 and r["text"].strip().lower() == "s_endpgm"


def test_unknown_arch_lists_the_known_ones(tmp_path):
    r = pydyn("insn", "--arch", "gfx1250", "000081bf", outdir=tmp_path / "o", check=False)
    assert r.returncode != 0 and "unknown --arch gfx1250" in r.stderr and "gfx950" in r.stderr


@pytest.mark.parametrize("arch,hexs,text,cat,reads", GOLDEN)
def test_insn_goldens(arch, hexs, text, cat, reads, tmp_path):
    (r,) = insn_json(arch, hexs, tmp_path)
    assert r["valid"] and r["len"] == len(hexs) // 2 and r["cat"] == cat
    if text is not None:
        assert r["text"] == text
    if reads is not None:
        assert r["read"] == reads


def test_sticky_prefix_clean_on_master(tmp_path):
    # A rep prefix used to leak into the next instructions decoded by the same decoder; fixed by
    # dyninst c125715a8a (#2653), so a reused decoder now agrees with a fresh one.
    recs = insn_json("x86_64", "f3480fbcc7 4801c8 c3", tmp_path, "--check-context")
    assert [r["ctx"] for r in recs] == ["clean", "clean", "clean"]
    assert recs[1]["text"].startswith("add ")
    clean = insn_json("x86_64", "4801c8 c3", tmp_path, "--check-context")
    assert all(r["ctx"] == "clean" for r in clean)


def test_stream_stops_at_invalid(tmp_path):
    recs = insn_json("x86_64", "c5fdd7c8 c3", tmp_path)
    assert len(recs) == 1 and not recs[0]["valid"]


@needs_tb
def test_cfg_dump_deterministic(tmp_path):
    b = TB / "dyninstAPI/findMain/x86_64/dyn.pie.nostripped"
    r = pydyn("cfg", "repeat", str(b), "-n", "3", outdir=tmp_path / "o")
    assert r.returncode == 0 and "1 variant(s): 3/3" in r.stdout


@needs_tb
def test_multi_build_same_build_identical(tmp_path):
    b = TB / "dyninstAPI/findMain/x86_64/dyn.nopie.stripped"
    r = pydyn("cfg", "diff", "--dyninst", BASE, "--dyninst", BASE, str(b), outdir=tmp_path / "o")
    assert r.returncode == 0
    a, bb = [l for l in r.stdout.splitlines() if l.startswith(("# A:", "# B:"))]
    assert a.split("id=")[1].split()[0] == bb.split("id=")[1].split()[0]


@needs_build("edge-kind-2641")
def test_multi_build_edge_kind_ppc(tmp_path):
    r = pydyn("cfg", "diff", "--dyninst", BASE, "--dyninst", "edge-kind-2641", str(FIX / "cond.o"),
              outdir=tmp_path / "o")
    assert r.returncode == 1
    out = r.stdout
    assert "flag sources differ" in out
    assert "summary funcs +0 -0 ~1  blocks +0 -0 ~0  edges +0 -0 ~1" in out
    assert "~E 0x18 BRANCH sink flags cond->cond,interproc" in out   # beqlr: conditional return
    assert "cond_ctr" not in out and "uncond_ctr" not in out


@needs_build("edge-kind-2641")
def test_worker_refuses_mixed_libraries(tmp_path):
    """A worker of one build that finds another build's libparseAPI already mapped refuses to run."""
    import sys
    from pydyn import builds
    e = builds.ensure_entry(builds.resolve(BASE), quiet=True).path
    other = sorted(builds.resolve("edge-kind-2641").lib64.glob("libparseAPI.so.*"))
    job = tmp_path / "job.json"
    job.write_text(json.dumps({"kind": "info", "result": str(tmp_path / "r.json")}))
    env = dict(os.environ, PYTHONPATH="%s:%s" % (e / "python", ROOT / "python"), LD_PRELOAD=str(other[-1]))
    r = subprocess.run([sys.executable, "-m", "pydyn.worker", str(job)], env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    assert r.returncode != 0 and "BuildConflict" in r.stderr

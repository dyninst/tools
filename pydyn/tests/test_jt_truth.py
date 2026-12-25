"""jt --all / --truth: jump tables read from relocations, and Dyninst's tables graded against them."""

import json
import platform
import shutil
import subprocess

import pytest

from pydyn import jttruth
from pydyn.cli import _jt_by_jump

from test_integration import pydyn

x86_gcc = pytest.mark.skipif(platform.machine() != "x86_64" or not shutil.which("gcc"),
                             reason="needs gcc on x86_64")

# Two switches whose tables gcc puts back to back in .rodata; case 3 of f is a hole.
TWO = """
int g(int);
int f(int x){ switch(x){case 0:return g(1);case 1:return g(7);case 2:return g(3);case 4:return g(9);
                        case 5:return g(11);case 6:return g(2);default:return 0;} }
int h(int x){ switch(x){case 0:return g(21);case 1:return g(27);case 2:return g(23);case 3:return g(29);
                        case 4:return g(31);default:return 5;} }
"""


def _build(tmp_path, src=TWO, flags=("-fPIC", "-shared"), relocs=True):
    c = tmp_path / "jt.c"
    c.write_text(src)
    out = tmp_path / "jt.so"
    cmd = ["gcc", "-O2", *flags, str(c), "-o", str(out)] + (["-Wl,--emit-relocs"] if relocs else [])
    subprocess.run(cmd, check=True)
    return out


def _nm(path):
    out = subprocess.run(["nm", str(path)], stdout=subprocess.PIPE, universal_newlines=True, check=True).stdout
    return {l.split()[2]: int(l.split()[0], 16) for l in out.splitlines() if len(l.split()) == 3}


@x86_gcc
def test_truth_splits_adjacent_tables(tmp_path):
    so = _build(tmp_path)
    t = jttruth.truth_tables(so)
    assert len(t) == 2
    a, b = sorted(t)
    assert t[a]["end"] == b                     # back to back: the second base cuts the run
    assert [len(t[a]["slots"]), len(t[b]["slots"])] == [7, 5]
    sym = _nm(so)
    f_lo, h_lo = sym["f"], sym["h"]
    assert all(f_lo <= v < h_lo for v in t[a]["slots"].values())   # f's targets are in f
    assert all(v >= h_lo for v in t[b]["slots"].values())
    assert len(set(t[a]["slots"].values())) == 7   # six cases and the hole's default


@pytest.mark.skipif(platform.machine() != "x86_64" or not shutil.which("clang"), reason="needs clang on x86_64")
def test_truth_keeps_holes_past_the_last_function(tmp_path):
    """clang points the holes of an unreachable default one past the function's last byte; when
    that is the end of .text the slot still belongs to the table."""
    cases = (0, 1, 2, 4, 5, 6, 8, 9, 10, 12)
    # A different callee per case, or clang turns the switch into a table of values.
    src = ("".join("int g%d(int);" % c for c in cases) + "\nint last(int x){ switch(x){" +
           "".join("case %d: return g%d(x) + 1;" % (c, c) for c in cases) +
           "default: __builtin_unreachable();} }\n")
    c = tmp_path / "jt.c"
    c.write_text(src)
    so = tmp_path / "jt.so"
    subprocess.run(["clang", "-O2", "-fPIC", "-shared", str(c), "-o", str(so), "-Wl,--emit-relocs"], check=True)
    t = jttruth.truth_tables(so)
    assert [len(x["slots"]) for x in t.values()] == [13]


def test_grade_matches_a_table_that_starts_past_the_base():
    """Dyninst's tableStart is the lowest slot it read: a bound of [7, 18] starts 7 slots in."""
    truth = {0x100: {"slots": {0x100 + 4 * i: i for i in range(30)}, "refs": [0x10], "end": 0x100 + 120}}
    dyn = {0x11c: {"jump": "0x1", "fname": "fn", "slots": {0x11c: 7, 0x148: 18}}}
    v, = jttruth.grade(truth, dyn)
    assert (v["base"], v["grade"], v["dyn_n"], v["missing"]) == ("0x100", "under-read", 2, 28)


@x86_gcc
def test_truth_needs_relocations(tmp_path):
    so = _build(tmp_path, relocs=False)
    with pytest.raises(jttruth.TruthError, match="emit-relocs"):
        jttruth.truth_tables(so)


def test_grade_classes():
    truth = {0x100: {"slots": {0x100: 1, 0x104: 2, 0x108: 3}, "refs": [0x10]},
             0x200: {"slots": {0x200: 1, 0x204: 2}, "refs": [0x20]},
             0x300: {"slots": {0x300: 1, 0x304: 2}, "refs": [0x30]},
             0x400: {"slots": {0x400: 1}, "refs": [0x40]},
             0x500: {"slots": {0x500: 1, 0x504: 2}, "refs": [0x50]}}
    d = lambda slots: {"jump": "0x1", "fname": "fn", "slots": slots}
    dyn = {0x100: d({0x100: 1, 0x104: 2, 0x108: 3}),
           0x200: d({0x200: 1}),
           0x300: d({0x300: 1, 0x304: 2, 0x308: 9}),
           0x500: d({0x500: 1, 0x504: 7}),
           0x600: d({0x600: 1})}
    for t in truth.values():
        t["end"] = max(t["slots"]) + 4
    g = {v["base"]: v["grade"] for v in jttruth.grade(truth, dyn)}
    assert g == {"0x100": "exact", "0x200": "under-read", "0x300": "over-read", "0x400": "missed",
                 "0x500": "wrong-target", "0x600": "no-truth"}


def test_by_jump_compares_targets_not_order():
    a = [{"r": "JT", "key": "0x10", "jump": "0x10", "base": "0x100", "end": "0x108"},
         {"r": "JTE", "key": "0x10", "slot": "0x100", "trg": "0x20"},
         {"r": "JTE", "key": "0x10", "slot": "0x104", "trg": "0x30"},
         {"r": "JTUNRES", "jump": "0x40", "mem": False}]
    b = [a[0], a[2], a[1], {"r": "JTUNRES", "jump": "0x50", "mem": False}]
    ja, jb = _jt_by_jump(a), _jt_by_jump(b)
    assert ja["0x10"] == jb["0x10"]
    assert ja["0x40"] == "unresolved" and "0x40" not in jb and jb["0x50"] == "unresolved"


@pytest.mark.dyninst
@x86_gcc
def test_jt_truth_end_to_end(tmp_path):
    so = _build(tmp_path)
    r = pydyn("jt", str(so), "--truth", outdir=tmp_path / "o")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "truth: 2 relative jump tables, 12 slots" in r.stdout
    assert "exact 2, under-read 0, over-read 0, wrong-target 0, missed 0, no-truth 0" in r.stdout
    assert "without a table: " in r.stdout and " jmp *mem (PLT/GOT)" in r.stdout
    r = pydyn("jt", str(so), "--truth", "--json", outdir=tmp_path / "o")
    recs = [json.loads(l) for l in r.stdout.splitlines() if l.startswith("{")]
    assert sorted(v["grade"] for v in recs if v["r"] == "JTV") == ["exact", "exact"]
    assert sum(v["r"] == "JTE" for v in recs) == 12


@pytest.mark.dyninst
def test_jt_needs_jump_or_all(tmp_path):
    r = pydyn("jt", "/bin/true", outdir=tmp_path / "o")
    assert r.returncode != 0 and "give either --jump ADDR or --all" in r.stdout + r.stderr

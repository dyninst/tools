"""syms vars/funcs --sizes: symbol size next to Dyninst's type size, BPatch's size and the parsed extent."""

import json
import shutil
import subprocess

import pytest

from test_integration import pydyn

needs_gcc = pytest.mark.skipif(not shutil.which("gcc"), reason="needs gcc")

SRC = """
long counter = 5;
char buf[24];
struct pair { long a, b; } two = {1, 2};
int g(int);
int f(int x) { return g(x) + g(x + 1) + (int)counter; }
int main(void) { return f(buf[0]) + (int)two.b; }
int g(int x) { return x * 3; }
"""


def _build(tmp_path, debug):
    c = tmp_path / "v.c"
    c.write_text(SRC)
    out = tmp_path / ("v-g" if debug else "v-nog")
    subprocess.run(["gcc", "-O1", "-fno-inline", "-g" if debug else "-g0", str(c), "-o", str(out)], check=True)
    return out


def _recs(tmp_path, *args):
    r = pydyn("syms", *args, "--json", outdir=tmp_path / "o")
    assert r.returncode == 0, r.stdout + r.stderr
    return [json.loads(l) for l in r.stdout.splitlines() if l.startswith("{")]


def _by_name(recs, kind):
    return {n: r for r in recs if r["r"] == kind for n in r["names"]}


@needs_gcc
@pytest.mark.dyninst
@pytest.mark.parametrize("debug", [True, False])
def test_vars_sizes(tmp_path, debug):
    recs = _recs(tmp_path, "vars", "--sizes", str(_build(tmp_path, debug)))
    v = _by_name(recs, "GVAR")
    assert (v["counter"]["size"], v["counter"]["sec"]) == (8, ".data")
    assert (v["buf"]["size"], v["buf"]["sec"]) == (24, ".bss")
    assert v["two"]["size"] == 16
    bpatch = not any(r["r"] == "BPERR" for r in recs)
    for name in ("counter", "buf", "two"):
        r = v[name]
        if bpatch:
            assert "bsize" in r, r
        sizes = {r[k] for k in ("tsize", "bsize") if k in r}
        assert r["mismatch"] == bool(sizes - {r["size"]}), r
    if debug:
        # With DWARF every size agrees.
        assert v["counter"]["tsize"] == 8 and not v["counter"]["mismatch"]
        assert v["two"]["tsize"] == 16 and not v["two"]["mismatch"]


@needs_gcc
@pytest.mark.dyninst
def test_vars_mismatch_lists_only_mismatches(tmp_path):
    binary = str(_build(tmp_path, False))
    every = _recs(tmp_path, "vars", "--sizes", binary)
    only = _recs(tmp_path, "vars", "--mismatch", binary)
    want = [r for r in every if r.get("mismatch") or r["r"] == "BPERR"]
    assert only == want


@needs_gcc
@pytest.mark.dyninst
def test_funcs_parsed_extent(tmp_path):
    recs = _recs(tmp_path, "funcs", "--sizes", str(_build(tmp_path, True)))
    fs = _by_name(recs, "SF")
    for name in ("f", "g", "main"):
        r = fs[name]
        assert r["sec"] == ".text" and r["lo"] == r["a"], r
        assert r["span"] + r.get("tail", 0) == r["size"] and r["bytes"] <= r["span"] and not r["mismatch"], r
        assert r.get("tail_pad", True), r
    plain = _by_name(_recs(tmp_path, "funcs", str(_build(tmp_path, True))), "SF")
    assert "lo" not in plain["f"] and "mismatch" not in plain["f"]


@pytest.mark.dyninst
def test_sizes_needs_vars_or_funcs(tmp_path):
    r = pydyn("syms", "versions", "--sizes", "/bin/true", outdir=tmp_path / "o", check=False)
    assert r.returncode == 2 and "apply to the vars and funcs views" in r.stderr



# Three data symbols at one address with different sizes, like crtstuff's completed.N (1 byte)
# and __TMC_END__ (0). SymtabAPI keeps one Variable per (address, size).
SHARED_SRC = r"""
__asm__(".data\n.balign 8\n"
        ".globl zero\n.type zero, @object\n.size zero, 0\n"
        ".globl small\n.type small, @object\n.size small, 1\n"
        ".globl big\n.type big, @object\n.size big, 8\n"
        "zero:\nsmall:\nbig:\n.quad 7\n.text\n");
extern long big;
extern char small;
int main(void) { return (int)big + small; }
"""


@needs_gcc
@pytest.mark.dyninst
def test_vars_sharing_an_address_keep_their_own_sizes(tmp_path):
    c = tmp_path / "s.c"
    c.write_text(SHARED_SRC)
    out = tmp_path / "s"
    subprocess.run(["gcc", "-O1", str(c), "-o", str(out)], check=True)
    recs = _recs(tmp_path, "vars", "--sizes", str(out))
    rows = [r for r in recs if r["r"] == "GVAR" and {"zero", "small", "big"} & set(r["names"])]
    # One row each, same address, ordered by symbol size.
    assert [(r["names"], r["size"]) for r in rows] == [(["zero"], 0), (["small"], 1), (["big"], 8)], rows
    assert len({r["a"] for r in rows}) == 1
    zero, small, big = rows
    # Where Dyninst sizes untyped variables from their symbol (dyninst#2717), each row
    # shows its own variable's size, not whichever variable came first at the address.
    if big.get("bsize") == 8:
        assert small.get("bsize") == 1, rows
        assert zero.get("bsize") != 8, rows

"""Phase 4: rewrite spec, checkers, and BPatch rewrites of the tiny mutatees (tests/mutatees).

The integration tests check that each checker agrees with what the rewritten program does
when run. They do not hard-code the behaviour of one Dyninst version, so they hold before and
after fixes such as dyninst#2614 and #2577.
"""

import json
import platform
import re
import subprocess

import pytest

from conftest import ROOT, master_abi_only, needs_build, x86_liveness
from test_integration import FIX, pydyn
from pydyn import rwcheck, rwspec

MUT = ROOT / "tests" / "mutatees"
X86 = pytest.mark.skipif(platform.machine() != "x86_64", reason="x86_64 codegen")
A64 = pytest.mark.skipif(platform.machine() != "aarch64", reason="aarch64 codegen (aarch64 host)")


# ---------------------------------------------------------------- spec (pure Python)

def test_spec_parses_2596_style_call():
    s = rwspec.parse_snippet("check(id, id+0x100, id+0x200, id+0x300)")
    assert s["kind"] == "call" and s["sval"] == "check" and len(s["args"]) == 4
    assert s["args"][1] == {"kind": "op", "sval": "+", "args": [{"kind": "id"}, {"kind": "int", "ival": 256}]}


def test_spec_precedence_strings_params_counters():
    s = rwspec.parse_snippet('f(param0 + 2 * retval, "a\\"b"); counter n++')
    assert s["kind"] == "seq"
    call, incr = s["args"]
    add = call["args"][0]
    assert add["sval"] == "+" and add["args"][1]["sval"] == "*"
    assert add["args"][1]["args"][1] == {"kind": "retval"}
    assert call["args"][1] == {"kind": "str", "sval": 'a"b'}
    assert incr == {"kind": "incr", "sval": "n"}
    assert rwspec.strings_of(s) == ['a"b'] and rwspec.callees_of(s) == ["f"]


@pytest.mark.parametrize("bad", ["f(", "f(1,)", "1 +", "f(1) g(2)", '"open', "counter n"])
def test_spec_rejects(bad):
    with pytest.raises(rwspec.SpecError):
        rwspec.parse_snippet(bad)


def test_points():
    assert rwspec.parse_point("exit:re:^ba") == {"where": "exit", "func": "re:^ba"}
    assert rwspec.parse_point("addr:0x10@f") == {"where": "addr", "addr": 16, "func": "f"}
    for bad in ("foo", "entry:", "middle:f", "addr:zz", "entry:re:("):
        with pytest.raises(rwspec.SpecError):
            rwspec.parse_point(bad)
    with pytest.raises(rwspec.SpecError):
        rwspec.build(["entry:f"], [])


# ---------------------------------------------------------------- checkers (synthetic records)

def _ti(a, text, **kw):
    r = {"r": "TI", "fa": "0x10", "a": a, "text": text}
    r.update(kw)
    return r


def test_redzone_checker_needs_the_whole_case_c_shape():
    base = [{"r": "TOUT", "pic": False}]
    bad = base + [_ti("0x1", "cmp %eax,%ebx"), _ti("0x2", "push %rbx"), _ti("0x3", "mov 0x200100000,%rbx", imm64="0x200100000"),
                  _ti("0x4", "mov (%rbx),%eax"), _ti("0x5", "pop %rbx")]
    assert [f["a"] for f in rwcheck.redzone(bad)] == ["0x2"]
    skipped = base + [_ti("0x1", "lea -0x80(%rsp),%rsp")] + bad[2:]
    assert rwcheck.redzone(skipped) == []
    # A base tramp's register saves (push; movabs of a constant; push) are not case C.
    tramp = base + [_ti("0x1", "mov 0x18(%rsp),%rax"), _ti("0x2", "push %rax"),
                    _ti("0x3", "mov 0xbeefdead,%rax", imm64="0xbeefdead"), _ti("0x4", "push %rax"), _ti("0x5", "push %rbp")]
    assert rwcheck.redzone(tramp) == []


def test_far_ref_checker():
    recs = [{"r": "TOUT", "pic": True},
            {"r": "TSB", "fa": "0x10", "out_a": "0x1010", "trg": "0xa0300008", "form": "push-ret", "into_inst": False,
             "trg_shifted": "0xa0301008"},
            _ti("0x20", "mov $0x200fd8,%rax", mem=["abs:0x200fd8:mapped"]),
            _ti("0x28", "mov 0x5(%rip),%eax", mem=["rip:0xa0301000:mapped"]),
            _ti("0x30", "mov 0x5(%rip),%eax", mem=["rip:0x900000000:unmapped"])]
    msgs = [f["msg"] for f in rwcheck.far_ref(recs)]
    assert len(msgs) == 4
    assert "absolute 0xa0300008 (push-ret)" in msgs[0] and "0xa0301008" in msgs[1]
    assert "absolute memory address 0x200fd8" in msgs[2] and "unmapped 0x900000000" in msgs[3]
    recs[0]["pic"] = False   # absolute addresses are fine in a non-PIE executable
    assert len(rwcheck.far_ref(recs)) == 2


def test_spr_checker_2534_shapes():
    """Pre-#2534 tramp: SPR saves pushed with str w0,[sp,#-16]! then retval read at its fixed slot;
    a post-indexed push; fixed code saves the SPRs at fixed slots instead."""
    pre = [{"r": "TOUT", "pic": True}, _ti("0x0", "sub sp, sp, 0x310"),
           _ti("0x4", "mrs x0, nzcv"), _ti("0x8", "str w0, [sp, #0]", sp_wb=-16, wb="pre", load=False),
           _ti("0xc", "ldr x0, [sp, #210]", sp_off=528, load=True),
           _ti("0x10", "str x1, [sp], 0xfffffff0", sp_wb=-16, wb="post", load=False),
           _ti("0x14", "ldr x1, [sp], 0x10", sp_wb=16, wb="post", load=True),
           _ti("0x18", "ldr w0, [sp], 0x10", sp_wb=16, wb="post", load=True),
           _ti("0x1c", "msr nzcv, x0"), _ti("0x20", "add sp, sp, 0x310")]
    msgs = [f["msg"] for f in rwcheck.spr(pre)]
    assert len(msgs) == 2, msgs
    assert "frame slot [sp, #528] read while SP is moved by -16" in msgs[0]
    assert "post-indexed push" in msgs[1]
    fixed = [pre[0], pre[1], pre[2], _ti("0x8", "str w0, [sp, #0]", sp_off=0, load=False), pre[4],
             _ti("0x10", "str x1, [sp, #0]", sp_wb=-16, wb="pre", load=False), pre[6],
             _ti("0x18", "ldr w0, [sp, #0]", sp_off=0, load=True), pre[8], pre[9]]
    assert rwcheck.spr(fixed) == []


def test_spr_and_args_checkers():
    recs = [{"r": "TOUT", "pic": True},
            _ti("0x1", "mrs x9, fpcr"), _ti("0x2", "sub sp, sp, #0x20"), _ti("0x3", "mov x0, x1"),
            _ti("0x4", "mov x2, x3"), _ti("0x5", "blr x4", cat="call", callee="check"),
            _ti("0x6", "add sp, sp, #0x10")]
    spr = rwcheck.spr(recs)
    assert {f["severity"] for f in spr} == {"error", "warn"}
    assert any("fpcr: 1 mrs vs 0 msr" in f["msg"] for f in spr)
    assert any("net -16" in f["msg"] for f in spr)
    args = rwcheck.args(recs, nargs={"check": 4})
    assert len(args) == 1 and "x0-x3 written: x0 x2" in args[0]["msg"]
    good = recs[:3] + [_ti("0x3", "mov x%d, #1" % i) for i in range(4)] + [recs[5]]
    assert rwcheck.args(good, nargs={"check": 4}) == []


def test_strconst_checker(tmp_path):
    i, o = tmp_path / "in", tmp_path / "out"
    i.write_bytes(b"\0" * 64)
    o.write_bytes(b"\0" * 8 + b"msg\0" * 3)
    f = rwcheck.strconst([], strings=["msg"], out_path=str(o), in_path=str(i), npoints={"msg": 3})
    assert f[0]["severity"] == "error" and "3 copies added for 3 uses" in f[0]["msg"]
    o.write_bytes(b"msg\0")
    assert rwcheck.strconst([], strings=["msg"], out_path=str(o), in_path=str(i))[0]["severity"] == "info"


# ---------------------------------------------------------------- rewrites (need a BPatch build)

@pytest.fixture(scope="module")
def mut(tmp_path_factory):
    d = tmp_path_factory.mktemp("mut")
    subprocess.run(["nice", "-n", "10", str(MUT / "build.sh"), str(d)], check=True, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE)
    return d


def _rw(tmp_path, *args, check=True):
    return pydyn("rewrite", *args, outdir=tmp_path / "o", check=check)


@pytest.mark.dyninst
def test_rewrite_m1_runs_and_strconst_matches_code(tmp_path, mut):
    out = tmp_path / "m1.rw"
    r = _rw(tmp_path, str(mut / "m1"), "-o", str(out), "--lib", str(mut / "libcheck.so"),
            "--at", "entry:re:^(foo|bar|baz)$", "--call", "check(id, id+0x100, id+0x200, id+0x300)",
            "--at", "exit:re:^(foo|bar|baz)$", "--call", 'logmsg("leaving")',
            "--run", "--tramps", "--check", "strconst")
    assert "wrote %s (6 points" % out in r.stdout, r.stdout + r.stderr
    assert "run m1.rw: exit 0" in r.stdout and "libcheck: 18 calls, ok" in r.stdout
    assert len(re.findall(r"^function (foo|bar|baz) 0x[0-9a-f]+.*: springboard (jmp|b) ", r.stdout, re.M)) == 3
    m = re.search(r"'leaving': (\d+) cop(?:y|ies) added for 3 uses", r.stdout)
    copies = int(m.group(1))
    assert copies == out.read_bytes().count(b"leaving\0")
    assert copies == 1 or copies % 3 == 0   # 1 with #2614; before it 6 per use (x86_64), 3 (aarch64)
    assert (r.returncode == 1) == (copies > 1)


@X86
@pytest.mark.dyninst
def test_rewrite_far_library_checker_agrees_with_run(tmp_path, mut):
    """#2577 B: a far-ref error iff the program using the rewritten library crashes."""
    r = _rw(tmp_path, str(mut / "libfar.so"), "-o", str(tmp_path / "libfar.so.rw"), "--at", "entry:far_get",
            "--call", "counter hits++", "--run-exe", str(mut / "far_main"), "--tramps", "--check", "far-ref")
    assert "function far_get 0x" in r.stdout, r.stdout + r.stderr
    errs = int(re.search(r"checks far-ref: (\d+) error", r.stdout).group(1))
    crashed = "run far_main: signal 11" in r.stdout
    assert crashed == (errs > 0), r.stdout
    if crashed:
        assert "springboard jumps to absolute" in r.stdout and "gdb| #0" in r.stdout
    else:
        assert "far_get(1) = 8" in r.stdout


@X86
@pytest.mark.dyninst
def test_run_exe_refuses_a_program_whose_rpath_wins(tmp_path, mut):
    exe = tmp_path / "far_main.rpath"
    subprocess.run(["gcc", "-o", str(exe), str(MUT / "far_main.c"), "-L" + str(mut), "-lfar",
                    "-Wl,--disable-new-dtags,-rpath," + str(mut)], check=True)
    r = _rw(tmp_path, str(mut / "libfar.so"), "-o", str(tmp_path / "libfar.so.rw"), "--at", "entry:far_get",
            "--call", "counter hits++", "--run-exe", str(exe), check=False)
    assert r.returncode not in (0, 1) and "not the rewritten" in r.stderr and "DT_RPATH" in r.stderr


@X86
@pytest.mark.dyninst
def test_rewrite_fpr_tramp_save_agrees_with_run(tmp_path, mut):
    """The tramp listing saves xmm2 (f's third argument) exactly when the run keeps it."""
    r = _rw(tmp_path, str(mut / "fpr"), "-o", str(tmp_path / "fpr.rw"), "--lib", str(mut / "libclob.so"),
            "--at", "entry:f", "--call", "clob()", "--run", "--tramps", "--tramp-lines", "200")
    saves_xmm2 = bool(re.search(r"movdqa %xmm2,0x20\(%rax\)|fxsave", r.stdout))
    ok = "f(1,2,3) = 17" in r.stdout
    assert ok == saves_xmm2, r.stdout


@X86
@pytest.mark.dyninst
def test_rewrite_redzone_checker_agrees_with_run(tmp_path, mut):
    """#2577 A: an unprotected case-C push iff the -O0 leaf misbehaves (hangs, as in test1_20)."""
    r = _rw(tmp_path, str(mut / "redzone"), "-o", str(tmp_path / "redzone.rw"), "--at", "entry:leaf",
            "--call", "counter hits++", "--run", "--run-timeout", "20", "--tramps", "--check", "redzone")
    errs = int(re.search(r"checks redzone: (\d+) error", r.stdout).group(1))
    good = "run redzone.rw: exit 0" in r.stdout
    if "springboard trap (int3)" in r.stdout and "run redzone.rw: signal 5" in r.stdout:
        # Since dyninst e509e9bdfe a far springboard in a rewrite takes 27 bytes; leaf's entry block
        # has 20, so it gets an int3, and the rewritten program stops on it with SIGTRAP.
        pytest.xfail("trap springboard at leaf is not redirected in the rewritten program (SIGTRAP)")
    assert good == (errs == 0), r.stdout
    if not good:
        assert "push %rbx ; mov 0x200100000,%rbx" in r.stdout


@pytest.mark.dyninst
def test_insn_text_pc_relative_targets(tmp_path):
    r = pydyn("insn", "--arch", "x86_64", "4c8d15daffffff 8b05ebffffff", outdir=tmp_path / "o")
    assert "lea 0xffffffda(%rip),%r10  # 0xffffffffffffffe1" in r.stdout
    assert "mov 0xffffffeb(%rip),%eax  # 0xfffffffffffffff8" in r.stdout


@A64
@pytest.mark.dyninst
def test_a64_2596_args_checker_agrees_with_run(tmp_path, mut):
    """#2596: two calls in one snippet; the second must get its arguments in x0-x3."""
    spec = "check(id, id+0x100, id+0x200, id+0x300); check(id, id+0x100, id+0x200, id+0x300)"
    r = _rw(tmp_path, str(mut / "m1"), "-o", str(tmp_path / "m1.rw"), "--lib", str(mut / "libcheck.so"),
            "--at", "entry:foo", "--call", spec, "--run", "--tramps", "--check", "args")
    assert r.stdout.count("; -> check") == 2, r.stdout
    errs = int(re.search(r"checks args: (\d+) error", r.stdout).group(1))
    ok = "run m1.rw: exit 0" in r.stdout and "libcheck: 6 calls, ok" in r.stdout
    assert ok == (errs == 0), r.stdout


@A64
@pytest.mark.dyninst
def test_a64_2534_spr_checker_agrees_with_run(tmp_path, mut):
    """#2534: every register saved (--no-liveness); the exit snippet must see answer's value."""
    r = _rw(tmp_path, str(mut / "spr"), "-o", str(tmp_path / "spr.rw"), "--no-liveness", "--at", "exit:answer",
            "--call", "record(retval, 0x0040000000000007)", "--run", "--tramps", "--tramp-lines", "400",
            "--check", "spr")
    assert "mrs x0, fpcr" in r.stdout and "msr fpcr, x0" in r.stdout, r.stdout
    errs = int(re.search(r"checks spr: (\d+) error", r.stdout).group(1))
    ok = "answer 124 seen 124 marker 0x40000000000007" in r.stdout and "run spr.rw: exit 0" in r.stdout
    assert ok == (errs == 0), r.stdout


# ------------------------------------------------------------------ dyninst#2535 (LivenessSet ABI)

@pytest.mark.dyninst
@x86_liveness
@master_abi_only
def test_x86_traps_master_rules_on_master(tmp_path):
    r = pydyn("live", str(FIX / "x86_traps.yaml"), "--check", outdir=tmp_path / "o")
    assert r.returncode == 0 and " 0 mismatches" in r.stdout, r.stdout


@pytest.mark.dyninst
@master_abi_only
def test_liveset_rules_refused_on_master_abi(tmp_path):
    r = pydyn("live", str(FIX / "x86_traps.yaml"), "--check", "--rules", "liveset-2535", outdir=tmp_path / "o",
              check=False)
    assert r.returncode != 0 and "need a Dyninst with registers/LivenessSet.h" in r.stderr


@pytest.mark.dyninst
@needs_build("liveness-set-2535")
def test_liveset_rules_match_2535(tmp_path):
    """The #2535 build agrees with the liveset-2535 rules; master's rules differ only at traps and MMX."""
    for fx in ("x86_traps.yaml", "x86_live.yaml", "x86_condtail.yaml", "a64_cbz.yaml", "ppc_cond.yaml",
               "a64_svc.yaml", "ppc_sc.yaml"):
        r = pydyn("live", str(FIX / fx), "--check", "--rules", "liveset-2535", "--dyninst", "liveness-set-2535",
                  outdir=tmp_path / "o")
        assert r.returncode == 0 and " 0 mismatches" in r.stdout, (fx, r.stdout, r.stderr[-400:])
    r = pydyn("live", str(FIX / "x86_traps.yaml"), "--check", "--dyninst", "liveness-set-2535", "--max", "0",
              outdir=tmp_path / "o")
    assert r.returncode == 1 and "8 mismatches in 4 functions" in r.stdout

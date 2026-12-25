"""Phase 3: liveness (Dyninst vs reference), ipa-ra audit, ABI, slice, jt. Read-only installs."""

import json

import pytest

from conftest import ROOT, HOST_ARCH, master_abi_only, needs_tb, needs_build, x86_liveness
from test_integration import FIX, TB, pydyn

pytestmark = pytest.mark.dyninst
STAT = TB / "dyninstAPI/findMain/x86_64/stat.pie.nostripped"


def _json(r):
    return [json.loads(l) for l in r.stdout.splitlines() if l.startswith("{")]


@x86_liveness
def test_live_why_tail_call(tmp_path):
    r = pydyn("live", str(FIX / "x86_live.yaml"), "--addr", "0x1012", "--why", "--reg", "rdi", "--reg", "rbp",
              outdir=tmp_path / "o")
    assert r.returncode == 0 and "agree" in r.stdout
    assert "rdi    LIVE  tail-call at 0x1013 (jmp 0x1020): call-read | return-read" in r.stdout
    assert "rbp" not in r.stdout.split("ref:")[1].splitlines()[0]   # popped before the jmp


@x86_liveness
def test_live_check_fixtures_agree(tmp_path):
    for fx in ("x86_live.yaml", "x86_condtail.yaml"):
        r = pydyn("live", str(FIX / fx), "--check", outdir=tmp_path / "o")
        assert r.returncode == 0 and " 0 mismatches" in r.stdout, r.stdout


@x86_liveness
def test_rules_switch_shows_2625(tmp_path):
    r = pydyn("live", str(FIX / "x86_condtail.yaml"), "--addr", "0x2000", "--rules", "tailcall-2625", "--json",
              "--reg", "rsi", outdir=tmp_path / "o")
    live = [x for x in _json(r) if x["r"] == "LIVE"][0]
    assert r.returncode == 1 and live["only_ref"] == ["rsi"] and live["dyninst"] == []


@x86_liveness
@needs_build("tailcall-liveness-2625")
def test_rules_match_their_build(tmp_path):
    """The reference reproduces the #2625 build exactly under its rules (and the base build under master's)."""
    r = pydyn("live", str(FIX / "x86_condtail.yaml"), "--check", "--rules", "tailcall-2625",
              "--dyninst", "tailcall-liveness-2625", outdir=tmp_path / "o")
    assert r.returncode == 0 and " 0 mismatches" in r.stdout


@x86_liveness
@needs_tb
def test_live_check_binary_and_shared_analyzer(tmp_path):
    r = pydyn("live", str(STAT), "--check", outdir=tmp_path / "o")
    assert r.returncode == 0 and "310548 points, 0 mismatches" in r.stdout
    r = pydyn("live", str(STAT), "--check", "--shared-analyzer", "--max", "0", outdir=tmp_path / "o")
    assert "310548 points" in r.stdout and "analyzer=shared" in r.stdout


@master_abi_only
@pytest.mark.skipif(HOST_ARCH.startswith("ppc"), reason="uses a ppc fixture")
def test_cross_arch_liveness_refused(tmp_path):
    r = pydyn("live", str(FIX / "ppc_cond.yaml"), "--addr", "0x14", outdir=tmp_path / "o", check=False)
    assert r.returncode == 2 and "needs a Dyninst built for ppc64" in r.stderr


@x86_liveness
def test_ipa_ra_skips_syscalls(tmp_path):
    r = pydyn("live", str(FIX / "x86_live.yaml"), "--audit-ipa-ra", outdir=tmp_path / "o")
    assert r.returncode == 0 and "audited 1 call sites, 0 rely" in r.stdout


@x86_liveness
def test_abi_dump_and_vs(tmp_path):
    r = pydyn("live", "--abi", "x86_64", "--json", outdir=tmp_path / "o")
    sets = {x["set"]: x["regs"] for x in _json(r) if x["r"] == "ABI"}
    # The six integer argument registers; since dyninst#2535 the set also holds rax (the vector
    # register count for varargs), r10 (static chain) and the vector argument registers.
    assert {"rdi", "rsi", "rdx", "rcx", "r8", "r9"} <= set(sets["param"])
    saved = tmp_path / "abi.json"
    saved.write_text(r.stdout)
    same = pydyn("live", "--abi", "x86_64", "--vs", str(saved), outdir=tmp_path / "o")
    assert same.returncode == 0
    recs = _json(r)
    for x in recs:
        if x["r"] == "ABI" and x["set"] == "param":
            x["regs"].remove("r8")
    saved.write_text("".join(json.dumps(x) + "\n" for x in recs))
    diff = pydyn("live", "--abi", "x86_64", "--vs", str(saved), outdir=tmp_path / "o")
    assert diff.returncode == 1 and "-r8" in diff.stdout


@needs_tb
def test_slice_stops(tmp_path):
    r = pydyn("slice", str(STAT), "--addr", "0x8acb", "--json", outdir=tmp_path / "o")
    recs = _json(r)
    nodes = {x["a"] for x in recs if x["r"] == "SN"}
    stops = {x["a"]: x["reason"] for x in recs if x["r"] == "SSTOP"}
    assert {"0x8ac4", "0x8ac8", "0x8acb"} <= nodes
    assert stops["0x8abd"].startswith("no inputs")
    assert any(x["r"] == "SD" and x["cb"] == "followCallBackward" for x in recs)


@needs_tb
def test_jt_view_and_filtered_log(tmp_path):
    r = pydyn("jt", str(STAT), "--jump", "0x8acb", "--log-lines", "500", outdir=tmp_path / "o")
    out = r.stdout
    assert "table [0xa0020, 0xa0040) stride=4 read=4 zext=False entries=8" in out
    assert "next table starts at 0xa0040" in out and "OVERLAPS" not in out
    assert out.count("    slot 0xa00") == 8
    assert "Apply indirect control flow analysis at 8acb for function handle_amd" in out
    assert "0x98acb" not in out                                     # whole-token match only
    kept = int(out.split("lines kept")[0].rsplit(":", 1)[1])
    assert 0 < kept <= 5000
    log = list((tmp_path / "o").glob("*.jt-8acb.log"))[0]
    assert log.stat().st_size < 2 * 1024 * 1024


@needs_tb
def test_jt_without_a_table(tmp_path):
    """A direct jump has no table: the JTNONE record and the out-edges are separate JSON lines."""
    r = pydyn("jt", str(STAT), "--jump", "0x8ae4", "--no-log", "--no-slice", outdir=tmp_path / "o")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "no resolved jump table at 0x8ae4 (block " in r.stdout and "in handle_amd); out-edges:" in r.stdout
    assert "  edge " in r.stdout and "0x8aae" in r.stdout

def test_insn_assign_probe_reports(tmp_path):
    """--check-context compares an operator=-reused Instruction with a copy for every instruction."""
    r = pydyn("insn", "--arch", "x86_64", "85ff 740a", "--check-context", "--json", outdir=tmp_path / "o")
    recs = [x for x in _json(r) if x.get("a") in ("0x0", "0x2")]
    assert len(recs) == 2 and all(x.get("assign") in ("clean", "stale") for x in recs), r.stdout

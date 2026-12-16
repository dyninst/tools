"""Byte-fixture loader (DESIGN.md §7.8), pure Python."""

import pytest

from conftest import ROOT
from pydyn import fixtures


def _w(tmp_path, text):
    p = tmp_path / "f.yaml"
    p.write_text(text)
    return p


def test_load_ppc_fixture_matches_cond_o():
    fx = fixtures.load(ROOT / "tests/fixtures/ppc_cond.yaml")
    assert fx["arch"] == "ppc64le" and fx["base"] == 0
    assert fx["funcs"] == [["cond_ctr", 0], ["cond_lr", 0x14], ["uncond_ctr", 0x24]]
    assert fx["hex"] == ("0000232ca603897c2004824c010060382000804e0000232c2000824d020060382000804e"
                         "a603897c2004804e")


def test_gaps_zero_filled_and_base(tmp_path):
    fx = fixtures.load(_w(tmp_path, 'arch: x86\nbase: 0x10\nfuncs: {f: 0x12}\ncode: {0x12: "c3", 0x14: "90"}\n'))
    assert fx["arch"] == "i386" and fx["base"] == 0x10 and fx["hex"] == "0000c30090"


@pytest.mark.parametrize("text,msg", [
    ('arch: x86_64\nfuncs: {f: 0}\ncode: {0: 20008040}\n', "quoted"),
    ('arch: x86_64\nfuncs: {f: 0}\ncode: {0: "c"}\n', "even run"),
    ('arch: x86_64\nfuncs: {f: 9}\ncode: {0: "c3"}\n', "outside"),
    ('arch: x86_64\nfuncs: {f: 0}\ncode: {0: "c3c3", 1: "c3"}\n', "overlap"),
    ('arch: x86_64\nbase: 4\nfuncs: {f: 4}\ncode: {0: "c3"}\n', "below base"),
    ('arch: x86_64\nfuncs: {}\ncode: {0: "c3"}\n', "funcs"),
    ('funcs: {f: 0}\n', "needs at least"),
])
def test_rejects(tmp_path, text, msg):
    with pytest.raises(fixtures.FixtureError) as e:
        fixtures.load(_w(tmp_path, text))
    assert msg in str(e.value)

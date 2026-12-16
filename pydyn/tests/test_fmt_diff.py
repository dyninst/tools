"""Canonical format and diff algebra (DESIGN.md §6), pure Python."""

import random

from pydyn import diff, fmt_cfg

RECS = [
    {"r": "F", "a": "0x10", "name": "f", "ret": "RETURN", "src": "HINT", "nblk": 2, "nexit": 1, "njt": 1},
    {"r": "F", "a": "0x40", "name": "g", "ret": "NORETURN", "src": "RT", "nblk": 1, "nexit": 1, "njt": 0},
    {"r": "B", "a": "0x10", "end": "0x18", "last": "0x14", "nf": 1, "f": "0x10"},
    {"r": "B", "a": "0x18", "end": "0x20", "last": "0x1c", "nf": 1, "f": "0x10"},
    {"r": "B", "a": "0x40", "end": "0x44", "last": "0x40", "nf": 1, "f": "0x40"},
    {"r": "E", "src": "0x14", "sb": "0x10", "kind": "BRANCH", "dflags": ["cond"], "trg": "0x18", "type": "cond_taken", "f": "0x10"},
    {"r": "E", "src": "0x14", "sb": "0x10", "kind": "FALLTHROUGH", "dflags": ["cond", "nt"], "trg": "0x18", "type": "cond_not_taken", "f": "0x10"},
    {"r": "E", "src": "0x1c", "sb": "0x18", "kind": "BRANCH", "dflags": ["ind"], "trg": "sink", "type": "indirect", "f": "0x10", "jt": "0x1c"},
    {"r": "E", "src": "0x1c", "sb": "0x18", "kind": "BRANCH", "dflags": ["tail", "interproc"], "trg": "0x40", "type": "direct", "f": "0x10"},
    {"r": "J", "a": "0x1c", "base": "0x100", "end": "0x108", "stride": 4, "rsize": 4, "zext": 1, "n": 2, "f": "0x10",
     "entries": [["0x100", "0x18"], ["0x104", "0x40"]]},
    {"r": "X", "a": "0x40", "bytes": "c5fd", "f": "0x40", "where": "last"},
]


def test_total_order_under_shuffle(tmp_path):
    h = fmt_cfg.write_text(tmp_path / "a.cfg", {"build": "x"}, RECS)
    for seed in range(5):
        r = list(RECS)
        random.Random(seed).shuffle(r)
        assert fmt_cfg.write_text(tmp_path / ("s%d.cfg" % seed), {"build": "x"}, r) == h
        assert (tmp_path / ("s%d.cfg" % seed)).read_text() == (tmp_path / "a.cfg").read_text()


def test_round_trip_and_tail_marker(tmp_path):
    fmt_cfg.write_text(tmp_path / "a.cfg", {"build": "x", "timing": {"parse": "1s"}}, RECS)
    meta, body = fmt_cfg.read_text(tmp_path / "a.cfg")
    assert meta["build"] == "x" and "timing" not in meta
    assert any(" tail?,interproc " in l for l in body)   # derived tail is marked as a guess
    for line in body:
        diff.parse_line(line)


def _body(recs):
    return fmt_cfg.record_lines(recs)


def test_diff_identity_and_inverse():
    b = _body(RECS)
    d = diff.CfgDiff({}, {}, b, b)
    assert d.identical
    m = [dict(r) for r in RECS]
    m[3] = dict(m[3], end="0x1e", last="0x1a")           # resized block
    del m[8]                                             # removed edge
    m.append({"r": "E", "src": "0x1a", "sb": "0x18", "kind": "RET", "dflags": ["interproc"], "trg": "sink",
              "type": "ret", "f": "0x10"})
    d1 = diff.CfgDiff({}, {}, b, _body(m))
    d2 = diff.CfgDiff({}, {}, _body(m), b)
    s1, s2 = d1.summary, d2.summary
    for k in s1:
        assert s1[k]["+"] == s2[k]["-"] and s1[k]["-"] == s2[k]["+"] and s1[k]["~"] == s2[k]["~"]
    assert s1["B"]["~"] == 1 and s1["E"]["-"] == 1 and s1["E"]["+"] == 1
    assert "0x10" in d1.groups and not d1.identical


def test_flags_common_vs_native():
    a = [dict(r) for r in RECS]
    b = [dict(r) for r in RECS]
    for r in b:
        if r["r"] == "E":
            r["pflags"] = r["dflags"] + (["tail"] if r["src"] == "0x14" and r["kind"] == "BRANCH" else [])
    common = diff.CfgDiff({}, {}, _body(a), _body(b), flags="common")
    assert common.identical
    both = [dict(r) for r in b]
    both[5] = dict(both[5], pflags=["cond"])
    c2 = diff.CfgDiff({}, {}, _body(b), _body(both), flags="common")
    assert c2.identical and c2.pf_only == 1
    n2 = diff.CfgDiff({}, {}, _body(b), _body(both), flags="native")
    assert not n2.identical


def test_sym_keys_survive_relocation():
    moved = []
    for r in RECS:
        r = dict(r)
        for k in ("a", "end", "last", "f", "src", "sb", "trg", "jt", "base"):
            if k in r and r[k] != "sink" and not (r["r"] == "F" and k == "src"):
                r[k] = hex(int(r[k], 16) + 0x1000)
        if "entries" in r:
            r["entries"] = [[hex(int(s, 16) + 0x1000), hex(int(t, 16) + 0x1000)] for s, t in r["entries"]]
        moved.append(r)
    a = fmt_cfg.record_lines(RECS, key="sym")
    b = fmt_cfg.record_lines(moved, key="sym")
    assert a == b
    assert diff.CfgDiff({}, {}, fmt_cfg.record_lines(RECS), fmt_cfg.record_lines(moved)).summary["F"]["+"] == 2

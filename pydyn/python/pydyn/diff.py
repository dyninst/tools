"""CFG diff over canonical text dumps: pydyn-cfgdiff/1 (DESIGN.md §6.5). Pure Python."""

import json
from collections import OrderedDict, defaultdict
from typing import Dict, List, Optional, Tuple

from . import fmt_cfg

KINDS = ("F", "B", "E", "J", "X")


def _kv(tokens: List[str]) -> Dict[str, str]:
    out = {}
    for t in tokens:
        k, sep, v = t.partition("=")
        if sep:
            out[k] = v
    return out


def parse_line(line: str):
    """-> (type, key, fields, owner)"""
    t = line.split()
    typ = t[0]
    if typ == "F":
        tail = t[-5:]
        name = " ".join(t[2:-5])
        fields = _kv(tail)
        fields["name"] = name
        return typ, t[1], fields, t[1]
    if typ == "B":
        fields = _kv(t[3:])
        fields["end"] = t[2]
        return typ, t[1], fields, fields.get("f", "?")
    if typ == "E":
        fields = _kv(t[5:])
        fields["flags"] = t[3]
        return typ, (t[1], t[2], t[4]), fields, fields.get("f", "?")
    if typ == "J":
        kv = [x for x in t[2:] if "=" in x]
        ents = " ".join(x for x in t[2:] if "=" not in x)
        fields = _kv(kv)
        fields["entries"] = ents
        return typ, t[1], fields, fields.get("f", "?")
    if typ == "X":
        fields = _kv(t[3:])
        return typ, (t[1], t[2]), fields, fields.get("f", "?")
    raise ValueError("bad record: " + line)


def index(body: List[str], use_pk: bool = False):
    idx = {k: OrderedDict() for k in KINDS}
    for line in body:
        typ, key, fields, owner = parse_line(line)
        if use_pk and typ == "E" and "pk" in fields:
            key = (key[0], fields["pk"], key[2])
        d = idx[typ]
        k = key
        n = 1
        while k in d:  # duplicate keys (e.g. duplicate edges) stay distinct
            n += 1
            k = (key, n) if not isinstance(key, tuple) else key + ("#%d" % n,)
        d[k] = (fields, owner, line)
    return idx


def _cmp_fields(typ: str, fa: dict, fb: dict, flags: str):
    ignore = set()
    pf_only = False
    if typ == "E":
        if flags == "common":
            ignore.update(("pf", "pk"))
            if "pf" in fa and "pf" in fb and fa["pf"] != fb["pf"]:
                pf_only = True
        else:  # native: parser flags when both sides have them
            if "pf" in fa and "pf" in fb:
                ignore.add("flags")
            else:
                ignore.update(("pf", "pk"))
    changed = {k: (fa.get(k), fb.get(k)) for k in set(fa) | set(fb)
               if k not in ignore and fa.get(k) != fb.get(k)}
    return changed, pf_only


class CfgDiff:
    def __init__(self, meta_a: dict, meta_b: dict, body_a: List[str], body_b: List[str], flags: str = "common",
                 label_a: str = "A", label_b: str = "B"):
        self.meta_a, self.meta_b = meta_a, meta_b
        self.flags = flags
        self.label_a, self.label_b = label_a, label_b
        both_parser = "edge_kind_v2" in meta_a.get("features", "") and "edge_kind_v2" in meta_b.get("features", "")
        self.use_pk = flags == "native" and both_parser
        ia, ib = index(body_a, self.use_pk), index(body_b, self.use_pk)
        self.summary = {k: {"+": 0, "-": 0, "~": 0} for k in KINDS}
        self.pf_only = 0
        self.groups = defaultdict(list)  # owner -> [(sign, typ, line or change)]
        self.fnames = {}
        for typ in KINDS:
            a, b = ia[typ], ib[typ]
            if typ == "F":
                for k, v in list(a.items()) + list(b.items()):
                    self.fnames.setdefault(k, v[0].get("name", "?"))
            for k, (fa, oa, la) in a.items():
                if k not in b:
                    self.summary[typ]["-"] += 1
                    self.groups[oa].append(("-", typ, la))
                else:
                    fb, ob, lb = b[k]
                    changed, pf_only = _cmp_fields(typ, fa, fb, flags)
                    if pf_only:
                        self.pf_only += 1
                    if changed:
                        self.summary[typ]["~"] += 1
                        desc = " ".join("%s %s->%s" % (f, x, y) for f, (x, y) in sorted(changed.items()))
                        keytxt = " ".join(k) if isinstance(k, tuple) else k
                        self.groups[ob].append(("~", typ, "%s %s %s" % (typ, keytxt, desc)))
            for k, (fb, ob, lb) in b.items():
                if k not in a:
                    self.summary[typ]["+"] += 1
                    self.groups[ob].append(("+", typ, lb))

    @property
    def identical(self) -> bool:
        return not any(v for s in self.summary.values() for v in s.values())

    def side_label(self, meta: dict, name: str) -> str:
        keys = ["file", "build", "id", "dyninst_src", "threads", "aslr", "edge_flags", "install_stale"]
        return "# %s: " % name + " ".join("%s=%s" % (k, meta[k]) for k in keys if k in meta)

    def text(self, stat_only: bool = False) -> str:
        out = ["# pydyn-cfgdiff/1 flags=%s" % self.flags,
               self.side_label(self.meta_a, self.label_a), self.side_label(self.meta_b, self.label_b)]
        if self.meta_a.get("id") and self.meta_a.get("id") == self.meta_b.get("id") and \
                self.meta_a.get("build") != self.meta_b.get("build"):
            out.append("# note: both sides have the same install identity")
        if self.meta_a.get("edge_flags") != self.meta_b.get("edge_flags"):
            out.append("# note: flag sources differ (A=%s B=%s); compared with --flags %s"
                       % (self.meta_a.get("edge_flags"), self.meta_b.get("edge_flags"), self.flags))
        s = self.summary
        names = {"F": "funcs", "B": "blocks", "E": "edges", "J": "jt", "X": "invalid"}
        out.append("summary " + "  ".join("%s +%d -%d ~%d" % (names[k], s[k]["+"], s[k]["-"], s[k]["~"])
                                          for k in KINDS))
        if self.pf_only:
            out.append("parser-flag-only differences (ignored under --flags common): %d" % self.pf_only)
        if stat_only:
            return "\n".join(out) + "\n"

        def gkey(item):
            owner, ch = item
            try:
                a = int(owner, 16)
            except ValueError:
                a = 0
            return (-len(ch), a, owner)

        for owner, ch in sorted(self.groups.items(), key=gkey):
            name = self.fnames.get(owner, "?")
            fsign = "~"
            own_f = [c for c in ch if c[1] == "F" and c[0] in "+-"]
            if own_f:
                fsign = own_f[0][0]
            out.append("%sF %s %s (%d changes)" % (fsign, owner, name, len(ch)))
            order = {"F": 0, "B": 1, "E": 2, "J": 3, "X": 4}
            for sign, typ, line in sorted(ch, key=lambda c: (order[c[1]], c[2], c[0])):
                out.append("  %s%s" % (sign, line))
        return "\n".join(out) + "\n"

    def to_json(self) -> dict:
        return {"schema": "pydyn.cfgdiff/1", "flags": self.flags, "a": self.meta_a, "b": self.meta_b,
                "summary": self.summary, "pf_only": self.pf_only,
                "funcs": [{"key": o, "name": self.fnames.get(o, "?"),
                           "changes": [{"sign": s, "r": t, "line": l} for s, t, l in ch]}
                          for o, ch in sorted(self.groups.items())]}


def diff_files(path_a, path_b, flags: str = "common", label_a: str = "A", label_b: str = "B") -> CfgDiff:
    ma, ba = fmt_cfg.read_text(path_a)
    mb, bb = fmt_cfg.read_text(path_b)
    if ma.get("key", "addr") != mb.get("key", "addr"):
        raise ValueError("dumps use different --key (%s vs %s)" % (ma.get("key"), mb.get("key")))
    return CfgDiff(ma, mb, ba, bb, flags=flags, label_a=label_a, label_b=label_b)

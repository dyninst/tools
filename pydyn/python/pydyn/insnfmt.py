"""Text rendering of instruction reports (DESIGN.md §7.2), incl. the x86 prefix row."""

from typing import Dict, List

LEGACY = {"f0": "LOCK", "f2": "REPNZ/BND", "f3": "REP", "2e": "CS", "36": "SS", "3e": "DS", "26": "ES",
          "64": "FS", "65": "GS", "66": "OPSIZE", "67": "ADDRSIZE"}


def x86_prefixes(hexbytes: str) -> List[str]:
    """Prefix bytes as encoded, independent of what the decoder made of them."""
    out = []
    b = [hexbytes[i:i + 2] for i in range(0, len(hexbytes), 2)]
    i = 0
    while i < len(b) and b[i] in LEGACY:
        out.append("%s(%s)" % (b[i], LEGACY[b[i]]))
        i += 1
    if i < len(b):
        v = int(b[i], 16)
        if 0x40 <= v <= 0x4f:
            bits = "".join(n for n, m in (("W", 8), ("R", 4), ("X", 2), ("B", 1)) if v & m)
            out.append("%s(REX%s)" % (b[i], "." + bits if bits else ""))
        elif b[i] in ("c4", "c5"):
            out.append("%s(VEX%d)" % (b[i], 3 if b[i] == "c4" else 2))
        elif b[i] == "62":
            out.append("62(EVEX?)")
    return out


def render(recs: List[dict], arch: str = "", verbose: bool = True) -> str:
    lines = []
    for r in recs:
        if r.get("r") != "I":
            continue
        sp = " ".join(r["bytes"][i:i + 2] for i in range(0, len(r["bytes"]), 2))
        if not r.get("valid"):
            lines.append("%-12s %-30s <invalid> (decoder reports len=%d)" % (r["a"], sp, r.get("len", 0)))
            continue
        lines.append("%-12s %-30s %-40s len=%d cat=%s" % (r["a"], sp, r["text"], r["len"], r["cat"]))
        if verbose:
            ops = "  ".join("[%d] %s %s%s%s" % (i, o["text"] or "?", ("R" if o["r"] else "") + ("W" if o["w"] else ""),
                                                " imp" if o["imp"] else "", " mem" if (o["rm"] or o["wm"]) else "")
                            for i, o in enumerate(r.get("ops", [])))
            lines.append("    operands: " + ops)
            lines.append("    read:  %s   (implicit: %s)" % (", ".join(r["read"]) or "-", ", ".join(r["read_imp"]) or "-"))
            lines.append("    write: %s   (implicit: %s)" % (", ".join(r["write"]) or "-", ", ".join(r["write_imp"]) or "-"))
            lines.append("    mem: read=%d write=%d  cft: %s" % (r["rmem"], r["wmem"], r["cft"] or "-"))
            if arch in ("x86_64", "i386", "x86"):
                lines.append("    prefixes(x86): %s   decoder mnemonic: %s"
                             % (" ".join(x86_prefixes(r["bytes"])) or "-", r["mnem"]))
        if "ctx" in r:
            if r["ctx"] == "clean":
                lines.append("    decoder-context: clean")
            else:
                lines.append("    decoder-context: LEAK (after %s): stream=%r fresh=%r"
                             % (r.get("prev") or "-", r["text"], r.get("fresh_text")))
    return "\n".join(lines) + "\n"


def compare_table(per_build: Dict[str, List[dict]], diff_only: bool = False) -> str:
    """One row per address, one column per build (multi-build insn, DESIGN.md §7.9)."""
    labels = list(per_build)
    by_addr = {}
    for lab, recs in per_build.items():
        for r in recs:
            if r.get("r") == "I":
                by_addr.setdefault(int(r["a"], 16), {})[lab] = r
    out = ["# pydyn-insncmp/1 " + " ".join("%s=%s" % (chr(65 + i), l) for i, l in enumerate(labels))]
    ndiff = 0

    def sig(r):
        if not r:
            return None
        return (r.get("valid"), r.get("len"), r.get("text"), tuple(r.get("read", [])), tuple(r.get("write", [])),
                r.get("cat"))

    for a in sorted(by_addr):
        row = by_addr[a]
        sigs = {lab: sig(row.get(lab)) for lab in labels}
        differs = len(set(sigs.values())) > 1
        ndiff += differs
        if diff_only and not differs:
            continue
        any_r = next(iter(row.values()))
        out.append("%s %s %s" % ("!" if differs else " ", hex(a), any_r["bytes"]))
        for i, lab in enumerate(labels):
            r = row.get(lab)
            if not r:
                out.append("    %s: <absent>" % chr(65 + i))
            elif not r.get("valid"):
                out.append("    %s: <invalid>" % chr(65 + i))
            else:
                out.append("    %s: %-36s len=%d read=%s write=%s" % (chr(65 + i), r["text"], r["len"],
                                                                     ",".join(r["read"]), ",".join(r["write"])))
    out.append("summary: %d instructions, %d differ" % (len(by_addr), ndiff))
    return "\n".join(out) + "\n"

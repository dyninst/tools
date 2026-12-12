"""Hand-encoded byte fixtures (DESIGN.md §7.8): YAML in, an in-memory CodeSource in the worker.

    # pydyn-fixture/1
    arch: ppc64le            # any name `pydyn insn --arch` takes
    base: 0x0                # optional; lowest address (default: lowest code address)
    funcs: {cond_lr: 0x14}   # one parse hint per function
    code:                    # address: "hex bytes" (spaces allowed); gaps are zero-filled
      0x14: "0000232c 2000824d"

Hex strings must be quoted: YAML reads bare 20008040 as a number.
"""

import hashlib
import re
from pathlib import Path

SUFFIXES = (".yaml", ".yml")
MAX_SIZE = 1 << 20


class FixtureError(ValueError):
    pass


def is_fixture(p) -> bool:
    return Path(p).suffix in SUFFIXES


def _hex(v, where):
    if not isinstance(v, str):
        raise FixtureError("%s: hex bytes must be a quoted string (got %r)" % (where, v))
    h = re.sub(r"\s+", "", v)
    if len(h) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", h):
        raise FixtureError("%s: not an even run of hex digits: %r" % (where, v))
    return bytes.fromhex(h)


def _addr(v, where):
    if isinstance(v, bool) or not isinstance(v, (int, str)):
        raise FixtureError("%s: bad address %r" % (where, v))
    try:
        return int(v, 0) if isinstance(v, str) else int(v)
    except ValueError:
        raise FixtureError("%s: bad address %r" % (where, v))


def load(path) -> dict:
    """-> {"arch", "base", "hex", "funcs": [[name, addr]], "sha256"}"""
    import yaml  # only fixture users need pyyaml
    path = Path(path)
    raw = path.read_bytes()
    try:
        y = yaml.safe_load(raw)
    except yaml.YAMLError as e:
        raise FixtureError("%s: %s" % (path, e))
    if not isinstance(y, dict) or "arch" not in y or "funcs" not in y:
        raise FixtureError("%s: needs at least arch, funcs and code (or bytes)" % path)
    chunks = []
    if "code" in y:
        if not isinstance(y["code"], dict):
            raise FixtureError("%s: code must map address -> hex string" % path)
        for k, v in y["code"].items():
            chunks.append((_addr(k, "%s: code key" % path), _hex(v, "%s: code[%s]" % (path, k))))
    if "bytes" in y:
        chunks.append((_addr(y.get("base", 0), "%s: base" % path), _hex(y["bytes"], "%s: bytes" % path)))
    if not chunks:
        raise FixtureError("%s: no code" % path)
    chunks.sort()
    base = _addr(y["base"], "%s: base" % path) if "base" in y else chunks[0][0]
    if chunks[0][0] < base:
        raise FixtureError("%s: code at %#x is below base %#x" % (path, chunks[0][0], base))
    end = max(a + len(b) for a, b in chunks)
    if end - base > MAX_SIZE:
        raise FixtureError("%s: fixture spans %d bytes (max %d)" % (path, end - base, MAX_SIZE))
    buf = bytearray(end - base)
    last_end = base
    for a, b in chunks:
        if a < last_end:
            raise FixtureError("%s: code chunks overlap at %#x" % (path, a))
        buf[a - base:a - base + len(b)] = b
        last_end = a + len(b)
    funcs = []
    if not isinstance(y["funcs"], dict) or not y["funcs"]:
        raise FixtureError("%s: funcs must map name -> address" % path)
    for name, a in y["funcs"].items():
        fa = _addr(a, "%s: funcs[%s]" % (path, name))
        if not base <= fa < end:
            raise FixtureError("%s: function %s at %#x is outside the code" % (path, name, fa))
        funcs.append([str(name), fa])
    funcs.sort(key=lambda f: f[1])
    from .cli import ARCH_ALIASES
    arch = ARCH_ALIASES.get(str(y["arch"]), str(y["arch"]))
    return {"arch": arch, "base": base, "hex": bytes(buf).hex(), "funcs": funcs,
            "sha256": hashlib.sha256(raw).hexdigest()}

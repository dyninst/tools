"""Rewrite spec language (DESIGN.md §7.7), parsed here and built into BPatch snippets in C++.

Points:   entry:FUNC | exit:FUNC | call:FUNC | addr:0xA[@FUNC]
          FUNC is a name or re:REGEX.
Snippets: expr (';' expr)*
          expr   := term (('+' | '-') term)*
          term   := factor ('*' factor)*
          factor := INT | "string" | id | retval | paramN | NAME '(' [expr (',' expr)*] ')'
                    | '(' expr ')' | counter NAME '++'
`id` is a per-point number, assigned in insertion order (functions by address, then points).
"""

import re
from typing import List

TOKEN = re.compile(r"""\s*(?:
    (?P<str>"(?:[^"\\]|\\.)*")
  | (?P<int>0[xX][0-9a-fA-F]+|\d+)
  | (?P<name>[A-Za-z_][A-Za-z_0-9]*)
  | (?P<op>\+\+|[-+*(),;])
)""", re.X)


class SpecError(ValueError):
    pass


def _tokens(s: str):
    pos = 0
    out = []
    s = s.rstrip()
    while pos < len(s):
        m = TOKEN.match(s, pos)
        if not m or m.end() == pos:
            raise SpecError("cannot parse %r at column %d: %r" % (s, pos + 1, s[pos:pos + 10]))
        kind = m.lastgroup
        out.append((kind, m.group(kind)))
        pos = m.end()
    return out


class _Parser:
    def __init__(self, text):
        self.text = text
        self.t = _tokens(text)
        self.i = 0

    def peek(self, val=None):
        if self.i >= len(self.t):
            return None
        k, v = self.t[self.i]
        return v if val is None else (v == val)

    def take(self, val=None):
        if self.i >= len(self.t):
            raise SpecError("unexpected end of %r" % self.text)
        k, v = self.t[self.i]
        if val is not None and v != val:
            raise SpecError("expected %r in %r, got %r" % (val, self.text, v))
        self.i += 1
        return k, v

    def seq(self):
        items = [self.expr()]
        while self.peek(";"):
            self.take(";")
            if self.peek() is None:
                break
            items.append(self.expr())
        if self.peek() is not None:
            raise SpecError("trailing %r in %r" % (self.peek(), self.text))
        return items[0] if len(items) == 1 else {"kind": "seq", "args": items}

    def expr(self):
        node = self.term()
        while self.peek() in ("+", "-"):
            _, op = self.take()
            node = {"kind": "op", "sval": op, "args": [node, self.term()]}
        return node

    def term(self):
        node = self.factor()
        while self.peek("*"):
            self.take("*")
            node = {"kind": "op", "sval": "*", "args": [node, self.factor()]}
        return node

    def factor(self):
        k, v = self.take()
        if k == "int":
            return {"kind": "int", "ival": int(v, 0)}
        if k == "str":
            return {"kind": "str", "sval": bytes(v[1:-1], "utf-8").decode("unicode_escape")}
        if v == "(":
            e = self.expr()
            self.take(")")
            return e
        if k != "name":
            raise SpecError("unexpected %r in %r" % (v, self.text))
        if v == "id":
            return {"kind": "id"}
        if v == "retval":
            return {"kind": "retval"}
        m = re.fullmatch(r"param(\d+)", v)
        if m:
            return {"kind": "param", "ival": int(m.group(1))}
        if v == "counter":
            _, name = self.take()
            self.take("++")
            return {"kind": "incr", "sval": name}
        self.take("(")
        args = []
        if not self.peek(")"):
            args.append(self.expr())
            while self.peek(","):
                self.take(",")
                args.append(self.expr())
        self.take(")")
        return {"kind": "call", "sval": v, "args": args}


def parse_snippet(text: str) -> dict:
    return _Parser(text).seq()


def parse_point(text: str) -> dict:
    where, sep, rest = text.partition(":")
    if not sep or where not in ("entry", "exit", "call", "addr"):
        raise SpecError("point must be entry:FUNC, exit:FUNC, call:FUNC or addr:0xA[@FUNC]: %r" % text)
    if where == "addr":
        a, _, f = rest.partition("@")
        try:
            addr = int(a, 0)
        except ValueError:
            raise SpecError("bad address in %r" % text)
        return {"where": "addr", "addr": addr, "func": f or "re:."}
    if not rest:
        raise SpecError("missing function in %r" % text)
    if rest.startswith("re:"):
        try:
            re.compile(rest[3:])
        except re.error as e:
            raise SpecError("bad regex in %r: %s" % (text, e))
    return {"where": where, "func": rest}


def strings_of(node: dict) -> List[str]:
    out = []
    if node.get("kind") == "str":
        out.append(node["sval"])
    for a in node.get("args", []):
        out.extend(strings_of(a))
    return out


def callees_of(node: dict) -> List[str]:
    out = [node["sval"]] if node.get("kind") == "call" else []
    for a in node.get("args", []):
        out.extend(callees_of(a))
    return out


def build(at: List[str], calls: List[str]) -> List[dict]:
    if len(at) != len(calls):
        raise SpecError("each --at needs one --call (got %d --at, %d --call)" % (len(at), len(calls)))
    pts = []
    for a, c in zip(at, calls):
        p = parse_point(a)
        p["snip"] = parse_snippet(c)
        p["text"] = "%s -> %s" % (a, c)
        pts.append(p)
    return pts

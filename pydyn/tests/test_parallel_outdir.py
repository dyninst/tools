"""Parallel pydyn runs into one --outdir: binaries with the same basename share a file tag, so
each run must read its own output, never the other run's (or a half-written job file)."""

import json
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

from test_integration import pydyn

needs_gcc = pytest.mark.skipif(not shutil.which("gcc"), reason="needs gcc")


@needs_gcc
@pytest.mark.dyninst
def test_same_basename_in_parallel(tmp_path):
    bins = []
    for d in ("a", "b"):
        (tmp_path / d).mkdir()
        c = tmp_path / d / "x.c"
        c.write_text("long only_in_%s = 1;\nint main(void) { return (int)only_in_%s; }\n" % (d, d))
        subprocess.run(["gcc", "-O1", str(c), "-o", str(tmp_path / d / "x")], check=True)
        bins.append((d, tmp_path / d / "x"))
    outdir = tmp_path / "o"

    def one(item):
        d, b = item
        r = pydyn("syms", "vars", "--json", str(b), outdir=outdir)
        names = {n for l in r.stdout.splitlines() if l.startswith("{")
                 for n in json.loads(l).get("names", [])}
        return d, r.returncode, r.stderr, names

    # A few rounds: one clean round does not show the race is gone.
    results = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        for _ in range(3):
            results += list(ex.map(one, bins * 8))
    for d, rc, err, names in results:
        assert rc == 0, err
        other = "b" if d == "a" else "a"
        assert "only_in_" + d in names and "only_in_" + other not in names, (d, sorted(names))
    # Every run moved its private files to the tagged names.
    assert not [p.name for p in outdir.iterdir() if ".run-" in p.name]

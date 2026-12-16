"""Selector resolution, identity and the build cache (DESIGN.md §9.4), against a fake workspace root."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import ROOT, make_install
from pydyn import builds


# ---------------------------------------------------------------- resolution

def test_resolve_ws_alias_path_variant(fake_dyn):
    make_install(fake_dyn, "master")
    make_install(fake_dyn, "master", "install-i386")
    make_install(fake_dyn, "pr-foo")
    make_install(fake_dyn, "pr-gpu", "install-amdgpu")
    (builds.PYDYN_HOME / "builds.toml").write_text('ek = "pr-foo"  # alias\n[aliases]\nek2 = "pr-foo"\n')

    assert builds.resolve("master", dyn_root=fake_dyn).prefix == (fake_dyn / "master/install").resolve()
    assert builds.resolve("master-i386", dyn_root=fake_dyn).prefix.name == "install-i386"
    assert builds.resolve("ek", dyn_root=fake_dyn).label == "pr-foo"
    assert builds.resolve("ek2", dyn_root=fake_dyn).label == "pr-foo"
    assert builds.resolve("pr-gpu:amdgpu", dyn_root=fake_dyn).prefix.name == "install-amdgpu"
    p = builds.resolve(str(fake_dyn / "pr-foo/install/lib64/cmake/Dyninst"), dyn_root=fake_dyn)
    assert p.prefix == (fake_dyn / "pr-foo/install").resolve()
    outside = make_install(fake_dyn.parent / "elsewhere", "mydyn", "install-dbg")
    assert builds.resolve(str(outside), dyn_root=fake_dyn).label == "mydyn:dbg"
    here = builds.resolve(".", dyn_root=fake_dyn, cwd=fake_dyn / "pr-foo" / "install")
    assert here.label == "pr-foo"
    labels = [i.label for i in builds.list_installs(fake_dyn)]
    assert labels == ["master", "master:i386", "pr-foo", "pr-gpu:amdgpu"]


def test_resolve_default_and_env(fake_dyn, monkeypatch):
    make_install(fake_dyn, "master")
    make_install(fake_dyn, "pr-foo")
    with pytest.raises(builds.SelectorError) as e:
        builds.resolve(None, dyn_root=fake_dyn)
    assert "no Dyninst install selected" in str(e.value)
    monkeypatch.setenv("Dyninst_DIR", str(fake_dyn / "pr-foo/install/lib64/cmake/Dyninst"))
    assert builds.resolve(None, dyn_root=fake_dyn).label == "pr-foo"
    (builds.PYDYN_HOME / "builds.toml").write_text('[settings]\ndefault = "master"\n')
    assert builds.resolve(None, dyn_root=fake_dyn).label == "master"
    monkeypatch.setenv("PYDYN_DYNINST", "pr-foo")
    assert builds.resolve(None, dyn_root=fake_dyn).label == "pr-foo"


def test_per_host_settings(fake_dyn, monkeypatch):
    (builds.PYDYN_HOME / "builds.toml").write_text(
        '[settings]\ncache_dir = "/c/all"\n[settings.nodea]\ncache_dir = "/c/a"\n[aliases]\nx = "y"\n')
    monkeypatch.delenv("PYDYN_CACHE", raising=False)
    monkeypatch.setenv("PYDYN_HOST", "nodea")
    assert builds.setting("cache_dir") == "/c/a" and builds.cache_root() == Path("/c/a/nodea")
    monkeypatch.setenv("PYDYN_HOST", "nodeb")
    assert builds.setting("cache_dir") == "/c/all"
    assert builds.load_aliases() == {"x": "y"}


def test_resolve_host_suffix(fake_dyn):
    (builds.PYDYN_HOME / "builds.toml").write_text('[settings]\nshared_root_hosts = ["nodea", "nodeb"]\n')
    make_install(fake_dyn, "pr-foo", "install-nodea1")
    inst = builds.resolve("pr-foo", dyn_root=fake_dyn, h="nodea1")
    assert inst.prefix.name == "install-nodea1"
    with pytest.raises(builds.SelectorError):
        builds.resolve("pr-foo", dyn_root=fake_dyn, h="otherhost")


def test_resolve_missing_and_incomplete(fake_dyn):
    make_install(fake_dyn, "pr-edge-kind")
    with pytest.raises(builds.SelectorError) as e:
        builds.resolve("pr-edge-kin", dyn_root=fake_dyn)
    assert "nearest: pr-edge-kind" in str(e.value) and "never builds Dyninst" in str(e.value)
    p = make_install(fake_dyn, "pr-broken")
    (p / "lib64/libparseAPI.so.13.0.0").unlink()
    with pytest.raises(builds.SelectorError) as e:
        builds.resolve("pr-broken", dyn_root=fake_dyn)
    assert "incomplete" in str(e.value)


# ---------------------------------------------------------------- identity

def _id(inst):
    return builds.identity(inst, check_changing=False)


def test_identity_sensitivity(fake_dyn, monkeypatch, tmp_path):
    p = make_install(fake_dyn, "w")
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.cpp").write_text("int a;\n")
    monkeypatch.setattr(builds, "SRC_DIR", src)
    inst = builds.resolve("w", dyn_root=fake_dyn)
    base = _id(inst)

    hdr = p / "include/dyninstversion.h"
    st = hdr.stat()
    os.utime(str(hdr), (st.st_atime, st.st_mtime + 5))            # mtime only: same content
    assert _id(inst).id == base.id
    hdr.write_text(hdr.read_text() + "//x\n")                      # one header byte
    h1 = _id(inst).id
    assert h1 != base.id
    lib = p / "lib64/libparseAPI.so.13.0.0"
    lib.write_bytes(lib.read_bytes() + b"!")                       # one lib byte
    h2 = _id(inst).id
    assert h2 != h1
    (src / "a.cpp").write_text("int b;\n")                         # pydyn native source
    h3 = _id(inst).id
    assert h3 != h2
    (fake_dyn / "w/build").mkdir()                                 # compiler from the install's CMakeCache
    (fake_dyn / "w/build/CMakeCache.txt").write_text("CMAKE_CXX_COMPILER:FILEPATH=/usr/bin/c++\n")
    ident = _id(inst)
    assert ident.compiler_source == "install-cmakecache"
    (fake_dyn / "w/build/CMakeCache.txt").write_text("CMAKE_CXX_COMPILER:FILEPATH=%s\n" % sys.executable)
    assert _id(inst).id != ident.id


def test_identity_refuses_changing_install(fake_dyn):
    make_install(fake_dyn, "fresh", age_s=0)
    inst = builds.resolve("fresh", dyn_root=fake_dyn)
    with pytest.raises(builds.InstallChanging):
        builds.identity(inst)


# ---------------------------------------------------------------- cache build / concurrency

STUB = r'''
import json, os, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from pydyn import builds
root = Path(sys.argv[2])
class FakeIdent:
    id = "f" * 64; id12 = id[:12]; entry_name = "fake-" + id12
    labels = {}; env = {}
    def __init__(self, inst): self.install = inst
    def to_json(self): return {"id": self.id, "label": "fake", "install": str(self.install.prefix)}
builds.identity = lambda inst, **kw: FakeIdent(inst)
def fake_build(ident, tmp, jobs, keep):
    tmp.mkdir(parents=True)
    with open(root / "builds.count", "a") as f:
        f.write("%d\n" % os.getpid())
    time.sleep(float(sys.argv[4]))
    if sys.argv[5] == "race":       # another builder publishes first
        (tmp.parent / ident.entry_name).mkdir()
        (tmp.parent / ident.entry_name / "IDENTITY.json").write_text(json.dumps(ident.to_json()))
    (tmp / "inuse").mkdir()
builds._build = fake_build
inst = builds.Install("x", "fake", Path(sys.argv[3]))
e = builds.ensure_entry(inst, quiet=True)
print(e.path)
'''


def _stub(tmp_path, fake_dyn, n, sleep="0.5", mode="normal"):
    make_install(fake_dyn, "w")
    script = tmp_path / "stub.py"
    script.write_text(STUB)
    env = dict(os.environ)
    procs = [subprocess.Popen([sys.executable, str(script), str(ROOT / "python"), str(tmp_path),
                               str(fake_dyn / "w/install"), sleep, mode], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=env, universal_newlines=True) for _ in range(n)]
    outs = [p.communicate(timeout=120) for p in procs]
    assert all(p.returncode == 0 for p in procs), [o[1] for o in outs]
    return [o[0].strip() for o in outs]


def test_concurrent_resolution_builds_once(tmp_path, fake_dyn):
    paths = _stub(tmp_path, fake_dyn, 6)
    assert len(set(paths)) == 1
    assert len((tmp_path / "builds.count").read_text().split()) == 1
    cache = Path(os.environ["PYDYN_CACHE"]) / "testhost"
    assert not list(cache.glob("*.tmp-*"))


def test_rename_race_keeps_one_entry(tmp_path, fake_dyn):
    paths = _stub(tmp_path, fake_dyn, 1, sleep="0", mode="race")
    cache = Path(os.environ["PYDYN_CACHE"]) / "testhost"
    assert Path(paths[0]).exists()
    assert not list(cache.glob("*.tmp-*"))


def test_dead_tmp_is_cleaned(fake_dyn):
    cache = builds.cache_root()
    cache.mkdir(parents=True)
    dead = cache / "x-123456789abc.tmp-999999"
    dead.mkdir()
    acts = builds.gc(dry_run=True)
    assert any("dead build dir" in a for a in acts) and dead.exists()
    builds.gc(dry_run=False, opportunistic=True)
    assert not dead.exists()


# ---------------------------------------------------------------- gc

def _entry(cache, name, install, size=1000, inuse_pid=None, age_days=0):
    d = cache / name
    (d / "inuse").mkdir(parents=True)
    (d / "IDENTITY.json").write_text(json.dumps({"id": name[-12:] + "0" * 52, "label": name, "install": str(install)}))
    (d / "blob").write_bytes(b"x" * size)
    if inuse_pid:
        (d / "inuse" / str(inuse_pid)).touch()
    t = time.time() - age_days * 86400
    os.utime(str(d / "IDENTITY.json"), (t, t))
    return d


def test_gc_rules(fake_dyn, monkeypatch):
    inst = make_install(fake_dyn, "w")
    cache = builds.cache_root()
    cache.mkdir(parents=True)
    monkeypatch.setattr(builds, "identity",
                        lambda i, **kw: type("I", (), {"id": "c" * 12 + "0" * 52})())
    cur = _entry(cache, "w-cccccccccccc", inst)
    sup1 = _entry(cache, "w-aaaaaaaaaaaa", inst, age_days=1)
    sup2 = _entry(cache, "w-bbbbbbbbbbbb", inst, age_days=2)
    busy = _entry(cache, "w-dddddddddddd", inst, inuse_pid=os.getpid(), age_days=3)
    orphan = _entry(cache, "gone-eeeeeeeeeeee", fake_dyn / "gone/install")
    old = _entry(cache, "w-ffffffffffff", inst, age_days=90)

    acts = builds.gc()                     # dry run by default
    assert acts and all(a.startswith("would remove") for a in acts)
    assert all(d.exists() for d in (cur, sup1, sup2, busy, orphan, old))

    builds.gc(dry_run=False, keep=1)
    assert cur.exists() and sup1.exists() and busy.exists()
    assert not sup2.exists() and not orphan.exists() and not old.exists()
    assert (cache / "gc.log").exists()

    builds.gc(dry_run=False, keep=0, max_size="1")
    assert busy.exists(), "gc must never remove an entry in use"
    assert not cur.exists() or not sup1.exists()


def test_gc_stays_in_cache_dir(fake_dyn):
    cache = builds.cache_root()
    cache.mkdir(parents=True)
    outside = cache.parent / "keepme"
    outside.mkdir()
    builds.gc(dry_run=False, keep=0, older_than_days=0, max_size="1")
    assert outside.exists()


def test_install_for_another_arch_is_refused(tmp_path, monkeypatch):
    lib = tmp_path / "inst" / "lib"
    lib.mkdir(parents=True)
    hdr = bytearray(64)
    hdr[:6] = b"\x7fELF\x02\x01"
    hdr[18:20] = (21 if builds.platform.machine() != "ppc64le" else 183).to_bytes(2, "little")
    (lib / "libdyninstAPI.so").write_bytes(bytes(hdr))
    inst = builds.Install(selector="other", label="other", prefix=tmp_path / "inst")
    with pytest.raises(builds.SelectorError, match="not for this host"):
        builds.check_install_arch(inst)
    hdr[18:20] = {"x86_64": 62, "aarch64": 183, "ppc64le": 21}.get(builds.platform.machine(), 0).to_bytes(2, "little")
    (lib / "libdyninstAPI.so").write_bytes(bytes(hdr))
    builds.check_install_arch(inst)  # this host's own: accepted

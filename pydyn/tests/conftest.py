import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import ro_snapshot  # noqa: E402

# ---------------------------------------------------------------- test configuration
#
# PYDYN_TEST_BASE      the Dyninst build the integration tests use (an alias from builds.toml, an
#                      install prefix or a Dyninst_DIR); default "master" if that alias exists,
#                      else pydyn's default selection ($Dyninst_DIR, settings.default).
# PYDYN_TEST_BINARIES  a checkout of the Dyninst test binaries; tests that need it skip without.
# PYDYN_RO_TREES       ':'-separated paths that must not change during the session (installs).
# Tests that compare against a specific PR build use the aliases edge-kind-2641 (dyninst#2641),
# tailcall-liveness-2625 (#2625) and liveness-set-2535 (#2535) when builds.toml defines them,
# and skip otherwise.

from pydyn import builds  # noqa: E402


def _resolves(sel):
    try:
        builds.resolve(sel)
        return True
    except Exception:
        return False


def _pick_base():
    if os.environ.get("PYDYN_TEST_BASE"):
        return os.environ["PYDYN_TEST_BASE"]
    if "master" in builds.load_aliases() or _resolves("master"):
        return "master"
    return builds.default_selector() or "master"


BASE = _pick_base()
HAVE_BASE = _resolves(BASE)
# Builds with dyninst#2535's LivenessSet ABI analyze every architecture and use other liveness rules.
BASE_LIVENESS_SET = HAVE_BASE and (builds.resolve(BASE).prefix / "include/registers/LivenessSet.h").exists()
master_abi_only = pytest.mark.skipif(BASE_LIVENESS_SET, reason="base build has the #2535 ABI")
# With master's ABI, liveness works only for the host's own architecture.
import platform  # noqa: E402
HOST_ARCH = platform.machine()
x86_host = pytest.mark.skipif(HOST_ARCH != "x86_64", reason="needs an x86_64 host")
x86_liveness = pytest.mark.skipif(HOST_ARCH != "x86_64" and not BASE_LIVENESS_SET,
                                  reason="x86_64 liveness needs an x86_64 host or a #2535-ABI build")
TB = Path(os.environ.get("PYDYN_TEST_BINARIES", "/nonexistent-test-binaries")).expanduser()
needs_tb = pytest.mark.skipif(not TB.is_dir(), reason="set PYDYN_TEST_BINARIES to the Dyninst test binaries")


def needs_build(alias):
    return pytest.mark.skipif(not _resolves(alias), reason="no build for alias %r in builds.toml" % alias)


def pytest_collection_modifyitems(config, items):
    if HAVE_BASE:
        return
    skip = pytest.mark.skip(reason="no Dyninst install: set PYDYN_TEST_BASE, Dyninst_DIR or builds.toml")
    for it in items:
        if "dyninst" in it.keywords:
            it.add_marker(skip)


# Trees pydyn must never write to (DESIGN.md §9.4.7).
RO_TREES = [p for p in os.environ.get("PYDYN_RO_TREES", "").split(":") if p]


@pytest.fixture(scope="session", autouse=True)
def read_only_guard():
    before = ro_snapshot.snap(RO_TREES)
    yield
    after = ro_snapshot.snap(RO_TREES)
    assert before == after, "a read-only Dyninst tree changed during the test session"


@pytest.fixture
def fake_dyn(tmp_path, monkeypatch):
    """A fake workspace root with a private cache and config, so tests never touch the real ones."""
    root = tmp_path / "dyn"
    root.mkdir()
    monkeypatch.setenv("PYDYN_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("PYDYN_CONFIG", str(tmp_path / "home" / "builds.toml"))
    monkeypatch.delenv("PYDYN_DYNINST", raising=False)
    monkeypatch.delenv("Dyninst_DIR", raising=False)
    monkeypatch.delenv("PYDYN_DYN_ROOT", raising=False)
    monkeypatch.setenv("PYDYN_HOST", "testhost")
    monkeypatch.setenv("PYDYN_DYNENV", str(tmp_path / "no-env-script.sh"))
    from pydyn import builds
    monkeypatch.setattr(builds, "DYNENV", tmp_path / "no-env-script.sh")
    monkeypatch.setattr(builds, "PYDYN_HOME", tmp_path / "home")
    (tmp_path / "home").mkdir()
    return root


def make_install(root: Path, ws: str, name: str = "install", ver=(13, 0, 0), age_s: int = 3600) -> Path:
    p = root / ws / name
    (p / "lib64/cmake/Dyninst").mkdir(parents=True)
    (p / "lib64/cmake/Dyninst/DyninstConfig.cmake").write_text("# fake\n")
    (p / "include").mkdir()
    (p / "include/dyninstversion.h").write_text(
        "#define DYNINST_MAJOR_VERSION %d\n#define DYNINST_MINOR_VERSION %d\n#define DYNINST_PATCH_VERSION %d\n" % ver)
    (p / "lib64/libparseAPI.so.13.0.0").write_bytes(b"\x7fELF fake")
    old = os.path.getmtime(str(p)) - age_s
    for dp, _d, files in os.walk(str(p)):
        for f in files:
            os.utime(os.path.join(dp, f), (old, old))
    return p

"""Dyninst build selector, install identity and the per-host build cache (DESIGN.md §9.4).

Nothing here writes outside the cache (settings.cache_dir/<host>/) and the user's --outdir:
installs and Dyninst workspaces are read only (§9.4.7).
"""

import difflib
import fcntl
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

PYDYN_HOME = Path(os.environ.get("PYDYN_HOME", Path(__file__).resolve().parents[2]))
SRC_DIR = PYDYN_HOME / "src"
CHANGING_WINDOW_S = 60


# ---------------------------------------------------------------- configuration
#
# builds.toml (see builds.toml.example) is looked up as $PYDYN_CONFIG, else <checkout>/builds.toml,
# else ~/.config/pydyn/builds.toml. It is a small TOML subset (Python 3.8 has no tomllib):
#
#   [settings]                 key = "string"   or   key = ["a", "b"]
#   [aliases]                  name = "install prefix, Dyninst_DIR, or workspace name"
#
# Lines before any [section] are read as aliases. Environment variables override [settings].

def host() -> str:
    return os.environ.get("PYDYN_HOST") or socket.gethostname().split(".")[0].lower()


def _config_path() -> Optional[Path]:
    if os.environ.get("PYDYN_CONFIG"):
        return Path(os.environ["PYDYN_CONFIG"]).expanduser()
    for p in (PYDYN_HOME / "builds.toml", Path.home() / ".config" / "pydyn" / "builds.toml"):
        if p.exists():
            return p
    return None


def load_config(path: Optional[Path] = None) -> Dict[str, Dict[str, object]]:
    path = path or _config_path()
    out = {"settings": {}, "aliases": {}}  # type: Dict[str, Dict[str, object]]
    if not path or not path.exists():
        return out
    sect = "aliases"
    for line in path.read_text().splitlines():
        m = re.match(r"\s*\[([A-Za-z0-9_.-]+)\]\s*(#.*)?$", line)
        if m:
            sect = m.group(1)
            out.setdefault(sect, {})
            continue
        m = re.match(r'\s*([A-Za-z0-9_.-]+)\s*=\s*"([^"]*)"\s*(#.*)?$', line)
        if m:
            out.setdefault(sect, {})[m.group(1)] = m.group(2)
            continue
        m = re.match(r"\s*([A-Za-z0-9_.-]+)\s*=\s*\[(.*)\]\s*(#.*)?$", line)
        if m:
            out.setdefault(sect, {})[m.group(1)] = re.findall(r'"([^"]*)"', m.group(2))
    return out


def setting(key: str, env: Optional[str] = None, default=None):
    """$env, else [settings.<host>] (for hosts that share one builds.toml), else [settings]."""
    if env and os.environ.get(env):
        return os.environ[env]
    cfg = load_config()
    per_host = cfg.get("settings." + host(), {})
    if key in per_host:
        return per_host[key]
    return cfg["settings"].get(key, default)


def _opt_path(v) -> Optional[Path]:
    return Path(str(v)).expanduser() if v else None


# A root holding one Dyninst workspace per directory (<root>/<name>/install[-variant]), so that
# `--dyninst <name>` works. Optional: without it, use install paths or aliases.
DYN_ROOT = _opt_path(setting("workspace_root", "PYDYN_DYN_ROOT"))
# A shell script that exports the toolchain the installs were built with (CXX, CMAKE, PFX,
# LIBDIRS, SFX). Optional.
DYNENV = _opt_path(setting("env_script", "PYDYN_DYNENV"))


def default_selector() -> Optional[str]:
    """--dyninst when none is given: $PYDYN_DYNINST, settings.default, else $Dyninst_DIR."""
    return os.environ.get("PYDYN_DYNINST") or setting("default") or os.environ.get("Dyninst_DIR") or None


class SelectorError(Exception):
    """--dyninst did not resolve to a usable install."""


class InstallChanging(Exception):
    """The install is being rewritten right now."""


class BuildFailed(Exception):
    pass


def host_sfx(h: Optional[str] = None) -> str:
    """Hosts that share one workspace root with others keep their installs in install-<host>:
    settings.shared_root_hosts lists the host-name prefixes that do."""
    h = h or host()
    prefixes = setting("shared_root_hosts", default=[]) or []
    if isinstance(prefixes, str):
        prefixes = [x.strip() for x in prefixes.split(",") if x.strip()]
    return "-" + h if h.startswith(tuple(prefixes)) else ""


def cache_root(h: Optional[str] = None) -> Path:
    base = setting("cache_dir", "PYDYN_CACHE") or (PYDYN_HOME / "cache")
    return Path(str(base)).expanduser() / (h or host())


# ---------------------------------------------------------------- resolution

def _cmake_version(cmake: str):
    try:
        out = subprocess.run([cmake, "--version"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             universal_newlines=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"version (\d+)\.(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else None


def pick_cmake(default: str) -> str:
    """$PYDYN_CMAKE or settings.cmake, else the host's cmake. FindPython's Development.Module
    needs 3.18, so an older one is replaced by the newest match of settings.cmake_glob
    (default /opt/cmake-*/bin/cmake)."""
    explicit = setting("cmake", "PYDYN_CMAKE")
    if explicit:
        return str(explicit)
    v = _cmake_version(default)
    if v is None or v >= (3, 18):
        return default
    newer = []
    import glob as _glob
    for c in _glob.glob(str(setting("cmake_glob", default="/opt/cmake-*/bin/cmake"))):
        cv = _cmake_version(str(c))
        if cv and cv >= (3, 18):
            newer.append((cv, str(c)))
    return max(newer)[1] if newer else default


def libdir_of(prefix: Path) -> Path:
    """The install's library dir: lib64 (e.g. RHEL) or lib (e.g. Debian/Ubuntu)."""
    return prefix / "lib64" if (prefix / "lib64/cmake/Dyninst").is_dir() or not (prefix / "lib").is_dir() \
        else prefix / "lib"


@dataclass
class Install:
    selector: str
    label: str
    prefix: Path
    ws: Optional[Path] = None
    variant: str = ""

    @property
    def lib64(self) -> Path:
        return libdir_of(self.prefix)

    @property
    def build_dir(self) -> Optional[Path]:
        """The workspace build dir that produced this install (harness layout)."""
        if not self.ws:
            return None
        suffix = self.prefix.name[len("install"):]  # "", "-<host>", "-<variant>", ...
        cand = self.ws / ("build" + suffix)
        return cand if cand.is_dir() else None


REQUIRED = ("cmake/Dyninst/DyninstConfig.cmake", "include/dyninstversion.h")


def is_complete(prefix: Path) -> List[str]:
    lib = libdir_of(prefix)
    missing = [r for r in REQUIRED if not ((lib if r.startswith("cmake") else prefix) / r).exists()]
    if not list(lib.glob("libparseAPI.so*")):
        missing.append("%s/libparseAPI.so*" % lib.name)
    return missing


def load_aliases(path: Optional[Path] = None) -> Dict[str, str]:
    """The [aliases] of builds.toml (and any top-level `name = "value"` lines)."""
    if path is None:
        path = _config_path()
    return {k: str(v) for k, v in load_config(path)["aliases"].items()}


def list_installs(dyn_root: Optional[Path] = None) -> List[Install]:
    root = dyn_root or DYN_ROOT
    out = []
    if root is None:
        return out
    cfgs = set(root.glob("*/install*/lib64/cmake/Dyninst/DyninstConfig.cmake")) | \
        set(root.glob("*/install*/lib/cmake/Dyninst/DyninstConfig.cmake"))
    for cfg in sorted(cfgs):
        prefix = cfg.parents[3]
        ws = prefix.parent
        variant = prefix.name[len("install"):].lstrip("-")
        label = ws.name + (":" + variant if variant else "")
        out.append(Install(selector=label, label=label, prefix=prefix, ws=ws, variant=variant))
    return out


def resolve(sel: Optional[str] = None, dyn_root: Optional[Path] = None, h: Optional[str] = None,
            cwd: Optional[Path] = None) -> Install:
    root = dyn_root or DYN_ROOT
    sel = sel or default_selector()
    if not sel:
        raise SelectorError("no Dyninst install selected: pass --dyninst <install prefix or Dyninst_DIR>, "
                            "set Dyninst_DIR or PYDYN_DYNINST, or set `default` in builds.toml")
    sfx = host_sfx(h)
    original = sel

    if sel == ".":
        if root is None:
            raise SelectorError("--dyninst . needs settings.workspace_root in builds.toml")
        here = (cwd or Path.cwd()).resolve()
        try:
            rel = here.relative_to(root.resolve())
        except ValueError:
            raise SelectorError("--dyninst . : %s is not inside %s" % (here, root))
        if not rel.parts:
            raise SelectorError("--dyninst . : not inside a workspace under %s" % root)
        sel = rel.parts[0]

    aliases = load_aliases()
    if sel in aliases:
        sel = aliases[sel]

    if "/" in sel or sel.startswith("~"):
        p = Path(sel).expanduser()
        if (libdir_of(p) / "cmake/Dyninst").is_dir():
            prefix = p
        elif p.name == "Dyninst" and (p / "DyninstConfig.cmake").exists():
            prefix = p.parents[2]
        else:
            raise SelectorError("%s: not an install prefix (no lib64/ or lib/cmake/Dyninst)" % p)
        prefix = prefix.resolve()
        ws = prefix.parent if root is not None and prefix.parent.parent == root.resolve() else None
        # <dir>/install[-variant] is labelled by <dir>, like a workspace; other prefixes by their name.
        label = ws.name if ws else (prefix.parent.name if prefix.name.startswith("install") else prefix.name)
        variant = prefix.name[len("install"):].lstrip("-") if prefix.name.startswith("install") else ""
        if variant and variant != sfx.lstrip("-"):
            label += ":" + variant
        inst = Install(original, label, prefix, ws, variant)
    else:
        if sel == "master-i386":
            ws_name, variant = "master", "i386"
        elif ":" in sel:
            ws_name, variant = sel.split(":", 1)
        else:
            ws_name, variant = sel, ""
        if root is None:
            raise SelectorError("--dyninst %s: not an alias or a path, and no settings.workspace_root is set "
                                "(see builds.toml.example)" % original)
        ws = root / ws_name
        prefix = ws / ("install" + sfx + ("-" + variant if variant else ""))
        if not ws.is_dir() or not prefix.is_dir():
            near = difflib.get_close_matches(sel, [i.label for i in list_installs(root)], n=5, cutoff=0.4)
            hint = ("; nearest: " + ", ".join(near)) if near else ""
            raise SelectorError(
                "no install for --dyninst %s (looked for %s)%s. Build and install Dyninst for %s "
                "on this host first; pydyn never builds Dyninst itself."
                % (original, prefix, hint, ws_name))
        label = ws_name + (":" + variant if variant else "")
        inst = Install(original, label, prefix.resolve(), ws.resolve(), variant)

    missing = is_complete(inst.prefix)
    if missing:
        raise SelectorError("install %s is incomplete (missing %s); rebuild and reinstall it"
                            % (inst.prefix, ", ".join(missing)))
    return inst


# ---------------------------------------------------------------- identity

def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class StatCache:
    """path -> (ino, size, mtime_ns, ctime_ns) -> sha256; skips re-hashing unchanged files."""

    def __init__(self, path: Path):
        self.path = path
        self.data = {}
        self.dirty = False
        try:
            self.data = json.loads(path.read_text())
        except (OSError, ValueError):
            self.data = {}

    def sha(self, p: Path) -> str:
        st = p.stat()
        key = str(p)
        sig = [st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]
        ent = self.data.get(key)
        if ent and ent[:4] == sig:
            return ent[4]
        digest = _sha256_file(p)
        self.data[key] = sig + [digest]
        self.dirty = True
        return digest

    def save(self):
        if not self.dirty:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp-%d" % os.getpid())
        tmp.write_text(json.dumps(self.data))
        os.replace(tmp, self.path)
        self.dirty = False


def install_files(prefix: Path) -> List[Path]:
    out = []
    for base in (prefix / "include", libdir_of(prefix)):
        for dirpath, _dirs, files in os.walk(base):
            for fn in files:
                out.append(Path(dirpath) / fn)
    return sorted(out)


def env_script_vars() -> Dict[str, str]:
    """Read the host's toolchain from settings.env_script (sourced in a subshell, read only)."""
    if not DYNENV or not DYNENV.exists():
        return {}
    script = ('source %s >/dev/null 2>&1; for v in CMAKE CXX PFX LIBDIRS SFX; do '
              'printf "%%s=%%s\\n" "$v" "${!v}"; done' % shlex.quote(str(DYNENV)))
    r = subprocess.run(["bash", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       universal_newlines=True, timeout=60)
    env = {}
    for line in r.stdout.splitlines():
        k, _, v = line.partition("=")
        env[k] = v
    return env


def install_compiler(inst: Install, env: Dict[str, str]):
    bd = inst.build_dir
    if bd and (bd / "CMakeCache.txt").exists():
        for line in (bd / "CMakeCache.txt").read_text(errors="replace").splitlines():
            m = re.match(r"CMAKE_CXX_COMPILER(?::[A-Z]+)?=(.*)$", line)
            if m and m.group(1):
                return m.group(1), "install-cmakecache"
    if env.get("CXX"):
        return env["CXX"], "env_script"
    return shutil.which("g++") or "g++", "path"


def _git(ws_src: Path, *args) -> Optional[str]:
    try:
        r = subprocess.run(["git", "-C", str(ws_src)] + list(args), stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def source_labels(inst: Install) -> Dict[str, str]:
    """dyninst-src HEAD, dirty flag and install-stale (labels only; never hashed)."""
    out = {"dyninst_src": "unknown", "src_dirty": "unknown", "install_stale": "unknown"}
    src = inst.ws / "dyninst" if inst.ws else None
    if not src or not (src / ".git").exists():
        return out
    head = _git(src, "rev-parse", "--short=10", "HEAD")
    if head:
        out["dyninst_src"] = head
    st = _git(src, "status", "--porcelain", "--untracked-files=no")
    if st is not None:
        out["src_dirty"] = "yes" if st else "no"
    libs = list(inst.lib64.glob("lib*.so*"))
    newest_lib = max((p.stat().st_mtime for p in libs if p.is_file()), default=0)
    files = _git(src, "ls-files", "-z")
    stale, newest_src = "no", None
    if files:
        for rel in files.split("\0"):
            if not rel:
                continue
            p = src / rel
            try:
                m = p.stat().st_mtime
            except OSError:
                continue
            if m > newest_lib and (newest_src is None or m > newest_src[0]):
                newest_src = (m, rel)
    if newest_src or out["src_dirty"] == "yes":
        stale = "maybe"
    out["install_stale"] = stale
    if newest_src:
        out["install_stale_newest"] = newest_src[1]
    return out


def native_hash() -> str:
    h = hashlib.sha256()
    for p in sorted(SRC_DIR.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(SRC_DIR)).encode() + b"\0")
            h.update(p.read_bytes())
    try:
        import pybind11  # noqa: F401
        h.update(("pybind11=" + pybind11.__version__).encode())
    except ImportError:
        h.update(b"pybind11=none")
    h.update(("py=%d.%d" % sys.version_info[:2]).encode())
    return h.hexdigest()


def _own_build_running(inst: Install) -> Optional[str]:
    """Own-user processes working in this install's workspace build dir (cmake --install etc.)."""
    bd = inst.build_dir
    if not bd:
        return None
    uid = os.getuid()
    bds = str(bd)
    for d in Path("/proc").iterdir():
        if not d.name.isdigit() or int(d.name) == os.getpid():
            continue
        try:
            if d.stat().st_uid != uid:
                continue
            cwd = os.readlink(str(d / "cwd"))
        except OSError:
            continue
        if cwd == bds or cwd.startswith(bds + "/"):
            try:
                cmd = (d / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace").strip()
            except OSError:
                cmd = "?"
            return "pid %s (%s)" % (d.name, cmd[:80])
    return None


@dataclass
class Identity:
    id: str
    install: Install
    compiler: str
    compiler_version: str
    compiler_source: str
    install_hash: str
    native_hash: str
    labels: Dict[str, str] = field(default_factory=dict)
    env: Dict[str, str] = field(default_factory=dict)

    @property
    def id12(self) -> str:
        return self.id[:12]

    @property
    def entry_name(self) -> str:
        return "%s-%s" % (re.sub(r"[^A-Za-z0-9_.-]", "_", self.install.label), self.id12)

    def to_json(self) -> dict:
        return {
            "id": self.id, "label": self.install.label, "selector": self.install.selector,
            "install": str(self.install.prefix), "ws": str(self.install.ws) if self.install.ws else None,
            "compiler": self.compiler, "compiler_version": self.compiler_version,
            "compiler_source": self.compiler_source, "install_hash": self.install_hash,
            "native_hash": self.native_hash, "host": host(),
            "python": "%d.%d" % sys.version_info[:2], "labels": self.labels,
            "libdirs": self.env.get("LIBDIRS", ""),
        }


def identity(inst: Install, check_changing: bool = True, labels: bool = True) -> Identity:
    files = install_files(inst.prefix)
    now = time.time()
    if check_changing:
        recent = [p for p in files if now - p.lstat().st_mtime < CHANGING_WINDOW_S]
        if recent:
            raise InstallChanging("install changing (%s modified %ds ago); retry when the build finishes"
                                  % (recent[0], int(now - recent[0].lstat().st_mtime)))
        who = _own_build_running(inst)
        if who:
            raise InstallChanging("install changing: a build is running in %s (%s); retry when it finishes"
                                  % (inst.build_dir, who))
    sc = StatCache(cache_root() / "statcache.json")
    h = hashlib.sha256()
    for p in files:
        rel = str(p.relative_to(inst.prefix))
        if p.is_symlink():
            h.update(("%s\0link:%s\n" % (rel, os.readlink(str(p)))).encode())
        else:
            h.update(("%s\0%s\n" % (rel, sc.sha(p))).encode())
    sc.save()
    ih = h.hexdigest()
    env = env_script_vars()
    cxx, csrc = install_compiler(inst, env)
    try:
        cver = subprocess.run([cxx, "--version"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              universal_newlines=True, timeout=30).stdout.splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        cver = "missing"
    nh = native_hash()
    cxx_real = os.path.realpath(cxx)
    full = hashlib.sha256("\n".join([ih, cxx_real, cver, nh]).encode()).hexdigest()
    lab = source_labels(inst) if labels else {}
    ver = "unknown"
    vh = inst.prefix / "include/dyninstversion.h"
    if vh.exists():
        nums = re.findall(r"DYNINST_(?:MAJOR|MINOR|PATCH)_VERSION\s+(\d+)", vh.read_text())
        if len(nums) == 3:
            ver = ".".join(nums)
    lab["dyninst_version"] = ver
    return Identity(full, inst, cxx_real, cver, csrc, ih, nh, lab, env)


# ---------------------------------------------------------------- cache entries

@dataclass
class Entry:
    path: Path
    ident: dict

    @property
    def python_dir(self) -> Path:
        return self.path / "python"

    @property
    def probe(self) -> Path:
        return self.path / "bin" / "pydyn-probe"

    @property
    def features(self) -> dict:
        try:
            return json.loads((self.path / "features.json").read_text())
        except (OSError, ValueError):
            return {}

    @property
    def label(self) -> str:
        return self.ident.get("label", "?")

    @property
    def id12(self) -> str:
        return self.ident.get("id", "?")[:12]


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _clean_dead_tmps(root: Path, name_prefix: str = "") -> List[Path]:
    removed = []
    for t in root.glob(name_prefix + "*.tmp-*"):
        m = re.search(r"\.tmp-(\d+)$", t.name)
        if m and not _pid_alive(int(m.group(1))):
            shutil.rmtree(str(t), ignore_errors=True)
            removed.append(t)
    return removed


def _log(msg: str):
    print("pydyn: " + msg, file=sys.stderr, flush=True)


# ELF e_machine values a host can load, by platform.machine(); x86_64 hosts also take i386 builds.
_ELF_NAMES = {3: "i386", 21: "ppc64", 62: "x86_64", 183: "aarch64", 243: "riscv64"}
_HOST_ELF = {"x86_64": {62, 3}, "i686": {3}, "i386": {3}, "aarch64": {183}, "ppc64le": {21}, "ppc64": {21},
             "riscv64": {243}}


def check_install_arch(inst: Install):
    """Refuse an install built for another architecture (a shared filesystem holds several)."""
    lib = next((p for p in (inst.lib64 / "libdyninstAPI.so", inst.lib64 / "libcommon.so") if p.exists()), None)
    if lib is None:
        return
    with open(str(lib), "rb") as f:
        hdr = f.read(20)
    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        return
    order = "little" if hdr[5] == 1 else "big"
    mach = int.from_bytes(hdr[18:20], order)
    ok = _HOST_ELF.get(platform.machine())
    if ok is None or (mach in ok and order == sys.byteorder):
        return
    what = _ELF_NAMES.get(mach, "ELF machine %d" % mach) + ("" if order == sys.byteorder else " " + order + "-endian")
    raise SelectorError("%s is built for %s, not for this host (%s %s); select this host's own install"
                        % (inst.prefix, what, host(), platform.machine()))


def ensure_entry(inst: Install, rebuild: bool = False, keep_build: bool = False, jobs: Optional[int] = None,
                 quiet: bool = False, require_fresh: bool = False) -> Entry:
    check_install_arch(inst)
    ident = identity(inst)
    if require_fresh and ident.labels.get("install_stale") == "maybe":
        raise SelectorError("install %s may be stale vs its source (%s); --require-fresh is set"
                            % (inst.prefix, ident.labels.get("install_stale_newest", "dirty tree")))
    root = cache_root()
    root.mkdir(parents=True, exist_ok=True)
    entry = root / ident.entry_name
    failed_log = root / "failed" / (ident.entry_name + ".log")

    def ready():
        return (entry / "IDENTITY.json").exists()

    def fresh(e: Entry) -> Entry:
        # Labels (src HEAD, dirty, stale) describe the workspace now, not at build time.
        e.ident = dict(e.ident)
        e.ident["labels"] = ident.labels
        return e

    if ready() and not rebuild:
        os.utime(str(entry / "IDENTITY.json"))
        return fresh(Entry(entry, json.loads((entry / "IDENTITY.json").read_text())))
    if failed_log.exists() and not rebuild:
        raise BuildFailed("an earlier build of %s failed (log: %s); fix it and pass --rebuild"
                          % (ident.entry_name, failed_log))

    lockf = open(str(root / (ident.entry_name + ".lock")), "w")
    try:
        try:
            fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            _log("waiting for another build of %s" % ident.entry_name)
            fcntl.flock(lockf, fcntl.LOCK_EX)
        if ready() and not rebuild:
            return fresh(Entry(entry, json.loads((entry / "IDENTITY.json").read_text())))
        _clean_dead_tmps(root, ident.entry_name)
        if rebuild and entry.exists():
            if any(_pid_alive(int(p.name)) for p in (entry / "inuse").glob("*") if p.name.isdigit()):
                raise BuildFailed("cannot --rebuild %s: in use" % ident.entry_name)
            shutil.rmtree(str(entry))
        tmp = root / ("%s.tmp-%d" % (ident.entry_name, os.getpid()))
        if not quiet:
            _log("building native parts for %s (%s) -> %s" % (inst.label, inst.prefix, entry))
        t0 = time.monotonic()
        try:
            _build(ident, tmp, jobs or int(os.environ.get("PYDYN_JOBS", "16")), keep_build)
        except BuildFailed as e:
            failed_log.parent.mkdir(exist_ok=True)
            msg = str(e)
            if (tmp / "build.log").exists():
                shutil.copy(str(tmp / "build.log"), str(failed_log))
                msg = msg.replace(str(tmp / "build.log"), str(failed_log))  # tmp is about to go
            shutil.rmtree(str(tmp), ignore_errors=True)
            raise BuildFailed(msg) from None
        info = ident.to_json()
        info["build_seconds"] = round(time.monotonic() - t0, 1)
        info["created"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        (tmp / "IDENTITY.json").write_text(json.dumps(info, indent=1, sort_keys=True))
        try:
            os.rename(str(tmp), str(entry))
        except OSError:
            shutil.rmtree(str(tmp), ignore_errors=True)  # lost a race: the winner's entry is equivalent
        if failed_log.exists():
            failed_log.unlink()
        if not quiet:
            _log("built %s in %.0fs" % (ident.entry_name, time.monotonic() - t0))
        gc(dry_run=False, opportunistic=True)
        return fresh(Entry(entry, json.loads((entry / "IDENTITY.json").read_text())))
    finally:
        fcntl.flock(lockf, fcntl.LOCK_UN)
        lockf.close()


def _build(ident: Identity, tmp: Path, jobs: int, keep_build: bool):
    tmp.mkdir(parents=True)
    bdir = tmp / "build"
    env = dict(os.environ)
    for k in ("LD_LIBRARY_PATH", "CPATH", "LIBRARY_PATH", "CPLUS_INCLUDE_PATH"):
        env.pop(k, None)
    cmake = pick_cmake(ident.env.get("CMAKE") or shutil.which("cmake") or "cmake")
    try:
        import pybind11
        pb_dir = pybind11.get_cmake_dir()
    except ImportError:
        raise BuildFailed("pybind11 is not importable from %s" % sys.executable)
    args = [cmake, "-S", str(SRC_DIR), "-B", str(bdir),
            "-DCMAKE_CXX_COMPILER=" + ident.compiler,
            "-DDyninst_DIR=" + str(ident.install.lib64 / "cmake/Dyninst"),
            "-DPython_EXECUTABLE=" + sys.executable,
            "-Dpybind11_DIR=" + pb_dir,
            "-DPYDYN_IDENTITY_ID=" + ident.id,
            "-DPYDYN_EXTRA_RPATH=" + ident.env.get("LIBDIRS", "")]
    py_inc = setting("python_include", "PYDYN_PYTHON_INCLUDE")
    if py_inc:
        # Headers of this interpreter kept outside the system (no -devel package installed).
        args.append("-DPython_INCLUDE_DIR=" + str(Path(str(py_inc)).expanduser()))
    if ident.env.get("PFX"):
        args.append("-DCMAKE_PREFIX_PATH=" + ident.env["PFX"])
    if shutil.which("ccache"):
        cdir = cache_root() / "ccache"
        env.update(CCACHE_DIR=str(cdir), CCACHE_BASEDIR=str(DYN_ROOT or PYDYN_HOME), CCACHE_MAXSIZE="2G")
        args.append("-DCMAKE_CXX_COMPILER_LAUNCHER=ccache")
    log = tmp / "build.log"
    with open(str(log), "w") as lf:
        for cmd in (["nice", "-n", "10"] + args,
                    ["nice", "-n", "10", cmake, "--build", str(bdir), "-j", str(jobs)]):
            lf.write("$ " + " ".join(shlex.quote(c) for c in cmd) + "\n")
            lf.flush()
            r = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT, env=env)
            if r.returncode != 0:
                raise BuildFailed("build of %s failed (exit %d); log: %s"
                                  % (ident.entry_name, r.returncode, log))
    (tmp / "python").mkdir()
    (tmp / "bin").mkdir()
    for so in (bdir / "python").glob("_pydyn*.so"):
        shutil.move(str(so), str(tmp / "python" / so.name))
    shutil.move(str(bdir / "bin" / "pydyn-probe"), str(tmp / "bin" / "pydyn-probe"))
    shutil.move(str(bdir / "features.json"), str(tmp / "features.json"))
    (tmp / "inuse").mkdir()
    if not keep_build:
        shutil.rmtree(str(bdir))


# ---------------------------------------------------------------- listing and gc

def _du(p: Path) -> int:
    total = 0
    for dirpath, _d, files in os.walk(str(p)):
        for f in files:
            try:
                total += os.lstat(os.path.join(dirpath, f)).st_size
            except OSError:
                pass
    return total


def _inuse(entry: Path) -> List[int]:
    pids = []
    for p in (entry / "inuse").glob("*"):
        if p.name.isdigit() and _pid_alive(int(p.name)):
            pids.append(int(p.name))
    return pids


def cache_entries(with_status: bool = True) -> List[dict]:
    root = cache_root()
    rows = []
    current_ids = {}
    for d in sorted(root.glob("*")):
        if not d.is_dir() or ".tmp-" in d.name or d.name in ("failed", "ccache"):
            continue
        idf = d / "IDENTITY.json"
        if not idf.exists():
            continue
        info = json.loads(idf.read_text())
        status = "?"
        if with_status:
            inst_path = Path(info.get("install", ""))
            if not inst_path.exists() or is_complete(inst_path):
                status = "orphan"
            else:
                key = str(inst_path)
                if key not in current_ids:
                    try:
                        inst = resolve(str(inst_path))
                        current_ids[key] = identity(inst, check_changing=False, labels=False).id
                    except Exception:  # noqa: BLE001 - listing must not fail on one bad install
                        current_ids[key] = None
                status = "current" if current_ids[key] == info.get("id") else "superseded"
        rows.append({"entry": d.name, "path": d, "label": info.get("label"), "id12": info.get("id", "")[:12],
                     "install": info.get("install"), "status": status, "size": _du(d),
                     "created": info.get("created"), "last_used": idf.stat().st_mtime, "inuse": _inuse(d)})
    for f in sorted((root / "failed").glob("*.log")):
        rows.append({"entry": f.name, "path": f, "label": "", "id12": "", "install": "", "status": "failed",
                     "size": f.stat().st_size, "created": "", "last_used": f.stat().st_mtime, "inuse": []})
    return rows


def parse_size(s: str) -> int:
    m = re.match(r"^(\d+(?:\.\d+)?)([KMGT]?)B?$", s.strip(), re.I)
    if not m:
        raise ValueError("bad size: " + s)
    mult = {"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}[m.group(2).upper()]
    return int(float(m.group(1)) * mult)


def gc(dry_run: bool = True, keep: int = 1, older_than_days: float = 30, max_size: str = "5G",
       opportunistic: bool = False) -> List[str]:
    """DESIGN.md §9.4.6. Only touches cache_root() of this host. Dry run unless dry_run=False."""
    root = cache_root()
    actions = []
    if not root.exists():
        return actions

    def remove(path: Path, why: str):
        actions.append("%s %s (%s)" % ("would remove" if dry_run else "removed", path.name, why))
        if not dry_run:
            if path.is_dir():
                shutil.rmtree(str(path), ignore_errors=True)
            else:
                path.unlink()

    for t in root.glob("*.tmp-*"):
        m = re.search(r"\.tmp-(\d+)$", t.name)
        if m and not _pid_alive(int(m.group(1))):
            remove(t, "dead build dir")
    for lk in root.glob("*.lock"):
        stem = lk.name[:-len(".lock")]
        if not (root / stem).exists() and not list(root.glob(stem + ".tmp-*")):
            remove(lk, "lock without entry")
    rows = [r for r in cache_entries(with_status=True) if r["status"] != "failed"]
    alive = []
    for r in rows:
        if r["inuse"]:
            continue
        if r["status"] == "orphan":
            remove(r["path"], "install gone")
        else:
            alive.append(r)
    if opportunistic:
        _append_gc_log(actions, dry_run)
        return actions
    by_install = {}
    for r in alive:
        by_install.setdefault(r["install"], []).append(r)
    survivors = []
    for inst_rows in by_install.values():
        sup = sorted([r for r in inst_rows if r["status"] == "superseded"], key=lambda r: -r["last_used"])
        for r in sup[keep:]:
            remove(r["path"], "superseded")
        survivors += [r for r in inst_rows if r["status"] != "superseded"] + sup[:keep]
    cutoff = time.time() - older_than_days * 86400
    left = []
    for r in survivors:
        if r["last_used"] < cutoff:
            remove(r["path"], "unused > %gd" % older_than_days)
        else:
            left.append(r)
    limit = parse_size(max_size)
    total = sum(r["size"] for r in left)
    for r in sorted(left, key=lambda r: r["last_used"]):
        if total <= limit:
            break
        remove(r["path"], "over --max-size %s" % max_size)
        total -= r["size"]
    _append_gc_log(actions, dry_run)
    return actions


def _append_gc_log(actions: List[str], dry_run: bool):
    if actions and not dry_run:
        with open(str(cache_root() / "gc.log"), "a") as f:
            for a in actions:
                f.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), a))


def cache_rm(key: str) -> str:
    for r in cache_entries(with_status=False):
        if r["entry"] == key or r["id12"] == key or r["label"] == key:
            if r["inuse"]:
                raise SelectorError("%s is in use by pid(s) %s" % (r["entry"], r["inuse"]))
            p = r["path"]
            shutil.rmtree(str(p)) if p.is_dir() else p.unlink()
            return r["entry"]
    raise SelectorError("no cache entry matches %s" % key)

# pydyn

A command-line debugging front end for [Dyninst](https://github.com/dyninst/dyninst). It turns
the probes Dyninst developers keep rewriting (dump a CFG, diff two builds, decode a few bytes,
ask why a register is live, rewrite a binary and run it) into one-liners with reproducible,
diffable output.

- **Several Dyninst builds side by side.** `--dyninst A --dyninst B` runs the same query under two
  installs (for example master and a PR) and diffs the results. Each build runs in its own worker
  process, so they never mix in one address space.
- **Built against your installs, read only.** pydyn builds its small native part (a pybind11
  module and a C++ probe) once per Dyninst install, keeps it in a cache, and never writes into an
  install.
- **Reproducible output.** Every result starts with a provenance header that names the install,
  its content identity, the host, threads, ASLR and parse options.
- **Isolated and watched.** Each query runs in a worker with a watchdog. It reports the phase
  timeline, peak memory and stalls; on a crash or a hang it takes a gdb backtrace if gdb exists.

| Command | What it does |
|---|---|
| `cfg dump / diff / repeat / explain` | canonical CFG text; diff two dumps or two builds; check determinism across runs and thread counts; locate where two builds' CFGs part |
| `insn` | decode bytes, an address range or a function; operands, implicit registers, categories; decoder-context check; compare with objdump |
| `syms` | PLT binding, symbol versions, entry points, variables, functions |
| `live` | Dyninst's register liveness next to a reference solver with provenance (`--why`); whole-binary agreement check; ABI sets; caller-saved audit |
| `slice`, `jt` | Slicer runs with recorded predicate decisions; jump-table analysis at one indirect jump |
| `rewrite` | static rewrite with BPatch snippets, then run it under the watchdog, list the trampolines, and check them |
| `builds`, `cache`, `doctor` | which installs exist, the native build cache, health check |

## Requirements

- Linux; x86_64, aarch64 or ppc64le.
- A Dyninst install (13.0 or newer) with its CMake package (`lib64/cmake/Dyninst` or `lib/cmake/Dyninst`).
- The C++ compiler and dependencies (Boost, TBB, elfutils) that install was built with.
- CMake 3.18 or newer (FindPython's `Development.Module`).
- Python 3.8 or newer **with development headers**, `pybind11` and, for the tests, `pytest` and `PyYAML`.
- Optional: gdb (backtraces), objdump (`insn --vs-objdump`), ccache.

## Install

```sh
git clone -b <branch> https://github.com/dyninst/tools.git && cd tools/pydyn
python3 -m venv venv
venv/bin/pip install pybind11 pytest pyyaml
bin/pydyn doctor --dyninst /path/to/dyninst/install     # builds the native part once, then checks it
```

`bin/pydyn` uses `$PYDYN_PYTHON`, else `venv-<host>/` (see "Shared filesystems" in
[docs/USAGE.md](docs/USAGE.md)), else `venv/`, else `python3`. Put `bin/` on your `PATH`, or link
`bin/pydyn` from a directory that is on it.

### Choosing a Dyninst build

`--dyninst` accepts an install prefix or a `Dyninst_DIR`. Without `--dyninst`, pydyn uses
`$PYDYN_DYNINST`, then `default` from `builds.toml`, then `$Dyninst_DIR`. For short names, copy
[`builds.toml.example`](builds.toml.example) to `builds.toml` (it is git-ignored):

```toml
[settings]
default = "master"
workspace_root = "~/src/dyninst-workspaces"   # <root>/<name>/install, so --dyninst <name> works

[aliases]
master = "~/src/dyninst/install"
mypr = "~/src/dyninst-pr/install"
```

## Quick start

```sh
bin/pydyn cfg dump /bin/ls -o ls.cfg                          # canonical CFG text
bin/pydyn cfg diff --dyninst master --dyninst mypr /bin/ls    # what a PR changes in the CFG
bin/pydyn insn --arch x86_64 "f3 48 0f bc c0"                 # decode and explain bytes
bin/pydyn live /bin/ls --addr 0x4a10 --why                    # why is each register live here?
bin/pydyn rewrite ./a.out -o a.rw --at entry:main --call 'puts("hi")' --run --tramps
```

Outputs go to `./pydyn-out/` (`--outdir` to change). Details: [docs/USAGE.md](docs/USAGE.md).
Task-oriented recipes: [docs/RECIPES.md](docs/RECIPES.md). Notes for AI agents:
[AGENTS.md](AGENTS.md). Design and internals: [DESIGN.md](DESIGN.md).

## Tests

```sh
venv/bin/python -m pytest                     # unit tests; integration tests skip without an install
PYDYN_TEST_BASE=/path/to/install venv/bin/python -m pytest
```

The integration tests use `PYDYN_TEST_BASE` (an install, a `Dyninst_DIR` or an alias; default
`master` if that alias exists). Tests that need the Dyninst test binaries skip unless
`PYDYN_TEST_BINARIES` points at a checkout of them. Tests that compare against specific PR builds
skip unless `builds.toml` defines their aliases (see `tests/conftest.py`).

## License

See [LICENSE](LICENSE).

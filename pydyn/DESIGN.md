# pydyn: a Python debugging front-end for Dyninst — DESIGN

Status: implemented (phases 0-4 below). This is the design document the tool was built from,
kept as a reference for how it works and why. All API facts were checked against the installed
headers of Dyninst 13.0.0 (master `525ae8084d`, 2026-11-25), its CMake package
(`lib64/cmake/Dyninst`) and its source tree. Appendix A lists them.

Paths: `<checkout>` is this directory; `<workspace_root>` is an optional directory holding one
Dyninst workspace per subdirectory (`<workspace_root>/<name>/install`), configured in
`builds.toml` (see `builds.toml.example`). Host names below are examples.

---

## 0. Summary

`pydyn` turns the one-off C++ probes and shell watchers from the last few months into tested
one-liners. It has three layers:

1. **`pydyn_core`**: a small C++ library, built against an installed Dyninst through
   `find_package(Dyninst)` with **no Dyninst source changes**. It holds all code that touches Dyninst
   objects: parse sessions, a canonical CFG snapshot, an instruction report, a liveness reference
   solver, a recording slicer, the rewrite driver and an in-memory `CodeSource` for hand-encoded bytes.
2. **`_pydyn`**: a pybind11 extension over `pydyn_core`, plus **`pydyn-probe`**, a standalone C++
   executable over the same core that writes JSON Lines. The probe works on hosts without Python
   development headers and is easy to run under gdb.
3. **`pydyn`**: a pure-Python package. It holds the data model, the canonical text/JSON formats, the
   diff and "explain" logic, the `pydyn` CLI, the triage watchdog and process isolation.

Three design rules shape everything else:

- **Snapshots, not object graphs.** By default the C++ side walks Dyninst's graph once and returns
  plain value records: addresses, names, enums and flags. Python never holds a `Block*`. This removes
  most lifetime problems, makes dumps deterministic and comparable, and keeps the binding surface
  small. A "live handle" layer for interactive work exists, but it is secondary (§5.3).
- **Heavy work runs in a child process.** Parsing TensorFlow takes 37–100 GB and minutes to hours.
  libgomp reads `OMP_*` when it loads, Dyninst asserts abort the process, and ASLR or parse order
  must vary or stay fixed per run. So `pydyn` runs each parse, rewrite or run in a spawned worker,
  with a controlled environment, a watchdog and resource accounting. In-process use is opt-in
  (`--inproc`, or the library API).
- **Every output is canonical and versioned.** A dump made on host A with build X must `diff`
  cleanly against one from host B with build Y. Formats carry a schema version and the provenance
  needed to tell the two runs apart: build-id, Dyninst version and sha, thread count, ASLR state and
  host.

- **The Dyninst build is a parameter, not a build-time constant.** `pydyn --dyninst <ws|path|alias>`
  (or `PYDYN_DYNINST`) picks the install. pydyn builds its native parts for that install on first
  use into a per-(host, install identity) cache under `<checkout>/cache`, and reuses them
  after. Multi-build commands (`pydyn cfg diff --dyninst master --dyninst pr-edge-kind BIN`) run
  each build in its own worker and label every side by build (§9.4). One front end serves master
  and every PR workspace.

MVP (Phase 1): `pydyn cfg dump|diff|repeat`, `pydyn insn`, the build selector with its cache
(cross-build `cfg diff` is the main MVP use) and the test harness. Later phases add `cfg explain`, `live`, `slice`/`jt`, `syms`, `rewrite`, `triage`
and cross-arch fixtures (§11).

---

## 1. Requirements, taken from the debug patterns

| # | Pattern (past cases) | What we did by hand | pydyn one-liner | Phase |
|---|---|---|---|---|
| 1 | CFG dump + diff: two builds, serial vs N threads, run vs run under ASLR (#2579 non-determinism, #2640 vs #2620 block counts, Zydis-nop analysis) | ad-hoc `probe.cpp`, `badedges.cpp`, sort + diff, `setarch -R` | `pydyn cfg dump BIN`, `pydyn cfg diff A.cfg B.cfg`, `pydyn cfg repeat BIN -n 20 --aslr on`, `pydyn cfg explain A.cfg B.cfg --bin BIN` | 1 (dump/diff/repeat), 2 (explain) |
| 2 | Single function/block/insn: operands, category, read/write sets incl. implicit; undecoded path (#2640); x86 prefix leak (#2653) | `dec.cpp`, `x86sweep.cpp` vs objdump | `pydyn insn --arch x86_64 c5fc11470c`, `pydyn insn BIN --addr 0x279ce557 --context 16`, `pydyn insn BIN --func F` | 1 |
| 3 | Liveness at a point and why (#2641 cond-return r3, -fipa-ra #2313/#2319, #2535 ABI sets) | `retstat.cpp`, `abicmp.cpp`, reading liveness.C | `pydyn live BIN --addr A --why`, `pydyn live BIN --func F --audit-ipa-ra`, `pydyn live --abi x86_64` | 3 |
| 4 | Slicing and jump tables: show the slice and where it stopped (vmovss stopping a table in #2640; successor order #2624) | DATAFLOW_DEBUG_SLICING greps | `pydyn jt BIN --jump 0x8d23cf`, `pydyn slice BIN --addr A --reg rax --backward` | 3 |
| 5 | Symtab: PLT stubs and bound definitions, versioned symbols (#2638), findMain/_start/_init/DT_INIT on stripped binaries (#1922), DWARF variable types (#2606) | readelf/objdump + gdb | `pydyn syms BIN --plt`, `--versions`, `--entry-points`, `--vars --func F` | 2 |
| 6 | Instrument + rewrite + run + trampoline disassembly: stringConstant (#2614), call_args (#2596), aarch64 tramp SPR (#2534), far PLT/RIP-rel (#2577) | per-PR mutators + `objdump -d` of `.dyninstInst` | `pydyn rewrite BIN --at entry:F --call G(id,"str") -o out --run --tramps` | 4 |
| 7 | Resource/hang triage: time, peak RSS, per-phase progress, OMP threads (#2403), stall watchdog with gdb backtrace (several broken watchers: path matching, `ps etime` parsing, `pgrep -f` self-matches) | shell pollers | `pydyn triage -- <cmd>`; every worker job gets this for free | 1 (core), 2 (gdb on stall) |
| 8 | Cross-arch: hand-encoded instruction buffers for x86_64/aarch64/ppc64le/riscv64 (the `mcs::Source` unit tests) so a case runs on any host | per-test `memory_code_source.h` | `pydyn.asm.Fixture(...)`, `pydyn cfg dump --fixture case.yaml` | 2 |

Non-goals:
- A general replacement for the C++ API, or a "Pythonic Dyninst" for end users.
- ProcControl/StackwalkerAPI live-process control (later, maybe).
- Any Dyninst change or anything upstream. If the wrapper finds a gap, it becomes a note, not a PR.
- Enabling Zydis. `pydyn` *reports* whether the install was built with Zydis
  (`DyninstZydis.cmake` + defines) and which decode path an instruction took, but never suggests
  `DYNINST_ENABLE_ZYDIS` as a fix ().

---

## 2. Binding technology

### 2.1 Constraints from the install

- Dyninst is built with `DYNINST_CXX_LANGUAGE_STANDARD=11` (the install's `CMakeCache.txt`; default in
  `cmake/DyninstLanguageStandards.cmake`), RelWithDebInfo, `USE_OpenMP=ON`, with GCC 15.2.0
  on the development host. Other hosts use other toolchains, pinned by the env script (`settings.env_script`).
- Public headers pull in Boost directly: `CFG.h` uses `boost::atomic`, `boost::recursive_mutex`,
  `lockable_adapter`, `transform_iterator` and `iterator_range`; `Symtab.h` uses `boost/shared_ptr`;
  `slicing.h` uses `boost/functional/hash`. TBB comes in through `concurrent.h`. These are *object
  layout* dependencies. `Function` inherits `boost::lockable_adapter<boost::recursive_mutex>`, and
  `Edge::_source` is a `boost::atomic<Block*>`. **The extension must compile against the same Boost
  and TBB headers Dyninst was built with.** The exported targets `Dyninst::Boost_headers` and
  `Dyninst::TBB_headers`, wired through `DyninstConfig.cmake` (`include(DyninstBoost)`,
  `include(DyninstTBB)`), give us exactly that. Linking via `Dyninst::parseAPI` etc. gets it for free.
- No internal defines are needed. `DYNINST_INTERNAL_DEFINES` (`cap_*`, `arch_*`) is exported but
  public headers only test `os_freebsd`/`_MSC_VER`.
- Dataflow (liveness, slicing, `ABI`, `SymEval`) is linked into `libparseAPI.so`; there is no
  separate dataflowAPI library. `LivenessAnalyzer::query` and `Slicer::backwardSlice` are exported.
- The install lists all host arches (`DYNINST_HOST_ARCHES x86_64;i386;aarch64;ppc64le;riscv64`), and
  x86_64/aarch64/ppc64le decode on any host. **Phase 1 correction: riscv64 decoding needs Capstone.**
  master and pr-edge-kind on the development host are configured `DYNINST_ENABLE_CAPSTONE=OFF`, and
  `InstructionDecoderImpl::makeDecoderImpl` asserts on riscv64. pydyn probes for it (`capstone` in
  `features.json`) and refuses riscv64 cleanly on such builds.
- Python: the development host has `/usr/bin/python3.6` (system default), `python3.8` and `python3.11`. Ubuntu
  20.04 has 3.8. Neither pybind11, nanobind nor cppyy is installed. **Target Python ≥ 3.8.**
  Phase 0 finding: the development host's 3.11 has no development headers (`/usr/include/python3.11` holds only
  `pyconfig-64.h`), so the development host uses **3.8** (`/usr/include/python3.8/Python.h` is present) in a venv
  (pybind11 2.13.6, pytest).

C++ standard for the wrapper: **C++17**, compiled with **the same compiler and libstdc++ as the
Dyninst build** (taken from the env script). With GCC, `-std=c++17` code links safely against a
`-std=c++11` library built by the same GCC: the libstdc++ ABI (cxx11 `std::string`/`std::list`)
does not change with `-std`. Rules: never mix compilers; check `_GLIBCXX_USE_CXX11_ABI` at configure
time (§9.3). If a host ever needs C++11 throughout, pybind11 still supports it (nanobind does not).

### 2.2 Options

| | pybind11 | nanobind | cppyy | C shim + ctypes |
|---|---|---|---|---|
| Std / Python | C++11+, Py ≥ 3.7 (2.13) / 3.8 (3.x) | C++17+, Py ≥ 3.8 | any (JIT); needs a Cling/LLVM build | any; system 3.6 works |
| Build cost | header-only; CMake `pybind11_add_module` | small compiled support lib; CMake helper required | none at our side, but a ~100s-of-MB LLVM/Cling runtime per host (ppc64le/aarch64 wheels thin) | trivial |
| Binding effort | explicit, moderate | explicit, moderate (slightly less boilerplate) | ~zero: parses headers at runtime | high: every call/record hand-marshalled |
| Boost/TBB in headers | compiled once by GCC: no issue | same | **Cling must parse Boost.Thread/Atomic/Iterator + Dyninst headers built for GCC 15 libstdc++**: slow startup (seconds–tens), version-skew failures likely | not exposed (opaque handles) |
| Ownership/lifetime | `keep_alive`, holders, `shared_ptr`; mature | similar, stricter, less documentation for edge cases | raw C++ semantics leak into Python: dangling pointers easy | explicit handle registry: clear but manual |
| GIL control | `gil_scoped_release` | `gil_scoped_release` | possible, awkward | ctypes releases GIL by default (unsafe if we call back) |
| Crash isolation | none in-process | none | none | none in-process |
| Debuggability under gdb | good (normal .so) | good | poor (JIT frames) | good |
| Binary size / speed | larger, slower calls | ~3–5x smaller, faster | n/a | smallest |

### 2.3 Decision

**pybind11 (≥ 2.13) for `_pydyn`, over a Python-agnostic C++ core that also builds a standalone
JSONL probe.**

- pybind11 accepts C++11 and has no compiled support library. It is the safest choice across five
  hosts with different package-manager toolchains, it has the most documented answers for the ownership
  patterns in §5, and it vendors as one include directory (`pip download` once, then rsync it like
  `test_binaries`).
- Little of our code is binding glue. The snapshot design keeps the bound surface to roughly 30
  functions returning flat structs. So nanobind's speed and size advantages don't matter here, and
  switching later is mechanical. We'll revisit at Phase 3 if build times or wheel sizes start to
  matter.
- **cppyy is not used for the core.** Making Cling parse Boost.Thread and GCC-15 libstdc++ headers
  on ppc64le would be its own debugging project. Optional later: `pydyn.raw` exposes cppyy *if it is
  installed*, as a REPL escape hatch for one-off poking at fields we never bound.
- **The C shim idea is adopted in a different form.** `pydyn-probe` is a plain executable over the
  same core that prints JSONL. It covers hosts without Python headers, gives a clean gdb target
  (`gdb --args pydyn-probe cfg ...`), and lets the Python package fall back to `subprocess` when
  `_pydyn` is not built. The record schema is the same either way, so all Python-side logic
  (diff, explain, formats) runs on both.

---

## 3. Architecture

```
<checkout>/
  src/core/            pydyn_core (C++17, links Dyninst::{parseAPI,symtabAPI,instructionAPI,patchAPI,dyninstAPI})
    session.{h,cpp}      ParseSession: Symtab + SymtabCodeSource + CodeObject, threads, timing
    cfg_snapshot.{h,cpp} canonical CFG records (functions, blocks, edges, jump tables)
    insn_report.{h,cpp}  decode + operand/regset report; context-leak check
    live_ref.{h,cpp}     reference liveness solver with provenance (§7.4)
    slice_rec.{h,cpp}    recording Slicer::Predicates (§7.5)
    syms.{h,cpp}         PLT/relocations, versions, entry points, DWARF vars
    rewrite.{h,cpp}      BPatch binary-edit driver + trampoline extractor (§7.7)
    memsrc.{h,cpp}       in-memory CodeSource/CodeRegion for byte fixtures (§7.8)
    features.h.in        configure-time feature probes (§9.3)
  src/bind/_pydyn.cpp  pybind11 module
  src/probe/main.cpp   pydyn-probe (JSONL on stdout, logs on stderr)
  python/pydyn/
    model.py             dataclasses mirroring core records
    fmt_cfg.py           canonical text + JSON writers/readers
    diff.py, explain.py  CFG diff + frontier analysis
    builds.py            --dyninst resolution, install identity, build cache, feature sets (§9.4)
    worker.py            child-process job runner (env, ASLR, watchdog, rusage)
    triage.py            watchdog, progress parsing, gdb capture
    live.py, slice.py, syms.py, rewrite.py, asm.py
    cli.py               `pydyn` entry point (argparse subcommands)
  tests/               pytest + fixtures (§10)
  builds.toml          user aliases for --dyninst (optional, §9.4.1)
  cache/<host>/        per-install native builds: <label>-<id12>/{_pydyn*.so, pydyn-probe, IDENTITY.json, features.json, build.log}
  scratch/             ephemeral
```

The pure-Python package (`python/pydyn`) has no compiled dependency and is shared by all builds.
Only `_pydyn` and `pydyn-probe` exist once per install, in the cache.

Data flow for `pydyn cfg dump BIN`:

```
cli.py ── builds.resolve("--dyninst X") → cache entry (build on first use, §9.4)
cli.py ──spawn──> worker (python -m pydyn.worker, PYTHONPATH += cache entry, env: OMP_*, personality(ASLR))
                    └─ _pydyn.parse(BIN, threads=N) ─GIL released─> pydyn_core::ParseSession
                         Symtab::openFile → SymtabCodeSource(Symtab*) → CodeObject → parse() → finalize()
                    └─ _pydyn.cfg_snapshot(session) → vector<records> → Python model
                    └─ fmt_cfg.write_text(...) → BIN.cfg   (+ meta: build-id, sha, threads, aslr, timings)
cli.py <──── exit status, rusage (peak RSS), progress phases, stall reports
```

---

## 4. Which APIs to wrap first

Order follows the MVP: what `cfg dump/diff` and `insn` need first, then by debug-pattern frequency.

| Library | Wave | Wrapped as | Key installed declarations |
|---|---|---|---|
| **SymtabAPI** (open only) | 1 | inside `ParseSession` | `static bool Symtab::openFile(Symtab*&, std::string const&, ...)`, `Symtab::closeSymtab(Symtab*)`, `getArchitecture()`, `getAddressWidth()`, `getLoadOffset()`, `getEntryOffset()`, `isStripped()` |
| **ParseAPI** | 1 | snapshot | `SymtabCodeSource(SymtabAPI::Symtab*)`; `CodeObject(CodeSource*, CFGFactory* = NULL, ParseCallback* = NULL, bool defensiveMode = false, bool ignoreParse = false)`; `parse()`, `parse(Address, bool)`, `finalize()`, `funcs()`; `Function::{addr,name,retstatus,src,blocks,entry,callEdges,returnBlocks,exitBlocks,getJumpTables}`; `Block::{start,end,lastInsnAddr,targets,sources,getInsns,containingFuncs}`; `Edge::{src,trg,trg_addr,type,sinkEdge,interproc}`; `CodeObject::version(int&,int&,int&)` |
| **InstructionAPI** | 1 | `insn_report` | `InstructionDecoder(const void*, size_t, Architecture)`, `decode()`, `Instruction::{format,size,rawByte,isValid,getCategory,getOperation,getOperands,getReadSet,getWriteSet,readsMemory,writesMemory,getControlFlowTarget,getArch}`, `Operand::{format,isRead,isWritten,isImplicit,getReadSet,getWriteSet,readsMemory,writesMemory}` |
| **SymtabAPI** (rest) | 2 | `syms` | `getFuncBindingTable(std::vector<relocationEntry>&)`, `relocationEntry::{target_addr,rel_addr,name,getDynSym,...}`, `Symbol::{getMangledName,getPrettyName,getTypedName,getVersions,getVersionHidden,getLinkage,getVisibility,isInDynSymtab,getOffset,getPtrOffset,getRegion}`, `getInitOffset()`, `getFiniOffset()`, `getDependencies()`, `getAllVariables`, `findFunctionsByName`, `getContainingFunction`, DWARF `Variable`/`localVar`/`Type` |
| **DataflowAPI** | 3 | `live_ref`, `slice_rec` | `LivenessAnalyzer(Architecture, int width)`, `analyze(Function*)`, `query(Location, Type, const MachRegister&, bool&)`, `query(Location, Type, bitArray&)`, `getIndex`, `getABI()`; `ABI::getABI(Architecture)`, `get{Call,Return,Syscall}{Read,Written}Registers()`, `getReturnRegisters()`, `getParameterRegisters()`, `getAllRegs()`, `getIndexMap()`; `Slicer(AssignmentPtr, ParseAPI::Block*, ParseAPI::Function*, ...)`, `backwardSlice/forwardSlice(Predicates&)`, `Predicates` virtuals (`widenAtPoint`, `endAtPoint`, `followCall`, `addPredecessor`, `widenAtAssignment`, `addNodeCallback`, `modifyCurrentFrame`, `ignoreEdge`, `allowImprecision`); `AssignmentConverter::convert` |
| **BPatch** (binary edit) | 4 | `rewrite` | `BPatch::openBinary`, `BPatch_binaryEdit::writeFile(const char*)`, `insertSnippet`, `beginInsertionSet/finalizeInsertionSet`, `loadLibrary`, `BPatch_image::findFunction`, `BPatch_function::findPoint`, snippet ctors (`BPatch_funcCallExpr`, `BPatch_constExpr` incl. string constants, `BPatch_paramExpr`, `BPatch_arithExpr`) |
| **PatchAPI** | 4 (read-only) | `rewrite` | `PatchAPI::convert(const BPatch_addressSpace*)`, `convert(const BPatch_point*, BPatch_callWhen)` for point → address mapping in trampoline reports |

Deliberately **not** wrapped: `CFGModifier` and `PatchModifier` (mutation invalidates snapshots;
nothing in our patterns needs it); ProcControl and Stackwalker; `ParseCallback` subclasses
written in Python (§5.4).

---

## 5. Object lifetime, ownership and threads

### 5.1 Facts from the install (verified)

- `SymtabCodeSource(const char*)` sets `owns_symtab=true` and its destructor calls
  `Symtab::closeSymtab`. `SymtabCodeSource(Symtab*)` (both overloads) sets `owns_symtab=false`.
- `CodeObject::~CodeObject` does **not** own the `CodeSource`
  (`// NB: We do not own _cs. It is only a polymorphic view.`). It deletes the factory (if owned),
  the callback manager and the parser.
- `Symtab::openFile(obj, filename)` returns the **cached** `Symtab*` from `allSymtabs` for a
  path it has seen before (not `/proc`). `closeSymtab` decrements `_ref_cnt` and deletes the object
  at zero. Two sessions on the same path in one process therefore **share one Symtab, including any
  mutation**. Example: `image::findMain()` (dyninstAPI/src/image.C:520) calls
  `linkedFile->addSymbol(new Symbol("main", ...))` on stripped binaries. A BPatch session
  silently changes what a later raw-Symtab session on the same path sees.
- Blocks are split during parse. A cached `Block*` can still be valid memory but describe a
  different range. This is exactly what #2579 was: `JumpTableInstance::block` went stale after a
  later split ().
- `Instruction` is a value type with shared internals; copying it is cheap and safe.
- Parsing runs OpenMP: `#pragma omp parallel for` / `omp task` in Parser.C (345, 690, 727),
  SymtabCodeSource.C (460, 515), CodeObject.C (94), and `num_threads(num_workers)` in
  symtabAPI/dwarfWalker.C:303.

### 5.2 Ownership rules (snapshot layer, the default)

1. `ParseSession` (C++) owns, in construction order: `Symtab*` (via `openFile`), then
   `SymtabCodeSource` (non-owning ctor), then `CodeObject`. The destructor runs in reverse:
   `delete CodeObject` → `delete SymtabCodeSource` → `Symtab::closeSymtab`. One `closeSymtab` per
   `openFile`; never `delete` a `Symtab`.
2. Python holds `ParseSession` through a `std::shared_ptr` holder. Snapshot functions copy
   everything out into POD records before returning, so **no snapshot record refers to Dyninst
   memory**. Dropping the session at any time is safe.
3. **One build per path per process.** The session registry keys on
   `(realpath, st_dev, st_ino, st_mtime_ns, size)`. If the same path is reopened after the file
   changed (a rebuilt library), `pydyn` refuses with a clear error instead of returning the stale
   cached `Symtab`. The CLI avoids the issue entirely because each job runs in a fresh worker.
4. **No BPatch and raw-Symtab sessions on the same file in one process** (because of `findMain`
   mutation). The rewrite driver always runs in its own worker.
5. `memsrc` fixtures own their byte buffers. The `CodeObject` built over them is destroyed before
   the buffers.
6. **One Dyninst build per process.** Two installs have the same sonames (`libparseAPI.so.13.0`)
   and symbols, so the dynamic loader would bind both `_pydyn` copies to whichever was loaded first.
   `_pydyn` records the install it was built for, and on import it checks `/proc/self/maps` to make
   sure `libparseAPI`/`libsymtabAPI`/`libinstructionAPI`/`libcommon` were mapped from that install's
   `lib64`. On a mismatch it raises `BuildConflict`. Multi-build work always uses one worker per
   build (§9.4.5).

### 5.3 Live handles (interactive layer, opt-in)

For REPL use (`s = pydyn.open(BIN); f = s.func("foo"); f.blocks[3].insns`):

- `FunctionRef`, `BlockRef`, `EdgeRef` and `InsnRef` hold `shared_ptr<ParseSession>` (pybind11
  `keep_alive<0,1>` on accessors), so a handle keeps its session alive.
- A handle stores **`(session, generation, key)`**, not just a pointer. The key is the function
  entry address, or the block start plus its containing function. `ParseSession` bumps
  `generation` whenever a call can change the CFG (`parse(addr)`, `parseGaps`, `finalize`). A
  handle whose generation is old re-resolves by key (`findBlockByEntry`, `findFuncByEntry`) or
  raises `StaleHandle`. **We never dereference a cached `Block*` across a generation change**,
  which is the #2579 lesson applied to our own wrapper.
- Edges have no stable key in Dyninst. An `EdgeRef` is `(src block key, trg_addr, type)` and is
  re-resolved by scanning `src->targets()`.
- All handle methods are read-only.

### 5.4 GIL, OpenMP and TBB threads

- **Release the GIL** (`py::gil_scoped_release`) around every call that can take time or spawn
  threads: `openFile`, `parse`, `finalize`, `LivenessAnalyzer::analyze`, slices, `writeFile`,
  and the snapshot walk itself. Snapshot structs are built without the GIL, and Python objects are
  made after reacquiring it.
- **No Python code runs on Dyninst threads.** We never expose `ParseCallback`, `Slicer::Predicates`
  or `CFGFactory` overrides written in Python, because they would run on OpenMP workers and need
  the GIL there (deadlock-prone, slow). Every hook is C++ inside `pydyn_core` and records events
  into a vector or lock-free queue that is returned after the call.
- **Thread count:** `omp_set_num_threads(n)` sets the calling thread's `nthreads-var`, and
  `parse()` is called from that thread, so `_pydyn.set_threads(n)` works in-process for the parse
  regions. **`OMP_WAIT_POLICY`, `OMP_PROC_BIND`, `OMP_DYNAMIC` and `GOMP_SPINCOUNT` are read when
  libgomp loads** and can only be set through the environment before `_pydyn` is imported. The
  worker sets them in the child's env. The #2403 overhead collapse (96-thread teams over 50-element
  loops with active spin, 312 s vs 23 s with `OMP_WAIT_POLICY=passive`,)
  is the reason `pydyn` records all OMP vars in every output header and defaults to
  `OMP_WAIT_POLICY=passive` for worker jobs, unless `--omp-wait active` is given.
- **Never `fork()` after libgomp has started threads.** The worker uses
  `multiprocessing.get_context("spawn")` or a plain `subprocess`, never `fork`.
- **Ctrl-C:** an in-process parse can't be interrupted, because the Python signal handler runs only
  after `parse()` returns. In CLI mode the parent kills the worker's process group. The library
  docstring says so.
- TBB: Dyninst creates its own concurrent containers and arenas. We create no TBB arenas, so
  there is nothing to configure.

### 5.5 Errors and crashes

- C++ exceptions are translated to `pydyn.DyninstError` subclasses.
- `assert()` failures and SIGSEGV kill the process. In worker mode the parent reports the signal,
  the last 50 stderr lines, the last progress phase, and (with `--gdb-on-crash`) a backtrace
  (§7.6). This is the main reason the CLI defaults to workers.

---

## 6. Canonical formats

All formats are UTF-8 with `\n` line endings, carry a schema tag, and sort deterministically.
Addresses are lowercase hex with `0x` and no padding.

### 6.1 Provenance header (shared by every format)

```
# pydyn-cfg/1
# file=/home/.../libtorch_python.so sha256=... build-id=9f2c... arch=x86_64 width=8 stripped=no
# dyninst=13.0.0 build=pr-edge-kind install=<workspace_root>/pr-edge-kind/install id=3f9a1c07e2b4
# dyninst-src=96e2f6a7a6 src-dirty=no install-stale=no cxx=g++-15.2.0 features=edge_flags,edge_kind_v2
# pydyn=0.1.0 entry=hostA/pr-edge-kind-3f9a1c07e2b4 host=hostA threads=1 omp_wait=passive aslr=off parse=hints+gaps:no
# timing open=1.2s parse=38.4s finalize=2.1s snapshot=4.0s peak_rss=3.1GiB
```

`diff` ignores lines starting with `# timing` and uses the remaining header fields to label the
two sides ("A: master@525ae8084d threads=1, B: pr-edge-kind@<sha> threads=1"). Build fields
come from the selected cache entry's `IDENTITY.json` (§9.4.2). `id` is the install identity hash,
so two dumps with the same `id` came from byte-identical Dyninst installs, whatever their labels.
`dyninst-src` is the source worktree's HEAD when it can be found next to the install
(`<ws>/dyninst`, the workspace layout), otherwise `unknown`. It is a label, not proof of what was
built; `install-stale` says whether the two may disagree (§9.4.4).

### 6.2 Canonical CFG text (`.cfg`)

One self-contained record per line, so that `sort`, `grep` and line diff work without context.
Blocks and edges are **global** objects in ParseAPI (blocks are shared between functions), so they
are emitted once, not per function.

```
F 0x8d2300 at::foo(int) ret=RETURN src=HINT nblk=43 entry=0x8d2300 nexit=3 njt=1
B 0x8d23c0 0x8d23cf last=0x8d23cb nf=1 f=0x8d2300 ninsn=4
E 0x8d23cf BRANCH ind 0x8e0010 f=0x8d2300 jt=0x8d23cf
E 0x8d23cf BRANCH ind sink
E 0x8d23cb FALLTHROUGH - 0x8d23cf
E 0x8d24a0 CALL - 0x401230
E 0x8d24a0 CALL_FT - 0x8d24a5
E 0x8d24b0 BRANCH cond,tail 0x9a0000
J 0x8d23cf base=0xf26e10 end=0xf26e28 stride=4 rsize=4 zext=1 n=6 0xf26e10:0x8e0010 0xf26e14:0x8e0040 ...
X 0x8d23e0 invalid bytes=c5fc11470c       (undecodable insn at end of a block: parse stop)
```

- `F <entry> <name> ret=<FuncReturnStatus> src=<FuncSource> nblk= entry= nexit= njt=`. Name is
  `Function::name()`. Aliases are folded into the `syms` view, not here.
- `B <start> <end> last=<lastInsnAddr> nf=<containingFuncs> f=<lowest containing func entry> ninsn=`.
- `E <src-block-last-insn> <KIND> <flags|-> <target|sink>`. Flags are a comma list from
  `cond, ind, tail, interproc, nt` (nt = not-taken side). The source key is the **last
  instruction address of the source block**, because the edge leaves there, so a block split that
  moves the start doesn't make every outgoing edge differ. `jt=` links to the jump table.
- `J <jump insn addr> ...` comes from `Function::getJumpTables()`: `tableStart`, `tableEnd`,
  `indexStride`, `memoryReadSize`, `isZeroExtend`, and `tableEntryMap` in table order.
  **No `S` (successor-order) line** (Phase 0 finding): `Block::targets()` is a `std::set<Edge*>`
  (`CFG.h:244`), ordered by pointer value, so "the order the parser produced" is not observable
  through the public API and would be non-deterministic noise. The `J` entries keep table order,
  which is deterministic.
- `X` lines mark blocks ending in an invalid instruction (`Instruction::isValid()==false`) with
  the raw bytes, which is the #2613 decoder → false NORETURN pattern ().
- Sort order: by record letter (`F B E J X`), then by address, then by the remaining fields
  lexicographically. This is a total order, so the dump is byte-identical when the CFG is identical.

**Edge kind/flag derivation.** The installed `Edge` has only `type()` (`EdgeTypeEnum`: `CALL,
COND_TAKEN, COND_NOT_TAKEN, INDIRECT, DIRECT, FALLTHROUGH, CATCH, CALL_FT, RET, NOEDGE`),
`sinkEdge()` and `interproc()`. pydyn normalizes to the #2626/#2641 vocabulary so dumps from
master and from the #2641 branch line up:

| `type()` on master | kind | flags (derived) |
|---|---|---|
| CALL | CALL | `interproc` |
| COND_TAKEN | BRANCH | `cond` (+`interproc`; `tail` if interproc and target is a function entry) |
| COND_NOT_TAKEN | FALLTHROUGH | `cond,nt` |
| INDIRECT | BRANCH | `ind` (+`interproc`/`tail` as above) |
| DIRECT | BRANCH | (+`interproc`/`tail` as above) |
| FALLTHROUGH / CALL_FT / CATCH / RET | same | `interproc` for RET |

When the configure-time probe finds `Edge::isConditional()/isIndirect()/isTailCall()` (§9.3),
those parser-written flags are used, and `meta edge-flags=parser`. Otherwise
`meta edge-flags=derived`. `tail` is marked `tail?` when derived, because the derivation is our
guess and not the parser's. `--raw-types` prints the master enum names instead, for
byte-compatibility with old probes.

**Same vocabulary across builds.** The core always computes the derived kind and flags from
`type()`/`interproc()`, on every build. Builds with parser flags *also* carry those flags. So a
cross-build diff can always compare like with like. When the two sides have different flag
sources, `diff` defaults to `--flags common`: both sides use derived flags, the parser-only flags
are shown in a separate section ("flags differing only between parser and derived:"), and the
header says so. Without this, a diff of master against #2641 would be all `tail?`/`tail` noise.
`--flags native` compares each side's best flags instead.

### 6.3 Symbolic keys for cross-build diffs

Two builds move addresses. `--key sym` rewrites every address as `<func>+<off>`, where `<func>` is
the lowest-address containing function's name (mangled, so it is unique) and `<off>` is the offset
from that function's entry. Addresses outside any function stay absolute and are tagged `@abs`.
Matching then works across builds whenever the function bodies match. A diff of two builds of the
same source (#2640 vs #2620 block counts) shows only the functions whose code or parse differ.
`--key addr` (the default) is right for same-binary comparisons (threads, ASLR, Dyninst versions).
Note: parse output is in file offsets (Symtab offsets), so **ASLR never changes printed addresses**.
It changes only parse order ().

### 6.4 JSON

`--json` writes the same records as JSON Lines (one object per line; first line is
`{"schema":"pydyn.cfg/1","meta":{...}}`). This streams for libtensorflow_cc-size inputs: about
9M blocks and 16M edges, against tens of GB for a single JSON document. Keys:
`{"r":"E","src":"0x8d23cf","kind":"BRANCH","flags":["ind"],"trg":"0x8e0010","jt":"0x8d23cf","f":"0x8d2300"}`.
Addresses are hex strings, so 64-bit values survive JavaScript and `jq`.

### 6.5 Diff output (`pydyn-cfgdiff/1`)

Text, grouped by function, most-changed first:

```
# pydyn-cfgdiff/1 flags=common
# A: libtensorflow_cc.so.2 build=master id=91c0d4e8aa10 src=525ae8084d threads=1  aslr=on
# B: libtensorflow_cc.so.2 build=master id=91c0d4e8aa10 src=525ae8084d threads=48 aslr=on
summary funcs +0 -0 ~48  blocks +130 -7  edges +311 -12  jt ~9  invalid +0 -0
~F 0x8d2300 at::foo(int) nblk 41->43 ret RETURN=RETURN
  -B 0x8d23c0 0x8d23d4 last=0x8d23cf
  +B 0x8d23c0 0x8d23cf last=0x8d23cb
  +B 0x8d23cf 0x8d23d4 last=0x8d23cf
  +E 0x8d23cf BRANCH ind 0xf2aa00 jt=0x8d23cf
  ~J 0x8d23cf n 6->8 end 0xf26e28->0xf26e30
```

- Prefixes: `+` only in B, `-` only in A, `~` changed record with the same key (functions by
  entry, blocks by start, jump tables by jump address). Block and edge changes are listed under
  every function containing them, once per function, with `(shared nf=3)` when relevant.
- `--json` writes `{"schema":"pydyn.cfgdiff/1","a":meta,"b":meta,"summary":{...},"funcs":[{"key":..,"change":"~","fields":{..},"blocks":{"+":[],"-":[]},"edges":{...},"jt":{...}}]}`.
- Exit status: 0 identical, 1 different, 2 error (the same convention as `diff(1)`), so shell
  loops and the harness can gate on it.

---

## 7. CLI

`pydyn` subcommands share these options: `--dyninst SEL` (repeatable on multi-build commands,
§7.9 and §9.4; default `PYDYN_DYNINST`, then `master`), `--threads N` (default 1: deterministic first),
`--aslr on|off|inherit` (`off` = `personality(ADDR_NO_RANDOMIZE)` in the worker, equivalent to
`setarch -R`), `--omp-wait passive|active`, `--timeout`, `--stall SECS`, `--gdb-on-crash`,
`--outdir` (default `./pydyn-out` under the CWD; **never /tmp or /dev/shm** on shared hosts),
`--inproc`, `--json`, `--dyninst-debug parsing,slicing,liveness,...` (sets the matching env
knobs in the worker and captures them to `<outdir>/<job>.dyninst.log`).

### 7.1 `pydyn cfg`

- `cfg dump BIN [-o F.cfg] [--key addr|sym] [--funcs RE] [--no-gaps] [--raw-types]`
- `cfg diff A.cfg B.cfg [--key ...] [--funcs RE] [--stat] [--json]`. Either side may also be a
  binary, which is then dumped first with the given options.
- `cfg repeat BIN -n 20 [--threads 1,48] [--aslr on]` runs N worker dumps, hashes each canonical
  dump (sha256 of the body without timing lines), clusters the hashes, and prints the clusters with
  frequencies and a representative diff against the largest cluster:
  `3 variants: 17/20 h=ab12.. | 2/20 h=cd34.. (8 lines) | 1/20 h=ef56.. (950 lines)`.
  This one command covers the #2579 workflow (13% bad on libtorch_python, 0/45 with `setarch -R`).
  It also checks the expectation in: a diff between
  two runs of the same build is non-determinism unless ASLR is off.
- `cfg explain A.cfg B.cfg --bin BIN [--bin-b BIN2] [--max 20]` (Phase 2, §7.1.1).

#### 7.1.1 `cfg explain`: frontier blocks and boundary disassembly

The diff tells *what* differs, but debugging needs *where it started*. `explain`:

1. Builds the union graph of A and B over `--key`. Marks changed nodes (blocks added, removed or
   resized; functions whose retstatus changed) and changed edges.
2. **Frontier** = changed blocks that have at least one *unchanged* predecessor along an
   intraprocedural edge, or are function entries. Changes reachable only through other changes
   are consequences, not causes. Reported in address order, capped by `--max`.
3. For each frontier item, classifies the most likely cause with fixed rules taken from our cases:
   - **split**: same byte range in A and B, different block boundaries. Lists the edge whose target
     lands mid-block in one side only, and its source (for example, an overrun jump-table entry
     from another table, the #2579 mechanism).
   - **jump table**: a `J` record changed (`n`, `end`, entry set). Prints both tables side by side,
     the table base of the next table (the over-read pattern from #2621), and the successor order (`S`).
   - **retstatus cascade**: a `CALL_FT` is missing or added. Follows the callee chain through `F`
     records until the function whose retstatus changed *without* a callee cause. Prints the chain
     (`opt::opt -> Option::Option NORETURN <- X 0x... invalid c5fc11470c`), which is the #2613
     decoder → false NORETURN → missing CALL_FT path.
   - **decode**: an `X` record differs, or a block ends earlier on one side. Hands off to `insn`
     with a context window.
   - **flags only**: same edges, different flags (a `tail`/`cond` difference between flag sources).
4. Prints, for each frontier block, the disassembly of the block on both sides plus `--ctx K`
   instructions before and after the boundary. This needs `--bin` (and `--bin-b` for two builds),
   because dumps don't carry bytes. Disassembly comes from `insn_report` over
   `Block::getInsns`, decoded from the binary through a fresh session.

### 7.2 `pydyn insn`

- `insn --arch x86_64 HEXBYTES [--addr A]` decodes raw bytes with no binary. `--arch` takes
  `x86_64|i386|aarch64|ppc64le|riscv64|amdgpu_gfx9xx`, mapped to `Dyninst::Architecture`.
- `insn BIN --addr A [--context N]`, `insn BIN --func F`, `insn BIN --block A` decode from the
  parsed CFG (`Block::getInsns`) or, with `--linear`, straight from region bytes.
- Report per instruction (text, or `--json`):
  ```
  0x279ce557  f3 48 0f bc c7   tzcnt rax, rdi            len=5 valid=1 cat=c_NoCategory op=e_tzcnt
    operands: [0] rax W  [1] rdi R
    read:  rdi              (implicit: -)
    write: rax, zf, cf, ... (implicit: flags)
    mem: read=0 write=0  cft: -
    prefixes(x86): f3(REP) 48(REX.W)  decoder-context: clean
  ```
  The prefix row is computed in Python from the raw bytes (legacy prefixes, REX, VEX/EVEX lead
  bytes) and printed **next to** what the decoder made of them. That makes "REP add" and
  "REP bsf" (the #2617/#2619/#2653 family,) visible at once.
- `--check-context` is the regression probe for sticky decoder state (#2653). It decodes each
  instruction twice, (a) with a fresh `InstructionDecoder` and (b) as part of the real stream from
  the start of its block (or `--prime HEX` bytes first), then compares `format()`, operation id,
  read/write sets and length. Any difference is reported as `decoder-context: LEAK (prev insn f3...)`.
  Run over a whole binary with `--all` and report counts per opcode key, like the F3/F2 survey.
- `--vs-objdump [--objdump PATH]` shells out to binutils (configurable, for a newer objdump than the
  system's) and lists mnemonic/length mismatches.
- Invalid decodes print `valid=0`, the bytes, and whether the install has the Zydis length-recovery
  path (`features.zydis`) with the length it produced. pydyn only reports this, with no advice
  to enable it.

### 7.3 `pydyn syms` (Phase 2)

- `--plt`: `getFuncBindingTable()` rows: PLT slot (`target_addr`), GOT slot (`rel_addr`), symbol name,
  and the **bound definition** found by resolving the name through `getDependencies()` (each dep
  opened in the same worker, read-only), printed as `foo@plt 0x1030 -> libc.so.6:foo@@GLIBC_2.2.5 0x...`.
  Unresolved and duplicate bindings are flagged.
- `--versions`: every symbol with `getVersions()` and `getVersionHidden()`, the default-version
  marker (`@@` vs `@`) and `getVersionSuffix()`. Duplicate names with different versions
  (the #2638 case) are grouped.
- `--entry-points`: `getEntryOffset()` (`_start`), `getInitOffset()` / `getFiniOffset()`
  (DT_INIT/DT_FINI), symbols named `main`/`_init`/`_fini`, and **Dyninst's view of main**. The last
  comes from a BPatch worker: `openBinary` runs `image::findMain()` (internal, not a public API),
  and we then look up `main` in the image. Output has one column per source, so a stripped-binary
  disagreement (#1922) is one table.
- `--vars [--func F]`: DWARF globals/locals with type names, sizes and location lists (formatted
  `VariableLocation`s), for `DW_OP_addrx`-style checks (#2606).
- `--funcs`: Symtab functions vs ParseAPI functions (hint-only, parse-only, retstatus), which explains
  why a function a user expects is missing from the CFG.

### 7.4 `pydyn live` (Phase 3)

- `live BIN --addr A [--before|--after] [--reg R]` answers with `LivenessAnalyzer::query` (the
  authoritative answer), printing live registers by name. Names come from `ABI::getIndexMap()`
  inverted to `MachRegister::name()`.
- `--why` runs **`live_ref`**, a reference solver inside pydyn_core that recomputes block
  liveness from public pieces: per-instruction read/write sets (InstructionAPI, implicit
  operands included), the `ABI` bit arrays (call read/written, return read, syscall
  read/written), and the CFG edges with the same `Intraproc` filtering. Each bit is tracked with
  **provenance**: the use site that made it live, or the ABI rule (`call-read at 0x... (CALL)`,
  `return-read at exit block 0x...`, `syscall-read`, `tail-call edge COND_TAKEN -> entry 0x...`),
  plus the path of blocks through which it propagated. The answer is shown with Dyninst's:

  ```
  r3 @ 0x10001234 before: Dyninst=dead  reference=LIVE  <-- MISMATCH
     reason: ppc conditional return (beqlr) at 0x10001240: return-read(r3)
     path: 0x10001234 -> 0x10001238 -> 0x10001240 [COND_TAKEN sink]
  ```

  A mismatch is the most useful output: it points at the rule Dyninst applies differently. The
  reference rules are **explicit and versioned** (`--rules master-525ae80`, `--rules tailcall-2625`)
  and mirror dataflowAPI/src/liveness.C at the given commit. The #2625 change, for example, is one
  switch: `branchesIntoFunction ⇒ call-read + return-read`. Rule drift is caught by the
  `live_ref == LivenessAnalyzer` agreement test over fixtures (§10).
- `--audit-ipa-ra FUNC|--all` targets -fipa-ra (#2313/#2319, and the GCC noipa note in). For each call site, it lists caller-saved registers (per `ABI`)
  that are **read in the fall-through before being written**, meaning the caller relies on the
  callee preserving a register the ABI says the callee may clobber. Those call sites are where
  Dyninst's ABI-based instrumentation can break correct code.
- `--abi ARCH` dumps the ABI sets by register name. `--abi ARCH --vs FILE` diffs them against
  another dump (the `abicmp` workflow, now one command and arch-independent).

### 7.5 `pydyn slice` / `pydyn jt` (Phase 3)

- `slice BIN --addr A (--reg R | --insn-defs | --insn-uses) [--backward|--forward] [--follow-calls]`
  - `AssignmentConverter::convert` builds the assignments of the instruction at `A`, and the user
    picks one by register (or all).
  - `slice_rec::RecordingPredicates` subclasses `Slicer::Predicates`. Each virtual
    (`widenAtPoint`, `endAtPoint`, `followCall`, `addPredecessor`, `widenAtAssignment`,
    `addNodeCallback`, `ignoreEdge`, `modifyCurrentFrame`) forwards to configurable default
    behaviour **and logs** `(callback, assignment/addr, decision)`.
  - Output: slice nodes (address, `format()`, assignment `AbsRegion`s), edges, and a **stops table**:
    every frontier where the slice ended, with the reason (no predecessor, `endAtPoint`, widened,
    call not followed, cross-function, or an instruction whose semantics are missing, e.g. a
    `vmovss` with no semantics behind the table load, the #2640 stop).
- `jt BIN --jump A` is the jump-table view. Authoritative data comes from the parse:
  `Function::getJumpTables()[A]` (base, end, stride, read size, zero-extend, `tableEntryMap`),
  the resolved targets in parser order, edges out of the block containing A, and the start of the
  next table (to spot over-reads). The analyzer's own slice (inside ParseAPI's
  IndirectControlFlowAnalyzer, **not public**) is shown in two ways, clearly labelled:
  (a) the `DYNINST_DEBUG_PARSING` / `DATAFLOW_DEBUG_SLICING` log captured from the worker and
  **filtered to A's function and the slice that started at A**, and (b) a generic backward slice
  from A's target expression through `slice_rec`, as an approximation that may differ from the
  analyzer.

### 7.6 `pydyn triage` and the worker watchdog (core in Phase 1, gdb in Phase 2)

Every worker job (and `pydyn triage -- <any command>`) runs under `pydyn.worker`, which fixes the
failure modes of earlier ad-hoc watchers:

| Old failure | pydyn rule |
|---|---|
| matched processes by path or `pgrep -f`, hitting the grep, the shell or ssh () | track **only the PID we spawned**, in its own process group (`start_new_session=True`); descendants via `/proc/<pid>/task` and `/proc/*/stat` ppid walk from that PID; kill by PGID only |
| parsed `ps -o etime` (`[[dd-]hh:]mm:ss` formats) | elapsed = `time.monotonic()` in the parent; CPU = `/proc/<pid>/stat` utime+stime in clock ticks |
| 2 s polling missed short phases | progress comes from **stderr lines as they arrive** (event-driven reader thread), not polling; resource sampling every 1 s is separate |
| peak RSS guessed from samples | `VmHWM` from `/proc/<pid>/status` while alive, plus `resource.getrusage(RUSAGE_CHILDREN).ru_maxrss` after exit |

- **Phases:** the worker sets `DYNINST_DEBUG_PROGRESS=1` (Phase 1 finding: in master,
  `progress_printf` is only called on the dyninstAPI binary-write path, so parse-only jobs get their
  phases from pydyn's own `pydyn-progress` markers). The variable in master is
  `DYNINST_DEBUG_PROGRESS`, read in common/src/debug_common.C and dyninstAPI `check_env_value`,
  printed by `progress_printf`. There is no `DYNINST_REPORT_PROGRESS`, so pydyn accepts that
  spelling as an alias and maps it. The worker parses the timestamped `progress_printf` lines into
  a phase table (`phase, start, duration, rss at start/end`) and adds its own markers
  (`open`, `codeobject`, `parse`, `finalize`, `snapshot`, `write`).
- **Stall detection:** no new progress line for `--stall S` seconds. The stall is classified by
  the CPU delta over that window: high CPU means **spin/overhead** (the #2403 shape: 8712% CPU,
  workers in `gomp_team_barrier_wait_end`); near zero means **blocked/deadlock**; one thread at 100%
  means **long serial phase**. Thread count and per-thread state come from `/proc/<pid>/task/*/stat`.
- **On stall or crash** (`--gdb-on-crash`, `--gdb-on-stall`): run
  `gdb -p PID -batch -nx -ex "set pagination off" -ex "thread apply all bt 30"` (gdb path
  configurable) with a 120 s timeout, save it to `<outdir>/<job>.stall-<n>.bt`, and attach a
  summary that groups identical stacks (`95 threads: gomp_team_barrier_wait_end <- ...`). A crash
  is caught with a SIGSEGV/SIGABRT hook in the worker that stops the process with `SIGSTOP` and
  tells the parent to attach. Ptrace on our own child is allowed even with `ptrace_scope=1`.
  Cores are not relied on, because abrt eats them on RHEL ( note).
- **OMP knobs:** `--threads`, `--omp-wait`, `--omp-bind` set `OMP_NUM_THREADS`, `OMP_WAIT_POLICY`,
  `OMP_PROC_BIND` in the child. All of them go into the output header, and the effective team size
  is confirmed by `omp_get_max_threads()` in the worker.
- `triage` writes `<outdir>/<job>.triage.json`: command, env diff, exit status/signal, wall, CPU,
  peak RSS, phases, stalls and backtrace paths.

### 7.7 `pydyn rewrite` (Phase 4)

```
pydyn rewrite BIN -o OUT \
   --at entry:foo --call 'check(id, id+0x100, id+0x200, id+0x300)' \
   --at exit:'re:^bar' --call 'log("bar exit")' \
   [--lib libcheck.so] [--run 'ARGS'] [--tramps] [--check far-ref,spr,strconst]
```

- **Spec language.** A tiny grammar, parsed in Python, built into BPatch snippets in C++:
  points `entry|exit|call|addr:<A>` per function name or regex. Snippet terms: call with int
  constants, `"string"` constants (`BPatch_constExpr(const char*)`), `paramN`, `retval`, `id`
  (a per-point counter), `+ - *`, plus `counter NAME++`. This covers the regression mutators of
  #2614 (one string reused at many points), #2596 (`check(id, id+0x100, ...)`, including a held
  register across the call) and #2534 (an enclosing expression around a call).
- **Driver:** `BPatch::openBinary(BIN, openDependencies=false)`, `loadLibrary(--lib)`,
  `beginInsertionSet`, `insertSnippet` per point, `finalizeInsertionSet`,
  `writeFile(OUT)`. All of it runs in a worker under the watchdog, because TF-size rewrites take
  hours and 100–237 GB.
- **`--run`:** run `OUT` (or an executable that loads it) under the watchdog with the right
  `LD_LIBRARY_PATH`/`DYNINSTAPI_RT_LIB`. Records exit status, signal, and stdout/stderr tails.
- **`--tramps`:** open `OUT` with Symtab (fresh worker, per §5.2 rule 4). Locate the
  `.dyninstInst` region. For each instrumented point, decode the springboard at the original
  address, follow it into `.dyninstInst`, and disassemble until control returns to original code.
  Prints a per-point listing like:
  ```
  point entry:foo 0x401130 -> springboard jmp 0x10003000
    tramp 0x10003000: push rax ... call check@plt ... jmp 0x401135
  ```
- **`--check` checkers** run over the trampoline listings:
  - `far-ref`: every RIP-relative operand and absolute address in `.dyninstInst` must resolve into a
    mapped section of OUT. Flags disp32 overflow and absolute addresses in PIC output (#2577 far
    PLT/RIP-rel,).
  - `spr` (aarch64): system registers read in a tramp (`mrs fpcr/nzcv`) must be restored
    (`msr`) on every exit path, and the SP adjustment must be balanced (#2534).
  - `strconst`: count copies of each string constant in OUT's data. N copies for one string
    reused at N points is the #2614 leak.
  - `args` (aarch64): argument registers `x0..x7` are written just before the `blr`, and no arg
    register is clobbered by evaluating a later argument (#2596).

### 7.8 Cross-arch fixtures (Phase 2)

- `pydyn.asm.Fixture(arch, insns=[(bytes, comment), ...], funcs=[(name, offset)], base=0)` lays
  out bytes from `base` (zeros between instructions), the same contract as the
  `tests/unit/parseAPI/memory_code_source.h` helper on the #2641 branch (not on master yet).
  `memsrc` reimplements that pattern inside pydyn_core: `CodeRegion` (`isValidAddress`,
  `getPtrToInstruction`, `isCode`, `getArch`, ...) and `CodeSource` subclasses, which are public
  virtual interfaces. **No Dyninst change is needed.**
- Fixtures can be written in YAML (`arch`, `funcs`, `insns: ["f3 48 0f bc c7  # tzcnt", ...]`) and run with any
  subcommand that takes a binary: `pydyn cfg dump --fixture case.yaml`, `pydyn live --fixture ...`.
- Optional text assembly: if `llvm-mc` or a cross `as` is installed, `Fixture.asm(arch, "beqlr\nblr")`
  assembles to bytes and **stores the bytes** in the fixture, so tests don't depend on the
  assembler later. Hand-encoded bytes stay canonical, as in the mcs tests.
- Since the install decodes all five host arches, every fixture runs on every host. Only `rewrite`
  and `--run` need the native architecture.

### 7.9 Multi-build commands

Passing `--dyninst` more than once runs the same job under each build and compares the results.
Each build runs in its own worker (§9.4.5). Sides are labelled `A`, `B`, ... in the order given,
and every label shows `build=<label> id=<id12> src=<sha>`.

| Command | Multi-build behaviour | Output |
|---|---|---|
| `cfg diff --dyninst X --dyninst Y BIN` | dump BIN under X and Y (same `--threads/--aslr/--key`), diff in the parent (pure Python) | `pydyn-cfgdiff/1`, `--flags common` by default (§6.2) |
| `cfg repeat --dyninst X --dyninst Y BIN -n N` | the N-run matrix per build; clusters per build, then a cross-build diff of the largest clusters | per-build variant table + one diff |
| `cfg explain ... --dyninst X --dyninst Y` | dumps as above; boundary disassembly uses each side's own build | as §7.1.1, columns per build |
| `insn --dyninst X --dyninst Y (HEX\|BIN --addr A\|--all)` | decode under each build; one table row per instruction, columns per build; `--diff-only` keeps rows where format/length/category/read/write differ | the #2617/#2619/#2653 before/after table in one command |
| `live --dyninst X --dyninst Y BIN --addr A [--why]` | Dyninst's answer per build, plus the reference solver with each build's matching rule set (default rules picked per build from its features) | per-register table, one column per build |
| `syms --dyninst X --dyninst Y BIN ...` | each view per build, diffed by key (symbol name+version, PLT slot, entry kind) | only differing rows by default |
| `rewrite --dyninst X --dyninst Y BIN ...` | rewrite to `OUT.<label>` per build; optional `--run` and `--tramps` per output; compare exit status, tramp listings, checker results | per-build summary + tramp diff |
| `slice`, `jt` | allowed; per-build reports side by side; no structural diff in v1 | side by side |
| `triage` | single build only (it wraps an arbitrary command) | — |

Rules:
- **Same input, same options.** All sides get identical job options. Per-side overrides are not
  supported in v1 (`--threads` differences belong to `cfg repeat`).
- **Scheduling:** sides run one after the other by default, because one TF-size parse is already
  37–100 GB. `--parallel-builds` runs them at once when the input is small. The parent checks
  `MemAvailable` against the size of the input binary and refuses parallel runs above a
  configurable ratio.
- **Same build twice** (`--dyninst master --dyninst master`) is allowed and useful as a
  determinism control. If both sides resolve to the same `id`, the header says so.
- **Feature differences** between sides go into the output header (`features A=… B=…`). The
  comparison always uses the common vocabulary (§6.2), so a feature difference never shows up as a
  data difference.

---

## 8. Python library API (sketch)

```python
import pydyn

with pydyn.open("libfoo.so", threads=1) as s:          # ParseSession, in-process
    snap = s.cfg()                                       # pydyn.model.CFG (records only)
    snap.write("foo.cfg")
    f = snap.func("at::foo(int)")
    for e in snap.edges_from_block(f.entry):
        print(e.kind, e.flags, e.trg)

d = pydyn.cfg.diff("a.cfg", "b.cfg", key="addr")         # pure Python, no Dyninst needed
print(d.summary); d.write("ab.diff")

r = pydyn.insn.decode("x86_64", bytes.fromhex("c5fc11470c"))
print(r.text, r.valid, r.read, r.write)

job = pydyn.worker.run("cfg-dump", "libtensorflow_cc.so.2", threads=48, aslr="on",
                       stall=600, gdb_on_stall=True)     # isolated, watched
print(job.peak_rss, job.phases, job.result_path)
```

`pydyn.model`, `pydyn.cfg.diff`, `pydyn.cfg.explain` (except boundary disassembly) and all
format readers are **pure Python**, so diffs and analysis run anywhere, including laptops and
hosts without a Dyninst build, from dumps copied off the lab hosts.

---

## 9. Packaging against an existing install

### 9.1 Build

Users normally don't run this: `pydyn --dyninst X` runs it on first use into the cache (§9.4).
This is what the cache runs, and it also works by hand for debugging the build:

```
cmake -S <checkout>/src -B <checkout>/cache/$HOST/<label>-<id12>.tmp-<pid>/build \
      -DDyninst_DIR=<install>/lib64/cmake/Dyninst \
      -DPython_EXECUTABLE=/usr/bin/python3.11 \
      -Dpybind11_DIR=$(python -c 'import pybind11; print(pybind11.get_cmake_dir())') \
      -DCMAKE_CXX_COMPILER=<the install's compiler, §9.4.2> \
      [-DCMAKE_CXX_COMPILER_LAUNCHER=ccache] \
      -DPYDYN_IDENTITY_JSON=<path>         # baked into _pydyn for the import-time check (§5.2 rule 6)
cmake --build ... -j <min(8, nproc)>
```

- `find_package(Dyninst 13.0 REQUIRED COMPONENTS parseAPI symtabAPI instructionAPI patchAPI dyninstAPI)`,
  then `target_link_libraries(pydyn_core PUBLIC Dyninst::parseAPI ...)`. Boost, TBB and ElfUtils
  come through the exported targets, so the configuration matches the Dyninst build.
- OpenMP: link `OpenMP::OpenMP_CXX` in pydyn_core only to call `omp_get_max_threads` /
  `omp_set_num_threads`, and check that it resolves to the **same libgomp** the Dyninst libraries
  use (`ldd` comparison as a configure-time test).
- RPATH: `INSTALL_RPATH` = the Dyninst `lib64` dir plus the dep dirs from the targets, so `_pydyn`
  imports without `LD_LIBRARY_PATH` on hosts where the env script normally sets it (some hosts need it).
  A `pydyn doctor` command prints the resolved `ldd` of `_pydyn` and the Dyninst version/sha it was
  built against.
- **One native build per (host, install identity), managed by the cache** (§9.4). There is a
  single `bin/pydyn` entry script (pure Python, fixed interpreter). It never imports `_pydyn`
  itself; it resolves `--dyninst` and starts workers with the cache entry on `PYTHONPATH`.
  `PYDYN_BUILD=<entry dir>` remains as an expert override that skips resolution.
- No pip/wheel for now; the build tree is used in place. A `pyproject.toml` with
  scikit-build-core can be added later; it needs Python ≥ 3.8, which we target anyway.
- pybind11 comes from the interpreter's environment (`pip install pybind11` in the venv);
  the build takes its CMake dir from `pybind11.get_cmake_dir()`.

### 9.2 No Dyninst source changes

Everything above uses installed headers and exported symbols only. Internal behaviour we need
(analyzer slices, findMain) is reached through public effects: debug-log capture, BPatch side
effects, and reimplemented reference models. Each such spot is labelled in the output as derived.

### 9.3 Feature probes (configure time)

`check_cxx_source_compiles` against the chosen install produces `features.h` and
`pydyn.features` at runtime:

| Feature | Probe | Effect |
|---|---|---|
| `edge_flags` | `e->isConditional(); e->isIndirect(); e->isTailCall();` | parser flags in dumps (§6.2) |
| `edge_kind_v2` | `ParseAPI::BRANCH`, `ParseAPI::SYS_CALL` enumerators | kind from parser instead of derived |
| `liveness_set` | `Dyninst::LivenessSet` header present (#2535) | `live --abi` uses the new sets as well |
| `zydis` | `DyninstZydis.cmake` + target present | `insn` reports the decode path |
| `cxx11_abi` | `_GLIBCXX_USE_CXX11_ABI` value matches a symbol in libcommon (`nm -D` for `__cxx11`) | refuse to build on mismatch |

This lets one pydyn source tree build against master and against our PR branches' installs
(`pr-edge-kind`, `pr-foo`, ...), and the dumps say which one they came from.

Probes run **per install**, as part of building its cache entry. Results go to
`<entry>/features.json`, which the parent Python can read without loading the native module. The
C++ code paths are chosen at compile time (`#if PYDYN_HAVE_EDGE_FLAGS`), so each entry contains
only the code its install supports. The Python side chooses defaults per build from
`features.json`, for example the liveness rule set or the flag source, and always keeps the output
vocabulary identical (§6.2, §7.9).

### 9.4 Dyninst build selector and build cache

#### 9.4.1 Selector syntax and resolution

`--dyninst SEL` or `PYDYN_DYNINST=SEL`. The CLI option wins; the default is `master`. `SEL` is
resolved in this order:

1. **Alias** from `<checkout>/builds.toml` (optional, user-written), for example
   `ek = "pr-edge-kind"` or `other = "/path/to/another/install"`. Built-in aliases:
   `master` → `<workspace_root>/master/install${SFX}`; `master-i386` → `<workspace_root>/master/install-i386`.
2. **Workspace name**: `<workspace_root>/<SEL>/install${SFX}`, with `${SFX}` = `-<host>` on hosts listed in `settings.shared_root_hosts`
   (same rule as the env script `HOSTSFX`, because their home is shared). A variant is selected with
   `ws:variant`, for example `pr-foo:host` → `install-host`, or
   `pr-bar:amdgpu` → `install-amdgpu`. `pydyn builds ls` lists every
   `<workspace_root>/*/install*` with a `lib64/cmake/Dyninst/DyninstConfig.cmake`.
3. **Path**: an install prefix (contains `lib64/cmake/Dyninst`), or the `.../cmake/Dyninst`
   directory itself.

The resolved install must contain `DyninstConfig.cmake`, `include/dyninstversion.h` and
`lib64/libparseAPI.so*`. If it doesn't, see §9.4.4. Resolution is pure Python and does no I/O
beyond `stat` and reading small files, so `pydyn builds which SEL` answers instantly.

#### 9.4.2 Install identity

The identity is computed once per invocation (cheap path below) and has these parts:

| Part | Source |
|---|---|
| `install_files` | for every regular file under the install (`include/`, `lib64/`, `lib64/cmake/`) a content sha256, aggregated in sorted path order. **The libs carry no ELF build-id** (checked: `readelf -n libparseAPI.so.13.0.0` prints none, spack GCC links without `--build-id`), so content hashing is required |
| `compiler` | the install's C++ compiler: `CMAKE_CXX_COMPILER` from `<ws>/build${SFX}/CMakeCache.txt` when present, else the env script's `$CXX`; realpath + `--version` first line |
| `pydyn_native` | hash of pydyn's own C++ sources + CMake files + vendored pybind11 version + Python `major.minor` |
| labels (not hashed) | selector, install path, `dyninst-src` HEAD + dirty flag, Dyninst version from `dyninstversion.h`, host |

`id = sha256(install_files ‖ compiler ‖ pydyn_native)`. The first 12 hex digits name the cache
entry; the full value is in `IDENTITY.json` and the provenance header.

**Cost.** master's install is 370 MB of libs and 2.1 MB of headers, so a full sha256 is about
0.5–1 s. A stat cache (`cache/<host>/statcache.json`: path → `(st_ino, size, mtime_ns, ctime_ns)
→ sha256`) skips re-hashing unchanged files, so the common case is about 250 `stat` calls. Any
stat change forces a re-hash of that file only.

#### 9.4.3 Cache layout, building, concurrency

```
<checkout>/cache/<host>/
  <label>-<id12>/            published entry, immutable after publish
    IDENTITY.json  features.json  build.log
    python/_pydyn.cpython-311-x86_64-linux-gnu.so  bin/pydyn-probe
    inuse/<pid>              one file per live worker using this entry (for gc)
  <label>-<id12>.lock        flock target for builders
  <label>-<id12>.tmp-<pid>/  in-progress build, never read
  statcache.json, gc.log
```

- **Build on first use.** If no published entry exists for `id`, the resolver takes an exclusive
  `flock` on `<label>-<id12>.lock`, checks again (another process may have just published it), and
  then builds in `.tmp-<pid>/`. It writes `IDENTITY.json` last, and **publishes with a single
  `rename(tmp, entry)`**. Readers never take locks: an entry directory either exists complete or
  does not exist.
- **Concurrency.** Two pydyn processes asking for the same build: one builds, the other blocks on
  the flock and then reuses the entry; the waiting process prints `waiting for build of
  pr-edge-kind-3f9a1c… (pid 1234)`. Different builds use different locks and can be built at the
  same time. hosts that share one workspace root, but the `<host>` path component keeps their entries
  separate, so flock is never relied on across hosts (flock on the shared filesystem may not be
  coherent). Correctness rests on the atomic rename alone: if two builders ever race, the loser's
  `rename` fails with `ENOTEMPTY`/`EEXIST`, and it deletes its own tmp directory and uses the
  winner's entry.
- **Crash during build.** A `.tmp-<pid>` whose pid is not alive on this host is debris and is
  removed by the next builder or `cache gc`. A failed build keeps `build.log` in
  `cache/<host>/failed/<label>-<id12>-<ts>.log`, and the command exits with status 2 and the
  log tail. pydyn does not retry the same identity automatically until `--rebuild` is given.
- **Build cost and ccache.** The core is a few thousand lines, so expect about 1–3 minutes per
  entry at `-j8`, dominated by Dyninst/Boost headers. If `ccache` is on `PATH`, it is used as
  `CMAKE_CXX_COMPILER_LAUNCHER` with `CCACHE_DIR=<checkout>/cache/<host>/ccache` (not the
  user's default ccache dir), `CCACHE_BASEDIR=the workspace root`, and a size limit of 2 GB. That helps most
  when only pydyn's own sources changed. ccache is strictly optional. Without it, the per-entry cost is the same 1–3 minutes, paid once.
  Precompiled headers for the Dyninst header set are a Phase-1 measurement item, not a commitment.
- **Build environment.** The build inherits nothing from the caller's `LD_LIBRARY_PATH`/`CPATH`.
  It sources `the env script (`settings.env_script`)` (read only) for the host's deps, then forces the identity's
  compiler. If the env script's compiler and the install's `CMakeCache.txt` compiler differ, the install
  wins, and a warning names both.

#### 9.4.4 Missing, stale or changing installs

| Situation | Detection | Behaviour |
|---|---|---|
| install missing / incomplete | required files absent (§9.4.1) | error with the nearest names from `pydyn builds ls` and the hint `the workspace's own build script` (or `build.sh <ws>` on the host). **pydyn never runs a Dyninst build itself**: that is host time and the workspace's own job |
| install rebuilt since last use | identity changed | a new cache entry is built automatically; the old entry becomes `superseded` (kept until gc) |
| install possibly stale vs its source | `<ws>/dyninst` HEAD or tracked files newer than the newest file in `install/lib64`, or a dirty worktree | run anyway, set `install-stale=maybe` (with the newest newer file) in the header and print one warning line. `--require-fresh` turns it into an error for scripted A/B runs |
| install being rewritten now | a `build.sh`/`cmake --install` for that workspace is running (checked by own-user processes whose cwd or args are under `<ws>/build${SFX}`), or install files changed in the last 60 s, or the identity changes between two hashes in one run | refuse with `install changing; retry when the build finishes` (relates to). `cmake --install` rewrites `.so` files in place, so a worker mapping them at that moment could crash |
| install deleted while an entry exists | gc finds `install path` gone | entry becomes `orphan`; removed by gc |
| identity's compiler gone (toolchain removed) | compiler realpath missing | entry still usable (already built); rebuilding fails clearly |

#### 9.4.5 Workers per build

- The parent (`bin/pydyn`) never imports `_pydyn`. For each side it starts
  `python -m pydyn.worker` with `PYTHONPATH=<entry>/python:<repo>/python`, an `LD_LIBRARY_PATH`
  **scrubbed** of every `*/install*/lib*` directory belonging to another the workspace root install, plus the
  dep directories the entry recorded at build time (needed on some hosts). `_pydyn` has RPATH to its
  own install's `lib64`.
- At startup the worker runs the §5.2 rule 6 check (`/proc/self/maps` against the entry's
  install). It reports `build=<label> id=<id12>` in its first JSONL record, and the parent
  checks that against what it asked for. Any mismatch aborts the side and is reported, never
  silently mixed.
- The worker creates `<entry>/inuse/<pid>` at start and removes it at exit, so gc knows the entry
  is in use.
- `--inproc` (library use) is allowed for **one** build per process. `pydyn.open(..., dyninst=Y)`
  after `X` was loaded raises `BuildConflict` with a hint to use `pydyn.worker`.

#### 9.4.6 Disk use and cleanup

The cache is bounded by default.

- Entry size: `_pydyn` + `pydyn-probe` built RelWithDebInfo. **Measured in Phase 0 (x86_64 development host,
  2026-12-11): 10.7 MB per entry; a cold build including identity hashing takes 24–25 s at
  `-j16 nice 10`, and reuse takes about 0.3 s for a whole `pydyn doctor` call.** The CMake object
  directory is **deleted after publish** unless `--keep-build` is given. The 5 GB cap therefore
  holds about 450 entries, and in practice gc rarely has anything to do.
- `pydyn cache ls` lists `label, id12, install path, status (current | superseded | orphan |
  failed), size, created, last used, in use (pids)`. "Last used" is the mtime of the entry's
  `IDENTITY.json`, refreshed on every resolution.
- `pydyn cache gc [--yes] [--keep N] [--older-than 30d] [--max-size 5G]` is a **dry run unless
  `--yes`** (consistent with). It deletes, in order: dead `.tmp-*`
  dirs, `orphan` entries, `superseded` entries beyond the newest `N` (default 1) per install path,
  entries unused for longer than `--older-than`, then the oldest entries until under `--max-size`.
  It **never deletes an entry with a live `inuse/<pid>`**, never touches anything outside
  `<checkout>/cache/<this host>/`, and appends what it did to `gc.log`.
- An opportunistic gc (dry-run logic, deleting only dead tmp dirs and orphans) runs after each
  successful build.
- `pydyn cache rm <label|id12>` removes one entry, refusing if it is in use.

#### 9.4.7 Read-only installs and workspaces

- pydyn **never writes inside any install or Dyninst workspace**, and that includes
  `the master workspace` (`master/install` is writable by file mode; the read-only rule is ours, not the
  filesystem's). Everything it creates goes under `<checkout>/` (cache, results) or the
  user's `--outdir`. In particular, `find_package(Dyninst)` writes nothing into the install, the
  stat cache and probe results live in the cache, and the build is out of tree in the cache.
- A test (§10) runs every Phase-1 command against `master` and asserts that no file under
  `the master workspace` changed: identical `(path, size, mtime_ns)` listing before and after.

---

## 10. Test plan

Tests live in `tests/` and run with pytest from the build tree. Local only; ctest-style gating of
Dyninst is not affected.

**Unit (pure Python, no Dyninst):**
- Format round-trip: write → read → write is byte-identical; sort order is total (property test
  with shuffled records).
- Diff algebra: `diff(a,a)` is empty with exit status 0; `diff(a,b)` is the inverse of `diff(b,a)`;
  synthetic split / jump-table / retstatus-cascade cases give the expected `explain` classification.
- Edge-flag derivation table (§6.2): one case per `EdgeTypeEnum` value.
- Watchdog: fake children (a `sleep`, a busy loop, a child that prints progress then stops, one that
  segfaults). Checks stall classification, PGID kill, no matching by name, and elapsed/RSS accounting.
- Selector resolution against a fake the workspace root tree in the test's tmp dir: alias, ws, `ws:variant`,
  path, `${SFX}` on a faked shared-root hostname, missing/incomplete installs, and an error listing the
  nearest names.
- Identity: changing one header byte, one lib byte, the compiler string or a pydyn C++ source
  changes `id`; touching mtime without content change does not (stat cache re-hash gives the
  same sha).
- Cache concurrency: N processes resolving the same fake identity with a stub "build" (sleep +
  write) give exactly one build and N users of the same entry; a killed builder leaves a `.tmp`
  that the next builder removes; a forced rename race leaves one entry and no tmp.
- gc: dry run by default; never removes an entry with a live `inuse/<pid>`; ordering and
  `--max-size` behaviour; never touches paths outside the host's cache dir.

**Integration with Dyninst (needs the build):**
- `insn` golden tests per arch from hand-encoded bytes: x86_64 (`tzcnt` f3 48 0f bc, `rep movs`,
  `repz ret`, VEX `c5 fc 11 47 0c`, `endbr64`), aarch64 (`blr`, `mrs x0, fpcr`, SVE), ppc64le
  (`beqlr`, `bnectr`, `bctr`, `blr`), riscv64 (`jalr`). Expected values are recorded from master
  `525ae8084d`. A change in Dyninst shows up as a golden diff, which is intended.
- `insn --check-context` reports **clean** on the #2653 sequence (`f3 ...` then `48 01 c8`) with
  master after #2653. Against an install from before #2653 it reports **LEAK**, which proves the
  probe works.
- `cfg dump` on fixtures matches the expected edge kinds: `bnectr` → COND_TAKEN sink + COND_NOT_TAKEN, `beqlr` → COND_TAKEN
  sink, `bctr` → INDIRECT sink interproc, `blr` → RET.
- Determinism: `cfg repeat -n 5 --threads 1 --aslr on` on `/usr/lib64/libc.so.6` and a
  `test_binaries` object gives one cluster.
- Multi-build: `cfg diff --dyninst master --dyninst master libc.so.6` is empty, both sides have the
  same `id`, exit 0. `cfg diff --dyninst master --dyninst pr-edge-kind` on the ppc `cond.o`
  fixture shows the `beqlr` RET change, and nothing from flag-source differences under
  `--flags common`. `insn --dyninst <pre-#2653 install> --dyninst master` on the sticky-prefix
  sequence shows the one differing row.
- Process isolation: a worker started with a deliberately wrong `LD_LIBRARY_PATH` (another
  install's `lib64` first) is refused by the `/proc/self/maps` check, not run.
- Read-only guarantee: listing of the read-only trees in `PYDYN_RO_TREES` (path, size, mtime_ns) is identical before and
  after the whole integration suite.
- `live_ref` agrees with `LivenessAnalyzer::query` on every instruction of every fixture function,
  plus a sample of libc functions (mismatch count must be 0 under `--rules master-525ae80`). A
  conditional-tail-call fixture (`jne` into another function entry) gives a mismatch under
  `master` and agreement under `tailcall-2625`. That documents the rule switch.
- `syms --plt/--versions/--entry-points` on a small test binary built locally, plus a stripped
  copy (`strip -s`), against `readelf -rsW` and `readelf -d` output parsed in the test.
- `rewrite` (Phase 4): a tiny C mutatee + `check()` library; entry call with 4 args, string
  constant at 3 points; `--run` exit 0; `--check strconst` = 1 copy; `--tramps` lists 3 points.

**Replays of past cases (acceptance, Phase 2+; large binaries, run them on an otherwise idle host):**
- #2579: `cfg repeat` on libtorch_python with a pre-fix install (`f4d2b4d5a7` era) shows more
  than one cluster with ASLR on and one with `--aslr off`; with master, one cluster.
- #2613: `cfg explain` between a pre-#2620 and a #2620 dump of libtensorflow_framework names the
  `X` invalid-insn frontier and the NORETURN cascade.
- #2403: `triage` on a static-rewriter test with `--omp-wait active --threads 96` classifies
  the stall as spin and the backtrace groups show `gomp_team_barrier_wait_end`.

Host use: everything above except the replays is small (build and tests touch only
`<checkout>` and the cache). Cross-arch coverage comes from fixtures, so other hosts are needed
only for `rewrite --run` on aarch64/ppc64le (Phase 4).

---

## 11. Phased plan

| Phase | Scope | Exit criterion |
|---|---|---|
| **0: scaffold** (~1–2 days) | CMake against `Dyninst_DIR`, vendored pybind11, per-install feature probes, `pydyn doctor`, empty `_pydyn` + `pydyn-probe`; **selector resolution + identity + cache build/publish/lock (§9.4.1–9.4.3)**, `pydyn builds ls|which`, `pydyn cache ls` | `pydyn --dyninst master doctor` builds the master entry once and reuses it; a second install (`pr-edge-kind`) gets its own entry with `edge_flags` in `features.json`; entry sizes and build times measured and written into §9.4.6 |
| **1: MVP** (~1–1.5 weeks) | `ParseSession`; `cfg dump` (text + JSONL, `--key addr|sym`); `cfg diff` **including multi-build `--dyninst X --dyninst Y`** and `--flags common`; `cfg repeat` (also multi-build); `insn` (bytes/addr/func, prefix row, `--check-context`, `--vs-objdump`, multi-build table); worker with env/ASLR/OMP control, phases, peak RSS, stall detection (no gdb yet), per-build worker isolation + maps check; stale/changing install handling (§9.4.4); `cache gc` | dump of libc byte-identical across 5 runs; `master` vs `master` multi-build diff empty; `master` vs `pr-edge-kind` diff on the ppc fixture shows only the intended change; insn goldens for 4 arches pass; read-only test on the installs passes |
| **2: explain + syms + fixtures** | `cfg explain` with frontier + boundary disassembly (per-build disassembly in multi-build mode); `syms` (with multi-build diff); `memsrc` fixtures + YAML; gdb on stall/crash | #2613-style cascade and #2579-style split recognized on synthetic + one real replay |
| **3: dataflow** | `live` (+ `--why` reference solver, `--audit-ipa-ra`, `--abi`), `slice`, `jt` with log filtering | `live_ref` 0 mismatches vs Dyninst on fixtures + libc sample under `master` rules |
| **4: rewrite** | spec grammar, driver, `--run`, `--tramps`, checkers | the four regression mutators (#2614, #2596, #2534, #2577) reproducible as one-liners on master |
| 5 (optional) | `pydyn.raw` via cppyy if installed; nanobind evaluation; live-handle REPL polish | only if wanted |


---

## 12. Risks and open questions

1. **Reference liveness drifts from liveness.C.** Mitigation: versioned rule sets plus the
   agreement test. Mismatches are reported as such, never as "Dyninst is wrong".
2. **The analyzer's internal jump-table slice is not public.** `jt` labels the generic slice as an
   approximation and leans on the captured debug log. Exposing the real one needs a Dyninst change,
   which is out of scope.
3. **Boost/TBB/compiler skew per host.** Fully determined by linking through Dyninst's exported
   targets with the the env script compiler. `pydyn doctor` and the `cxx11_abi` probe catch mistakes early.
4. **Memory for TF-size snapshots.** Records are about 40 bytes per edge in C++. Python objects
   are built lazily from a packed buffer (struct-of-arrays exposed through the buffer protocol),
   not as 16M dataclasses. The text writer streams from C++ directly when `--inproc` is off.
5. **`Symtab` cache sharing** (§5.1). Handled by the session registry and one-job-per-worker; still
   a sharp edge for library users, and documented.
6. **Open question for the user:** should `cfg dump` default to `--threads 1` (deterministic,
   slower) or to the host default (like real tools)? This draft picks 1 and records the value.
7. **Open question:** keep `pydyn-probe` in Phase 1 or defer it? It is cheap given the core, and
   it is the gdb-friendly path. Recommended: keep.
8. **Build-cache disk use** on a 94%-full `/home`. Bounded by object-dir deletion after publish,
   `--max-size` (default 5 GB), and gc. Real entry sizes are measured in Phase 0.
9. **Installs without a `build/CMakeCache.txt`** (copied or foreign installs, e.g. a colleague's): the
   compiler falls back to the env script, which may not match how the install was built. pydyn warns
   and records `compiler-source=env_script` in `IDENTITY.json`. The `cxx11_abi` probe is the backstop.
10. **Same soname, different install in one process** is the most likely silent failure. It is
    made loud by the `/proc/self/maps` check on import (§5.2 rule 6).
11. **Open question:** default selector when neither `--dyninst` nor `PYDYN_DYNINST` is given:
    `master` (this draft), or the workspace containing the CWD (`<workspace_root>/<ws>/...` → `<ws>`)? The
    second is convenient inside a PR workspace but surprising elsewhere. Recommended: `master`, plus
    `--dyninst .` meaning "the workspace I am in".

---

## Appendix A: facts checked against `the master install` (525ae8084d)

- `dyninstversion.h`: 13.0.0. `CodeObject::version(int&,int&,int&)` is exported.
- `CFG.h`: `EdgeTypeEnum {CALL, COND_TAKEN, COND_NOT_TAKEN, INDIRECT, DIRECT, FALLTHROUGH, CATCH,
  CALL_FT, RET, NOEDGE}`. `Edge::{src, trg, trg_addr, type, sinkEdge, interproc, intraproc}`; no
  `isConditional/isIndirect/isTailCall` (those come with #2641, not merged at this sha).
  `FuncReturnStatus {UNSET, NORETURN, UNKNOWN, RETURN}`; `FuncSource {RT, HINT, GAP, GAPRT,
  ONDEMAND, MODIFICATION}`. `Block::{start, end, lastInsnAddr, size, targets, sources, getInsns
  (Insns = std::map<Offset, Instruction>), getInsn, containingFuncs, obj, region}`.
  `Function::JumpTableInstance {AST::Ptr jumpTargetExpr; Address tableStart, tableEnd; int
  indexStride, memoryReadSize; bool isZeroExtend; std::map<Address,Address> tableEntryMap; Block* block;}`,
  `getJumpTables()`. `Function` inherits `boost::lockable_adapter<boost::recursive_mutex>`;
  `Edge::_source` is `boost::atomic<Block*>`.
- `CodeObject.h`: ctor `(CodeSource*, CFGFactory* = NULL, ParseCallback* = NULL, bool defensiveMode
  = false, bool ignoreParse = false)`; `parse()`, `parse(Address, bool)`, `parseGaps`, `finalize()`,
  `funcs()`, `findFuncByEntry`, `findBlockByEntry`, `findFuncsByBlock`.
- `CodeSource.h`: `SymtabCodeSource(Symtab*, hint_filt*, bool allLoadedRegions=false)`,
  `SymtabCodeSource(Symtab*)`, `SymtabCodeSource(const char*)`, `getSymtabObject()`. Ownership per
  SymtabCodeSource.C (`owns_symtab`), CodeObject.C (`We do not own _cs`).
- `Symtab.h`: `openFile`, `closeSymtab` (refcounted, cache in `allSymtabs`), `getFuncBindingTable`,
  `getInitOffset`, `getFiniOffset`, `getEntryOffset`, `getLoadOffset`, `getAddressWidth`,
  `getArchitecture`, `isStripped`, `getDependencies`. `Symbol.h`: `getVersions`, `getVersionHidden`,
  `getVersionSuffix`, `getMangledName/getPrettyName/getTypedName`, `isInDynSymtab`, `getPtrOffset`.
  No public findMain (it is `image::findMain()` in dyninstAPI/src/image.C:520).
- `InstructionDecoder.h`: `InstructionDecoder(const void*, size_t, Architecture)`, `decode()`,
  `decode(const unsigned char*)`. `Instruction.h`/`Operand.h`: see §4. `InstructionCategories.h`:
  `c_CallInsn ... c_SoftwareExceptionInsn, c_NoCategory`.
- `liveness.h`: `LivenessAnalyzer(Architecture, int)`, `analyze`, `query(Location, Type{Before,
  After}, const MachRegister&, bool&)`, `query(Location, Type, bitArray&)`, `getIndex`, `getABI`;
  edge processing (`processEdgeLiveness`, `getLivenessOut`) is private, hence §7.4's reference solver.
  `ABI.h`: getters listed in §4, `getABI(Architecture)`, `getIndexMap()`.
- `slicing.h`: `Slicer` ctors, `forwardSlice/backwardSlice(Predicates&)`, `Predicates` virtuals.
- Libraries: common, instructionAPI, symtabAPI, parseAPI (includes dataflow), patchAPI,
  dyninstAPI, dyninstAPI_RT, pcontrol, stackwalk, dynC_API. No separate dataflowAPI library.
- CMake: `lib64/cmake/Dyninst/DyninstConfig.cmake` includes `DyninstBoost`, `DyninstTBB`; targets
  `Dyninst::{common, instructionAPI, symtabAPI, parseAPI, pcontrol, stackwalk, ...}` with
  `Boost_headers`/`TBB_headers`; `DYNINST_HOST_ARCHES x86_64;i386;aarch64;ppc64le;riscv64`.
- Build config (the install's `build/CMakeCache.txt`): GCC 15.2.0, RelWithDebInfo,
  `DYNINST_CXX_LANGUAGE_STANDARD=11`, `USE_OpenMP=ON`.
- Env knobs in master source: `DYNINST_DEBUG_{PARSING, PROGRESS, RELOCATION, SPRINGBOARD, WRITE,
  DWARF, LINEINFO, INDIRECT_COLLECT, ...}`, `DATAFLOW_DEBUG_{SLICING, LIVENESS, STACKANALYSIS,
  EXPAND, CONVERT}`, `INSTRUCTIONAPI_DEBUG_DECODE`, `SYMTAB_DEBUG_*`, `PATCHAPI_DEBUG_*`,
  `DYNINST_STATS_PARSING`. Progress is `DYNINST_DEBUG_PROGRESS` (not `DYNINST_REPORT_PROGRESS`).

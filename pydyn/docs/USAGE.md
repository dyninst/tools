# pydyn usage

Every command takes the common options below; each section lists its own. `bin/pydyn <command>
--help` is authoritative.

## Common options

| Option | Meaning |
|---|---|
| `--dyninst SEL` | the Dyninst build: an install prefix, a `Dyninst_DIR`, an alias or a workspace name from `builds.toml`. Repeat it to run under several builds (see "Several builds"). |
| `--threads N` | OpenMP threads for parsing (default 1, deterministic). |
| `--aslr on\|off\|inherit` | `off` disables address randomization in the worker (like `setarch -R`). |
| `--omp-wait passive\|active` | `OMP_WAIT_POLICY` for the worker (default passive). |
| `--timeout S` | kill the worker after S seconds. |
| `--stall S` | report windows of S seconds without CPU progress. |
| `--outdir DIR` | where results and logs go (default `./pydyn-out`). |
| `--rebuild` | rebuild the native cache entry for this install. |
| `--require-fresh` | fail if the install may be older than its source tree. |
| `-v`, `--verbose` | echo the worker's stderr. |
| `--no-gdb` | no gdb backtrace on a stall or crash. |
| `--json` | (most commands) JSON Lines instead of text. |

Inputs: most commands take a binary, or a byte fixture (`.yaml`, see "Byte fixtures"), which
lets you analyze code of any architecture on any host.

Exit status: 0 = ran and found nothing to report; 1 = ran and found differences or mismatches;
2 = usage or setup error; other = the worker failed (crash, timeout), with a report.

## Reading the output

Every result starts with a provenance header:

```
# pydyn-cfg/1
# file=/usr/lib64/libc.so.6 sha256=... build-id=... arch=x86_64 width=8 stripped=no
# dyninst=13.0.0 build=master install=/path/to/install id=3f9a1c07e2b4
# dyninst-src=525ae8084d src-dirty=no install-stale=no cxx=g++-15.2.0 features=...
# pydyn=0.1.0 entry=<host>/master-3f9a1c07e2b4 host=<host> threads=1 omp_wait=passive aslr=off parse=...
# timing open=1.2s parse=38.4s finalize=2.1s snapshot=4.0s peak_rss=3.1GiB
```

- `id` is a hash of the install's files (headers, libraries, CMake package): two results with the
  same `id` came from byte-identical installs, whatever they are called.
- `dyninst-src` and `src-dirty` describe the source tree next to the install when there is one
  (`<workspace>/dyninst`). They are labels. `install-stale=maybe` means a source file is newer than
  the libraries, so the install may not contain what the tree says. Rebuild Dyninst, or pass
  `--require-fresh` to make this an error.
- `features` lists the Dyninst API features the native part was built with (for example
  `edge_kind_v2`, `liveness_set`, `bpatch`).
- `# timing` lines are ignored by `diff`.

## builds, cache, doctor

```sh
pydyn builds ls                     # every install under settings.workspace_root
pydyn builds which mypr --identity  # what an alias resolves to, and its identity
pydyn doctor --dyninst mypr         # build the native part if needed, then check it loads alone
pydyn cache ls
pydyn cache gc                      # dry run: what would be removed
pydyn cache gc --yes --keep 2 --older-than 14 --max-size 5G   # days; size with K/M/G
pydyn cache rm <key>
```

The cache holds one native build (about 20 MB) per host and install identity, under
`<cache_dir>/<host>/<label>-<id12>/`. A changed install gets a new entry; `gc` removes superseded
and unused ones. The first command against a new install builds its entry (about 30 s).

## cfg

```sh
pydyn cfg dump BIN [-o out.cfg] [--key addr|sym] [--insns] [--json]
pydyn cfg diff A.cfg B.cfg [--key sym] [--flags common|native] [--stat]
pydyn cfg diff --dyninst master --dyninst mypr BIN       # dump under both builds, then diff
pydyn cfg repeat BIN -n 5 [--thread-list 1,8]            # determinism: clusters of identical dumps
pydyn cfg explain --dyninst master --dyninst mypr BIN    # where and why two builds part
```

- The dump is canonical text: functions, blocks and edges sorted, one record per line, so
  `diff` and plain `diff -u` both work. `--key sym` names blocks by function+offset, for
  comparing binaries that moved.
- `--flags common` (the default for cross-build diffs) compares only edge properties both builds
  can report, so an API that grew new edge flags does not drown the real change.
- `repeat` runs the dump several times (and at several thread counts) and groups identical results.
  More than one cluster means the parse is not deterministic.
- `explain` finds the first functions where two builds disagree, shows the decoded instructions at
  the boundary under each build, and checks the decoder context there.

## insn

```sh
pydyn insn --arch x86_64 "f3 48 0f bc c0"          # bytes
pydyn insn BIN --addr 0x4a10 --count 8             # from a binary
pydyn insn BIN --func main --brief
pydyn insn --arch aarch64 "fd7bbfa9 e00b40f9" --json
pydyn insn BIN --func f --check-context            # decode each instruction fresh and in sequence
pydyn insn BIN --func f --vs-objdump               # compare text with objdump
pydyn insn --dyninst master --dyninst mypr --arch x86_64 "..." --diff-only
```

For each instruction: bytes, text, length, category, operands with read/write and memory flags,
explicit and implicit registers read and written, and control-flow targets. `--check-context`
compares each instruction decoded alone with the same bytes decoded in sequence, and an
`Instruction` reused with `operator=` against a copy. A difference means decoder state leaks from
one instruction to the next.

## syms

```sh
pydyn syms plt BIN                  # PLT slots and the definitions they bind to (DT_NEEDED via ldd)
pydyn syms plt BIN --dep ./libfoo.so --no-deps
pydyn syms versions BIN
pydyn syms entry BIN                # entry points, including main on stripped binaries (needs BPatch)
pydyn syms vars BIN                 # variables (DWARF)
pydyn syms funcs BIN
pydyn syms vars BIN --sizes         # + section, Dyninst type size (tsize), BPatch_variableExpr size (bsize)
pydyn syms funcs BIN --sizes        # + parsed extent: lowest block (lo), highest block end (hi), span, bytes
pydyn syms vars BIN --mismatch      # only rows whose sizes disagree with the symbol's (implies --sizes)
pydyn syms vars BIN --mismatch --dyninst master --dyninst my-pr
```

`--sizes` puts each symbol's recorded size next to the sizes Dyninst uses for it. For a variable that is
the size of its Dyninst type (`tsize`: a variable without type information gets Dyninst's "<no type>"
type, whose size is `sizeof(int)`) and the size a `BPatch_variableExpr` reports for it (`bsize`, from
opening the binary with BPatch, so it needs a build with BPatch). For a function it is the extent of the
function ParseAPI parsed at that address, which needs a full parse; `size` there is
`Function::getSize`, which SymtabAPI computes when the ELF symbol records size 0, and `ssize` is the size
the symbol records. The extent is compared with `ssize`, or with `size` when `ssize` is 0. When the parsed span is shorter than
the symbol, `tail` is the difference and `tail_pad` says whether those bytes are only padding (zeros,
`nop` or `int3`); a padding tail is not a mismatch. A row whose sizes disagree with a
nonzero symbol size ends in `<-- SIZE MISMATCH` (`"mismatch": true` in `--json`); a function that
ParseAPI did not parse shows `parsed=-` and counts as a mismatch.

## live

```sh
pydyn live BIN --addr 0x4a10 [--after] [--reg rdi] --why    # live registers, with provenance
pydyn live BIN --check [--func f] [--max 50]                # Dyninst vs reference at every instruction
pydyn live BIN --check --shared-analyzer                    # one analyzer for all functions
pydyn live BIN --audit-ipa-ra [--func f]                    # caller-saved registers read after calls
pydyn live --abi x86_64 [--json] [--vs saved.json]          # ABI register sets
pydyn live fixture.yaml --check --rules master|tailcall-2625|liveset-2535
```

`live` shows Dyninst's `LivenessAnalyzer` answer next to pydyn's reference solver, which mirrors
Dyninst's rules (`--rules` selects the version) and records why each register is live: the
instruction that reads it, or the ABI rule (call, return, syscall, tail call, sink edge), with the
block path. `--check` compares both at every instruction, before and after. A mismatch means
Dyninst and the reference model disagree; it does not say which one is right (see AGENTS.md).

`--rules`: `master` mirrors dyninst master `525ae8084d`; `tailcall-2625` mirrors dyninst#2625;
`liveset-2535` mirrors dyninst#2535 and needs a build with its LivenessSet ABI.

Liveness of code for another architecture needs either a Dyninst build for that architecture, or a
build with the per-architecture ABI of dyninst#2535.

## slice, jt

```sh
pydyn slice BIN --addr 0x4a10 [--reg rax | --all] [--forward] [--follow-calls] [--decisions]
pydyn jt BIN --jump 0x4b20 [--no-log] [--no-slice] [--log-lines 400]
pydyn jt BIN --all [--dyninst A --dyninst B]
pydyn jt BIN --truth [--dyninst A --dyninst B] [--json] [--max-list 50]
```

`slice` runs Dyninst's Slicer with predicates that record every decision, and prints the nodes,
the edges and a table of where and why the slice stopped. `jt` shows the parse's jump-table record
for one indirect jump (bounds, stride, entries, target expression), its out-edges, a generic
backward slice (an approximation of the parser's own), and the `DYNINST_DEBUG_PARSING` lines for
that jump, filtered as they stream.

`jt --all` lists every resolved table and every indirect jump left without one (split into
`jmp *reg`, where a table may have been missed, and `jmp *mem`, PLT stubs and GOT tail calls). With
two builds it prints the jumps whose result differs: a table's bounds or set of targets, or
resolved in one build only. `jt --truth` (implies `--all`) grades each table against the
binary's own relocations: an x86_64 ELF linked with `-Wl,--emit-relocs` keeps one `R_X86_64_PC32`
per table slot, holes included, and one for the `lea` that loads each table's base, so every
relative table (gcc and clang, `-fPIC`/`-fPIE`) is known exactly. Grades: `exact`, `under-read`
(slots Dyninst did not read), `over-read` (read past the table's end), `wrong-target`, `missed` (no
Dyninst table at that base) and `no-truth` (a Dyninst table the relocations do not describe, e.g. an
absolute non-PIC table). aarch64 and ppc64le tables leave no relocations, so `--truth` refuses
them.

## rewrite

```sh
pydyn rewrite BIN -o BIN.rw --at entry:main --call 'puts("hi")' --run
pydyn rewrite BIN -o BIN.rw --lib ./libcheck.so \
      --at 'entry:re:^foo' --call 'check(id, param0)' \
      --at exit:bar --call 'counter 0++' --run "arg1 arg2" --expect-exit 0 --tramps --check far-ref,strconst
pydyn rewrite libfoo.so -o libfoo.rw.so --at entry:f --call 'logmsg("f")' --run-exe ./main
```

- Points (`--at`): `entry:F`, `exit:F`, `call:F` (call sites in F), `addr:0xA[@F]`. F is a name or
  `re:REGEX`.
- Snippets (`--call`, one per `--at`): integers, `"strings"`, `id` (point number), `retval`,
  `paramN`, `+ - *`, `f(args...)` (a function from the binary or a `--lib`), `counter N++`, and
  `;` to sequence several.
- `--run [ARGS]` runs the output under the watchdog; `--run-exe` runs another program (for a
  rewritten library) with `LD_LIBRARY_PATH` set so the rewritten library is the one loaded. pydyn
  refuses when a `DT_RPATH` would load the original instead.
- On a crash signal the run is repeated under gdb for a backtrace; a run that hangs is killed at
  `--run-timeout` with a backtrace of where it stalled.
- `--tramps` lists each point's springboard and the relocated code in `.dyninstInst`, with
  callees, memory references (mapped or not), and stack-pointer changes.
- `--check` runs checkers over that listing: `far-ref` (references to unmapped memory),
  `redzone` (stores into the red zone below the stack pointer), `strconst` (copies of snippet
  strings), `spr` (stack-relative saves while the stack pointer moves), `args` (call arguments
  not set up before a snippet call).
- `--no-liveness` makes every trampoline save all registers.
- With several `--dyninst`, each build writes `OUT.<label>`.

## Byte fixtures

A YAML file with hand-encoded bytes. Any command that takes a binary also takes a fixture, on any
host:

```yaml
# pydyn-fixture/1
arch: ppc64le              # any name `pydyn insn --arch` takes
base: 0x0                  # optional
funcs: {cond_lr: 0x14}     # one parse hint per function
code:                      # address: "hex bytes"; gaps are zero-filled
  0x14: "0000232c 2000824d"
```

Quote hex strings: YAML reads bare `20008040` as a number.

## Several builds

Repeat `--dyninst` to run the same query under several installs. Each build gets its own worker
process (a process can hold only one Dyninst), and the parent combines the results: `cfg diff`
and `explain` diff them, `insn` and `syms` print one table with a column per build, `rewrite`
writes one output per build.

## Shared filesystems

One checkout can serve several hosts, even of different architectures, that share a home or
project filesystem:

- **Interpreter per host.** Create the venv as `venv-<host>` (short host name, lower case);
  `bin/pydyn` picks it by host name before falling back to `venv/`.
- **Cache per host.** Native builds live under `<cache_dir>/<host>/`, so hosts never load each
  other's binaries. Builds publish with an atomic rename, and the lock that serializes builds of
  one entry is only ever taken by processes of the same host.
- **Installs per host.** If each host keeps its own install of a workspace as `install-<host>`,
  list those hosts in `settings.shared_root_hosts`; `--dyninst <name>` then picks this host's
  install and never another architecture's.
- **Settings per host.** `[settings.<host>]` in a shared `builds.toml` overrides `[settings]` on
  that host, for example a different `python_include` per architecture.
- **Identity hashing** reads every file of an install once; a stat cache
  (`<cache_dir>/<host>/statcache.json`) skips unchanged files later, which matters on network
  filesystems.

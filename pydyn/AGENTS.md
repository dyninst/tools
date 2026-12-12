# pydyn for AI agents

Guidance for AI agents and automated sessions that use pydyn to debug Dyninst. Read
[README.md](README.md) for setup and [docs/USAGE.md](docs/USAGE.md) for every option.

## Which command for which question

| Question | Command |
|---|---|
| Does a PR change the CFG of a binary? | `cfg diff --dyninst master --dyninst PR BIN` |
| Where and why do two builds' CFGs part? | `cfg explain --dyninst master --dyninst PR BIN` |
| Is the parse deterministic? Does it depend on threads? | `cfg repeat BIN -n 5 --thread-list 1,8` |
| How does Dyninst decode these bytes? Which registers does it think are read and written? | `insn --arch ARCH "bytes"` or `insn BIN --addr A` |
| Does decoder state leak between instructions? | `insn BIN --func F --check-context` |
| Does Dyninst agree with objdump? | `insn BIN --func F --vs-objdump` |
| Which PLT slot binds where; versions; entry points; variables? | `syms plt|versions|entry|vars|funcs BIN` |
| Why is a register live or dead here? | `live BIN --addr A --why` |
| Does Dyninst's liveness match the reference model everywhere? | `live BIN --check` |
| Which registers does an ABI treat as call-read, call-written, ...? | `live --abi ARCH` |
| What reaches or feeds this instruction? | `slice BIN --addr A --reg R [--forward]` |
| Why did this jump table resolve this way? | `jt BIN --jump A` |
| Does instrumentation break this program? What does the trampoline look like? | `rewrite BIN -o OUT --at ... --call ... --run --tramps --check ...` |
| Which installs exist, and is the native part healthy? | `builds ls`, `doctor` |

Code for another architecture: write a byte fixture (`.yaml`, see USAGE.md) instead of looking for
a host of that architecture. `cfg`, `insn`, `slice` and `jt` work on fixtures on any host. `live`
works on them too with a build that has the per-architecture ABI (dyninst#2535).

## Default safety rules

- **Never write into a Dyninst install or workspace.** pydyn reads installs and writes only to
  its cache and `--outdir`. Do not pass an install directory as `--outdir` or `-o`. Do not
  rebuild someone else's install to make pydyn work; ask its owner.
- **One Dyninst build per process.** Never import `_pydyn` from two cache entries in one
  interpreter, and never `LD_PRELOAD` a Dyninst library into a worker. Use repeated `--dyninst`,
  which starts one worker per build. Workers refuse to run when another build's libraries are
  mapped.
- **Large parses are heavy.** A big library (hundreds of MB of code) can take tens of minutes and
  tens of GB of memory, more at high `--threads`. Before you start one, check the host's load
  (`uptime`, `free -g`) and whether others share it; on shared hosts, coordinate first. Use
  `nice`, set `--timeout`, prefer `--threads 1`, and reduce to the smallest input that shows the
  problem (one function, a fixture) before you scale up.
- **Kill only your own processes,** by PID. pydyn's watchdog already tracks only the PIDs it
  started; do not use `pkill -f` patterns that can match other people's jobs.
- **Keep the cache bounded:** `pydyn cache gc` (dry run) and then `--yes`.
- **Scratch space:** use `--outdir` under your own working area, not `/tmp` or `/dev/shm` on
  shared hosts.

## Reading the output

- Start with the provenance header (`# dyninst=... build=... id=...`, `# pydyn=... host=...
  threads=... aslr=...`). Two results are comparable only if the inputs (`file=... sha256=...`)
  and the run options match; `id` says which exact install produced each.
- `install-stale=maybe` means the install may not contain its source tree's latest changes.
  Do not attribute a result to a commit until the install has been rebuilt (`--require-fresh`
  turns this into an error).
- Exit status 1 means "ran, found differences or mismatches". It is not a crash. A crash or
  timeout prints a worker report with the phase, peak memory and, with gdb, grouped backtraces.
- `--json` gives JSON Lines with the same fields as the text; parse that instead of the text.
- `live --why` provenance names the reference model's reason. It explains the model's answer,
  and it is evidence about Dyninst only where the two answers agree (see below).
- `rewrite --tramps` listings are decoded by pydyn from the output file; `--check` findings
  point at instructions in that listing.

## From a pydyn finding to a Dyninst regression test

pydyn output is a lead, not evidence others can run: it depends on pydyn, its cache and your
installs. Before you report a Dyninst bug or open a fix, reduce the finding to something that
needs only Dyninst:

1. **Minimize** with pydyn: the smallest binary, function or byte fixture, one `--dyninst`
   comparison (bad build vs good build), `--threads 1`.
2. **Confirm with Dyninst alone.** Write a few lines against the public API (parse with
   `SymtabCodeSource` + `CodeObject`, decode with `InstructionDecoder`, query `LivenessAnalyzer`,
   rewrite with `BPatch`) that prints the wrong value, or, for rewrites, a mutatee that exits
   non-zero.
3. **Make it a test in Dyninst's own suite,** in the style of the existing tests (unit tests
   for decoders and dataflow, an integration test with a small checked-in binary or source for
   parsing and rewriting). It fails before the fix and passes after.
4. Report the test, the Dyninst commit, the platform and the minimal input. Mention pydyn only
   as how it was found.

## What pydyn cannot tell you

- **The reference models are derived, not ground truth.** `live`'s reference solver and the
  `rewrite --check` checkers re-implement Dyninst's rules (or a rule set selected by `--rules`)
  from reading the code. Agreement means the model and Dyninst match; it does not prove either is
  right for the hardware or the ABI. A mismatch means one of them differs from the other: read
  Dyninst's code before calling it a Dyninst bug, and check whether the model's rule set fits the
  build you ran.
- **Liveness answers the analyzer's question,** under its assumptions (calls follow the ABI,
  unknown control flow is conservative). It does not say what a real program execution reads.
- **CFG diffs show differences, not which side is right.** Use objdump, the source, or a run to
  decide.
- **Generic slices are approximations** of what the parser's own jump-table analysis does
  internally; `jt` says so in its output. The captured debug log is the parser's real view.
- **A clean `rewrite --run` covers one input and one path.** Checkers look for known shapes of
  bugs; no finding is not a proof of correct instrumentation.
- **Determinism checks are statistical.** One cluster in N runs makes nondeterminism less likely;
  it does not rule it out, especially with ASLR on and several threads.

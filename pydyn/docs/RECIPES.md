# pydyn recipes

Task-oriented examples. `master` and `mypr` stand for two Dyninst builds (aliases in
`builds.toml`, or install paths). Options common to every command are in [USAGE.md](USAGE.md).

## Compare a PR's CFG with master

```sh
pydyn cfg diff --dyninst master --dyninst mypr BIN --stat      # summary counts
pydyn cfg diff --dyninst master --dyninst mypr BIN -o pr.diff  # full diff
```

- The header names both sides by build and install identity. If both sides show the same `id`,
  the installs are identical and the PR was not built into `mypr`.
- `--flags common` (the default) hides edge properties only one build can report. Use
  `--flags native` to see them all.
- Check that each side is deterministic first. `pydyn cfg repeat BIN -n 3` should give one cluster
  per build, or the diff mixes PR changes with run-to-run noise.
- For a large binary, find the cheapest reproducer before diffing whole libraries: a function
  or a byte fixture.

## Explain a diff

```sh
pydyn cfg explain --dyninst master --dyninst mypr BIN [--max-funcs 5]
```

For each changed function, `explain` prints the frontier (the lowest changed address) and the
first changes there. It then prints the blocks around the frontier, decoded under each build, with
differing instructions marked, and a verdict: either the builds decode the same bytes differently,
or they decode them the same and the CFG analysis differs. It also runs the decoder-context check
there (`--no-ctx` skips it). Cascades are common: one undecodable instruction or one wrongly
non-returning call changes many functions after it, so start with the first one.

## Why is a register dead (or live)?

```sh
pydyn live BIN --addr 0x4a10 --why                  # every register, before the instruction
pydyn live BIN --addr 0x4a10 --after --reg rdi --why
```

For each register, it shows Dyninst's answer and the reference model's, and for a live register the
reason: `read by <insn> at <addr>`, or an ABI rule (`call-read`, `return-read`, `syscall-read`,
`tail-call`, `sink edge`), and the block path that carried it. If the two answers agree and the
register is dead, but you know it is used, look for what the model does not see: an indirect
jump, a call that does not return, a read that the decoder does not report (check it with
`pydyn insn ... --json`).

To check that the reference model matches the Dyninst you are running first:

```sh
pydyn live BIN --check --func f
```

## Liveness audit of a whole binary

```sh
pydyn live BIN --check --max 20                    # fresh analyzer per function
pydyn live BIN --check --shared-analyzer --max 20  # one analyzer, as dyninstAPI uses it
pydyn live BIN --audit-ipa-ra                      # caller-saved registers read after a call
```

Run on a small binary first, then on a library like libc. Use `--threads 1`, and keep the host
quiet: a large binary takes minutes and gigabytes. Mismatches are grouped by function, with the
registers only Dyninst or only the reference reports. If the mismatches appear only with
`--shared-analyzer`, the answer depends on what the analyzer computed before.

## Decoder context check

```sh
pydyn insn BIN --func f --check-context
pydyn insn --arch x86_64 "f3 c3 48 01 c8" --check-context --json
```

Each instruction is decoded alone and in sequence, and an `Instruction` reused with `operator=` is
compared with a fresh copy. `LEAK` or `stale` rows mean decoder state crosses instruction
boundaries (for example a prefix applied to the next instruction). Compare with objdump using
`--vs-objdump`.

## Reproduce a rewrite bug

1. Write the smallest mutatee that shows it: a few C functions, plus a helper library that
   checks a value and exits non-zero when it is wrong (see `tests/mutatees/` for examples).
2. Rewrite it, run it, and list the trampolines:

   ```sh
   pydyn rewrite ./m -o m.rw --lib ./libcheck.so --at entry:f --call 'check(id, param0)' \
         --run --expect-exit 0 --tramps --check far-ref,redzone,strconst,spr,args
   ```
3. Compare builds: add `--dyninst master --dyninst mypr`. Each build writes `m.rw.<label>`, and
   the summary shows each build's checker errors and run result.
4. Read the listing. Each point shows the springboard, then the relocated code, with callees,
   memory references (`unmapped` is suspicious), and stack-pointer changes. A checker error points
   at the instruction.
5. `--no-liveness` saves every register. If the bug goes away with it, the cause is a register that
   liveness reports dead (continue with "Why is a register dead").
6. When it reproduces, turn it into a Dyninst regression test (see AGENTS.md); pydyn output alone
   is not a test others can run.

## Hang triage

```sh
pydyn cfg dump BIG.so --timeout 1800 --stall 120 -v
pydyn rewrite ./m -o m.rw --at entry:f --call 'f2()' --run --run-timeout 60
```

- The worker prints its phases (open, parse, finalize, ...) with times and peak memory. A
  stall report says which phase stopped making CPU progress.
- On a stall, and when the timeout kills the worker, pydyn takes a gdb backtrace of all threads,
  grouped by identical stacks. Many threads in `gomp_team_barrier_wait_end` mean OpenMP spinning.
  Try `--omp-wait passive` and fewer `--threads`.
- `--threads 1` versus `--threads 8` on the same input tells a parallel-parse problem from an
  analysis that is just slow.
- For a jump table that takes long or resolves wrong, `pydyn jt BIN --jump ADDR` captures
  `DYNINST_DEBUG_PARSING` from a single-threaded parse, filtered to that jump.
- A rewritten program that hangs is killed at `--run-timeout`. The stall backtrace shows where it
  loops (often in relocated code: compare the PC with the `--tramps` listing).

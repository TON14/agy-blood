# Blood Verification, Simulation & Trap-Test Recipes

Companion to `skills/blood-verify-perf/SKILL.md`. Confirm signatures live with `blood map --sig 'verify.*'` and `blood map --sig 'std.sim.*'`.

## 1. Mutation-Tested `par == seq` Differential Check

- Keep a plain sequential reference alongside any parallel or SIMD kernel.
- Use `verify.compare` (asserts `.Proved`/`.Sampled`) or `verify.check_compare` (returns `Proof<A>` — call `.assert_ok()`).
- Verify your check actually catches bugs with `verify.breaks("mutant", proof, .{ op: .Some("compare"), kind: .Some(.DiffDiverge) }).assert_caught()` or `verify.assert_all_break(checks)`.
- `verify.TrialOptions`: `{ seed, trials, shrink_replays, replay, regress, name }`. Pull full untruncated signatures (even before locking `verify`) via `blood_probe.py --sig verify.breaks verify.TrialOptions verify.Proof verify.FailureKind`.
- Always track non-vacuity (`ok_hits > 0`) when the input generator can reject cases via `.Err(_)`.

```blood
test "par matches seq" {
    verify.compare(
        .{ seed: 7, trials: 200 },
        { mut t => t.vec(64) { mut t => t.draw<u32>() } },
        { xs => fast_sum(xs) },
        { xs => seq_sum(xs) },
    )
}
```

## 2. `Model<S, A>` + `explore` / `try_explore` Round-Trip

- Implement `verify.Model<S, A>`: `init(mut out)`, `actions(s, mut out)`, `step(s, a) -> Option<S>`, and `check(s, mut broken)`.
- Implement `verify.Sut<S, A>` (`reset`, `apply(a) fails { Refused }`, `observe() -> S`) for `conform`.
- Bind once: `let sp = verify.spec<M, S, A>(model)`.
  - `sp.explore(opts)` asserts `.Proved` (small BFS state spaces only — keep branching/bound tight!).
  - `let explored = sp.try_explore(opts)` returns `verify.Explored<S, A, C>` (`{ space: Space<S, A, C>, verdict: Proof<A> }`), NOT `Proof<A>`, without asserting — inspect `explored.verdict` (`.Proved`, `.Bounded`, `.Sampled`, `.Violated`, `.Unknown`) and call `explored.verdict.assert_proved()` or `explored.verdict.assert_ok()`.
  - To avoid state-space explosion, model bounded counts/keys and use `verify.property` / `sp.campaign` for large randomized sequences.

## 3. Fault Injection: `SimHost`, `sim_fs_cut_sweep` & `NetFaults`

- `std.sim.SimHost` bundles `{ SimClock, SimRandom, std.sys.SimFs, SimNet, SimPoll, SimSysEnv, std.sys.Stdio.Null, std.sys.Process.Test }` and requires control stores (`ClockCtrl`, `TapeCtrl`, `std.sim.Disk`, `NetCtrl`, `EnvCtrl`).
- Crash consistency: run `std.sim.sim_fs_cut_sweep()` (`needs { std.sim.Disk, std.sim.CutSweepTarget } fails { std.sys.IoError }`) to replay power-cut prefixes across durable writes/renames (`AtomicFile.commit_durable_staged`, `Fs.write_durable`).
- Storage faults: `std.sim.SimFsFaults` (`eio_at`, `space`, `eintr_mask`, `read_eio_at`, `meta_eio_at`, `short_write_at`).
- Network faults: `std.sim.NetFaults` (`short_io`, `eagain_one_in`, `reset_one_in`, `base_delay_ns`, `max_jitter_ns`) with `SimNet.pair()` to verify partial-write `Net.send_from` retry loops.

## 4. `std.test.TrapChild` Caveat

- `std.test.expect_trap`, `expect_trap_msg`, `expect_trap_kind`, `expect_exit`, `expect_clean`, `child_report`, and `run_child` require `extern service std.test.TrapChild` (`fork`, `waitpid`, `pipe`, `dup2`, `alarm`).
- **Caveat:** POSIX C/FFI only — unavailable on Wasm and Windows, and requires `test_caps` / FFI permissions where restricted. Guard trap-child tests with `@target(os: "linux")` / `@target(os: "macos")` when targeting multiple OSes.
- `TrapKind` covers `IntegerOverflow`, `DivisionByZero`, `ShiftOutOfBounds`, `BoundsCheck`, `RequiresViolation`, `EnsuresViolation`, `ArenaOutOfMemory`, `StepBudgetExceeded`, `AssertionFailed`, `Utf8Boundary`, `HeapBudgetExceeded`, `CallbackOffThread`, `HostMemoryLimit`, `HostDepthLimit`, `BufferCopyBudgetExceeded`, `HostStepLimit`, `EmptyRead`, `UseAfterFree`, `DoubleFree`, `ChangeUnderView`, `Deadlock`.

## 5. VM vs Native `std.Tape` Rules

- Tests taking `(seed: u64, mut t: std.Tape)` default to `--engine vm` (`--replay bt1_...`, shrinks failed `assert`); on Blood **`0.0.26+`**, they also run with `--engine native`/`--release` (`0.0.25` was VM-only and refused `--release`).
- `blood test --replay bt1_...` requires an exact test root taking `(seed: u64)` (or `(seed: u64, mut t: std.Tape)`).
- For portable randomized properties across toolchains (including `0.0.25`), use `verify.property(seed:, trials:)` or `verify.check` inside a plain `test "..." { ... }` body (they construct their own tape internally).
- Do **not** wrap `provide { std.tasks.PoolTasks }` (or other host-capability layers) inside a `verify.property { ... }` closure — wire it at `main` / `test` level (`needs` names the service, never the layer).
- When a file mixes `Tasks.Deterministic`/`SimClock` (VM-only) and `PoolTasks` (native-only) tests, run bare `blood test` so Blood auto-routes each test (forcing `--engine vm` refuses `PoolTasks`, forcing `--engine native` refuses `Tasks.Deterministic`).
- Deterministic concurrency (`std.tasks.Tasks.Deterministic` + `SimClock`) likewise requires `--engine vm`: natively, forks run inline so the first `race` arm can beat a shorter sleep and `SimClock` stays at zero.

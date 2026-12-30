---
name: blood-verify-perf
description: Blood testing, fuzzing, pkg/verify properties/models, std.sim fault injection, benchmarking, profiling, blood-dev CI/bench tools, @budget, and @overflow. Use when writing tests or properties, diagnosing failures or traps, profiling allocations/asm, or tuning hot paths.
---

# Blood Verification & Performance

On demand: `blood guide testing`, `blood guide perf`, `blood map --sig 'std.perf.*'` / `'verify.*'`, or `blood_probe.py --search --deep-guides <term>` (run `--env` before custom harnesses).

Deep references: [references/verify.md](references/verify.md) (`par == seq`, `Model` + `explore`/`try_explore`, `SimHost` + `sim_fs_cut_sweep`, `TrapChild`, VM/native `std.Tape`) and [references/perf.md](references/perf.md) (profiling funnel, `std.perf.stats`, PGO/asm, `blood-dev` commands/envs, `@budget`/`@overflow`).

## 1. Test Narrowing, Fuzzing & Helpers

Order: `blood test --list SYM` → `-k`/`--exact`/`--tag`/`--skip-tag`/`--failed`/`--last`/`-x` (`--fail-fast`) → `blood test --trace --seed S TEST` → `blood test --replay bt1_...` (also `--trials`, `--shrink-probes`, `--timeout`, `--show-output`, `--slowest`, `--seeds`, `--update`, `--guard=underflow`).

- **Syntax:** `test "ok" { assert f() == 1 }` (keyword, not `@test fn`).
- **Mutation warning:** `blood test --update` may mutate source files (golden updates); avoid unless regenerating snapshots intentionally.
- `(seed: u64)` runs `0..8`; `(seed: u64, mut t: std.Tape)` defaults to `--engine vm` (shrinks asserts, `--replay bt1_...`) and on `0.0.26+` also runs under `--engine native`/`--release` (`0.0.25` was VM-only). Non-prop `Tape` skips only on clean return.
- **`--trace` is a switch** (`--trace TEST`, `--trace --seed S TEST`, `--trace --replay TOKEN`).
- Gotchas: `--list` is plan-only (omits prep metadata); exit `2` = zero matches; `--all-reaching` widens beyond sibling `*_tests.blood` + 1-hop callers; `--fuzz` is VM-only and rejects `--guard`; `--dev` (`-O0`, default) vs `--release` (`-O3`); `--asan`/`--tsan`/`--ubsan` are C/Obj-C only. Track `ok_hits > 0` in fuzzers accepting `.Err(_)`.
- Helpers (`std.test.*`): `fail_msg`, `assert_msg`, `assert_eq`, `assert_eq_str`, `skip`, `with_temp_dir`, `expect_trap`, `expect_trap_msg`, `expect_trap_kind`, `verify_copy_contract`, `verify_write_atomic_contract`, `verify_write_at_contract`, `verify_range_lock_contract`, `assert_clang_c11`. **Unix/FFI caveat:** `expect_trap*` need `std.test.TrapChild` (`fork`/`waitpid`/`pipe`/`dup2`/`alarm`, POSIX C symbols — unavailable on Wasm/Windows).
- Env: `BLOOD_TEST_TIMEOUT_MS`, `BLOOD_TEST_VM`, `BLOOD_TEST_CC`, `BLOOD_TEST_COHORT`, `BLOOD_TEST_ALL_REACHING`, `BLOOD_TEST_PROFILE`, `BLOOD_NO_VERDICT_CACHE`, `BLOOD_LLVM_BIN` (`profile --profdata`).
- Layers/fakes: standalone 0-arg `provide { std.sys.MemFs() }` (`Fs` + `VolumeSwap`, zero caps; owned `std.r#test.MemFs.new()`), `std.r#test.TempDir` (host effects → `--engine native`), `Fs.Empty`, `Clock.Test`/`Fixed`, `Env.{Test,Fixed,Empty}`, `Poll.Test`, `Process.Test`, `TlsRoots.TestControl`, `Signals.TestControl`, `DnsTable`, `Stdio.Capture`/`Null`/`BrokenPipe`/`Full`, `std.sys.Random.Fixed`, `std.tasks.Tasks.Deterministic` + `SimClock` (`--engine vm` required; VM fiber scheduler seeded per `verify` `simulate` trial on `0.0.28+`). Custom host-service `layer`s need matching `test_caps`.
- Fault injection: `std.sim.SimHost` (needs control stores `ClockCtrl`/`TapeCtrl`/`std.sim.Disk`/`NetCtrl`/`EnvCtrl`), `SimFsFaults`, `sim_fs_cut_sweep`, `NetFaults`, `bsqlite.TraceDisk`, `gpu.Gpu.Sim`, `sql.{ReadOnly,QueryBudget,SlowLog,Recorder,sqlite.Memory}`, `http.{Call.Loopback,Client.Stub}`, `ui.app.Runner.open_headless`.

## 2. `pkg/verify`

- `verify.property(seed:, trials:)`, `verify.check`, `verify.compare` (asserting twin of `verify.check_compare`); `Model<S, A>` + `Sut<S, A>` via `verify.spec` → `explore` / `try_explore` (small BFS only; returns `verify.Explored<S, A, C>` with `.verdict: Proof<A>`), `liveness`, `conform`, `linearizable`, `Spec.{try_refine,try_refine_out,liveness_of,try_campaign}`; `verify.simulate`/`simulate_with`, `verify.breaks(...).assert_caught()`, `verify.assert_all_break`.
- `Proof<A>` variants: `.Proved`, `.Bounded`, `.Sampled`, `.Violated`, `.Unknown` (inconclusive).
- **`try_*`, `simulate`, `verify.check`, `verify.check_compare`, and `verify.campaign` do NOT assert** (unlike `verify.compare`/`sp.campaign`) — call `.assert_ok()`/`.assert_proved()`. `verify.WitnessOrigin.Trial` changes `campaign_seed` to `Option<u64>` (`0.0.27+`). CLI `--replay` needs an exact test root taking `(seed: u64)` or `(seed: u64, mut t: std.Tape)`.

## 3. Benchmarks & `@budget`

- `pub fn bench_x(mut b: std.perf.Bencher) -> u64` — no `needs`/`fails`/`requires`/type params (any matched `bench_*` with `needs` exits `1`, `unsupported_service_needs`, before running any bench).
- Call `b.set_bytes_per_iter(n)` with bytes actually processed; key flags: `--warmup-ms`, `--min-ms`, `--twin`, `--sums` (input expected-checksums TSV), `--save` (baseline JSON + `.lock`); `blood bench --compare` exits `1` when an existing baseline matches `0` hits; `blood profile ENTRY --compare TAG` exits `2` on regression (refuses `--against` + `--threads`, refuses `--lines` under sigprof/`libprof.so`, emits `ErrorJson` on `--compare --json` failures).
- Put `@budget` on a private test wrapper, not a hot leaf (stops inlining; `Arena` uncounted; native `max_steps` skips `std` internals). Full flags, stats (`relative_mad`/`relative_iqr`), `blood-dev`, and `@overflow` live in [references/perf.md](references/perf.md).

---
name: blood-verify-perf
description: Blood testing, fuzzing, pkg/verify, std.sim fault injection, benchmarking, profiling, @budget, and @overflow. Use when writing tests/properties, diagnosing failures, or optimizing hot paths.
---

# Blood Verification & Performance

On demand: `blood guide testing`, `blood guide perf`, `blood map --sig 'std.perf.*'` / `'verify.*'`, or `blood_probe.py --search --deep-guides <term>` (run `--env` before custom harnesses).

For asm/PGO, `std.perf`, `std.perf.stats`, hardware counters, `@budget`, and codec/oracle idioms, read [references/perf.md](references/perf.md).

## 1. Test Narrowing, Fuzzing & Fault Injection

Order: `blood test --list SYM` → `-k`/`--exact`/`--tag`/`--skip-tag`/`--failed`/`--last`/`-x` (`--fail-fast`) → `blood test --trace --seed S TEST` → `blood test --replay bt1_...` (also `--trials`, `--shrink-probes`, `--timeout`, `--show-output`, `--slowest`, `--seeds`, `--update`).

- `(seed: u64)` runs `0..8`; `(seed: u64, mut t: std.Tape)` runs on `--engine vm`, shrinks asserts, emits `--replay bt1_...`. **`std.Tape` tests are refused under `blood test --release`** — use `verify.property`/`verify.check` for release-runnable properties.
- **`--trace` is a switch** (`--trace TEST`, `--trace --seed S TEST`, `--trace --replay TOKEN`).
- Gotchas: exit `2` = zero matches; `--all-reaching` widens beyond sibling `*_tests.blood` + 1-hop callers; `--fuzz` is VM-only and rejects `--guard`; `--dev` (`-O0`, default) vs `--release` (`-O3`); `--asan`/`--tsan`/`--ubsan` are C/Obj-C only. Track a non-vacuity counter (`ok_hits > 0`) in fuzzers that accept `.Err(_)`.
- Test env: `BLOOD_TEST_TIMEOUT_MS`, `BLOOD_TEST_VM`, `BLOOD_TEST_CC`, `BLOOD_TEST_COHORT`, `BLOOD_TEST_ALL_REACHING`, `BLOOD_TEST_PROFILE`, `BLOOD_NO_VERDICT_CACHE`.
- Layers/fakes: standalone 0-arg `provide { std.sys.MemFs() }` (provides `Fs` + `VolumeSwap`, zero caps; struct is `std.r#test.MemFs.new()`), `std.r#test.TempDir` (host effects → `--engine native`), `Fs.Empty`, `Clock.Test`/`Fixed`, `Env.{Test,Fixed,Empty}`, `Poll.Test`, `Process.Test`, `TlsRoots.TestControl`, `Signals.TestControl`, `DnsTable`, `Stdio.Capture`/`Null`/`BrokenPipe`/`Full`, `Random.Fixed`, `std.tasks.Tasks.Deterministic` + `SimClock` (VM), `std.test.{verify_*_contract,expect_trap_kind,assert_clang_c11}`. Custom host-service `layer`s require matching `test_caps`.
- Fault injection: `std.sim.SimHost` (bundles sim layers requiring control stores `ClockCtrl`/`TapeCtrl`/`std.sim.Disk`/`NetCtrl`/`EnvCtrl`), `SimFsFaults`, `sim_fs_cut_sweep`, `NetFaults`, `bsqlite.TraceDisk`, `gpu.Gpu.Sim`, `sql.{ReadOnly,QueryBudget,SlowLog,Recorder,sqlite.Memory}`, `http.{Call.Loopback,Client.Stub}`, `ui.app.Runner.open_headless`.

## 2. `pkg/verify`

- `verify.property(seed:, trials:)`, `verify.check`, `verify.check_compare`; `Model<S, A>` via `verify.spec` → `explore` (small BFS only), `liveness`, `conform`, `linearizable`, `try_*`, `Spec.{try_refine,try_refine_out,liveness_of,try_campaign}`; `verify.simulate`/`simulate_with`, `verify.breaks(...).assert_caught()`, `verify.assert_all_break`.
- **`try_*`, `simulate`, `verify.check`, and `verify.campaign` do NOT assert** (unlike `sp.campaign`) — call `.assert_ok()`/`.assert_proved()`. CLI `--replay` needs an exact test root taking `(seed: u64)`.

## 3. Benchmarks & `@budget` Essentials

- **`bench_*`:** `pub fn bench_x(mut b: std.perf.Bencher) -> u64`, no `needs`/`fails`/`requires`/type params. Any matched `bench_*` declaring `needs` exits `1` (`unsupported_service_needs`) before running any bench.
- **Flags & integrity:** `--sums` is an *input* expected-checksums TSV; `--save` writes baseline JSON + `.lock`; `blood profile ENTRY --compare TAG` exits `2` on regression; `--against CMD --runs 6` expects even `>= 6`. Setup outside `while b.step()`; `.black_box()` + byte-exact parity; `ABBA` + CIs + `--hw`.
- **Profiling order:** `--self-profile` → `--prove`/`--static`/`--alloc`/`--heap-live` → `blood bench`/`--lines`/`--callers`/`--folded`/`--samply`/`--profdata` → `--asm`/`--diff-asm`/`--mca` → `--save`/`--compare`/`--against`.
- **`blood-dev`:** `strobe --cmd-a ... --cmd-b ... --json`, `ab`, `verify --scrub`, `release-check`, `bench-run`, `check-examples`, `ci {ratchet-diff,pkg-tests,clean-room,api-diff}`.
- **`@budget`:** `Arena` uncounted; native `max_steps` skips `std` internals (VM counts them). Put `@budget` on a private test wrapper, not a hot leaf ([references/perf.md](references/perf.md)).

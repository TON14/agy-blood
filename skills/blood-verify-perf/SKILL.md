---
name: blood-verify-perf
description: Blood testing, fuzzing, pkg/verify, std.sim fault injection, benchmarking, profiling, @budget, and @overflow. Use when writing tests/properties, diagnosing failures, or optimizing hot paths.
---

# Blood Verification & Performance

On demand: `blood guide testing`, `blood guide perf`, `blood map --sig 'std.perf.*'` / `'verify.*'`, or `blood_probe.py --search --deep-guides <term>` (run `--env` before custom harnesses).

For asm/PGO, `std.perf.stats`, hardware counters, `@budget` lowering, and tuning env vars, read [references/perf.md](references/perf.md).

## 1. Test Narrowing, Fuzzing & Fault Injection

Order: `blood test --list SYM` → `-k`/`--exact`/`--tag`/`--skip-tag`/`--failed`/`--last`/`-x` → `blood test --trace --seed S TEST` → `blood test --replay bt1_...` (check `blood test -h` for full flags).

- `(seed: u64)` runs `0..8`; `(seed: u64, mut t: std.Tape)` runs on `--engine vm`, shrinks asserts, emits `--replay bt1_...`.
- **`--trace` is a switch** (not `--trace=VAL`): `--trace TEST`, `--trace --seed S TEST`, or `--trace --replay TOKEN`.
- Gotchas: exit `2` = zero matches; `--all-reaching` widens beyond sibling `*_tests.blood` + 1-hop callers; `--fuzz` is VM only and rejects `--guard`; `--dev` (`-O0`, default) vs `--release` (`-O3`); `--asan`/`--tsan`/`--ubsan` are C/Obj-C only.
- Test env: `BLOOD_TEST_TIMEOUT_MS`, `BLOOD_TEST_VM`, `BLOOD_TEST_CC`, `BLOOD_TEST_COHORT`, `BLOOD_TEST_ALL_REACHING`, `BLOOD_TEST_PROFILE`, `BLOOD_NO_VERDICT_CACHE`.
- Layers/fakes: `provide { std.sys.MemFs() }` (0-arg in-memory layer, zero caps; standalone struct is `std.r#test.MemFs.new()`, not `std.sys.MemFs.*`), `std.r#test.TempDir` (host effects → `--engine native`), `Clock.Test`/`Fixed`, `Env.Test`, `Stdio.Capture`/`Null`/`BrokenPipe`/`Full`, `Random.Fixed`, `std.tasks.Tasks.Deterministic` + `SimClock` (VM), `std.test.{verify_*_contract,expect_trap_kind,assert_clang_c11}`. **Custom host-service `layer`s** (`std.sys.Fs`/`Net`) require declaring that capability in `test_caps` (`test_caps: [.Fs]`) — prefer built-in `MemFs()` / `SimHost` which need zero host caps.
- Fault injection: `std.sim.{SimHost,SimFsFaults,sim_fs_cut_sweep,NetFaults}`, `bsqlite.TraceDisk`, `gpu.Gpu.Sim`, `sql.{ReadOnly,QueryBudget,SlowLog,Recorder,sqlite.Memory}`, `http.{Call.Loopback,Client.Stub}`, `ui.app.Runner.open_headless`.

## 2. `pkg/verify`

- `verify.property(seed:, trials:)`, `verify.check`, `verify.compare`; `Model<S, A>` via `verify.spec` → `explore` (small BFS only), `liveness`, `conform`, `linearizable`, `try_*`; `verify.simulate`/`simulate_with`, `verify.breaks(...).assert_caught()`, `verify.assert_all_break`.
- **`try_*`, `simulate`, `verify.check`, and `verify.campaign` do NOT assert** (unlike `sp.campaign`) — call `.assert_ok()`/`.assert_proved()`. CLI `--replay` needs an exact test root taking `(seed: u64)`.

## 3. Benchmarks & `@budget` Essentials

- **`bench_*`:** `pub fn bench_x(mut b: std.perf.Bencher) -> u64`, no `needs`/`fails`/`requires`/type params. With `blood bench -k`, **any matched `bench_*` declaring `needs` exits `1` (`unsupported_service_needs`) before running any bench**.
- **Critical flags:** `--sums` is an *input* expected-checksums TSV; `--save` writes baseline JSON + sibling `.lock`; `blood profile ENTRY --compare TAG` exits `2` on regression; `--against CMD --runs 6` expects even `>= 6`.
- **Integrity:** setup outside `while b.step()`; `.black_box()` + byte-exact parity; throughput denominator = bytes actually processed; separate cold/warm; `ABBA` + CIs + `--hw`.
- **Profiling order:** compiler (`--self-profile`) → static/heap (`--prove`, `--static`, `--alloc`, `--heap-live`) → hot spots (`blood bench`, `--lines`, `--callers`, `--folded`, `--samply`, `--profdata`) → codegen (`--asm`, `--diff-asm`, `--mca`) → gate (`--save`/`--compare`, `--against`). When `blood-dev` is installed alongside `blood`, use `blood-dev strobe --cmd-a ... --cmd-b ... --json` for paired ABBA command benchmarks, `blood-dev ab` for two-compiler A/B, `blood-dev verify --scrub`, and `blood-dev release-check`.
- **`@budget`:** defaults `50M` steps / `1M` allocs (caps `500M`/`10M`); `Arena` uncounted; native `max_steps` skips `std` internals (VM counts them). Put `@budget` on a private test wrapper, not a hot leaf (details in [references/perf.md](references/perf.md)).

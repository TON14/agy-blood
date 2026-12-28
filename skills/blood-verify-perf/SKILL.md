---
name: blood-verify-perf
description: Testing, fuzzing, pkg/verify, std.sim fault injection, blood bench/profile, std.perf/stats, PairedRun, @budget, and @overflow in Blood.
---

# Blood Verification & Performance

On demand: `blood guide testing`, `blood guide perf`, `blood map --sig 'std.perf.*'` / `'verify.*'`, or `<blood_probe.py> --search --deep-guides <term>` (path from `blood-session`). Run `--env` before custom harnesses.

## 1. Test Narrowing, Fuzzing & Fault Injection

Order: `blood test --list SYM` → `-k`/`--exact`/`--tag`/`--skip-tag`/`--failed`/`--last`/`-x` (`--fail-fast`) → `blood test --trace --seed S TEST` → `blood test --replay bt1_...`.

- `(seed: u64)` runs `0..8`; `(seed: u64, mut t: std.Tape)` runs on `--engine vm`, shrinks asserts, emits `--replay bt1_...`.
- **`--trace` is a switch** (not `--trace=VAL`): `--trace TEST`, `--trace --seed S TEST`, or `--trace --replay TOKEN`.
- Attrs: `@tag`, `@skip`, `@timeout`, `@target`. Flags: `--all-reaching` (widens beyond sibling `*_tests.blood` + 1-hop callers), `--seeds START:COUNT`, `--seed`, `--trials`, `--shrink-probes`, `--fuzz N|Ns` (VM only; rejects `--guard`), `--engine vm|native`, `--timeout SEC|TEST=SEC`, `--show-output`, `--slowest`, `--update`. `--dev` (`-O0`, default) / `--release` (`-O3`), `--guard[=underflow]`, `--asan`, `--tsan`, `--ubsan` (C/Obj-C only). Exit `2` = zero matches.
- Env: `BLOOD_TEST_TIMEOUT_MS`, `BLOOD_TEST_VM`, `BLOOD_TEST_CC`, `BLOOD_TEST_COHORT`, `BLOOD_TEST_ALL_REACHING`, `BLOOD_TEST_PROFILE`, `BLOOD_NO_VERDICT_CACHE` (plus `BLOOD_RELEASE_URL` for `blood update`).
- Layers/fakes: `std.sys.MemFs()` (0-arg), `std.r#test.TempDir`, `Clock.Test`/`Fixed`, `Env.Test`, `Stdio.Capture`/`Null`/`BrokenPipe`/`Full`, `Random.Fixed`, `std.tasks.Tasks.Deterministic` + `SimClock` (VM), `std.test.{verify_*_contract,expect_trap_kind,assert_clang_c11}`.
- Fault injection: `std.sim.{SimHost,SimFsFaults,sim_fs_cut_sweep,NetFaults}`, `bsqlite.TraceDisk`, `gpu.Gpu.Sim`, `sql.{ReadOnly,QueryBudget,SlowLog,Recorder,sqlite.Memory}`, `http.{Call.Loopback,Client.Stub}`, `ui.app.Runner.open_headless`.

## 2. `pkg/verify`

- `verify.property(seed:, trials:)`, `verify.check`, `verify.compare`; `Model<S, A>` via `verify.spec` → `explore` (small BFS only), `liveness`, `conform`, `linearizable`, `try_*`; `verify.simulate`/`simulate_with`, `verify.breaks(...).assert_caught()`, `verify.assert_all_break`.
- **`try_*`, `simulate`, `verify.check`, and `verify.campaign` do NOT assert** (unlike `sp.campaign`) — call `.assert_ok()`/`.assert_proved()`. CLI `--replay` needs an exact test root taking `(seed: u64)`.

## 3. Deterministic-First Profiling Funnel

1. Compiler: `--self-profile` (`--self-profile-json`, `--self-profile-trace FILE`).
2. Static/heap: `blood profile ENTRY --prove`, `--static`, `--alloc`, `--heap-live`.
3. Bench/hot spots: `blood bench [-k SUBSTR] [--samples N] [--warmup-ms MS] [--min-ms MS] [--hw] [--save REF] [--compare REF] [--sums TSV] [--twin NAME]` (`--sums` is an *input* expected-checksums TSV; `--save` writes baseline JSON + sibling `.lock`); `blood profile ENTRY --lines`, `--callers SUBSTR`, `--folded PATH`, `--samply`, `--sample`, `--sampler MODE`, `--profdata PATH` (counts, not time).
4. Codegen: `blood profile ENTRY --fn SUBSTR --asm`, `--diff-asm PATH[:SYM]`, `--mca`.
5. Gate/compare: `blood profile ENTRY --save TAG` → `--compare TAG` (exit `2` on regression); `--against CMD --runs 6 [--warmup N] [--sums TSV]` (even >= 6). Also: `--threads`, `--bin`, `--cdylib`, `--no-checksum`, `--allow-exit`, `--bytes`, `--release`, `--target`.

- **`bench_*`:** `pub fn bench_x(mut b: std.perf.Bencher) -> u64`, no `needs`/`fails`/`requires`/type params. With `blood bench -k`, **any matched `bench_*` declaring `needs` exits `1` (`unsupported_service_needs`) before running any bench**.
- **`std.perf` / `std.perf.stats`:** `build_abba_schedule`, `abba_order`, `analyze`, `VerdictConfig`, `PerfVerdict`, `is_bimodal`, `relative_iqr`/`mad`, `resample_median`; `PairedRun`, `PairedReport`, `ratio_ci_95` (`cur/prev`, opposite of `PairedReport.verdict` `base/cand`), `HwCounters` (needs `Process`), `HwExtended`, `PerfSampler`, `RusageDelta`, `wait4_rusage`, `mux_residency_pct`, `EpochLock`, `now_ns()`, cumulative `heap_allocs()`/`heap_bytes()`/`buffer_copies()`, `x.black_box()`.
- **Tuning:** release keeps overflow checks (match rivals `-C overflow-checks=yes` + same CPU). `--opt 3`, `--lto thin` (Linux: `ld.lld`), `--pgo generate[=DIR]` → merge with **`llvm-profdata`** → `--pgo use=merged.profdata`. `BLOOD_CPU=native|generic|x86-64-v4|-mno-simd128|no-simd128` (`-mno-*` replaces `-march=x86-64-v3` on x86-64; cross-arch ignores `BLOOD_CPU` except `generic`/Wasm `no-simd128`); `BLOOD_THREADS`, `BLOOD_JOBS`, `BLOOD_OBJ_CACHE=0`. Mem debug: `BLOOD_RT_SCRUB=1`, `BLOOD_RT_NOCACHE=1`, `BLOOD_RT_GUARD=1`.

## 4. Integrity, `@budget` & `@overflow`

- Setup outside `while b.step()`; `.black_box()` + byte-exact parity (`--sums`/SHA-256/FNV-1a); throughput denominator = bytes actually processed; separate cold/warm; `taskset -c 0`; record governor, `perf_event_paranoid`, versions, flags; `ABBA` + CIs + `--hw`/`perf stat`/`callgrind` (`dhat`/`heaptrack`, `perf c2c`).
- `@budget(max_steps:, max_heap_allocs:, max_buffer_copies:)`: comptime default `50M` steps / `1M` allocs (caps `500M`/`10M`); `Arena` uncounted; native `max_steps` skips `std` internals (VM counts them). Heap-clean single-unit leaves with clean callees emit no heap-deadline frame; cross-unit/dirty callees emit TLS frame and suppress auto-inlining (`max_steps` excludes cross-unit leaf eligibility) — put `@budget` on a private test wrapper.
- `@overflow(wrap)`: wraps `+ - *`, unary `-`, masks shifts (`/ 0`, `MIN / -1`, `MIN % -1` trap). Split `@inline` fast path from `@cold` slow path; `@align(128)` / `std.sync.CachePadded<T>`. Clone ladder: `get_view`/`view_of` → `move` → `.to_owned()`/`.clone()`; avoid `Vec.remove(0)` (`std.VecDeque`); hoist `let b: [u8] = s`.

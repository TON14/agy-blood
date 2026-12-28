---
name: blood-verify-perf
description: Verification, property testing, fuzzing, model checking (pkg/verify), profiling, benchmarking (blood bench/profile, std.perf, std.perf.stats, PairedRun), @budget, and @overflow workflows in Blood. Use when writing seeded/tape tests, diagnosing fuzz failures, running model/mutation checks, investigating allocations/clones/slowdowns, designing cross-language benchmarks, or tuning release builds.
---

# Blood Verification & Performance

Read `blood guide testing` and `blood guide perf` first, run `python3 scripts/blood_probe.py --env` to see actual host tools (`perf`, `samply`, `llvm-mca`, `llvm-profdata`, `valgrind`, `hyperfine`, `heaptrack`, `taskset`, `cpupower`, `perf_event_paranoid`, `scaling_governor`), and check exact live APIs with `blood map --sig 'std.perf.*'` and `blood map --sig 'std.perf.stats.*'` before writing custom harnesses.

## 1. Testing, Fuzzing & Determinism

- Seeded/tape tests:
  - `(seed: u64)` runs seeds `0..8` by default.
  - `(seed: u64, mut t: std.Tape)` runs on the VM engine (`--engine vm`), shrinks failed `assert`s, and prints a `--replay bt1_...` token.
  - Encode invariants as `property` / `std.Tape` (random generation + shrinking + edge-case strings) rather than relying only on LLM-invented example tests.
- Test layers (swap real capabilities without mocks): `provide { std.sys.MemFs }`, `std.r#test.TempDir`, `Clock.Test`/`Fixed`, `Env.Test`, `Stdio.Capture`/`Null`/`BrokenPipe`/`Full`, `Random.Fixed`.
- Deterministic concurrency: `std.tasks.Tasks.Deterministic` + `std.tasks.SimClock` on `blood test --engine vm` (virtual-time fibers).
- Key flags & test attributes (`@tag("slow")`, `@skip("why")`, `@timeout(ms: 500)`, `@target(os: "linux")`):
  - `blood test -k SUB`, `--exact`, `--tag A,B`, `--skip-tag A`, `--fail-fast` (`-x`), `--timeout SEC|TEST=SEC`, `--list`, `--last`, `--failed`, `--show-output`, `--slowest N`, `--update`
  - `--seeds START:COUNT` / `--seed S`, `--trials N`, `--shrink-probes N`
  - `--fuzz N|Ns` (VM only; rejects `--guard`)
  - `--replay bt1_...`, `--trace TEST|TOKEN` (verdict, frames, last 256 events)
  - `--dev` (`-O0`) / `--release` (`-O3`), `--guard[=underflow]`, `--asan`, `--tsan`, `--ubsan` (`--ubsan` checks C/Obj-C only; Blood checks its own arithmetic/bounds)
  - Exit `2` means zero matching tests.

## 2. `pkg/verify`

Check `blood map --sig 'verify.*'` after adding `verify`.

- Property & differential testing: `verify.property(seed:, trials:) { mut t => ... }`, `verify.check`, `verify.compare`.
- Finite-state model checking: `Model<S, A>` (`init`, `actions`, `step -> Option<S>`, `check`), bound via `verify.spec<M, S, A>(model)`, driven with `explore`, `liveness`, `conform` (`Sut<S, A>`), `linearizable` (and `try_*` non-asserting variants). Scope `explore` (BFS) to small critical state machines (payments, protocols, transitions); large modules hit state-space explosion.
- Simulation & mutation testing: `verify.simulate` / `simulate_with`, `verify.breaks(mutant, proof, .{}).assert_caught()`, `verify.assert_all_break(checks)`.
- Verify proof verdicts explicitly: `try_*`, `simulate`, and `verify.campaign` do not assert on their own.

## 3. Built-in `blood bench`, `blood profile` & `std.perf`

Do **not** hand-roll naive `warmup + iters` + bare `median`/`p95` harnesses in Python/shell before checking what Blood already ships (and probe which host tools exist: `perf`, `samply`, `llvm-mca`, `llvm-profdata`, `valgrind`, `hyperfine`, `taskset`):

| Goal | Command |
|---|---|
| Compiler stage cost | add `--self-profile` (`--self-profile-json`, `--self-profile-trace FILE`) |
| Microbenchmarks | `blood bench [-k SUBSTR] [--samples N] [--warmup-ms MS] [--min-ms MS] [--hw] [--save REF] [--compare REF] [--sums TSV] [--twin NAME]` |
| Hot lines / callers / flamegraph | `blood profile ENTRY --lines`, `--callers SUBSTR`, `--folded PATH`, `--samply` |
| Assembly / diff / pipeline | `blood profile ENTRY --fn SUBSTR --asm`, `--diff-asm PATH[:SYM]`, `--mca` |
| Allocations & leaks at exit | `blood profile ENTRY --alloc`, `--heap-live` |
| Remaining traps / proofs before LLVM | `blood profile ENTRY --static`, `--prove` |
| PGO profile counts | `blood profile --profdata PATH` (counts, not time) |
| Regression gate | `blood profile ENTRY --save TAG` then `--compare TAG` (exits `2` on regression) |
| Paired rival comparison | `blood profile ENTRY --against CMD --runs 6 [--warmup N] [--sums TSV]` (even runs >= 6) |
| Thread scaling | `blood profile ENTRY --threads LIST` (plus `--bin PATH`, `--cdylib`, `--no-checksum`) |

Built-in Blood statistics & PMU modules (verify exact signatures via `blood map --sig 'std.perf.*'` and `'std.perf.stats.*'`):
- **`std.perf.stats`:** `build_abba_schedule`, `abba_order`, `analyze` / `analyze_ns`, `VerdictConfig`, `PerfVerdict` (`ci()`, `ratio()`, `reason()`), `InconclusiveReason`, `is_bimodal`, `summarize_spread_ns`, `relative_iqr`, `relative_mad`, `resample_median`.
- **`std.perf` pairing & PMU:** `PairedRun`, `PairedReport`, `PairOrder`, `ratio_ci_95` (unpaired 95% Hodges-Lehmann `cur/prev` CI; `< 1.0` is faster, opposite of paired `PairedReport.verdict` `base/cand`), `Bencher.step_hw(mut b, hw)`, `HwCounters` (`open_profile_core`, `open_profile_aux`, `open_profile_mem` — `needs { std.sys.Process }`, `read_stlf`), `InstCounter`, `PerfSampler`, `RusageDelta`, `EpochLock`.
- **In-code counters:** `std.perf.now_ns()`, `heap_allocs()`, `heap_bytes()`, `buffer_copies()`, `steps()`, `rss_bytes()`, `peak_rss_bytes()`, `x.black_box()` (numeric/`bool` primitives).

- `bench_*` functions must be `pub fn bench_x(mut b: std.perf.Bencher) -> u64` with no `needs`, `fails`, `requires`, or type params.
- Release builds keep overflow checks by default — compare against rivals compiled with overflow checks enabled and the same CPU target.
- Tuning knobs: `--opt 3`, `--lto thin` (Linux requires `ld.lld`), `--pgo generate` -> `--pgo use=merged.profdata`, `BLOOD_CPU=native|generic|<cpu>` (default `x86-64-v3` / `apple-m1`), `BLOOD_THREADS`, `BLOOD_JOBS`, `BLOOD_OBJ_CACHE=0`.

## 4. Benchmark Integrity Checklist

- **Setup outside the timed loop:** build fixtures, scenes, and input buffers *before* `while b.step()`. Never allocate or construct synthetic test inputs inside the measured loop unless explicitly benchmarking construction.
- **Anti-DCE & parity:** pass numeric/`bool` outputs or folded checksums through `.black_box()`, return them, and assert byte-exact output parity (`--sums`, SHA-256, or FNV-1a) across every rival and optimization pass.
- **Honest throughput denominator:** measure MB/s against the bytes actually parsed/processed (e.g., JSON chunk bytes), never total container size when a large payload is only viewed zero-copy.
- **Control noise:** separate **cold** vs **warm** runs; pin cores (`taskset -c 0`) for single-thread wall-clock runs; record CPU governor (`powersave` vs `performance`), `perf_event_paranoid`, compiler versions, and exact flags (`BLOOD_CPU`, `--lto`, `--pgo`, rival `-C overflow-checks=yes`) in the report.
- **Interleave & test significance:** use `ABBA` scheduling and confidence intervals (`std.perf.stats` / `PairedRun` / `ratio_ci_95` or `blood profile --against`), plus deterministic hardware counters (`--hw` / `perf stat` / `callgrind`) on noisy hosts. Use external `valgrind --tool=dhat`/`heaptrack` when comparing heap profiles across C++/Rust/Blood, and `perf c2c` for false sharing.

## 5. Budgets, Overflow & Zero-Clone Hot Paths

- `@budget(max_steps: .., max_heap_allocs: .., max_buffer_copies: ..)`: compile-time error in `const`, runtime trap in `fn`. Budgets inhibit inlining — attach them to a private test wrapper, never a hot leaf.
- `@overflow(wrap)`: wraps `+ - *` and unary `-`, masks shift counts; `/ 0`, `MIN / -1`, and `MIN % -1` still trap.
- Placement & layout hints: `@inline` / `@inline(always)` / `@inline(never)` + `@cold` (split fast/slow paths, never both on one fn); `@align(128)` / `std.sync.CachePadded<T>` for cross-thread atomics.
- Clone ladder: `get_view`/`get_view_str`/`view_of`/`view_of_mut`/`keys_view`/`values_view` -> `move` -> `.to_owned()`/`.to_vec()`/`.clone()`. Avoid `Vec.remove(0)` in loops (use `std.VecDeque` or a cursor). Take `let b: [u8] = s` once instead of repeated `s.byte(i)` on owned `str`.

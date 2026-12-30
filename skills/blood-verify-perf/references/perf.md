# Blood Profiling, Codegen, Stats & `@budget` Reference

Companion to `skills/blood-verify-perf/SKILL.md`. Check `blood bench -h`, `blood profile -h`, and `blood-dev --help` for full flag lists.

## 1. Deterministic-First Profiling Funnel

1. **Compiler:** `--self-profile` (`--self-profile-json`, `--self-profile-trace FILE`).
2. **Static/heap:** `blood profile ENTRY --prove`, `--static`, `--alloc`, `--heap-live`.
3. **Bench/hot spots:** `blood bench [-k SUBSTR] [--samples N] [--warmup-ms MS] [--min-ms MS] [--hw] [--save REF] [--compare REF] [--sums TSV] [--twin NAME]` (`--sums` is an *input* expected-checksums TSV; `--save` writes baseline JSON + `.lock`; `--compare` exits `1` if an existing baseline matches `0` benchmarks); `blood profile ENTRY --lines` (refused under sigprof/`libprof.so`), `--callers SUBSTR`, `--folded PATH`, `--samply`, `--sample`, `--sampler MODE`, `--profdata PATH` (counts, not time). Note: `blood lint --dead` flags `bench_*` in `*_bench.blood`.
4. **Codegen:** `blood profile ENTRY --fn SUBSTR --asm`, `--diff-asm PATH[:SYM]`, `--mca`.
5. **Gate/compare:** `blood profile ENTRY --save TAG` → `--compare TAG` (exit `2` on regression; `--compare --json` emits `ErrorJson` on baseline failure); `--against CMD --runs 6 [--warmup N] [--sums TSV]` (even `>= 6`; cannot combine `--against` with `--threads`). Also: `--threads`, `--bin`, `--cdylib`, `--no-checksum`, `--allow-exit`, `--bytes`, `--release`, `--target`.

## 2. `std.perf` & `std.perf.stats`

- `std.perf.Bencher.set_bytes_per_iter(n)` reports throughput denominator (must match bytes actually processed per iteration).
- `std.perf.{PairedRun, PairedReport, ratio_ci_95}` (`ratio_ci_95` is `cur/prev`, opposite of `PairedReport.verdict` `base/cand`).
- `std.perf.stats.{build_abba_schedule, VerdictConfig, PerfVerdict, Sample, InconclusiveReason, sort_f64, median_sorted}`; `abba_order`, `analyze`, `is_bimodal`, `relative_iqr`, `relative_mad`, `resample_median`.
- Counters & timing: `HwCounters` (needs `Process`), `HwExtended`, `PerfSampler`, `RusageDelta`, `wait4_rusage`, `mux_residency_pct`, `EpochLock`, `now_ns()`, cumulative `heap_allocs()`/`heap_bytes()`/`buffer_copies()`, `x.black_box()`.

## 3. Tuning, Memory Debug & `blood-dev`

- Release keeps overflow checks (match rivals `-C overflow-checks=yes` + same CPU). For C++ differential oracles, pass `-ffp-contract=off`.
- Optimization & PGO: `--opt 3`, `--lto thin` (Linux: `ld.lld`), `--pgo generate[=DIR]` → merge with **`llvm-profdata`** (`BLOOD_LLVM_BIN` for `profile --profdata`) → `--pgo use=merged.profdata`.
- `BLOOD_CPU=native|generic|x86-64-v4|-mno-simd128|no-simd128` (`-mno-*` replaces `-march=x86-64-v3` on x86-64; cross-arch ignores `BLOOD_CPU` except `generic`/Wasm `no-simd128`).
- Build/cache env: `BLOOD_THREADS`, `BLOOD_JOBS`, `BLOOD_OBJ_CACHE=0`. Mem debug: `BLOOD_RT_SCRUB=1`, `BLOOD_RT_NOCACHE=1` (`blood-dev verify --scrub`). Child peak RSS: GNU `/usr/bin/time -f %M`.
- **`blood-dev` commands:** `bootstrap`, `build-prof`, `verify [--scrub]`, `strobe --cmd-a A --cmd-b B --runs N --json`, `ab <base-bin> <cand-bin> -- <args>`, `release-check`, `release-diff [--old P --new P|--draft|--check P]`, `kaizen`, `receipt`, `bench-validate`, `bench-tui-stack`, `bench-bsqlite-native`, `bench-io-uring`, `bench-run` (`--list`, `--validate`, `--lock-rivals`, `--check-rivals`, `--suite <id|all>`, `--tag`, `--runs`, `--out`, `--check-quiet`, `--max-load`, `--pin-core`, `--collect-counters`, `--dry-run`, `--blood`, `--corpus`, `--compare`, `--in`, `--fail-on-regression`, `--manifest`), `bench-bsqlite`, `bsqlite-trust`, `bench-scheduler-eval`, `bench-cli-suite`, `bench-rebuild`, `gen-std-sig`, `gen-errors`, `gen-guide`, `gen-packages [--check] [--root DIR] [--out PATH] [--data-out PATH]`, `pkg-snapshot`, `check-examples`, `build-example`, `tls-audit-dump`, `tls-bogo`, `ui`, `ci {pkg-tests,clean-room,api-diff,ratchet-diff,refusals,select-tests}` (`api-diff --migrations-base`; `ratchet-diff --base REF [--head REF] [--root DIR] [--ratchet std-silent-clone|folder-shape|lint] [--shadow] [--json]`).
- **`blood-dev` env vars:** `BLOOD`, `BASE_REF`, `BENCH_BIN`, `BENCH_CORPUS`, `BENCH_KEEP`, `BENCH_LIBCNT`, `BENCH_PIN_CORE`, `BENCH_REBUILD`, `BENCH_WARMUP`, `STROBE_BIN`.

## 4. Integrity, `@budget` & `@overflow`

- Setup outside `while b.step()`; `.black_box()` + byte-exact parity (sampled checksum inside loop + full FNV-1a post-loop); separate cold/warm; `taskset -c 0`; record governor, `perf_event_paranoid`, versions, flags; `ABBA` + CIs + `--hw`/`perf stat`/`callgrind` (`dhat`/`heaptrack`, `perf c2c`).
- `@budget(max_steps:, max_heap_allocs:, max_buffer_copies:)`: error in `const`, runtime trap (`step_budget_exceeded`/`heap_budget_exceeded`/`buffer_copy_budget_exceeded`) in `fn`; `Arena` uncounted; native `max_steps` skips `std` internals (VM counts them). Stops inlining — put `@budget` on a private test wrapper, not a hot leaf.
- `@overflow(wrap)`: wraps `+ - *`, unary `-`, masks shifts (`/ 0`, `MIN / -1`, `MIN % -1` trap). Pair `@overflow(wrap)` helpers with matching shift widths and clamp UV/domain values before float→int. Split `@inline` fast path from `@cold` slow path; `@align(128)` / `std.sync.CachePadded<T>`. Clone ladder: `get_view`/`view_of` → `move` → `.to_owned()` (views) / `.clone()` (owners); avoid `Vec.remove(0)` (`std.VecDeque`); hoist `let b: [u8] = s`.

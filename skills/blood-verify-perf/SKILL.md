---
name: blood-verify-perf
description: Verification, property testing, fuzzing, model checking (pkg/verify), profiling, benchmarking, @budget, and @overflow workflows in Blood. Use when writing seeded/tape tests, diagnosing fuzz failures, running model/mutation checks, investigating allocations/clones/slowdowns, or tuning release builds.
---

# Blood Verification & Performance

Read `blood guide testing` and `blood guide perf` first for exact current signatures in the installed toolchain.

## 1. Testing, Fuzzing & Determinism

- Seeded/tape tests:
  - `(seed: u64)` runs seeds `0..8` by default.
  - `(seed: u64, mut t: std.Tape)` runs on the VM engine (`--engine vm`), shrinks failed `assert`s, and prints a `--replay bt1_...` token.
- Test layers (swap real capabilities without mocks): `provide { std.sys.MemFs }`, `std.r#test.TempDir`, `Clock.Test`/`Fixed`, `Env.Test`, `Stdio.Capture`/`Null`/`BrokenPipe`/`Full`, `Random.Fixed`.
- Deterministic concurrency: `std.tasks.Tasks.Deterministic` + `std.tasks.SimClock` on `blood test --engine vm` (virtual-time fibers).
- Key flags:
  - `blood test -k SUB`, `--tag A,B`, `--skip-tag A`, `--list`, `--last`, `--failed`
  - `--seeds START:COUNT` / `--seed S`
  - `--fuzz N|Ns` (VM only; rejects `--guard`)
  - `--replay bt1_...`, `--trace TEST|TOKEN` (verdict, frames, last 256 events)
  - `--dev` (`-O0`) / `--release` (`-O3`), `--guard[=underflow]`, `--asan`, `--tsan`, `--ubsan` (`--ubsan` checks C/Obj-C only; Blood checks its own arithmetic/bounds)
  - Exit `2` means zero matching tests.

## 2. `pkg/verify`

Check `blood map --sig 'verify.*'` after adding `verify`.

- Property & differential testing: `verify.property(seed:, trials:) { mut t => ... }`, `verify.check`, `verify.compare`.
- Finite-state model checking: `Model<S, A>` (`init`, `actions`, `step -> Option<S>`, `check`), bound via `verify.spec<M, S, A>(model)`, driven with `explore`, `liveness`, `conform` (`Sut<S, A>`), `linearizable` (and `try_*` non-asserting variants).
- Simulation & mutation testing: `verify.simulate` / `simulate_with`, `verify.breaks(mutant, proof, .{}).assert_caught()`, `verify.assert_all_break(checks)`.
- Verify proof verdicts explicitly: `try_*`, `simulate`, and `verify.campaign` do not assert on their own.

## 3. Profiling & Benchmarking

Measure on the same machine, one change at a time, interleaving old and new runs:

| Goal | Command |
|---|---|
| Compiler stage cost | add `--self-profile` (`--self-profile-json`, `--self-profile-trace FILE`) |
| Hot lines / callers | `blood profile ENTRY --lines` (`--callers SUBSTR`) |
| Generated assembly | `blood profile ENTRY --fn SUBSTR --asm` |
| Allocations & leaks at exit | `blood profile ENTRY --alloc`, `--heap-live` |
| Remaining traps / spills / proofs | `blood profile ENTRY --static`, `--prove` |
| Regression gate | `blood profile ENTRY --save TAG` then `--compare TAG` (exits `2` on regression) |
| Head-to-head rival | `blood profile ENTRY --against CMD --runs 6` (even runs >= 6) |
| Microbenchmarks | `blood bench [-k SUBSTR] [--samples N] [--hw] [--save TAG] [--compare REF]` |

- `bench_*` functions must be `pub fn bench_x(mut b: std.perf.Bencher) -> u64` with no `needs`, `fails`, `requires`, or type params.
- Release builds keep overflow checks by default — compare against rivals compiled with overflow checks enabled and the same CPU target.
- Tuning knobs: `--opt 3`, `--lto thin` (Linux requires `ld.lld`), `--pgo generate` -> `--pgo use=merged.profdata`, `BLOOD_CPU=native|generic|<cpu>` (default `x86-64-v3` / `apple-m1`), `BLOOD_THREADS`, `BLOOD_JOBS`, `BLOOD_OBJ_CACHE=0`.

## 4. Budgets, Overflow & Zero-Clone Hot Paths

- `@budget(max_steps: .., max_heap_allocs: .., max_buffer_copies: ..)`: compile-time error in `const`, runtime trap in `fn`. Budgets inhibit inlining — attach them to a private test wrapper, never a hot leaf.
- `@overflow(wrap)`: wraps `+ - *` and unary `-`, masks shift counts; `/ 0`, `MIN / -1`, and `MIN % -1` still trap.
- Clone ladder: `get_view`/`get_view_str`/`view_of`/`view_of_mut`/`keys_view`/`values_view` -> `move` -> `.to_owned()`/`.to_vec()`/`.clone()`. Avoid `Vec.remove(0)` in loops (use `std.VecDeque` or a cursor). Take `let b: [u8] = s` once instead of repeated `s.byte(i)` on owned `str`.

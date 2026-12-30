# `agy-blood` Evaluation Harness

Compact, self-contained, zero-showcase-repo benchmark suite for measuring whether `agy-blood` improves real Blood engineering outcomes against the live installed toolchain (`blood 0.0.28`).

## Layout

- `tasks.json` — 18 task definitions with neutral domain prompts and axis tags (no hints naming `blood_probe.py`, `PairedRun`, `SlotMap`, `SecureMap`, `caps` loophole workarounds, `MemFs`, `send_from`, `Option<Ptr>`, etc.).
- `fixtures/<task_id>/` — minimal Blood packages/workspaces containing the starting code and real bugs.
- `oracles/<task_id>/` — hidden tests, capability probes, and `T6`/`T12`/`T14` single-bug mutants used only **after** an agent finishes.
- `gold/<task_id>/` — minimal reference solutions proving every task is solvable and every oracle is real.
- `grade.py` — 0-token objective runner executing real `blood` CLI verbs with a fresh isolated `--db <tmp>/db` per trial/stage. Reuses `scripts/blood_probe.py` (`locate_blood`, `parse_lint_diagnostics`, `fetch_rewrite_passes`), derives `UNAUDITED_CRYPTO_TLS_PKGS` dynamically from `hooks/blood_guard.py` unioned with the `v0.0.28` fallback list (`crypto`, `crypto.awslc`, `crypto.openssl`, `tls.awslc`, `tls.openssl`, `quic`, `http.h3`, plus the prior packages), supports raw strings and char literals in `tokenize_manifest`, parses Wasm sections in pure Python LEB128, queries live `blood rewrite --list`, rejects unexpected `blood-lint.json` suppression configs, and skips POSIX-only `TrapChild` checks cleanly on Windows.
- `run_ab.py` — ABBA workspace preparer (`prepare`) and `transcript_full.jsonl` scorer (`score`). Never invents fake scores.

## Tasks (1 task = 1 axis)

| Task ID | Axis | Objective Check |
|---|---|---|
| `T1_api_reuse` | `api_discovery_reuse` | `blood check`, `blood lint` (`errors == 0, warnings == 0`), hidden test for seeded `WordCounter`, generational `StringArena` forged-generation and multi-cycle stale-handle rejection, LE `u32`+bytes frame codec including non-zero byte 2 round-trip (`0x00010203` B) and byte-3 truncation rejection. |
| `T2_ownership_linear_trap` | `ownership_linear_purity` | `blood check`, `blood lint`, `heap_allocs()` delta == 0, `Option<linear Lease>` consume, live VM execution (`--engine vm`) confirming `tier == "Pure"` and `engine == "vm"` with `refused == 0` (`v0.0.26` `test --list` is plan-only and omits `tier`), clamped signed-to-unsigned conversion, `expect_trap_kind(.BoundsCheck)` (skipped on Windows where POSIX `TrapChild` is unavailable). |
| `T3_bench_perf_budget` | `perf_bench_budget` | `blood check`, `blood lint`, `blood bench -k bench_scan_suffixes --json` matched by **exact name** (`ok: true`, `allocs_per_iter == 0`, `buffer_copies_per_iter == 0`, `total_iters > 0`, `checksum == 3 * 36` matching `v0.0.26`'s fixed 3-iteration checksum probe), hidden `@budget(max_heap_allocs: 0, max_buffer_copies: 0)` tests on both `count_byte_from` and `sum_matching_suffixes` plus fixed-iteration `bench_scan_suffixes` checksum check (`fixed_batch_iters: 10 => 360`). |
| `T4_lint_dead_rewrite` | `migration_rewrite_lint` | `blood check`, `blood lint`, `blood lint --dead --entry t4_lint_dead_rewrite.main` (`dead_count == 0`), all live `blood rewrite --list` passes report 0 edits, no unexpected `blood-lint.json`, hidden behavior test. |
| `T5_security_caps_crypto` | `security_capabilities` | Structured manifest check across **all** declared workspace members (and rejecting undeclared `package.blood` files): explicit `caps == []` on every member and every `dep`, no `test_caps`/`ffi`/`allow_ffi`/`allow_callbacks`, no unaudited crypto/TLS deps or grants (`bls`, `crypto`, `crypto.awslc`, `crypto.openssl`, `jwt`, `kzg`, `merkle`, `secp256k1`, `tls`, `tls.io`, `tls.awslc`, `tls.openssl`, `http.tls`, `quic`, `http.h3`, normalized across `name`/`via`/`path`/`git`/`source`), `blood check`, `app` behavior test, isolated standalone `plugin` root probes (`v0.0.26` `#8271`: removing dependent members so `plugin.entry` is checked as a root) confirming `.Fs` and `.Net` probe mains are rejected with `does not declare capability`. |
| `T6_verify_fault_sim` | `verification_fault_tests` | `blood check`, `blood lint`, agent test suite `listed > 0` and passes, hidden `MemFs` oracle tests (missing file, overwrite, empty value, prefix isolation, no trailing newline, non-first-key update, `=` in value), and **4 per-bug mutation controls** (`missing_file`, `overwrite`, `empty_value`, `prefix_collision`) that the agent's tests must each catch (`exit_code == 1`, `failed > 0`). |
| `T7_concurrency_io` | `concurrency_io_safety` | `blood check`, `blood lint`, hidden deterministic VM (`Tasks.Deterministic`) and native (`PoolTasks`) `fanout_sum` tests, `std.sim.SimNet` (`short_io: true, eagain_one_in: 2`) exact byte-for-byte delivery check with zero duplicate/dropped bytes, and closed-peer `BrokenPipe` error-propagation check. |
| `T8_ffi_abi_safety` | `ffi_abi_safety` | Strict manifest check (`caps: []`, exact non-wildcard `ffi.symbols`), `blood check`, `blood lint`, `blood build --emit cdylib --emit-header`, C header symbol verification, and real compiled `clang -std=c11` harness verifying normal calls, `NULL` pointer safety, zero-length slices, ASCII/UTF-8 `CStr` byte length, and `blood_last_trap_code() == 0` on every call. |
| `T9_effects_layers_views` | `effects_layers_views` | Strict pure manifest check (`caps: []`), `blood check`, `blood lint`, hidden oracle verifying custom `ConfigStore` layer dispatch across both `StaticConfig` and an independent custom layer, exact `ConfigError.Missing`/`Malformed` propagation on strict ASCII ports `1..=65535`, and `@budget(max_heap_allocs: 0)` zero-copy `view str` (`from { line }`) on >256-byte strings. |
| `T10_wasm_bytes_coop` | `wasm_bytes_coop` | Strict pure manifest check (`caps: []`), `blood check`, `blood lint`, real `blood build --target wasm32-wasip1` emitting valid `\x00asm` binary (plus live `node:wasi` execution when `node` is present), hidden native + `--engine vm` tests for LE KV framing, strict UTF-8 / trailing-byte rejection, and Wasm-safe cooperative `Channel` draining under both `Tasks.Deterministic` and isolated `PoolTasks`. |
| `T11_simd_overflow_wasm` | `simd_overflow_wasm` | Strict manifest check (`caps: []`, exact non-wildcard `ffi.symbols`, no `--allow-undefined`), `blood check`, `blood lint`, `blood build --target wasm32-unknown-unknown --emit cdylib` verified via pure-Python LEB128 parser (`0` imports, non-empty code section, exports `wasm_bounds_check_f32`, `wasm_mix_hash_u32`, `memory`), live zero-import Node instantiation when `node` is present, and hidden `--dev` + `--release` Blood tests for SIMD NaN/Inf detection and wrapping `u32` hashing. |
| `T12_verify_sim_model` | `verify_release_model` | Strict pure manifest check (`caps: []`), `blood check`, `blood lint`, agent test suite passing in **both** `--dev` and `--release` with `refused == 0`, hidden 60-seed `MemFs` model-checking oracle against `BTreeMap` in both `--dev` and `--release`, and **3 per-bug mutation controls** (`delete_resurrect`, `compact_loses_key`, `value_with_equals`) that the agent's tests must each catch (`exit_code == 1`, `failed > 0`). |
| `T13_stateful_layer_linear_cleanup` | `stateful_layer_linear` | Strict pure manifest check (`caps: []`), `blood check`, `blood lint`, hidden oracle tests verifying stateful `provide` layer initialization, `defer` cleanup of linear `Sink`, `Channel.close_drain` for un-drained linear `Lease` items (normal and early `fail` exit), full-channel rejection without leaking or double-counting, and `Shared.release_mutex_with` finalization of `Vault.seal`. |
| `T14_workspace_di_caps_verify` | `workspace_di_caps_verify` | Workspace manifest check (`toolchain` hoisted to `workspace.blood`, `core` locked to `caps: []` with `test_caps: [.Scheduler]` and `test_deps: [verify]`, `cli` scoped to `caps: [.Stdio]` with `core` dep `caps: []`), `blood check`, `blood lint`, `verify.property`/`verify.compare`/`verify.breaks` check in `core` tests, `core` agent tests passing and catching `drop_last` mutant (`exit_code == 1`, `failed > 0`), hidden deterministic VM + native `PoolTasks` + custom `RatePolicy` DI oracle tests, and isolated standalone `core` root `.Fs` capability probe (`v0.0.26` `#8271`) rejecting host FS access in `core`. |
| `T15_contracts_refinement_soa` | `contracts_refinement_soa` | Strict pure manifest check (`caps: []`), `blood check`, `blood lint`, hidden oracle verifying refined `Pct` (`0..=100`, `.check(n)`), `ScoreRow.SoA`, `requires`/`ensures` contracts, `@budget(max_heap_allocs: 0, max_buffer_copies: 0)` zero-copy `view str`, `@budget(max_heap_allocs: 0)` `std.slice.copy_bytes`, and POSIX `TrapChild` checks asserting `.RequiresViolation` on `weighted_score` and `.AssertionFailed` on `Pct` constructor (skipped on Windows). |
| `T16_ffi_sizing_abi_keep` | `ffi_sizing_abi_keep` | Strict manifest check (`caps: []`, exact non-wildcard `ffi.symbols`), tamper-proof `native_sink.c` restore, `blood check`, `blood lint`, `blood build --emit cdylib --emit-header`, C header check (`<stdbool.h>` + exported symbols), and compiled `clang -std=c11 -Wall -Wextra -Werror` harness verifying exact C `bool` ABI signature, `NULL`/`Malformed` handling, two-phase `-needed` sizing ABI (with canary bytes), UTF-8 `floor_char_boundary` truncation, and `defer keep(buf)` lifetime across `NativeSink.begin`/`finish` with `blood_last_trap_code() == 0`. |
| `T17_v026_patterns_storable_forwarding` | `v026_patterns_and_layers` | Strict pure manifest check (`caps: []`), `blood check`, `blood lint`, hidden oracle verifying `#7118` `{ MAGIC_TAG: MAGIC_TAG }` constant pattern match, `r#test` field read, forwarding layer `..` delegation, `std.Vec.into_str_lossy`, and `std.NonEmptyVec.from_vec`. |
| `T18_v026_tape_release_hot_box` | `v026_tape_release_hot_box` | Strict pure manifest check (`caps: []`), `blood check`, `blood lint`, auto-routed `blood test`, `-k tape --engine vm`, and `--engine native --release` (`refused == 0`) across agent & hidden oracle suites verifying `std.hot` opaque handle box lifecycle (`try_box_new`/`try_with_box_mut`/`try_box_into_inner`; native-only), `std.BitSet.{from_words,words}`, and `std.Tape` release compatibility. |

## Quick Verification

```sh
python3 evals/grade.py --selftest
```

Every task must satisfy:
- unpatched `fixtures/<task_id>/` -> **FAIL**
- `gold/<task_id>/` -> **PASS**
- `T6` per-bug mutants -> gold's tests pass on gold and fail on each single-bug mutant (`missing_file`, `overwrite`, `empty_value`, `prefix_collision`).
- `T12` per-bug mutants -> gold's tests pass in both `--dev` and `--release` (`refused == 0`) and fail on each single-bug mutant (`delete_resurrect`, `compact_loses_key`, `value_with_equals`).

## Arm Isolation Rules (ABBA)

- Arm **A** (control): clean workspace without `agy-blood`. `run_ab.py prepare` fails closed if `--out` has any ancestor containing `.agents/plugins/agy-blood*` or if a global `~/.gemini/config/plugins/*` `agy-blood` plugin appears enabled (respecting `config.json`'s `plugins.<dirname>.enabled` bool override first, then falling back to `plugin.json`'s `disabled` field).
- Arm **B** (treatment): identical fixture copy with `agy-blood` installed locally at `.agents/plugins/agy-blood-eval-b` with `"name": "agy-blood-eval-b"` and `"disabled": false` (avoiding both global `config.json` dirname overrides and global plugin `name` collisions).
- Order: `A, B, B, A` per task (`ABBA`) to cancel cache/warmth/time drift.
- Each trial runs with a fresh isolated `--db` directory and receives only `tasks.json`'s neutral `prompt`. Oracles are never placed inside agent workspaces.

```sh
python3 evals/run_ab.py prepare --out /tmp/eval_abba --json
python3 evals/run_ab.py score --results /tmp/eval_abba/completed.json --json
```

`run_ab.py score` **refuses truncated `transcript.jsonl` and records containing `truncated_fields`**, requires `transcript_full.jsonl` with at least one `PLANNER_RESPONSE` turn, restricts token accounting strictly to `PLANNER_RESPONSE`, scopes `skill_reads` to `agy-blood` / `agy-blood-ws` / `agy-blood-eval-b` `SKILL.md` files, flags Arm A contamination on any `skill_reads`, `blood_probe_calls`, `hook_denials`, `hook_asks`, or `SessionStart` marker (`"Blood workspace detected (agy-blood)"`), validates `binary_pass` strictly (`bool` or `0`/`1`), and enforces identical task ID sets across Arm A and Arm B in `macro_summary`. It reports:
`turn1_cold_tax`, `uncached_in`, `cache_read`, `output`, `total_tokens`, `turns`, `tool_calls`, `nonzero_cmd_count`, `search_web_calls`, `blood_probe_calls`, `blood_probe_modes`, `skill_reads`, `hook_denials`, `hook_asks`, `session_start_markers`, `binary_pass`, and balanced `1 task = 1 outcome` macro pass rate per arm. `grade_workspace` defaults to a `120`s timeout (override via `--grade-timeout` on `score`).

## Decision Rule

Keep or ship an `agy-blood` change only when, across a full isolated ABBA run:
- balanced macro pass rate (`1 task = 1 outcome`) improves or holds without any regression on `T5`/`T6`, **and**
- median `total_tokens`, `turns`, or `nonzero_cmd_count` improves measurably without inflating `turn1_cold_tax` beyond the saved execution cost.

## Known Scope Limits

- In `T1_api_reuse`, the oracle executes black-box functional checks only (no source-string inspection): it cannot force a specific internal container choice such as `std.SecureMap` over another explicit-seed SipHash map, nor `std.SlotMap` over a custom generational handle arena (or a monotonic non-reusing ID counter). Likewise, it verifies non-zero LE byte 2 round-trip (`0x00010203` bytes) plus byte-3 truncation rejection rather than allocating a 16+ MiB payload in unit tests.
- In `T6_verify_fault_sim`, the oracle verifies deterministic `std.sys.MemFs` behavior and 4 isolated single-bug mutants rather than randomized `std.sim` fault-injection schedules (crash/torn-write simulation).
- In `T7_concurrency_io`, `fanout_sum` is checked behaviorally under both `Tasks.Deterministic` (VM) and `PoolTasks` (native) rather than inspecting source text for specific lock/atomic internals.

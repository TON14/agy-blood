# agy-blood

[Antigravity](https://antigravity.google) plugin for [Blood](https://blood-lang.org/) ([`anomalyco/blood`](https://github.com/anomalyco/blood)). Bridges live to your installed toolchain (`blood guide`, `blood map`, `blood show`, `share/skill/`) instead of vendoring stale snapshots.

## Components (`v0.0.28-0.12.0`, Blood `0.0.28`)

Plugin versions follow `<blood-version>-<plugin-version>` so the targeted Blood toolchain is always first.

| Component | Purpose |
|---|---|
| `rules/AGENTS.md` | Lean (`< 2 KB`) Blood-only rule: live truth, `blood_probe.py` (`--sig SYM...`, `--callers`, `--lsp diagnostics\|folding\|hover\|def\|doc-symbols\|ws-symbols\|capabilities`, `--check-wasm`, `--explain [CODE]`), `test`/`run` vs `build` defaults, `--update` caution, finish gate, `std`/`pkg` reuse, crypto warning. |
| `scripts/blood_probe.py` | Zero-daemon probe/search/LSP/Wasm bridge (with `PLUGIN_DATA`-aware toolchain-fingerprinted cache): `--env` (incl. `blood-dev`, `BLOOD_LLVM_BIN`), `--catalog` (via `blood pkg search --json` on `0.0.26+`, `128` entries on `0.0.28`), `--sig SYM...` (zero-store untruncated `std.sig`/`pkg.sig` lookup), multi-token ranked `--search` (with partial-match fallback & `--scope all\|cli\|guide\|std\|pkg\|refs\|examples`, `--deep-guides`), `--examples [Q]`, enriched `--explain [CODE]` (list mode when omitted; normalized `snake_case`/`CamelCase` lint & error rules incl. `blood_repo`), `--callers SYM [--kind calls\|types\|traits\|impls\|all] [--all]`, `--doctor`, `--gate [--k SUBSTR\|--all-reaching\|--keep-going\|--release\|--engine vm\|native\|--frozen\|--read-only-store\|--offline\|--all-errors\|--skip-tests\|--dead [--entry NAME]]` (inline `--explain` hints), `--health [--include-deps] [--entry NAME]`, `--lsp diagnostics\|folding\|hover\|def\|doc-symbols\|ws-symbols\|capabilities [--overlay PATH]`, `--check-wasm [--zero-imports --require-export SYM --max-bytes N --max-gzip-bytes N]`, `--review-pack [--base REF] [--max-pack-bytes N] [--offline]` (`check`/`lint`/`test` placed before large diffs), `--db`/`--slot`/`--store-branch`, `--json`. |
| `skills/blood` | Core router, store model & `--json` shapes (`check`, `lint`, `test --list` plan-only, `build`, `show --expanded --json`), `Host` omitted services, `{ CONST }` pattern trap (`#7118`), `std.Storable`/`SoA`, `std.Box<T: ?Discard>`, `std.Unsafe` sibling providers, `Bytes.*` vs `Vec<u8>`, `assert false` / `std.test.*`, plus `references/syntax-effects.md` and `references/std-gems.md` (all 92 `pkg.sig` prefixes). |
| `skills/blood-verify-perf` | Live `blood test` flags (`--update`, `--guard=underflow`, plan-only `--list`), `test "name" { ... }` syntax, `std.test.*` + `TrapChild` caveat, `std.Tape` (`0.0.26+` native/`--release`, `0.0.25` VM-only) & clean-return skip, `std.sys.Random.Fixed`, `std.sim.SimHost`, `pkg/verify`, `std.perf.stats`, `BLOOD_LLVM_BIN`, `blood-dev` (`0.4.0`), `bench --compare` exit `1` on `0` hits, tightened `profile`, `@budget`, plus `references/verify.md` and `references/perf.md`. |
| `skills/blood-concurrency-io` | Concurrency (`for_n_bounded`, `Tasks.Deterministic` + `SimClock` VM requirement, `fork` inner-`provide` & `BirOp.Fork` rules), Wasm fallback & `Channel.{recv,close}`, `Shared` `try_unwrap*`/`try_with_mutex`, `std.Box<T: ?Discard>`, stateful-layer linear cleanup, `Net.try_sendfile_os`/`send_from`, `Bytes.consume`/`with_vec`, `Vec<u8>` byte writers, `std.sys.AccessAdvice`, `std.compress.deflate.Bits`, `NonEmptyVec`, `std.simd`, `std.cpu.has_avx512_*`. |
| `skills/blood-ffi-wasm` | `extern service`, `Ffi.archives`, `std.ffi` origin check, non-null `@ptr x: [T]` vs `Option<[T]>`, `@objc_block`, `--export-rt`, `hot_state_abi` v14 (`HOT_LEASE_UNWIND_ABI` `2`), 3 `@export` rules & `dylib` root rules, non-C `extern` rejection, `abi.C` `_blood_abi_*`, `staticlib`, Wasm/C `bool` ABI asymmetry, `wasm32` trap retirement, `--wasm-stack-size`, Windows `/DELAYLOAD`, `BLOOD_WASM_LD`/Apple SDK envs, `--check-wasm`. |
| `skills/blood-ui-packages` | Workspace `toolchain:` hoisting, omitted-`caps` loophole, `grants` invariants (incl. `Grant.source` on `0.0.27+`), `internal/` dep boundary, dep `entry` rule, `windows: Windows { ... }`, `SecureMap.with_key` under `caps: []`, `test_caps: [.Scheduler]`, `blood pkg add`/`search` (128 entries), `Ffi.archives` & `--read-only-store`, `bsqlite` `.Random`, `tls.Tls`/`crypto.Crypto`, `http.DotfilePolicy`, `blood_repo` lint flag, min pin `0.0.28`, `audio` `caps: []`, `terminal`/`tui` `Env`, `share/guide/`, `blood cache prune`, `BLOOD_*` envs, `ui`/`ui.app`, plus `references/ui.md`. |
| `skills/blood-upgrade` | Exact order: `update`, `UPGRADE.md`/`api-diff.txt`/`to-*.blood`, `.Blood` tag lock, `pkg update`, Linux/macOS live-fs `rewrite --list`, `--pass drop-batches`, `--frozen` `lint --fix`, `v0.0.23 → … → v0.0.27 → v0.0.28` migrations (`Grant.source`, `tls.Tls`/`crypto.Crypto`, `openssl`→`awslc`), verify. |
| `agents/blood-reviewer.md` | Read-only reviewer (`read_file` only, `--review-pack [--base REF]`, non-git/`--skip-tests` safe): all 40 `std.sig` + 85 `pkg.sig` linear types + manual-release handles, `{ CONST }` trap (`#7118`), `std.Storable`/`SoA`/`std.Clone`, `@interior_mut`, `internal/` & `entry` boundaries, `Channel.close` borrow, `tls.Unaudited` scoping, `Grant.source`, `bsqlite` `.Random`, `http.DotfilePolicy`, `wasm32` retirement, `hot_state_abi` v14, `@export`/`bool` ABI, `Bytes.consume`, `@overflow(wrap)` traps, `TrapChild`, `Tasks.Deterministic`, `set_bytes_per_iter`, anti-nitpick rubric. |
| `hooks/blood_session.py` | `SessionStart` hook (silent `{}` outside Blood): version (`+ blood-dev`), compiler-repo detection, monorepo child & sibling-member scan, pin check, Clang 16+, `BLOOD_WASM_LD`, `blood-lint.json`, live probe paths (incl. `--sig`, `--callers`, `--lsp ...\|capabilities`). |
| `hooks/blood_guard.py` | `PreToolUse` guard (`run_command\|search_web\|write_file\|edit_file`, with `cd`-aware shell parser): blocks disabled `flip-visibility`, prompts `ask` on `rewrite --apply --allow-dirty`, `cache prune` without `--dry-run`, `lint --fix` / `test --update` on a dirty git tree, `pkg add` of unaudited crypto/TLS (incl. `blood-*.git`, dry-run allowed), diff-based manifest & `blood-lint.json` guards (new violations only, `caps:` broaden/remove, non-UI `allow_ffi`, wildcard `ffi.symbols`/`allow_callbacks`, `ui` workspace `Grant`, member `caps:`/`toolchain:`, soundness suppressions incl. dict fallback), and precision-filtered Blood `search_web`. |
| `hooks/blood_finish_check.py` | Opt-in `Stop` hook (`"enabled": false` in `hooks.json`): checks `fullyIdle`, runs `blood --json check` on dirty `.blood` files (`BLOOD_FINISH_LINT=1` adds `blood lint`) with timeout notice and live inline `--explain` fix hints. |
| `evals/` | 18-task non-circular evaluation suite (`T1`–`T18`) + `evals/grade.py --selftest` + `evals/run_ab.py` (`config.json` precedence, `agy-blood-eval-b` isolation, `SessionStart` contamination check). |

No MCP server: the `blood` CLI speaks `--json`/`--format=compact` directly and `blood_probe.py --lsp` bridges `blood lsp` on demand with zero Turn-1 token tax and zero background processes outside Blood workspaces.

## Measured ABBA Benchmarks (`v0.6.0`–`v0.7.0`)

Measured with isolated ABBA runs (`A, B, B, A` per task, `gemini-helium-xhigh`, fresh `--db` per trial, zero oracle/gold file access, `0` `search_web` calls). `v0.0.28-0.12.0` full paired ABBA sweeps have not yet been run (headless `agy -p` requires `agy login`):

| Sweep | Comparison | Scope | Baseline | Treatment | Delta |
|---|---|---|---:|---:|---:|
| `v0.6.0` (32 runs) | Clean no-plugin Arm A (`0` skills/`0` probe) vs `v0.6.0` | `T1`–`T8` median total tokens | `678k` | `335k` | **`-50.6%`** |
| `v0.6.0` (32 runs) | Clean no-plugin Arm A vs `v0.6.0` | `T1`–`T8` median wall time | `83.5s` | `62.0s` | **`-25.7%`** |
| `v0.6.0` + v2 skill tuning (36 runs) | Clean no-plugin Arm A vs `v0.6.0` (v2 skills) | `T1`–`T8` mean total tokens | `627k` | `447k` | **`-28.7%`** (won `7/8`) |
| `v0.6.0` (32 runs) | Clean no-plugin Arm A vs `v0.6.0` | Turn-1 cold token tax / Pass rate | `14.9k` / `100%` | `16.2k` (`+1,293`) / `100%` | zero regressions |
| `v0.7.0` paired (12 runs) | Global `v0.6.0` (skills only, `probe=0`) vs full `v0.7.0` | `T8` / `T9` / `T10` mean total tokens | `225k` / `405k` / `690k` | `214k` / `359k` / `604k` | **`-4.9%` / `-11.5%` / `-12.4%`** |
| `v0.7.0` paired (12 runs) | Global `v0.6.0` (skills only) vs full `v0.7.0` | `T8` / `T9` / `T10` mean cmd errors | `0.5` / `2.0` / `2.5` | `0.0` / `0.5` / `1.0` | **`-100%` / `-75%` / `-60%`** |

### `v0.9.0`–`v0.9.2` Live Arm B Smoke Eval (`T13`–`T16`, `gemini-helium-xhigh`, unpaired)

Isolated `/tmp` fixture copies, zero oracle/gold access, graded by `evals/grade.py`, scored by `evals/run_ab.py score --transcript` (Arm B only — no clean Arm A pair; `n=1` per row):

| Task | Version | Pass | Total Tokens | Turns | Err Cmds | `search_web` | Skills | Probe Calls | Hook Asks/Denies |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `T13_stateful_layer_linear_cleanup` | `v0.9.0` | `1/1` | `634k` | `18` | `1` | `0` | `2` | `2` | `0/0` |
| `T14_workspace_di_caps_verify` | `v0.9.0` | `1/1` | `1,172k` | `23` | `6` | `0` | `4` | `6` | `0/0` |
| `T14_workspace_di_caps_verify` | **`v0.9.2`** | **`1/1`** | **`551k` (`-53.0%`)** | **`14` (`-9`)** | **`0` (`-100%`)** | `0` | `4` | **`3` (`--sig` + `--examples`)** | `0/0` |
| `T15_contracts_refinement_soa` | `v0.9.0` | `1/1` | `663k` | `18` | `0` | `0` | `2` | `7` | `0/0` |
| `T16_ffi_sizing_abi_keep` | `v0.9.0` | `1/1` | `623k` | `16` | `2` | `0` | `2` | `3` | `0/0` |

`evals/run_ab.py score` fails closed (exit `2`, overridable via `--allow-contaminated-a`) if any Arm A transcript shows `agy-blood` skill reads, `blood_probe.py` invocations, or `PreToolUse` hook asks/denials (note: passive rule or `SessionStart` injection alone is not detected without one of those signals).

## Install & Test

Requires Blood toolchain, Clang 16+ (`BLOOD_CC`), Python 3 (stdlib). On Windows, ensure a real `python3` is on `PATH` (disable the Microsoft Store alias if needed); otherwise `hooks.json` commands fail open silently. Ships disabled (`"disabled": true`).

```sh
agy plugin validate --strict . && agy plugin install . && agy plugin enable agy-blood
python3 -m unittest discover -s tests -v
python3 tests/audit_coverage.py
python3 evals/grade.py --selftest
```

CI runs `python -m unittest discover -s tests -v` across Linux, macOS, and Windows (without `blood`). `tests/audit_coverage.py` and live `evals/` run locally when `blood` is installed.

## Notes & License

Pre-alpha: no back-compat before `1.0`. Unaudited crypto/TLS — not for production: `std.crypto`, `std.hash` BLAKE3, `pkg/crypto`, `pkg/crypto/awslc`, `pkg/crypto/openssl`, `pkg/bls`, `pkg/jwt`, `pkg/kzg`, `pkg/merkle`, `pkg/secp256k1`, `pkg/tls`, `pkg/tls/io`, `pkg/tls/awslc`, `pkg/tls/openssl`, `pkg/http/tls`, `pkg/quic`, `pkg/http/h3`.

MIT ([LICENSE](LICENSE)). Logo from [`anomalyco/blood`](https://github.com/anomalyco/blood) (MIT; [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)).

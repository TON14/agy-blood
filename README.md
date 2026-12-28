# agy-blood

[Antigravity](https://antigravity.google) plugin for [Blood](https://blood-lang.org/) ([`anomalyco/blood`](https://github.com/anomalyco/blood)). Bridges live to your installed toolchain (`blood guide`, `blood map`, `blood show`, `share/skill/`) instead of vendoring stale snapshots.

## Components (`v0.8.0`)

| Component | Purpose |
|---|---|
| `rules/AGENTS.md` | Lean (`< 2 KB`) Blood-only rule: live truth, `blood_probe.py` (`--lsp diagnostics\|folding\|hover\|def`, `--check-wasm`, `--explain [CODE]`), `test`/`run` vs `build` defaults, finish gate, `std`/`pkg` reuse, crypto warning. |
| `scripts/blood_probe.py` | Zero-daemon probe/search/LSP/Wasm bridge (with `PLUGIN_DATA`-aware toolchain-fingerprinted cache): `--env` (incl. `blood-dev`), `--catalog`, multi-token ranked `--search` (`--scope all\|cli\|guide\|std\|pkg\|refs\|examples`, `--deep-guides`), `--examples [Q]`, enriched `--explain [CODE]` (list mode when omitted; normalized `snake_case`/`CamelCase` lint & error rules), `--doctor`, `--gate` (inline `--explain` hints), `--health` (`map` + `lint --dead` with `bench_*` classification), `--lsp diagnostics\|folding\|hover\|def\|doc-symbols\|ws-symbols`, `--check-wasm`, `--review-pack [--base REF]`, `--json`. |
| `skills/blood` | Core router, complete `--json` shapes (incl. `test`, `build`), `show --expanded`, `map` filters, typed holes, forwarding layers, `std.os.target()`, core traps, and `std`/`bind`/`cli`/`pkg/*` gems. |
| `skills/blood-verify-perf` | Live `blood test` flags, `std.Tape` release refusal, `std.sim.SimHost` vs `MemFs()`, `pkg/verify` (`try_refine`, `liveness_of`, `check_compare`), fuzz non-vacuity, `std.perf` vs `std.perf.stats`, `blood-dev` CI/bench tools, `@budget`, plus `references/perf.md`. |
| `skills/blood-concurrency-io` | Concurrency (`all_n`, `race_n_ok`, `for_n_unordered`), Wasm fallback & `Channel.recv`, stateful-layer linear cleanup, `wait_any`/`Poll.wait_timers`/`Net.{send_vectored2,sendfile}`, `Fs.mmap_*` vs free `std.sys.mmap_shm_rw_fd`, portable SIMD traps & provenance headers. |
| `skills/blood-ffi-wasm` | `extern service`, `@export`/`@c_fn`, zero-import Wasm `cdylib` (`--check-wasm`), two-phase sizing ABI + `floor_char_boundary`, Apple target triples, Windows/macOS/Linux `ld_flags`, `--opt z`/`3`, `Ffi` allowlists. |
| `skills/blood-ui-packages` | Workspace `toolchain:` hoisting, omitted-`caps` loophole, `SecureMap.with_key` under `caps: []`, `test_caps: [.Scheduler]`, `blood pkg`, `lint` exits, `blood-lint.json`, IDE/store flags, `ui`/`ui.app` `allow_ffi: true`, plus `references/ui.md`. |
| `skills/blood-upgrade` | Exact order: `update`, `UPGRADE.md`/`api-diff.txt`/`to-*.blood`, `blood-dev ci api-diff --strict` & `release-diff --check`, `pkg update`, live `rewrite --list`, all 4 `lint --fix` rules, verify. |
| `agents/blood-reviewer.md` | Read-only reviewer (`read_file` only, `--review-pack [--base REF]`): clones, expanded linear/manual-release handles & stateful-layer `provide` cleanup, SIMD NaN-swallowing & provenance, `blood-lint.json` suppressions, `toolchain:` hoisting, `ui`/`ui.app`, FFI/Wasm, tests, benches. |
| `hooks/blood_session.py` | `SessionStart` hook (silent `{}` outside Blood): version (+ `blood-dev`), compiler-repo detection, pin check, Clang 16+, `BLOOD_DAEMON`, `blood-lint.json`, live doc & probe paths. |
| `hooks/blood_guard.py` | `PreToolUse` guard (`run_command\|search_web\|write_file\|edit_file`, with `cd`-aware shell parser): blocks disabled `flip-visibility`, prompts `ask` on `rewrite --apply --allow-dirty`, `cache prune` without `--dry-run`, `lint --fix` on a dirty git tree, `pkg add` of unaudited crypto/TLS, post-edit manifest & `blood-lint.json` guards (unaudited crypto/TLS deps, wildcard `ffi.symbols`, workspace-member `package.blood` omitting `caps:` or setting `toolchain:`, soundness suppressions), and Blood `search_web` in Blood workspaces. |
| `hooks/blood_finish_check.py` | Opt-in `Stop` hook (`"enabled": false` in `hooks.json`): runs `blood --json check` on dirty `.blood` files (`BLOOD_FINISH_LINT=1` adds `blood lint`) with live inline `--explain` fix hints. |
| `evals/` | 12-task non-circular evaluation suite (`T1`–`T12`) + `evals/grade.py --selftest` + `evals/run_ab.py`. |

No MCP server: the `blood` CLI speaks `--json`/`--format=compact` directly and `blood_probe.py --lsp` bridges `blood lsp` on demand with zero Turn-1 token tax and zero background processes outside Blood workspaces.

## Measured ABBA Benchmarks (`v0.6.0`–`v0.7.0`)

Measured with isolated ABBA runs (`A, B, B, A` per task, `gemini-helium-xhigh`, fresh `--db` per trial, zero oracle/gold file access, `0` `search_web` calls). `v0.8.0` ABBA sweeps have not yet been run:

| Sweep | Comparison | Scope | Baseline | Treatment | Delta |
|---|---|---|---:|---:|---:|
| `v0.6.0` (32 runs) | Clean no-plugin Arm A (`0` skills/`0` probe) vs `v0.6.0` | `T1`–`T8` median total tokens | `678k` | `335k` | **`-50.6%`** |
| `v0.6.0` (32 runs) | Clean no-plugin Arm A vs `v0.6.0` | `T1`–`T8` median wall time | `83.5s` | `62.0s` | **`-25.7%`** |
| `v0.6.0` + v2 skill tuning (36 runs) | Clean no-plugin Arm A vs `v0.6.0` (v2 skills) | `T1`–`T8` mean total tokens | `627k` | `447k` | **`-28.7%`** (won `7/8`) |
| `v0.6.0` (32 runs) | Clean no-plugin Arm A vs `v0.6.0` | Turn-1 cold token tax / Pass rate | `14.9k` / `100%` | `16.2k` (`+1,293`) / `100%` | zero regressions |
| `v0.7.0` paired (12 runs) | Global `v0.6.0` (skills only, `probe=0`) vs full `v0.7.0` | `T8` / `T9` / `T10` mean total tokens | `225k` / `405k` / `690k` | `214k` / `359k` / `604k` | **`-4.9%` / `-11.5%` / `-12.4%`** |
| `v0.7.0` paired (12 runs) | Global `v0.6.0` (skills only) vs full `v0.7.0` | `T8` / `T9` / `T10` mean cmd errors | `0.5` / `2.0` / `2.5` | `0.0` / `0.5` / `1.0` | **`-100%` / `-75%` / `-60%`** |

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

Pre-alpha: no back-compat before `1.0`. Unaudited crypto/TLS — not for production: `std.crypto`, `std.hash` BLAKE3, `pkg/bls`, `pkg/jwt`, `pkg/kzg`, `pkg/merkle`, `pkg/secp256k1`, `pkg/tls`, `pkg/tls/io`, `pkg/http/tls`.

MIT ([LICENSE](LICENSE)). Logo from [`anomalyco/blood`](https://github.com/anomalyco/blood) (MIT; [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)).

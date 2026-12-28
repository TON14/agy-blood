# agy-blood

[Antigravity](https://antigravity.google) plugin for [Blood](https://blood-lang.org/) ([`anomalyco/blood`](https://github.com/anomalyco/blood)). Bridges live to your installed toolchain (`blood guide`, `blood map`, `blood show`, `share/skill/`) instead of vendoring stale snapshots.

## Components (`v0.7.0`)

| Component | Purpose |
|---|---|
| `rules/AGENTS.md` | Lean (`< 2 KB`) Blood-only rule: live truth, `blood_probe.py`, `test` vs `check` order, finish gate, `std`/`pkg` reuse, crypto warning. |
| `scripts/blood_probe.py` | Zero-daemon probe/search/LSP bridge (with `PLUGIN_DATA`-aware toolchain-fingerprinted cache): `--env` (incl. `blood-dev`), `--catalog`, multi-token ranked `--search` (`--scope all\|cli\|guide\|std\|pkg\|refs\|examples`), `--examples [Q]`, `--explain CODE` (normalized `snake_case`/`CamelCase` lint & error rules), `--doctor`, `--gate` (with live inline `--explain` hints), `--health`, `--lsp hover\|def\|doc-symbols\|ws-symbols`, `--review-pack [--base REF]`, `--json`. |
| `skills/blood` | Core router, `--json` shapes/exits, core traps (flat namespaces, `std.sys` asymmetry, default-layer rules), and `std`/`bind`/`cli` gems. |
| `skills/blood-verify-perf` | Test narrowing, `--trace`, fuzz, `std.sim`, `pkg/verify`, bench/profile essentials, `blood-dev strobe`/`ab`, `@budget`, plus `references/perf.md`. |
| `skills/blood-concurrency-io` | Concurrency, Wasm `Channel.recv` & `ECANCELED`, sync (`SingleFlight`, `IoSlot`, `WaitFlag`), `Poll`/`Uring`/`Net.send_from`, `bytes`/`compress`/`simd`/`SoA`. |
| `skills/blood-ffi-wasm` | `extern service`, `@export`/`@c_fn`, `abi.*`, `bind.Pack`, `cdylib`/`staticlib`/hot-reload `dylib`, `wasm32-*`, `Ffi` allowlists. |
| `skills/blood-ui-packages` | Manifests, omitted-`caps` loophole, `blood pkg`, `lint` exits, `blood-lint.json`, `--health`/`--lsp` IDE hygiene, plus `references/ui.md`. |
| `skills/blood-upgrade` | Exact order: `update`, `UPGRADE.md`/`api-diff.txt`, `pkg update`, live `rewrite --list`, `lint --fix`, verify. |
| `agents/blood-reviewer.md` | Read-only reviewer (`read_file` only, `--review-pack [--base REF]`): clones, linear/manual-release handles, `view str`, `str.clear()`, `Net.send`, omitted `caps`, cache keys, FFI/Wasm, UI/TUI, tests, benches. |
| `hooks/blood_session.py` | `SessionStart` hook (silent `{}` outside Blood): version (+ `blood-dev`), compiler-repo detection, pin check, Clang 16+, `BLOOD_DAEMON`, `blood-lint.json`, live doc & probe paths (incl. `--examples [Q]`). |
| `hooks/blood_guard.py` | `PreToolUse` guard (`run_command\|search_web\|write_file\|edit_file`, with `cd`-aware shell parser): blocks disabled `flip-visibility`, prompts `ask` on `rewrite --apply --allow-dirty`, `cache prune` without `--dry-run`, `lint --fix` on a dirty git tree, `pkg add` of unaudited crypto/TLS (incl. query/fragment URLs), direct manifest edits adding unaudited crypto/TLS deps, wildcard `ffi.symbols`, or workspace-member `package.blood` omitting `caps:`, and Blood `search_web` in Blood workspaces. |
| `hooks/blood_finish_check.py` | Opt-in `Stop` hook (`"enabled": false` in `hooks.json`): runs `blood --json check` on dirty `.blood` files (`BLOOD_FINISH_LINT=1` adds `blood lint`) with live inline `--explain` fix hints. |
| `evals/` | 10-task non-circular evaluation suite (`T1`–`T10`, covering std reuse, ownership, perf/budget, rewrite/lint, caps security, fault/mutant tests, concurrency/I/O, C-ABI FFI, custom services/layers/zero-alloc views, and `wasm32-wasip1` + `std.bytes` + cooperative channels) + `evals/grade.py --selftest` + `evals/run_ab.py`. |

No MCP server: the `blood` CLI speaks `--json`/`--format=compact` directly and `blood_probe.py --lsp` bridges `blood lsp` on demand with zero Turn-1 token tax and zero background processes outside Blood workspaces.

## Measured ABBA Benchmarks (`v0.6.0`–`v0.7.0`)

Measured with isolated ABBA runs (`A, B, B, A` per task, `gemini-helium-xhigh`, fresh `--db` per trial, zero oracle/gold file access, `0` `search_web` calls):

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

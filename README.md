# agy-blood

[Antigravity](https://antigravity.google) plugin for [Blood](https://blood-lang.org/) ([`anomalyco/blood`](https://github.com/anomalyco/blood)). Bridges live to your installed toolchain (`blood guide`, `blood map`, `blood show`, `share/skill/`) instead of vendoring stale snapshots.

## Components (`v0.5.0`)

| Component | Purpose |
|---|---|
| `rules/AGENTS.md` | Lean (`< 2 KB`) Blood-only rule: live truth, `blood_probe.py`, `test` vs `check` order, finish gate, `std`/`pkg` reuse, crypto warning. |
| `scripts/blood_probe.py` | Zero-daemon probe/search: `--env`, `--catalog`, `--search TERM` (`--scope`, `--deep-guides`), `--doctor`, `--gate`, `--review-pack`, `--json`. |
| `skills/blood` | Core router, `--json` shapes/exits, core traps, and `std`/`bind`/`cli` gems. |
| `skills/blood-verify-perf` | Test narrowing, `--trace`, fuzz, `std.sim`, `pkg/verify`, bench/profile essentials, `@budget`, plus `references/perf.md` for asm/PGO/stats/counters. |
| `skills/blood-concurrency-io` | Concurrency, Wasm `Channel.recv` & `ECANCELED`, sync (`SingleFlight`, `IoSlot`, `WaitFlag`), `Poll`/`Uring`/`Net.send_from`, `bytes`/`compress`/`simd`/`SoA`. |
| `skills/blood-ffi-wasm` | `extern service`, `@export`/`@c_fn`, `abi.*`, `bind.Pack`, `cdylib`/`staticlib`/hot-reload `dylib`, `wasm32-*`, `Ffi` allowlists. |
| `skills/blood-ui-packages` | Manifests, omitted-`caps` loophole, `blood pkg`, `lint` exits, `blood-lint.json`, ecosystem pointers, plus `references/ui.md` for `pkg/ui`/`pkg/tui` footguns. |
| `skills/blood-upgrade` | Exact order: `update`, `UPGRADE.md`/`api-diff.txt`, `pkg update`, live `rewrite --list`, `lint --fix`, verify. |
| `agents/blood-reviewer.md` | Read-only reviewer (`read_file` only, `--review-pack`): clones, linear/manual-release handles, `view str`, `str.clear()`, `Net.send`, omitted `caps`, cache keys, FFI/Wasm, UI/TUI, tests, benches. |
| `hooks/blood_session.py` | `SessionStart` hook (silent `{}` outside Blood): version, pin check, Clang 16+, `BLOOD_DAEMON`, `blood-lint.json`, live doc paths. |
| `hooks/blood_guard.py` | `PreToolUse` guard: blocks `flip-visibility` when absent from live `blood rewrite --list`, prompts `ask` on `blood rewrite --apply --allow-dirty`, prompts `ask` on `blood pkg add` of unaudited crypto, and prompts `ask` on Blood-related `search_web` in Blood workspaces. |
| `hooks/blood_finish_check.py` | Opt-in `Stop` hook (`"enabled": false` in `hooks.json`): runs `blood --json check` on dirty `.blood` files (`BLOOD_FINISH_LINT=1` adds `blood lint`). |
| `evals/` | Evaluation suite and grader (`evals/grade.py --selftest`). |

No MCP server: the `blood` CLI speaks `--json`/`--format=compact` directly.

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

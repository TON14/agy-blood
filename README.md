# agy-blood

[Antigravity](https://antigravity.google) plugin for [Blood](https://blood-lang.org/) ([`anomalyco/blood`](https://github.com/anomalyco/blood)). Bridges live to your installed toolchain (`blood guide`, `blood map`, `blood show`, `share/skill/`) instead of vendoring stale snapshots.

## Components (`v0.6.0`)

| Component | Purpose |
|---|---|
| `rules/AGENTS.md` | Lean (`< 2 KB`) Blood-only rule: live truth, `blood_probe.py`, `test` vs `check` order, finish gate, `std`/`pkg` reuse, crypto warning. |
| `scripts/blood_probe.py` | Zero-daemon probe/search/LSP bridge (with toolchain-fingerprinted cache): `--env` (incl. `blood-dev`), `--catalog`, multi-token ranked `--search`, `--explain CODE`, `--doctor`, `--gate` (with live inline `--explain` hints), `--health`, `--lsp hover\|def\|doc-symbols\|ws-symbols`, `--review-pack [--base REF]`, `--json`. |
| `skills/blood` | Core router, `--json` shapes/exits, core traps (flat namespaces, `std.sys` asymmetry, default-layer rules), and `std`/`bind`/`cli` gems. |
| `skills/blood-verify-perf` | Test narrowing, `--trace`, fuzz, `std.sim`, `pkg/verify`, bench/profile essentials, `blood-dev strobe`/`ab`, `@budget`, plus `references/perf.md`. |
| `skills/blood-concurrency-io` | Concurrency, Wasm `Channel.recv` & `ECANCELED`, sync (`SingleFlight`, `IoSlot`, `WaitFlag`), `Poll`/`Uring`/`Net.send_from`, `bytes`/`compress`/`simd`/`SoA`. |
| `skills/blood-ffi-wasm` | `extern service`, `@export`/`@c_fn`, `abi.*`, `bind.Pack`, `cdylib`/`staticlib`/hot-reload `dylib`, `wasm32-*`, `Ffi` allowlists. |
| `skills/blood-ui-packages` | Manifests, omitted-`caps` loophole, `blood pkg`, `lint` exits, `blood-lint.json`, `--health`/`--lsp` IDE hygiene, plus `references/ui.md`. |
| `skills/blood-upgrade` | Exact order: `update`, `UPGRADE.md`/`api-diff.txt`, `pkg update`, live `rewrite --list`, `lint --fix`, verify. |
| `agents/blood-reviewer.md` | Read-only reviewer (`read_file` only, `--review-pack [--base REF]`): clones, linear/manual-release handles, `view str`, `str.clear()`, `Net.send`, omitted `caps`, cache keys, FFI/Wasm, UI/TUI, tests, benches. |
| `hooks/blood_session.py` | `SessionStart` hook (silent `{}` outside Blood): version (+ `blood-dev`), compiler-repo detection, pin check, Clang 16+, `BLOOD_DAEMON`, `blood-lint.json`, live doc & probe paths. |
| `hooks/blood_guard.py` | `PreToolUse` guard (with `cd`-aware shell parser): blocks disabled `flip-visibility`, prompts `ask` on `rewrite --apply --allow-dirty`, `cache prune` without `--dry-run`, `lint --fix` on a dirty git tree, `pkg add` of unaudited crypto/TLS (incl. query/fragment URLs), and Blood `search_web` in Blood workspaces. |
| `hooks/blood_finish_check.py` | Opt-in `Stop` hook (`"enabled": false` in `hooks.json`): runs `blood --json check` on dirty `.blood` files (`BLOOD_FINISH_LINT=1` adds `blood lint`) with live inline `--explain` fix hints. |
| `evals/` | 8-task non-circular evaluation suite (`T1`–`T8`, covering std reuse, ownership, perf/budget, rewrite/lint, caps security, fault/mutant tests, concurrency/I/O, and C-ABI FFI) + `evals/grade.py --selftest` + `evals/run_ab.py`. |

No MCP server: the `blood` CLI speaks `--json`/`--format=compact` directly and `blood_probe.py --lsp` bridges `blood lsp` on demand with zero Turn-1 token tax and zero background processes outside Blood workspaces.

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

# agy-blood

An [Antigravity](https://antigravity.google) plugin for the [Blood](https://blood-lang.org/) programming language ([`anomalyco/blood`](https://github.com/anomalyco/blood)).

Instead of vendoring thousands of lines of `std.sig` / `pkg.sig` snapshots that go stale on every pre-alpha `0.0.x` bump, `agy-blood` stays lean and bridges live to your installed Blood toolchain (`blood guide`, `blood map`, `blood show`, and `share/skill/`).

## What's Included

| Component | Purpose |
|---|---|
| `rules/AGENTS.md` | Tiny (< 1.5 KB) always-on rule scoped strictly to Blood workspaces: live toolchain truth, `blood test` inner loop vs `blood check && blood lint` finish gate, first-party package reuse, and pre-alpha crypto warning. |
| `skills/blood` | Core Blood workflow, quick laws table, zero-RC ownership reminders, and live pointers to `blood guide` and `share/skill/`. |
| `skills/blood-verify-perf` | Seeded/tape tests, `--fuzz` / `--replay` / `--trace`, `pkg/verify`, full `blood bench`/`profile` flags (`--hw`, `--diff-asm`, `--mca`, `--prove`, `--against`, `--samply`), built-in `std.perf` / `std.perf.stats` / `PairedRun` (ABBA + bootstrap CI), benchmark hygiene checklist, `@budget`, `@overflow`. |
| `skills/blood-ffi-wasm` | `extern service`, `@export`, `@c_fn`, `abi.C`, `cdylib` / `staticlib` / hot-reload `dylib`, `wasm32-wasip1` / `wasm32-unknown-unknown`, and `Ffi` capability allowlists. |
| `skills/blood-upgrade` | `blood update`, `blood toolchain use`, live `share/migrations/{UPGRADE.md,api-diff.txt}`, `blood pkg update`, `blood rewrite`, and `blood lint --fix`. |
| `agents/blood-reviewer.md` | Read-only adversarial reviewer checking hidden clones, `live_view` traps, linear leaks, `defer` vs traps, wrapping integer conversions, UTF-8 slicing, HashDoS (`Map` vs `SecureMap`), `SilentCatch`, capability/`Ffi` creep, unaudited crypto/TLS, test integrity, and benchmark hygiene. |
| `hooks/blood_session.py` | Enabled `SessionStart` hook: **silent `{}` outside Blood workspaces**; inside reports active `blood` version, manifest `toolchain:` pin match/mismatch, Clang 16+ check, `BLOOD_DAEMON=1`, `blood-lint.json` presence, and exact paths to live `share/skill/SKILL.md` and `share/migrations/UPGRADE.md`. |
| `hooks/blood_finish_check.py` | Opt-in `Stop` hook (`"enabled": false` in `hooks.json`): runs `blood --json check` on turn completion only when `.blood` files are dirty in git and `continuationActive` is false. |

No MCP wrapper server is bundled by design: the `blood` CLI already speaks compact `--json` directly from the local store with zero extra tool-schema overhead.

## Prerequisites

- [Blood toolchain](https://github.com/anomalyco/blood/releases) (`blood --version`)
- Clang 16+ for native builds (`BLOOD_CC` overrides)
- Python 3 (stdlib only) for lifecycle hooks; on Windows, ensure `python3` resolves on `PATH` or adjust the command in `hooks.json` to `python`.

## Install

Clone, validate, and install with the Antigravity CLI:

```sh
git clone https://github.com/TON14/agy-blood.git
cd agy-blood
agy plugin validate --strict .
agy plugin install .
```

The plugin ships **disabled by default** (`"disabled": true` in `plugin.json`) so it never adds global prompt overhead to non-Blood sessions. Enable it either globally:

```sh
agy plugin enable agy-blood
```

or from the plugin's Customizations page in Antigravity.

To enable the optional `Stop` finish-check hook, flip `"enabled": true` on `"blood-finish-check"` in the installed plugin's `hooks.json`.

## Development & Tests

```sh
python3 -m unittest discover -s tests -v
agy plugin validate --strict .
```

## Notes

- **Pre-alpha:** Blood has no backward-compatibility guarantee before `1.0`.
- **Unaudited cryptography:** Blood's crypto and TLS packages (`std.crypto`, `std.hash` BLAKE3, `pkg/bls`, `pkg/jwt`, `pkg/kzg`, `pkg/merkle`, `pkg/secp256k1`, `pkg/tls`, `pkg/tls/io`, `pkg/http/tls`) are explicitly unaudited and not for production use.

## Credits & License

MIT — see [LICENSE](LICENSE). Logo (`assets/logo.svg`) is the official Blood icon from [`anomalyco/blood`](https://github.com/anomalyco/blood) (`site/public/favicon.svg`, MIT); see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

---
name: blood-ui-packages
description: Blood manifests (package.blood, workspace.blood), caps/grants, blood pkg, blood-lint.json, IDE/hygiene verbs, and pkg/ui + pkg/tui apps. Use when editing manifests, dependencies, lint config, or UI/TUI code.
---

# Blood Packages, Hygiene & Ecosystem

On demand: `blood guide packages`, `blood guide ui`, `blood guide style`, `blood guide naming`, or `blood_probe.py --search <term> --scope pkg` / `--catalog`.

For `pkg/ui`, `pkg/tui`, and `pkg/terminal` layout, styling, callback, and testing footguns, read [references/ui.md](references/ui.md).

## Manifest, Workspace & `blood pkg`

- `Package { name: "app" }`; `Workspace { members: ["app", "pkg/*"] }` (`grants`, `toolchain`); `Batch { name: "tests", marks: [.Test, .Leaf], ... }`.
- **Workspace `toolchain:` hoisting rule:** `toolchain:` is root-only (rejected in workspace member `package.blood`, ok in `.Git` deps). When staging temp bench/oracle/wasm workspaces, hoist `toolchain:` to `workspace.blood` and copy `package.lock`.
- **Omitted `caps` loophole:** a workspace package omitting `caps` may use **all** host caps even when caller `caps`/`Dep.caps` are `[]` — set `caps` explicitly everywhere you restrict. Pure `caps: []` libs testing `PoolTasks` need `test_caps: [.Scheduler]`.
- **`entry` & `SecureMap` under `caps: []`:** once `entry` is set, other `main`s can't `provide { std.Unsafe }`. `SecureMap.new()` needs ambient RNG, **but `SecureMap.with_key(std.crypto.SipKey.from_bytes(...))` works under `caps: []`** (deterministic seed is NOT HashDoS-secret against offline precomputation; use `std.BTreeMap`/`BTreeSet` or inline `<=8`-key `Vec`/`u64` bitmask otherwise).
- **Order:** `blood pkg add` (`--test`, `--allow-ffi`, `--allow-callback`, `--caps`, `--hash`; **`--branch` is `add`-only**) → **copy printed `Grant` lines** → `blood pkg lock`. No central registry (`.Blood` tags `v<X.Y.Z>`).
- **Project/store/global flags:** `blood new --lib` / `--workspace` / `--name PKG`; `blood load --stage-only DIR` (root dir, not member); `blood daemon serve --stdio`; `blood cache prune --dry-run` (without `--dry-run`, clears `objs/`/`pkgs/` → cold rebuilds). Globals: `--slot`, `--frozen`, `--all-errors` (`--store-branch` is NOT valid on `blood test`).
- Env: `BLOOD_TOOLCHAIN`, `BLOOD_TOOLCHAIN_AUTO`, `BLOOD_OFFLINE`, `BLOOD_PKG_CACHE`, **`BLOOD_STD_STORE=0`**, `BLOOD_DAEMON=1` (`check`/`build` only), `BLOOD_CC`, `BLOOD_CPU`, `BLOOD_JOBS`, `BLOOD_THREADS`, `BLOOD_OBJ_CACHE`.

## Hygiene & IDE

- **`blood lint` exits:** `0` clean/advice, `1` warnings/`--dead`/failures/head refusals, `2` invalid config/CLI/IO/`no_project`/`no_store`. Pass `--dead --entry NAME` for entry roots.
- `blood-lint.json`: `allow`, `affine`, `lexicon` (`multi_letter_generic` stays non-test `std/` with `std.` prefix), `cache_keys` (compiler-repo-only, `compiler/` & `pkg/core/`).
- Health & IDE: `blood_probe.py --health`, `blood map --outline` / `--file PATH --kind fn|type|trait|impl|test --names --limit N`, `blood show --callers` / `--expanded` / `--kind calls|types|traits|impls|all`, `blood lsp` (`blood_probe.py --lsp diagnostics|folding|hover|def|doc-symbols|ws-symbols`).

## Ecosystem Reuse

Check `blood_probe.py --catalog` or `blood guide packages` before reimplementing parsers, compression (`std.compress`), DBs, networking, search, collections, media, or testing utilities. Unaudited crypto/TLS list: `rules/AGENTS.md`.

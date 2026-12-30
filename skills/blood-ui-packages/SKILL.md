---
name: blood-ui-packages
description: Blood manifests (package.blood, workspace.blood), caps/grants, windows PE metadata, blood pkg, blood-lint.json, IDE/store/env flags, and pkg/ui + pkg/tui apps. Use when editing manifests, dependencies, lint config, or UI/TUI code.
---

# Blood Packages, Hygiene & Ecosystem

On demand: `blood guide packages`, `blood guide ui`, `blood guide style`, `blood guide naming`, or `blood_probe.py --search <term> --scope pkg` / `--catalog`.

For `pkg/ui`, `pkg/tui`, and `pkg/terminal` layout, styling, callback, and testing footguns, read [references/ui.md](references/ui.md).

## Manifest, Workspace & `blood pkg`

- `Package { name: "app" }`; `Workspace { members: ["app", "pkg/*"] }` (`grants`, `toolchain`); `Batch { name: "tests", marks: [.Test, .Leaf], ... }`.
- **Workspace `toolchain:` hoisting:** root-only (rejected in member `package.blood`, ok in `.Git` deps). When staging temp bench/oracle/wasm workspaces, hoist `toolchain:` to `workspace.blood` and copy `package.lock`.
- **Omitted `caps` loophole:** a workspace package omitting `caps` may use **all** host caps even when caller `caps`/`Dep.caps` are `[]` — set `caps` explicitly everywhere you restrict. Pure `caps: []` libs testing `PoolTasks` need `test_caps: [.Scheduler]`.
- **`grants` invariants:** keep **one `Grant` per target** (last name in `via`, merging `caps`, `allow_ffi`, `allow_callbacks`); a **direct dep cannot also have a `Grant`**. On `0.0.27+`, root `Grant` requires `source: .Blood` or `.Git { url, path? }`. Fetched `grants` are ignored.
- **`entry` & `SecureMap` under `caps: []`:** once `entry` is set, other `main`s can't `provide { std.Unsafe }`. `SecureMap.new()` needs ambient RNG; **`SecureMap.with_key(std.crypto.SipKey.from_bytes(...))` works under `caps: []`** (deterministic seed is NOT HashDoS-secret — use `std.BTreeMap`/`BTreeSet` otherwise).
- **Windows metadata:** optional `windows: Windows { icon, product, description, company, copyright }` (no `ffi`/`rc.exe`; strings `<= 512` UTF-16 units; package-relative `.ico` `<= 64` images, 4 MiB).
- **Order:** `blood pkg search [QUERY...]` (offline catalog, `--json` for 128 entries) → `blood pkg add` (`--test`, `--path` defaults `Dep.name` to target `Package.name`, `--allow-ffi`, `--allow-callback`, `--caps`, `--hash`, `--offline`; **`--branch` is `add`-only**; auto-fetches deps) → **copy printed `Grant` lines** → `blood pkg lock` (also `remove`, `update`, `fetch`, `why`, `info`). Min pin `0.0.28` (`0.0.26`/`0.0.27` history); no central registry (`.Blood` tags `v<X.Y.Z>`).
- **Dep & package rules (`v0.0.26`–`v0.0.28`):** direct refs to packages not in `deps`/`test_deps` are rejected (`#8925`); deps on `<dir>/internal/*` outside `<dir>` are refused (`#8533`); a depended-on member's `entry` is not a program root (`#8271`). `audio`/`audio.sfx` declare `caps: []`; `ui.inbox*` removed; `terminal`/`tui` open needs `std.sys.Env`. **`v0.0.27`+:** `bsqlite`/`bsqlite.cabi`/`sql.sqlite` add `.Random` cap (`std.sys.Random`); TLS/crypto move onto explicit `tls.Tls` (`tls.Unaudited` at root/test, `tls.awslc`, `tls.Disabled`) and `crypto.Crypto` (`crypto.awslc`); `http.open_static_file`/`serve_file` return `404` on dotfiles (`dotfiles: .WellKnown` for `/.well-known`). **`v0.0.28`+:** `crypto.awslc`/`tls.awslc` replace `openssl` via `Ffi.archives` (`--read-only-store` allows on-demand `v1/pkgs/native/` fetches; `--frozen`/`--offline`/`BLOOD_OFFLINE=1` stay offline).
- **Project/store/global flags:** `blood new --lib` / `--workspace` / `--name PKG`; `blood load --stage-only DIR` (root dir, not member); `blood lsp --stdio`; `blood cache prune --max-gb N --dry-run` (without `--dry-run`, clears `objs/`/`pkgs/` → cold rebuilds); `blood guide` reads installed `share/guide/`. Globals: `--slot`, `--frozen`, `--read-only-store`, `--all-errors`, `--offline` (`check`/`test`/`build`/`run`/`pkg`/`update`), `--color`, `--no-color` (`--store-branch` is NOT valid on `blood test`).
- Env: `BLOOD_DB`, `BLOOD_TOOLCHAIN`, `BLOOD_TOOLCHAIN_AUTO`, `BLOOD_TOOLCHAIN_REPO`, `BLOOD_RELEASE_REPO`, `BLOOD_RELEASE_URL`, `BLOOD_OFFLINE`, `BLOOD_CACHE_DIR`, `BLOOD_PKG_CACHE`, `BLOOD_PKG_ALLOW_LOCAL`, `BLOOD_PKG_OFFICIAL_REPO`, **`BLOOD_STD_STORE=0`**, `BLOOD_LOG`, `BLOOD_CALLS`, `BLOOD_CC`, `BLOOD_CPU`, `BLOOD_JOBS`, `BLOOD_THREADS`, `BLOOD_OBJ_CACHE`, `BLOOD_LLVM_BIN`.

## Hygiene & IDE

- **`blood lint` exits:** `0` clean/advice, `1` warnings/`--dead`/failures/head refusals, `2` invalid config/CLI/IO/`no_project`/`no_store`. Pass `--dead --entry NAME` for entry roots.
- `blood-lint.json`: `allow`, `affine` (skips `unmarked_copy`), `lexicon` (naming on non-test public items; `0.0.28+` `banned_knob_name` adds `Ctx`/`Ctrl`/`Err` + `service`/`trait`/non-public), `cache_keys` (compiler-repo-only, `compiler/` & `pkg/core/`), `blood_repo` (`0.0.27+`: gates `ambient_libc`, `feature_other`, `wildcard_enum_match`, `multi_letter_generic`, and `unwired_export` skips on `pkg/`/`docs/`/`std/`).
- Health & IDE: `blood_probe.py --health [--include-deps]`, `blood_probe.py --callers SYM [--kind calls|types|traits|impls|all]`, `blood map --outline` / `--file PATH --kind fn|type|trait|impl|test --names --limit N`, `blood show --callers` / `--expanded`, `blood_probe.py --lsp diagnostics|folding|hover|def|doc-symbols|ws-symbols|capabilities [--overlay PATH]` (`blood lsp`).

## Ecosystem Reuse

Check `blood_probe.py --catalog`, `skills/blood/references/std-gems.md` (all 92 `pkg.sig` prefixes), `share/skill/references/packages.md`, or `blood guide packages` before reimplementing parsers, compression (`std.compress`), DBs, networking, search, collections, media, or testing utilities. Unaudited crypto/TLS list: `rules/AGENTS.md`.

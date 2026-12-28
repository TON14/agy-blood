---
name: blood-ui-packages
description: Blood manifests (package.blood, workspace.blood), caps/grants, blood pkg, blood-lint.json, IDE/hygiene verbs, and pkg/ui + pkg/tui apps. Use when editing manifests, dependencies, lint config, or UI/TUI code.
---

# Blood Packages, Hygiene & Ecosystem

On demand: `blood guide packages`, `blood guide ui`, `blood guide style`, `blood guide naming`, or `blood_probe.py --search <term> --scope pkg` / `--catalog`.

For `pkg/ui` and `pkg/tui` layout, styling, callback, and testing footguns, read [references/ui.md](references/ui.md).

## Manifest, Workspace & `blood pkg`

- `Package { name: "app" }`; `Workspace { members: ["app", "pkg/*"] }` (`grants`, `toolchain` — `toolchain:` is root-only, rejected in workspace member `package.blood`, ok in `.Git` deps); `Batch { name: "tests", marks: [.Test, .Leaf], ... }`.
- **Omitted `caps` loophole:** a workspace package omitting `caps` may use **all** host caps even when caller `caps`/`Dep.caps` are `[]` — set `caps` explicitly everywhere you restrict (caller-passed `needs` still work under `caps: []`).
- **`entry` rule:** once set, other `main`s can't `provide { std.Unsafe }`; depended-on workspace members may lose `main` host access until `entry` is set. Use `std.BTreeMap`/`BTreeSet` when `caps: []` (not `SecureMap`).
- **Order:** `blood pkg add` → **copy printed `Grant` lines** → `blood pkg lock` (check `blood pkg add -h` for flags). **`--branch` is `add`-only**. No central registry (`.Blood` tags `v<X.Y.Z>`).
- `blood load DIR` takes the **package/workspace root, not a member dir**. `blood cache prune` **clears `objs/`/`pkgs/`/active caches → cold rebuilds!** (preview with `--dry-run`).
- Env: `BLOOD_TOOLCHAIN`, `BLOOD_TOOLCHAIN_AUTO`, `BLOOD_OFFLINE`, `BLOOD_PKG_CACHE`, **`BLOOD_STD_STORE=0`** (disables prebuilt `std-store`; local uses `std/`, elsewhere none), `BLOOD_DAEMON=1` (`check`/`build` only), `BLOOD_CC`, `BLOOD_CPU`, `BLOOD_JOBS`, `BLOOD_THREADS`, `BLOOD_OBJ_CACHE`.

## Hygiene & IDE

- **`blood lint` exits:** `0` clean/advice, `1` warnings/`--dead`/failures/head refusals, `2` invalid config/CLI/IO/`no_project`/`no_store`.
- `blood-lint.json`: `allow`, `affine`, `lexicon` (**`multi_letter_generic` stays non-test `std/` with `std.` prefix**), `cache_keys` (**compiler-repo-only**, `compiler/` & `pkg/core/`).
- Code health & IDE: `blood_probe.py --health` (`blood map --hotspots --smells --deps` + `blood lint --dead`), `blood map --outline`, `blood show --callers`, `blood daemon`, `blood lsp` (`blood_probe.py --lsp hover|def|doc-symbols|ws-symbols`).

## Ecosystem Reuse

Check `blood_probe.py --catalog` or `blood guide packages` before reimplementing parsers, compression (`std.compress` has gzip/deflate/zstd), databases, networking, search, collections, interfaces, media, or testing utilities. All Blood crypto/TLS packages are unaudited — see `rules/AGENTS.md`.

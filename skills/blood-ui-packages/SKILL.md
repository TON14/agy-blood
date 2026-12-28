---
name: blood-ui-packages
description: Manifests, workspaces, caps/grants loophole, blood pkg, blood-lint.json, IDE/hygiene verbs, pkg/* categories, and pkg/ui + pkg/tui footguns in Blood.
---

# Blood Packages, Hygiene & Ecosystem

On demand: `blood guide packages`, `blood guide ui`, `blood guide style`, `blood guide naming`, or `<blood_probe.py> --search <term> --scope pkg` (path from `blood-session`).

## Manifest, Workspace & `blood pkg`

- `Package { name: "app" }`; `Workspace { members: ["app", "pkg/*"] }` (`grants`, `toolchain` — `toolchain:` is root-only, rejected in workspace member `package.blood`, ok in `.Git` deps); `Batch { name: "tests", marks: [.Test, .Leaf], ... }`.
- **Omitted `caps` loophole:** a workspace package omitting `caps` may use **all** host caps even when caller `caps`/`Dep.caps` are `[]` — set `caps` explicitly everywhere you restrict (caller-passed `needs` still work under `caps: []`).
- **`entry` rule:** once set, other `main`s can't `provide { std.Unsafe }`; depended-on workspace members may lose `main` host access until `entry` is set. Use `std.BTreeMap`/`BTreeSet` when `caps: []` (not `SecureMap`).
- **Order:** `blood pkg add` → **copy printed `Grant` lines** → `blood pkg lock` (`add|remove|update|lock|fetch|why|info`). **`--branch` is `add`-only**; `add` takes `--name`, `--test`, `--path`, `--caps`, `--allow-ffi`, `--allow-callback`, `--tag`, `--rev`, `--hash`, `--dry-run`, `--offline`. No central registry (`.Blood` tags `v<X.Y.Z>`).
- `blood new [--name PKG] [--lib | --workspace]`; `blood load [--stage-only] DIR` (**package/workspace root, not member dir**); `blood cache prune [--max-gb N] [--dry-run]` (**clears `objs/`/`pkgs/`/active caches → cold rebuilds!**).
- Env: `BLOOD_TOOLCHAIN`, `BLOOD_TOOLCHAIN_AUTO`, `BLOOD_OFFLINE`, `BLOOD_PKG_CACHE`, **`BLOOD_STD_STORE=0`** (disables prebuilt `std-store`; local uses `std/`, elsewhere none), `BLOOD_DAEMON=1` (`check`/`build` only), `BLOOD_CC`, `BLOOD_CPU`, `BLOOD_JOBS`, `BLOOD_THREADS`, `BLOOD_OBJ_CACHE`.

## Hygiene & IDE

- **`blood lint` exits:** `0` clean/advice, `1` warnings/`--dead`/failures/head refusals, `2` invalid config/CLI/IO/`no_project`/`no_store`.
- `blood-lint.json`: `allow`, `affine`, `lexicon` (**`multi_letter_generic` stays non-test `std/` with `std.` prefix**), `cache_keys` (**compiler-repo-only**, `compiler/` & `pkg/core/`).
- `blood map --deps|--hotspots|--smells|--outline`, `blood lint --dead [--entry NAME]...`, `blood show --callers [--kind ...]`, `blood daemon start|stop|status|serve [--stdio]`, `blood lsp`.

## `pkg/*` Categories (Run `blood guide packages` — Don't Reimplement)

`Data formats`, `Compression and archives` (`std.compress` has gzip/deflate/zstd), `Databases`, `Networking`, `Text and search`, `Collections and numbers`, `Cryptography` *(unaudited — see `rules/AGENTS.md`)*, `Interfaces`, `Graphics, audio and time`, `Systems and testing`.

## `pkg/ui` & `pkg/tui` Footguns

- **Box defaults:** `ui.Box` `w: .Fill, h: .Hug`; `tui.Box` `width: .Hug, height: .Hug, align: .Stretch`.
- Never cache `StyleId` across frames (`Scene.intern_style` outside `draw`). Blend with `Color.over_srgb`/`mix_srgb` (not linear RGB lerp).
- `ui` dep needs `allow_callbacks: ["blood_ui_live_relayout_cb"]`. External TUI strings: **`v.text_untrusted`**. `v.scope_hovered()` is `false` directly under `keyed`/`indexed` (use `v.is_hovered(v.child_id(k))`).
- Inline closures for `on` callbacks needing services; `w.invalidate()` outside `on`; `ui.app.Runner.open_headless` / `ui.FakeShell` / `tui.TestApp`; shared `pkg/ui/tokens`.

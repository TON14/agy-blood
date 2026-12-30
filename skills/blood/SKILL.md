---
name: blood
description: Core Blood (.blood) workflow, CLI --json contracts, ownership/effects/closure rules, traps, and std/pkg gems. Use whenever creating, editing, reading, checking, debugging, or explaining Blood code, compiler diagnostics, or Blood syntax errors.
---

# Blood Core Workflow & Router

Ground syntax, flags, and APIs in the installed pre-alpha `0.x` toolchain.

## Live Discovery

Via `blood_probe.py` (path from `SessionStart`): `--env`, `--catalog`, `--search <terms>` (`--scope all|cli|guide|std|pkg|refs|examples`, `--deep-guides`), `--examples [Q]`, `--explain [CODE]`, `--callers SYM`, `--doctor`, `--gate`, `--health`, `--lsp diagnostics|folding|hover|def|doc-symbols|ws-symbols|capabilities [--overlay PATH]`, `--check-wasm`, `--review-pack [--base REF]`, `--json`.

CLI: `blood map --sig|--hotspots|--smells|--deps` / `--file PATH --kind fn|type|trait|impl|test --names --limit N`; `blood show --docs|--callers|--expanded SYM...`; `blood guide list` (`overview`, `language`, `ownership`, `effects`, `traps`, `std`, `style`, `naming`).

Deep refs: [references/syntax-effects.md](references/syntax-effects.md) (closures, Rule P/P′, DI layers, clone ladder, contracts, `std.SoA`) and [references/std-gems.md](references/std-gems.md) (containers, `Bytes.*`, `std.*`, `cli.*`, `bind.*`, all 92 `pkg/*` prefixes, `@derive`).

## CLI Workflow, Store Model & `--json`

- **Order:** `blood test` (`--dev` default; `blood run` defaults `--dev`; `--update` may mutate sources); `blood check` first for type/API/new-file/upgrade/`main()`/`caps` edits or before `--read-only-store`. Finish: `blood check && blood lint` (+ `blood build`, `--release` default; `--export-rt` for hot-reload host). `--format=compact` on green runs; `--offline`, `blood pkg search`, `blood lsp --stdio`; `blood guide` reads `share/guide/`; `blood --help-all` lists verbs.
- **Store:** `--slot`, `--frozen`, `--read-only-store` (prior `blood check`), `--store-branch` (**not** on `test`). Foreign `--db`/`BLOOD_DB` exits `2` (non-`load`).
- **`--json`:** `check`/`load` (`route`, `stage`, `packages`, `head`, `generation`, `ok`, `diagnostics`, `peak_rss_bytes`, `work`); `lint` (`schema_version: 1`, `count`, `errors`, `warnings`, `advice`, `findings`; `--dead` adds `dead`: `dead`, `test_only`, `dead_count`); `test --list` (plan-only, omits prep metadata); `show --expanded --json` (`ExpandedDefJson`); `build` uses manifest `entry:` when `ENTRY` is omitted, else exits `2` (`{ ok: false, error }`, no `message`). `map` exits `1` on missing path; `bench --compare` exits `1` on `0` hits; CLI errors emit `{ ok: false, error, message }` (`1` host refusal, `2` parse/`no_project`/`no_store`). **`run`/`lsp` reject `--json`.**

## Core Laws & Traps

- `pub`/`priv` explicit; one `namespace` = flat across sibling files (`priv fn Type.method` is file-local only; use free `priv fn`). `@derive(Copy)` / `linear struct`; `let x = 0; x += 1` (no `let mut`); `f(mut x)`, `f(move x)`; no free `drop(x)`.
- `fn f(x: T) -> U needs { S } fails { E } requires c ensures { r => c }`; `type P = u64 where self <= 100` (`.check(n)`); `[e.name.clone() for e in xs if e.ok]`; holes `?N: Type`.
- `provide { std.sys.Host } { .. }`, `layer S.Wrap: S needs { S } { ... }`, `bundle B = { A, C }`. **`Host` omits** `Libc`, `Caps`, `HostTelemetry` (`HostTelemetry.Live` needs `std.os.Libc`), `Threads`, `std.Log`, `std.tasks.Tasks`, `VolumeSwap` (`MemFs()`), `EnvSys`, `DnsTable`, `Arena`, `Unsafe`, `Gen`, `std.test.Asserts`, `Clock`/`Env`/`Signals`/`TlsRoots`/`Stdio` `TestControl`/`CaptureControl`, `std.sim.*`, `std.os.*` (`ExitCleanup`, `TermExitBridge`, `TermWaitBridge`).
- Asymmetric `std.sys`: `Fs.read_text(p)` vs free `std.sys.write_text(p, s)`; `Stdio.write_out` / `eprintln`. `std.sys.MemFs()` (parens optional in `provide`); `std.sys.Env.Fixed(move map: std.sys.EnvMap)` takes `std.sys.EnvMap` (`std.sys.EnvMap.empty()` / `EnvMap.from(...)`, not 0-arg).
- `defer`/`errdefer`: structured exits only (not traps); avoid `for x in vec` inside `defer` when mutating `vec`. `loop (i: u64 = 0) { continue(i + 1) }`; `while expr is Pat`; `is` binds tighter than `??`; `provide { std.mem.Arena } { .. }`.
- `s.len()`, `view T`, `get_view`/`get_cloned`, `std.mem.take`; **`let tail: view str = s[a..b]`** (omitting `: view str` may heap-alloc `>23B`). `std.sys.Stat.len` (`u64`); `std.os.args()[0]` (1st arg); match `std.os.target()` directly (no `wasm()` helper).
- **Silent pattern trap (#7118):** `{ CONST }` in struct/variant patterns (`match`, `is`, `let`, `catch`, `quote`) ALWAYS binds a local — write `{ CONST: CONST }`. Scalar views peel in patterns/`??`/`?`; `??` checks widened fallback; `tag"..." catch` wraps `finish()` in `?`; `for` binders enforce viewness.
- **`std.Storable` & deps:** `std.Storable` excludes capture-free `fn(...)`, `CancelToken`, `ScopeFrame`, `Task`, `BorrowedFd`; `SoA` refuses borrowed fields (`Field.may_borrow`). Rejects undeclared pkg refs (#8925), outside `internal/*` deps (#8533); dep `entry` is not a root (#8271).
- `std.u64.MAX`, `.Some(x)`/`.None`/`.Ok(x)`/`.Err(e)`, `fail .Bad` (no `::`). `x.to_u64()` (no `as`): source signedness; float→int saturates (NaN→`0`).
- `str.clear()` taints `Pure` tests to `HostEffectful` (`let s = ""` or `Bytes.clear()`). `match move x` / `let .Some(v) = x else { return }` for `Option<linear T>`. Plain `<T>` requires `Discard` (`<T: ?Discard>` for linear, incl. `std.Box` + `into_inner` on `0.0.27+`). `std.Unsafe` shares `provide { ... }` (`0.0.28+`).
- `"$name ${user.name}"`, `s.push(t)`, `r#"..."#`, `//`/`///` (no `/* */`, `+` on `str`, `|x|`, capturing `fn(...)`). Tests: `test "ok" { assert false }` (no `@test fn`) or `std.test.{fail_msg,assert_msg,assert_eq}`.

Essentials: `std.SecureMap`, `std.BTreeMap`, `std.VecDeque`, `std.mem.{Arena,take}`, `std.r#test.TempDir`, `std.sys.MemFs()`. Unaudited crypto/TLS: `rules/AGENTS.md`. Review via `blood-reviewer`.

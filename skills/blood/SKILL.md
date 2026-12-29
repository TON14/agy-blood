---
name: blood
description: Core Blood (.blood) workflow, CLI --json contracts, ownership/effects/closure rules, traps, and std/pkg gems. Use whenever creating, editing, reading, checking, debugging, or explaining Blood code, compiler diagnostics, or Blood syntax errors.
---

# Blood Core Workflow & Router

Ground syntax, flags, and APIs in the installed pre-alpha `0.x` toolchain.

## Live Discovery

Via `blood_probe.py` (path from `SessionStart`): `--env`, `--catalog`, `--search <terms>` (`--scope all|cli|guide|std|pkg|refs|examples`, `--deep-guides`), `--examples [Q]`, `--explain [CODE]`, `--callers SYM`, `--doctor`, `--gate`, `--health`, `--lsp diagnostics|folding|hover|def|doc-symbols|ws-symbols|capabilities [--overlay PATH]`, `--check-wasm`, `--review-pack [--base REF]`, `--json`.

CLI: `blood map --sig` / `--file PATH --kind fn|type|trait|impl|test --names --limit N`; `blood show --docs|--callers|--expanded SYM...`; `blood guide list` (`overview`, `language`, `ownership`, `effects`, `traps`, `std`, `style`, `naming`).

Deep refs: [references/syntax-effects.md](references/syntax-effects.md) (closures, Rule P/P′, DI layers, clone ladder, contracts, `std.SoA`) and [references/std-gems.md](references/std-gems.md) (containers, `Bytes.*`, `std.*`, `cli.*`, `bind.*`, all 90 `pkg/*` prefixes, `@derive`).

## CLI Workflow, Store Model & `--json`

- **Order:** `blood test` (`--dev` default; `blood run` defaults `--dev`; `--update` may mutate sources); `blood check` first for type/API/new-file/upgrade/`main()`/`caps` edits or before `--read-only-store`. Finish: `blood check && blood lint` (+ `blood build`, `--release` default). `--format=compact` on green runs; `BLOOD_DAEMON=1` (`check`/`build` only); `blood --help-all` lists all verbs.
- **Store:** `--slot`, `--frozen`, `--read-only-store` (needs prior `blood check`), `--store-branch` (**not** on `test`).
- **`--json`:**
  - `check`/`load` includes `route`, `stage`, `packages`, `head`, `generation`, `ok`, `diagnostics` (no `span`/`code`), `peak_rss_bytes`, `work`.
  - `lint` includes `schema_version: 1`, `count`, `errors`, `warnings`, `advice`, `findings` (`--dead` adds `dead`: `dead`, `test_only`, `dead_count`).
  - `test` (`--list`) includes `ok`, `listed`, `picked`, `executed`, `cached`, `passed`, `failed`, `skipped`, `refused`, `omitted`, `exclusions`, `refusals`, `choices`, `exit_code`. `build` refuses (exit `2`) without `ENTRY`, emitting `{ ok: false, error }` without `message`. `map`/`show`/`bench`/`profile` accept `--json`.
  - CLI parse errors include `{ ok: false, error, message }`: exit `1` host refusals (`workspace_refused`); exit `2` parse errors, `no_project`, `no_store` (note `build` missing-`ENTRY` omits `message`). **`run`/`lsp` reject `--json`.**

## Core Laws & Traps

- `pub`/`priv` explicit; one `namespace` = flat across sibling files (`priv fn Type.method` is file-local only; use free `priv fn`). `@derive(Copy)` / `linear struct`; `let x = 0; x += 1` (no `let mut`); `f(mut x)`, `f(move x)`; no free `drop(x)`.
- `fn f(x: T) -> U needs { S } fails { E } requires c ensures { r => c }`; `type P = u64 where self <= 100` (`.check(n)`); `[e.name.clone() for e in xs if e.ok]`; holes `?N: Type`.
- `provide { std.sys.Host } { .. }`, `layer S.Wrap: S needs { S } { ... }`, `bundle B = { A, C }`. **`Host` omits** `Libc`, `Caps`, `HostTelemetry` (`HostTelemetry.Live` needs `std.os.Libc`), `Threads`, `std.Log`, `std.tasks.Tasks`, `VolumeSwap` (`MemFs()`), `DnsTable`, `Arena`, `Unsafe`, `Gen`, `std.test.Asserts`, `Clock`/`Env`/`Signals`/`TlsRoots`/`Stdio` `TestControl`/`CaptureControl`, `std.sim.*`, `std.os.*` (`TermExitBridge`, `TermWaitBridge`).
- Asymmetric `std.sys`: `Fs.read_text(p)` vs free `std.sys.write_text(p, s)`; `Stdio.write_out` / `eprintln`. `std.sys.MemFs()` (parens optional in `provide`); `std.sys.Env.Fixed(move map: std.sys.EnvMap)` takes `std.sys.EnvMap` (`std.sys.EnvMap.empty()` / `EnvMap.from(...)`, not 0-arg).
- `defer`/`errdefer`: structured exits only (not traps); avoid `for x in vec` inside `defer` when mutating `vec`. `loop (i: u64 = 0) { continue(i + 1) }`; `while expr is Pat`; `is` binds tighter than `??`; `provide { std.mem.Arena } { .. }`.
- `s.len()`, `view T`, `get_view`/`get_cloned`, `std.mem.take`; **`let tail: view str = s[a..b]`** (omitting `: view str` may heap-alloc `>23B`). `std.sys.Stat.len` (`u64`); `std.os.args()[0]` (1st arg); match `std.os.target()` directly (no `wasm()` helper).
- `std.u64.MAX`, `.Some(x)`/`.None`/`.Ok(x)`/`.Err(e)`, `fail .Bad` (no `::`). `x.to_u64()` (no `as`): source signedness; float→int saturates (NaN→`0`).
- `str.clear()` taints `Pure` tests to `HostEffectful` (`let s = ""` or `Bytes.clear()`). `match move x` / `let .Some(v) = x else { return }` for `Option<linear T>`. Plain `<T>` requires `Discard` (`<T: ?Discard>` for linear).
- `"$name ${user.name}"`, `s.push(t)`, `r#"..."#`, `//`/`///` (no `/* */`, `+` on `str`, `|x|`, capturing `fn(...)`). Tests: `assert false` or `std.test.{fail_msg,assert_msg,assert_eq}`.

Essentials: `std.SecureMap`, `std.BTreeMap`, `std.VecDeque`, `std.mem.{Arena,take}`, `std.r#test.TempDir` (`std.test.TempDir`), `std.sys.MemFs()`. Unaudited crypto/TLS: `rules/AGENTS.md`. Review via `blood-reviewer` (`--review-pack`).

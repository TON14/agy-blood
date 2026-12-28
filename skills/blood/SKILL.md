---
name: blood
description: Core Blood (.blood) workflow, diagnostics, ownership/effects errors, and stdlib gems. Use when reading, writing, checking, or debugging Blood source code or compiler errors.
---

# Blood Core Workflow & Router

Ground syntax, flags, and APIs in the installed pre-alpha `0.x` toolchain.

## Live Discovery (On Demand)

Use `blood_probe.py` (path injected at session start):
- `--env` (incl. `blood-dev`), `--catalog`, `--search <terms>` (`--scope all|cli|guide|std|pkg|refs|examples`, `--deep-guides`), `--examples [Q]` (live `share/skill/examples/*.blood`), `--explain [CODE]` (lists rules when omitted; decodes `errors.md`/`traps.md`/lint rules), `--doctor`, `--gate` (inline `--explain` hints), `--health` (`map --hotspots --smells --deps` + `lint --dead`), `--lsp diagnostics|folding|hover|def|doc-symbols|ws-symbols`, `--check-wasm`, `--review-pack [--base REF]`, `--json`.
- Batch CLI calls: `blood map --sig` / `--file PATH --kind fn|type|trait|impl|test --names --limit N`, `blood show --docs|--callers|--expanded SYM1 SYM2` (`--expanded` inspects `provide`/`defer`/`scope`/`@derive` lowering).
- Guides: `blood guide list` — core: `overview`, `language`, `ownership`, `effects`, `traps`, `std`, `style`, `naming`.

## CLI Workflow & `--json` Contract

- **Order:** `blood test` (`--dev` default; `blood run` also defaults `--dev`; `blood build --emit ir` strips `dbg()` with `warning[dbg_in_release]`); `blood check` first for type/API/new-file/upgrade/`main()`/`caps` edits or `--read-only-store`. Finish: `blood check && blood lint` (+ `blood build`, `--release` default). Use `--format=compact` on green runs. `BLOOD_DAEMON=1`: `check`/`build` only.
- **Verbs:** `blood --help-all` or `blood_probe.py --catalog`.
- **`--json`:**
  - `check`/`load` (and pre-lint/build load errors) → `{ ok, diagnostics: Vec<str> }` (no `span`/`code`).
  - `lint` → `{ schema_version: 1, count, errors, warnings, advice, findings }` (`--dead` adds `dead`: `dead`, `test_only`, `dead_count`).
  - `blood --json test` → `{ ok, passed, failed, choices }`. `blood --json build` emits refusal JSON (exit `2`) without `ENTRY`. `map`/`show`/`bench`/`profile` also accept `--json`.
  - Refusals/errors → `{ ok: false, error, message }`: exit `1` host refusals (`route: "query-v2"`, `workspace_refused`); exit `2` CLI parse errors, `no_project`, `no_store`, store-path errors (`--search workspace_refused --scope refs`).
  - **`run`/`lsp` reject `--json`** (use `--format=compact`).

## Core Laws & Traps

- `pub`/`priv` explicit; sibling files sharing `namespace foo` share **one flat namespace** (duplicate free `priv fn` fails `duplicate_definition`; only **`priv fn Type.method` is file-local**).
- `@derive(Copy)` / `linear struct` (not `copy struct`); `let x = 0; x += 1` (no `let mut`); `f(mut x)`, `f(move x)` (dot `mut` auto); no free `drop(x)`.
- `fn f(x: T) -> U needs { S } fails { E } requires c ensures { r => c }`; refined `type P = u64 where self <= 100` (`.check(n)`); `[e.name.clone() for e in xs if e.ok]`; `label:` arg sugar; typed holes (`?N: Type`) print expected type + locals.
- `provide { std.sys.Host } { .. }`, forwarding `layer S.Wrap: S needs { S } { ... .. }`, `bundle B = { A, C }`. **`Host` omits `Libc`, `Caps`, `HostTelemetry`, `Threads`, `std.Log`, `std.tasks.Tasks`, `VolumeSwap` (in `MemFs()`), `DnsTable`, `Arena`, `Unsafe`, `Gen`, `std.os.*`.** Default-layer auto-wiring applies to `main` only. Query `blood show <Service>` before writing custom layers.
- Asymmetric `std.sys`: `std.sys.Fs.read_text(p)` vs free **`std.sys.write_text(p, s)`**; `std.sys.Stdio.write_out` / `eprintln` (no `Stdio.println`).
- `defer`/`errdefer`: structured exits only (not traps); avoid `for x in vec` inside `defer` when mutating `vec` (use index loop or `while (try vec.pop()).ok() is .Some(x)`).
- `loop (i: u64 = 0) { continue(i + 1) }` (no `recur`/TCO); `while expr is Pat`; `is` binds tighter than `??`; `provide { std.mem.Arena } { .. }` (no `region`).
- `s.len()`, `view T`, `get_view`/`get_cloned`, `std.mem.take` (no `.len`/`'a`). **`let tail: view str = s[a..b]`** — dropping `: view str` allocates owned `str`!
- **`std.sys.Stat.len`** is a `u64` field. **`std.os.args()[0]`** is the 1st arg (not program name). **`std.os.target()`** folds at compile time (`@target`).
- `std.u64.MAX`, `.Some(x)`/`.None`/`.Ok(x)`/`.Err(e)`, `fail .Bad` (no `::`). Bare `Some(x)`/`Ok(x)` invalid in expressions, valid in patterns (`match`/`is`/`let ... else`).
- **`x.to_u64()`** (no `as`): int→int narrows or extends by **source signedness** (`(-1i8).to_u64()` → `u64::MAX`); float→int truncates & **saturates** (NaN → `0`).
- **`str.clear()`** taints `Pure` tests to `HostEffectful` — use `let s = ""` or `Bytes.clear()`.
- `match move x` / `let .Some(v) = x else { return }` for `Option<linear T>` (`if x is .Some(v)` borrows unless `move x`).
- Plain `<T>` on `fn`/`impl`/`trait` requires `Discard` (`<T: ?Discard>` for linear); `struct`/`enum` omit implicit `Discard`.
- `"$name ${user.name}"`, `s.push(t)`, `r#"..."#`, `//`/`///` (no `/* */`, `+` on `str`, `\|x\|`, or capturing stored `fn(...)`). Tests: `test "case" { assert cond }` (`assert false, "msg"`, not `panic`/`fail_test`/`std.trap`).

## Common `std` & Review

Essentials: `std.SecureMap`, `std.BTreeMap`, `std.VecDeque`, `std.mem.{Arena,take}`, `std.r#test.TempDir`, `std.sys.MemFs()`. Read [references/std-gems.md](references/std-gems.md) for containers, JSON/IO, bits, attrs, and `pkg/*`.

Pre-alpha `0.x`; unaudited crypto/TLS list is in `rules/AGENTS.md`. Invoke read-only `blood-reviewer` with the path from `blood_probe.py --review-pack`.

---
name: blood
description: Core Blood (.blood) workflow, diagnostics, ownership/effects errors, and stdlib gems. Use when reading, writing, checking, or debugging Blood source code or compiler errors.
---

# Blood Core Workflow & Router

Ground syntax, flags, and APIs in the installed pre-alpha `0.x` toolchain.

## Live Discovery (On Demand)

Use `blood_probe.py` (path injected at session start):
- `--env` (incl. `blood-dev`), `--catalog`, `--search <terms>` (multi-token ranked; `--scope all|cli|guide|std|pkg|refs|examples`, `--deep-guides`), `--examples [Q]` (list/read live compiling `share/skill/examples/*.blood`), `--explain <code|diag>` (decodes live `errors.md`/`traps.md`/lint rules), `--doctor`, `--gate` (auto-attaches live `--explain` hints on failure), `--health` (`map --hotspots --smells --deps` + `lint --dead`), `--lsp hover|def|doc-symbols|ws-symbols`, `--review-pack [--base REF]`, `--json`.
- Batch CLI calls (each reopens the store): `blood map --sig` / `blood show --docs|--callers SYM1 SYM2`; check `blood <verb> -h` or `--catalog` for flags.
- Guides: `blood guide list` — core topics: `overview`, `language`, `ownership`, `effects`, `traps`, `std`, `style`, `naming`; open only the topic you touch.

## CLI Workflow & `--json` Contract

- **Order:** `blood test` (`--dev` default) for single-test/body edits; `blood check` first for type/API/new-file/upgrade/`main()`/`caps` edits or before `--read-only-store`. Finish: `blood check && blood lint` (+ `blood build`, `--release` default). Use `--format=compact` on green runs. `BLOOD_DAEMON=1`: `check`/`build` only (not `test`).
- **Verbs:** `blood --help-all` or `blood_probe.py --catalog`.
- **`--json`:**
  - `check`/`load` (and pre-lint `lint`/build load errors) → `{ ok, diagnostics: Vec<str> }` (no `span`/`code`).
  - `lint` → `{ schema_version: 1, count, errors, warnings, advice, findings }` (`--dead` adds `dead` with `dead`, `test_only`, `dead_count`).
  - Refusals/errors → `{ ok: false, error, message }`: exit `1` host refusals (`route: "query-v2"`, `workspace_refused`); exit `2` (no `route`) CLI parse errors (optional `verb`/`flag`), `no_project`, `no_store`, store-path errors. Details: `blood_probe.py --search workspace_refused --scope refs`.
  - **`run`/`lsp` reject `--json`** (use `--format=compact`).

## Core Laws & Traps

- `pub`/`priv` explicit; bare items discouraged; files declaring the same `namespace foo` share **one flat namespace** (duplicate free `priv fn` across sibling files fails `duplicate_definition`; only **`priv fn Type.method` is file-local**).
- `@derive(Copy)` / `linear struct` (not `copy struct`); `let x = 0; x += 1` (no `let mut`); `f(mut x)`, `f(move x)` (dot `mut` auto); no free `drop(x)` (`unbound_name`).
- `fn f(x: T) -> U needs { S } fails { E } requires c ensures { r => c }`; refined `type P = u64 where self <= 100` (`.check(n)` → `Option`); list comprehensions `[e.name.clone() for e in xs if e.ok]`.
- `provide { std.sys.Host } { .. }`, `layer S.Wrap: S`, `bundle B = { A, C }`. **`Host` omits `Libc`, `Caps`, `HostTelemetry`, `Threads`, `std.Log`, `std.tasks.Tasks`.** Default-layer auto-wiring applies to top-level `main` only (non-`main` helpers need matching `needs` alongside `provide`). Writing a custom layer? Query `blood show <Service>` first for exact required op signatures.
- Asymmetric `std.sys` APIs: `std.sys.Fs.read_text(p)` vs free **`std.sys.write_text(p, s)`** (no `Fs.write_text`); `std.sys.Stdio.write_out` / `eprintln` (no `Stdio.println`).
- `defer`/`errdefer`: structured exits only (not traps); avoid `for x in vec` inside `defer` when scope mutates `vec` (index loop or `while (try vec.pop()).ok() is .Some(x)`).
- `loop (i: u64 = 0) { continue(i + 1) }` (no `recur`/TCO); `provide { std.mem.Arena } { .. }` (no `region`).
- `s.len()`, `view T`, `get_view`/`get_cloned`, `std.mem.take` (no `.len`/`'a`). **`let tail: view str = s[a..b]`** — dropping `: view str` can allocate owned `str`!
- **`std.sys.Stat.len`** is a `u64` field (no parens). **`std.os.args()[0]`** is the 1st arg (not program name).
- `std.u64.MAX`, `.Some(x)`/`.None`/`.Ok(x)`/`.Err(e)`, `fail .Bad` (no `::`). Bare `Some(x)`/`Ok(x)` invalid in **expressions**, valid in **patterns** (`match`/`is`/`let ... else`).
- **`x.to_u64()`** (no `as`): int→int narrows, preserves equal width, or extends by **source signedness** (`(-1i8).to_u64()` → `u64::MAX`); float→int truncates & **saturates** (NaN → `0`).
- **`str.clear()`** taints `Pure` tests to uncacheable `HostEffectful` — use `let s = ""` or `Bytes.clear()`.
- `match move x` / `let .Some(v) = x else { return }` for `Option<linear T>` (`if x is .Some(v)` borrows local unless `move x`).
- Plain `<T>` on `fn`/`impl`/`trait` requires `Discard` (`<T: ?Discard>` for linear); `struct`/`enum` headers omit implicit `Discard`.
- `"$name ${user.name}"`, `s.push(t)`, `r#"..."#`, `//`/`///` (no `/* */`, `+` on `str`, `\|x\|`, or capturing stored `fn(...)`). Tests use **quoted names** (`test "case" { assert cond }`; use `assert false, "msg"`, not `panic`/`fail_test`/`std.trap`).

## Common `std` & Review

Essentials: `std.SecureMap` (HashDoS-safe), `std.BTreeMap`, `std.VecDeque`, `std.mem.{Arena,take}`, `std.r#test.TempDir`, `std.sys.MemFs()`. For containers, JSON/IO, attrs, and test fakes, read [references/std-gems.md](references/std-gems.md).

Pre-alpha `0.x`; unaudited crypto/TLS list is in `rules/AGENTS.md`. Invoke read-only `blood-reviewer` with the scratch path from `blood_probe.py --review-pack`.

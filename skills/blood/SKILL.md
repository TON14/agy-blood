---
name: blood
description: Core workflow and router for Blood (.blood, package.blood, workspace.blood), manifests, diagnostics, ownership/effects errors, and CLI verbs. Bridges live to toolchain guides, std.sig/pkg.sig, and blood_probe.py.
---

# Blood Core Workflow & Router

Ground syntax, flags, and APIs in the installed pre-alpha `0.x` toolchain.

## Live Discovery (On Demand)

Full `blood_probe.py` path is printed by `blood-session`:
- `--env` (toolchain, `toolchain:` pin, `BLOOD_*`, `blood-lint.json`, host perf/build tools, `perf_event_paranoid`, `scaling_governor`), `--catalog`, `--search <term>` (`--scope all|cli|guide|std|pkg`, `--deep-guides`), `--doctor`, `--gate`, `--review-pack`, `--json`.
- Batch CLI calls (each reopens the store): `blood map [PATH|GLOB...] [--in DIR]... [--file PATH]... [--sig] [--docs] [--deps] [--hotspots] [--smells] [--outline] [--kind fn|type|trait|impl|test] [--names] [--all] [--limit N]`; `blood show [--sig|--docs|--callers [--kind calls|types|traits|impls|all]|--expanded] [--all] SYM1 SYM2`.
- Guides (only if touching that topic, run `blood guide <topic>`): `overview`, `std`, `language`, `ownership`, `effects`, `bytes`, `packages`, `concurrency`, `testing`, `ui`, `perf`, `ffi`, `style`, `naming`, `traps`, `upgrading`. Upstream `share/skill/`: `SKILL.md`, `references/{language,errors,traps}.md`, `std.sig`, `pkg.sig`, `examples/`.

## All 19 CLI Verbs & JSON Contract

Setup: `new`, `load`, `pkg`, `toolchain`, `update`, `cache` (`prune`). Daily: `test`, `check`, `lint`, `build`, `run`, `rewrite`. Inspect: `map`, `show`, `guide`. Perf/IDE: `bench`, `profile`, `daemon`, `lsp`.

- **Order:** `blood test` (`--dev` default) for single-test/body edits; `blood check` first for type/API/new-file/upgrade/`main()`/`caps` edits or before `--read-only-store`. Finish: `blood check && blood lint` (+ `blood build`, `--release` default). Prefer `--format=compact` on green runs. `BLOOD_DAEMON=1`: `check`/`build` only (not `test`).
- **`--json` (3 shapes/exits):** `check`/`load` → `{ ok, diagnostics: Vec<str> }` (no `span`/`code`). Host refusal (`route: "query-v2"`, `workspace_refused`) → exit `1`. CLI parse, `no_project`, `no_store`, store-path errors → exit `2`. **`blood run`/`lsp` reject `--json`** (use `--format=compact`).
- **Globals (vary per verb; `-h`):** `--db`, `--slot`, `--store-branch`, `--json`, `--format=tty|compact|json`, `--color`, `--no-color`, `--frozen`, `--read-only-store`, `--all-errors`, `--self-profile`, `--self-profile-json`, `--self-profile-trace`.

## Core Laws & Traps

- `pub`/`priv` explicit; bare items discouraged; **`priv fn Type.method` is file-local** (use free `priv fn` for sibling files in same namespace).
- `@derive(Copy)` / `linear struct` (not `copy struct`); `let x = 0; x += 1` (no `let mut`); `f(mut x)`, `f(move x)` (dot `mut` auto).
- `fn f(x: T) -> U needs { S } fails { E } requires c ensures { r => c }`; refined `type P = u64 where self <= 100` (`.check(n)` → `Option`).
- `provide { std.sys.Host } { .. }`, `layer S.Wrap: S`, `bundle B = { A, C }`. **`Host` omits `Libc`, `Caps`, `HostTelemetry`, `Threads`, `std.Log`, `std.tasks.Tasks`.**
- `defer`/`errdefer`: structured exits only (not traps); avoid `for x in vec` inside `defer` if scope mutates `vec` (use index loop or `while (try vec.pop()).ok() is .Some(x)`).
- `loop (i: u64 = 0) { continue(i + 1) }` (no `recur`/TCO); `provide { std.mem.Arena } { .. }` (no `region`).
- `s.len()`, `view T`, `get_view`/`get_cloned`, `std.mem.take` (no `.len`/`'a`). **`let tail: view str = s[a..b]`** — dropping `: view str` can allocate owned `str`!
- **`std.sys.Stat.len`** is a `u64` field (no parens). **`std.os.args()[0]`** is the 1st arg (not program name).
- `std.u64.MAX`, `.Some(x)`/`.None`/`.Ok(x)`/`.Err(e)`, `fail .Bad` (no `::`). Bare `Some(x)`/`Ok(x)` invalid in **expressions**, **valid in patterns** (`match`/`is`/`let ... else`).
- **`x.to_u64()`** (no `as`): int→int narrows (low bits), preserves equal width, or extends by **source signedness** (`(-1i8).to_u64()` → `u64::MAX`); float→int truncates & **saturates** (NaN → `0`).
- **`str.clear()`** taints `Pure` tests to uncacheable `HostEffectful` — use `let s = ""` or `Bytes.clear()`.
- `match move x` / `let .Some(v) = x else { return }` for `Option<linear T>` (`if x is .Some(v)` borrows local unless `move x`).
- Plain `<T>` on `fn`/`impl`/`trait` requires `Discard` (`<T: ?Discard>` for linear); `struct`/`enum` headers omit implicit `Discard`.
- `"$name ${user.name}"`, `s.push(t)`, `r#"..."#`, `//`/`///` (no `/* */`, `+` on `str`, `\|x\|`, or capturing stored `fn(...)`).
- Attrs: `@derive(Copy, Eq, Ord, Show, std.Json, std.JsonSchema, std.SoA, abi.C, abi.Metal, abi.Wgsl, abi.Hlsl, abi.Swift, bind.Pack)`, `@repr(C)`, `@repr(transparent)`, `@inline`, `@cold`, `@align`, `@budget`, `@overflow`, `@export`, `@c_fn`, `@ptr`, `@objc_block`, `@tag`, `@skip`, `@timeout`, `@target`.

## `std` / `bind` / `cli` Gems

- **Containers:** `std.SecureMap` (HashDoS-safe), `std.OrderedMap`, `std.BTreeMap`, `std.BinaryHeap`, `std.SlotMap`, `std.VecDeque`, `std.BitSet`, `std.BitMatrix`, `std.Worklist`, `Vec.new_linear<T>()`, `Vec.push_linear`/`pop_linear`/`drain_with`, `Vec.append_move`/`find_index`/`retain`/`take`, `std.mem.Arena`, `std.mem.take`.
- **Types/JSON/IO:** `std.NonZeroU64`, `std.NonMaxU64`, `std.Redacted<T>` (vs `linear std.crypto.Secret<T>` wipe), `std.bigint`, `std.url`, `std.uuid`, `std.mime`, `std.utf16`, `std.slice.sort_*`, `std.json.{Doc,Cursor,Pull,Framer,Writer,decode_secure_map}`, `std.io.{FdLineReader,StdoutWriter}`, `std.Log`, `std.compress`, `std.bytes.Reader`/`std.bytes.Writer`, `bind.Pack`, `cli.*`, `std.cpu`, `std.hot`.
- **Tests:** `std.r#test.TempDir`, `std.sys.MemFs()` (0-arg layer; owned `std.r#test.MemFs.new()`), `Clock.Test`/`Fixed`, `Env.Test`, `Stdio.Capture`, `Tasks.Deterministic`, `SimClock`.

## Safety & Review

Pre-alpha `0.x`; unaudited crypto/TLS list is in `rules/AGENTS.md`. Invoke read-only `blood-reviewer` with the scratch path from `blood_probe.py --review-pack`.

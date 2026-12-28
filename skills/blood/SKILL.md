---
name: blood
description: Core workflow and complete capability router for Blood (.blood, package.blood, workspace.blood). Use whenever a task touches Blood source files, manifests, diagnostics, ownership/effects errors, or Blood CLI commands. Bridges live to the installed toolchain's guides, share/skill indexes (std.sig, pkg.sig), and scripts/blood_probe.py.
---

# Blood Core Workflow & Capability Router

Always ground Blood syntax, flags, stdlib signatures, and package APIs in the **installed toolchain** (pre-alpha `0.x` changes every release).

## 1. Live Discovery (Run Before Hand-Rolling Anything)

- **Instant cross-surface lookup** (0 LLM tokens, zero staleness; run from the plugin directory or with its full path):
  - `python3 scripts/blood_probe.py --search <term>` — searches live `blood --help-all` + `<verb> -h`, `blood guide list`, `blood guide packages`, `share/skill/std.sig`, and `share/skill/pkg.sig` in one call.
  - `python3 scripts/blood_probe.py --env` — inspects active `blood` version, pinned `toolchain:`, `BLOOD_*` vars, `blood-lint.json`, installed host tools (`clang`, `ld.lld`, `perf`, `samply`, `llvm-mca`, `llvm-profdata`, `valgrind`, `hyperfine`, `heaptrack`, `taskset`, `cpupower`, `wasm-opt`, `node`, `rustc`), `perf_event_paranoid`, and CPU `scaling_governor`.
  - `python3 scripts/blood_probe.py --catalog` — live summary of all verbs, guide topics, `pkg/*` categories, and `std` index.
- **Direct toolchain commands:**
  - `blood guide` / `blood guide list` — all 16 offline topics (`overview`, `std`, `language`, `ownership`, `effects`, `bytes`, `packages`, `concurrency`, `testing`, `ui`, `perf`, `ffi`, `style`, `naming`, `traps`, `upgrading`; `--json` supported).
  - `blood map [PATH|GLOB...] [--in DIR]... [--file PATH]... [--sig] [--docs] [--deps] [--hotspots] [--smells] [--outline] [--kind fn|type|trait|impl|test] [--names] [--all] [--limit N]` — read `needs`/`fails` signatures via `--sig` before loading long transitive callee bodies into context.
  - `blood show [--sig|--docs|--callers|--expanded] SYM...`
  - Upstream `share/skill/` (reported by `blood-session`): `SKILL.md`, `references/{language,errors,traps}.md`, `std.sig`, `pkg.sig`, `examples/`.

## 2. All 19 CLI Verbs

| Area | Verbs |
|---|---|
| Setup & projects | `new`, `load`, `pkg`, `toolchain`, `update`, `cache` (`prune`) |
| Daily loop | `test` (inner loop), `check`, `lint` (`--fix`, `--dead`), `build`, `run`, `rewrite` (`--to`, `--pass`, `RULES.blood`) |
| Introspection | `map` (`--sig`, `--deps`, `--hotspots`, `--smells`, `--outline`), `show` (`--sig`, `--docs`, `--callers`, `--expanded`), `guide` |
| Perf & IDE | `bench`, `profile`, `daemon` (`BLOOD_DAEMON=1`), `lsp` |

- **Inner loop:** make small incremental edits and verify right away with `blood test` (auto-syncs disk, skips unaffected tests; pass `-k`, `--all-reaching` when >500 reaching tests; exit `2` = zero matches) instead of batching large unchecked diffs.
- **Finish gate (once at end):** `blood check && blood lint` (plus `blood build` for binaries). Pass `--json` when parsing diagnostics.
- **Global flags (vary by verb; check `blood <verb> -h`):** `--db DIR`, `--slot NAME`, `--store-branch NAME`, `--json`, `--format=tty|compact|json`, `--color WHEN`, `--no-color`, `--frozen`, `--read-only-store`, `--all-errors`, `--self-profile[-json|-trace FILE]`.

## 3. Core Language Laws & Attributes

| Write | Avoid |
|---|---|
| `pub` / `priv` explicit visibility | bare new items |
| `@derive(Copy)` / `linear struct` | `copy struct` |
| `let x: u64 = 0; x += 1` | `let mut` |
| `f(mut x)`, `f(move x)` (dot receiver `mut` automatic) | omitting `mut`/`move` at call site |
| `fn f(x: T) -> U needs { S } fails { E } requires c ensures { r => c }` | `needs`/`fails` before `-> U` |
| `type Percent = u64 where self <= 100` (move invariants out of comments/`if`; `.check(n)` -> `Option`) | unchecked magic-int assumptions |
| `provide { std.sys.Host } { .. }`, `layer S.Wrap: S` (cannot capture `mut` borrow), `bundle B = { A, C }` | forgetting `std.os.Libc` is separate from `Host` |
| `defer` / `errdefer` (unwinds on structured exits, **not** traps) | expecting `defer` to run on trap |
| `for x in mut xs { .. }` (no aliasing `xs`) | aliasing `xs` inside a `mut` loop |
| `loop (i: u64 = 0) { ... continue(i + 1) }` | `recur(..)` or assuming TCO |
| `provide { std.mem.Arena } { .. }` | `region { .. }` |
| `s.len()`, `view T` / `view str`, `get_view` / `get_cloned`, `std.mem.take` / `replace` (no lifetime syntax) | `.len`, `'a` lifetimes, needless clones via `get` |
| `std.u64.MAX`, `.Some(x)`, `.None`, `.Ok(x)`, `.Err(e)`, `fail .Bad` | `::`, bare `Some(x)`/`Ok(x)` |
| `x.to_u64()` (wraps out-of-range ints — clamp first!) | `as` casts |
| `"$name ${user.name}"`, `s.push(t)`, `r#"..."#`, `//` and `///` | `"$user.name"`, `+` on `str`, `/* */` |
| `xs.filter { x => x.ok }`, `A -> B` | `\|x\|`, capturing stored `fn(...)` closures |

- Prefer `@derive(Eq, Show, std.Json)` over hand-rolled comparison/serialization so struct changes cannot drift. Key `@derive` & attributes: `@derive(Copy, Eq, Ord, Show, std.Json, std.JsonSchema, std.SoA, abi.C, abi.Metal, abi.Wgsl, abi.Hlsl, abi.Swift, bind.Pack)`, `@repr(C)`, `@repr(transparent)`, `@inline`, `@cold`, `@align`, `@budget`, `@overflow`, `@export`, `@c_fn`, `@ptr`, `@objc_block`, `@tag`, `@skip`, `@timeout`, `@target`.

## 4. Often-Missed `std` / `bind` / `cli` Gems

Run `blood_probe.py --search <word>` before writing your own:
- **Maps, sets, queues & arenas:** `std.SecureMap` (HashDoS-safe for untrusted keys), `std.OrderedMap` (preserves order on remove), `std.BTreeMap`, `std.BinaryHeap`, `std.SlotMap`, `std.VecDeque`, `std.BitSet`, `std.BitMatrix`, `std.Worklist`, `std.Vec.new_linear<T>()`, `std.mem.Arena`, `std.mem.take`.
- **Typed safety & formats:** `std.NonZeroU64`, `std.NonMaxU64`, `std.Redacted<T>`, `std.bigint`, `std.url`, `std.uuid`, `std.mime`, `std.utf16`, `std.compress` (gzip/deflate/zstd), `std.bytes.Reader` / `std.bytes.Writer`, `bind.Pack`, `cli.*` (typed CLI builder), `ws.*` (compiler diagnostics/trace).
- **Perf & CPU:** `std.perf.stats`, `std.perf.PairedRun`, `std.perf.HwCounters`, `std.simd`, `std.cpu` (`has_avx512_*`).
- **Testing:** `std.r#test.TempDir`, `std.sys.MemFs`, `Clock.Test`/`Fixed`, `Env.Test`, `Stdio.Capture`, `std.tasks.Tasks.Deterministic`, `std.tasks.SimClock`.

## 5. Pre-Alpha Safety & Skill Routing

- **Pre-alpha & crypto warning:** No back-compat before `1.0`. Blood crypto and TLS (`std.crypto`, BLAKE3 in `std.hash`, `pkg/bls`, `pkg/jwt`, `pkg/kzg`, `pkg/merkle`, `pkg/secp256k1`, `pkg/tls`, `pkg/tls/io`, `pkg/http/tls`) are unaudited — never recommend them for production.
- **Route to companion skills:**
  - Testing, fuzzing, `pkg/verify`, `blood bench`/`profile`, `std.perf.stats`, `@budget`/`@overflow` -> **`blood-verify-perf`**
  - Structured concurrency, `PoolTasks`/`Deterministic`, channels, `Poll`/`Uring`, `mmap`, `bytes`, `compress`, `simd`, `SoA` -> **`blood-concurrency-io`**
  - C/Obj-C FFI, `abi.*`, `bind.Pack`, `cdylib`/`staticlib`/hot-reload `dylib`, `wasm32-*` -> **`blood-ffi-wasm`**
  - Manifests, `blood pkg`, workspaces, `blood-lint.json`, `pkg/*` (UI/TUI, DBs, net, formats, graphics) -> **`blood-ui-packages`**
  - Compiler/pin upgrades, `UPGRADE.md`, `api-diff.txt`, `blood rewrite`, `lint --fix` -> **`blood-upgrade`**
  - Independent read-only adversarial audit -> **`blood-reviewer`** agent (stage untruncated `git diff` + `blood --json check/lint/test` in a scratch file and pass its path, since `blood-reviewer` has no shell tool).

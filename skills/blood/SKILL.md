---
name: blood
description: Core workflow for writing, reading, checking, testing, and building Blood (.blood, package.blood, workspace.blood) code. Use whenever a task touches Blood source files, manifests, diagnostics, ownership/effects errors, or Blood CLI commands. Bridges live to the installed toolchain's built-in guides and share/skill docs instead of stale static copies.
---

# Blood Core Workflow

Always ground Blood syntax, stdlib signatures, and package APIs in the **installed toolchain** (pre-alpha `0.x` changes frequently):

1. **Locate live reference docs (zero staleness):**
   - `blood guide` / `blood guide list` — 16 offline topics (`overview`, `std`, `language`, `ownership`, `effects`, `bytes`, `packages`, `concurrency`, `testing`, `ui`, `perf`, `ffi`, `style`, `naming`, `traps`, `upgrading`; supports `--json`).
   - Active toolchain `share/skill/` (reported by the `blood-session` hook, typically `~/.blood/toolchains/v<X.Y.Z>/share/skill/` on POSIX or `%LOCALAPPDATA%\Programs\Blood\share\blood\skill\` on Windows) holds upstream `SKILL.md`, `references/{language,errors,traps}.md`, `std.sig`, `pkg.sig`, and `examples/`.
2. **Inspect symbols directly from the store:**
   - `blood map [PATH|GLOB...] --sig [--docs]` (e.g. `blood map --sig 'std.text.*'`, `blood map --sig 'csv.*'`).
   - `blood show [--sig|--docs|--callers|--expanded] SYM...`.

## Loops

- **Inner loop (iterate fast):** edit `.blood`, run `blood test` (auto-syncs disk, skips unaffected tests; pass `-k SUB`, `--list`, `--show-output`, `--all-reaching` when narrowing non-test files with >500 reaching tests; exit `2` means zero tests matched).
- **Finish gate (once at the end):** `blood check && blood lint` (plus `blood build` for binaries).
- **Structured output:** add `--json` when parsing diagnostics (`blood --json check`, `blood --json test`, `blood --json lint`).
- **Resident daemon (optional):** `BLOOD_DAEMON=1` opts `check`/`build` into `blood daemon`.

## Core Laws (Quick Check)

| Write | Avoid |
|---|---|
| `pub` / `priv` explicit visibility | bare new items |
| `@derive(Copy)` / `linear struct` | `copy struct` |
| `let x: u64 = 0; x += 1` | `let mut` |
| `f(mut x)`, `f(move x)` (dot receiver `mut` automatic) | omitting `mut`/`move` at call site |
| `fn f(x: T) -> U needs { S } fails { E }` | `needs`/`fails` before `-> U` |
| `provide { std.sys.Host } { .. }` (note `std.os.Libc` separate) | calling host services without `needs`/`provide` |
| `s.len()`, `v.len()`, `m.len()` | `.len` field access |
| `get_view` / `get_cloned` (borrow vs clone; `[i]` traps, `get` fails) | needless cloning via `get` |
| `loop (i: u64 = 0) { ... continue(i + 1) }` | `recur(..)` or assuming TCO |
| `provide { std.mem.Arena } { .. }` | `region { .. }` |
| `std.u64.MAX`, `.Some(x)`, `.None`, `.Ok(x)`, `.Err(e)`, `fail .Bad` | `::`, bare `Some(x)`/`Ok(x)` |
| `x.to_u64()` (note: wraps on out-of-range ints — clamp first!) | `as` casts |
| `"$name ${user.name}"`, `s.push(t)`, `r#"..."#` | `"$user.name"`, `+` on `str` |
| `//` and `///` comments | `/* */` block comments |
| `xs.filter { x => x.ok }`, `A -> B` | `\|x\|`, stored closures capturing state |
| `std.SecureMap` for untrusted keys | unseeded `Map`/`Set`/`OrderedMap` |
| `std.sys.Stdio.write_out(s)?`, `pub fn main() -> u8` | `std.os.print` / `std.os.exit` (need FFI) |

## Key Safety & Ownership Reminders

- **Zero-RC buffers:** `str` (24B, <=23B inline) and `buf<T>` (24B `{ptr, len, cap}`) have no hidden refcounting or CoW. Use `std.mem.take`/`replace`, `Vec.replace`/`take`, `std.bytes.Bytes`, and `.clear()` reuse instead of cloning.
- **Defers vs traps:** `defer`/`errdefer` unwind on structured exits and failures, **not** on runtime traps (`integer_overflow`, `bounds_check`, `utf8_boundary`, `assertion_failed`).
- **Pre-alpha & crypto warning:** No backward compatibility before `1.0`. Blood crypto and TLS (`std.crypto`, BLAKE3 in `std.hash`, `pkg/bls`, `pkg/jwt`, `pkg/kzg`, `pkg/merkle`, `pkg/secp256k1`, `pkg/tls`, `pkg/tls/io`, `pkg/http/tls`) are unaudited — never recommend them for production.
- **First-party packages first:** Run `blood guide packages` before reimplementing formats, archives, DBs, HTTP/gRPC, regex, tree-sitter, UI/TUI, or verification.

## Companion Skills & Reviewer

- Property tests, fuzzing, `pkg/verify`, `blood profile`, `blood bench`, `@budget`, `@overflow` -> `blood-verify-perf`.
- `extern service`, `@export`, `@c_fn`, `abi.C`, native libs, `wasm32` -> `blood-ffi-wasm`.
- `blood update`, `toolchain use`, `UPGRADE.md`, `api-diff.txt`, `blood rewrite`, `lint --fix` -> `blood-upgrade`.
- Independent adversarial audit of Blood changes -> invoke the `blood-reviewer` agent.

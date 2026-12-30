---
name: blood-upgrade
description: Upgrading Blood projects across pre-alpha releases (v0.0.23→…→v0.0.28+). Use when updating the compiler, reading UPGRADE.md or to-*.blood recipes, updating package.lock, or running blood rewrite and lint --fix.
---

# Upgrading Blood Projects

Pre-alpha `0.x` (no back-compat). Exact order (`blood guide upgrading`):

1. **Compiler:** `blood update --check` (`0` current, **paused, or outside rollout**, `1` available, `2` error) → `blood update [--offline]` (`BLOOD_RELEASE_URL` overrides). Pin later with `blood toolchain use X.Y.Z` (Windows lacks `install`/auto-download/`default`; pre-bumping `toolchain:` requires `--from` in step 4).
2. **Notes & recipes:** read `~/.blood/toolchains/v<X.Y.Z>/share/migrations/{UPGRADE.md,api-diff.txt,to-*.blood}` (Windows: `%LOCALAPPDATA%\Programs\Blood\share\blood\migrations\`). Search `to-*.blood` recipes via `blood_probe.py --search TERM --scope refs`. Validate notes/diffs with `blood-dev ci api-diff --strict` and `blood-dev release-diff --check`.
3. **Lockfile:** `source: .Blood` locks strictly to `refs/tags/v<X.Y.Z>` (no `--tag`/`--branch`/`--rev`). Prefix `BLOOD_TOOLCHAIN=X.Y.Z` (or `local` to bypass min-pin checks before step 4): `BLOOD_TOOLCHAIN=X.Y.Z blood pkg update --dry-run` → `BLOOD_TOOLCHAIN=X.Y.Z blood pkg update && BLOOD_TOOLCHAIN=X.Y.Z blood pkg fetch [--offline]`. Commit `package.lock` (or use `--allow-dirty` in step 4).
4. **Rewrites (Linux/macOS live fs only; Windows exits `2`):** prefix `BLOOD_TOOLCHAIN=X.Y.Z` (or `local`) until `toolchain:` is bumped, or min-pin exits `2`. Run `BLOOD_TOOLCHAIN=X.Y.Z blood rewrite --list` first (never assume a pass is enabled; `flip-visibility` is disabled until cutover). Preview `BLOOD_TOOLCHAIN=X.Y.Z blood rewrite --to X.Y.Z [--from A.B.C] [--in DIR]...`, then `--apply` (loop across bridge releases; **`--to` bumps `toolchain:` unless `--in`**). **`--to` and `leading-dot` batch atomically; syntax-only `--pass`/`RULES.blood` commit per file.** Requires clean Git tree (or `--allow-dirty`). **Scope gap:** `rewrite` scans only the root package — also grep nested `examples/*`, `bench/*`, `conformance/*`, and CI tarball pins (`pinned-commits.json`, `.github/workflows/*.yml`).
5. **Autofix & verify:** `blood lint --fix --dry-run` → `blood lint --fix` (**no clean-tree guard**; **`--frozen` rejects `lint --fix` without `--dry-run`**; autofixes 4 rules: `redundant_self_copy`, `needless_clone`, `dead_provide_arena`, `needless_get_cloned`; skips `unmarked_copy`), then **`blood check` → `blood test` → `blood lint`** (+ `blood build`).

## `v0.0.27` → `v0.0.28` (`UPGRADE.md` + `to-0.0.28.blood`)

- **Run:** `blood pkg update` → `blood rewrite --to 0.0.28 --from 0.0.27` → `--apply`. Same store/cache/ABI as `0.0.27` (`CACHE_FORMAT` 47, `WIRE_VERSION` 33, `HOT_LEASE_UNWIND_ABI` 2).
- **Removed/replaced:** `crypto.openssl.{Sys,Live}` & `tls.openssl.{Sys,Live}` → `crypto.awslc.{Sys,Live}` & `tls.awslc.{Sys,Live}` via `Ffi.archives` (`awslc` `v5.19.0-1`; no `RsaPssPss*`; Argon2 enabled; PBKDF2 `> INT_MAX` → `InvalidParams`). Replace `Dep`/`Grant` before `pkg lock`.
- **Changed & behavior:** `ui.Input.Wheel` (`notch`, `page`), `ui.engine.Ephemera` (`wheel_kind`), `ui.engine.ScrollAt` (`wheel*`); `otel` sends `otel.USER_AGENT` (`OTel-OTLP-Exporter-blood/0.0.28`); `cli.report` exits `1` on non-`BrokenPipe` stdout errors; `--read-only-store` fetches `Ffi.archives` (`--frozen`/`--offline` stay offline); `banned_knob_name` (`lexicon`) adds `Ctx`/`Ctrl`/`Err` + `service`/`trait`/non-public; `std.Unsafe` allowed beside sibling providers; `std.ffi.{Ptr, MutPtr, CFn}` origin checked.

## `v0.0.26` → `v0.0.27` (`UPGRADE.md` + `to-0.0.27.blood`)

- **`Grant.source` order:** add `source: .Blood` or `.Git { url, path? }` to root `Grant`s (and `.Random` for `bsqlite`/`sql.sqlite`) **before** `BLOOD_TOOLCHAIN=local blood pkg update && blood rewrite --to 0.0.27 --from 0.0.26 --apply --allow-dirty` (`.blood-version` is manual). Versions: `CACHE_FORMAT` 47, `WIRE_VERSION` 33, `SIG_HASH_DOMAIN` `b2.sig.v17`, `hot_state_abi` v14, `HOT_LEASE_UNWIND_ABI` 2, `hot_box_tag` v2 (rebuild host+dylib together).
- **Breaking:** `tls.Tls` (+`open_server`/`accept`/`close_server`/`tls.Server`/`tls.Disabled`) & `crypto.Crypto` explicit in `needs` across `http`/`grpc`/`pg`/`sql.pg`/`redis`/`jwt`/`ui.terminal`; `http.ClientTls*` & `tls.UnauditedStore` removed (provide `tls.Unaudited` once at root/test). `bsqlite`/`sql.sqlite` add `.Random` + `std.sys.Random`. `http.FileOptions` adds `dotfiles: .Forbid` (use `.WellKnown` for `/.well-known`). `grpc` adds `Deflate`/`Zstd` (`186` B header budget); `mcp` raises cap to 16 MiB & `2026-07-28`. `std` repeat-fill requires `T: std.Clone`; `std.Box<T: ?Discard>`; owned `@interior_mut` & `fork` inner stateful `provide` rejected; `wasm32` retires instance on trap; `blood_repo` gates repo-only lint rules (`unwired_export` now checks `pkg/`).

## `v0.0.23` → `v0.0.26` Summary

- **`v0.0.25` → `v0.0.26`:** `--pass drop-batches`; `daemon`/`BLOOD_DAEMON*` removed (`#9314`); `audio` `caps: []`; `{ CONST: CONST }` pattern trap (`#7118`); `std.bytes.Writer`→`Vec<u8>`; `MmapAdvice`→`std.sys.AccessAdvice`; `bitmap.Dense`→`std.BitSet`; `pg.{Uuid,Bound}`→`std.*`; `Compression.None`→`Identity`; `std.Storable` on 13 generic fns; `otel.http` `.Stdio` cap; `log.otlp` removed, `ui.inbox*` removed; `wyhash`/SST v4 breaks.
- **`v0.0.23` → `v0.0.24` (`0.0.25` had no breaks):** `ui.motion.*`→`motion.*`, `http.{Pool,Fetch*}`→`http.Client.{Live,Reactor}` (`timeout=0` disables ceiling), `otel.{TraceId,SpanId}`→`std.log.*`, `http.TraceContext`→`std.log.SpanContext`, `vt.KITTY_*`→`ui.tokens.*`.

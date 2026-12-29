---
name: blood-upgrade
description: Upgrading Blood projects across pre-alpha releases (v0.0.23→v0.0.24→v0.0.25→v0.0.26+). Use when updating the compiler, reading UPGRADE.md or to-*.blood recipes, updating package.lock, or running blood rewrite and lint --fix.
---

# Upgrading Blood Projects

Pre-alpha `0.x` (no back-compat). Exact order (`blood guide upgrading`):

1. **Compiler:** `blood update --check` (`0` current, **paused, or outside rollout**, `1` available, `2` error) → `blood update [--offline]` (`BLOOD_RELEASE_URL` overrides). Pin later with `blood toolchain use X.Y.Z` (Windows lacks `install`/auto-download/`default`; pre-bumping `toolchain:` requires `--from` in step 4).
2. **Notes & recipes:** read `~/.blood/toolchains/v<X.Y.Z>/share/migrations/{UPGRADE.md,api-diff.txt,to-*.blood}` (Windows: `%LOCALAPPDATA%\Programs\Blood\share\blood\migrations\`). Search `to-*.blood` recipes via `blood_probe.py --search TERM --scope refs`. Validate notes/diffs with `blood-dev ci api-diff --strict` and `blood-dev release-diff --check`.
3. **Lockfile:** `source: .Blood` locks strictly to `refs/tags/v<X.Y.Z>` (no `--tag`/`--branch`/`--rev`). Prefix `BLOOD_TOOLCHAIN=X.Y.Z` (or `local` to bypass min-pin checks before step 4): `BLOOD_TOOLCHAIN=X.Y.Z blood pkg update --dry-run` → `BLOOD_TOOLCHAIN=X.Y.Z blood pkg update && BLOOD_TOOLCHAIN=X.Y.Z blood pkg fetch [--offline]`. Commit `package.lock` (or use `--allow-dirty` in step 4).
4. **Rewrites (Linux/macOS live fs only; Windows exits `2`):** prefix `BLOOD_TOOLCHAIN=X.Y.Z` (or `local`) until `toolchain:` is bumped, or min-pin exits `2`. Run `BLOOD_TOOLCHAIN=X.Y.Z blood rewrite --list` first (never assume a pass is enabled; `flip-visibility` is disabled until cutover). Preview `BLOOD_TOOLCHAIN=X.Y.Z blood rewrite --to X.Y.Z [--from A.B.C] [--in DIR]...`, then `--apply` (loop across bridge releases; **`--to` bumps `toolchain:` unless `--in`**). **`--to` and `leading-dot` batch atomically; syntax-only `--pass`/`RULES.blood` commit per file.** Requires clean Git tree (or `--allow-dirty`). **Scope gap:** `rewrite` scans only the root package — also grep nested `examples/*`, `bench/*`, `conformance/*`, and CI tarball pins (`pinned-commits.json`, `.github/workflows/*.yml`).
5. **Autofix & verify:** `blood lint --fix --dry-run` → `blood lint --fix` (**no clean-tree guard**; **`--frozen` rejects `lint --fix` without `--dry-run`**; autofixes 4 rules: `redundant_self_copy`, `needless_clone`, `dead_provide_arena`, `needless_get_cloned`; skips `unmarked_copy`), then **`blood check` → `blood test` → `blood lint`** (+ `blood build`).

## `v0.0.25` → `v0.0.26` Migration (`UPGRADE.md` + `to-0.0.26.blood`)

- **Run:** `BLOOD_TOOLCHAIN=0.0.26` (or `local`): `blood pkg update` → `blood pkg fetch` → `blood rewrite --to 0.0.26 --from 0.0.25` → `--apply` (`--allow-dirty` if dirty); new built-in pass `--pass drop-batches`. Versions: min pin `0.0.26`, `CACHE_FORMAT` 43, `WIRE_VERSION` 32, `FORM_VERSION` 5, `hot_state_abi` v13.
- **Manual `package.blood` edits:** add `otel.http` (`.Stdio` newly required for former `otel`-only callers; drop removed `log.otlp`; add direct `otel` dep if naming `otel.Header`, with no `Grant`); drop `caps: [.Fs]` from `audio`/`audio.sfx` (now `caps: []`); drop removed `ui.inbox` / removed `ui.inbox.darwin`.
- **Silent & format changes:** `{ CONST }` in struct/variant patterns (`match`, `is`, `let`, `catch`, `quote`) ALWAYS binds a local — write `{ CONST: CONST }` (`#7118`). `wyhash`/`WyHash` digests change on non-zero input; `kv` SST v4 rejects v3 (`Error.Corrupt`); `gpu` `CacheHeader` misses (`#9953`).
- **Removed tools/APIs:** removed `daemon` verb, `BLOOD_DAEMON*` env vars (`#9314`), and `blood-dev`'s `changelog` subcommand. Replaced/dropped: `std.bytes.Writer` → `Vec<u8>` (`#8654`), `MmapAdvice`/`FileAdvice` → `std.sys.AccessAdvice`, `gzip.Bits` → `std.compress.deflate.Bits`, `bitmap.Dense` → `std.BitSet`, `binfmt.{SpanCursor,ByteSink}` → `Reader`/`Vec<u8>`, `pg.{Uuid,Bound}` → `std.{Uuid,Bound}`, `Compression.None` → `Identity`, `walk.RawWalk` → `walk.Walk.next_raw` (`#9385`), `std.Storable` bounds on 13 generic fns (`Secret.from_mut`, `filter_map_fold`, `grpc`, `http`, `sql.each`, `ui.View`, `verify.Spec`), `ClientReactorCore` `submit_{open,read,close}` fail `ClientError` (`CloseMode`/`Close`, `submit_cancel` → `Cancel`, `#9927`).

## `v0.0.23` → `v0.0.24` → `v0.0.25` Highlights

- From `v0.0.23`, update deps first, then run `blood rewrite --to 0.0.24 --from 0.0.23` and `--apply` (no new breaking changes in `v0.0.25`).
- Key `to-0.0.24.blood` renames/removals (add new direct deps manually — `rewrite` does not edit `package.blood`):
  - `ui.motion.*` (34 items) → `motion.*`; `ui.render_plan.{Texture,Fence}` → `gpu.{ResourceId,Fence}` (`Leases` → `LeaseTracker`); `ui.web.Wakeup` → `ui.Wakeup`; `ui.srgb_u8_to_linear` → `color.from_srgb_u8`; `ui.engine.{I64_MAX,I64_MIN}` → `std.i64.{MAX,MIN}`.
  - `otel.{TraceId,SpanId}` → `std.log.{TraceId,SpanId}`; `otel.SpanContext` → `otel.TraceContext` (`TraceFlags` removed).
  - `http.TraceContext` → `std.log.SpanContext`; free `parse_traceparent` in `std.log` → `std.log.SpanContext.parse_traceparent`.
  - `vt.{KITTY_PLACEHOLDER,KITTY_DIACRITIC_COUNT,kitty_diacritic_index}` & `ui.terminal.KITTY_PLACEHOLDER_CP` → `ui.tokens.*`.
  - `http.{Pool,Fetch*}` removed → `http.Client.{Live,Reactor}` (**`timeout = 0` flip:** disables a phase ceiling instead of timing out immediately as `FetchRequest.timeout_ms = 0` did).
  - `image.png.{try_fast_inflate,build_gen_lit,...}` removed → `image.png.inflate_rows` / `inflate_rows_with_cap`.
- `v0.0.25` fixes: `#8143` (`test_caps` for `test_deps` derives), `#8147` (loop-body `view_escapes` regression), `#8352` (ThinLTO cold trap-section globals), `#8148` (cold-check perf), `#8367` (batched layout/header demands).

---
name: blood-ffi-wasm
description: Blood C/Obj-C FFI, extern service, @export/@c_fn, @objc_block, abi.* headers, native cdylib/staticlib/hot-reload dylib, and wasm32 targets. Use when interoperating with C, Obj-C, JS, or GPU shaders.
---

# Blood FFI, C ABI & WebAssembly

On demand: `blood guide ffi`, `blood guide packages`, or `blood_probe.py --search --deep-guides <term>`.

## Allowlist & Imports

- `extern service`, `@export`, `@c_fn`, `std.os.Libc` (not in `Host`) require manifest `ffi`: `Package { name: "foo", caps: [], ffi: Ffi { symbols: ["sym1"] } }` (or `.Some { value: Ffi { ... } }`); list Obj-C selectors, `"_Block_copy"` (`@objc_block`), and `"@indirect"` (unmatched by `*`). `Ffi.archives` pins per-target static archives (`0.0.27+`, e.g. `awslc`). Keep `std.Unsafe` local (`std.ffi.{Ptr, MutPtr, CFn}` origin checked on `0.0.28+`). Non-entry `provide` of raw `extern service` must be non-`@indirect` in enclosing `needs` (`0.0.27+`).
- Slices: `x: [T]` → `(ptr, size_t)`; **`@ptr x: [T]` is non-null `T *`** — use **`@ptr x: Option<[T]>`** when nullable (`NULL` = `.None`). Scalar out-params: `mut x: T` passes non-null `T *` (no `std.Unsafe`) for ints/floats/`bool`/fieldless `@repr(uN|iN)` enums (target-width `std.ffi.CSize` imports only). `@repr(C)` structs/`union`s (offset-0 write needs `std.Unsafe` if `priv`) & tagged enums: `s: S` → `const S *`, `mut s: S` → `S *`, `move s: S` → by value; `@repr(transparent)` by value unless `mut`.
- **Lifetime trap:** pin C-retained buffers with `defer keep(v)` (local `priv fn keep<T>(_v: T) {}`, not a `std` builtin). `CStr`: `c"..."` static; `from_str`/`from_bytes` need `Arena` (fail `Malformed` on NUL). Handles (`@objc`/`@objc_super`; `@objc_class` no `Option`; `@c_symbol`): `Option<H>` for nullable. `fails { std.os.Errno }` maps `< 0`.
- **`@objc_block("once"|"repeatable")`:** returns linear `objc.ObjcBlock` or `objc.OnceBlock` (no `fails`); release via `objc.block_release`/`once_block_release` with `objc.BlockRuntime`, `objc.DarwinBlockRuntime`, `objc.BlockSys` (`"once"` traps on reuse). Captures copyable values (`"once"` also moves owned; no borrows/`mut`/`linear`/pinned/atomics/align>16); may run off-thread.

## Exports, `abi.*` & Native Builds

- `@export("sym") pub fn f(...) -> R`: non-generic, no `fails`, `needs` only non-`@indirect` `extern service`s (uncalled `extern service` ops with non-C return shapes are rejected). Needs-free local-`ffi` roots can wire `provide { ... }` (not in fetched pkgs). **3 `@export` rules:** (1) only same-package `main`, tests, or needs-free exports may call it (share code via plain `fn`); (2) `[T]`/`mut [T]` allow `(NULL, 0)` empty, trap on `(NULL, n > 0)`; (3) no slice returns (use `Ptr<u8>` + `mut u32` or packed `u64`).
- Signal handlers: `@c_fn("sym", signal_safe: true)` (no `provide`/scopes/`@budget`).
- `NULL` for `CStr`/`Ptr`/`MutPtr`/struct traps on entry (incl. `wasm32`) — use `Option<...>`. Native `cdylib`/`staticlib` return `0` on trap: check `blood_last_trap_code()` immediately on same thread. Stateful exports (no mutable globals): store `std.Storable` state behind opaque `u64` via `std.hot.{try_box_new,try_box_new_shared,try_box_claim,try_box_take,try_box_put,try_box_drop,try_box_into_inner}` (native-only).
- **Two-phase sizing ABI:** return `-needed_bytes` when output buffer is too small; NUL-terminate error buffers sliced via `msg.floor_char_boundary(...)`. For images, prefer `image.probe` + `image.decode_into` (zero double buffer).
- `@derive(abi.C, Copy)` (`@repr(C)`/`@repr(C, uN|iN)`; also on non-generic `fn`/`extern service` → `C_for_<name>() -> str`, `_blood_abi_*`), `abi.Metal`, `abi.Wgsl`, `abi.Hlsl`, `abi.Swift`, `bind.Pack` (`binfmt` for LEB128).
- `blood build PKG --emit cdylib --emit-header out.h -o libfoo.so` (header declares `blood_thread_enter`/`blood_thread_leave`, `blood_last_trap_code`/`blood_last_trap_msg`, `blood_cdylib_last_trap`).
- `blood build PKG --emit staticlib --target ios-arm64 --rt-prefix NAME -o libfoo.a` — **Apple arm64 & Linux x86-64/arm64 (glibc/musl; not Android)** (unique `--rt-prefix` for 2+ libs). Apple: `{ios,maccatalyst,tvos,visionos,watchos}` + `-arm64`/`-sim-arm64` (no `maccatalyst-sim`). SDKs: `BLOOD_IOS_SDK`, `BLOOD_XROS_SIMULATOR_SDK`.
- Linker: Windows `-Wl,/SUBSYSTEM:WINDOWS`, `-Wl,/DELAYLOAD:<name>.dll` (bare ASCII `<= 64 B`, auto-links `delayimp`); macOS `-Wl,-rpath,@loader_path/lib`; **Linux `$ORIGIN` refused**. `--opt z` (size) vs `--opt 3`.
- Hot-reload (`hot_state_abi` v14, `HOT_LEASE_UNWIND_ABI` `2`, `hot_box_tag` v2 — rebuild host+dylib together): `blood build app.main --export-rt -o app` (ELF/Mach-O, no `--emit`) + `blood build app.tick --dev --emit dylib --state-type app.State -o tick.dylib` (`std.hot`). `--emit dylib` `@export` roots allow only non-`@indirect` `extern service` `needs` in `ffi`. `--symbols` adds debug info.

## WebAssembly

- `blood build app.main --target wasm32-wasip1 -o app.wasm` (`Stdio` only, `Tasks.width() == 1`; `Channel.recv` deadlocks → `recv_timeout`). **`--wasm-stack-size BYTES`** sets shadow stack (`0.0.27+`, default 1 MiB, max `4294901760`).
- **Zero-import `cdylib`:** `blood build PKG --target wasm32-unknown-unknown --emit cdylib` still needs `ffi: Ffi { symbols: [...] }` even under `caps: []`; exports `memory`. Omit `--allow-undefined`; keep `ld_flags: ["--export-memory"]` in Wasm-only pkgs. Verify: `blood_probe.py --check-wasm out.wasm --zero-imports --require-export SYM --max-bytes N --max-gzip-bytes N`.
- `BLOOD_WASM_LD` overrides linker; `BLOOD_CPU=-mno-simd128` (`generic` drops `-msimd128`).
- JS: `x >>> 0` (`u32`), `BigInt` (`u64`), refresh views after `memory.grow`, `blood_alloc(n, 16) >>> 0`/`blood_free(p, n)`, `__wasm_call_ctors()`. **Trap retires instance (`0.0.27+`):** re-entry (incl. `blood_alloc`/`blood_free`) re-traps — recreate instance; avoid unconditional `blood_free` in `finally`. **`bool` ABI asymmetry:** pass `0`/`1`.

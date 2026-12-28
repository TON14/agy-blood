---
name: blood-ffi-wasm
description: C/Objective-C FFI, extern service, @export, @c_fn, abi.C headers, native library builds (cdylib/staticlib/dylib hot-reload), and WebAssembly targets in Blood. Use when binding C libraries, exporting Blood functions, generating headers, auditing Ffi capability allowlists, or building wasm32 artifacts.
---

# Blood FFI, C ABI & WebAssembly

Read `blood guide ffi` and `blood guide packages` first to confirm exact current attributes and flags in the installed toolchain.

## 1. Capability Allowlist

- `extern service`, `@export`, `@c_fn`, and `std.os.Libc` require explicit `ffi: Ffi { symbols: [...] }` (exact names or trailing `*`) in `package.blood`.
- List Objective-C selectors/classes, `"_Block_copy"` for `@objc_block`, and `"@indirect"` when using indirect calls.
- Keep `std.Unsafe` strictly local and minimal (`std.ffi.{Ptr, MutPtr}` raw construction/deref/arithmetic).

## 2. Importing C (`extern service`)

- Slices: `x: [T]` / `mut x: [T]` pass `(ptr, size_t)`; `@ptr x: [T]` / `@ptr mut x: [T]` / `@ptr x: Option<[T]>` pass flat `T *` (`.None` is `NULL`).
- `@repr(C)` structs/enums: `s: S` passes `const S *`, `mut s: S` passes `S *`, `move s: S` passes by value; `@repr(transparent)` passes by value unless `mut`.
- **Lifetime trap:** Blood frees buffers after their last Blood use, even if C retained the pointer. Pin to block end with `defer keep(v)` where `priv fn keep<T>(_v: T) {}`.
- `std.ffi.CStr`: `c"..."` is static; `from_str`/`from_bytes` need `std.mem.Arena` and fail `std.Malformed` on embedded NUL.
- Handles: `@repr(transparent) struct H { priv raw: u64 }` — `NULL` traps unless wrapped in `Option<H>`.
- `fails { std.os.Errno }`: negative return raises `Errno`.
- `@objc_block("once"|"repeatable")`: linear 64-bit Darwin heap block; release with `objc.block_release` / `once_block_release`.

## 3. Exporting Blood (`@export`, `@c_fn`)

- `@export("sym") pub fn f(...) -> R`: non-generic, no `fails`, `needs` only non-`@indirect` `extern service`s.
- Signal handlers require `@c_fn` with `signal_safe: true`.
- `NULL` passed for `CStr`, `Ptr`, `MutPtr`, or struct traps on entry (including `wasm32`). Use `Option<std.ffi.Ptr<T>>` (or `MutPtr`/`CStr`) when C may pass `NULL`.
- Native `staticlib`/`cdylib` entries (except `signal_safe`) return zero on trap — always check `blood_last_trap_code()` immediately on the same thread (`0` = ok).
- Return buffers via `Ptr<u8>` + `mut u32` (or packed `u64`), not slices.

## 4. `abi.*`, `bind.Pack` & Native Builds

- `@repr(C)` structs/unions and `@repr(C, uN|iN)` payload enums support `@derive(abi.C, Copy)`; interop structs also support `abi.Metal`, `abi.Wgsl`, `abi.Hlsl`, and `abi.Swift` (`abi.c_header("TYPES_H", [...])` emits C11 declarations).
- `@derive(bind.Pack)` gives canonical unsigned varints and ZigZag signed varints (for LEB128 use `binfmt`).
- Shared library + header: `blood build PKG --emit cdylib --emit-header out.h -o libfoo.so`
- Static library (e.g. Apple/Linux): `blood build PKG --emit staticlib --target ios-arm64 -o libfoo.a` (use unique `--rt-prefix NAME` when linking 2+ Blood staticlibs).
- Hot-reload dylib: `blood build app.tick --dev --emit dylib --state-type app.State -o tick.dylib` (see `std.hot` lease ABI in `blood_probe.py --search std.hot`).
- Check `--emit-header` exports: `blood_thread_enter`/`leave`, `blood_last_trap_code`/`msg`, `blood_cdylib_last_trap`.

## 5. WebAssembly

- WASI: `blood build app.main --target wasm32-wasip1 -o app.wasm` (currently `std.sys.Stdio` only, single-threaded `Tasks.width() == 1`).
- Library/browser: `blood build PKG --target wasm32-unknown-unknown --emit cdylib` (`ld_flags: ["--allow-undefined", "--export-memory"]` in own package).
- SIMD128 is on by default (`BLOOD_CPU=-mno-simd128` disables).
- JS host rules: treat `u32` as unsigned (`x >>> 0`), `u64` as `BigInt`, refresh typed array views after `memory.grow`, allocate scratch via `blood_alloc(n, 16) >>> 0` / `blood_free(p, n)`, call `__wasm_call_ctors()` once if exported, pass `bool` as `0`/`1`.

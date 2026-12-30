---
name: blood-concurrency-io
description: Blood concurrency, async tasks, Shared/Mutex/Channel sync primitives, Poll/Uring/mmap, non-blocking sockets, compression, Bytes, portable SIMD, and SoA. Use when writing parallel code, networking, OS I/O, or SIMD kernels.
---

# Blood Concurrency, I/O, Bytes & SIMD

On demand: `blood guide concurrency`, `blood guide bytes`, `blood guide perf`, or `blood_probe.py --search --deep-guides <term>`.

## Concurrency & Sync

- `needs { std.tasks.Tasks }` (not in `std.sys.Host`); roots provide `PoolTasks` (pure `caps: []` libs testing `PoolTasks` need `test_caps: [.Scheduler]`).
- **Deterministic VM trap:** `std.tasks.Tasks.Deterministic` + `SimClock` **require `--engine vm`**; natively, forks run inline (first `race` arm can beat a shorter sleep) and `SimClock` stays at zero skipping sleeps.
- **Wasm/1T fallback:** check `std.tasks.Tasks.width() <= 1` and run inline with zero task overhead. Fine-grained `par_for_chunks_mut` can be slower than sequential; dedup overlapping views (DoS) and keep per-worker budgets.
- `scope { ... }`, `scope(max_concurrency = N)` (literal `N`; use `std.tasks.for_n_bounded` for runtime limit), `fork` → linear `Task<T, E>` (`join`/`join_ok`/`cancel`), `all`, `race`, `race_ok`, `std.tasks.{all_n,race_n_ok,for_n_unordered}`, `with_timeout(d)`.
- **Cancel traps:** `CancelToken`/`CancelSource` skips `Semaphore.acquire`/`Latch.wait` (use `_timeout`). Cancelled `Net`/`Unix` waits fail `IoKind.Other { code: std.os.ECANCELED }` **except inside `defer`/`errdefer`**.
- **Wasm trap:** cooperative single thread — `Channel.recv` waiting on a later task deadlocks even in `with_timeout`; use `recv_timeout`.
- Parallel (`std.tasks.*`, `needs { std.tasks.Tasks }`): `par_map`, `par_map_dynamic`, `par_for_chunks_mut` (`chunk_len == 0` traps). Sync (`std.sync.*`): `Atomic<T>`, `Mutex<T>` (re-entry traps), **`Shared<T>`** (linear RC: call `.share()` *inside* `fork`, never move outer linear `Shared` → `worker_violation`; `.with`/`.with_mutex`/`try_with_mutex` take `view Shared<Mutex<T>>` and forward `fails E`, unlocking while preserving mutations; consume via `release`/`release_atomic`/`release_mutex`/`release_with`/`release_mutex_with` or `try_unwrap`/`try_unwrap_mutex`/`try_unwrap_atomic`), `Channel`/`Sink` (linear MPMC: **`Channel.close`/`Sink.close` borrow** and keep the handle — still consume via `Channel.{release,close_drain,into_vec}` / `Sink.release`), `WaitFlag` (**non-linear**, call `.close()`), `wait_any`, `SingleFlight`, `IoSlot` (linear), `CachePadded<T>`/`@align(128)`, `std.MmapTable`, `std.SharedReadWriteMap` (`std.sys.mmap_shm_rw_fd`).
- **Stateful-layer linear cleanup:** `provide` auto-releases untaken `Shared`/`Mutex` `let` fields, NOT `Channel`/`Sink`/`Shared<linear T>`/`Shared<Mutex<linear T>>` — add `defer` with `release_with`/`release_mutex_with`, `Channel.{release,close_drain,into_vec}`, or `Sink.release` (`Channel.close` and `Sink.close` borrow!). On `0.0.27+`, `fork` rejects inner stateful/cleanup-bearing `provide` (detached workers reject cleanup-bearing stateless layers too), custom `Tasks.fork` layers cannot forward `job` to non-inlined helpers (`BirOp.Fork`), and `std.Box` accepts linear `<T: ?Discard>` (`into_inner`).

## Low-Level I/O & Bytes

- Kernel features: `std.sys.caps_snapshot()` (`Caps` not in `Host`), never OS versions. `std.sys.Poll` (`Poll.wait_timers`); Linux `std.sys.Uring.open` returns `.None` when blocked (fall back to `Poll`).
- Non-blocking sockets: `Net.connect_start`, `Net.{send_vectored2,sendfile}`, `Net.try_sendfile_os`. **`Net.send` trap:** partial send can fail `WouldBlock` without byte count — use **`send_from(fd, tx, from) -> u64`**. Test partial/EAGAIN loops with `std.sim.SimNet` (`SimNet.pair()` + `NetFaults`).
- Durability: `SyncMode.Stable` vs `.Ordered` (macOS `.Ordered` only orders). Mmap: `std.sys.Fs.{mmap_ro_os,mmap_ro_fd,mmap_shm_ro_fd}` vs free **`std.sys.mmap_shm_rw_fd`**.
- Gems: `std.sys.{AtomicFile,Fs.Lock,TimerHeap,HostTelemetry,ShBuilder,AccessAdvice}` (`HostTelemetry.Live` needs `std.os.Libc`); `std.os.filter` (needs `Libc`); `std.NonEmptyVec`.
- Bytes: `std.bytes.Bytes` (`new`, `with_capacity`, `from_vec(move v)`, `with_vec`, `push_byte`, `push_bytes`, `push_str`, `copy_from_slice`, `write_spare`, `consume`, `into_vec`, `into_str`, `into_str_lossy`, `zeroize`, `truncate_zeroize`, `push_hex_decoded`). **`Bytes.consume(count)` shifts remaining bytes and invalidates saved offsets/`Span`s!** Write bytes directly with `Vec<u8>` (`Vec.with_capacity_u8(cap)`, `push_byte`, `push_bytes`, `push_u{16,24,32,64}_{le,be}`, `put_u{16,24,32,64}_{le,be}`, `resize_u8`, `push_hex`). Also: `validate_utf8`, `std.bytes.Reader`, `std.bytes.{ByteSet,Hits,mask64*,SpareWriter}`, `bind.Pack`, `binfmt`, `std.compress` (`deflate.Bits`).

## Portable SIMD & `std.SoA`

- Vector types (`std.simd.*`): `f32x{2,4,8}`, `f64x{2,4}`, `f16x{2,4,8}`, `i32x{4,8,16}`, `u32x{4,8,16}`, `u64x{2,4,8}`, `i16x{8,16}`, `u16x16`, `i8x{16,32,64}`, `u8x{16,32,64}` (masks `boolx{2,4,8,16,32,64}`).
- Byte ops are methods on `u8x{16,32,64}` (not free `std.simd.*`): `load`/`store`, `load_slice`/`store_slice`, `load_tail`, `swizzle`, `alignr`, `wrapping_add`/`wrapping_sub`. Extra ops: `f32x4.{fma,clamp,to_f16,to_i32,to_u32}`, `u8x16.{udot,usdot,compress,in_range,to_ascii_lower}` (`u8x32`/`u8x64` lack `udot` — only `usdot`).
- Masks: **`boolx32.bitmask()` with `u8x32`** (prefer two `u8x32` on `x86-64-v3`; `boolx64.bitmask()` with `u8x64`). CPU probes (`std.cpu.*`): `has_aes`, `has_vaes`, `has_avx512_{v4,vbmi,vnni,vbmi2,bitalg}`; avoid `pdep`/`pext` on Zen 1/2. `@inline(never)` on large SIMD loops; `@derive(std.SoA)`.
- **NaN-swallowing trap:** `f32x4.min`/`max` lower to LLVM `minnum`/`maxnum` and swallow NaN — detect NaN/±Inf via `(x - x)` + `reduce_add`. On dedicated tuned-kernel files (`blood guide style`), add `// Kernel:`, `// Reference:`, `// Test:`.

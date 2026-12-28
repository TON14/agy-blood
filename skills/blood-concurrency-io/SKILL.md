---
name: blood-concurrency-io
description: Blood concurrency, async tasks, sync primitives, Poll/Uring/mmap, non-blocking sockets, compression, SIMD, and SoA. Use when writing parallel code, networking/OS I/O, or SIMD kernels.
---

# Blood Concurrency, I/O, Bytes & SIMD

On demand: `blood guide concurrency`, `blood guide bytes`, `blood guide perf`, or `blood_probe.py --search --deep-guides <term>`.

## Concurrency & Sync

- `needs { std.tasks.Tasks }` (not in `std.sys.Host`); roots provide `PoolTasks` (pure `caps: []` libs testing `PoolTasks` need `test_caps: [.Scheduler]`). Deterministic VM: `Tasks.Deterministic` + `SimClock` (`--engine vm`).
- **Wasm/1T fallback:** check `std.tasks.Tasks.width() <= 1` and run inline with zero task overhead. Fine-grained micro-work caveat: `par_for_chunks_mut` can be slower than sequential; dedup overlapping views (DoS) and keep per-worker budgets.
- `scope { ... }`, `scope(max_concurrency = N)` (`for_n_bounded`), `fork` → linear `Task<T, E>` (`join`/`join_ok`/`cancel`), `all`, `race`, `race_ok`, `std.tasks.{all_n,race_n_ok,for_n_unordered}`, `with_timeout(d)`.
- **Cancel traps:** `CancelToken`/`CancelSource` skips `Semaphore.acquire`/`Latch.wait` (use `_timeout`). Cancelled `Net`/`Unix` socket waits fail `IoKind.Other { code: std.os.ECANCELED }` **except inside `defer`/`errdefer`**.
- **Wasm trap:** cooperative single thread — `Channel.recv` waiting on a later task deadlocks even in `with_timeout`; use `recv_timeout`.
- Parallel/sync (`std.sync.*`): `par_map`, `par_map_dynamic`, `par_for_chunks_mut` (`chunk_len == 0` traps), `Atomic<T>`, `Mutex<T>` (re-entry traps), **`Shared<T>`** (linear RC: call `.share()` *inside* `fork`, never move outer linear `Shared` → `worker_violation`; `.with`/`.with_mutex`; consume via `release`/`release_atomic`/`release_mutex`/`release_with`/`release_mutex_with`), `Channel`/`Sink` (linear MPMC), `WaitFlag` (**non-linear**, call `.close()`), `wait_any`, `SingleFlight`, `IoSlot` (linear), `CachePadded<T>`/`@align(128)`, `std.MmapTable`, `std.SharedReadWriteMap` (`std.sys.mmap_shm_rw_fd`).
- **Stateful-layer linear cleanup:** `provide` auto-releases untaken `Shared`/`Mutex` `let` fields, NOT `Channel`/`Sink`/`Shared<linear T>`/`Shared<Mutex<linear T>>` — add `defer` with `release_with`/`release_mutex_with`/`close`.

## Low-Level I/O & Bytes

- Kernel features: `std.sys.caps_snapshot()` (`Caps` not in `Host`), never OS versions. `std.sys.Poll` (`Poll.wait_timers`); Linux `std.sys.Uring.open` returns `.None` when blocked (fall back to `Poll`).
- Non-blocking sockets: `Net.connect_start`, `Net.{send_vectored2,sendfile}`. **`Net.send` trap:** partial send can fail `WouldBlock` without byte count — use **`send_from(fd, tx, from) -> u64`**. Test partial/EAGAIN loops with `std.sim.SimNet` (`SimNet.pair()` + `NetFaults`).
- Durability: `SyncMode.Stable` vs `.Ordered` (macOS `.Ordered` only orders). Mmap: `std.sys.Fs.{mmap_ro_os,mmap_ro_fd,mmap_shm_ro_fd}` vs free **`std.sys.mmap_shm_rw_fd`**.
- Gems: `std.sys.{AtomicFile,Fs.Lock,TimerHeap,HostTelemetry,ShBuilder}` (`HostTelemetry` needs `Libc`, not in `Host`); `std.os.filter` (needs `Libc`).
- Bytes/SIMD: `std.bytes.Bytes` (`new`, `with_capacity`, `from_vec(move v)`, `push_byte`, `push_bytes`, `push_str`, `copy_from_slice`, `write_spare`, `consume`, `into_vec`, `into_str`), `validate_utf8`, `std.bytes.Reader`, `std.bytes.Writer`, `std.bytes.{ByteSet,Hits,mask64*,SpareWriter}`, `bind.Pack`, `binfmt`, `std.compress` (gzip/deflate/zstd).
- **Portable SIMD:** `std.simd.{f32x4,u32x4,i16x8,u8x16,u8x32}`, `load_slice`/`store_slice`, `load_tail`, `swizzle`, `alignr`, `wrapping_add`/`wrapping_sub`, `boolx16.bitmask` (prefer two `u8x32` on `x86-64-v3`; check `std.cpu.has_avx512_*()`; avoid `pdep`/`pext` on Zen 1/2), `@inline(never)` on large SIMD loops, `@derive(std.SoA)`. **NaN-swallowing trap:** `f32x4.min`/`max` lower to LLVM `minnum`/`maxnum` and swallow NaN — detect NaN/±Inf via `(x - x)` + `reduce_add`. Add a 3-line provenance header on SIMD kernels (`// Kernel:`, `// Reference:`, `// Test:`).

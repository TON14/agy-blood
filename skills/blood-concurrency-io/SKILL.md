---
name: blood-concurrency-io
description: Blood concurrency, async tasks, sync primitives, Poll/Uring/mmap, non-blocking sockets, compression, SIMD, and SoA. Use when writing parallel code, networking/OS I/O, or SIMD kernels.
---

# Blood Concurrency, I/O, Bytes & SIMD

On demand: `blood guide concurrency`, `blood guide bytes`, `blood guide perf`, or `blood_probe.py --search --deep-guides <term>`.

## Concurrency & Sync

- `needs { std.tasks.Tasks }` (not in `std.sys.Host`); roots provide `PoolTasks` (inline `width() == 1` on `wasm32`). Deterministic VM: `Tasks.Deterministic` + `SimClock` (`--engine vm`).
- `scope { ... }`, `scope(max_concurrency = N)` (runtime: `for_n_bounded`), `fork` → linear `Task<T, E>` (`join`/`join_ok`/`cancel`), `all`, `race`, `race_ok`, `with_timeout(d)`.
- **Cancel traps:** `CancelToken`/`CancelSource` skips `Semaphore.acquire`/`Latch.wait` (use `_timeout`). Cancelled `Net`/`Unix` socket waits fail `IoKind.Other { code: std.os.ECANCELED }` **except inside `defer`/`errdefer`**.
- **Wasm trap:** cooperative single thread — `Channel.recv` waiting on a later task deadlocks even in `with_timeout`; use `recv_timeout`.
- Parallel/sync (`std.sync.*`): `par_map`, `par_map_dynamic`, `par_for_chunks_mut` (`chunk_len == 0` traps), `Atomic<T>`, `Mutex<T>` (re-entry traps), **`Shared<T>`** (linear RC: call `.share()` *inside* `fork`, never move a linear outer `Shared` into `fork` → `worker_violation`; access via `.with { a => ... }` / `.with_mutex { m => ... }`; consume via `Shared.release` / `release_atomic` / `release_mutex`, no `.close()`), `Channel`/`Sink` (linear MPMC; close before join), `WaitFlag` (**non-linear**, call `.close()`), `SingleFlight`, `IoSlot` (linear), `CachePadded<T>`/`@align(128)`, `std.MmapTable`, `std.SharedReadWriteMap` (`mmap_shm_rw_fd`).

## Low-Level I/O & Bytes

- Kernel features: `std.sys.caps_snapshot()` (`Caps` not in `Host`), never OS versions. `std.sys.Poll`; Linux `std.sys.Uring.open` returns `.None` when blocked (fall back to `Poll`).
- Non-blocking sockets: `Net.connect_start`. **`Net.send` trap:** partial send can fail `WouldBlock` without byte count — use **`send_from(fd, tx, from) -> u64`**. Test partial/EAGAIN loops with `std.sim.SimNet` (`SimNet.pair()` + `Env.set_net_faults(NetFaults { ... })`) rather than hand-rolling custom `Net` layers (custom host layers also need `test_caps: [.Net]`).
- Durability: `SyncMode.Stable` vs `.Ordered` (macOS `.Ordered` only orders). Mmap: `Fs.mmap_ro_os`/`mmap_ro_fd` vs `mmap_shm_ro_fd`/`mmap_shm_rw_fd`.
- Gems: `std.sys.{AtomicFile,Fs.Lock,TimerHeap,HostTelemetry,ShBuilder}` (`HostTelemetry` needs `Libc`, not in `Host`); `std.os.filter` (needs `Libc`).
- Bytes/SIMD: `std.bytes.Bytes` (`new`, `with_capacity`, `from_vec(move v)`, `push_byte`, `push_bytes`, `push_str`, `copy_from_slice`, `write_spare`, `consume`, `into_vec`, `into_str` — no `from_slice`/`push`/`push_slice`/`as_slice`), `validate_utf8`, `std.bytes.Reader`, `std.bytes.Writer`, `std.bytes.{ByteSet,Hits,mask64*,SpareWriter}`, `bind.Pack` (varint/ZigZag), `binfmt` (LEB128), `std.compress` (gzip/deflate/zstd). `std.simd.*.load_slice`/`store_slice` (`u8x32` x2 on `x86-64-v3`, check `std.cpu.has_avx512_*()`, no `pdep`/`pext` on Zen 1/2), `@derive(std.SoA)`.

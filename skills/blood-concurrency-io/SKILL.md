---
name: blood-concurrency-io
description: Structured concurrency, parallel CPU work, atomics/mutex/channels, non-blocking I/O (Poll, io_uring, mmap, caps_snapshot), bytes/Reader/Writer, std.compress, SIMD, and SoA layout in Blood. Use when writing concurrent tasks, parallel loops, async/socket servers, binary parsers, compression, or low-level high-throughput data paths.
---

# Blood Concurrency, I/O, Bytes & SIMD

Read `blood guide concurrency`, `blood guide bytes`, and `blood guide perf` first; verify exact signatures with `blood map --sig 'std.tasks.*'`, `'std.sync.*'`, `'std.sys.*'`, `'std.bytes.*'`, `'std.compress.*'`, or `scripts/blood_probe.py --search <term>`.

## 1. Structured Concurrency

- Task code declares `needs { std.tasks.Tasks }`; roots (`main`/tests) provide `std.tasks.PoolTasks` (OS threads; inline `width() == 1` on `wasm32`).
- Determinism: `blood test --engine vm` runs `std.tasks.Tasks.Deterministic` + `std.tasks.SimClock` on virtual-time fibers (never assume identical fiber interleaving on native inline execution).
- Scopes & combinators:
  - `scope { ... }`, `scope(max_concurrency = N)` (integer literal; use `std.tasks.for_n_bounded` for runtime bounds).
  - `fork { expr }` -> linear `Task<T, E>` (`join`, `join_ok`, `cancel`).
  - `all { a(), b() }` (cancels siblings on failure), `race`, `race_ok` (first success), `with_timeout(d) { ... }` (`std.tasks.Timeout`).
  - Cancellation: `scope_token()` / `CancelToken` / `CancelSource` (note: does not wake `Semaphore.acquire` or `Latch.wait` — use `_timeout`).

## 2. Data Parallelism & Sync Primitives

- `std.tasks.Tasks.width()`, `par_map(items, f)`, `par_for(items, f)`, `par_map_dynamic(items, chunk_len, f)` (work-stealing), `par_for_chunks_mut(items, chunk_len, f)` (disjoint `mut` slices; `chunk_len == 0` traps).
- `std.sync.Atomic<T>` (inline `Portable + Shareable`), `std.sync.Mutex<T>` (inline linear zero-heap lock; re-entry traps), `std.sync.Shared<T>` (linear atomic-RC; call `x.share()` inside `fork`), `std.sync.Channel<T>` / `Sink<T>` (linear MPMC FIFO; close inputs before joining), `std.sync.WaitFlag`.
- False-sharing defense: pad hot cross-thread atomics with `@align(128)` or `std.sync.CachePadded<T>`.
- Shared mmap maps: `std.MmapTable` (read-only structured table) and `std.SharedReadWriteMap` (`std.sys.mmap_shm_rw_fd`).

## 3. Low-Level I/O & OS Capabilities

- **Check real kernel capabilities, never OS version numbers:** `std.sys.caps_snapshot()` (needs `std.sys.Caps`, which is NOT in `std.sys.Host`).
- Multiplexing: `std.sys.Poll` (`epoll` / `kqueue` / `WSAPoll`); on Linux, `std.sys.Uring.open` returns `.None` when `io_uring` is blocked — always fall back to `Poll`.
- Non-blocking sockets: `std.sys.Net.connect_start`.
- Durability: `std.os.SyncMode.Stable` vs `.Ordered` (on macOS `.Ordered` only orders writes).
- Mmap: `std.sys.Fs.mmap_ro_os` / `mmap_ro_fd` for immutable files; `std.sys.Fs.mmap_shm_ro_fd` / free fn `std.sys.mmap_shm_rw_fd` when another process may mutate the mapping.

## 4. Bytes, Framing, Compression & SIMD

- Accept `[u8]`, build in `std.bytes.Bytes` (`with_capacity`, `write_spare`, `push_bytes`, `consume`, `into_vec` zero-copy), validate UTF-8 via `std.bytes.validate_utf8` / `Bytes.into_str`.
- Zero-alloc cursor & writer: `std.bytes.Reader.new(src)` (`Copy`, overflow-safe `take`/`skip`) and `std.bytes.Writer` (`push_u{16,32,64}_{le,be}`, `push_hex`). For canonical varint/ZigZag use `bind.Pack`; for LEB128 use `binfmt`.
- Built-in compression: `std.compress` (gzip, deflate, zstd — check `blood_probe.py --search compress` before adding deps or reimplementing).
- SIMD & data layout: `std.simd.*.load_slice` / `store_slice` (on `x86-64-v3` prefer two `u8x32` with `boolx32.bitmask()` over `u8x64`; check `std.cpu.has_avx512_*()` before AVX-512 paths; avoid slow `pdep`/`pext` on Zen 1/2). Use `@derive(std.SoA)` to store struct fields in separate `Vec`s.

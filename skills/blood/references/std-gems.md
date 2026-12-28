# Blood `std`, `bind`, `cli` Gems & Attributes

Companion to `skills/blood/SKILL.md`. Query live signatures with `blood map --sig 'std.*'` or `blood_probe.py --search <term> --scope std`.

- **Containers:** `std.SecureMap` (HashDoS-safe), `std.OrderedMap`, `std.BTreeMap`, `std.BinaryHeap`, `std.SlotMap`, `std.VecDeque`, `std.BitSet`, `std.BitMatrix`, `std.Worklist`, `Vec.new_linear<T>()`, `Vec.push_linear`/`pop_linear`/`drain_with`/`append_move`/`find_index`/`retain`/`take`, `std.mem.Arena`, `std.mem.take`.
- **Types, JSON & I/O:** `std.NonZeroU64`, `std.NonMaxU64`, `std.Redacted<T>` (vs `linear std.crypto.Secret<T>` wipe), `std.bigint`, `std.url`, `std.uuid`, `std.mime`, `std.utf16`, `std.slice.sort_*`, `std.json.{Doc,Cursor,Pull,Framer,Writer,decode_secure_map}`, `std.io.{FdLineReader,StdoutWriter}`, `std.Log`, `std.compress`, `std.bytes.{Reader,Writer}`, `bind.Pack`, `cli.*`, `std.cpu`, `std.hot`.
- **Test fakes:** `std.r#test.TempDir`, `std.sys.MemFs()` (0-arg layer; owned `std.r#test.MemFs.new()`), `Clock.Test`/`Fixed`, `Env.Test`, `Stdio.Capture`, `Tasks.Deterministic`, `SimClock`.
- **Key attributes:** `@derive(Copy, Eq, Ord, Show, std.Json, std.JsonSchema, std.SoA, abi.C, abi.Metal, abi.Wgsl, abi.Hlsl, abi.Swift, bind.Pack)`, `@repr(C)`, `@repr(transparent)`, `@inline`, `@cold`, `@align`, `@budget`, `@overflow`, `@export`, `@c_fn`, `@ptr`, `@objc_block`, `@tag`, `@skip`, `@timeout`, `@target`.

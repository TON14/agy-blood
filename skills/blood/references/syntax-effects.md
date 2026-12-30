# Blood Syntax, Closures, Layers, Ownership & Contracts

Companion to `skills/blood/SKILL.md`. Verify edge cases live via `blood guide language`, `blood guide effects`, `blood guide ownership`, or `blood guide traps`.

## Closures & Headers

- Canonical syntax (`v0.0.17`+): brace closures and arrow types — `xs.filter { x => x.ok }`, `v.sort_by { a, b => b.n.cmp(a.n) }`, `A -> B` (read borrow, right-assoc), `() -> R`, `(A, B) -> R`, `(mut T) -> R`, `(move T) -> R`. Prefer over legacy `|x| ...` / `|T| -> R`.
- Explicit return type requires parens on parameters: `{ (x: T) -> R => body }`, `{ (x) -> R => body }`, `{ () -> R => body }`. `{ (x, y) => ... }` and `{ x -> R => ... }` are rejected.
- Zero-arg closures: `retry() { refresh() }` (trailing) or `{ => refresh() }` (arg position: `schedule({ => refresh() })`). Plain `{ refresh() }` is an eager block, and bare `retry { refresh() }` is rejected.
- **Header trap:** inside `if`, `while`, `match`, and `for` headers, parenthesize the callback or call — `if xs.any({ x => x > 0 }) { ... }` or `if (xs.any { x => x > 0 }) { ... }`. A newline before `{` does not attach a trailing closure.
- **Stored closures:** `fn(A) -> B` cannot capture, declare `needs`, or declare `fails`. Call a struct field via `let run = job.run; run(x)`. `from { ... }` then `fails E` bind to the rightmost `->` (`A -> B from { x } fails E`); unbraced `from x` stays on the enclosing `fn`.

## Patterns, Keywords, Types & Lender Elision

- **Silent pattern trap (#7118):** `{ CONST }` in struct/variant patterns (`match`, `is`, `let`, `catch`, `quote`) ALWAYS binds a local `CONST`, never a `const` or unit variant — write `{ CONST: CONST }`.
- **Scalar view peeling & `??`/`catch`/`for` (`v0.0.26`):** views of `()`, `bool`, int, and float peel in patterns, `??`, and `?` (`#9371`); `??` checks its fallback against the widened join type; postfix `tag"..." catch` wraps `finish()` in `?`; `for`-loop binder type annotations enforce viewness.
- **Language rejections (`v0.0.26`–`v0.0.28`):** bare `fails` naming a primitive or type param must be qualified; unconstrained `impl` params, phantom-generic derives, and invalid `@std.Name` (`std.NameAttrs { text: str }`) are rejected. Direct refs to packages not in `deps`/`test_deps` are rejected (`#8925`), deps on `<dir>/internal/*` outside `<dir>` are refused (`#8533`), and a depended-on member's `entry` is not a program root (`#8271`). **`v0.0.27`+:** repeat-fill constructors (`Vec.filled`, `NonEmptyVec.filled`, `Arena.filled`, `buf.filled`, `slice.new`) require `T: std.Clone`; implicit acquires/copies of owned `@interior_mut` / `RuntimeCell` are rejected; mutated literal/const owning locals promote to owned at the root local; `@deriver` outputs intersect external helper-cone capability ceilings; `fork` rejects inner stateful or cleanup-bearing `provide` layers (detached workers reject cleanup-bearing stateless layers too); non-entry `provide` of raw `extern service` must be non-`@indirect` in enclosing `needs`. **`v0.0.28`+:** typed C pointer checks require actual `std.ffi.{Ptr, MutPtr, CFn}` origin.
- **`std.Storable`:** borrow-free bound on 13 generic `std`/`pkg` fns (`Secret.from_mut`, `filter_map_fold`, `grpc`, `http`, `sql.each`, `ui.View`, `verify.Spec`); excludes capture-free `fn(...)`, `CancelToken`, `ScopeFrame`, `Task`, and `BorrowedFd`.
- **Rule P / P′:** sole named variant field sits at position 0 (`Option.Some(x)`, `.Ok(v)`, `.Err(e)`, `.Tick(n)`). Multi-field variants use braces (`.Note { tag: "ok" }`). Bare `Some(x)`/`None` fail as expressions (valid in `match`/`is`/`let ... else`).
- **No positional rest:** `Pt(a, ..)` is refused — write `Pt(a, _)`. `..` works only in braced patterns (`.Note { score, .. }`).
- **Legacy reserved words:** `region`, `recur`, and `test` remain keywords — escape identifiers as `r#region` / `r#recur` / `r#test`.
- **Call-site labeled struct shorthand:** trailing labels after positional args fill a single struct param (`list("ab", offset: 5)` ≡ `list("ab", .{ offset: 5 })`; labels never name params).
- **Structural marker traits & unsupported features:** `.clone()` is built in — never `@derive(Clone)` or write explicit `impl` blocks for `std.Clone`, `std.Copy`, `std.Discard`, `std.Portable`, `std.Shareable`, or `std.Storable`. No trait objects (`dyn` fails `unsupported_type` — use `enum`, `<T: Trait>`, or `service` + `layer`). `@interior_mut` is `std`/compiler-realm only; `@sealed` (planned marker for sealed traits/services) and `@deriver` are compiler/trait-author attrs.
- **Bodiless op lender elision:** on bodiless `trait` or non-foreign `service` ops, an explicit `from` row stays verbatim (empty `from` on a `view`/slice return is rejected). When omitted, a reference-returning op borrows nothing (0 candidates), the sole non-callable param (1 candidate), or the unique non-`move` `Self` param on a `trait` op; otherwise write `from { <param> }`.

## Pure-Library DI, `.None` & Middleware Order

- Services are open interfaces for pure code too (`needs { S }`; any package can define a `layer`).
- Optional layers / empty fakes can use `S.None` (or explicit no-op layers); parameterized layers take `view`/`move` state (`mut`: `layer_captures_borrow`) and may declare `fails`, typed `let` steps (`let vault: T = ...` — untyped `let` is rejected), and `defer`/`errdefer` (one direct non-generic call; `errdefer` cannot fail).
- `view str` cannot be interpolated directly in `"${v}"` (write via `Bytes`/slices, or own only when interpolation is required).
- **Middleware order & service defaults:** in one `provide`, Blood auto-sorts dependencies and drops stateful layers LIFO. Wrapping layers (`layer S.Wrap: S needs { S }`) stack left-to-right above the base regardless of base position — `provide { S.Live, S.Auth, S.Log }` puts `S.Log` closest to the body. Service ops support default parameter values (`v0.0.27+`), and `std.Unsafe` may sit beside sibling providers in the same `provide { ... }` block (`v0.0.28+`).
- **Forwarding layers:** `layer S.Wrap: S needs { S } { fn op(...) { ... } .. }` delegates omitted non-`priv` ops of a single non-foreign Blood service `S` to the outer `S` (never `priv` ops or `extern service` targets).

## Ownership, Linear, Views & Clone Ladder

- **Loop iteration modes:** `for x in xs` borrows, `for x in mut xs` mutates in place (mutating/aliasing `xs` inside the loop fails `aliased_loop_source`; read-only sources fail `cannot_mutate_immutable_borrow`), and `for x in move xs` consumes a `Vec`.
- `Option<linear T>` & `std.Box`: use `match move x` or `let .Some(v) = x else { return }` (`if x is .Some(v)` borrows unless `move x`). `std.Box` accepts linear types (`<T: ?Discard>`) with `std.Box.into_inner` (`v0.0.27+`). Note: non-`Copy` `Result` and some owned-enum payloads can still borrow under `match move`; read `Copy` fields into a `let` before moving the parent struct.
- Indexed slot recycling (`move v[i]` is forbidden): use `std.Vec.replace(mut v, i, move x)` / `std.Vec.take(mut v, i)` (`fails { std.NotFound }`), or `std.mem.replace(mut v[i], move x)` for infallible in-bounds indices / `linear` (`?Discard`) elements.
- Clone ladder: (1) `get_view`/`view_of()`/`: view str`, (2) `std.mem.{replace,swap,take}`, (3) `Vec.append_move`, (4) `Map.get_view`/`Map.push_entry`, (5) push + `truncate(saved)` scope guards, (6) `.to_owned()` (views) / `.to_vec()` (slices) / `.clone()` (owners, incl. `str`).
- Visibility & lint hygiene: bare `fn` is public (`unwired_export` flags test-only exports in binary pkgs — mark `priv fn`; sibling files in one `namespace` resolve free `priv fn`, not `priv fn Type.method`). Prefix cross-file assertion helpers with `assert`/`expect`/`check`/`verify` (`assertless_test`). **Do not stamp `// hand:` comments** on unavoidable clones.

## Contracts & Refined Types

- `requires cond` / `ensures { r => cond }` (`ensures {}` rejected): pure, total `bool` runtime entry/exit checks on free functions (**unsupported on trait/impl, service/layer, and intrinsic ops**). Feed the bounds prover and LLVM optimizer.
- Failing `requires` traps `requires_violation` (blaming caller); failing `ensures` (skipped on `fail`) traps `ensures_violation` (blaming callee). Assert contract/refinement traps on POSIX via `std.test.expect_trap_kind` (see `skills/blood-verify-perf/references/verify.md` §4).
- Refined types: `type Percent = u64 where self <= 100`. Path-guarded unsigned values prove statically; otherwise `Percent(n)` traps and `Percent.check(n)` returns `Option<Percent>`.

## `@derive(std.SoA)` Generated API

- Emits `{T}.SoA` with `priv std.Vec<F>` columns (sealed to `T`'s home namespace; refuses borrowed fields, `Field.may_borrow`), `{T}.SoA.View` (`view_of`/`view_of_mut`), `{T}.SoA.Ref` (`get_view`), `{T}.SoA.Iter` (`iter`/`next`), `push(move v)`, `pop() -> Option<T>`, `swap_remove(i) -> T fails { NotFound }`, `set(i, move v) fails { NotFound }`, `new`/`with_capacity`/`len`/`is_empty`/`reserve`/`clear`/`truncate`, and `Default`.

---
name: blood-ui-packages
description: Blood package/workspace manifests (package.blood, workspace.blood, batches, caps, blood pkg), code hygiene (blood-lint.json, blood lint --dead, blood map --hotspots/--smells/--deps, blood cache prune, blood lsp), and first-party pkg/* ecosystem routing (UI/TUI, formats, archives, DBs, networking, text, graphics, audio, systems). Use when designing modules, adding dependencies, configuring workspaces, or building UI/TUI/CLI/service apps in Blood.
---

# Blood Packages, Workspaces & First-Party Ecosystem

Read `blood guide packages`, `blood guide ui`, `blood guide style`, and `blood guide naming` first, and search live installed signatures with `python3 scripts/blood_probe.py --search <term> --scope pkg` (or `blood map --sig 'PKG.*'` after adding the dep).

## 1. Manifest (`package.blood`), Workspace and tests

- Minimal manifest: `Package { name: "app" }`; multi-member: `Workspace { members: ["app", "pkg/*"] }` (supports `grants`, `toolchain`).
- Explicit `batches`: `Batch { name: "tests", marks: [.Test, .Leaf], include: [...], exclude: [...] }`.
- Least privilege: keep `caps`, `grants`, `test_caps`, and `ffi.symbols` tight — never widen production caps just for tests.
- `blood pkg` commands: `add` (`--test`, `--path`, `--caps`, `--allow-ffi`, `--allow-callback`, `--tag`, `--branch`, `--rev`, `--hash`, `--dry-run`, `--offline`), `remove`, `update`, `lock`, `fetch`, `why`, `info`. No central registry: official packages lock to `refs/tags/v<X.Y.Z>`; publish libraries via Git tags.
- `blood new`: `--lib`, `--workspace`; `blood cache prune --max-gb N --dry-run`; `blood daemon start|stop|status|serve [--stdio]`.
- Environment variables: `BLOOD_TOOLCHAIN`, `BLOOD_TOOLCHAIN_AUTO`, `BLOOD_OFFLINE`, `BLOOD_PKG_CACHE`, `BLOOD_STD_STORE`, `BLOOD_DAEMON`, `BLOOD_CC`, `BLOOD_CPU`, `BLOOD_JOBS`, `BLOOD_THREADS`, `BLOOD_OBJ_CACHE`.

## 2. Project Hygiene & Tooling

- `blood-lint.json`: `allow`, `affine`, `lexicon` (`true` extends naming checks), `cache_keys`.
- Structural & dead-code checks: `blood map --deps`, `--hotspots`, `--smells`, `--outline`; `blood lint --dead [--entry NAME]...`; `blood show --callers` / `--expanded`.
- Maintenance & IDE: `blood cache prune [--max-gb N] [--dry-run]`; `blood daemon start|stop|status|serve`; `blood lsp` (editor Language Server).

## 3. First-Party `pkg/*` Ecosystem (Don't Reimplement!)

Run `blood guide packages` for the exact current list (some packages are marked `early`):

| Category | Packages (check `blood guide packages` + `blood_probe.py --search`) |
|---|---|
| Data formats | `arrow`, `cbor`, `config`, `csv`, `gguf`, `html`, `md`, `mermaid`, `msgpack`, `parquet`, `pdf`, `proto`, `proto.gen`, `semver`, `toml`, `xml`, `yaml` |
| Compression and archives | `brotli`, `lz4`, `snappy`, `tar`, `xz`, `zip` (gzip/deflate/zstd live in `std.compress`) |
| Databases | `bsqlite` (`cabi`), `kv`, `pg`, `redis`, `sql` (`sqlite`, `pg`) |
| Networking | `grpc`, `http` (1.1/2/SSE/WS), `http.h3`, `http.tls`, `jsonrpc`, `jwt` *(unaudited)*, `mcp`, `quic`, `tls`, `tls.io` *(unaudited)* |
| Text and search | `ansi`, `diff`, `fuzzy`, `grammar`, `regex`, `syntax`, `tree_sitter` |
| Collections and numbers | `bitmap`, `blas`, `cache`, `decimal`, `graph`, `kmeans`, `math`, `math.tex`, `pool`, `ratelimit`, `rational`, `schedule`, `sketch`, `trie`, `uint` |
| Cryptography *(unaudited!)* | `bls`, `kzg`, `merkle`, `secp256k1` — **not for production** |
| Interfaces | `ui` (macOS/Linux/Windows/iOS/Android/web), `ui.app`, `ui.desktop`, `ui.terminal`, `ui.android`, `ui.web`, `ui.{inbox,inbox.darwin,authority,doc,handoff,render_plan,tokens}`, `tui`, `terminal`, `vt`, `pty` |
| Graphics, audio and time | `audio` (`sfx`), `color`, `ffv1`, `flac`, `gpu`, `image` (`cabi`), `materials`, `motion`, `noise`, `shader` (WGSL), `svg`, `time`, `timeline` |
| Systems and testing | `abi`, `binfmt`, `blood_core` (`pkg/core`), `git`, `jni`, `log`, `log.otlp`, `lua`, `metrics`, `objc`, `otel`, `verify`, `walk`, `watch` (`cabi`) |

## 4. `pkg/ui` & `pkg/tui` Essentials

- Desktop: `ui.app.run` (1 window) or `ui.app.Runner` (multi-window); iOS/web use `ui.App<Msg>` + `ui.ios.Surface` / `ui.web.Surface`.
- Use inline closures for `on` callbacks that call `needs` functions (callback types cannot declare `needs`).
- Call `w.invalidate()` when updating state outside `on`.
- Terminal UI: `pkg/tui` + `tui.Runtime` over slab-free `pkg/terminal`; both `ui` and `tui` share `pkg/ui/tokens`.

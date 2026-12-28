# Blood Language Rules

Applies **only** when working with `.blood` files, `package.blood`, `workspace.blood`, or Blood diagnostics. Ignore in non-Blood workspaces.

- **Use live toolchain truth:** Never guess Blood syntax, CLI flags, or `std`/`pkg` APIs from Rust, Go, or TypeScript, and never fall back to web search or model memory on unfamiliar Blood errors/APIs. Query `blood guide <topic>`, `blood map --sig`, `blood show --docs`, or the plugin's `scripts/blood_probe.py --search TERM` / `--env` (scans live `std.sig`, `pkg.sig`, `blood --help-all`, and host perf/build tools).
- **Load the matching skill:** `blood` (core router), `blood-verify-perf` (testing, `pkg/verify`, `blood bench`/`profile`, `std.perf.stats`, `@budget`/`@overflow`), `blood-concurrency-io` (tasks, channels, `Poll`/`Uring`, `bytes`, `compress`, `simd`), `blood-ffi-wasm` (C/Obj-C, `abi.*`, `bind.Pack`, libs, `wasm32`), `blood-ui-packages` (manifests, `pkg/*`, UI/TUI, DB, net, formats), `blood-upgrade`.
- **Workflow:** Verify small incremental edits right away with `blood test` (auto-syncs disk, skips unaffected tests). Finish gate runs `blood check` + `blood lint` once at the end (plus `blood build` for binaries). Pass `--json` when parsing diagnostics.
- **Avoid reimplementing `std`/`pkg`:** Check `blood guide packages` and `blood_probe.py --search` before hand-rolling parsers, stats/ABBA harnesses, collections, compression, DBs, HTTP, regex, verification, or UI.
- **Pre-alpha safety:** No back-compat before `1.0`. Blood crypto and TLS (`std.crypto`, `std.hash` BLAKE3, `pkg/bls`, `pkg/jwt`, `pkg/kzg`, `pkg/merkle`, `pkg/secp256k1`, `pkg/tls`, `pkg/tls/io`, `pkg/http/tls`) are unaudited — flag them as not for production.

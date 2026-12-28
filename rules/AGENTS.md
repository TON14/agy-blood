# Blood Language Rules

Applies **only** when working with `.blood` files, `package.blood`, `workspace.blood`, or Blood diagnostics. Ignore in non-Blood workspaces.

- **Use live toolchain truth:** Never guess Blood syntax or `std`/`pkg` APIs from Rust, Go, or TypeScript. Query `blood guide <topic>`, `blood map --sig`, `blood show --docs`, or the active toolchain's `share/skill/SKILL.md`. Activate the `blood` skill (and `blood-verify-perf`, `blood-ffi-wasm`, or `blood-upgrade` when relevant).
- **Workflow:** Inner loop runs `blood test` (auto-syncs disk and skips unaffected tests). Finish gate runs `blood check` + `blood lint` once at the end (plus `blood build` for binaries). Pass `--json` when parsing diagnostics.
- **Avoid reimplementing first-party packages:** Check `blood guide packages` (`pkg/bsqlite`, `pkg/http`, `pkg/toml`, `pkg/csv`, `pkg/regex`, `pkg/verify`, `pkg/ui`, etc.) before hand-rolling libraries.
- **Pre-alpha safety:** Blood has no back-compat guarantee before `1.0`. Cryptography and TLS (`std.crypto`, `std.hash` BLAKE3, `pkg/bls`, `pkg/jwt`, `pkg/kzg`, `pkg/merkle`, `pkg/secp256k1`, `pkg/tls`, `pkg/tls/io`, `pkg/http/tls`) are unaudited — flag them as not for production.

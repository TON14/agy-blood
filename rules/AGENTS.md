# Blood Language Rules

Applies **only** to `.blood`, `package.blood`, `workspace.blood`, or Blood diagnostics. Ignore elsewhere.

- **Live toolchain truth:** Never guess Blood syntax, flags, or `std`/`pkg` APIs from Rust/Go/TS, web search, or memory. Query `blood guide <topic>`, `blood map --sig`, `blood show --docs`, or the `blood_probe.py` path injected at session start (`--sig SYM...`, `--search [--scope refs|examples] [--deep-guides]`, `--examples [Q]`, `--explain [CODE]`, `--callers SYM`, `--env`, `--doctor`, `--gate`, `--health`, `--lsp diagnostics|folding|hover|def|doc-symbols|ws-symbols|capabilities`, `--check-wasm`, `--review-pack`).
- **Workflow:** Iterate single tests/bodies with `blood test` (`--dev` default; `blood run` also defaults `--dev`; `--update` may mutate sources). Run `blood check` first for type/API/new-file/upgrade/`main()`/`caps` edits or before `--read-only-store`. Finish gate: `blood check && blood lint` (+ `blood build`, `--release` default). Use `--format=compact` on green runs; `--json` parses diagnostics (not `run`/`lsp`).
- **Reuse `std`/`pkg`:** Check `blood guide packages` and `blood_probe.py --search` before hand-rolling parsers, stats/ABBA harnesses, collections, compression, DBs, HTTP, regex, verification, or UI.
- **Pre-alpha safety:** No back-compat before `1.0`. Blood crypto/TLS (`std.crypto`, `std.hash` BLAKE3, `pkg/crypto`, `pkg/crypto/openssl`, `pkg/bls`, `pkg/jwt`, `pkg/kzg`, `pkg/merkle`, `pkg/secp256k1`, `pkg/tls`, `pkg/tls/io`, `pkg/tls/openssl`, `pkg/http/tls`, `pkg/quic`, `pkg/http/h3`) are unaudited — not for production.

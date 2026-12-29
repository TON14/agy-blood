# Developing `agy-blood`

Repo-level workflow for maintainers and coding agents (NOT bundled into the plugin; user-facing plugin rules live in `rules/AGENTS.md`).

## Invariants

- **Live toolchain truth:** Every Blood syntax rule, CLI flag, `blood-dev` subcommand, `std.*`/`pkg/*` signature, and `linear` handle in `rules/`, `skills/`, `agents/`, and `evals/` must match the live installed Blood toolchain (`blood`, `blood-dev`, `share/skill/{std.sig,pkg.sig}`).
- **Budgets:** Keep `rules/AGENTS.md < 2048 B` and every `skills/*/SKILL.md < 6000 B`. Keep the 6 cohesive skills; place deep recipes in `references/`.
- **Cache isolation:** Unit tests invoking `blood_probe.py` with fake binaries must inherit `_IsolatedCacheTestCase` (`XDG_CACHE_HOME` / `PLUGIN_DATA` redirected to a temp dir) and preserve Windows system env vars (`_with_win_sys_env`).
- **Pre-alpha safety:** Never weaken `blood_guard.py` or `evals/grade.py` checks to hide regressions.

## Mandatory Release Cycle

1. **Test & audit locally:**
   ```sh
   python3 -m unittest discover -s tests -q
   python3 tests/audit_coverage.py
   python3 -B evals/grade.py --selftest
   agy plugin validate --strict .
   ```
2. **Eval before shipping behavior changes:** Run live isolated task trials (and full paired ABBA via `evals/run_ab.py` when headless `agy -p` is authenticated). Inspect transcripts for wasted `--search` loops and command errors.
3. **Version, commit, tag, push:** Use `<blood-version>-<plugin-version>` (e.g., `0.0.26-0.11.0`, matching `evals/tasks.json`'s `toolchain`). Bump `plugin.json`, `README.md`, and `tests/test_plugin.py` together; commit on `main`, create annotated tag `v<blood-ver>-<plugin-ver>`, and push `origin main v<blood-ver>-<plugin-ver>`.
4. **Sync local installs:** Mirror repo (excluding `.git`, `__pycache__`, `*.pyc`) into `~/.gemini/config/plugins/agy-blood` (exact) and any workspace copy (keeping workspace `disabled: false`), then verify `agy plugin list` reports the new version.
5. **Verify 3-OS CI & publish release:** Confirm `ubuntu-latest`, `macos-latest`, and `windows-latest` pass on GitHub Actions (`gh run list --repo TON14/agy-blood`), then publish the GitHub Release (`gh release create vX.Y.Z --generate-notes`).

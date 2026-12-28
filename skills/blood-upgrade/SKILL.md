---
name: blood-upgrade
description: Upgrade a Blood project across pre-alpha compiler releases using blood update, blood toolchain, live share/migrations/{UPGRADE.md,api-diff.txt}, blood pkg update, blood rewrite, and blood lint --fix. Use whenever bumping a Blood toolchain pin or fixing upgrade breakages.
---

# Upgrading Blood Projects

Blood is pre-alpha with no backward compatibility before `1.0`. Follow the exact order below (verify live details via `blood guide upgrading`):

1. **Compiler & pin:**
   - `blood update --check` (`0` current/no rollout, `1` available, `2` error) -> `blood update` (POSIX; manages `~/.blood/toolchains/`).
   - Pin via `blood toolchain use X.Y.Z` (no `v` prefix). Note: Windows lacks `toolchain install`, auto-download, and `default` — use `install.ps1` steps.
   - If bumping `toolchain:` *before* running `blood rewrite --to`, pass `--from <old>` in step 4.
2. **Read live migration notes first:**
   - POSIX: `~/.blood/toolchains/v<X.Y.Z>/share/migrations/{UPGRADE.md,api-diff.txt,to-*.blood}`
   - Windows: `%LOCALAPPDATA%\Programs\Blood\share\blood\migrations\`
   - Refresh any copied `share/skill/` artifacts if the repo maintains local copies (this plugin reads live from the toolchain).
3. **Update package lockfile:**
   - `source: .Blood` locks to `refs/tags/v<X.Y.Z>`.
   - Preview with `blood pkg update --dry-run`, apply with `blood pkg update`, verify with `blood pkg fetch` (or `--frozen`).
   - If manifest still pins an older version, prefix `BLOOD_TOOLCHAIN=X.Y.Z`.
4. **Apply rewrites (preview first):**
   - `blood rewrite --list` shows idempotent built-in passes (`namespace-semicolon`, `explicit-visibility`, `bare-match-variant`, `leading-dot`, `callable-type`, `attribute-syntax`).
   - Preview `blood rewrite --to X.Y.Z` (or `--from A.B.C`), inspect diff, then `--apply` on a clean Git tree (or `--allow-dirty` if explicitly intended).
   - Custom migration file: `blood rewrite RULES.blood --from A.B.C --apply`.
   - Note: `flip-visibility` is disabled/reserved — do not invoke it.
5. **Safe lint autofixes & full verification:**
   - Preview `blood lint --fix --dry-run`, then `blood lint --fix` (4 autofixable rules: `redundant_self_copy`, `needless_clone`, `dead_provide_arena`, `needless_get_cloned`; never edits `unmarked_copy`).
   - Finish gate: `blood test` -> `blood check` -> `blood lint` (+ `blood build` for binaries).

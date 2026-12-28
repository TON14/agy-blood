---
name: blood-upgrade
description: Upgrading Blood projects across pre-alpha releases. Use when updating the compiler, reading migration notes, updating package.lock, or running blood rewrite and lint --fix.
---

# Upgrading Blood Projects

Pre-alpha `0.x` (no back-compat). Exact order (`blood guide upgrading`):

1. **Compiler:** `blood update --check` (`0` current, **paused, or outside rollout**, `1` available, `2` error) → `blood update [--offline]` (`BLOOD_RELEASE_URL` overrides). Pin later with `blood toolchain use X.Y.Z` (Windows lacks `install`/auto-download/`default`; pre-bumping `toolchain:` requires `--from` in step 4).
2. **Notes:** read `~/.blood/toolchains/v<X.Y.Z>/share/migrations/{UPGRADE.md,api-diff.txt,to-*.blood}` (Windows: `%LOCALAPPDATA%\Programs\Blood\share\blood\migrations\`).
3. **Lockfile:** `BLOOD_TOOLCHAIN=X.Y.Z blood pkg update --dry-run` → `BLOOD_TOOLCHAIN=X.Y.Z blood pkg update && blood pkg fetch [--offline]`. Commit `package.lock` (or use `--allow-dirty` in step 4).
4. **Rewrites:** run `blood rewrite --list` first to see live enabled passes (never assume a pass is enabled; e.g., `flip-visibility` is a reserved cutover pass — do not run it unless live `blood rewrite --list` lists it). Preview `blood rewrite --to X.Y.Z [--from A.B.C] [--in DIR]...`, then `--apply` (loop across bridge releases; **`--to` bumps `toolchain:` unless `--in`**). **`--to` and `leading-dot` batch atomically; syntax-only `--pass`/`RULES.blood` commit per file.** Requires clean Git tree (or `--allow-dirty`).
5. **Autofix & verify:** `blood lint --fix --dry-run` → `blood lint --fix` (**no clean-tree guard**; 4 rules, skips `unmarked_copy`), then **`blood check` → `blood test` → `blood lint`** (+ `blood build`).

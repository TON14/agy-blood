#!/usr/bin/env python3
"""Opt-in Stop hook for Blood workspaces (disabled by default in hooks.json).

Runs `blood --json check` once on normal turn completion (NO_TOOL_CALL) when
`continuationActive` is false and at least one `.blood` file is modified,
deleted, renamed, or untracked according to git (including inside untracked
directories). Fails open ({"decision": "allow"}) on any missing tool or error
so it never traps the agent loop.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

MAX_DIAGS = 8
HOOK_BUDGET_SECS = 24.0
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    "_oracles",
    ".blood",
}
ALLOW_OUT = {"decision": "allow"}


def safe_home() -> Path | None:
    try:
        return Path.home()
    except RuntimeError:
        return None


def locate_blood() -> Path | None:
    which = shutil.which("blood")
    if which:
        return Path(which)
    home = safe_home()
    if home is not None:
        fallback = home / ".blood" / "bin" / "blood"
        if fallback.is_file() and os.access(fallback, os.X_OK):
            return fallback
    win_local = os.environ.get("LOCALAPPDATA")
    if win_local:
        cand = Path(win_local) / "Programs" / "Blood" / "bin" / "blood.exe"
        if cand.is_file():
            return cand
    return None


def find_manifest_roots(candidates: list[Path]) -> list[Path]:
    roots: list[Path] = []
    seen: set[Path] = set()

    def add(path: Path) -> None:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            roots.append(resolved)

    for base in candidates:
        if not base.is_dir():
            continue
        if (base / "workspace.blood").is_file() or (base / "package.blood").is_file():
            add(base)
            continue
        try:
            children = sorted(base.iterdir())
        except OSError:
            continue
        for child in children:
            if not child.is_dir() or child.name in SKIP_DIRS or child.name.startswith("."):
                continue
            if (child / "workspace.blood").is_file() or (child / "package.blood").is_file():
                add(child)
    return roots


def dirty_blood_files(root: Path, timeout: float) -> bool:
    if timeout <= 0.2:
        return False
    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain=v1", "-z", "-uall", "--", "."],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=min(timeout, 3.0),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if proc.returncode != 0:
        return False

    entries = proc.stdout.split("\0")
    i = 0
    while i < len(entries):
        entry = entries[i]
        i += 1
        if len(entry) < 4:
            continue
        xy = entry[:2]
        path1 = entry[3:]
        if path1.endswith(".blood"):
            return True
        # Renames (R) and copies (C) in -z format emit the source path next.
        if "R" in xy or "C" in xy:
            if i < len(entries):
                path2 = entries[i]
                i += 1
                if path2.endswith(".blood"):
                    return True
    return False


def format_diagnostics(raw_stdout: str, raw_stderr: str) -> str:
    try:
        data = json.loads(raw_stdout)
    except json.JSONDecodeError:
        snippet = (raw_stderr or raw_stdout).strip().splitlines()
        return "\n".join(snippet[:MAX_DIAGS]) or "blood check failed (unparseable output)"

    if not isinstance(data, dict):
        return (raw_stderr or raw_stdout).strip()[:600] or "blood check reported ok=false"

    diags = data.get("diagnostics") or data.get("errors") or []
    if not isinstance(diags, list) or not diags:
        if isinstance(data.get("error"), str) or isinstance(data.get("message"), str):
            err = data.get("error") or "error"
            msg = data.get("message") or "blood check reported ok=false"
            return f"- [{err}] {msg}"
        return (raw_stderr or raw_stdout).strip()[:600] or "blood check reported ok=false"

    lines: list[str] = []
    for d in diags[:MAX_DIAGS]:
        if isinstance(d, dict):
            code = d.get("code") or d.get("kind") or "error"
            msg = d.get("message") or d.get("summary") or json.dumps(d)
            loc = d.get("file") or d.get("path") or ""
            line_no = d.get("line")
            where = (
                f"{loc}:{line_no}: "
                if (loc and line_no is not None)
                else (f"{loc}: " if loc else "")
            )
            lines.append(f"- {where}[{code}] {msg}")
        else:
            lines.append(f"- {d}")
    if len(diags) > MAX_DIAGS:
        lines.append(f"- (+{len(diags) - MAX_DIAGS} more diagnostics)")
    return "\n".join(lines)


def check_workspace(payload: dict) -> dict:
    if payload.get("continuationActive"):
        return ALLOW_OUT
    if payload.get("terminationReason") != "NO_TOOL_CALL":
        return ALLOW_OUT

    blood_bin = locate_blood()
    if blood_bin is None:
        return ALLOW_OUT

    candidates: list[Path] = []
    if isinstance(payload.get("cwd"), str):
        candidates.append(Path(payload["cwd"]))
    for p in payload.get("workspacePaths") or []:
        if isinstance(p, str):
            candidates.append(Path(p))

    deadline = time.monotonic() + HOOK_BUDGET_SECS
    failures: list[str] = []
    for root in find_manifest_roots(candidates):
        remaining = deadline - time.monotonic()
        if remaining < 1.0:
            break
        if not dirty_blood_files(root, remaining):
            continue
        remaining = deadline - time.monotonic()
        if remaining < 1.0:
            break
        try:
            proc = subprocess.run(
                [str(blood_bin), "--json", "check"],
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=remaining,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        ok = proc.returncode == 0
        if ok:
            try:
                parsed = json.loads(proc.stdout)
                if isinstance(parsed, dict) and parsed.get("ok") is False:
                    ok = False
            except json.JSONDecodeError:
                pass
        if not ok:
            summary = format_diagnostics(proc.stdout, proc.stderr)
            failures.append(f"{root.name}:\n{summary}")

    if not failures:
        return ALLOW_OUT

    reason = (
        "Blood files changed and `blood --json check` failed:\n"
        + "\n\n".join(failures)
        + "\nFix these diagnostics and re-run `blood check` (and `blood lint` if finishing)."
    )
    return {"decision": "continue", "reason": reason}


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        print(json.dumps(ALLOW_OUT))
        return 0
    if not isinstance(payload, dict):
        print(json.dumps(ALLOW_OUT))
        return 0
    try:
        print(json.dumps(check_workspace(payload)))
    except Exception:
        print(json.dumps(ALLOW_OUT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

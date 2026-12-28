#!/usr/bin/env python3
"""Opt-in Stop hook for Blood workspaces (disabled by default in hooks.json).

Runs `blood --json check` once on normal turn completion (NO_TOOL_CALL) when
`continuationActive` is false and at least one `.blood` file is modified,
deleted, renamed, or untracked according to git (including inside untracked
directories). When `BLOOD_FINISH_LINT=1` is set and `check` passes, also runs
`blood --json lint` within the remaining hook time budget. Fails open
({"decision": "allow"}) on any missing tool or error so it never traps the agent loop.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

MAX_DIAGS = 8
HOOK_BUDGET_SECS = 24.0
ALLOW_OUT = {"decision": "allow"}
_PROBE_CACHE: object | None = None
_PROBE_FAILED = False


def _load_blood_probe():
    """Load sibling scripts/blood_probe.py without mutating sys.path or sys.modules."""
    global _PROBE_CACHE, _PROBE_FAILED
    if _PROBE_CACHE is not None:
        return _PROBE_CACHE
    if _PROBE_FAILED:
        return None
    try:
        probe_path = Path(__file__).resolve().parent.parent / "scripts" / "blood_probe.py"
        spec = importlib.util.spec_from_file_location("_agy_blood_probe_stop", probe_path)
        if spec is None or spec.loader is None:
            _PROBE_FAILED = True
            return None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _PROBE_CACHE = mod
        return mod
    except Exception:
        _PROBE_FAILED = True
        return None


def find_manifest_roots(candidates: list[Path], probe) -> list[Path]:
    roots: list[Path] = []
    seen: set[Path] = set()

    def add(path: Path) -> None:
        try:
            resolved = path.resolve()
        except OSError:
            return
        if resolved not in seen:
            seen.add(resolved)
            roots.append(resolved)

    for base in candidates:
        if not probe.safe_is_dir(base):
            continue
        if probe.safe_is_file(base / "workspace.blood") or probe.safe_is_file(base / "package.blood"):
            add(base)
            continue
        try:
            children = sorted(base.iterdir())
        except OSError:
            continue
        for child in children:
            if not probe.safe_is_dir(child) or child.name in probe.SKIP_DIRS or child.name.startswith("."):
                continue
            if probe.safe_is_file(child / "workspace.blood") or probe.safe_is_file(child / "package.blood"):
                add(child)
    workspace_roots = {r for r in roots if probe.safe_is_file(r / "workspace.blood")}
    return [r for r in roots if not any(anc in workspace_roots for anc in r.parents)]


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


def format_diagnostics(
    raw_stdout: str,
    raw_stderr: str,
    list_keys: tuple[str, ...] = ("diagnostics", "errors"),
    label: str = "blood check",
) -> str:
    try:
        data = json.loads(raw_stdout)
    except json.JSONDecodeError:
        snippet = (raw_stderr or raw_stdout).strip().splitlines()
        return "\n".join(snippet[:MAX_DIAGS]) or f"{label} failed (unparseable output)"

    if not isinstance(data, dict):
        return (raw_stderr or raw_stdout).strip()[:600] or f"{label} reported ok=false"

    diags: list = []
    for key in list_keys:
        cand = data.get(key)
        if isinstance(cand, list) and cand:
            diags = cand
            break
    if not diags:
        if isinstance(data.get("error"), str) or isinstance(data.get("message"), str):
            err = data.get("error") or "error"
            msg = data.get("message") or f"{label} reported ok=false"
            return f"- [{err}] {msg}"
        return (raw_stderr or raw_stdout).strip()[:600] or f"{label} reported ok=false"

    lines: list[str] = []
    for d in diags[:MAX_DIAGS]:
        if isinstance(d, dict):
            code = d.get("code") or d.get("rule") or d.get("kind") or d.get("severity") or "error"
            msg = d.get("message") or d.get("summary") or json.dumps(d)
            span = d.get("span") if isinstance(d.get("span"), dict) else {}
            loc = d.get("file") or d.get("path") or span.get("file") or ""
            line_no = d.get("line") if d.get("line") is not None else span.get("line")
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

    probe = _load_blood_probe()
    if probe is None:
        return ALLOW_OUT
    blood_bin = probe.locate_blood()
    if blood_bin is None:
        return ALLOW_OUT

    candidates: list[Path] = []
    if isinstance(payload.get("cwd"), str):
        candidates.append(Path(payload["cwd"]))
    for p in payload.get("workspacePaths") or []:
        if isinstance(p, str):
            candidates.append(Path(p))

    run_lint = os.environ.get("BLOOD_FINISH_LINT") == "1"
    deadline = time.monotonic() + HOOK_BUDGET_SECS
    failures: list[str] = []
    check_failed = False
    lint_failed = False
    for root in find_manifest_roots(candidates, probe):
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
            check_failed = True
            summary = format_diagnostics(proc.stdout, proc.stderr)
            failures.append(f"{root.name}:\n{summary}")
            continue

        if run_lint:
            remaining = deadline - time.monotonic()
            if remaining < 1.0:
                break
            try:
                lproc = subprocess.run(
                    [str(blood_bin), "--json", "lint"],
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
            lint_ok = lproc.returncode == 0
            if lint_ok:
                try:
                    lparsed = json.loads(lproc.stdout)
                    if isinstance(lparsed, dict) and (lparsed.get("errors", 0) or lparsed.get("warnings", 0)):
                        lint_ok = False
                except json.JSONDecodeError:
                    pass
            if not lint_ok:
                lint_failed = True
                lsummary = format_diagnostics(
                    lproc.stdout,
                    lproc.stderr,
                    list_keys=("findings", "diagnostics", "errors"),
                    label="blood lint",
                )
                failures.append(f"{root.name} (lint):\n{lsummary}")

    if not failures:
        return ALLOW_OUT

    if check_failed and lint_failed:
        heading = "Blood files changed and `blood --json check` / `blood --json lint` failed:\n"
        rerun_hint = "re-run `blood check` and `blood lint`"
    elif lint_failed:
        heading = "Blood files changed and `blood --json lint` failed:\n"
        rerun_hint = "re-run `blood lint`"
    else:
        heading = "Blood files changed and `blood --json check` failed:\n"
        rerun_hint = "re-run `blood check` (and `blood lint` if finishing)"
    reason = heading + "\n\n".join(failures) + f"\nFix these diagnostics and {rerun_hint}."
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

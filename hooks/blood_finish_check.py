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
    return [
        root
        for root, _manifest in probe.find_manifest_roots(
            candidates,
            include_loose_blood=False,
            dedupe_workspaces=True,
        )
    ]


def _is_relevant_path(path: str, *, include_lint_cfg: bool) -> bool:
    if path.endswith(".blood"):
        return True
    if include_lint_cfg:
        base = path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if base == "blood-lint.json":
            return True
    return False


def dirty_blood_files(root: Path, timeout: float, probe=None, *, include_lint_cfg: bool = False) -> bool:
    if timeout <= 0.2:
        return False
    if probe is None:
        probe = _load_blood_probe()
    if probe is None:
        return False
    rc, entries, _stderr = probe.git_status_porcelain_z(
        root,
        timeout=min(timeout, 3.0),
        pathspecs=(".",),
    )
    if rc != 0:
        return False
    for _xy, path1, path2 in entries:
        if _is_relevant_path(path1, include_lint_cfg=include_lint_cfg):
            return True
        if path2 is not None and _is_relevant_path(path2, include_lint_cfg=include_lint_cfg):
            return True
    return False


def format_diagnostics(
    raw_stdout: str,
    raw_stderr: str,
    list_keys: tuple[str, ...] = ("diagnostics", "errors"),
    label: str = "blood check",
    info: dict | None = None,
) -> str:
    if info is None:
        probe = _load_blood_probe()
        if probe is not None:
            info = probe.parse_lint_diagnostics(raw_stdout, raw_stderr, list_keys, label=label)
    if info is not None:
        diags = list(info["diags"])
        if info.get("schema_error"):
            diags.insert(0, info["schema_error"])
        if not diags:
            return f"- {label} reported failure (no diagnostics)"
        lines = [f"- {d}" for d in diags[:MAX_DIAGS]]
        if len(diags) > MAX_DIAGS:
            lines.append(f"- (+{len(diags) - MAX_DIAGS} more diagnostics)")
        return "\n".join(lines)
    snippet = (raw_stderr or raw_stdout).strip().splitlines()
    return "\n".join(snippet[:MAX_DIAGS]) or f"{label} failed (unparseable output)"


def check_workspace(payload: dict) -> dict:
    if payload.get("continuationActive"):
        return ALLOW_OUT
    if payload.get("fullyIdle") is False:
        return ALLOW_OUT
    if payload.get("terminationReason") != "NO_TOOL_CALL":
        return ALLOW_OUT

    probe = _load_blood_probe()
    if probe is None:
        return ALLOW_OUT
    blood_bin = probe.locate_blood()
    if blood_bin is None:
        return ALLOW_OUT

    candidates = probe.ordered_payload_candidates(payload)
    run_lint = os.environ.get("BLOOD_FINISH_LINT") == "1"
    deadline = time.monotonic() + HOOK_BUDGET_SECS
    failures: list[str] = []
    timeouts: list[str] = []
    check_failed = False
    lint_failed = False
    first_failed_root: Path | None = None
    for root in find_manifest_roots(candidates, probe):
        remaining = deadline - time.monotonic()
        if remaining < 0.5:
            break
        if not dirty_blood_files(root, remaining, probe=probe, include_lint_cfg=run_lint):
            continue
        remaining = deadline - time.monotonic()
        if remaining < 0.5:
            break
        rc, stdout, stderr = probe.run_capture(
            [str(blood_bin), "--json", "check"],
            cwd=root,
            timeout=remaining,
        )
        if rc == 124:
            timeouts.append(f"{root.name}: `blood --json check` timed out")
            continue
        if rc == 127 and not stdout:
            continue
        c_info = probe.parse_lint_diagnostics(
            stdout,
            stderr,
            ("diagnostics", "errors"),
            label="blood check",
        )
        ok = (
            rc == 0
            and c_info["json_ok"]
            and c_info["schema_error"] is None
            and c_info["ok_field"] is not False
            and c_info["errors"] == 0
        )
        if not ok:
            check_failed = True
            if first_failed_root is None:
                first_failed_root = root
            summary = format_diagnostics(stdout, stderr, info=c_info, label="blood check")
            failures.append(f"{root.name}:\n{summary}")
            continue

        if run_lint:
            remaining = deadline - time.monotonic()
            if remaining < 0.5:
                break
            if remaining < 1.0:
                continue
            lrc, lstdout, lstderr = probe.run_capture(
                [str(blood_bin), "--json", "lint"],
                cwd=root,
                timeout=remaining,
            )
            if lrc == 124:
                timeouts.append(f"{root.name}: `blood --json lint` timed out")
                continue
            if lrc == 127 and not lstdout:
                continue
            l_info = probe.parse_lint_diagnostics(
                lstdout,
                lstderr,
                ("findings", "diagnostics", "errors"),
                label="blood lint",
            )
            lint_ok = (
                lrc == 0
                and l_info["json_ok"]
                and l_info["schema_error"] is None
                and l_info["ok_field"] is not False
                and l_info["errors"] == 0
                and l_info["warnings"] == 0
            )
            if not lint_ok:
                lint_failed = True
                if first_failed_root is None:
                    first_failed_root = root
                lsummary = format_diagnostics(
                    lstdout,
                    lstderr,
                    list_keys=("findings", "diagnostics", "errors"),
                    label="blood lint",
                    info=l_info,
                )
                failures.append(f"{root.name} (lint):\n{lsummary}")

    if not failures:
        if timeouts:
            return {
                "decision": "allow",
                "reason": f"Blood finish check timed out ({'; '.join(timeouts)}); allowing stop.",
            }
        return ALLOW_OUT

    # Best-effort live diagnostic hints from toolchain share/skill/references.
    hints_block = ""
    try:
        rem = deadline - time.monotonic()
        if rem > 1.0:
            hint_cwd = first_failed_root if first_failed_root is not None else (candidates[0] if candidates else None)
            vrc, vout = probe.run_short([str(blood_bin), "--version"], cwd=hint_cwd, timeout=min(rem, 1.5))
            ver = None
            if vrc == 0 and vout:
                vm = probe.VER_RE.search(vout.splitlines()[0])
                if vm:
                    ver = vm.group(1)
            bundle = probe.resolve_share_bundle(blood_bin, ver, cwd=hint_cwd)
            hints = probe.explain_from_text(bundle, failures, limit=3)
            if hints:
                hints_block = "\nHints:\n" + "\n".join(f"- `{h['code']}`: {h['fix']}" for h in hints)
    except Exception:
        hints_block = ""

    if check_failed and lint_failed:
        heading = "Blood files changed and `blood --json check` / `blood --json lint` failed:\n"
        rerun_hint = "re-run `blood check` and `blood lint`"
    elif lint_failed:
        heading = "Blood files changed and `blood --json lint` failed:\n"
        rerun_hint = "re-run `blood lint`"
    else:
        heading = "Blood files changed and `blood --json check` failed:\n"
        rerun_hint = "re-run `blood check` (and `blood lint` if finishing)"
    timeout_block = ("\nTimed out:\n" + "\n".join(f"- {t}" for t in timeouts)) if timeouts else ""
    reason = heading + "\n\n".join(failures) + hints_block + timeout_block + f"\nFix these diagnostics and {rerun_hint}."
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

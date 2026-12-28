#!/usr/bin/env python3
"""SessionStart hook for Blood workspaces.

Silent ({}) in non-Blood workspaces. In Blood workspaces (containing
workspace.blood, package.blood, or root *.blood files), emits one concise
systemMessage reporting the installed Blood toolchain, manifest pin drift,
Clang availability, live share/skill & migration doc paths, and daemon mode.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

HOOK_DEADLINE_SECS = 3.5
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
        spec = importlib.util.spec_from_file_location("_agy_blood_probe_session", probe_path)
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


def read_toolchain_pin(manifest: Path) -> str | None:
    probe = _load_blood_probe()
    if probe is None:
        return None
    return probe.read_toolchain_pin(manifest)


def find_blood_roots(paths: list[Path], probe) -> list[tuple[Path, Path | None]]:
    """Return (root_dir, manifest_path_or_none) for Blood workspaces."""
    return probe.find_manifest_roots(paths, include_loose_blood=True, dedupe_workspaces=False)


def detect_clang(probe, timeout: float = 1.5) -> dict:
    """Return detect_clang() result dict from blood_probe."""
    return probe.detect_clang(timeout=timeout)


def _remaining(deadline: float, cap: float = 1.5) -> float:
    return max(0.2, min(cap, deadline - time.monotonic()))


def build_message(payload: dict) -> str | None:
    probe = _load_blood_probe()
    if probe is None:
        return None
    deadline = time.monotonic() + HOOK_DEADLINE_SECS
    paths = probe.ordered_payload_candidates(payload)
    if not paths:
        return None

    roots = find_blood_roots(paths, probe)
    if not roots:
        return None

    blood_bin = probe.locate_blood()
    lines = ["Blood workspace detected (agy-blood):"]
    root_labels = [
        f"{root.name} ({manifest.name})" if manifest else f"{root.name} (*.blood)"
        for root, manifest in roots[:5]
    ]
    if len(roots) > 5:
        root_labels.append(f"+{len(roots) - 5} more")
    lines.append(f"- Roots: {', '.join(root_labels)}")

    if blood_bin is None:
        lines.append("- Toolchain: `blood` CLI not found on PATH, ~/.blood/bin/blood, or %LOCALAPPDATA%\\Programs\\Blood\\bin\\blood.exe.")
        lines.append("- Install: https://github.com/anomalyco/blood/releases (install.sh on POSIX, install.ps1 on Windows).")
        return "\n".join(lines)

    first_cwd = paths[0]
    rc, ver_out = probe.run_short([str(blood_bin), "--version"], cwd=first_cwd, timeout=_remaining(deadline, 1.5))
    first_ver_line = ver_out.splitlines()[0] if ver_out else "unknown"
    m_ver = probe.VER_RE.search(first_ver_line) if rc == 0 else None
    active_ver = m_ver.group(1) if m_ver else None
    if rc == 0:
        override = os.environ.get("BLOOD_TOOLCHAIN")
        extra = f", BLOOD_TOOLCHAIN={override}" if override else ""
        bdev = probe.locate_blood_dev(blood_bin)
        bdev_tag = " + blood-dev" if bdev else ""
        lines.append(f"- Active CLI: {first_ver_line}{bdev_tag} (`{blood_bin}`{extra})")
    else:
        lines.append(f"- Active CLI: failed to run `{blood_bin} --version` (rc={rc})")

    pins: list[str] = []
    for root, manifest in roots:
        if manifest is None:
            continue
        pin = probe.read_toolchain_pin(manifest)
        if pin:
            if active_ver is None:
                status = "unknown"
            elif active_ver == pin:
                status = "matches"
            else:
                status = "MISMATCH"
            pins.append(f"{root.name}: {pin} ({status})")
    if pins:
        lines.append(f"- Pinned toolchain: {', '.join(pins)}")

    if time.monotonic() < deadline - 0.15:
        clang_info = detect_clang(probe, timeout=_remaining(deadline, 1.5))
        cc = clang_info.get("path")
        cc_rc = clang_info.get("rc")
        major = clang_info.get("major")
        is_apple = bool(clang_info.get("apple_clang"))
        if cc is None:
            if clang_info.get("error"):
                lines.append(f"- Clang: {clang_info['error']}")
            else:
                lines.append("- Clang: not found (native builds need Clang 16+; set BLOOD_CC if installed elsewhere)")
        elif cc_rc is not None and cc_rc != 0:
            if os.environ.get("BLOOD_CC"):
                lines.append(f"- Clang: BLOOD_CC `{cc}` failed to run (rc={cc_rc})")
            else:
                lines.append(f"- Clang: `{cc} --version` failed to run (rc={cc_rc})")
        elif not is_apple and major is None:
            lines.append(f"- Clang: unrecognized version from `{cc} --version` (native builds need Clang 16+ or Apple Clang)")
        elif not is_apple and major is not None and major < 16:
            lines.append(f"- Clang: {major} via `{cc}` (too old — native builds need Clang 16+)")

    bundle = probe.resolve_share_bundle(blood_bin, active_ver, cwd=first_cwd)
    skill_path = bundle.get("skill_md")
    upgrade_path = bundle.get("upgrade_md")
    std_sig = bundle.get("std_sig")
    pkg_sig = bundle.get("pkg_sig")
    if skill_path:
        lines.append(f"- Live upstream skill: `{skill_path}`")
    if upgrade_path:
        lines.append(f"- Live upgrade notes: `{upgrade_path}`")
    if bundle.get("share_version_skew"):
        lines.append(
            f"- Share skew: skill/.version `{bundle['share_skill_version']}` != active CLI `{active_ver}`"
        )
    missing_sigs = [name for name, path in (("std.sig", std_sig), ("pkg.sig", pkg_sig)) if not path]
    if missing_sigs:
        lines.append(f"- Skill index missing: {', '.join(missing_sigs)} not found under toolchain share/skill/")

    daemon_val = os.environ.get("BLOOD_DAEMON")
    if daemon_val == "1":
        lines.append("- Daemon: BLOOD_DAEMON=1 enabled (check/build use resident daemon)")

    lint_cfgs: list[str] = []
    for root, _manifest in roots:
        if probe.safe_is_file(root / "blood-lint.json"):
            lint_cfgs.append(root.name)
    if lint_cfgs:
        shown = lint_cfgs[:5]
        if len(lint_cfgs) > 5:
            shown.append(f"+{len(lint_cfgs) - 5} more")
        lines.append(f"- Lint config: blood-lint.json in {', '.join(shown)}")

    if any(probe.is_compiler_repo(r) for r, _m in roots) or probe.is_compiler_repo(first_cwd):
        lines.append("- Compiler repo: see `docs/compiler-workflow.md`, `docs/invariants.md`, and `blood-dev` (`verify`, `kaizen`, `strobe`, `ab`).")

    probe_script = Path(__file__).resolve().parent.parent / "scripts" / "blood_probe.py"
    if probe.safe_is_file(probe_script):
        quoted = subprocess.list2cmdline([str(probe_script)]) if os.name == "nt" else shlex.quote(str(probe_script))
        probe_hint = f", `python3 {quoted} --search TERM|--examples [Q]|--explain CODE|--env`"
    else:
        probe_hint = ""
    lines.append(f"- Docs & probe: `blood guide [topic]`, `blood map --sig`, `blood show --docs`{probe_hint}. Inner loop: `blood test`; finish gate: `blood check && blood lint`.")
    return "\n".join(lines)


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        print("{}")
        return 0

    if not isinstance(payload, dict):
        print("{}")
        return 0

    try:
        msg = build_message(payload)
    except Exception:
        print("{}")
        return 0

    if not msg:
        print("{}")
        return 0

    out = {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

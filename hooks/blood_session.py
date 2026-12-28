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
import shutil
import subprocess
import sys
from pathlib import Path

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
    try:
        raw = manifest.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    cleaned = probe.strip_comments_basic(raw)
    m = probe.PIN_RE.search(cleaned)
    return m.group(1) if m else None


def find_blood_roots(paths: list[Path], probe) -> list[tuple[Path, Path | None]]:
    """Return (root_dir, manifest_path_or_none) for Blood workspaces."""
    found: list[tuple[Path, Path | None]] = []
    seen: set[Path] = set()

    def add(root: Path, manifest: Path | None) -> None:
        try:
            resolved = root.resolve()
        except OSError:
            return
        if resolved not in seen:
            seen.add(resolved)
            found.append((resolved, manifest))

    for base in paths:
        if not probe.safe_is_dir(base):
            continue
        for name in ("workspace.blood", "package.blood"):
            cand = base / name
            if probe.safe_is_file(cand):
                add(base, cand)
                break
        else:
            try:
                children = sorted(base.iterdir())
            except OSError:
                continue
            if any(probe.safe_is_file(p) and p.suffix == ".blood" for p in children):
                add(base, None)
                continue
            # Shallow scan (depth 1) for monorepos containing Blood subpackages.
            for child in children:
                if not probe.safe_is_dir(child) or child.name in probe.SKIP_DIRS or child.name.startswith("."):
                    continue
                for name in ("workspace.blood", "package.blood"):
                    cand = child / name
                    if probe.safe_is_file(cand):
                        add(child, cand)
                        break
    return found


def detect_clang(probe) -> tuple[str | None, int | None, bool, int]:
    """Return (cc, major, is_apple_clang, returncode)."""
    env_cc = os.environ.get("BLOOD_CC")
    cc = env_cc or shutil.which("clang")
    if not cc:
        return None, None, False, 127
    rc, out = probe.run_short([cc, "--version"], timeout=2.0)
    if rc != 0:
        return cc, None, False, rc
    is_apple = "apple clang" in out.lower()
    m = probe.CLANG_RE.search(out)
    return cc, (int(m.group(1)) if m else None), is_apple, 0


def build_message(payload: dict) -> str | None:
    probe = _load_blood_probe()
    if probe is None:
        return None
    raw_paths = payload.get("workspacePaths") or []
    paths = [Path(p) for p in raw_paths if isinstance(p, str)]
    if not paths and isinstance(payload.get("cwd"), str):
        paths = [Path(payload["cwd"])]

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

    rc, ver_out = probe.run_short([str(blood_bin), "--version"], timeout=2.0)
    first_ver_line = ver_out.splitlines()[0] if ver_out else "unknown"
    m_ver = probe.VER_RE.search(first_ver_line) if rc == 0 else None
    active_ver = m_ver.group(1) if m_ver else None
    if rc == 0:
        override = os.environ.get("BLOOD_TOOLCHAIN")
        extra = f", BLOOD_TOOLCHAIN={override}" if override else ""
        lines.append(f"- Active CLI: {first_ver_line} (`{blood_bin}`{extra})")
    else:
        lines.append(f"- Active CLI: failed to run `{blood_bin} --version` (rc={rc})")

    pins: list[str] = []
    for root, manifest in roots:
        if manifest is None:
            continue
        pin = read_toolchain_pin(manifest)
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

    cc, major, is_apple, cc_rc = detect_clang(probe)
    if cc is None:
        lines.append("- Clang: not found (native builds need Clang 16+; set BLOOD_CC if installed elsewhere)")
    elif cc_rc != 0 and os.environ.get("BLOOD_CC"):
        lines.append(f"- Clang: BLOOD_CC `{cc}` failed to run (rc={cc_rc})")
    elif not is_apple and major is not None and major < 16:
        lines.append(f"- Clang: {major} via `{cc}` (too old — native builds need Clang 16+)")

    skill_path = probe.find_share_file(blood_bin, active_ver, "skill/SKILL.md")
    upgrade_path = probe.find_share_file(blood_bin, active_ver, "migrations/UPGRADE.md")
    std_sig = probe.find_share_file(blood_bin, active_ver, "skill/std.sig")
    pkg_sig = probe.find_share_file(blood_bin, active_ver, "skill/pkg.sig")
    if skill_path:
        lines.append(f"- Live upstream skill: `{skill_path}`")
    if upgrade_path:
        lines.append(f"- Live upgrade notes: `{upgrade_path}`")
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

    probe_script = Path(__file__).resolve().parent.parent / "scripts" / "blood_probe.py"
    if probe.safe_is_file(probe_script):
        quoted = subprocess.list2cmdline([str(probe_script)]) if os.name == "nt" else shlex.quote(str(probe_script))
        probe_hint = f", `python3 {quoted} --search TERM|--env`"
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

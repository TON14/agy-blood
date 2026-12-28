#!/usr/bin/env python3
"""SessionStart hook for Blood workspaces.

Silent ({}) in non-Blood workspaces. In Blood workspaces (containing
workspace.blood, package.blood, or root *.blood files), emits one concise
systemMessage reporting the installed Blood toolchain, manifest pin drift,
Clang availability, live share/skill & migration doc paths, and daemon mode.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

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
PIN_RE = re.compile(r'(?:^|[{,\s])toolchain\s*:\s*"([^"]+)"')
VER_RE = re.compile(r"\bblood\s+([0-9]+\.[0-9]+\.[0-9]+[^\s),;]*)")
CLANG_RE = re.compile(r"\bclang\s+version\s+([0-9]+)(?:\.[0-9]+)?", re.IGNORECASE)


def safe_home() -> Path | None:
    try:
        return Path.home()
    except RuntimeError:
        return None


def strip_comments_keep_manifest_strings(text: str) -> str:
    """Strip Blood // comments and mask non-toolchain string interiors.

    Handles normal "..." strings (with backslash escapes) and multiline raw
    strings r#*"..."#* so commented or embedded `toolchain: "..."` text never
    produces false pins or truncates a real pin later on the same line.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        # Line comment //
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        # Char literal '...' (handles '\'' and '\"' without desyncing string state).
        if ch == "'":
            j = i + 1
            if j < n and text[j] == "\\":
                j += 2
            elif j < n:
                j += 1
            if j < n and text[j] == "'":
                out.append("''")
                i = j + 1
                continue
        # Raw string r#*"..."#*
        if ch == "r" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            j = i + 1
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                hashes = j - (i + 1)
                closing = '"' + ("#" * hashes)
                end = text.find(closing, j + 1)
                if end == -1:
                    end = n
                    raw_end = n
                else:
                    raw_end = end + len(closing)
                interior = text[j + 1 : end]
                prefix = "".join(out[-64:])
                if re.search(r"(?:^|[{,\s])toolchain\s*:\s*$", prefix) and "\n" not in interior:
                    out.append('"' + interior + '"')
                else:
                    out.append('"' + "".join("\n" if c == "\n" else " " for c in interior) + '"')
                i = raw_end
                continue
        # Normal string "..."
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    break
                j += 1
            interior = text[i + 1 : j]
            # Keep raw key/value quotes only when preceded by `toolchain:` (outside strings).
            prefix = "".join(out[-64:])
            if re.search(r'(?:^|[{,\s])toolchain\s*:\s*$', prefix):
                out.append('"' + interior + '"')
            else:
                out.append('"' + "".join("\n" if c == "\n" else " " for c in interior) + '"')
            i = j + 1 if j < n else n
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def read_toolchain_pin(manifest: Path) -> str | None:
    try:
        raw = manifest.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    cleaned = strip_comments_keep_manifest_strings(raw)
    m = PIN_RE.search(cleaned)
    return m.group(1) if m else None


def find_blood_roots(paths: list[Path]) -> list[tuple[Path, Path | None]]:
    """Return (root_dir, manifest_path_or_none) for Blood workspaces."""
    found: list[tuple[Path, Path | None]] = []
    seen: set[Path] = set()

    def add(root: Path, manifest: Path | None) -> None:
        resolved = root.resolve()
        if resolved not in seen:
            seen.add(resolved)
            found.append((resolved, manifest))

    for base in paths:
        if not base.is_dir():
            continue
        for name in ("workspace.blood", "package.blood"):
            cand = base / name
            if cand.is_file():
                add(base, cand)
                break
        else:
            try:
                children = sorted(base.iterdir())
            except OSError:
                continue
            if any(p.is_file() and p.suffix == ".blood" for p in children):
                add(base, None)
                continue
            # Shallow scan (depth 1) for monorepos containing Blood subpackages.
            for child in children:
                if not child.is_dir() or child.name in SKIP_DIRS or child.name.startswith("."):
                    continue
                for name in ("workspace.blood", "package.blood"):
                    cand = child / name
                    if cand.is_file():
                        add(child, cand)
                        break
    return found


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


def run_short(cmd: list[str], cwd: Path | None = None, timeout: float = 2.0) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        return proc.returncode, out.strip()
    except (OSError, subprocess.SubprocessError):
        return 127, ""


def find_share_paths(blood_bin: Path, version: str | None) -> tuple[Path | None, Path | None]:
    candidates: list[Path] = []
    try:
        resolved_dir = blood_bin.resolve().parent
        candidates.append(resolved_dir / "share")
        candidates.append(resolved_dir.parent / "share" / "blood")
    except OSError:
        pass
    home = safe_home()
    if version and home is not None:
        candidates.append(home / ".blood" / "toolchains" / f"v{version}" / "share")
    win_local = os.environ.get("LOCALAPPDATA")
    if win_local:
        candidates.append(Path(win_local) / "Programs" / "Blood" / "share" / "blood")

    skill_path: Path | None = None
    upgrade_path: Path | None = None
    for share in candidates:
        if skill_path is None:
            s = share / "skill" / "SKILL.md"
            if s.is_file():
                skill_path = s
        if upgrade_path is None:
            u = share / "migrations" / "UPGRADE.md"
            if u.is_file():
                upgrade_path = u
    return skill_path, upgrade_path


def detect_clang() -> tuple[str | None, int | None, bool, int]:
    """Return (cc, major, is_apple_clang, returncode)."""
    env_cc = os.environ.get("BLOOD_CC")
    cc = env_cc or shutil.which("clang")
    if not cc:
        return None, None, False, 127
    rc, out = run_short([cc, "--version"])
    if rc != 0:
        return cc, None, False, rc
    is_apple = "apple clang" in out.lower()
    m = CLANG_RE.search(out)
    return cc, (int(m.group(1)) if m else None), is_apple, 0


def build_message(payload: dict) -> str | None:
    raw_paths = payload.get("workspacePaths") or []
    paths = [Path(p) for p in raw_paths if isinstance(p, str)]
    if not paths and isinstance(payload.get("cwd"), str):
        paths = [Path(payload["cwd"])]

    roots = find_blood_roots(paths)
    if not roots:
        return None

    blood_bin = locate_blood()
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

    rc, ver_out = run_short([str(blood_bin), "--version"])
    first_ver_line = ver_out.splitlines()[0] if ver_out else "unknown"
    m_ver = VER_RE.search(first_ver_line) if rc == 0 else None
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

    cc, major, is_apple, cc_rc = detect_clang()
    if cc is None:
        lines.append("- Clang: not found (native builds need Clang 16+; set BLOOD_CC if installed elsewhere)")
    elif cc_rc != 0 and os.environ.get("BLOOD_CC"):
        lines.append(f"- Clang: BLOOD_CC `{cc}` failed to run (rc={cc_rc})")
    elif not is_apple and major is not None and major < 16:
        lines.append(f"- Clang: {major} via `{cc}` (too old — native builds need Clang 16+)")

    skill_path, upgrade_path = find_share_paths(blood_bin, active_ver)
    if skill_path:
        lines.append(f"- Live upstream skill: `{skill_path}`")
    if upgrade_path:
        lines.append(f"- Live upgrade notes: `{upgrade_path}`")

    if os.environ.get("BLOOD_DAEMON") == "1":
        lines.append("- Daemon: BLOOD_DAEMON=1 enabled (check/build use resident daemon)")

    lint_cfgs: list[str] = []
    for root, _ in roots:
        try:
            if (root / "blood-lint.json").is_file():
                lint_cfgs.append(root.name)
        except OSError:
            continue
    if lint_cfgs:
        shown = lint_cfgs[:5]
        if len(lint_cfgs) > 5:
            shown.append(f"+{len(lint_cfgs) - 5} more")
        lines.append(f"- Lint config: blood-lint.json in {', '.join(shown)}")

    probe_script = Path(__file__).resolve().parent.parent / "scripts" / "blood_probe.py"
    if probe_script.is_file():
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

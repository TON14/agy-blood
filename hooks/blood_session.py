#!/usr/bin/env python3
"""SessionStart hook for Blood workspaces.

Silent ({}) in non-Blood workspaces. In Blood workspaces (containing
workspace.blood, package.blood, or root *.blood files), emits one concise
systemMessage reporting the installed Blood toolchain, manifest pin drift,
Clang availability, live share/skill & migration doc paths, and removed BLOOD_DAEMON* warnings.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
import shutil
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


def _read_workspace_members(ws_manifest: Path) -> list[str]:
    """Extract literal string entries from top-level `Workspace { members: [...] }`."""
    try:
        text = ws_manifest.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    members: list[str] = []
    i = 0
    n = len(text)
    depth = 0
    in_members = False
    members_depth = -1
    prev_ident = ""
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "r" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            j = i + 1
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                close_seq = '"' + ("#" * hashes)
                end = text.find(close_seq, j + 1)
                val = text[j + 1 :] if end == -1 else text[j + 1 : end]
                if in_members and depth == members_depth:
                    members.append(val)
                i = n if end == -1 else end + len(close_seq)
                prev_ident = ""
                continue
        if ch == '"':
            buf: list[str] = []
            j = i + 1
            while j < n:
                c = text[j]
                if c == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                if c == '"':
                    break
                buf.append(c)
                j += 1
            if in_members and depth == members_depth:
                members.append("".join(buf))
            i = j + 1 if j < n else n
            prev_ident = ""
            continue
        if ch == "{":
            depth += 1
            prev_ident = ""
            i += 1
            continue
        if ch == "}":
            depth = max(0, depth - 1)
            prev_ident = ""
            i += 1
            continue
        if ch == "[":
            depth += 1
            if not in_members and prev_ident == "members":
                in_members = True
                members_depth = depth
            prev_ident = ""
            i += 1
            continue
        if ch == "]":
            if in_members and depth == members_depth:
                in_members = False
                members_depth = -1
            depth = max(0, depth - 1)
            prev_ident = ""
            i += 1
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            prev_ident = text[i:j]
            i = j
            continue
        if ch != ":":
            prev_ident = ""
        i += 1
    return members


def _collect_workspace_member_dirs(
    ws_root: Path,
    ws_manifest: Path,
    probe,
    deadline: float,
) -> list[tuple[str, Path]]:
    """Collect (relative_label, dir_path) for workspace members (explicit + nested up to depth 3)."""
    skip_dirs = probe.SKIP_DIRS | {"_oracles"}
    try:
        ws_res = ws_root.resolve()
    except OSError:
        ws_res = ws_root
    found: dict[Path, tuple[str, Path]] = {}

    def _record_dir(cand: Path) -> None:
        if not probe.safe_is_dir(cand):
            return
        if not probe.safe_is_file(cand / "package.blood"):
            return
        try:
            cres = cand.resolve()
        except OSError:
            cres = cand
        if cres == ws_res or cres in found:
            return
        try:
            rel = cres.relative_to(ws_res).as_posix()
        except ValueError:
            return
        found[cres] = (rel, cand)

    def _walk_nested(base: Path, depth: int, max_depth: int, seen_dirs: set[Path]) -> None:
        if depth > max_depth or time.monotonic() >= deadline - 0.1:
            return
        try:
            with os.scandir(base) as it:
                entries = sorted(
                    (e.name, Path(e.path))
                    for e in it
                    if e.name not in skip_dirs and not e.name.startswith(".")
                )
        except OSError:
            return
        for _ename, edir in entries:
            if time.monotonic() >= deadline - 0.1:
                return
            if not probe.safe_is_dir(edir):
                continue
            try:
                eres = edir.resolve()
            except OSError:
                continue
            if eres in seen_dirs:
                continue
            seen_dirs.add(eres)
            if probe.safe_is_file(edir / "package.blood"):
                _record_dir(edir)
                continue
            if probe.safe_is_file(edir / "workspace.blood"):
                continue
            _walk_nested(edir, depth + 1, max_depth, seen_dirs)

    for pat in _read_workspace_members(ws_manifest):
        if time.monotonic() >= deadline - 0.1:
            break
        pat_clean = pat.strip().replace("\\", "/").strip("/")
        if not pat_clean or pat_clean.startswith(".."):
            continue
        if "*" not in pat_clean:
            _record_dir(ws_root / pat_clean)
        elif pat_clean.endswith("/**"):
            prefix = pat_clean[:-3].strip("/")
            start = ws_root / prefix if prefix else ws_root
            if probe.safe_is_dir(start):
                try:
                    start_res = start.resolve()
                except OSError:
                    continue
                _walk_nested(start, 1, 3, {start_res})
        else:
            try:
                seen_glob = 0
                for cand in ws_root.glob(pat_clean):
                    if seen_glob >= 256 or time.monotonic() >= deadline - 0.1:
                        break
                    seen_glob += 1
                    try:
                        rel_parts = cand.resolve().relative_to(ws_res).parts
                    except (OSError, ValueError):
                        continue
                    if any(p in skip_dirs or p.startswith(".") for p in rel_parts):
                        continue
                    _record_dir(cand)
            except OSError:
                continue

    _walk_nested(ws_root, 1, 3, {ws_res})
    return sorted(found.values(), key=lambda pair: pair[0])


def _summarize_child_projects(
    root: Path,
    probe,
    active_ver: str | None,
    deadline: float,
) -> str | None:
    """Summarize nested standalone package.blood/workspace.blood child dirs under a root package."""
    skip_dirs = probe.SKIP_DIRS | {"_oracles"}
    try:
        with os.scandir(root) as it:
            entries = sorted(
                (e.name, Path(e.path))
                for e in it
                if e.name not in skip_dirs and not e.name.startswith(".")
            )
    except OSError:
        return None
    children: list[tuple[str, Path, Path]] = []
    for cname, cdir in entries:
        if time.monotonic() >= deadline - 0.1:
            break
        if not probe.safe_is_dir(cdir):
            continue
        ws_m = cdir / "workspace.blood"
        pkg_m = cdir / "package.blood"
        if probe.safe_is_file(ws_m):
            children.append((cname, cdir, ws_m))
        elif probe.safe_is_file(pkg_m):
            children.append((cname, cdir, pkg_m))
    if not children:
        return None

    names = [cname for cname, _d, _m in children]
    shown = names[:5]
    if len(names) > 5:
        shown.append(f"+{len(names) - 5} more")

    pin_counts: dict[str, int] = {}
    mismatches: list[str] = []
    lint_dirs: list[str] = []
    for cname, cdir, cmanifest in children:
        if time.monotonic() >= deadline - 0.1:
            break
        pin = probe.read_toolchain_pin(cmanifest)
        if pin:
            if active_ver is not None and pin == active_ver:
                pin_counts[pin] = pin_counts.get(pin, 0) + 1
            elif active_ver is None:
                mismatches.append(f"{cname}: {pin} (unknown)")
            else:
                mismatches.append(f"{cname}: {pin} (MISMATCH)")
        if probe.safe_is_file(cdir / "blood-lint.json"):
            lint_dirs.append(cname)

    parts = [f"Child projects ({len(children)}): {', '.join(shown)}"]
    pin_bits: list[str] = [f"{ver} ({cnt} match)" for ver, cnt in sorted(pin_counts.items())]
    pin_bits.extend(mismatches[:3])
    if len(mismatches) > 3:
        pin_bits.append(f"+{len(mismatches) - 3} more")
    if pin_bits:
        parts.append(f"pins: {', '.join(pin_bits)}")
    if lint_dirs:
        shown_lint = lint_dirs[:5]
        if len(lint_dirs) > 5:
            shown_lint.append(f"+{len(lint_dirs) - 5} more")
        parts.append(f"lint cfg ({len(lint_dirs)}): {', '.join(shown_lint)}")
    return "- " + "; ".join(parts)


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

    enclosing_ws_by_root: dict[Path, tuple[Path, Path]] = {}
    extra_ws_roots: list[tuple[Path, Path]] = []
    seen_roots: set[Path] = set()
    for root, _manifest in roots:
        try:
            seen_roots.add(root.resolve())
        except OSError:
            seen_roots.add(root)
    for root, manifest in roots:
        if manifest is None or manifest.name != "package.blood":
            continue
        try:
            root_res = root.resolve()
        except OSError:
            root_res = root
        if os.path.lexists(root_res / ".git"):
            continue
        for anc in root_res.parents:
            ws_manifest = anc / "workspace.blood"
            if probe.safe_is_file(ws_manifest):
                enclosing_ws_by_root[root] = (anc, ws_manifest)
                if anc not in seen_roots:
                    seen_roots.add(anc)
                    extra_ws_roots.append((anc, ws_manifest))
                break
            if os.path.lexists(anc / ".git"):
                break
    display_roots: list[tuple[Path, Path | None]] = [*extra_ws_roots, *roots]

    blood_bin = probe.locate_blood()
    lines = ["Blood workspace detected (agy-blood):"]
    root_labels = [
        f"{root.name} ({manifest.name})" if manifest else f"{root.name} (*.blood)"
        for root, manifest in display_roots[:5]
    ]
    if len(display_roots) > 5:
        root_labels.append(f"+{len(display_roots) - 5} more")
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
        bdev = probe.locate_blood_dev(blood_bin, version=active_ver)
        bdev_tag = " + blood-dev" if bdev else ""
        lines.append(f"- Active CLI: {first_ver_line} (`{blood_bin}`{extra}){bdev_tag}")
    else:
        lines.append(f"- Active CLI: failed to run `{blood_bin} --version` (rc={rc})")

    pins: list[str] = []
    for root, manifest in display_roots:
        if manifest is None or root in enclosing_ws_by_root:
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
    guide_dir = bundle.get("guide_dir")
    std_sig = bundle.get("std_sig")
    pkg_sig = bundle.get("pkg_sig")
    if skill_path:
        lines.append(f"- Live upstream skill: `{skill_path}`")
    if upgrade_path:
        lines.append(f"- Live upgrade notes: `{upgrade_path}`")
    if guide_dir:
        lines.append(f"- Live guide cards: `{guide_dir}`")
    if bundle.get("share_version_skew"):
        lines.append(
            f"- Share skew: skill/.version `{bundle['share_skill_version']}` != active CLI `{active_ver}`"
        )
    missing_sigs = [name for name, path in (("std.sig", std_sig), ("pkg.sig", pkg_sig)) if not path]
    if missing_sigs:
        lines.append(f"- Skill index missing: {', '.join(missing_sigs)} not found under toolchain share/skill/")

    share_dir = bundle.get("share_dir")
    if share_dir and (skill_path or std_sig):
        if probe._version_at_least(active_ver, (0, 0, 26)) and not guide_dir:
            lines.append("- Guide cards missing: `share/guide/` not found")
        if not probe.safe_is_dir(Path(share_dir) / "skill" / "examples"):
            lines.append("- Skill examples missing: `share/skill/examples/` not found")

    daemon_val = os.environ.get("BLOOD_DAEMON")
    if probe._version_at_least(active_ver, (0, 0, 26)):
        if daemon_val is not None and daemon_val != "":
            lines.append(
                f"- Warning: BLOOD_DAEMON was removed in Blood 0.0.26 (#9314) and is ignored (got {daemon_val!r})"
            )
        for dk in sorted(
            k for k in os.environ if k.startswith("BLOOD_DAEMON") and k != "BLOOD_DAEMON" and os.environ[k] != ""
        ):
            lines.append(f"- Warning: {dk} was removed in Blood 0.0.26 (#9314) and is ignored")
    elif daemon_val == "1":
        lines.append("- Daemon: BLOOD_DAEMON=1 enabled (check/build use resident daemon)")
    elif daemon_val is not None and daemon_val not in ("", "0"):
        lines.append(f"- Warning: invalid BLOOD_DAEMON={daemon_val!r} (expected '', '0', or '1')")

    wasm_ld_env = os.environ.get("BLOOD_WASM_LD")
    if wasm_ld_env:
        wld_path = Path(wasm_ld_env)
        wld_ok = bool(shutil.which(wasm_ld_env)) or (
            probe.safe_is_file(wld_path) and (os.name == "nt" or os.access(wld_path, os.X_OK))
        )
        if not wld_ok:
            lines.append(f"- Warning: BLOOD_WASM_LD not executable or not found: `{wasm_ld_env}`")

    lint_cfgs: list[str] = []
    lint_seen: set[Path] = set()
    member_pins: list[str] = []
    member_pin_seen: set[Path] = set()
    seen_ws: set[Path] = set()
    child_summaries: list[str] = []
    for root, manifest in display_roots:
        try:
            root_res = root.resolve()
        except OSError:
            root_res = root
        if probe.safe_is_file(root / "blood-lint.json") and root_res not in lint_seen:
            lint_seen.add(root_res)
            lint_cfgs.append(root.name)
        if root in enclosing_ws_by_root and manifest is not None:
            ws_root, _ws_manifest = enclosing_ws_by_root[root]
            mpin = probe.read_toolchain_pin(manifest)
            if mpin and root_res not in member_pin_seen:
                member_pin_seen.add(root_res)
                try:
                    rel_label = root_res.relative_to(ws_root).as_posix()
                except ValueError:
                    rel_label = root.name
                member_pins.append(f"{ws_root.name}/{rel_label}: {mpin}")
        if manifest is not None and manifest.name == "workspace.blood" and root_res not in seen_ws and time.monotonic() < deadline - 0.15:
            seen_ws.add(root_res)
            for rel_label, mdir in _collect_workspace_member_dirs(root, manifest, probe, deadline):
                if time.monotonic() >= deadline - 0.1:
                    break
                member_manifest = mdir / "package.blood"
                try:
                    m_resolved = mdir.resolve()
                except OSError:
                    m_resolved = mdir
                if probe.safe_is_file(mdir / "blood-lint.json") and m_resolved not in lint_seen:
                    lint_seen.add(m_resolved)
                    lint_cfgs.append(f"{root.name}/{rel_label}")
                if m_resolved not in member_pin_seen:
                    mpin = probe.read_toolchain_pin(member_manifest)
                    if mpin:
                        member_pin_seen.add(m_resolved)
                        member_pins.append(f"{root.name}/{rel_label}: {mpin}")
        elif (
            manifest is not None
            and manifest.name == "package.blood"
            and root not in enclosing_ws_by_root
            and time.monotonic() < deadline - 0.15
        ):
            summary = _summarize_child_projects(root, probe, active_ver, deadline)
            if summary:
                child_summaries.append(summary)
    lines.extend(child_summaries)
    if member_pins:
        shown_mp = member_pins[:5]
        if len(member_pins) > 5:
            shown_mp.append(f"+{len(member_pins) - 5} more")
        lines.append(
            f"- Warning: disallowed member `toolchain:` pin in {', '.join(shown_mp)} (hoist to workspace.blood)"
        )
    if lint_cfgs:
        shown = lint_cfgs[:5]
        if len(lint_cfgs) > 5:
            shown.append(f"+{len(lint_cfgs) - 5} more")
        lines.append(f"- Lint config: blood-lint.json in {', '.join(shown)}")

    if any(probe.is_compiler_repo(r) for r, _m in display_roots) or probe.is_compiler_repo(first_cwd):
        lines.append("- Compiler repo: see `docs/compiler-workflow.md`, `docs/invariants.md`, and `blood-dev` (`verify`, `kaizen`, `strobe`, `ab`).")

    probe_script = Path(__file__).resolve().parent.parent / "scripts" / "blood_probe.py"
    if probe.safe_is_file(probe_script):
        quoted = subprocess.list2cmdline([str(probe_script)]) if os.name == "nt" else shlex.quote(str(probe_script))
        lines.append(
            f"- Probe: `python3 {quoted} --sig SYM|--search TERM|--examples [Q]|--explain CODE|--callers|--lsp diagnostics|folding|hover|def|doc-symbols|ws-symbols|capabilities|--check-wasm|--env`"
        )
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

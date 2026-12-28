#!/usr/bin/env python3
"""Zero-daemon live capability probe & index searcher for the Blood toolchain.

Queries the installed `blood` binary and its live `share/skill/{std.sig,pkg.sig}`
files directly — zero stale snapshots, zero external dependencies, stdlib only.

Modes:
  --env              Active Blood CLI, nearest manifest, BLOOD_* vars, host tools
  --catalog          Live verbs, flags per verb, guide topics, std/pkg namespaces
  --search TERM      Case-insensitive substring search across CLI help, guides,
                     pkg list, std.sig, and pkg.sig (use --search=--flag for flags)
  --deep-guides      Also search full bodies of all `blood guide <topic>` outputs
                     (auto-enabled as fallback when guide list hits are empty)
  --doctor           Single fast JSON preflight checking toolchain, pin, git dirtiness,
                     BLOOD_DAEMON, Clang/ld.lld/llvm-profdata, share files, and Linux perf
  --gate             Run `blood --json check` -> `blood --format=compact test` ->
                     `blood --json lint` (optional --dead, --skip-tests, --k, --all-reaching)
  --review-pack      Write untruncated git status/diff (excluding lockfiles/reports) and
                     raw check/lint/test outputs to --out PATH or a temp file
  --scope SCOPE      all | cli | guide | std | pkg (default: all)
  --limit N          Max hits per section in --search (clamped to 1..200; default: 15)
  --cwd DIR          Target workspace directory (default: .)
  --json             Emit structured JSON instead of compact text
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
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
HOST_TOOLS = [
    "clang",
    "ld.lld",
    "wasm-ld",
    "perf",
    "samply",
    "llvm-mca",
    "llvm-profdata",
    "llvm-objdump",
    "llvm-symbolizer",
    "valgrind",
    "hyperfine",
    "heaptrack",
    "taskset",
    "numactl",
    "cpupower",
    "wasm-opt",
    "node",
    "rustc",
]
BLOOD_ENV_KEYS = [
    "BLOOD_CC",
    "BLOOD_CPU",
    "BLOOD_DAEMON",
    "BLOOD_DB",
    "BLOOD_JOBS",
    "BLOOD_NO_VERDICT_CACHE",
    "BLOOD_OBJ_CACHE",
    "BLOOD_OFFLINE",
    "BLOOD_PKG_ALLOW_LOCAL",
    "BLOOD_PKG_CACHE",
    "BLOOD_PKG_OFFICIAL_REPO",
    "BLOOD_RELEASE_REPO",
    "BLOOD_RELEASE_URL",
    "BLOOD_STD_STORE",
    "BLOOD_TEST_ALL_REACHING",
    "BLOOD_TEST_CC",
    "BLOOD_TEST_COHORT",
    "BLOOD_TEST_PROFILE",
    "BLOOD_TEST_TIMEOUT_MS",
    "BLOOD_TEST_VM",
    "BLOOD_THREADS",
    "BLOOD_TOOLCHAIN",
    "BLOOD_TOOLCHAIN_AUTO",
    "BLOOD_TOOLCHAIN_REPO",
    "BLOOD_WASM_LD",
]
DIFF_EXCLUDE_PATHSPECS = [
    ":(exclude)*.lock",
    ":(exclude)blood.lock",
    ":(exclude)package-lock.json",
    ":(exclude)yarn.lock",
    ":(exclude)pnpm-lock.yaml",
    ":(exclude)Cargo.lock",
    ":(exclude)*.generated.*",
    ":(exclude)*.min.js",
    ":(exclude)*.min.css",
    ":(exclude)*.map",
    ":(exclude)*_report.json",
    ":(exclude)coverage.xml",
    ":(exclude)lcov.info",
    ":(exclude).blood/*",
]
PIN_RE = re.compile(r'(?:^|[{,\s])toolchain\s*:\s*"([^"]+)"')
VER_RE = re.compile(r"\bblood\s+([0-9]+\.[0-9]+\.[0-9]+[^\s),;]*)")
CLANG_RE = re.compile(r"\bclang\s+version\s+([0-9]+)(?:\.[0-9]+)?", re.IGNORECASE)
VERB_RE = re.compile(r"^\s{2}blood\s+([a-z0-9][a-z0-9-]*)(?:\s|$)", re.M)
TEST_SUMMARY_RE = re.compile(
    r"^(?:ok\s+)?listed=(\d+)\s+picked=(\d+)\s+executed=(\d+)\s+passed=(\d+)\s+failed=(\d+)\s+skipped=(\d+)\s+refused=(\d+)",
    re.M,
)
TEST_RERUN_RE = re.compile(r"^\s*rerun:\s*(blood\s+test\s+.+)$", re.M)
DECL_NS_RE = re.compile(
    r"^(?:pub\s+)?(?:(?:shareable|linear)\s+)*(?:fn|struct|enum|trait|const|type|layer|bundle|service|extern\s+service)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)"
)
IMPL_FOR_RE = re.compile(
    r"^impl(?:<[^>]*>)?\s+.*?\s+for\s+([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)"
)
IMPL_SELF_RE = re.compile(
    r"^impl(?:<[^>]*>)?\s+([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)"
)


def safe_home() -> Path | None:
    try:
        return Path.home()
    except RuntimeError:
        return None


def safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def locate_blood() -> Path | None:
    which = shutil.which("blood")
    if which:
        return Path(which)
    home = safe_home()
    if home is not None:
        fallback = home / ".blood" / "bin" / "blood"
        if safe_is_file(fallback) and os.access(fallback, os.X_OK):
            return fallback
    win_local = os.environ.get("LOCALAPPDATA")
    if win_local:
        cand = Path(win_local) / "Programs" / "Blood" / "bin" / "blood.exe"
        if safe_is_file(cand):
            return cand
    return None


def run_short(cmd: list[str], cwd: Path | None = None, timeout: float | None = 5.0) -> tuple[int, str]:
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
        return proc.returncode, ((proc.stdout or "") + (proc.stderr or "")).strip()
    except (OSError, subprocess.SubprocessError):
        return 127, ""


def run_capture(cmd: list[str], cwd: Path | None = None, timeout: float | None = None) -> tuple[int, str, str]:
    """Run a command capturing stdout and stderr separately."""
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
        return proc.returncode, (proc.stdout or ""), (proc.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)


def iter_share_dirs(blood_bin: Path | None, version: str | None) -> list[Path]:
    candidates: list[Path] = []
    if blood_bin is not None:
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
    return candidates


def find_share_dir(blood_bin: Path | None, version: str | None) -> Path | None:
    for share in iter_share_dirs(blood_bin, version):
        try:
            if share.is_dir() and (share / "skill").is_dir():
                return share
        except OSError:
            continue
    return None


def find_share_file(blood_bin: Path | None, version: str | None, rel: str) -> Path | None:
    for share in iter_share_dirs(blood_bin, version):
        cand = share / rel
        if safe_is_file(cand):
            return cand
    return None


def strip_comments_basic(text: str) -> str:
    """Strip Blood // comments and mask non-toolchain strings/chars.

    Preserves quotes for `toolchain: "..."` and normalizes `toolchain: r#"..."#`
    to `toolchain: "..."` while ignoring char literals like `'"'`.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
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
                closing = '"' + ("#" * (j - (i + 1)))
                end = text.find(closing, j + 1)
                interior = text[j + 1 : n if end == -1 else end]
                raw_end = n if end == -1 else end + len(closing)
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
            prefix = "".join(out[-64:])
            if re.search(r"(?:^|[{,\s])toolchain\s*:\s*$", prefix):
                out.append('"' + interior + '"')
            else:
                out.append('"' + "".join("\n" if c == "\n" else " " for c in interior) + '"')
            i = j + 1 if j < n else n
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def read_sysctl_or_sysfs(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def detect_host_tools() -> tuple[dict[str, str | None], str | None]:
    tools: dict[str, str | None] = {}
    blood_cc_error: str | None = None
    env_cc = os.environ.get("BLOOD_CC")
    for name in HOST_TOOLS:
        if name == "clang" and env_cc:
            resolved = shutil.which(env_cc)
            if resolved:
                tools[name] = resolved
            elif safe_is_file(Path(env_cc)) and os.access(env_cc, os.X_OK):
                tools[name] = env_cc
            else:
                tools[name] = None
                blood_cc_error = f"BLOOD_CC not executable or not found: {env_cc}"
        else:
            tools[name] = shutil.which(name)
    return tools, blood_cc_error


def find_nearest_manifest(cwd: Path) -> tuple[Path | None, Path | None]:
    for directory in (cwd, *cwd.parents):
        for name in ("workspace.blood", "package.blood"):
            cand = directory / name
            if safe_is_file(cand):
                return directory, cand
    return None, None


def inspect_env(cwd: Path) -> dict:
    blood_bin = locate_blood()
    blood_info: dict = {
        "path": str(blood_bin) if blood_bin else None,
        "version": None,
        "raw_version": None,
        "version_rc": None,
        "share_dir": None,
        "std_sig": None,
        "pkg_sig": None,
        "skill_md": None,
        "upgrade_md": None,
    }
    if blood_bin is not None:
        rc, ver_out = run_short([str(blood_bin), "--version"], cwd=cwd, timeout=3.0)
        blood_info["version_rc"] = rc
        if rc == 0 and ver_out:
            first = ver_out.splitlines()[0]
            blood_info["raw_version"] = first
            m = VER_RE.search(first)
            if m:
                blood_info["version"] = m.group(1)
        share = find_share_dir(blood_bin, blood_info["version"])
        if share is not None:
            blood_info["share_dir"] = str(share)
            for key, rel in (
                ("std_sig", "skill/std.sig"),
                ("pkg_sig", "skill/pkg.sig"),
                ("skill_md", "skill/SKILL.md"),
                ("upgrade_md", "migrations/UPGRADE.md"),
            ):
                cand = share / rel
                blood_info[key] = str(cand) if safe_is_file(cand) else None

    manifest_root, manifest_path = find_nearest_manifest(cwd)
    manifest_info: dict = {"path": None, "root": None, "toolchain_pin": None, "has_blood_lint": False}
    if manifest_path is not None and manifest_root is not None:
        manifest_info["path"] = str(manifest_path)
        manifest_info["root"] = str(manifest_root)
        try:
            cleaned = strip_comments_basic(manifest_path.read_text(encoding="utf-8", errors="replace"))
            m = PIN_RE.search(cleaned)
            if m:
                manifest_info["toolchain_pin"] = m.group(1)
        except OSError:
            pass
        manifest_info["has_blood_lint"] = safe_is_file(manifest_root / "blood-lint.json")
    else:
        manifest_info["has_blood_lint"] = safe_is_file(cwd / "blood-lint.json")

    host_tools, blood_cc_error = detect_host_tools()
    clang_meta: dict = {"major": None, "apple_clang": False, "rc": None, "error": blood_cc_error}
    if host_tools.get("clang"):
        rc, out = run_short([host_tools["clang"], "--version"], timeout=3.0)
        clang_meta["rc"] = rc
        if rc == 0:
            clang_meta["apple_clang"] = "apple clang" in out.lower()
            m = CLANG_RE.search(out)
            if m:
                clang_meta["major"] = int(m.group(1))
        else:
            clang_meta["error"] = f"clang --version exited {rc}"
            if os.environ.get("BLOOD_CC"):
                host_tools["clang"] = None

    blood_env = {k: os.environ[k] for k in BLOOD_ENV_KEYS if k in os.environ}
    linux_perf = {
        "perf_event_paranoid": read_sysctl_or_sysfs("/proc/sys/kernel/perf_event_paranoid"),
        "scaling_governor": read_sysctl_or_sysfs("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
    }
    return {
        "blood": blood_info,
        "manifest": manifest_info,
        "blood_env": blood_env,
        "clang": clang_meta,
        "host_tools": host_tools,
        "linux_perf": linux_perf,
    }


def extract_verb_flags(help_text: str) -> list[str]:
    flags: set[str] = set()
    for line in help_text.splitlines():
        if line.startswith(("usage:", "flags:")):
            flags.update(re.findall(r"--[a-z][a-z0-9-]*", line))
    return sorted(flags)


def parse_cli_catalog(blood_bin: Path) -> tuple[list[str], dict[str, list[str]], str | None]:
    rc, help_all = run_short([str(blood_bin), "--help-all"], timeout=5.0)
    if rc != 0 or not help_all:
        return [], {}, f"blood --help-all failed (rc={rc})"
    verbs = sorted(set(VERB_RE.findall(help_all)))
    if not verbs:
        return [], {}, "blood --help-all returned zero verbs"
    flags_by_verb: dict[str, list[str]] = {}
    for v in verbs:
        vrc, out = run_short([str(blood_bin), v, "-h"], timeout=5.0)
        flags_by_verb[v] = extract_verb_flags(out) if vrc == 0 else []
    return verbs, flags_by_verb, None


def parse_guide_topics(blood_bin: Path) -> tuple[list[dict[str, str]], str | None]:
    rc, out = run_short([str(blood_bin), "guide", "list"], timeout=5.0)
    if rc != 0 or not out:
        return [], f"blood guide list failed (rc={rc})"
    topics: list[dict[str, str]] = []
    for line in out.splitlines():
        m = re.match(r"^\s{2}([a-z][a-z0-9-]*)\s{2,}(.+)$", line)
        if m:
            topics.append({"id": m.group(1), "summary": m.group(2).strip()})
    if not topics:
        return [], "blood guide list returned zero topics"
    return topics, None


def parse_pkg_guide(blood_bin: Path) -> tuple[list[str], list[dict[str, str]], str | None]:
    rc, out = run_short([str(blood_bin), "guide", "packages"], timeout=5.0)
    if rc != 0 or not out:
        return [], [], f"blood guide packages failed (rc={rc})"
    categories: list[str] = []
    packages: list[dict[str, str]] = []
    in_catalog = False
    current = ""
    for line in out.splitlines():
        if line.strip() == "# Blood packages":
            in_catalog = True
            continue
        if not in_catalog:
            continue
        if line.startswith("## "):
            current = line[3:].strip()
            categories.append(current)
            continue
        if current and line.startswith("- `"):
            packages.append({"category": current, "entry": line[2:].strip()})
    if not categories:
        return [], [], "blood guide packages returned zero package categories"
    return categories, packages, None


def parse_sig_namespaces(sig_path: Path | None, top_level_only: bool = False) -> list[str]:
    if sig_path is None or not safe_is_file(sig_path):
        return []
    ns: set[str] = set()
    try:
        lines = sig_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in lines:
        if not line or line.startswith("#"):
            continue
        m = DECL_NS_RE.match(line) or IMPL_FOR_RE.match(line) or IMPL_SELF_RE.match(line)
        if m:
            tok = m.group(1)
            ns.add(tok.split(".", 1)[0] if top_level_only else tok)
    return sorted(ns)


def build_catalog() -> dict:
    blood_bin = locate_blood()
    if blood_bin is None:
        return {"error": "blood CLI not found"}
    rc, ver_out = run_short([str(blood_bin), "--version"], timeout=3.0)
    if rc != 0 or not ver_out:
        return {"error": f"blood --version failed (rc={rc})"}
    m = VER_RE.search(ver_out.splitlines()[0])
    version = m.group(1) if m else None
    share = find_share_dir(blood_bin, version)

    verbs, flags_by_verb, cli_err = parse_cli_catalog(blood_bin)
    if cli_err:
        return {"error": cli_err}
    topics, guide_err = parse_guide_topics(blood_bin)
    if guide_err:
        return {"error": guide_err}
    pkg_categories, packages, pkg_err = parse_pkg_guide(blood_bin)
    if pkg_err:
        return {"error": pkg_err}

    std_sig = (share / "skill" / "std.sig") if share else None
    pkg_sig = (share / "skill" / "pkg.sig") if share else None
    return {
        "version": version,
        "verbs": verbs,
        "flags_by_verb": flags_by_verb,
        "topics": topics,
        "pkg_categories": pkg_categories,
        "pkg_count": len(packages),
        "std_namespaces": parse_sig_namespaces(std_sig),
        "pkg_namespaces": parse_sig_namespaces(pkg_sig, top_level_only=True),
        "has_std_sig": bool(std_sig and safe_is_file(std_sig)),
        "has_pkg_sig": bool(pkg_sig and safe_is_file(pkg_sig)),
    }


def search_sig_file(path: Path | None, needle: str, limit: int) -> list[str]:
    if path is None or not safe_is_file(path):
        return []
    hits: list[str] = []
    try:
        with path.open(encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("#"):
                    continue
                if needle in line.lower():
                    hits.append(line.rstrip())
                    if len(hits) >= limit:
                        break
    except OSError:
        return []
    return hits


def search_deep_guides(blood_bin: Path, topics: list[dict[str, str]], needle: str, limit: int) -> list[str]:
    """Search full bodies of all `blood guide <topic>` outputs."""
    hits: list[str] = []
    per_topic_cap = min(5, limit)
    for t in topics:
        if len(hits) >= limit:
            break
        topic_id = t["id"]
        rc, body = run_short([str(blood_bin), "guide", topic_id], timeout=3.0)
        if rc != 0 or not body:
            continue
        topic_hits = 0
        for lineno, line in enumerate(body.splitlines(), start=1):
            if needle in line.lower():
                hits.append(f"{topic_id}:{lineno}: {line.strip()}")
                topic_hits += 1
                if topic_hits >= per_topic_cap or len(hits) >= limit:
                    break
    return hits


def run_search(term: str, scope: str, limit: int, deep_guides: bool = False) -> dict:
    blood_bin = locate_blood()
    if blood_bin is None:
        return {"error": "blood CLI not found"}
    needle = term.lower()
    rc, ver_out = run_short([str(blood_bin), "--version"], timeout=3.0)
    if rc != 0 or not ver_out:
        return {"error": f"blood --version failed (rc={rc})"}
    m = VER_RE.search(ver_out.splitlines()[0])
    version = m.group(1) if m else None
    share = find_share_dir(blood_bin, version)

    result: dict = {
        "query": term,
        "scope": scope,
        "cli": [],
        "guide": [],
        "guide_deep": [],
        "packages": [],
        "std": [],
        "pkg": [],
    }

    if scope in ("all", "cli"):
        hrc, help_all = run_short([str(blood_bin), "--help-all"], timeout=5.0)
        if hrc != 0:
            return {"error": f"blood --help-all failed (rc={hrc})"}
        cli_hits: list[str] = []
        for line in help_all.splitlines():
            if needle in line.lower():
                cli_hits.append(line.strip())
        for v in sorted(set(VERB_RE.findall(help_all))):
            if len(cli_hits) >= limit:
                break
            vrc, out = run_short([str(blood_bin), v, "-h"], timeout=5.0)
            if vrc != 0:
                continue
            for line in out.splitlines():
                if needle in line.lower():
                    entry = f"[{v}] {line.strip()}"
                    if entry not in cli_hits:
                        cli_hits.append(entry)
                        if len(cli_hits) >= limit:
                            break
        result["cli"] = cli_hits[:limit]

    if scope in ("all", "guide"):
        topics, gerr = parse_guide_topics(blood_bin)
        if gerr:
            return {"error": gerr}
        for t in topics:
            if needle in t["id"].lower() or needle in t["summary"].lower():
                result["guide"].append(f"{t['id']}: {t['summary']}")
                if len(result["guide"]) >= limit:
                    break
        if deep_guides or not result["guide"]:
            result["guide_deep"] = search_deep_guides(blood_bin, topics, needle, limit)

    if scope in ("all", "pkg"):
        _, pkgs, perr = parse_pkg_guide(blood_bin)
        if perr:
            return {"error": perr}
        for p in pkgs:
            if needle in p["entry"].lower() or needle in p["category"].lower():
                result["packages"].append(f"[{p['category']}] {p['entry']}")
                if len(result["packages"]) >= limit:
                    break
        result["pkg"] = search_sig_file((share / "skill" / "pkg.sig") if share else None, needle, limit)

    if scope in ("all", "std"):
        result["std"] = search_sig_file((share / "skill" / "std.sig") if share else None, needle, limit)

    return result


def inspect_git_status(target_dir: Path) -> dict:
    rc, stdout, _ = run_capture(
        ["git", "status", "--porcelain=v1", "-z", "-uall"],
        cwd=target_dir,
        timeout=5.0,
    )
    if rc != 0:
        return {
            "in_repo": False,
            "dirty_count": 0,
            "untracked_count": 0,
            "total_changed": 0,
            "rewrite_apply_blocked": False,
        }
    dirty_count = 0
    untracked_count = 0
    entries = stdout.split("\0")
    i = 0
    while i < len(entries):
        entry = entries[i]
        i += 1
        if len(entry) < 4:
            continue
        xy = entry[:2]
        if xy == "??":
            untracked_count += 1
        else:
            dirty_count += 1
        if "R" in xy or "C" in xy:
            if i < len(entries):
                i += 1
    total = dirty_count + untracked_count
    return {
        "in_repo": True,
        "dirty_count": dirty_count,
        "untracked_count": untracked_count,
        "total_changed": total,
        "rewrite_apply_blocked": total > 0,
    }


def _parse_int(raw: str | None) -> int | None:
    if raw is None:
        return None
    try:
        return int(raw.strip())
    except ValueError:
        return None


def run_doctor(cwd: Path) -> dict:
    env_data = inspect_env(cwd)
    b = env_data["blood"]
    m = env_data["manifest"]
    c = env_data["clang"]
    tools = env_data["host_tools"]
    lp = env_data["linux_perf"]

    blood_bin = Path(b["path"]) if b["path"] else None
    active_ver = b["version"]
    blood_ok = blood_bin is not None and b["version_rc"] == 0

    pin = m["toolchain_pin"]
    if not pin:
        pin_status = "none"
    elif not active_ver:
        pin_status = "unknown"
    elif active_ver == pin:
        pin_status = "match"
    else:
        pin_status = "mismatch"

    api_diff = find_share_file(blood_bin, active_ver, "migrations/api-diff.txt") if blood_bin else None
    share_files = {
        "share_dir": b["share_dir"],
        "std_sig": b["std_sig"],
        "pkg_sig": b["pkg_sig"],
        "skill_md": b["skill_md"],
        "upgrade_md": b["upgrade_md"],
        "api_diff_txt": str(api_diff) if api_diff else None,
    }

    manifest_root = Path(m["root"]) if m["root"] else None
    git_dir = manifest_root or cwd
    git_info = inspect_git_status(git_dir)

    daemon_val = os.environ.get("BLOOD_DAEMON")
    daemon_enabled = daemon_val == "1"

    clang_path = tools.get("clang")
    clang_ok = bool(clang_path) and c["rc"] == 0 and (
        bool(c["apple_clang"]) or (c["major"] is not None and c["major"] >= 16)
    )
    lld_path = tools.get("ld.lld")
    profdata_path = tools.get("llvm-profdata")

    lint_root = manifest_root or cwd
    lint_cfg_path = lint_root / "blood-lint.json"
    has_lint_cfg = bool(m["has_blood_lint"])

    paranoid_val = _parse_int(lp["perf_event_paranoid"])
    governor = lp["scaling_governor"]

    warnings: list[str] = []
    if blood_bin is None:
        warnings.append("blood CLI not found on PATH or standard install locations")
    elif b["version_rc"] != 0:
        warnings.append(f"blood --version failed (rc={b['version_rc']})")
    if pin_status == "mismatch":
        warnings.append(f"toolchain pin mismatch: manifest pins {pin}, active CLI is {active_ver}")
    elif pin_status == "unknown":
        warnings.append(f"toolchain pin {pin} could not be verified (active version unknown)")
    if git_info["rewrite_apply_blocked"]:
        warnings.append(
            f"git tree has {git_info['dirty_count']} modified and {git_info['untracked_count']} untracked "
            "file(s); `blood rewrite --apply` will refuse without --allow-dirty"
        )
    if manifest_root is not None and not daemon_val:
        warnings.append("BLOOD_DAEMON unset (set BLOOD_DAEMON=1 to speed up repeated check/build)")
    if not clang_path:
        if c.get("error"):
            warnings.append(c["error"])
        else:
            warnings.append("Clang not found (native builds need Clang 16+ or Apple Clang; set BLOOD_CC if elsewhere)")
    elif c["rc"] != 0:
        warnings.append(f"Clang failed to run (rc={c['rc']})")
    elif not c["apple_clang"] and c["major"] is not None and c["major"] < 16:
        warnings.append(f"Clang {c['major']} is too old (native builds need Clang 16+)")
    if not lld_path and sys.platform.startswith("linux"):
        warnings.append("ld.lld not found (Linux-only; required for --lto thin)")
    if not profdata_path:
        warnings.append("llvm-profdata not found (required for --pgo)")
    if blood_ok:
        for label, val in (
            ("std.sig", share_files["std_sig"]),
            ("pkg.sig", share_files["pkg_sig"]),
            ("SKILL.md", share_files["skill_md"]),
            ("UPGRADE.md", share_files["upgrade_md"]),
            ("api-diff.txt", share_files["api_diff_txt"]),
        ):
            if not val:
                warnings.append(f"toolchain share file missing: {label}")
    if paranoid_val is not None and paranoid_val > 2:
        warnings.append(f"Linux perf_event_paranoid={paranoid_val} (>2 restricts hardware perf counters)")
    if governor == "powersave":
        warnings.append("Linux scaling_governor=powersave (may skew benchmarks)")

    return {
        "ok": blood_ok and pin_status != "mismatch",
        "cwd": str(cwd),
        "blood": {
            "path": b["path"],
            "version": active_ver,
            "raw_version": b["raw_version"],
            "version_rc": b["version_rc"],
        },
        "manifest": {
            "path": m["path"],
            "root": m["root"],
            "toolchain_pin": pin,
            "pin_status": pin_status,
        },
        "git": git_info,
        "blood_daemon": {"value": daemon_val, "enabled": daemon_enabled},
        "toolchain_deps": {
            "clang": {
                "path": clang_path,
                "major": c["major"],
                "apple_clang": c["apple_clang"],
                "ok": clang_ok,
                "error": c.get("error"),
            },
            "ld_lld": {"path": lld_path, "ok": bool(lld_path), "note": "Linux-only; required for --lto thin"},
            "llvm_profdata": {"path": profdata_path, "ok": bool(profdata_path), "note": "required for --pgo"},
        },
        "share_files": share_files,
        "blood_lint_json": {"present": has_lint_cfg, "path": str(lint_cfg_path) if has_lint_cfg else None},
        "linux_perf": {"perf_event_paranoid": paranoid_val, "scaling_governor": governor},
        "warnings": warnings,
    }


def _extract_diags_from_json(raw_stdout: str, raw_stderr: str, key_candidates: tuple[str, ...]) -> tuple[object | None, list[str]]:
    parsed: object | None = None
    try:
        parsed = json.loads(raw_stdout)
    except json.JSONDecodeError:
        snippet = [line.strip() for line in (raw_stderr or raw_stdout).splitlines() if line.strip()]
        return None, snippet[:20]

    diags: list[str] = []
    if isinstance(parsed, dict):
        items: list = []
        for k in key_candidates:
            val = parsed.get(k)
            if isinstance(val, list) and val:
                items = val
                break
        for item in items:
            if isinstance(item, str):
                diags.append(item)
            elif isinstance(item, dict):
                code = item.get("code") or item.get("rule") or item.get("kind") or item.get("severity") or "finding"
                msg = item.get("message") or item.get("summary") or json.dumps(item)
                span = item.get("span") if isinstance(item.get("span"), dict) else {}
                loc = item.get("file") or item.get("path") or span.get("file") or ""
                line_no = item.get("line") if item.get("line") is not None else span.get("line")
                where = f"{loc}:{line_no}: " if (loc and line_no is not None) else (f"{loc}: " if loc else "")
                diags.append(f"{where}[{code}] {msg}")
            else:
                diags.append(str(item))
        if not diags and (isinstance(parsed.get("error"), str) or isinstance(parsed.get("message"), str)):
            err = parsed.get("error") or "error"
            msg = parsed.get("message") or "failed"
            diags.append(f"[{err}] {msg}")
    return parsed, diags


def run_gate(
    cwd: Path,
    skip_tests: bool = False,
    k_filters: list[str] | None = None,
    all_reaching: bool = False,
    dead: bool = False,
) -> tuple[dict, int]:
    blood_bin = locate_blood()
    if blood_bin is None:
        return (
            {
                "ok": False,
                "cwd": str(cwd),
                "stage_failed": "setup",
                "steps": {},
                "diags": ["blood CLI not found on PATH or standard install locations"],
                "next_cmd": "blood --version",
            },
            1,
        )

    steps: dict = {}

    # 1. check
    t0 = time.monotonic()
    crc, c_out, c_err = run_capture([str(blood_bin), "--json", "check"], cwd=cwd, timeout=None)
    c_ms = int((time.monotonic() - t0) * 1000)
    c_parsed, c_diags = _extract_diags_from_json(c_out, c_err, ("diagnostics", "errors"))
    c_ok = crc == 0 and (not isinstance(c_parsed, dict) or c_parsed.get("ok") is not False)
    if not c_ok and not c_diags:
        c_diags = [f"blood check exited {crc}"]
    steps["check"] = {"ok": c_ok, "rc": crc, "elapsed_ms": c_ms, "diag_count": len(c_diags)}
    if not c_ok:
        return (
            {
                "ok": False,
                "cwd": str(cwd),
                "stage_failed": "check",
                "steps": steps,
                "diags": c_diags,
                "next_cmd": "blood check",
            },
            1,
        )

    # 2. test (unless --skip-tests)
    if skip_tests:
        steps["test"] = {"ok": True, "skipped": True, "rc": None, "elapsed_ms": 0, "summary": None}
    else:
        test_cmd = [str(blood_bin), "--format=compact", "test"]
        for k in k_filters or []:
            test_cmd.append(f"-k={k}")
        if all_reaching:
            test_cmd.append("--all-reaching")
        t1 = time.monotonic()
        trc, t_out, t_err = run_capture(test_cmd, cwd=cwd, timeout=None)
        t_ms = int((time.monotonic() - t1) * 1000)
        combined = "\n".join(part for part in (t_out.strip(), t_err.strip()) if part)
        summary: dict | None = None
        sm = TEST_SUMMARY_RE.search(combined)
        if sm:
            keys = ("listed", "picked", "executed", "passed", "failed", "skipped", "refused")
            summary = {k: int(sm.group(idx)) for idx, k in enumerate(keys, start=1)}
        zero_matching = trc == 2 and "no matching tests" in combined.lower()
        t_ok = trc == 0
        steps["test"] = {
            "ok": t_ok,
            "skipped": False,
            "rc": trc,
            "elapsed_ms": t_ms,
            "summary": summary,
            "zero_matching": zero_matching,
        }
        if not t_ok:
            t_diags = [line.strip() for line in combined.splitlines() if line.strip()]
            if zero_matching:
                t_diags = ["blood test exited 2: zero matching tests", *t_diags]
            elif not t_diags:
                t_diags = [f"blood test exited {trc}"]
            rerun_m = TEST_RERUN_RE.search(combined)
            if rerun_m:
                next_cmd = rerun_m.group(1).strip()
            elif zero_matching:
                next_cmd = "blood test --list"
            elif summary and summary["failed"] > 0:
                next_cmd = "blood test --failed"
            else:
                next_cmd = "blood test"
            exit_code = 2 if trc == 2 else 1
            return (
                {
                    "ok": False,
                    "cwd": str(cwd),
                    "stage_failed": "test",
                    "steps": steps,
                    "diags": t_diags,
                    "next_cmd": next_cmd,
                },
                exit_code,
            )

    # 3. lint (+ optional --dead)
    lint_cmd = [str(blood_bin), "--json", "lint"]
    if dead:
        lint_cmd.append("--dead")
    t2 = time.monotonic()
    lrc, l_out, l_err = run_capture(lint_cmd, cwd=cwd, timeout=None)
    l_ms = int((time.monotonic() - t2) * 1000)
    l_parsed, l_diags = _extract_diags_from_json(l_out, l_err, ("findings", "diagnostics", "errors"))
    errors = warnings = advice = dead_count = 0
    if isinstance(l_parsed, dict):
        errors = int(l_parsed.get("errors") or 0)
        warnings = int(l_parsed.get("warnings") or 0)
        advice = int(l_parsed.get("advice") or 0)
        dead_obj = l_parsed.get("dead")
        if isinstance(dead_obj, dict):
            dead_count = int(dead_obj.get("dead_count") or 0)
            for item in dead_obj.get("dead") or []:
                if isinstance(item, dict):
                    loc = item.get("file") or ""
                    line_no = item.get("line")
                    where = f"{loc}:{line_no}: " if (loc and line_no is not None) else (f"{loc}: " if loc else "")
                    name = item.get("name") or item.get("binding") or json.dumps(item)
                    kind = item.get("kind") or "def"
                    l_diags.append(f"{where}[dead:{kind}] {name}")
    l_ok = lrc == 0 and errors == 0 and warnings == 0
    if not l_ok and not l_diags:
        l_diags = [f"blood lint exited {lrc}"]
    steps["lint"] = {
        "ok": l_ok,
        "rc": lrc,
        "elapsed_ms": l_ms,
        "errors": errors,
        "warnings": warnings,
        "advice": advice,
        "dead_count": dead_count,
    }
    if not l_ok:
        if dead and dead_count > 0 and errors == 0 and warnings == 0:
            next_cmd = "blood lint --dead"
        elif warnings > 0:
            next_cmd = "blood lint --fix --dry-run"
        else:
            next_cmd = "blood lint"
        return (
            {
                "ok": False,
                "cwd": str(cwd),
                "stage_failed": "lint",
                "steps": steps,
                "diags": l_diags,
                "next_cmd": next_cmd,
            },
            1,
        )

    return (
        {
            "ok": True,
            "cwd": str(cwd),
            "stage_failed": None,
            "steps": steps,
            "diags": [],
            "next_cmd": None,
        },
        0,
    )


def _format_cmd_section(title: str, rc: int, stdout: str, stderr: str) -> str:
    parts = [f"## {title} (rc={rc})", ""]
    if stdout:
        parts.append(stdout.rstrip("\n"))
    if stderr:
        parts.append("")
        parts.append("### stderr")
        parts.append(stderr.rstrip("\n"))
    if not stdout and not stderr:
        parts.append("(empty)")
    parts.append("")
    return "\n".join(parts)


def _collect_untracked_section(cwd: Path) -> tuple[str, int]:
    rc, raw_out, raw_err = run_capture(
        ["git", "ls-files", "--others", "--exclude-standard", "-z", "--", ".", *DIFF_EXCLUDE_PATHSPECS],
        cwd=cwd,
        timeout=None,
    )
    if rc != 0:
        return _format_cmd_section("untracked source files", rc, "", raw_err), 0
    rels = [entry for entry in raw_out.split("\0") if entry]
    if not rels:
        return "## untracked source files (0)\n\n(none)\n", 0
    parts = [f"## untracked source files ({len(rels)})", ""]
    for rel in rels:
        fpath = cwd / rel
        try:
            if fpath.is_symlink():
                parts.append(f"### {rel} (symlink -> {os.readlink(fpath)})")
                parts.append("")
                continue
            if not fpath.is_file():
                continue
            data = fpath.read_bytes()
        except OSError as exc:
            parts.append(f"### {rel} (unreadable: {exc})")
            parts.append("")
            continue
        parts.append(f"### {rel} ({len(data)} bytes)")
        parts.append("")
        if b"\x00" in data:
            parts.append("(binary file omitted)")
        else:
            text = data.decode("utf-8", errors="replace")
            parts.append(text.rstrip("\n") if text else "(empty)")
        parts.append("")
    return "\n".join(parts), len(rels)


def run_review_pack(cwd: Path, out_path: Path | None = None, skip_tests: bool = False) -> tuple[dict, int]:
    blood_bin = locate_blood()
    if blood_bin is None:
        return {"ok": False, "error": "blood CLI not found on PATH or standard install locations"}, 1

    _, ver_out, _ = run_capture([str(blood_bin), "--version"], cwd=cwd, timeout=5.0)
    ver_line = ver_out.splitlines()[0].strip() if ver_out.strip() else "unknown"

    gs_rc, gs_out, gs_err = run_capture(["git", "status", "-s", "--", "."], cwd=cwd, timeout=None)
    git_in_repo = gs_rc == 0
    untracked_section = ""
    untracked_count = 0
    if git_in_repo:
        head_rc, _, _ = run_capture(["git", "rev-parse", "--verify", "HEAD"], cwd=cwd, timeout=5.0)
        if head_rc == 0:
            gd_rc, gd_out, gd_err = run_capture(
                ["git", "diff", "HEAD", "--", ".", *DIFF_EXCLUDE_PATHSPECS],
                cwd=cwd,
                timeout=None,
            )
        else:
            gdc_rc, gdc_out, gdc_err = run_capture(
                ["git", "diff", "--cached", "--", ".", *DIFF_EXCLUDE_PATHSPECS],
                cwd=cwd,
                timeout=None,
            )
            gdu_rc, gdu_out, gdu_err = run_capture(
                ["git", "diff", "--", ".", *DIFF_EXCLUDE_PATHSPECS],
                cwd=cwd,
                timeout=None,
            )
            gd_rc = gdc_rc if gdc_rc != 0 else gdu_rc
            gd_out = "\n".join(part.rstrip("\n") for part in (gdc_out, gdu_out) if part.strip())
            if gd_out:
                gd_out += "\n"
            gd_err = "\n".join(part.rstrip("\n") for part in (gdc_err, gdu_err) if part.strip())
        untracked_section, untracked_count = _collect_untracked_section(cwd)
    else:
        gd_rc, gd_out, gd_err = gs_rc, "", gs_err

    c_rc, c_out, c_err = run_capture([str(blood_bin), "--json", "check"], cwd=cwd, timeout=None)
    l_rc, l_out, l_err = run_capture([str(blood_bin), "--json", "lint"], cwd=cwd, timeout=None)
    if skip_tests:
        t_rc: int | None = None
        t_out = ""
        t_err = ""
    else:
        t_rc, t_out, t_err = run_capture([str(blood_bin), "--format=compact", "test"], cwd=cwd, timeout=None)

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sections = [
        "# agy-blood review pack",
        "",
        f"- Generated: {now_utc}",
        f"- Directory: `{cwd}`",
        f"- Blood: {ver_line}",
        f"- Diff excludes (generated blobs only): `{' '.join(DIFF_EXCLUDE_PATHSPECS)}`",
        "",
        _format_cmd_section("git status -s -- .", gs_rc, gs_out, gs_err),
        _format_cmd_section("git diff (untruncated source)", gd_rc, gd_out, gd_err),
    ]
    if untracked_section:
        sections.append(untracked_section)
    sections.extend(
        [
            _format_cmd_section("blood --json check", c_rc, c_out, c_err),
            _format_cmd_section("blood --json lint", l_rc, l_out, l_err),
        ]
    )
    if skip_tests:
        sections.append("## blood --format=compact test\n\n(skipped via --skip-tests)\n")
    else:
        sections.append(_format_cmd_section("blood --format=compact test", int(t_rc or 0), t_out, t_err))
    content = "\n".join(sections)

    try:
        if out_path is not None:
            dest = out_path.expanduser().resolve()
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
        else:
            fd, tmp_name = tempfile.mkstemp(prefix="agy-blood-review-", suffix=".md", dir=tempfile.gettempdir())
            dest = Path(tmp_name)
            fd_owned = True
            try:
                f = os.fdopen(fd, "w", encoding="utf-8")
                fd_owned = False
                with f:
                    f.write(content)
            except OSError:
                if fd_owned:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                try:
                    dest.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
    except OSError as exc:
        return {"ok": False, "error": f"failed to write review pack: {exc}"}, 1

    gate_ok = c_rc == 0 and l_rc == 0 and (skip_tests or t_rc == 0)
    return (
        {
            "ok": True,
            "gate_ok": gate_ok,
            "path": str(dest),
            "bytes": len(content.encode("utf-8")),
            "git_in_repo": git_in_repo,
            "diff_bytes": len(gd_out.encode("utf-8")),
            "untracked_count": untracked_count,
            "check_rc": c_rc,
            "lint_rc": l_rc,
            "test_rc": t_rc,
            "test_skipped": skip_tests,
        },
        0,
    )


def format_env(data: dict) -> str:
    b = data["blood"]
    m = data["manifest"]
    c = data["clang"]
    lp = data["linux_perf"]
    tools = data["host_tools"]
    present = [k for k, v in tools.items() if v]
    missing = [k for k, v in tools.items() if not v]
    lines = [
        f"Blood: {b['raw_version'] or 'not found'} ({b['path'] or 'missing'})",
        f"Share: {b['share_dir'] or 'missing'} (std.sig={'yes' if b['std_sig'] else 'no'}, pkg.sig={'yes' if b['pkg_sig'] else 'no'})",
        f"Manifest: {m['path'] or 'none'} (pin={m['toolchain_pin'] or 'none'}, blood-lint.json={'yes' if m['has_blood_lint'] else 'no'})",
        f"BLOOD_* env: {data['blood_env'] or '(none)'}",
        f"Clang: major={c['major']} apple={c['apple_clang']} path={tools.get('clang') or 'missing'}"
        + (f" error={c['error']}" if c.get("error") else ""),
        f"Host tools present ({len(present)}): {', '.join(present) or 'none'}",
        f"Host tools missing ({len(missing)}): {', '.join(missing) or 'none'}",
    ]
    if lp["perf_event_paranoid"] is not None or lp["scaling_governor"] is not None:
        lines.append(
            f"Linux perf: perf_event_paranoid={lp['perf_event_paranoid']}, scaling_governor={lp['scaling_governor']}"
        )
    return "\n".join(lines)


def format_catalog(data: dict) -> str:
    if "error" in data:
        return f"error: {data['error']}"
    total_flags = sum(len(v) for v in data["flags_by_verb"].values())
    return "\n".join(
        [
            f"Blood {data['version'] or 'unknown'} live catalog:",
            f"- CLI verbs ({len(data['verbs'])}, {total_flags} verb-flag entries): {', '.join(data['verbs'])}",
            f"- Guide topics ({len(data['topics'])}): {', '.join(t['id'] for t in data['topics'])}",
            f"- First-party pkg categories ({len(data['pkg_categories'])}, {data['pkg_count']} entries): {', '.join(data['pkg_categories'])}",
            f"- Indexed namespaces: std={len(data['std_namespaces'])} (std.sig={'yes' if data['has_std_sig'] else 'no'}), pkg={len(data['pkg_namespaces'])} (pkg.sig={'yes' if data['has_pkg_sig'] else 'no'})",
        ]
    )


def format_search(data: dict) -> str:
    if "error" in data:
        return f"error: {data['error']}"
    lines = [f"Search '{data['query']}' (scope={data['scope']}):"]
    for key in ("cli", "guide", "guide_deep", "packages", "std", "pkg"):
        hits = data.get(key) or []
        if hits:
            lines.append(f"\n[{key}] ({len(hits)})")
            for h in hits:
                lines.append(f"  {h}")
    if len(lines) == 1:
        lines.append("  (no hits)")
    return "\n".join(lines)


def format_doctor(data: dict) -> str:
    b = data["blood"]
    m = data["manifest"]
    g = data["git"]
    deps = data["toolchain_deps"]
    lp = data["linux_perf"]
    lines = [
        f"Doctor: {'OK' if data['ok'] else 'FAIL'} ({data['cwd']})",
        f"- Blood: {b['raw_version'] or 'missing'} ({b['path'] or 'not found'})",
        f"- Manifest: {m['path'] or 'none'} (pin={m['toolchain_pin'] or 'none'}, status={m['pin_status']})",
        f"- Git: in_repo={g['in_repo']} dirty={g['dirty_count']} untracked={g['untracked_count']} rewrite_apply_blocked={g['rewrite_apply_blocked']}",
        f"- BLOOD_DAEMON: {data['blood_daemon']['value'] or 'unset'}",
        f"- Deps: clang={'ok' if deps['clang']['ok'] else 'missing/old'} ld.lld={'ok' if deps['ld_lld']['ok'] else 'missing'} llvm-profdata={'ok' if deps['llvm_profdata']['ok'] else 'missing'}",
        f"- blood-lint.json: {'yes' if data['blood_lint_json']['present'] else 'no'}",
    ]
    if lp["perf_event_paranoid"] is not None or lp["scaling_governor"] is not None:
        lines.append(
            f"- Linux perf: perf_event_paranoid={lp['perf_event_paranoid']}, scaling_governor={lp['scaling_governor']}"
        )
    if data["warnings"]:
        lines.append(f"- Warnings ({len(data['warnings'])}):")
        for w in data["warnings"]:
            lines.append(f"  * {w}")
    return "\n".join(lines)


def format_gate(data: dict) -> str:
    status = "OK" if data["ok"] else f"FAIL ({data['stage_failed']})"
    lines = [f"Gate: {status} ({data['cwd']})"]
    for name, st in data["steps"].items():
        if st.get("skipped"):
            lines.append(f"- {name}: skipped")
        else:
            lines.append(f"- {name}: {'ok' if st['ok'] else 'FAIL'} (rc={st['rc']}, {st['elapsed_ms']}ms)")
    for d in data["diags"]:
        lines.append(f"  {d}")
    if data["next_cmd"]:
        lines.append(f"- Next: `{data['next_cmd']}`")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Live Blood toolchain capability probe & index search")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--env", action="store_true", help="Inspect Blood toolchain, nearest manifest, BLOOD_* env, and host tools")
    mode.add_argument("--catalog", action="store_true", help="Summarize live verbs, flags, guide topics, pkg categories, and std/pkg indexes")
    mode.add_argument("--search", metavar="TERM", help="Case-insensitive substring search (use --search=--flag for leading dashes)")
    mode.add_argument("--doctor", action="store_true", help="Run single fast preflight check and report actionable warnings")
    mode.add_argument("--gate", action="store_true", help="Run check -> test -> lint gate (fails loudly on test exit 2)")
    mode.add_argument("--review-pack", action="store_true", help="Write untruncated git status/diff and raw check/lint/test outputs")
    parser.add_argument("--scope", choices=("all", "cli", "guide", "std", "pkg"), default="all")
    parser.add_argument("--deep-guides", action="store_true", help="Search full bodies of all `blood guide <topic>` outputs")
    parser.add_argument("--limit", type=int, default=15)
    parser.add_argument("--cwd", default=".")
    parser.add_argument("--k", action="append", default=[], metavar="SUBSTR", help="Filter tests by substring in --gate (repeatable)")
    parser.add_argument("--all-reaching", action="store_true", help="Pass --all-reaching to `blood test` in --gate")
    parser.add_argument("--skip-tests", action="store_true", help="Skip `blood test` in --gate or --review-pack")
    parser.add_argument("--dead", action="store_true", help="Pass --dead to `blood lint` in --gate")
    parser.add_argument("--out", metavar="PATH", help="Output path for --review-pack (default: temp file)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    limit = max(1, min(args.limit, 200))
    cwd = Path(args.cwd).resolve()
    exit_code = 0
    if args.env:
        data = inspect_env(cwd)
        text = format_env(data)
        exit_code = 1 if "error" in data else 0
    elif args.catalog:
        data = build_catalog()
        text = format_catalog(data)
        exit_code = 1 if "error" in data else 0
    elif args.doctor:
        data = run_doctor(cwd)
        text = format_doctor(data)
        exit_code = 0 if data["ok"] else 1
    elif args.gate:
        data, exit_code = run_gate(
            cwd,
            skip_tests=args.skip_tests,
            k_filters=args.k,
            all_reaching=args.all_reaching,
            dead=args.dead,
        )
        text = format_gate(data)
    elif args.review_pack:
        data, exit_code = run_review_pack(
            cwd,
            out_path=Path(args.out) if args.out else None,
            skip_tests=args.skip_tests,
        )
        text = data["path"] if data.get("ok") else f"error: {data.get('error', 'review-pack failed')}"
    else:
        data = run_search(args.search, args.scope, limit, deep_guides=args.deep_guides)
        text = format_search(data)
        exit_code = 1 if "error" in data else 0

    if args.json:
        print(json.dumps(data, indent=2))
    else:
        sys.stdout.buffer.write((text + "\n").encode("utf-8", errors="replace"))
        sys.stdout.buffer.flush()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())

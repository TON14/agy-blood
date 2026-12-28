#!/usr/bin/env python3
"""Zero-daemon live capability probe & index searcher for the Blood toolchain.

Queries the installed `blood` binary and its live `share/skill/{std.sig,pkg.sig}`
files directly — zero stale snapshots, zero external dependencies, stdlib only.

Modes:
  --env              Active Blood CLI, nearest manifest, BLOOD_* vars, host tools
  --catalog          Live verbs, flags per verb, guide topics, std/pkg namespaces
  --search TERM      Case-insensitive substring search across CLI help, guides,
                     pkg list, std.sig, and pkg.sig (use --search=--flag for flags)
  --scope SCOPE      all | cli | guide | std | pkg (default: all)
  --limit N          Max hits per section in --search (clamped to 1..200; default: 15)
  --cwd DIR          Target workspace directory for --env (default: .)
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
PIN_RE = re.compile(r'(?:^|[{,\s])toolchain\s*:\s*"([^"]+)"')
VER_RE = re.compile(r"\bblood\s+([0-9]+\.[0-9]+\.[0-9]+[^\s),;]*)")
CLANG_RE = re.compile(r"\bclang\s+version\s+([0-9]+)(?:\.[0-9]+)?", re.IGNORECASE)
VERB_RE = re.compile(r"^\s{2}blood\s+([a-z0-9][a-z0-9-]*)(?:\s|$)", re.M)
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


def run_short(cmd: list[str], cwd: Path | None = None, timeout: float = 5.0) -> tuple[int, str]:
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


def run_search(term: str, scope: str, limit: int) -> dict:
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

    result: dict = {"query": term, "scope": scope, "cli": [], "guide": [], "packages": [], "std": [], "pkg": []}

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
    for key in ("cli", "guide", "packages", "std", "pkg"):
        hits = data.get(key) or []
        if hits:
            lines.append(f"\n[{key}] ({len(hits)})")
            for h in hits:
                lines.append(f"  {h}")
    if len(lines) == 1:
        lines.append("  (no hits)")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Live Blood toolchain capability probe & index search")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--env", action="store_true", help="Inspect Blood toolchain, nearest manifest, BLOOD_* env, and host tools")
    mode.add_argument("--catalog", action="store_true", help="Summarize live verbs, flags, guide topics, pkg categories, and std/pkg indexes")
    mode.add_argument("--search", metavar="TERM", help="Case-insensitive substring search (use --search=--flag for leading dashes)")
    parser.add_argument("--scope", choices=("all", "cli", "guide", "std", "pkg"), default="all")
    parser.add_argument("--limit", type=int, default=15)
    parser.add_argument("--cwd", default=".")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    limit = max(1, min(args.limit, 200))
    if args.env:
        data = inspect_env(Path(args.cwd).resolve())
        text = format_env(data)
    elif args.catalog:
        data = build_catalog()
        text = format_catalog(data)
    else:
        data = run_search(args.search, args.scope, limit)
        text = format_search(data)

    if args.json:
        print(json.dumps(data, indent=2))
    else:
        sys.stdout.buffer.write((text + "\n").encode("utf-8", errors="replace"))
        sys.stdout.buffer.flush()
    return 1 if "error" in data else 0


if __name__ == "__main__":
    raise SystemExit(main())

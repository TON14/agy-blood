#!/usr/bin/env python3
r"""Deterministic coverage & drift oracle for agy-blood against the live Blood toolchain.

Uses a small independent CLI/guide/sig parser (never imports blood_probe's parsers
as its own oracle) and caches each `blood <verb> -h` and `blood guide <topic>` call
once per run.

Axes:
  1. cli_verbs:         Every verb from `blood --help-all` in authoring corpus
  2. guide_topics:      Every topic from `blood guide list` in authoring corpus
  3. language_features: Core syntax/attributes/traits in authoring corpus
  4. std_gems:          High-leverage std/bind/cli gems in authoring corpus
  5. budgets:           rules/AGENTS.md < 2048 B; every skills/*/SKILL.md < 6000 B
  6. live_probe:        Independent oracle parity for blood_probe.py --catalog,
                        --env, --doctor, --gate, --review-pack, --examples,
                        --search (incl. --deep-guides, --scope refs & examples),
                        --explain, --health, --lsp, and missing-blood exit
  7. guard_parity:      blood_guard.py value-flag sets, UNAUDITED_CRYPTO_PKGS,
                        and write_file/edit_file manifest guards vs live CLI
                        help, hooks.json matcher, and rules/AGENTS.md
  8. env_drift:         Every BLOOD_* env var in live help/guides covered by
                        blood_probe.BLOOD_ENV_KEYS
  9. json_schemas:      Live `blood --json check|lint|test` (+ --dead + warning
                        span + no_project) emit keys documented in
                        skills/blood/SKILL.md and verify parser parity with
                        blood_probe.parse_lint_diagnostics (not purely
                        independent of blood_probe on this axis)
 10. no_ghost_flags:    Every cited `blood ... <verb> ... --flag` in rules/,
                        skills/, agents/, README.md, and hooks/ hints uses a
                        live verb and live flag (incl. pkg subcommand-only
                        flags, \-continued fenced blocks, and Windows paths);
                        fails loudly on 0 parsed commands.

The authoring coverage corpus intentionally excludes agents/blood-reviewer.md
(only rules/ + skills/**/SKILL.md + skills/**/references/*.md).
"""

from __future__ import annotations

import ast
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "hooks"))
import blood_guard  # noqa: E402
import blood_probe  # noqa: E402

LANGUAGE_FEATURES: list[tuple[str, str]] = [
    ("@derive", r"@derive\b"),
    ("@repr(C)", r"@repr\(C\)"),
    ("@repr(transparent)", r"@repr\(transparent\)"),
    ("@budget", r"@budget\b"),
    ("@overflow", r"@overflow\b"),
    ("@inline", r"@inline\b"),
    ("@cold", r"@cold\b"),
    ("@align", r"@align\b"),
    ("@export", r"@export\b"),
    ("@c_fn", r"@c_fn\b"),
    ("@ptr", r"@ptr\b"),
    ("@objc_block", r"@objc_block\b"),
    ("@tag", r"@tag\b"),
    ("@skip", r"@skip\b"),
    ("@timeout", r"@timeout\b"),
    ("@target", r"@target\b"),
    ("where self", r"\bwhere\s+self\b"),
    ("requires", r"\brequires\b"),
    ("ensures", r"\bensures\b"),
    ("linear", r"\blinear\b"),
    ("view T", r"\bview\s+T\b|\bview\s+str\b"),
    ("needs {", r"\bneeds\s*\{"),
    ("fails {", r"\bfails\s*\{"),
    ("provide {", r"\bprovide\s*\{"),
    ("layer", r"`layer\s+"),
    ("bundle", r"`bundle\s+"),
    ("defer", r"\bdefer\b"),
    ("errdefer", r"\berrdefer\b"),
    ("scope", r"\bscope\b"),
    ("fork", r"\bfork\b"),
    ("race_ok", r"\brace_ok\b"),
    ("with_timeout", r"\bwith_timeout\b"),
    ("continue(", r"\bcontinue\("),
    ("std.SoA", r"\bstd\.SoA\b"),
    ("std.Json", r"\bstd\.Json\b"),
    ("std.JsonSchema", r"\bstd\.JsonSchema\b"),
    ("abi.C", r"\babi\.C\b"),
    ("abi.Metal", r"\babi\.Metal\b"),
    ("abi.Wgsl", r"\babi\.Wgsl\b"),
    ("abi.Hlsl", r"\babi\.Hlsl\b"),
    ("abi.Swift", r"\babi\.Swift\b"),
    ("bind.Pack", r"\bbind\.Pack\b"),
    ("std.simd", r"\bstd\.simd\b"),
]

STD_GEMS: list[tuple[str, str]] = [
    ("std.perf.stats", r"\bstd\.perf\.stats\b"),
    ("PairedRun", r"\bPairedRun\b"),
    ("ratio_ci_95", r"\bratio_ci_95\b"),
    ("HwCounters", r"\bHwCounters\b"),
    ("PerfSampler", r"\bPerfSampler\b"),
    ("RusageDelta", r"\bRusageDelta\b"),
    ("EpochLock", r"\bEpochLock\b"),
    ("std.SecureMap", r"\bstd\.SecureMap\b"),
    ("std.OrderedMap", r"\bstd\.OrderedMap\b"),
    ("std.BTreeMap", r"\bstd\.BTreeMap\b"),
    ("std.BinaryHeap", r"\bstd\.BinaryHeap\b"),
    ("std.SlotMap", r"\bstd\.SlotMap\b"),
    ("std.VecDeque", r"\bstd\.VecDeque\b"),
    ("std.BitSet", r"\bstd\.BitSet\b"),
    ("std.BitMatrix", r"\bstd\.BitMatrix\b"),
    ("std.NonZeroU64", r"\bstd\.NonZeroU64\b"),
    ("std.NonMaxU64", r"\bstd\.NonMaxU64\b"),
    ("std.MmapTable", r"\bstd\.MmapTable\b"),
    ("std.SharedReadWriteMap", r"\bstd\.SharedReadWriteMap\b"),
    ("std.Redacted", r"\bstd\.Redacted\b"),
    ("std.Worklist", r"\bstd\.Worklist\b"),
    ("std.compress", r"\bstd\.compress\b"),
    ("std.bytes.Reader", r"\bstd\.bytes\.Reader\b"),
    ("std.bytes.Writer", r"\bstd\.bytes\.Writer\b"),
    ("std.sys.Poll", r"\bstd\.sys\.Poll\b"),
    ("std.sys.Uring", r"\bstd\.sys\.Uring\b"),
    ("std.sys.caps_snapshot", r"\bstd\.sys\.caps_snapshot\b"),
    ("mmap_shm_ro_fd", r"\bmmap_shm_ro_fd\b"),
    ("mmap_shm_rw_fd", r"\bmmap_shm_rw_fd\b"),
    ("std.sync.CachePadded", r"\bstd\.sync\.CachePadded\b"),
    ("Tasks.Deterministic", r"\bTasks\.Deterministic\b"),
    ("SimClock", r"\bSimClock\b"),
    ("par_for_chunks_mut", r"\bpar_for_chunks_mut\b"),
    ("par_map_dynamic", r"\bpar_map_dynamic\b"),
    ("std.mem.take", r"\bstd\.mem\.take\b"),
    ("std.mem.Arena", r"\bstd\.mem\.Arena\b"),
    ("std.r#test.TempDir", r"std\.r#test\.TempDir"),
    ("std.sys.MemFs", r"\bstd\.sys\.MemFs\b"),
    ("std.bigint", r"\bstd\.bigint\b"),
    ("std.url", r"\bstd\.url\b"),
    ("std.uuid", r"\bstd\.uuid\b"),
    ("std.mime", r"\bstd\.mime\b"),
    ("std.utf16", r"\bstd\.utf16\b"),
    ("cli.*", r"\bcli\.\*"),
    ("std.cpu", r"\bstd\.cpu\b"),
    ("std.hot", r"\bstd\.hot\b"),
]

RULES_BYTE_LIMIT = 2048
SKILL_BYTE_LIMIT = 6000
SHELL_FENCE_LANGS = frozenset({"", "sh", "bash", "shell", "zsh", "console", "ps1", "powershell", "cmd"})
ENV_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
ORACLE_VER_RE = re.compile(r"\bblood\s+([0-9]+\.[0-9]+\.[0-9]+[^\s),;]*)")
ORACLE_DECL_RE = re.compile(
    r"^(?:pub\s+)?(?:(?:shareable|linear)\s+)*(?:fn|struct|enum|trait|const|type|layer|bundle|service|extern\s+service)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)"
)
ORACLE_TOK_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)")
FENCE_RE = re.compile(r"```([^\n`]*)\n([\s\S]*?)```")
INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 20.0,
) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def locate_blood_independent() -> Path | None:
    which = shutil.which("blood")
    if which:
        return Path(which)
    try:
        home = Path.home()
    except RuntimeError:
        home = None
    if home is not None:
        is_win = os.name == "nt" or sys.platform == "win32"
        for name in (("blood.exe", "blood") if is_win else ("blood",)):
            cand = home / ".blood" / "bin" / name
            if cand.is_file() and (is_win or os.access(cand, os.X_OK)):
                return cand
    win_local = os.environ.get("LOCALAPPDATA")
    if win_local:
        cand = Path(win_local) / "Programs" / "Blood" / "bin" / "blood.exe"
        if cand.is_file():
            return cand
    return None


def find_share_dir_independent(blood_bin: Path, version: str | None) -> Path | None:
    candidates: list[Path] = []
    try:
        resolved_dir = blood_bin.resolve().parent
        candidates.append(resolved_dir / "share")
        candidates.append(resolved_dir.parent / "share" / "blood")
    except OSError:
        pass
    try:
        home = Path.home()
    except RuntimeError:
        home = None
    if version and home is not None:
        candidates.append(home / ".blood" / "toolchains" / f"v{version}" / "share")
    win_local = os.environ.get("LOCALAPPDATA")
    if win_local:
        candidates.append(Path(win_local) / "Programs" / "Blood" / "share" / "blood")
    for share in candidates:
        if share.is_dir() and ((share / "skill").is_dir() or (share / "migrations").is_dir()):
            return share
    return None


def oracle_parse_sig_namespaces(sig_path: Path | None, top_level_only: bool = False) -> list[str]:
    """Independent minimal .sig namespace extractor (handles nested generics, skips traits/primitives)."""
    if sig_path is None or not sig_path.is_file():
        return []
    found: set[str] = set()
    for raw_line in sig_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        dm = ORACLE_DECL_RE.match(line)
        if dm:
            sym = dm.group(1)
            found.add(sym.split(".", 1)[0] if top_level_only else sym)
            continue
        if line.startswith("impl<"):
            angle = 0
            after_idx = -1
            for idx in range(4, len(line)):
                ch = line[idx]
                if ch == "<":
                    angle += 1
                elif ch == ">":
                    angle -= 1
                    if angle == 0:
                        after_idx = idx + 1
                        break
            if after_idx < 0:
                continue
            rest = line[after_idx:]
        elif len(line) > 4 and line.startswith("impl") and line[4].isspace():
            rest = line[4:]
        else:
            continue
        angle = paren = bracket = 0
        for_idx = -1
        for idx, ch in enumerate(rest):
            if ch == "<":
                angle += 1
            elif ch == ">" and angle > 0:
                angle -= 1
            elif ch == "(":
                paren += 1
            elif ch == ")" and paren > 0:
                paren -= 1
            elif ch == "[":
                bracket += 1
            elif ch == "]" and bracket > 0:
                bracket -= 1
            elif angle == 0 and paren == 0 and bracket == 0 and rest.startswith(" for ", idx):
                for_idx = idx
                break
        target = rest[for_idx + 5 :].strip() if for_idx != -1 else rest.strip()
        tm = ORACLE_TOK_RE.match(target)
        if tm and "." in tm.group(1):
            sym = tm.group(1)
            found.add(sym.split(".", 1)[0] if top_level_only else sym)
    return sorted(found)


def _extract_flags_from_help(help_text: str) -> tuple[list[str], set[str], set[str], dict[str, set[str]]]:
    """Return (all_flags_sorted, value_flags, global_flags, subcmd_only_flag_map)."""
    all_flags: set[str] = set()
    value_flags: set[str] = set()
    in_section = False
    for line in help_text.splitlines():
        if line.startswith(("usage:", "flags:")):
            in_section = True
            _collect_line_flags(line, all_flags, value_flags)
        elif in_section and line.startswith(("  ", "\t")) and ("--" in line or "-" in line):
            _collect_line_flags(line, all_flags, value_flags)
        else:
            in_section = False

    gm = re.search(r"^global:\s*(.+)$", help_text, re.M)
    global_flags = set(re.findall(r"--[a-z][a-z0-9-]*", gm.group(1))) if gm else set()

    # Parse notes such as "--branch names pkg add's dependency git branch, and every other pkg subcommand rejects it."
    subcmd_only: dict[str, set[str]] = {}
    for fm, sub in re.findall(r"(--[a-z][a-z0-9-]*)\s+names\s+pkg\s+([a-z0-9-]+)'s\b", help_text):
        subcmd_only.setdefault(fm, set()).add(sub)
    return sorted(all_flags), value_flags, global_flags, subcmd_only


def _collect_line_flags(line: str, all_flags: set[str], value_flags: set[str]) -> None:
    all_flags.update(re.findall(r"--[a-z][a-z0-9-]*", line))
    # Match --flag=VAL and [--flag VAL] / --flag VAL (excluding lowercase prose words after standalone flags)
    for m in re.finditer(r"(--[a-z][a-z0-9-]*)(?:=([A-Za-z0-9_|<>.]+)|\s+([A-Z][A-Z0-9_|<>.]*))", line):
        value_flags.add(m.group(1))
    # Match short value flags in usage syntax such as [-k TEXT] or [-o OUT]
    for m in re.finditer(r"(?<![A-Za-z0-9-])(-[a-zA-Z])\s+([A-Z][A-Z0-9_|]*)", line):
        value_flags.add(m.group(1))


def collect_live_snapshot(blood_bin: Path) -> dict:
    """Query live Blood CLI once per verb and once per guide topic."""
    vrc, ver_out, ver_err = run_cmd([str(blood_bin), "--version"])
    if vrc != 0:
        raise RuntimeError(f"blood --version failed (rc={vrc})")
    ver_line = (ver_out.strip() or ver_err.strip()).splitlines()[0]
    vm = ORACLE_VER_RE.search(ver_line)
    version = vm.group(1) if vm else None

    hrc, help_all, _ = run_cmd([str(blood_bin), "--help-all"])
    if hrc != 0 or not help_all:
        raise RuntimeError(f"blood --help-all failed (rc={hrc})")
    verbs = sorted(set(re.findall(r"^\s{2}blood\s+([a-z0-9][a-z0-9-]*)(?:\s|$)", help_all, re.M)))
    if not verbs:
        raise RuntimeError("blood --help-all parsed zero verbs")
    gm = re.search(r"^Global flags:\s*(.+)$", help_all, re.M)
    if not gm:
        raise RuntimeError("blood --help-all missing Global flags line")
    value_global_flags = set(re.findall(r"(--[a-z][a-z0-9-]*)[ =][A-Za-z0-9_|]+", gm.group(1)))
    if not value_global_flags:
        raise RuntimeError("blood --help-all parsed zero value-taking global flags")

    verb_helps: dict[str, str] = {}
    flags_by_verb: dict[str, list[str]] = {}
    value_flags_by_verb: dict[str, set[str]] = {}
    global_flags_by_verb: dict[str, set[str]] = {}
    pkg_only_flags: dict[str, set[str]] = {}
    for verb in verbs:
        rc, out, err = run_cmd([str(blood_bin), verb, "-h"])
        if rc != 0 or not out:
            raise RuntimeError(f"blood {verb} -h failed (rc={rc})")
        verb_helps[verb] = out + ("\n" + err if err else "")
        vflags, vval, vg, sub_only = _extract_flags_from_help(out)
        if not vg:
            raise RuntimeError(f"blood {verb} -h missing or empty global: line")
        flags_by_verb[verb] = vflags
        value_flags_by_verb[verb] = vval
        global_flags_by_verb[verb] = vg
        if verb == "pkg":
            pkg_only_flags = sub_only

    lrc, glist, _ = run_cmd([str(blood_bin), "guide", "list"])
    if lrc != 0 or not glist:
        raise RuntimeError(f"blood guide list failed (rc={lrc})")
    topics = [
        m.group(1)
        for line in glist.splitlines()
        if (m := re.match(r"^\s{2}([a-z][a-z0-9-]*)\s{2,}(.+)$", line))
    ]
    if not topics:
        raise RuntimeError("blood guide list parsed zero topics")

    guide_texts: dict[str, str] = {}
    for topic in topics:
        grc, gout, gerr = run_cmd([str(blood_bin), "guide", topic])
        if grc != 0 or not gout:
            raise RuntimeError(f"blood guide {topic} failed (rc={grc})")
        guide_texts[topic] = gout + ("\n" + gerr if gerr else "")

    pkg_cats: list[str] = []
    in_catalog = False
    for line in guide_texts.get("packages", "").splitlines():
        if line.strip() == "# Blood packages":
            in_catalog = True
            continue
        if in_catalog and line.startswith("## "):
            pkg_cats.append(line[3:].strip())
    if not pkg_cats:
        raise RuntimeError("blood guide packages parsed zero categories")

    rrc, rlist, _ = run_cmd([str(blood_bin), "rewrite", "--list"])
    if rrc != 0 or not rlist:
        raise RuntimeError(f"blood rewrite --list failed (rc={rrc})")
    rewrite_passes = [
        line.strip()
        for line in rlist.splitlines()
        if re.match(r"^[a-z0-9][a-z0-9_-]*$", line.strip())
    ]
    if not rewrite_passes:
        raise RuntimeError("blood rewrite --list parsed zero passes")

    share_dir = find_share_dir_independent(blood_bin, version)
    share_ver: str | None = None
    if share_dir is not None and (share_dir / "skill" / ".version").is_file():
        raw = (share_dir / "skill" / ".version").read_text(encoding="utf-8", errors="replace").strip()
        share_ver = raw or None
    share_skew = bool(version and share_ver and share_ver != version)

    std_sig = (share_dir / "skill" / "std.sig") if share_dir else None
    pkg_sig = (share_dir / "skill" / "pkg.sig") if share_dir else None

    all_help_and_guide = "\n".join([help_all, *verb_helps.values(), *guide_texts.values()])
    live_env_vars = sorted(set(re.findall(r"\bBLOOD_[A-Z0-9_]+\b", all_help_and_guide)))

    return {
        "version": version,
        "share_dir": share_dir,
        "share_skill_version": share_ver,
        "share_version_skew": share_skew,
        "std_sig": std_sig if (std_sig and std_sig.is_file()) else None,
        "pkg_sig": pkg_sig if (pkg_sig and pkg_sig.is_file()) else None,
        "verbs": verbs,
        "flags_by_verb": flags_by_verb,
        "value_flags_by_verb": value_flags_by_verb,
        "global_flags_by_verb": global_flags_by_verb,
        "value_global_flags": value_global_flags,
        "pkg_only_flags": pkg_only_flags,
        "topics": topics,
        "pkg_cats": pkg_cats,
        "rewrite_passes": rewrite_passes,
        "live_env_vars": live_env_vars,
        "std_namespaces": oracle_parse_sig_namespaces(std_sig if (std_sig and std_sig.is_file()) else None),
        "pkg_namespaces": oracle_parse_sig_namespaces(
            pkg_sig if (pkg_sig and pkg_sig.is_file()) else None,
            top_level_only=True,
        ),
        "pkg_namespaces_full": oracle_parse_sig_namespaces(
            pkg_sig if (pkg_sig and pkg_sig.is_file()) else None,
            top_level_only=False,
        ),
    }


def authoring_corpus() -> str:
    """Only rules/ and skills/ markdown (explicitly excludes agents/blood-reviewer.md)."""
    chunks: list[str] = []
    rules_dir = ROOT / "rules"
    if rules_dir.is_dir():
        for f in sorted(rules_dir.rglob("*.md")):
            chunks.append(f.read_text(encoding="utf-8", errors="replace"))
    skills_dir = ROOT / "skills"
    if skills_dir.is_dir():
        for f in sorted(skills_dir.rglob("*.md")):
            chunks.append(f.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(chunks)


def ghost_flag_corpus() -> str:
    """rules/, skills/, agents/, README.md, and backticked hints in hooks/*.py."""
    chunks: list[str] = []
    for sub in ("rules", "skills", "agents"):
        d = ROOT / sub
        if d.is_dir():
            for f in sorted(d.rglob("*.md")):
                chunks.append(f.read_text(encoding="utf-8", errors="replace"))
    readme = ROOT / "README.md"
    if readme.is_file():
        chunks.append(readme.read_text(encoding="utf-8", errors="replace"))
    hooks_dir = ROOT / "hooks"
    if hooks_dir.is_dir():
        for hf in sorted(hooks_dir.glob("*.py")):
            tree = ast.parse(hf.read_text(encoding="utf-8", errors="replace"), filename=str(hf))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if "blood " in node.value and "`" in node.value:
                        chunks.append(node.value)
    return "\n".join(chunks)


def score_regex(axis_name: str, corpus: str, items: list[tuple[str, str]]) -> dict:
    if not items:
        return {"found": 0, "total": 0, "pct": 0.0, "missing": [f"{axis_name}: parsed 0 items"]}
    found = 0
    missing: list[str] = []
    for label, pattern in items:
        if re.search(pattern, corpus):
            found += 1
        else:
            missing.append(label)
    return {"found": found, "total": len(items), "pct": round((found / len(items)) * 100.0, 1), "missing": missing}


def check_budgets() -> dict:
    checks: list[tuple[str, bool, str]] = []
    rules = ROOT / "rules" / "AGENTS.md"
    if not rules.is_file():
        checks.append(("rules/AGENTS.md", False, "rules/AGENTS.md missing"))
    else:
        sz = rules.stat().st_size
        checks.append(("rules/AGENTS.md", sz < RULES_BYTE_LIMIT, f"rules/AGENTS.md={sz}B (>={RULES_BYTE_LIMIT}B)"))
    skill_files = sorted((ROOT / "skills").glob("*/SKILL.md"))
    if not skill_files:
        checks.append(("skills", False, "no skills/*/SKILL.md found"))
    for sf in skill_files:
        rel = sf.relative_to(ROOT).as_posix()
        sz = sf.stat().st_size
        checks.append((rel, sz < SKILL_BYTE_LIMIT, f"{rel}={sz}B (>={SKILL_BYTE_LIMIT}B)"))
    missing = [detail for _name, ok, detail in checks if not ok]
    found = len(checks) - len(missing)
    return {
        "found": found,
        "total": len(checks),
        "pct": round((found / len(checks)) * 100.0, 1) if checks else 0.0,
        "missing": missing,
    }


def extract_rule_crypto_pkgs(rules_text: str) -> set[str]:
    """Extract unaudited pkg/* entries strictly from the Pre-alpha safety bullet."""
    safety_lines = [
        ln for ln in rules_text.splitlines()
        if re.search(r"\bPre-alpha safety\b", ln, re.IGNORECASE)
    ]
    return {p.replace("/", ".") for p in re.findall(r"\bpkg/([A-Za-z0-9_./-]+)", "\n".join(safety_lines))}


def check_guard_parity(snap: dict) -> dict:
    checks: list[tuple[str, bool, str]] = []

    expected_globals = snap["value_global_flags"]
    actual_globals = set(blood_guard.BLOOD_GLOBAL_VALUE_FLAGS)
    checks.append(
        (
            "guard.BLOOD_GLOBAL_VALUE_FLAGS",
            actual_globals == expected_globals,
            f"guard.BLOOD_GLOBAL_VALUE_FLAGS mismatch: extra={sorted(actual_globals - expected_globals)} missing={sorted(expected_globals - actual_globals)}",
        )
    )

    # Intersect global value flags with each verb's actual global: list so verbs
    # that omit store globals (e.g. pkg, rewrite) are not required to carry them.
    # blood_guard currently unions BLOOD_GLOBAL_VALUE_FLAGS into both sets, so
    # inherited globals are allowed as extras while any non-global extra fails.
    pkg_val = snap["value_flags_by_verb"].get("pkg", set())
    pkg_globals = snap["global_flags_by_verb"].get("pkg", set())
    expected_pkg = pkg_val | (expected_globals & pkg_globals)
    actual_pkg = set(blood_guard.PKG_ADD_VALUE_FLAGS)
    pkg_missing = sorted(expected_pkg - actual_pkg)
    pkg_unexpected = sorted(actual_pkg - (expected_pkg | expected_globals))
    checks.append(
        (
            "guard.PKG_ADD_VALUE_FLAGS",
            not pkg_missing and not pkg_unexpected,
            f"guard.PKG_ADD_VALUE_FLAGS mismatch: extra={pkg_unexpected} missing={pkg_missing}",
        )
    )

    # blood_guard intentionally omits --pass from REWRITE_VALUE_FLAGS so its
    # dedicated --pass branch intercepts flip-visibility before falling through.
    rw_val = snap["value_flags_by_verb"].get("rewrite", set())
    rw_globals = snap["global_flags_by_verb"].get("rewrite", set())
    expected_rw = (rw_val - {"--pass"}) | (expected_globals & rw_globals)
    actual_rw = set(blood_guard.REWRITE_VALUE_FLAGS)
    rw_missing = sorted(expected_rw - actual_rw)
    rw_unexpected = sorted(actual_rw - (expected_rw | expected_globals))
    pass_skip_ok = blood_guard.check_run_command("blood rewrite --pass --allow-dirty --apply") == {}
    pass_after_ok = (
        blood_guard.check_run_command("blood rewrite --allow-dirty --pass foo --apply").get("decision") == "ask"
    )
    checks.append(
        (
            "guard.REWRITE_VALUE_FLAGS",
            "--pass" in rw_val
            and "--pass" not in actual_rw
            and not rw_missing
            and not rw_unexpected
            and pass_skip_ok
            and pass_after_ok,
            f"guard.REWRITE_VALUE_FLAGS mismatch: extra={rw_unexpected} missing={rw_missing} "
            f"pass_in_live={'--pass' in rw_val} pass_in_set={'--pass' in actual_rw} "
            f"pass_skip_ok={pass_skip_ok} pass_after_ok={pass_after_ok}",
        )
    )

    rules_text = (ROOT / "rules" / "AGENTS.md").read_text(encoding="utf-8", errors="replace")
    rule_pkgs = extract_rule_crypto_pkgs(rules_text)
    guard_pkgs = {p.replace("/", ".") for p in blood_guard.UNAUDITED_CRYPTO_PKGS}
    checks.append(
        (
            "guard.UNAUDITED_CRYPTO_PKGS",
            bool(rule_pkgs) and guard_pkgs == rule_pkgs,
            f"guard.UNAUDITED_CRYPTO_PKGS mismatch vs rules/AGENTS.md: extra={sorted(guard_pkgs - rule_pkgs)} missing={sorted(rule_pkgs - guard_pkgs)}",
        )
    )

    cache_ask_ok = (
        blood_guard.check_run_command("blood cache prune").get("decision") == "ask"
        and blood_guard.check_run_command("blood cache prune --dry-run") == {}
    )
    checks.append(
        (
            "guard.cache_prune_dry_run",
            cache_ask_ok,
            "blood_guard failed cache prune / --dry-run contract",
        )
    )

    hooks_cfg = json.loads((ROOT / "hooks.json").read_text(encoding="utf-8"))
    matcher = hooks_cfg.get("blood-guard", {}).get("PreToolUse", [{}])[0].get("matcher", "")
    matcher_tools = {t.strip() for t in matcher.split("|") if t.strip()}
    expected_tools = {"run_command", "search_web", "write_file", "edit_file"}
    checks.append(
        (
            "guard.hooks_matcher_manifest_tools",
            matcher_tools == expected_tools,
            f"hooks.json blood-guard matcher mismatch: got={sorted(matcher_tools)} expected={sorted(expected_tools)}",
        )
    )

    manifest_ok = (
        blood_guard.evaluate(
            {"toolCall": {"name": "write_file", "args": {"Path": "package.blood", "Content": 'Package { name: "p", caps: [], deps: [Dep { path: "../pkg/tls" }] }\n'}}}
        ).get("decision") == "ask"
        and blood_guard.evaluate(
            {"toolCall": {"name": "edit_file", "args": {"Path": "package.blood", "Replacement": 'ffi: Ffi { symbols: ["*"] }'}}}
        ).get("decision") == "ask"
        and blood_guard.evaluate(
            {"toolCall": {"name": "write_file", "args": {"Path": "package.blood", "Content": 'Package { name: "p", caps: [], ffi: Ffi { symbols: ["blood_sum_u32"] } }\n'}}}
        ) == {}
        and blood_guard.evaluate(
            {"toolCall": {"name": "write_file", "args": {"Path": "lib.blood", "Content": 'path: "../pkg/tls"\nsymbols: ["*"]\n'}}}
        ) == {}
    )
    checks.append(
        (
            "guard.manifest_guard_parity",
            manifest_ok,
            "blood_guard failed write_file/edit_file manifest guard parity check",
        )
    )

    missing = [detail for _name, ok, detail in checks if not ok]
    found = len(checks) - len(missing)
    return {"found": found, "total": len(checks), "pct": round((found / len(checks)) * 100.0, 1), "missing": missing}


def check_env_drift(snap: dict) -> dict:
    live_vars = snap["live_env_vars"]
    if not live_vars:
        return {"found": 0, "total": 0, "pct": 0.0, "missing": ["env_drift: parsed 0 BLOOD_* vars"]}
    known = set(blood_probe.BLOOD_ENV_KEYS)
    missing = [v for v in live_vars if v not in known]
    found = len(live_vars) - len(missing)
    return {
        "found": found,
        "total": len(live_vars),
        "pct": round((found / len(live_vars)) * 100.0, 1),
        "missing": missing,
    }


def check_json_schemas(blood_bin: Path, pkg_ws: Path, empty_dir: Path) -> dict:
    """Validate live `blood --json` payloads against skills/blood/SKILL.md keys
    and check parser parity with blood_probe.parse_lint_diagnostics (not purely
    independent of blood_probe).
    """
    checks: list[tuple[str, bool, str]] = []

    # 0. Confirm documented schema keys appear in skills/blood/SKILL.md.
    skill_path = ROOT / "skills" / "blood" / "SKILL.md"
    skill_text = skill_path.read_text(encoding="utf-8", errors="replace") if skill_path.is_file() else ""
    req_lint = {"schema_version", "count", "errors", "warnings", "advice", "findings"}
    req_dead = {"dead", "test_only", "dead_count"}
    doc_keys = ("ok", "diagnostics", *sorted(req_lint), *sorted(req_dead), "error", "message", "no_project")
    missing_doc_keys = [k for k in doc_keys if not re.search(rf"\b{re.escape(k)}\b", skill_text)]
    checks.append(
        (
            "skill.documented_json_keys",
            bool(skill_text) and not missing_doc_keys,
            f"skills/blood/SKILL.md missing documented JSON keys: {missing_doc_keys}",
        )
    )

    # 1. Clean check
    rc_ok, out_ok, err_ok = run_cmd([str(blood_bin), "--json", "check"], cwd=pkg_ws)
    d_ok = blood_probe.parse_lint_diagnostics(out_ok, err_ok, ("diagnostics", "errors"), label="blood check")
    p_ok = d_ok["parsed"] if isinstance(d_ok["parsed"], dict) else {}
    checks.append(
        (
            "check.clean",
            rc_ok == 0 and d_ok["json_ok"] and d_ok["schema_error"] is None and p_ok.get("ok") is True and isinstance(p_ok.get("diagnostics"), list),
            f"check.clean failed: rc={rc_ok} keys={sorted(p_ok.keys())} err={d_ok['schema_error']}",
        )
    )

    # 2. Clean lint
    lrc, lout, lerr = run_cmd([str(blood_bin), "--json", "lint"], cwd=pkg_ws)
    l_info = blood_probe.parse_lint_diagnostics(lout, lerr, ("findings", "diagnostics", "errors"), label="blood lint")
    lp = l_info["parsed"] if isinstance(l_info["parsed"], dict) else {}
    checks.append(
        (
            "lint.clean",
            lrc == 0 and l_info["json_ok"] and l_info["schema_error"] is None and lp.get("schema_version") == 1 and req_lint.issubset(lp.keys()) and isinstance(lp.get("findings"), list),
            f"lint.clean failed: rc={lrc} keys={sorted(lp.keys())} err={l_info['schema_error']}",
        )
    )

    # 3. Lint --dead
    drc, dout, derr = run_cmd([str(blood_bin), "--json", "lint", "--dead"], cwd=pkg_ws)
    dd_info = blood_probe.parse_lint_diagnostics(dout, derr, ("findings", "diagnostics", "errors"), label="blood lint --dead")
    dp = dd_info["parsed"] if isinstance(dd_info["parsed"], dict) else {}
    dead_obj = dp.get("dead") if isinstance(dp.get("dead"), dict) else {}
    checks.append(
        (
            "lint.dead",
            drc in (0, 1) and dd_info["json_ok"] and dd_info["schema_error"] is None and req_dead.issubset(dead_obj.keys()),
            f"lint.dead failed: rc={drc} dead_keys={sorted(dead_obj.keys())} err={dd_info['schema_error']}",
        )
    )

    # 4. Live `blood --json test`
    trc, tout, _terr = run_cmd([str(blood_bin), "--json", "test"], cwd=pkg_ws)
    try:
        tp = json.loads(tout)
    except json.JSONDecodeError:
        tp = {}
    checks.append(
        (
            "test.clean",
            trc == 0
            and isinstance(tp, dict)
            and tp.get("ok") is True
            and isinstance(tp.get("passed"), int)
            and tp["passed"] >= 1
            and tp.get("failed") == 0
            and isinstance(tp.get("choices"), list),
            f"test.clean failed: rc={trc} keys={sorted(tp.keys()) if isinstance(tp, dict) else type(tp).__name__}",
        )
    )

    # 5. Refusal schema on empty non-Blood dir (no_project -> exit 2)
    rrc, rout, rerr = run_cmd([str(blood_bin), "--json", "check"], cwd=empty_dir)
    r_info = blood_probe.parse_lint_diagnostics(rout, rerr, ("diagnostics", "errors"), label="blood check (empty)")
    rp = r_info["parsed"] if isinstance(r_info["parsed"], dict) else {}
    checks.append(
        (
            "check.no_project",
            rrc == 2 and r_info["json_ok"] and rp.get("ok") is False and rp.get("error") == "no_project" and isinstance(rp.get("message"), str) and bool(r_info["diags"]),
            f"check.no_project failed: rc={rrc} payload={rp}",
        )
    )

    # 6. Broken syntax check + warning lint with nested span.{file,line}
    # (separate temp fixtures so pkg_ws stays clean for --gate / --review-pack)
    with tempfile.TemporaryDirectory() as broken_tmp:
        bp = Path(broken_tmp)
        (bp / "package.blood").write_text('Package { name: "bad" }\n', encoding="utf-8")
        (bp / "main.blood").write_text("pub fn main( -> u8 { 0 }\n", encoding="utf-8")
        brc, bout, berr = run_cmd([str(blood_bin), "--json", "check"], cwd=bp)
        b_info = blood_probe.parse_lint_diagnostics(bout, berr, ("diagnostics", "errors"), label="blood check (bad)")
        bobj = b_info["parsed"] if isinstance(b_info["parsed"], dict) else {}
        diags = bobj.get("diagnostics")
        checks.append(
            (
                "check.syntax_error",
                brc == 1 and b_info["json_ok"] and bobj.get("ok") is False and isinstance(diags, list) and bool(diags) and all(isinstance(x, str) for x in diags),
                f"check.syntax_error failed: rc={brc} keys={sorted(bobj.keys())} diags={diags}",
            )
        )

    with tempfile.TemporaryDirectory() as warn_tmp:
        wp = Path(warn_tmp)
        (wp / "package.blood").write_text('Package { name: "warn" }\n', encoding="utf-8")
        (wp / "main.blood").write_text(
            'pub fn warn_fn() -> u64 {\n  let x: u64 = 1; let _y: u64 = x.clone(); x\n}\n'
            'pub test "ok" { assert warn_fn() == 1u64 }\n',
            encoding="utf-8",
        )
        wrc, wout, werr = run_cmd([str(blood_bin), "--json", "lint"], cwd=wp)
        w_info = blood_probe.parse_lint_diagnostics(wout, werr, ("findings", "diagnostics", "errors"), label="blood lint (warn)")
        wobj = w_info["parsed"] if isinstance(w_info["parsed"], dict) else {}
        findings = wobj.get("findings") if isinstance(wobj.get("findings"), list) else []
        has_span = any(
            isinstance(f, dict)
            and isinstance(f.get("span"), dict)
            and isinstance(f["span"].get("file"), str)
            and bool(f["span"]["file"])
            and isinstance(f["span"].get("line"), int)
            for f in findings
        )
        checks.append(
            (
                "lint.warning_span",
                wrc == 1
                and w_info["json_ok"]
                and w_info["schema_error"] is None
                and wobj.get("schema_version") == 1
                and w_info["warnings"] >= 1
                and has_span
                and any("main.blood:2" in d for d in w_info["diags"]),
                f"lint.warning_span failed: rc={wrc} warnings={w_info['warnings']} has_span={has_span} diags={w_info['diags']}",
            )
        )

    missing = [detail for _name, ok, detail in checks if not ok]
    found = len(checks) - len(missing)
    return {"found": found, "total": len(checks), "pct": round((found / len(checks)) * 100.0, 1), "missing": missing}


def check_live_probe(snap: dict, pkg_ws: Path) -> dict:
    probe = ROOT / "scripts" / "blood_probe.py"
    if not probe.is_file():
        return {"found": 0, "total": 1, "pct": 0.0, "missing": ["scripts/blood_probe.py missing"]}

    checks: list[tuple[str, bool]] = []

    rc, out, _ = run_cmd([sys.executable, str(probe), "--catalog", "--json"])
    if rc != 0:
        return {"found": 0, "total": 1, "pct": 0.0, "missing": [f"probe --catalog exited {rc}"]}
    cat = json.loads(out)
    checks.append(("catalog.verbs_exact", cat.get("verbs") == snap["verbs"]))
    checks.append(("catalog.flags_exact", cat.get("flags_by_verb") == snap["flags_by_verb"]))
    checks.append(("catalog.test_flags_nonempty", len(cat.get("flags_by_verb", {}).get("test", [])) >= 15))
    checks.append(("catalog.topics_exact", [t["id"] for t in cat.get("topics", [])] == snap["topics"]))
    checks.append(("catalog.pkg_categories_exact", cat.get("pkg_categories") == snap["pkg_cats"]))
    checks.append(("catalog.rewrite_passes_exact", cat.get("rewrite_passes") == snap["rewrite_passes"]))
    checks.append(("catalog.share_skill_version_exact", cat.get("share_skill_version") == snap["share_skill_version"]))
    checks.append(("catalog.share_version_skew_exact", cat.get("share_version_skew") == snap["share_version_skew"]))
    checks.append(("catalog.std_namespaces_exact", cat.get("std_namespaces") == snap["std_namespaces"]))
    checks.append(("catalog.pkg_namespaces_exact", cat.get("pkg_namespaces") == snap["pkg_namespaces"]))
    checks.append(("catalog.std_sig_indexed", bool(cat.get("has_std_sig")) and len(cat.get("std_namespaces", [])) >= 200))
    checks.append(("catalog.pkg_sig_indexed", bool(cat.get("has_pkg_sig")) and len(cat.get("pkg_namespaces", [])) >= 50))

    # Verify nested-generic impl targets appear and trait-only impl lines do not pollute.
    # (Fail loudly if pkg.sig is missing instead of silently skipping these checks.)
    if snap["pkg_sig"] is None:
        checks.append(("sig.pkg_sig_present", False))
    else:
        probe_pkg_full = blood_probe.parse_sig_namespaces(snap["pkg_sig"], top_level_only=False)
        checks.append(("sig.pkg_full_matches_oracle", probe_pkg_full == snap["pkg_namespaces_full"]))
        # Regression sentinels for nested-generic impl target parsing.
        checks.append(("sig.includes_verify_HistoryJudge", "verify.HistoryJudge" in probe_pkg_full))
        checks.append(("sig.includes_verify_Folded", "verify.Folded" in probe_pkg_full))
        checks.append(("sig.no_unit_or_primitive_ns", not any(x in probe_pkg_full for x in ("()", "bool", "u8", "u64", "str"))))
        trait_only_names = ("std.Show", "std.Eq", "std.Ord", "std.Hash", "std.Default", "std.Clone")
        checks.append(("sig.no_trait_only_impl_pollution", not any(x in probe_pkg_full for x in trait_only_names)))

    for scope, term, field in (
        ("cli", "diff-asm", "cli"),
        ("guide", "concurrency", "guide"),
        ("std", "SlotMap", "std"),
        ("pkg", "bsqlite", "packages"),
        ("refs", "HostEffectful", "refs"),
        ("refs", "str.clear", "refs"),
    ):
        src, sout, _ = run_cmd([sys.executable, str(probe), "--search", term, "--scope", scope, "--json"])
        ok = src == 0 and bool(json.loads(sout).get(field))
        checks.append((f"search.{scope}({term})", ok))

    drc, dout, _ = run_cmd(
        [sys.executable, str(probe), "--search", "moved_read_param", "--scope", "guide", "--deep-guides", "--json"]
    )
    checks.append(("search.deep_guides(moved_read_param)", drc == 0 and bool(json.loads(dout).get("guide_deep"))))

    mt_rc, mt_out, _ = run_cmd([sys.executable, str(probe), "--search", "write text", "--scope", "std", "--json"])
    checks.append(("search.multi_token(write text)", mt_rc == 0 and any("write_text" in x for x in json.loads(mt_out).get("std", []))))

    # --examples (list, show, and --scope examples)
    ex_dir = (snap["share_dir"] / "skill" / "examples") if snap.get("share_dir") else None
    oracle_examples: list[str] = []
    if ex_dir and ex_dir.is_dir():
        for p in sorted(ex_dir.rglob("*.blood")):
            if not p.is_file():
                continue
            rel = p.relative_to(ex_dir)
            if any(part.startswith(".") for part in rel.parts):
                continue
            oracle_examples.append(rel.as_posix()[:-6])
        oracle_examples.sort()
    if not oracle_examples:
        checks.append(("examples.dir_present", False))
    else:
        exl_rc, exl_out, _ = run_cmd([sys.executable, str(probe), "--examples", "--json"])
        exl_data = json.loads(exl_out) if exl_out.strip() else {}
        checks.append(
            (
                "examples.list_exact",
                exl_rc == 0
                and exl_data.get("ok") is True
                and exl_data.get("mode") == "list"
                and [e.get("name") for e in exl_data.get("examples", [])] == oracle_examples,
            )
        )
        first_ex = oracle_examples[0]
        exs_rc, exs_out, _ = run_cmd([sys.executable, str(probe), "--examples", first_ex, "--json"])
        exs_data = json.loads(exs_out) if exs_out.strip() else {}
        checks.append(
            (
                "examples.show_live",
                exs_rc == 0
                and exs_data.get("ok") is True
                and exs_data.get("mode") == "show"
                and int(exs_data.get("total_lines", 0)) >= 1
                and bool(exs_data.get("content")),
            )
        )
        exsc_rc, exsc_out, _ = run_cmd(
            [sys.executable, str(probe), "--search", first_ex, "--scope", "examples", "--json"]
        )
        exsc_data = json.loads(exsc_out) if exsc_out.strip() else {}
        checks.append(("search.examples", exsc_rc == 0 and bool(exsc_data.get("examples"))))

    # --explain
    ex_rc, ex_out, _ = run_cmd([sys.executable, str(probe), "--explain", "moved_read_param", "--json"])
    checks.append(("explain.moved_read_param", ex_rc == 0 and bool(json.loads(ex_out).get("ok"))))
    ex_trap_rc, ex_trap_out, _ = run_cmd([sys.executable, str(probe), "--explain", "bounds_check", "--json"])
    checks.append(("explain.bounds_check", ex_trap_rc == 0 and bool(json.loads(ex_trap_out).get("ok"))))
    ex_miss_rc, _, _ = run_cmd([sys.executable, str(probe), "--explain", "definitely_unknown_code_999", "--json"])
    checks.append(("explain.unknown_rc_nonzero", ex_miss_rc != 0))

    # --health
    h_rc, h_out, _ = run_cmd([sys.executable, str(probe), "--health", "--cwd", str(pkg_ws), "--json"])
    checks.append(("health.live", h_rc == 0 and bool(json.loads(h_out).get("ok"))))

    # --lsp doc-symbols
    lsp_rc, lsp_out, _ = run_cmd(
        [sys.executable, str(probe), "--lsp", "doc-symbols", "--cwd", str(pkg_ws), "--file", "main.blood", "--json"]
    )
    lsp_data = json.loads(lsp_out) if lsp_out.strip() else {}
    checks.append(("lsp.doc_symbols", lsp_rc == 0 and bool(lsp_data.get("ok")) and int(lsp_data.get("total", 0)) >= 1))

    # --env
    erc, eout, _ = run_cmd([sys.executable, str(probe), "--env", "--cwd", str(pkg_ws), "--json"])
    env_data = json.loads(eout) if erc == 0 else {}
    checks.append(
        (
            "env.live",
            erc == 0
            and env_data.get("blood", {}).get("version") == snap["version"]
            and env_data.get("blood", {}).get("share_skill_version") == snap["share_skill_version"],
        )
    )

    # --doctor
    doc_rc, doc_out, _ = run_cmd([sys.executable, str(probe), "--doctor", "--cwd", str(pkg_ws), "--json"])
    doc_data = json.loads(doc_out) if doc_rc == 0 else {}
    checks.append(
        (
            "doctor.live",
            doc_rc == 0 and doc_data.get("ok") is True and doc_data.get("rewrite_passes") == snap["rewrite_passes"],
        )
    )

    # --gate (clean skip-tests + zero-match error path)
    grc_ok, gout_ok, _ = run_cmd([sys.executable, str(probe), "--gate", "--cwd", str(pkg_ws), "--skip-tests", "--json"])
    checks.append(("gate.clean_skip_tests", grc_ok == 0 and json.loads(gout_ok).get("ok") is True))
    grc_z, gout_z, _ = run_cmd([sys.executable, str(probe), "--gate", "--cwd", str(pkg_ws), "--k", "__none__", "--json"])
    gz_data = json.loads(gout_z) if gout_z.strip() else {}
    checks.append(("gate.zero_match_rc2", grc_z == 2 and bool(gz_data.get("steps", {}).get("test", {}).get("zero_matching"))))

    # --review-pack
    with tempfile.TemporaryDirectory() as pack_dir:
        pack_out = Path(pack_dir) / "pack.md"
        prc, pout, _ = run_cmd(
            [sys.executable, str(probe), "--review-pack", "--cwd", str(pkg_ws), "--out", str(pack_out), "--skip-tests", "--json"]
        )
        p_data = json.loads(pout) if prc == 0 else {}
        checks.append(
            (
                "review_pack.live",
                prc == 0
                and p_data.get("ok") is True
                and p_data.get("gate_ok") is True
                and pack_out.is_file()
                and "## blood --json check (rc=0)" in pack_out.read_text(encoding="utf-8"),
            )
        )

    # Missing blood CLI must fail non-zero on --catalog.
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("LOCALAPPDATA", "BLOOD_CC", "BLOOD_DAEMON", "BLOOD_TOOLCHAIN")
    }
    clean_env["HOME"] = "/nonexistent"
    clean_env["USERPROFILE"] = "/nonexistent"
    clean_env["PATH"] = "/nonexistent"
    mrc, _, _ = run_cmd([sys.executable, str(probe), "--catalog", "--json"], env=clean_env)
    checks.append(("catalog.missing_blood_rc_nonzero", mrc != 0))

    missing = [name for name, ok in checks if not ok]
    found = len(checks) - len(missing)
    return {"found": found, "total": len(checks), "pct": round((found / len(checks)) * 100.0, 1), "missing": missing}


def _join_shell_continuations(body: str) -> list[str]:
    """Join trailing-backslash line continuations inside fenced shell blocks."""
    logical: list[str] = []
    cur = ""
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not cur:
            if not line or line.startswith("#"):
                continue
            if line.startswith("$ "):
                line = line[2:].strip()
        bs_count = len(line) - len(line.rstrip("\\"))
        if bs_count % 2 == 1:
            cur = f"{cur} {line[:-1].rstrip()}".strip() if cur else line[:-1].rstrip()
        else:
            joined = f"{cur} {line}".strip() if cur else line
            cur = ""
            if joined:
                logical.append(joined)
    if cur:
        logical.append(cur)
    return logical


def _extract_command_spans(corpus: str) -> list[str]:
    spans: list[str] = []
    # 1. Fenced code blocks (split language tag cleanly; skip non-shell fences).
    def _consume_fence(match: re.Match[str]) -> str:
        lang = match.group(1).strip().split(maxsplit=1)[0].lower() if match.group(1).strip() else ""
        if lang in SHELL_FENCE_LANGS:
            spans.extend(_join_shell_continuations(match.group(2)))
        return " "

    remainder = FENCE_RE.sub(_consume_fence, corpus)
    # 2. Inline backticked spans.
    spans.extend(INLINE_CODE_RE.findall(remainder))
    return spans


def _escape_unquoted_windows_backslashes(seg: str) -> str:
    """Double unquoted path backslashes so shlex(posix=True) preserves Windows paths."""
    out: list[str] = []
    quote: str | None = None
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if quote == "'":
            out.append(ch)
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "\\" and i + 1 < n:
                out.append(ch)
                out.append(seg[i + 1])
                i += 2
                continue
            out.append(ch)
            if ch == '"':
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            nxt = seg[i + 1]
            if nxt in (" ", "\t", '"', "'"):
                out.append("\\")
                out.append(nxt)
            elif nxt == "\\":
                out.append("\\\\\\\\")
            else:
                out.append("\\\\")
                out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _safe_split_shell(seg: str) -> list[str]:
    prepared = _escape_unquoted_windows_backslashes(seg) if "\\" in seg else seg
    try:
        return shlex.split(prepared, comments=False, posix=True)
    except ValueError:
        return seg.split()


def check_ghost_flags(
    corpus: str,
    flags_by_verb: dict[str, list[str]],
    global_flags_by_verb: dict[str, set[str]],
    value_global_flags: set[str],
    pkg_only_flags: dict[str, set[str]] | None = None,
    value_flags_by_verb: dict[str, set[str]] | None = None,
) -> dict:
    """Confirm every `blood ... <verb> ... --flag` exists on that verb (and pkg subcmd).

    Scans both inline backticks and fenced shell blocks, strips leading KEY=VAL
    env assignments, respects quoted flag values (e.g. `-k "--bogus"`), and
    fails loudly when zero blood commands are parsed.
    """
    ghost_flags: list[str] = []
    parsed_commands = 0
    pkg_restrictions = pkg_only_flags or {}
    val_flags_map = value_flags_by_verb or {}

    def record(item: str) -> None:
        if item not in ghost_flags:
            ghost_flags.append(item)

    for span in _extract_command_spans(corpus):
        for seg in re.split(r"\s*&&\s*|\s*;\s*|\s+\|\s+|\s*\|\|\s*", span):
            seg = re.split(r"\s+--\s+", seg, maxsplit=1)[0].strip()
            if not seg:
                continue
            toks = _safe_split_shell(seg)
            idx = 0
            while idx < len(toks) and (toks[idx] == "$" or ENV_PREFIX_RE.match(toks[idx])):
                idx += 1
            toks = toks[idx:]
            if not toks or toks[0] != "blood":
                continue
            i = 1
            leading_globals: list[str] = []
            while i < len(toks):
                tok = toks[i].strip("[]()")
                if not tok.startswith("--"):
                    break
                fm = re.match(r"^(--[a-z][a-z0-9-]*)(=.*)?$", tok)
                if not fm:
                    break
                fname = fm.group(1)
                leading_globals.append(fname)
                has_eq = fm.group(2) is not None
                if fname in value_global_flags and not has_eq and i + 1 < len(toks):
                    i += 2
                else:
                    i += 1
            if i >= len(toks):
                continue
            verb = toks[i]
            if verb not in flags_by_verb:
                if re.match(r"^[a-z][a-z0-9-]*$", verb):
                    parsed_commands += 1
                    record(f"unknown_verb:{verb}")
                continue
            parsed_commands += 1
            verb_globals = global_flags_by_verb.get(verb, set())
            allowed = set(flags_by_verb[verb]) | verb_globals
            # Only value-taking globals may consume the next token; boolean
            # globals like --json/--frozen must NOT swallow following flags.
            # Short value flags (e.g. -k, -o) come dynamically from live `-h`.
            verb_val_flags = val_flags_map.get(verb, set()) | (value_global_flags & verb_globals)

            for fname in leading_globals:
                if fname not in verb_globals:
                    record(f"{verb}:{fname}")

            rest = toks[i + 1 :]
            pkg_subcmd: str | None = None
            pkg_seen_flags: list[str] = []
            j = 0
            while j < len(rest):
                tok = rest[j]
                if tok == "--":
                    break
                if tok.startswith("--"):
                    fm = re.match(r"^(--[a-z][a-z0-9-]*)(=.*)?$", tok)
                    if fm:
                        fname = fm.group(1)
                        has_eq = fm.group(2) is not None
                        if fname not in allowed:
                            record(f"{verb}:{fname}")
                        if verb == "pkg" and fname in pkg_restrictions:
                            pkg_seen_flags.append(fname)
                        if not has_eq and fname in verb_val_flags and j + 1 < len(rest):
                            j += 2
                            continue
                    j += 1
                    continue
                # Short option taking a value (e.g. -k "--bogus", -o out)
                if re.match(r"^-[a-zA-Z]$", tok) and tok in verb_val_flags and j + 1 < len(rest):
                    j += 2
                    continue
                # Plain positional token
                if verb == "pkg" and pkg_subcmd is None and not tok.startswith("-"):
                    pkg_subcmd = tok
                j += 1

            if verb == "pkg" and pkg_subcmd:
                for fname in pkg_seen_flags:
                    if pkg_subcmd not in pkg_restrictions[fname]:
                        record(f"pkg:{pkg_subcmd}:{fname}")

    if parsed_commands == 0:
        return {
            "found": 0,
            "total": 0,
            "pct": 0.0,
            "parsed_commands": 0,
            "missing": ["no_ghost_flags: parsed 0 blood commands"],
        }
    return {
        "found": 0 if ghost_flags else 1,
        "total": 1,
        "pct": 0.0 if ghost_flags else 100.0,
        "parsed_commands": parsed_commands,
        "missing": ghost_flags,
    }


def evaluate(blood_bin: Path) -> dict:
    snap = collect_live_snapshot(blood_bin)
    author_corpus = authoring_corpus()
    ghost_corpus = ghost_flag_corpus()

    verb_items = [(v, rf"\b{re.escape(v)}\b") for v in snap["verbs"]]
    topic_items = [(t, rf"(?:`{re.escape(t)}`|\bblood guide {re.escape(t)}\b)") for t in snap["topics"]]

    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        pkg_ws = t / "oracle_pkg"
        pkg_ws.mkdir()
        (pkg_ws / "package.blood").write_text('Package { name: "oracle_pkg" }\n', encoding="utf-8")
        (pkg_ws / "main.blood").write_text(
            'pub fn main() -> u8 { 0 }\npub test "ok" { assert 1u64 == 1u64 }\n',
            encoding="utf-8",
        )
        empty_dir = t / "empty"
        empty_dir.mkdir()

        axes = {
            "cli_verbs": score_regex("cli_verbs", author_corpus, verb_items),
            "guide_topics": score_regex("guide_topics", author_corpus, topic_items),
            "language_features": score_regex("language_features", author_corpus, LANGUAGE_FEATURES),
            "std_gems": score_regex("std_gems", author_corpus, STD_GEMS),
            "budgets": check_budgets(),
            "live_probe": check_live_probe(snap, pkg_ws),
            "guard_parity": check_guard_parity(snap),
            "env_drift": check_env_drift(snap),
            "json_schemas": check_json_schemas(blood_bin, pkg_ws, empty_dir),
            "no_ghost_flags": check_ghost_flags(
                ghost_corpus,
                snap["flags_by_verb"],
                snap["global_flags_by_verb"],
                snap["value_global_flags"],
                pkg_only_flags=snap["pkg_only_flags"],
                value_flags_by_verb=snap["value_flags_by_verb"],
            ),
        }

    macro_pct = round(sum(a["pct"] for a in axes.values()) / len(axes), 1)
    ok = all(not a["missing"] for a in axes.values())
    return {"ok": ok, "macro_pct": macro_pct, "axes": axes}


def main() -> int:
    as_json = "--json" in sys.argv[1:]
    blood_bin = locate_blood_independent()
    if blood_bin is None:
        print("error: blood CLI not found", file=sys.stderr)
        return 2
    try:
        report = evaluate(blood_bin)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"agy-blood coverage audit — macro={report['macro_pct']}% ({'PASS' if report['ok'] else 'RED'})")
        for name, res in report["axes"].items():
            status = "OK" if not res["missing"] else "MISS"
            extra = f" [cmds={res['parsed_commands']}]" if "parsed_commands" in res else ""
            print(f"  [{status}] {name:<18} {res['found']:>3}/{res['total']:<3} ({res['pct']:>5.1f}%){extra}")
            if res["missing"]:
                print(
                    f"         missing: {', '.join(res['missing'][:25])}"
                    + (f" (+{len(res['missing']) - 25} more)" if len(res["missing"]) > 25 else "")
                )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

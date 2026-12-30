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
                        --search (incl. --deep-guides, --scope refs & examples,
                        camelCase<->snake_case), --explain (list mode, errors.md
                        & lint parity, relevance), --health, --lsp (hover, def,
                        doc-symbols, ws-symbols, diagnostics, folding),
                        --check-wasm, and missing-blood exit
  7. guard_parity:      blood_guard.py value-flag sets, BLOOD_CMD_RE verb parity,
                        UNAUDITED_CRYPTO_PKGS parity vs rules & evals/grade.py,
                        and write_file/edit_file manifest/lint-config guards vs
                        live CLI help, hooks.json matcher, and rules/AGENTS.md
  8. env_drift:         Every BLOOD_* env var in live CLI/blood-dev help,
                        guides, and share/skill docs covered by
                        blood_probe.BLOOD_ENV_KEYS
  9. json_schemas:      Live `blood --json check|lint|test|build|map|show|bench`
                        (+ --dead + warning span + no_project) emit keys
                        documented in skills/blood/SKILL.md and verify parser
                        parity with blood_probe.parse_lint_diagnostics (not
                        purely independent of blood_probe on this axis)
 10. no_ghost_flags:    Every cited `blood ... <verb> ... --flag` AND every
                        cited `blood_probe.py ... --flag` in rules/, skills/,
                        agents/, README.md, and hooks/ hints uses a live verb
                        and live flag (incl. pkg subcommand-only flags,
                        \-continued fenced blocks, and Windows paths); fails
                        loudly on 0 parsed commands.
 11. sig_accuracy:      Every concrete backticked `std.*`, `pkg.*`, `cli.*`,
                        `bind.*`, `abi.*`, and declared `pkg.sig` prefix symbol
                        cited across rules/AGENTS.md, skills/**/*.md, and
                        agents/blood-reviewer.md exists in live std.sig or
                        pkg.sig (with recursive brace expansion and generic
                        stripping; skips intentional wildcards & rename LHS).
 12. linear_handles:    Every `linear` type definition in live std.sig and
                        pkg.sig appears in agents/blood-reviewer.md.
 13. pkg_coverage:      Every declared top-level package prefix in live pkg.sig
                        appears in skills/**/*.md.
 14. blood_dev_coverage: When `blood-dev` is installed, all subcommands appear
                        in skills/ and every cited `blood-dev <cmd> ... --flag`
                        exists in live `blood-dev <cmd> --help`.
 15. lsp_parity:        `--lsp` actions in rules/AGENTS.md and
                        hooks/blood_session.py match blood_probe.py choices and
                        live `blood lsp` `initialize` capabilities.
 16. doc_hygiene:       No literal Markdown escapes inside backticks (allowing
                        Windows paths), no `assert ..., "msg"` in Blood
                        examples, version parity across plugin.json/README.md/
                        test_plugin.py, evals/tasks.json toolchain & README
                        task-count parity.
 17. skill_snippets:    Every ` ```blood ` fenced code block across
                        `skills/**/*.md` compiles cleanly with
                        `blood check --db <tmp>/db` in a fresh scratch package
                        (fails loudly if 0 blocks are parsed or any block fails).

The authoring coverage corpus intentionally excludes agents/blood-reviewer.md
(only rules/ + skills/**/SKILL.md + skills/**/references/*.md).
"""

from __future__ import annotations

import ast
import importlib.util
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
    ("r#test", r"r#test\b"),
    ("for x in move", r"for\s+x\s+in\s+move\b"),
    ("for x in mut", r"for\s+x\s+in\s+mut\b"),
    ("@interior_mut", r"@interior_mut\b"),
    ("@sealed", r"@sealed\b"),
    ("@deriver", r"@deriver\b"),
    ("std.Portable", r"\bstd\.Portable\b"),
    ("std.Shareable", r"\bstd\.Shareable\b"),
    ("std.Discard", r"\bstd\.Discard\b"),
    ("CSize", r"\bCSize\b"),
    ("union", r"`union`"),
    ("forwarding layer", r"Forwarding layers"),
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
    ("std.bytes.Bytes.with_vec", r"\bwith_vec\b"),
    ("std.simd.u32x16", r"u32x\{[^}]*16[^}]*\}|\bu32x16\b"),
    ("std.simd.u64x4", r"u64x\{[^}]*4[^}]*\}|\bu64x4\b"),
    ("std.cpu.has_aes", r"\bhas_aes\b"),
    ("std.NonEmptyVec", r"\bstd\.NonEmptyVec\b"),
    ("std.Option.cloned", r"\bstd\.Option\.cloned\b"),
    ("std.Vec.into_str_lossy", r"\bstd\.Vec\.into_str_lossy\b"),
    ("std.BitSet.from_words", r"\bfrom_words\b"),
    ("std.SecureMap.capacity_bytes", r"\bstd\.SecureMap\.capacity_bytes\b"),
    ("is_power_of_two", r"\bis_power_of_two\b"),
    ("blake3_derive_key_from_cv", r"\bblake3_derive_key_from_cv\b"),
    ("ColorDepth", r"\bColorDepth\b"),
    ("set_v6_only", r"\bset_v6_only\b"),
    ("is_finished", r"\bis_finished\b"),
    ("escape_term_hazards", r"\bescape_term_hazards\b"),
    ("unpack_u8_span", r"\bunpack_u8_span\b"),
    ("args_bytes", r"\bargs_bytes\b"),
    ("ArgOptions", r"\bArgOptions\b"),
    ("std.path.resolve", r"path\.\{[^}]*\bresolve\b|\bstd\.path\.resolve\b"),
    ("format_pretty", r"\bformat_pretty\b"),
    ("std.f32", r"\bstd\.f32\b"),
    ("size_of", r"\bsize_of\b"),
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
ORACLE_FULL_DECL_RE = re.compile(
    r"^(?:pub\s+)?(?:(?:shareable|linear)\s+)*(fn|struct|enum|trait|const|type|layer|bundle|service|extern\s+service)\s+"
    r"([A-Za-z_][A-Za-z0-9_#]*(?:\.[A-Za-z_][A-Za-z0-9_#]*)*)"
)
ORACLE_LINEAR_DECL_RE = re.compile(
    r"^(?:pub\s+)?(?:shareable\s+)*linear\s+(?:struct|enum|type)\s+"
    r"([A-Za-z_][A-Za-z0-9_#]*(?:\.[A-Za-z_][A-Za-z0-9_#]*)*)"
)
ORACLE_TOK_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)")
FENCE_RE = re.compile(r"```([^\n`]*)\n([\s\S]*?)```")
INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
SIG_NON_SYMBOL_EXTS = (
    ".blood",
    ".md",
    ".txt",
    ".json",
    ".jsonc",
    ".toml",
    ".yaml",
    ".yml",
    ".sig",
    ".wasm",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".py",
    ".sh",
    ".ps1",
    ".o",
    ".a",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".profdata",
    ".tsv",
    ".csv",
    ".log",
    ".lock",
    ".svg",
    ".png",
)
LSP_CAPABILITY_BY_ACTION: dict[str, str] = {
    "hover": "hoverProvider",
    "def": "definitionProvider",
    "doc-symbols": "documentSymbolProvider",
    "ws-symbols": "workspaceSymbolProvider",
    "folding": "foldingRangeProvider",
}
LSP_META_ACTIONS = frozenset({"diagnostics", "capabilities"})
BACKTICK_MD_ESCAPE_RE = re.compile(r"\\([|*_`\[\]])")
BLOOD_ASSERT_MSG_RE = re.compile(r"\bassert(?:_eq|_ne)?\s+[^;\n{}]+,\s*\"")
EXPLAIN_EXTRA_CODES = (
    "redundant_self_copy",
    "needless_clone",
    "dead_provide_arena",
    "needless_get_cloned",
    "unmarked_copy",
    "flip-visibility",
    "unsupported_service_needs",
    "multi_letter_generic",
    "cache_keys",
    "blood_repo",
    "dbg_in_release",
    "unsupported:closure",
    "remove_front_in_loop",
    "cache_inside_checkout",
)


def _encode_uleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _wasm_section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _encode_uleb128(len(payload)) + payload


def _build_minimal_wasm(export_name: str = "add") -> bytes:
    """Build a minimal valid 0-import Wasm module exporting a single `() -> i32` fn."""
    type_sec = _wasm_section(1, b"\x01\x60\x00\x01\x7f")
    func_sec = _wasm_section(3, b"\x01\x00")
    name_b = export_name.encode("utf-8")
    exp_sec = _wasm_section(7, b"\x01" + _encode_uleb128(len(name_b)) + name_b + b"\x00\x00")
    body = b"\x00\x41\x2a\x0b"
    code_sec = _wasm_section(10, b"\x01" + _encode_uleb128(len(body)) + body)
    return b"\x00asm\x01\x00\x00\x00" + type_sec + func_sec + exp_sec + code_sec


def _is_under_dir(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _preferred_toolchain_dirs_independent(blood_bin: Path, version: str | None) -> list[Path]:
    """Return ~/.blood/toolchains/<ver> dirs when blood_bin resolves under ~/.blood."""
    try:
        home = Path.home()
    except RuntimeError:
        return []
    blood_home = home / ".blood"
    toolchains = blood_home / "toolchains"
    if not toolchains.is_dir():
        return []
    try:
        if not _is_under_dir(blood_bin.resolve(), blood_home.resolve()):
            return []
    except OSError:
        return []
    dirs: list[Path] = []
    seen: set[Path] = set()
    for raw in (version, (os.environ.get("BLOOD_TOOLCHAIN") or "").strip()):
        if not raw:
            continue
        norm = raw[1:] if raw.startswith("v") else raw
        for cand in (toolchains / f"v{norm}", toolchains / norm):
            if cand not in seen and cand.is_dir():
                seen.add(cand)
                dirs.append(cand)
    return dirs


def _locate_blood_dev_independent(blood_bin: Path, version: str | None = None) -> Path | None:
    names = ("blood-dev.exe", "blood-dev.cmd", "blood-dev.bat", "blood-dev") if (os.name == "nt" or sys.platform == "win32") else ("blood-dev",)
    for tc_dir in _preferred_toolchain_dirs_independent(blood_bin, version):
        for name in names:
            cand = tc_dir / name
            if cand.is_file() and (os.name == "nt" or os.access(cand, os.X_OK)):
                return cand
    for name in names:
        cand = blood_bin.parent / name
        if cand.is_file() and (os.name == "nt" or os.access(cand, os.X_OK)):
            return cand
    which = shutil.which("blood-dev")
    return Path(which) if which else None


def extract_probe_flags_from_help(probe_path: Path | None = None) -> set[str]:
    """Dynamically extract valid CLI option flags from `blood_probe.py --help`."""
    target = probe_path or (ROOT / "scripts" / "blood_probe.py")
    rc, out, _ = run_cmd([sys.executable, str(target), "--help"])
    if rc != 0 or not out:
        raise RuntimeError(f"blood_probe.py --help failed (rc={rc})")
    flags: set[str] = set()
    in_opts = False
    for line in out.splitlines():
        if line.startswith("options:"):
            in_opts = True
            continue
        if in_opts and re.match(r"^\s{2}(?:-[a-zA-Z],\s+)?--[a-z][a-z0-9-]*", line):
            m = re.search(r"--[a-z][a-z0-9-]*", line)
            if m:
                flags.add(m.group(0))
    if not flags:
        raise RuntimeError("blood_probe.py --help parsed zero option flags")
    return flags


def _split_top_level_commas(inner: str) -> list[str]:
    items: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in inner:
        if ch in "{[(<":
            depth += 1
        elif ch in "}])>" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            tok = "".join(cur).strip()
            if tok:
                items.append(tok)
            cur = []
            continue
        cur.append(ch)
    tok = "".join(cur).strip()
    if tok:
        items.append(tok)
    return items


def _strip_balanced_generics(expr: str) -> str:
    """Strip balanced `<...>` generic parameter lists without losing outer text."""
    out: list[str] = []
    depth = 0
    for ch in expr:
        if ch == "<":
            depth += 1
        elif ch == ">" and depth > 0:
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def _expand_sig_braces(expr: str) -> list[str]:
    """Recursively expand `Mod.{a,b.{c,d}}` and `prefix_{a,b}` brace groups."""
    i = expr.find("{")
    if i == -1:
        return [expr]
    depth = 0
    for j in range(i, len(expr)):
        ch = expr[j]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                prefix, inner, suffix = expr[:i], expr[i + 1 : j], expr[j + 1 :]
                if not prefix.endswith((".", "_")):
                    return [prefix, *_expand_sig_braces(inner), *_expand_sig_braces(suffix)]
                out: list[str] = []
                for item in _split_top_level_commas(inner):
                    it = item.strip()
                    if it:
                        out.extend(_expand_sig_braces(prefix + it + suffix))
                return out or [prefix]
    return [expr]


def extract_std_sig_symbols_from_text(text: str) -> set[str]:
    """Extract declared symbols, struct fields, enum variants, and namespace prefixes."""
    syms: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        dm = ORACLE_FULL_DECL_RE.match(line)
        if not dm:
            continue
        kind, sym = dm.group(1), dm.group(2)
        variants = {sym, sym.replace("r#", "")}
        for v in variants:
            syms.add(v)
            parts = v.split(".")
            for i in range(1, len(parts)):
                syms.add(".".join(parts[:i]))
        if kind in ("struct", "enum"):
            bstart = line.find("{")
            bend = line.rfind("}")
            if bstart != -1 and bend > bstart:
                inner = line[bstart + 1 : bend].strip()
                if inner and inner != "..":
                    for item in _split_top_level_commas(inner):
                        if kind == "struct":
                            fm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:", item)
                            if fm:
                                for v in variants:
                                    syms.add(f"{v}.{fm.group(1)}")
                        else:
                            for seg in re.findall(r"([A-Z][A-Za-z0-9_]*)\s*(?:\{[^}]*\}|\([^)]*\))?", item):
                                for v in variants:
                                    syms.add(f"{v}.{seg}")
    return syms


def extract_linear_types_from_text(text: str) -> list[str]:
    """Extract all `linear` struct/enum/type definitions from a .sig file."""
    found: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        lm = ORACLE_LINEAR_DECL_RE.match(line)
        if lm:
            found.add(lm.group(1).replace("r#", ""))
    return sorted(found)


def extract_declared_prefixes_from_text(text: str) -> list[str]:
    """Extract declared top-level module/package prefixes (ignoring impl-only tokens)."""
    found: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        dm = ORACLE_FULL_DECL_RE.match(line)
        if dm:
            sym = dm.group(2).replace("r#", "")
            found.add(sym.split(".", 1)[0])
    return sorted(found)


def extract_std_sig_symbols(sig_path: Path | None) -> set[str]:
    if sig_path is None or not sig_path.is_file():
        return set()
    return extract_std_sig_symbols_from_text(sig_path.read_text(encoding="utf-8", errors="replace"))


def extract_linear_types(sig_path: Path | None) -> list[str]:
    if sig_path is None or not sig_path.is_file():
        return []
    return extract_linear_types_from_text(sig_path.read_text(encoding="utf-8", errors="replace"))


def extract_declared_prefixes(sig_path: Path | None) -> list[str]:
    if sig_path is None or not sig_path.is_file():
        return []
    return extract_declared_prefixes_from_text(sig_path.read_text(encoding="utf-8", errors="replace"))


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
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        if p not in seen:
            seen.add(p)
            candidates.append(p)

    for tc_dir in _preferred_toolchain_dirs_independent(blood_bin, version):
        _add(tc_dir / "share")
    try:
        resolved_dir = blood_bin.resolve().parent
        _add(resolved_dir / "share")
        _add(resolved_dir.parent / "share" / "blood")
    except OSError:
        pass
    try:
        home = Path.home()
    except RuntimeError:
        home = None
    if version and home is not None:
        _add(home / ".blood" / "toolchains" / f"v{version}" / "share")
    win_local = os.environ.get("LOCALAPPDATA")
    if win_local:
        _add(Path(win_local) / "Programs" / "Blood" / "share" / "blood")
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
    # Match --flag=VAL, [--flag VAL], and lowercase enum choices like --engine vm|native
    for m in re.finditer(
        r"(--[a-z][a-z0-9-]*)(?:=([A-Za-z0-9_|<>.]+)|\s+([A-Z][A-Z0-9_|<>.]*|[a-z0-9_]+(?:\|[a-z0-9_]+)+))",
        line,
    ):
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
    std_sig_file = std_sig if (std_sig and std_sig.is_file()) else None
    pkg_sig_file = pkg_sig if (pkg_sig and pkg_sig.is_file()) else None

    extra_env_chunks = [help_all, *verb_helps.values(), *guide_texts.values()]
    blood_dev_bin = _locate_blood_dev_independent(blood_bin, version=version)
    blood_dev_cmds: list[str] = []
    blood_dev_flags_by_cmd: dict[str, set[str]] = {}
    blood_dev_ci_flags: dict[str, set[str]] = {}
    if blood_dev_bin is not None:
        for flag in ("--help", "--help-all"):
            drc, dout, derr = run_cmd([str(blood_dev_bin), flag])
            if drc == 0 and (dout or derr):
                extra_env_chunks.append(dout + "\n" + derr)
                if flag == "--help":
                    blood_dev_cmds = re.findall(r"^\s{2}([a-z][a-z0-9-]*)\s{2,}", dout, re.M)
        for cmd in blood_dev_cmds:
            crc, cout, cerr = run_cmd([str(blood_dev_bin), cmd, "--help"])
            if crc == 0:
                blood_dev_flags_by_cmd[cmd] = set(re.findall(r"--[a-z][a-z0-9-]*", cout + "\n" + cerr))
        if "ci" in blood_dev_cmds:
            for ci_sub in ("pkg-tests", "clean-room", "api-diff", "ratchet-diff"):
                src, sout, serr = run_cmd([str(blood_dev_bin), "ci", ci_sub, "--help"])
                if src == 0:
                    blood_dev_ci_flags[ci_sub] = set(re.findall(r"--[a-z][a-z0-9-]*", sout + "\n" + serr))
    pkg_search_total: int | None = None
    ps_rc, ps_out, _ = run_cmd([str(blood_bin), "pkg", "search", "--json"])
    if ps_rc == 0 and ps_out.strip():
        try:
            ps_data = json.loads(ps_out)
        except json.JSONDecodeError:
            ps_data = {}
        if isinstance(ps_data, dict) and ps_data.get("ok") is True and isinstance(ps_data.get("total"), int):
            pkg_search_total = int(ps_data["total"])

    if share_dir is not None and (share_dir / "skill").is_dir():
        for md in sorted((share_dir / "skill").rglob("*.md")):
            extra_env_chunks.append(md.read_text(encoding="utf-8", errors="replace"))
        for sig_f in (std_sig_file, pkg_sig_file):
            if sig_f is not None:
                extra_env_chunks.append(sig_f.read_text(encoding="utf-8", errors="replace"))
    if share_dir is not None and (share_dir / "guide").is_dir():
        for gf in sorted((share_dir / "guide").glob("*.md")):
            extra_env_chunks.append(gf.read_text(encoding="utf-8", errors="replace"))
    if share_dir is not None and (share_dir / "migrations").is_dir():
        for mf in sorted((share_dir / "migrations").glob("*.md")):
            extra_env_chunks.append(mf.read_text(encoding="utf-8", errors="replace"))
    live_env_vars = sorted(set(re.findall(r"\bBLOOD_[A-Z0-9_]+\b", "\n".join(extra_env_chunks))))

    std_sig_syms = extract_std_sig_symbols(std_sig_file)
    pkg_sig_syms = extract_std_sig_symbols(pkg_sig_file)
    all_sig_syms = std_sig_syms | pkg_sig_syms
    linear_types = sorted(set(extract_linear_types(std_sig_file)) | set(extract_linear_types(pkg_sig_file)))
    pkg_decl_prefixes = extract_declared_prefixes(pkg_sig_file)
    std_decl_prefixes = extract_declared_prefixes(std_sig_file)

    return {
        "version": version,
        "share_dir": share_dir,
        "share_skill_version": share_ver,
        "share_version_skew": share_skew,
        "pkg_search_total": pkg_search_total,
        "std_sig": std_sig_file,
        "pkg_sig": pkg_sig_file,
        "std_sig_symbols": std_sig_syms,
        "pkg_sig_symbols": pkg_sig_syms,
        "all_sig_symbols": all_sig_syms,
        "linear_types": linear_types,
        "std_decl_prefixes": std_decl_prefixes,
        "pkg_decl_prefixes": pkg_decl_prefixes,
        "blood_dev_bin": blood_dev_bin,
        "blood_dev_cmds": blood_dev_cmds,
        "blood_dev_flags_by_cmd": blood_dev_flags_by_cmd,
        "blood_dev_ci_flags": blood_dev_ci_flags,
        "valid_probe_flags": extract_probe_flags_from_help(),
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
        "std_namespaces": oracle_parse_sig_namespaces(std_sig_file),
        "pkg_namespaces": oracle_parse_sig_namespaces(pkg_sig_file, top_level_only=True),
        "pkg_namespaces_full": oracle_parse_sig_namespaces(pkg_sig_file, top_level_only=False),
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
                    if ("blood " in node.value or "blood_probe.py" in node.value) and "`" in node.value:
                        chunks.append(node.value)
    return "\n".join(chunks)


def skill_corpus_files() -> list[tuple[str, str]]:
    skills_dir = ROOT / "skills"
    if not skills_dir.is_dir():
        return []
    return [
        (f.relative_to(ROOT).as_posix(), f.read_text(encoding="utf-8", errors="replace"))
        for f in sorted(skills_dir.rglob("*.md"))
    ]


def sig_accuracy_corpus_files() -> list[tuple[str, str]]:
    """rules/AGENTS.md, skills/**/*.md, and agents/blood-reviewer.md."""
    items: list[tuple[str, str]] = []
    rules = ROOT / "rules" / "AGENTS.md"
    if rules.is_file():
        items.append((rules.relative_to(ROOT).as_posix(), rules.read_text(encoding="utf-8", errors="replace")))
    items.extend(skill_corpus_files())
    reviewer = ROOT / "agents" / "blood-reviewer.md"
    if reviewer.is_file():
        items.append((reviewer.relative_to(ROOT).as_posix(), reviewer.read_text(encoding="utf-8", errors="replace")))
    return items


def doc_hygiene_files() -> list[tuple[str, str]]:
    """rules/, skills/, agents/, and README.md."""
    items = sig_accuracy_corpus_files()
    readme = ROOT / "README.md"
    if readme.is_file():
        items.append(("README.md", readme.read_text(encoding="utf-8", errors="replace")))
    return items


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


def _load_grade_module():
    path = ROOT / "evals" / "grade.py"
    spec = importlib.util.spec_from_file_location("_agy_blood_audit_grade", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {path}")
    mod = importlib.util.module_from_spec(spec)
    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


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

    missing_verbs = [v for v in snap["verbs"] if not blood_guard._has_search_cue(f"blood {v} example")]
    checks.append(
        (
            "guard.blood_cmd_re_all_verbs",
            not missing_verbs,
            f"guard._has_search_cue missed live verbs: {missing_verbs}",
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

    # blood_guard intentionally omits --trace from TEST_VALUE_FLAGS because
    # live `blood test -h` documents --trace as a switch (not --trace=VAL).
    test_val = snap["value_flags_by_verb"].get("test", set())
    test_globals = snap["global_flags_by_verb"].get("test", set())
    expected_test = (test_val - {"--trace"}) | (expected_globals & test_globals)
    actual_test = set(blood_guard.TEST_VALUE_FLAGS)
    test_missing = sorted(expected_test - actual_test)
    test_unexpected = sorted(actual_test - (expected_test | expected_globals))
    checks.append(
        (
            "guard.TEST_VALUE_FLAGS",
            "--trace" in test_val
            and "--trace" not in actual_test
            and not test_missing
            and not test_unexpected,
            f"guard.TEST_VALUE_FLAGS mismatch: extra={test_unexpected} missing={test_missing} "
            f"trace_in_live={'--trace' in test_val} trace_in_set={'--trace' in actual_test}",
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

    # blood_guard intentionally omits --trace from TEST_VALUE_FLAGS because
    # live `blood test -h` documents --trace as a switch (not --trace=VAL).
    test_val = snap["value_flags_by_verb"].get("test", set())
    test_globals = snap["global_flags_by_verb"].get("test", set())
    expected_test = (test_val - {"--trace"}) | (expected_globals & test_globals)
    actual_test = set(blood_guard.TEST_VALUE_FLAGS)
    test_missing = sorted(expected_test - actual_test)
    test_unexpected = sorted(actual_test - (expected_test | expected_globals))
    checks.append(
        (
            "guard.TEST_VALUE_FLAGS",
            "--trace" in test_val
            and "--trace" not in actual_test
            and not test_missing
            and not test_unexpected,
            f"guard.TEST_VALUE_FLAGS mismatch: extra={test_unexpected} missing={test_missing} "
            f"trace_in_live={'--trace' in test_val} trace_in_set={'--trace' in actual_test}",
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

    grade_mod = _load_grade_module()
    grade_pkgs = {p.replace("/", ".") for p in grade_mod.UNAUDITED_CRYPTO_TLS_PKGS}
    checks.append(
        (
            "guard.grade_unaudited_crypto_tls_pkgs",
            bool(grade_pkgs) and grade_pkgs == rule_pkgs and grade_pkgs == guard_pkgs,
            f"evals/grade.py UNAUDITED_CRYPTO_TLS_PKGS mismatch: grade={sorted(grade_pkgs)} rules={sorted(rule_pkgs)} guard={sorted(guard_pkgs)}",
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

    with tempfile.TemporaryDirectory() as gtmp:
        ws_root = Path(gtmp) / "ws"
        member = ws_root / "member"
        member.mkdir(parents=True)
        (ws_root / "workspace.blood").write_text('Workspace { members: ["member"] }\n', encoding="utf-8")
        member_manifest = member / "package.blood"
        member_manifest.write_text('Package { name: "member", caps: [] }\n', encoding="utf-8")
        lint_cfg = member / "blood-lint.json"

        v080_manifest_ok = (
            blood_guard.evaluate(
                {
                    "toolCall": {
                        "name": "edit_file",
                        "args": {
                            "Path": str(member_manifest),
                            "Target": ", caps: []",
                            "Replacement": "",
                        },
                    },
                    "cwd": str(member),
                }
            ).get("decision") == "ask"
            and blood_guard.evaluate(
                {
                    "toolCall": {
                        "name": "write_file",
                        "args": {
                            "Path": str(member_manifest),
                            "Content": 'Package { name: "member", caps: [], ffi: Ffi { symbols: ["@indirect"] } }\n',
                        },
                    },
                    "cwd": str(member),
                }
            ).get("decision") == "ask"
            and blood_guard.evaluate(
                {
                    "toolCall": {
                        "name": "write_file",
                        "args": {
                            "Path": str(member_manifest),
                            "Content": 'Package { name: "member", toolchain: "0.0.25", caps: [] }\n',
                        },
                    },
                    "cwd": str(member),
                }
            ).get("decision") == "ask"
            and blood_guard.evaluate(
                {
                    "toolCall": {
                        "name": "write_file",
                        "args": {
                            "Path": str(member_manifest),
                            "Content": 'Package { name: "member", caps: [], deps: [Dep { name: "ui", source: .Blood }] }\n',
                        },
                    },
                    "cwd": str(member),
                }
            ).get("decision") == "ask"
            and blood_guard.evaluate(
                {
                    "toolCall": {
                        "name": "write_file",
                        "args": {
                            "Path": str(lint_cfg),
                            "Content": '{"allow": ["SilentCatch"]}\n',
                        },
                    },
                    "cwd": str(member),
                }
            ).get("decision") == "ask"
            and blood_guard.evaluate(
                {
                    "toolCall": {
                        "name": "write_file",
                        "args": {
                            "Path": str(member_manifest),
                            "Content": 'Package { name: "member", caps: [], desc: "uses pkg/tls" }\n',
                        },
                    },
                    "cwd": str(member),
                }
            ) == {}
        )
    checks.append(
        (
            "guard.manifest_guard_v080",
            v080_manifest_ok,
            "blood_guard failed v0.8.0 manifest/blood-lint.json parity check",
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

    # 7. `blood --json build` without ENTRY -> refusal JSON
    bld_rc, bld_out, _ = run_cmd([str(blood_bin), "--json", "build"], cwd=pkg_ws)
    try:
        bld_obj = json.loads(bld_out)
    except json.JSONDecodeError:
        bld_obj = {}
    msg_ok = ("message" not in bld_obj) or isinstance(bld_obj.get("message"), str)
    checks.append(
        (
            "build.no_entry_refusal",
            bld_rc == 2
            and isinstance(bld_obj, dict)
            and bld_obj.get("ok") is False
            and isinstance(bld_obj.get("error"), str)
            and bool(bld_obj["error"])
            and msg_ok,
            f"build.no_entry_refusal failed: rc={bld_rc} payload={bld_obj}",
        )
    )

    # 8. `blood --json map --hotspots --smells --deps`
    map_rc, map_out, _ = run_cmd([str(blood_bin), "--json", "map", "--hotspots", "--smells", "--deps"], cwd=pkg_ws)
    try:
        map_obj = json.loads(map_out)
    except json.JSONDecodeError:
        map_obj = None
    checks.append(
        (
            "map.hotspots_smells_deps",
            map_rc == 0
            and isinstance(map_obj, dict)
            and map_obj.get("ok") is not False
            and isinstance(map_obj.get("hotspots"), list)
            and isinstance(map_obj.get("smells"), list)
            and isinstance(map_obj.get("cycles"), list),
            f"map.hotspots_smells_deps failed: rc={map_rc} keys={sorted(map_obj.keys()) if isinstance(map_obj, dict) else type(map_obj).__name__}",
        )
    )

    # 9. `blood --json show main`
    sh_rc, sh_out, _ = run_cmd([str(blood_bin), "--json", "show", "main"], cwd=pkg_ws)
    try:
        sh_obj = json.loads(sh_out)
    except json.JSONDecodeError:
        sh_obj = None
    checks.append(
        (
            "show.main",
            sh_rc == 0 and isinstance(sh_obj, dict) and sh_obj.get("ok") is True,
            f"show.main failed: rc={sh_rc} payload={sh_obj}",
        )
    )

    # 10. `blood --json bench`
    with tempfile.TemporaryDirectory() as bench_tmp:
        bep = Path(bench_tmp)
        (bep / "package.blood").write_text('Package { name: "bchk" }\n', encoding="utf-8")
        (bep / "main.blood").write_text(
            "pub fn bench_id(mut b: std.perf.Bencher) -> u64 {\n"
            "  let acc: u64 = 0u64;\n"
            "  while b.step() { acc = acc + 1u64 }\n"
            "  acc\n"
            "}\n",
            encoding="utf-8",
        )
        bnc_rc, bnc_out, _ = run_cmd([str(blood_bin), "--json", "bench"], cwd=bep, timeout=30.0)
        try:
            bnc_obj = json.loads(bnc_out)
        except json.JSONDecodeError:
            bnc_obj = {}
        benches = bnc_obj.get("benchmarks") if isinstance(bnc_obj, dict) else None
        checks.append(
            (
                "bench.clean",
                bnc_rc == 0
                and isinstance(bnc_obj, dict)
                and bnc_obj.get("ok") is True
                and isinstance(benches, list)
                and bool(benches)
                and isinstance(benches[0], dict)
                and isinstance(benches[0].get("stats"), dict),
                f"bench.clean failed: rc={bnc_rc} keys={sorted(bnc_obj.keys()) if isinstance(bnc_obj, dict) else type(bnc_obj).__name__}",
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
    if snap.get("pkg_search_total") is not None:
        checks.append(("catalog.pkg_count_exact", cat.get("pkg_count") == snap["pkg_search_total"]))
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
        ("std", "slot_map", "std"),
        ("pkg", "bsqlite", "packages"),
        ("refs", "HostEffectful", "refs"),
        ("refs", "str.clear", "refs"),
    ):
        src, sout, _ = run_cmd([sys.executable, str(probe), "--search", term, "--scope", scope, "--json"])
        payload = json.loads(sout) if sout.strip() else {}
        hits = payload.get(field) if isinstance(payload, dict) else []
        ok = src == 0 and bool(hits)
        if ok and term == "slot_map":
            ok = any("SlotMap" in str(h) for h in hits)
        checks.append((f"search.{scope}({term})", ok))

    share_dir = snap.get("share_dir")
    if share_dir is not None and (share_dir / "skill" / "SKILL.md").is_file():
        sk_rc, sk_out, _ = run_cmd([sys.executable, str(probe), "--search", "Store-backed", "--scope", "refs", "--json"])
        sk_refs = json.loads(sk_out).get("refs", []) if sk_out.strip() else []
        checks.append(("search.refs(SKILL.md)", sk_rc == 0 and any("SKILL.md" in r for r in sk_refs)))
    mig_24 = (share_dir / "migrations" / "to-0.0.24.blood") if share_dir is not None else None
    if mig_24 is not None and mig_24.is_file():
        mig_rc, mig_out, _ = run_cmd([sys.executable, str(probe), "--search", "from_srgb_u8", "--scope", "refs", "--json"])
        mig_refs = json.loads(mig_out).get("refs", []) if mig_out.strip() else []
        checks.append(("search.refs(to-0.0.24.blood)", mig_rc == 0 and any("to-0.0.24.blood" in r for r in mig_refs)))

    drc, dout, _ = run_cmd(
        [sys.executable, str(probe), "--search", "moved_read_param", "--scope", "guide", "--deep-guides", "--json"]
    )
    checks.append(("search.deep_guides(moved_read_param)", drc == 0 and bool(json.loads(dout).get("guide_deep"))))

    mt_rc, mt_out, _ = run_cmd([sys.executable, str(probe), "--search", "write text", "--scope", "std", "--json"])
    checks.append(("search.multi_token(write text)", mt_rc == 0 and any("write_text" in x for x in json.loads(mt_out).get("std", []))))

    # --sig (v0.9.2 zero-store lookup) & smart partial-match --search fallback
    sig_rc, sig_out, _ = run_cmd([sys.executable, str(probe), "--sig", "verify.TrialOptions", "--json"])
    sig_data = json.loads(sig_out) if sig_out.strip() else {}
    sig_res = (sig_data.get("results") or [{}])[0] if isinstance(sig_data, dict) else {}
    checks.append(
        (
            "sig.verify_TrialOptions",
            sig_rc == 0
            and sig_data.get("ok") is True
            and sig_res.get("source") == "pkg"
            and any("struct verify.TrialOptions" in m for m in (sig_res.get("matches") or [])),
        )
    )
    pm_rc, pm_out, _ = run_cmd(
        [sys.executable, str(probe), "--search", "SlotMap nonexistent_tok_zzz", "--scope", "std", "--json"]
    )
    pm_data = json.loads(pm_out) if pm_out.strip() else {}
    checks.append(
        (
            "search.partial_fallback",
            pm_rc == 0
            and pm_data.get("partial") is True
            and "slotmap" in (pm_data.get("partial_matched_tokens") or [])
            and any("SlotMap" in h for h in (pm_data.get("std") or [])),
        )
    )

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

    # --explain (list mode, errors.md parity, extra lint/diag codes, relevance)
    exl_rc, exl_out, _ = run_cmd([sys.executable, str(probe), "--explain", "--json"])
    exl_data = json.loads(exl_out) if exl_out.strip() else {}
    exl_codes_low = {str(c).lower() for c in exl_data.get("codes", [])}
    checks.append(
        (
            "explain.list_mode",
            exl_rc == 0
            and exl_data.get("ok") is True
            and exl_data.get("mode") == "list"
            and int(exl_data.get("count", 0)) >= 140,
        )
    )
    errors_md_path = (share_dir / "skill" / "references" / "errors.md") if share_dir is not None else None
    if errors_md_path is None or not errors_md_path.is_file():
        checks.append(("explain.errors_md_parity", False))
    else:
        err_codes = re.findall(r"^\|\s*`([a-z0-9_]+)`\s*\|", errors_md_path.read_text(encoding="utf-8", errors="replace"), re.M)
        missing_err_codes = [c for c in err_codes if c.lower() not in exl_codes_low]
        checks.append(("explain.errors_md_parity", bool(err_codes) and not missing_err_codes))

    for code in EXPLAIN_EXTRA_CODES:
        c_rc, c_out, _ = run_cmd([sys.executable, str(probe), "--explain", code, "--json"])
        c_data = json.loads(c_out) if c_out.strip() else {}
        c_matches = c_data.get("matches", []) if isinstance(c_data, dict) else []
        ok = c_rc == 0 and c_data.get("ok") is True and bool(c_matches)
        checks.append((f"explain.{code}", ok))
        if code == "remove_front_in_loop":
            blob = " ".join(f"{m.get('summary', '')} {m.get('fix', '')}" for m in c_matches if isinstance(m, dict))
            checks.append(
                (
                    "explain.relevance_remove_front_in_loop",
                    ok and ("remove(0)" in blob or "VecDeque" in blob) and "Bytes.truncate" not in blob,
                )
            )
        elif code == "cache_inside_checkout":
            blob = " ".join(f"{m.get('summary', '')} {m.get('fix', '')}" for m in c_matches if isinstance(m, dict))
            checks.append(
                (
                    "explain.relevance_cache_inside_checkout",
                    ok and "cache_inside_checkout" in blob and "blood --json build" not in blob,
                )
            )

    ex_rc, ex_out, _ = run_cmd([sys.executable, str(probe), "--explain", "moved_read_param", "--json"])
    checks.append(("explain.moved_read_param", ex_rc == 0 and bool(json.loads(ex_out).get("ok"))))
    ex_trap_rc, ex_trap_out, _ = run_cmd([sys.executable, str(probe), "--explain", "bounds_check", "--json"])
    checks.append(("explain.bounds_check", ex_trap_rc == 0 and bool(json.loads(ex_trap_out).get("ok"))))
    ex_miss_rc, _, _ = run_cmd([sys.executable, str(probe), "--explain", "definitely_unknown_code_999", "--json"])
    checks.append(("explain.unknown_rc_nonzero", ex_miss_rc != 0))

    # --health
    h_rc, h_out, _ = run_cmd([sys.executable, str(probe), "--health", "--cwd", str(pkg_ws), "--json"])
    checks.append(("health.live", h_rc == 0 and bool(json.loads(h_out).get("ok"))))

    # --lsp doc-symbols + hover + def + ws-symbols + diagnostics + folding
    lsp_rc, lsp_out, _ = run_cmd(
        [sys.executable, str(probe), "--lsp", "doc-symbols", "--cwd", str(pkg_ws), "--file", "main.blood", "--json"]
    )
    lsp_data = json.loads(lsp_out) if lsp_out.strip() else {}
    checks.append(("lsp.doc_symbols", lsp_rc == 0 and bool(lsp_data.get("ok")) and int(lsp_data.get("total", 0)) >= 1))

    with tempfile.TemporaryDirectory() as lsp_tmp:
        lp = Path(lsp_tmp)
        (lp / "package.blood").write_text('Package { name: "lspchk" }\n', encoding="utf-8")
        (lp / "main.blood").write_text(
            "pub fn add(a: u64, b: u64) -> u64 {\n"
            "  let x: u64 = a + b;\n"
            "  x\n"
            "}\n"
            "pub fn main() -> u8 {\n"
            "  let _y: u64 = add(1u64, 2u64);\n"
            "  0u8\n"
            "}\n",
            encoding="utf-8",
        )
        (lp / "bad.blood").write_text('pub fn broken() -> u64 { "oops" }\n', encoding="utf-8")

        hov_rc, hov_out, _ = run_cmd(
            [sys.executable, str(probe), "--lsp", "hover", "--cwd", str(lp), "--file", "main.blood", "--line", "6", "--col", "17", "--json"]
        )
        hov_data = json.loads(hov_out) if hov_out.strip() else {}
        checks.append(("lsp.hover", hov_rc == 0 and hov_data.get("ok") is True and bool(hov_data.get("hover"))))

        def_rc, def_out, _ = run_cmd(
            [sys.executable, str(probe), "--lsp", "def", "--cwd", str(lp), "--file", "main.blood", "--line", "6", "--col", "17", "--json"]
        )
        def_data = json.loads(def_out) if def_out.strip() else {}
        checks.append(("lsp.def", def_rc == 0 and def_data.get("ok") is True and bool(def_data.get("locations"))))

        ws_rc, ws_out, _ = run_cmd(
            [sys.executable, str(probe), "--lsp", "ws-symbols", "--cwd", str(lp), "--file", "main.blood", "--query", "add", "--json"]
        )
        ws_data = json.loads(ws_out) if ws_out.strip() else {}
        checks.append(("lsp.ws_symbols", ws_rc == 0 and ws_data.get("ok") is True and int(ws_data.get("total", 0)) >= 1))

        dg_rc, dg_out, _ = run_cmd(
            [sys.executable, str(probe), "--lsp", "diagnostics", "--cwd", str(lp), "--file", "bad.blood", "--json"]
        )
        dg_data = json.loads(dg_out) if dg_out.strip() else {}
        checks.append(
            (
                "lsp.diagnostics",
                dg_rc == 0
                and dg_data.get("ok") is True
                and int(dg_data.get("count", 0)) >= 1
                and bool(dg_data.get("hints")),
            )
        )

        fl_rc, fl_out, _ = run_cmd(
            [sys.executable, str(probe), "--lsp", "folding", "--cwd", str(lp), "--file", "main.blood", "--json"]
        )
        fl_data = json.loads(fl_out) if fl_out.strip() else {}
        checks.append(("lsp.folding", fl_rc == 0 and fl_data.get("ok") is True and int(fl_data.get("total", 0)) >= 1))

    # --check-wasm (0-import pass, --require-export pass/fail)
    with tempfile.TemporaryDirectory() as wasm_tmp:
        wasm_file = Path(wasm_tmp) / "tiny.wasm"
        wasm_file.write_bytes(_build_minimal_wasm("add"))
        cw_rc, cw_out, _ = run_cmd(
            [sys.executable, str(probe), "--check-wasm", str(wasm_file), "--zero-imports", "--json"]
        )
        cw_data = json.loads(cw_out) if cw_out.strip() else {}
        checks.append(
            (
                "check_wasm.minimal_ok",
                cw_rc == 0
                and cw_data.get("ok") is True
                and cw_data.get("import_count") == 0
                and int(cw_data.get("raw_bytes", 0)) > 0
                and int(cw_data.get("gzip_bytes", 0)) > 0,
            )
        )
        cp_rc, cp_out, _ = run_cmd(
            [sys.executable, str(probe), "--check-wasm", str(wasm_file), "--zero-imports", "--require-export", "add", "--json"]
        )
        checks.append(("check_wasm.require_export_pass", cp_rc == 0 and json.loads(cp_out).get("ok") is True))
        cf_rc, cf_out, _ = run_cmd(
            [sys.executable, str(probe), "--check-wasm", str(wasm_file), "--require-export", "nope", "--json"]
        )
        cf_data = json.loads(cf_out) if cf_out.strip() else {}
        checks.append(
            (
                "check_wasm.require_export_fail",
                cf_rc != 0 and cf_data.get("ok") is False and "nope" in cf_data.get("missing_exports", []),
            )
        )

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


def check_probe_ghost_flags(corpus: str, valid_probe_flags: set[str]) -> tuple[int, list[str]]:
    """Validate every cited `blood_probe.py ... --<flag>` against `blood_probe.py --help`."""
    ghosts: list[str] = []
    parsed = 0

    def record(item: str) -> None:
        if item not in ghosts:
            ghosts.append(item)

    for span in _extract_command_spans(corpus):
        for seg in re.split(r"\s*&&\s*|\s*;\s*|\s+\|\s+|\s*\|\|\s*", span):
            seg = re.split(r"\s+--\s+", seg, maxsplit=1)[0].strip()
            if "blood_probe.py" not in seg:
                continue
            toks = _safe_split_shell(seg)
            pidx = -1
            for i, tok in enumerate(toks):
                if tok.endswith("blood_probe.py"):
                    pidx = i
                    break
            if pidx == -1:
                continue
            parsed += 1
            for tok in toks[pidx + 1 :]:
                if tok == "--":
                    break
                tok_clean = tok.strip("[]().,;")
                fm = re.match(r"^(--[a-z][a-z0-9-]*)(?:=.*)?$", tok_clean)
                if fm and fm.group(1) not in valid_probe_flags:
                    record(f"probe:{fm.group(1)}")

    # Also inspect rules prose shorthand like `blood_probe.py path ... (\`--search ...\`, \`--env\`)`.
    for m in re.finditer(r"blood_probe\.py[^(;\n]{0,60}\(([^)]+)\)", corpus):
        inner = m.group(1)
        if "`--" not in inner:
            continue
        for bt in INLINE_CODE_RE.findall(inner):
            for fl in re.findall(r"(?<![A-Za-z0-9_])(--[a-z][a-z0-9-]*)", bt):
                parsed += 1
                if fl not in valid_probe_flags:
                    record(f"probe:{fl}")

    return parsed, ghosts


def _is_rename_lhs(text: str, span_end: int) -> bool:
    """Return True when a backticked symbol is the old LHS of an `old → new` or `removed` note."""
    after = text[span_end : span_end + 120]
    # Direct arrow or `removed` marker.
    if re.match(r"^(?:\s*\([^)\n]{0,40}\))?\s*(?:→|->|\bremoved\b)", after):
        return True
    # Grouped LHS such as `` `vt.{...}` & `ui.terminal.X` → `ui.tokens.*` ``.
    if re.match(r"^\s*(?:&|and|,)\s*`[^`\n]+`\s*(?:→|->|\bremoved\b)", after):
        return True
    return False


def check_sig_accuracy(
    doc_files: list[tuple[str, str]],
    sig_symbols: set[str],
    *,
    roots: set[str] | None = None,
) -> dict:
    """Confirm concrete backticked std/pkg/cli/bind/abi/pkg-prefix symbols exist in live .sig files."""
    if not sig_symbols:
        return {"found": 0, "total": 0, "pct": 0.0, "missing": ["sig_accuracy: empty sig symbol set"]}

    known_roots = set(roots) if roots else {s.split(".", 1)[0] for s in sig_symbols}
    known_roots.add("pkg")
    ref_re = re.compile(
        r"(?<![A-Za-z0-9_/.])((?:"
        + "|".join(sorted((re.escape(r) for r in known_roots if r), key=len, reverse=True))
        + r")(?:\.(?:r#)?[A-Za-z_][A-Za-z0-9_]*)+)"
    )

    seen_refs: dict[str, str] = {}
    for rel, text in doc_files:
        for bm in INLINE_CODE_RE.finditer(text):
            span = bm.group(1)
            prefix_ctx = text[max(0, bm.start() - 16) : bm.start()].lower()
            if re.search(r"\b(?:no|not|removed|never|avoid)\s+$", prefix_ctx):
                continue
            if _is_rename_lhs(text, bm.end()):
                continue
            cleaned = _strip_balanced_generics(span)
            for piece in _expand_sig_braces(cleaned):
                for rm in ref_re.finditer(piece):
                    sym = rm.group(1)
                    after = piece[rm.end() : rm.end() + 2]
                    if after.startswith((".*", ".{", "/*")):
                        continue
                    if sym.lower().endswith(SIG_NON_SYMBOL_EXTS):
                        continue
                    before = piece[max(0, rm.start() - 8) : rm.start()].lower()
                    if re.search(r"(?:no|not|//)\s*$", before):
                        continue
                    norm_sym = sym.replace("r#", "")
                    parts = norm_sym.split(".")
                    if any(p.lower() in ("foo", "bar", "baz") for p in parts):
                        continue
                    seen_refs.setdefault(norm_sym, rel)

    if not seen_refs:
        return {"found": 0, "total": 0, "pct": 0.0, "missing": ["sig_accuracy: parsed 0 concrete sig refs"]}

    missing = [f"{sym} ({rel})" for sym, rel in sorted(seen_refs.items()) if sym not in sig_symbols]
    found = len(seen_refs) - len(missing)
    return {
        "found": found,
        "total": len(seen_refs),
        "pct": round((found / len(seen_refs)) * 100.0, 1),
        "missing": missing,
    }


def check_linear_handles(linear_types: list[str], reviewer_text: str | None = None) -> dict:
    """Assert 100% of live `linear` types from std.sig + pkg.sig appear in agents/blood-reviewer.md."""
    if not linear_types:
        return {"found": 0, "total": 0, "pct": 0.0, "missing": ["linear_handles: parsed 0 linear types"]}
    if reviewer_text is None:
        rev_path = ROOT / "agents" / "blood-reviewer.md"
        reviewer_text = rev_path.read_text(encoding="utf-8", errors="replace") if rev_path.is_file() else ""
    covered: set[str] = set()
    for bm in INLINE_CODE_RE.finditer(reviewer_text):
        for piece in _expand_sig_braces(_strip_balanced_generics(bm.group(1))):
            for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", piece):
                covered.add(tok)
    missing = [sym for sym in linear_types if sym not in covered]
    found = len(linear_types) - len(missing)
    return {
        "found": found,
        "total": len(linear_types),
        "pct": round((found / len(linear_types)) * 100.0, 1),
        "missing": missing,
    }


def check_pkg_coverage(pkg_prefixes: list[str], skills_text: str) -> dict:
    """Verify every declared top-level prefix from live pkg.sig appears in skills/."""
    if not pkg_prefixes:
        return {"found": 0, "total": 0, "pct": 0.0, "missing": ["pkg_coverage: parsed 0 declared pkg prefixes"]}
    missing = [
        p
        for p in pkg_prefixes
        if not re.search(rf"(?:`{re.escape(p)}`|`{re.escape(p)}[./]|\bpkg/{re.escape(p)}\b)", skills_text)
    ]
    found = len(pkg_prefixes) - len(missing)
    return {
        "found": found,
        "total": len(pkg_prefixes),
        "pct": round((found / len(pkg_prefixes)) * 100.0, 1),
        "missing": missing,
    }


def check_blood_dev_coverage(
    blood_dev_cmds: list[str],
    flags_by_cmd: dict[str, set[str]],
    ci_flags_by_sub: dict[str, set[str]],
    skills_text: str,
    doc_files: list[tuple[str, str]],
) -> dict:
    """Verify all blood-dev subcommands appear in skills/ and no cited blood-dev flag is a ghost."""
    if not blood_dev_cmds:
        return {"found": 1, "total": 1, "pct": 100.0, "missing": [], "skipped": True}

    checks: list[tuple[str, bool, str]] = []
    missing_cmds = [c for c in blood_dev_cmds if not re.search(rf"`{re.escape(c)}(?:\s|`)", skills_text)]
    checks.append(("blood_dev.all_subcmds", not missing_cmds, f"blood-dev subcommands missing in skills/: {missing_cmds}"))

    ghosts: list[str] = []
    parsed_refs = 0

    def _check_flags(cmd_name: str, valid_flags: set[str], text_blob: str, rel: str) -> None:
        nonlocal parsed_refs
        for fl in re.findall(r"(?<![A-Za-z0-9_])(--[a-z][a-z0-9-]*)", text_blob):
            parsed_refs += 1
            if fl not in valid_flags:
                tag = f"{rel}:{cmd_name}:{fl}"
                if tag not in ghosts:
                    ghosts.append(tag)

    cmd_set = set(blood_dev_cmds)
    for rel, text in doc_files:
        # 1. Explicit `blood-dev ...` commands in backticks.
        for bm in INLINE_CODE_RE.finditer(text):
            span = bm.group(1).strip()
            if not span.startswith("blood-dev "):
                continue
            toks = _safe_split_shell(span)
            if len(toks) < 2:
                continue
            sub = toks[1]
            if sub in ("--help", "-h", "--version", "-V"):
                parsed_refs += 1
                continue
            if sub not in cmd_set:
                ghosts.append(f"{rel}:unknown_cmd:{sub}")
                continue
            if sub == "ci" and len(toks) >= 3 and toks[2] in ci_flags_by_sub:
                valid = ci_flags_by_sub[toks[2]] | flags_by_cmd.get("ci", set())
                rest = " ".join(toks[3:])
                _check_flags(f"ci {toks[2]}", valid, rest, rel)
            else:
                _check_flags(sub, flags_by_cmd.get(sub, set()), " ".join(toks[2:]), rel)

        # 2. Compact `blood-dev` command catalog lines (e.g. perf.md: `bench-run` (`--list`, ...)).
        for ln in text.splitlines():
            if "**`blood-dev` commands:**" not in ln:
                continue
            for cm in re.finditer(r"`([a-z][a-z0-9-]*)(\s+[^`]*)?`(?:\s*\(([^)]+)\))?", ln):
                sub, inline_args, paren = cm.group(1), cm.group(2) or "", cm.group(3) or ""
                if sub in cmd_set:
                    if inline_args:
                        _check_flags(sub, flags_by_cmd.get(sub, set()), inline_args, rel)
                    if paren:
                        if sub == "ci":
                            pm = re.match(r"^\s*`([a-z][a-z0-9-]*)\s+([^`]+)`", paren)
                            if pm and pm.group(1) in ci_flags_by_sub:
                                valid = ci_flags_by_sub[pm.group(1)] | flags_by_cmd.get("ci", set())
                                _check_flags(f"ci {pm.group(1)}", valid, pm.group(2), rel)
                        else:
                            _check_flags(sub, flags_by_cmd.get(sub, set()), paren, rel)

    checks.append(("blood_dev.flags_parsed", parsed_refs > 0, "blood_dev_coverage parsed 0 flag references"))
    checks.append(("blood_dev.no_ghost_flags", not ghosts, f"ghost blood-dev flags: {ghosts}"))
    missing = [detail for _name, ok, detail in checks if not ok]
    found = len(checks) - len(missing)
    return {"found": found, "total": len(checks), "pct": round((found / len(checks)) * 100.0, 1), "missing": missing}


def _extract_lsp_actions_from_text(text: str) -> set[str]:
    m = re.search(r"--lsp\s+([a-z|_-]+)", text)
    if not m:
        return set()
    actions: set[str] = set()
    for tok in m.group(1).split("|"):
        t = tok.strip()
        if not t:
            continue
        if t.startswith("--"):
            break
        actions.add(t)
    return actions


def check_lsp_parity(pkg_ws: Path) -> dict:
    """Verify --lsp actions in rules/AGENTS.md & blood_session.py match blood_probe.py and live `blood lsp`."""
    checks: list[tuple[str, bool, str]] = []
    probe = ROOT / "scripts" / "blood_probe.py"
    rc_h, help_out, _ = run_cmd([sys.executable, str(probe), "--help"])
    hm = re.search(r"--lsp\s+\{([^}]+)\}", help_out) if rc_h == 0 else None
    probe_raw = {tok.strip() for tok in hm.group(1).split(",") if tok.strip()} if hm else set()
    probe_canon = {("def" if a == "definition" else a) for a in probe_raw}
    checks.append(("lsp.probe_help_parsed", bool(probe_canon), "failed to parse --lsp choices from blood_probe.py --help"))

    rules_text = (ROOT / "rules" / "AGENTS.md").read_text(encoding="utf-8", errors="replace")
    sess_text = (ROOT / "hooks" / "blood_session.py").read_text(encoding="utf-8", errors="replace")
    rules_actions = _extract_lsp_actions_from_text(rules_text)
    sess_actions = _extract_lsp_actions_from_text(sess_text)
    checks.append(
        (
            "lsp.rules_matches_probe",
            rules_actions == probe_canon,
            f"rules/AGENTS.md --lsp mismatch: rules={sorted(rules_actions)} probe={sorted(probe_canon)}",
        )
    )
    checks.append(
        (
            "lsp.session_matches_probe",
            sess_actions == probe_canon,
            f"hooks/blood_session.py --lsp mismatch: session={sorted(sess_actions)} probe={sorted(probe_canon)}",
        )
    )

    rc_c, cap_out, _ = run_cmd([sys.executable, str(probe), "--lsp", "capabilities", "--cwd", str(pkg_ws), "--json"])
    cap_data = json.loads(cap_out) if (rc_c == 0 and cap_out.strip()) else {}
    live_caps = cap_data.get("capabilities") if isinstance(cap_data.get("capabilities"), dict) else {}
    missing_live = [
        act
        for act in sorted(probe_canon - LSP_META_ACTIONS)
        if not live_caps.get(LSP_CAPABILITY_BY_ACTION.get(act, ""))
    ]
    checks.append(
        (
            "lsp.live_capabilities",
            rc_c == 0 and cap_data.get("ok") is True and not missing_live,
            f"live blood lsp missing capabilities for {missing_live} (rc={rc_c}, caps={sorted(live_caps.keys())})",
        )
    )

    missing = [detail for _name, ok, detail in checks if not ok]
    found = len(checks) - len(missing)
    return {"found": found, "total": len(checks), "pct": round((found / len(checks)) * 100.0, 1), "missing": missing}


def _is_windows_path_backslash(span: str, idx: int) -> bool:
    """Return True if backslash at idx looks like a Windows path separator."""
    if idx + 1 >= len(span):
        return False
    prev_ch = span[idx - 1] if idx > 0 else ""
    next_ch = span[idx + 1]
    if re.search(r"[A-Za-z]:\\", span[: idx + 1]) or "%LOCALAPPDATA%\\" in span[: idx + 1]:
        return True
    if prev_ch in (".", "%") or prev_ch.isalnum():
        return next_ch.isalnum() or next_ch in (".", "_")
    return False


def check_doc_hygiene(
    doc_files: list[tuple[str, str]],
    live_version: str | None,
) -> dict:
    """Check Markdown escapes in backticks, assert syntax, version parity, and evals metadata."""
    issues: list[str] = []
    checks_total = 4

    # 1. No literal Markdown escapes inside backticks outside GFM table rows (allow intentional Windows paths).
    esc_hits: list[str] = []
    for rel, text in doc_files:
        for lineno, line in enumerate(text.splitlines(), start=1):
            is_gfm_table_row = line.lstrip().startswith("|")
            for bm in INLINE_CODE_RE.finditer(line):
                span = bm.group(1)
                for em in BACKTICK_MD_ESCAPE_RE.finditer(span):
                    if _is_windows_path_backslash(span, em.start()):
                        continue
                    # GFM tables require `\|` inside table cells (including code spans) to avoid splitting columns.
                    if is_gfm_table_row and em.group(0) == r"\|":
                        continue
                    esc_hits.append(f"{rel}:{lineno}: `{span}`")
                    break
    if esc_hits:
        issues.append(f"markdown escape in backticks ({len(esc_hits)}): {'; '.join(esc_hits[:10])}")

    # 2. No invalid `assert ..., "msg"` syntax in Blood examples/backticks.
    assert_hits: list[str] = []
    for rel, text in doc_files:
        for fm in FENCE_RE.finditer(text):
            lang = fm.group(1).strip().split(maxsplit=1)[0].lower() if fm.group(1).strip() else ""
            if lang == "blood":
                for am in BLOOD_ASSERT_MSG_RE.finditer(fm.group(2)):
                    assert_hits.append(f"{rel}: {am.group(0).strip()}")
        rem = FENCE_RE.sub(" ", text)
        for bm in INLINE_CODE_RE.finditer(rem):
            span = bm.group(1)
            if BLOOD_ASSERT_MSG_RE.search(span):
                assert_hits.append(f"{rel}: `{span}`")
    if assert_hits:
        issues.append(f"invalid Blood assert-with-message ({len(assert_hits)}): {'; '.join(assert_hits[:5])}")

    # 3. Version consistency across plugin.json, README.md, and tests/test_plugin.py.
    plugin_json = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
    ver = str(plugin_json.get("version") or "")
    readme_text = (ROOT / "README.md").read_text(encoding="utf-8", errors="replace")
    test_text = (ROOT / "tests" / "test_plugin.py").read_text(encoding="utf-8", errors="replace")
    ver_errs: list[str] = []
    if not ver:
        ver_errs.append("plugin.json missing version")
    else:
        if not re.search(rf"\bv{re.escape(ver)}\b", readme_text):
            ver_errs.append(f"README.md missing v{ver}")
        if f'assertEqual(manifest["version"], "{ver}")' not in test_text:
            ver_errs.append(f'tests/test_plugin.py missing version assertion "{ver}"')
    if ver_errs:
        issues.append("version mismatch: " + ", ".join(ver_errs))

    # 4. evals/tasks.json toolchain matches live blood --version, and README task count matches len(tasks).
    tasks_path = ROOT / "evals" / "tasks.json"
    if tasks_path.is_file():
        tasks_data = json.loads(tasks_path.read_text(encoding="utf-8"))
        tc = str(tasks_data.get("toolchain") or "")
        if live_version and tc and tc != live_version:
            issues.append(f"evals/tasks.json toolchain {tc!r} != live blood {live_version!r}")
        task_count = len(tasks_data.get("tasks") or [])
        m_tc = re.search(r"\b(\d+)-task\b", readme_text)
        if m_tc and int(m_tc.group(1)) != task_count:
            issues.append(f"README.md says {m_tc.group(1)}-task but evals/tasks.json has {task_count} tasks")
    else:
        issues.append("evals/tasks.json missing")

    found = max(0, checks_total - len(issues))
    return {
        "found": found,
        "total": checks_total,
        "pct": round((found / checks_total) * 100.0, 1),
        "missing": issues,
    }


def check_ghost_flags(
    corpus: str,
    flags_by_verb: dict[str, list[str]],
    global_flags_by_verb: dict[str, set[str]],
    value_global_flags: set[str],
    pkg_only_flags: dict[str, set[str]] | None = None,
    value_flags_by_verb: dict[str, set[str]] | None = None,
    valid_probe_flags: set[str] | None = None,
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

    probe_parsed = 0
    if valid_probe_flags is not None:
        probe_parsed, probe_ghosts = check_probe_ghost_flags(corpus, valid_probe_flags)
        for pg in probe_ghosts:
            record(pg)
    total_parsed = parsed_commands + probe_parsed

    if parsed_commands == 0:
        return {
            "found": 0,
            "total": 0,
            "pct": 0.0,
            "parsed_commands": total_parsed,
            "missing": ["no_ghost_flags: parsed 0 blood commands"],
        }
    return {
        "found": 0 if ghost_flags else 1,
        "total": 1,
        "pct": 0.0 if ghost_flags else 100.0,
        "parsed_commands": total_parsed,
        "missing": ghost_flags,
    }


def extract_skill_blood_snippets(files: list[tuple[str, str]] | None = None) -> list[tuple[str, int, str]]:
    """Extract every ```blood fenced code block across skills/**/*.md as (rel_path, line, code)."""
    snippets: list[tuple[str, int, str]] = []
    source_files = skill_corpus_files() if files is None else files
    for rel, text in source_files:
        for fm in FENCE_RE.finditer(text):
            info = fm.group(1).strip()
            lang = info.split(maxsplit=1)[0].lower() if info else ""
            if lang == "blood":
                lineno = text[: fm.start()].count("\n") + 1
                snippets.append((rel, lineno, fm.group(2)))
    return snippets


def check_skill_snippets(blood_bin: Path, files: list[tuple[str, str]] | None = None) -> dict:
    """Compile-check every ```blood fenced block in skills/**/*.md via `blood check --db <tmp>/db`."""
    snippets = extract_skill_blood_snippets(files)
    if not snippets:
        return {
            "found": 0,
            "total": 0,
            "pct": 0.0,
            "missing": ["skill_snippets: parsed 0 ```blood blocks"],
        }

    lock_src = ROOT / "evals" / "gold" / "T14_workspace_di_caps_verify" / "package.lock"
    missing: list[str] = []
    for rel, lineno, code in snippets:
        with tempfile.TemporaryDirectory() as snip_tmp:
            snip_dir = Path(snip_tmp)
            uses_verify = bool(re.search(r"\bverify\.", code))
            pkg_lines = ["Package {", '  name: "skill_snippet"', "  caps: []"]
            if uses_verify:
                pkg_lines.append('  test_deps: [Dep { name: "verify", source: .Blood }]')
            pkg_lines.append("}")
            (snip_dir / "package.blood").write_text("\n".join(pkg_lines) + "\n", encoding="utf-8")
            if uses_verify and lock_src.is_file():
                shutil.copy2(lock_src, snip_dir / "package.lock")

            parts: list[str] = []
            # verify.md draws u32 elements (`t.vec(64) { mut t => t.draw<u32>() }`), yielding [u32] / Vec<u32>.
            if (
                rel == "skills/blood-verify-perf/references/verify.md"
                and re.search(r"\bfast_sum\s*\(", code)
                and re.search(r"\bseq_sum\s*\(", code)
            ):
                parts.append(
                    "fn fast_sum(xs: [u32]) -> u64 { seq_sum(xs) }\n"
                    "fn seq_sum(xs: [u32]) -> u64 { 0u64 }"
                )
            parts.append(code.rstrip())
            (snip_dir / "main.blood").write_text("\n\n".join(parts) + "\n", encoding="utf-8")

            rc, out, err = run_cmd(
                [str(blood_bin), "check", "--db", str(snip_dir / "db")],
                cwd=snip_dir,
                timeout=60.0,
            )
            if rc != 0:
                detail_lines = [ln.strip() for ln in (err or out).splitlines() if ln.strip()]
                detail = detail_lines[0] if detail_lines else "check failed"
                missing.append(f"{rel}:{lineno}: rc={rc} {detail}")

    found = len(snippets) - len(missing)
    return {
        "found": found,
        "total": len(snippets),
        "pct": round((found / len(snippets)) * 100.0, 1),
        "missing": missing,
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

        skills_text = "\n".join(text for _rel, text in skill_corpus_files())
        all_roots = set(snap["std_decl_prefixes"]) | set(snap["pkg_decl_prefixes"]) | {"pkg"}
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
                valid_probe_flags=snap["valid_probe_flags"],
            ),
            "sig_accuracy": check_sig_accuracy(
                sig_accuracy_corpus_files(),
                snap["all_sig_symbols"],
                roots=all_roots,
            ),
            "linear_handles": check_linear_handles(snap["linear_types"]),
            "pkg_coverage": check_pkg_coverage(snap["pkg_decl_prefixes"], skills_text),
            "blood_dev_coverage": check_blood_dev_coverage(
                snap["blood_dev_cmds"],
                snap["blood_dev_flags_by_cmd"],
                snap["blood_dev_ci_flags"],
                skills_text,
                doc_hygiene_files(),
            ),
            "lsp_parity": check_lsp_parity(pkg_ws),
            "doc_hygiene": check_doc_hygiene(doc_hygiene_files(), snap["version"]),
            "skill_snippets": check_skill_snippets(blood_bin),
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

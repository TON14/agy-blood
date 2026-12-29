#!/usr/bin/env python3
"""Isolated ABBA workspace preparer and transcript_full.jsonl scorer for agy-blood evals."""

from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any

EVALS_DIR = pathlib.Path(__file__).resolve().parent
PLUGIN_ROOT = EVALS_DIR.parent
TASKS_FILE = EVALS_DIR / "tasks.json"

BLOOD_PROBE_MODES = (
    "--env",
    "--catalog",
    "--sig",
    "--search",
    "--examples",
    "--explain",
    "--callers",
    "--doctor",
    "--gate",
    "--health",
    "--lsp",
    "--review-pack",
    "--check-wasm",
)
_BLOOD_PROBE_MODE_SET = frozenset(BLOOD_PROBE_MODES)

PLUGIN_ITEMS_TO_COPY = (
    "plugin.json",
    "hooks.json",
    "agents",
    "assets",
    "hooks",
    "rules",
    "scripts",
    "skills",
)

ABBA_ORDER = ("A", "B", "B", "A")
COPY_IGNORE = shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".blood", ".blood-eval-db*", "*.o")
ARM_B_PLUGIN_DIRNAME = "agy-blood-eval-b"
ARM_B_PLUGIN_NAME = "agy-blood-eval-b"
DEFAULT_SKILL_MARKERS = ("/agy-blood/", "/agy-blood-ws/", "/agy-blood-eval-b/")
DEFAULT_SESSION_START_MARKERS = ("Blood workspace detected (agy-blood)",)


def _load_blood_probe() -> Any:
    probe_path = PLUGIN_ROOT / "scripts" / "blood_probe.py"
    if not probe_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("agy_blood_probe", probe_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


BLOOD_PROBE = _load_blood_probe()


def get_blood_bin() -> str:
    if BLOOD_PROBE is not None and hasattr(BLOOD_PROBE, "locate_blood"):
        found = BLOOD_PROBE.locate_blood()
        if found is not None:
            return str(found)
    which = shutil.which("blood")
    if which:
        return which
    raise FileNotFoundError("blood CLI not found on PATH or standard install locations")


def load_tasks() -> list[dict[str, Any]]:
    data = json.loads(TASKS_FILE.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("tasks"), list):
        raise ValueError(f"invalid tasks schema in {TASKS_FILE}")
    return list(data["tasks"])


def _strip_jsonc(raw: str) -> str:
    """Minimal string-safe JSONC cleaner stripping //, /* */ comments, and trailing commas outside strings."""
    no_comments: list[str] = []
    i = 0
    n = len(raw)
    in_str = False
    while i < n:
        ch = raw[i]
        if in_str:
            no_comments.append(ch)
            if ch == "\\" and i + 1 < n:
                no_comments.append(raw[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            no_comments.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            while i < n and raw[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            end = raw.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated block comment in JSONC")
            i = end + 2
            continue
        no_comments.append(ch)
        i += 1

    text = "".join(no_comments)
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < n and text[j] in ("}", "]"):
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_blood_plugin_name(name: Any) -> bool:
    return isinstance(name, str) and (name == "agy-blood" or name.startswith("agy-blood-"))


def _load_global_plugin_enabled_overrides(config_home: pathlib.Path) -> tuple[dict[str, bool], bool]:
    """Read plugins.<dirname>.enabled bool overrides from config_home/config.json.

    Returns (overrides, malformed). Missing config.json yields ({}, False).
    """
    cfg_path = config_home / "config.json"
    if not cfg_path.exists():
        return {}, False
    try:
        raw = cfg_path.read_text(encoding="utf-8-sig")
        data = json.loads(_strip_jsonc(raw))
    except (OSError, json.JSONDecodeError, ValueError):
        return {}, True
    if not isinstance(data, dict):
        return {}, True
    plugins = data.get("plugins")
    if plugins is None:
        return {}, False
    if not isinstance(plugins, dict):
        return {}, True
    overrides: dict[str, bool] = {}
    for dirname, entry in plugins.items():
        if isinstance(dirname, str) and isinstance(entry, dict):
            enabled = entry.get("enabled")
            if isinstance(enabled, bool):
                overrides[dirname] = enabled
    return overrides, False


def _find_global_enabled_plugin(config_home: pathlib.Path | None = None) -> pathlib.Path | None:
    """Detect if a global ~/.gemini/config/plugins/* agy-blood plugin may be active (fail-closed).

    Precedence follows Antigravity docs: config.json plugins.<dirname>.enabled wins when present
    as a bool; otherwise fall back to plugin.json's `disabled` field (default False).
    """
    if config_home is None:
        try:
            config_home = pathlib.Path.home() / ".gemini" / "config"
        except RuntimeError:
            return None
    global_dir = config_home / "plugins"
    if not global_dir.is_dir():
        return None
    overrides, config_malformed = _load_global_plugin_enabled_overrides(config_home)
    try:
        entries = sorted(global_dir.iterdir())
    except OSError:
        return None
    for entry in entries:
        if not entry.is_dir():
            continue
        is_name_match_dir = entry.name.startswith("agy-blood")
        override = overrides.get(entry.name)
        if is_name_match_dir:
            if override is False:
                continue
            if override is True:
                return entry
        pj = entry / "plugin.json"
        if not pj.is_file():
            continue
        try:
            raw = pj.read_text(encoding="utf-8")
            data = json.loads(_strip_jsonc(raw))
        except (OSError, json.JSONDecodeError, ValueError):
            # Fail closed on unreadable/malformed agy-blood* plugin manifests.
            if is_name_match_dir:
                return entry
            continue
        if not isinstance(data, dict):
            if is_name_match_dir:
                return entry
            continue
        is_blood_plugin = is_name_match_dir or _is_blood_plugin_name(data.get("name"))
        if not is_blood_plugin:
            continue
        if override is False:
            continue
        if override is True:
            return entry
        if config_malformed:
            return entry
        if data.get("disabled") is not True:
            return entry
    return None


def _find_contaminated_plugin_ancestor(out_root: pathlib.Path) -> pathlib.Path | None:
    for anc in (out_root, *out_root.parents):
        plugins_dir = anc / ".agents" / "plugins"
        if not plugins_dir.is_dir():
            continue
        try:
            entries = sorted(plugins_dir.iterdir())
        except OSError:
            continue
        for entry in entries:
            if not entry.is_dir():
                continue
            if entry.name.startswith("agy-blood"):
                return entry
            pj = entry / "plugin.json"
            if not pj.is_file():
                continue
            try:
                data = json.loads(_strip_jsonc(pj.read_text(encoding="utf-8-sig")))
            except (OSError, json.JSONDecodeError, ValueError):
                continue
            if isinstance(data, dict) and _is_blood_plugin_name(data.get("name")):
                return entry
    return None


def install_plugin_copy(workspace: pathlib.Path, plugin_src: pathlib.Path) -> pathlib.Path:
    dst = workspace / ".agents" / "plugins" / ARM_B_PLUGIN_DIRNAME
    dst.mkdir(parents=True, exist_ok=True)
    for item in PLUGIN_ITEMS_TO_COPY:
        src_path = plugin_src / item
        if not src_path.exists():
            continue
        dst_path = dst / item
        if src_path.is_dir():
            shutil.copytree(src_path, dst_path, ignore=COPY_IGNORE, dirs_exist_ok=True)
        else:
            shutil.copy2(src_path, dst_path)
    pj_path = dst / "plugin.json"
    pj = json.loads(_strip_jsonc(pj_path.read_text(encoding="utf-8")))
    pj["name"] = ARM_B_PLUGIN_NAME
    pj["disabled"] = False
    pj_path.write_text(json.dumps(pj, indent=2) + "\n", encoding="utf-8")
    return dst


def cmd_prepare(args: argparse.Namespace) -> int:
    tasks = load_tasks()
    if args.task:
        tasks = [t for t in tasks if t["id"] == args.task]
        if not tasks:
            raise ValueError(f"unknown task: {args.task}")

    if args.out:
        out_root = pathlib.Path(args.out).resolve()
    else:
        out_root = pathlib.Path(tempfile.mkdtemp(prefix="agy_blood_abba_")).resolve()

    contaminated = _find_contaminated_plugin_ancestor(out_root)
    if contaminated is not None:
        if not args.out and out_root.exists():
            shutil.rmtree(out_root, ignore_errors=True)
        raise ValueError(
            f"refusing --out {out_root}: ancestor contains plugin {contaminated} "
            "(Arm A would be contaminated)"
        )
    global_enabled = _find_global_enabled_plugin()
    if global_enabled is not None and not getattr(args, "allow_global_plugin", False):
        if not args.out and out_root.exists():
            shutil.rmtree(out_root, ignore_errors=True)
        raise ValueError(
            f"refusing prepare: global plugin {global_enabled} appears enabled "
            f"(check plugins.{global_enabled.name}.enabled in config.json or disabled in plugin.json) "
            "(Arm A would be contaminated; disable it in Customizations or pass --allow-global-plugin if explicitly overridden off)"
        )

    if not args.dry_run:
        out_root.mkdir(parents=True, exist_ok=True)

    plugin_src = pathlib.Path(args.plugin_dir).resolve() if args.plugin_dir else PLUGIN_ROOT
    manifest_runs: list[dict[str, Any]] = []

    for task in tasks:
        tid = task["id"]
        fixture_dir = EVALS_DIR / task["fixture"]
        for slot_idx, arm in enumerate(ABBA_ORDER, start=1):
            run_id = f"{tid}__s{slot_idx}_{arm}"
            ws_dir = out_root / run_id
            db_dir = out_root / ".dbs" / run_id
            exists = ws_dir.exists()
            if not args.dry_run:
                if exists:
                    shutil.rmtree(ws_dir)
                shutil.copytree(fixture_dir, ws_dir, ignore=COPY_IGNORE)
                if arm == "B":
                    install_plugin_copy(ws_dir, plugin_src)
                db_dir.parent.mkdir(parents=True, exist_ok=True)
            manifest_runs.append(
                {
                    "run_id": run_id,
                    "task_id": tid,
                    "axis": task["axis"],
                    "slot": slot_idx,
                    "arm": arm,
                    "workspace": str(ws_dir),
                    "db_dir": str(db_dir),
                    "exists": exists,
                    "prompt": task["prompt"],
                    "transcript_path": None,
                }
            )

    summary = {
        "schema_version": 1,
        "dry_run": bool(args.dry_run),
        "out_root": str(out_root),
        "order": list(ABBA_ORDER),
        "plugin_src": str(plugin_src),
        "runs": manifest_runs,
    }
    if not args.dry_run:
        (out_root / "manifest.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"Prepared {len(manifest_runs)} ABBA slots under {out_root} (dry_run={bool(args.dry_run)})")
        print("NOTE: Run Arm A outside any workspace that already contains .agents/plugins/agy-blood*.")
    return 0


def _unquote_arg_str(val: Any) -> str:
    if not isinstance(val, str):
        return ""
    s = val.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            unq = json.loads(s)
            if isinstance(unq, str):
                return unq
        except json.JSONDecodeError:
            return s[1:-1]
    return s


def _safe_token_int(val: Any, field: str, path: pathlib.Path, lineno: int) -> int:
    if val is None:
        return 0
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"invalid {field} in {path}:{lineno}: expected int, got {val!r}")
    return val


def _parse_exit_code(val: Any, path: pathlib.Path, lineno: int) -> int | None:
    if val is None:
        return None
    if isinstance(val, bool):
        raise ValueError(f"invalid bool exit_code in {path}:{lineno}")
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            return int(s)
        except ValueError as exc:
            raise ValueError(f"invalid exit_code {val!r} in {path}:{lineno}") from exc
    raise ValueError(f"invalid exit_code type {type(val).__name__} in {path}:{lineno}")


def _extract_error_text(obj: dict[str, Any]) -> str:
    err = obj.get("error")
    if isinstance(err, str):
        return err
    if isinstance(err, dict):
        msg = err.get("message")
        if isinstance(msg, str):
            return msg
    return ""


def _parse_binary_pass(val: Any, context: str) -> int:
    if isinstance(val, bool):
        return 1 if val else 0
    if isinstance(val, int) and val in (0, 1):
        return val
    raise ValueError(f"{context}: binary_pass must be bool or 0/1 int, got {val!r}")


_PROBE_RUNNERS = frozenset({"python", "python3", "python.exe", "python3.exe", "py", "py.exe", "uv"})


_SHELL_WRAPPERS = frozenset({"sh", "bash", "dash", "zsh", "sh.exe", "bash.exe", "dash.exe", "zsh.exe"})


def _strip_outer_quotes(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
        return tok[1:-1]
    return tok


def _unquote_shell_script(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] == '"':
        inner = tok[1:-1]
        return re.sub(r'\\(["\\$`])', r"\1", inner)
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] == "'":
        return tok[1:-1]
    return tok


def _split_shell_segments(cmdline: str) -> list[str]:
    """Split shell command line on &&, ||, ;, |, and newline outside quotes."""
    segs: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    i = 0
    n = len(cmdline)
    while i < n:
        ch = cmdline[i]
        if quote == "'":
            cur.append(ch)
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(cmdline[i + 1])
                i += 2
                continue
            if ch == '"':
                quote = None
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            cur.append(ch)
            cur.append(cmdline[i + 1])
            i += 2
            continue
        if ch in ("'", '"'):
            quote = ch
            cur.append(ch)
            i += 1
            continue
        if ch in (";", "\n"):
            seg = "".join(cur).strip()
            if seg:
                segs.append(seg)
            cur = []
            i += 1
            continue
        if ch in ("&", "|"):
            if i + 1 < n and cmdline[i + 1] == ch:
                seg = "".join(cur).strip()
                if seg:
                    segs.append(seg)
                cur = []
                i += 2
                continue
            if ch == "|":
                seg = "".join(cur).strip()
                if seg:
                    segs.append(seg)
                cur = []
                i += 1
                continue
        cur.append(ch)
        i += 1
    seg = "".join(cur).strip()
    if seg:
        segs.append(seg)
    return segs


def _is_probe_script_token(tok: str) -> bool:
    norm = _strip_outer_quotes(tok).replace("\\", "/")
    return norm == "blood_probe.py" or norm.endswith("/blood_probe.py")


def _analyze_probe_cmdline(cmdline: str, *, _depth: int = 0) -> tuple[int, dict[str, int]]:
    """Return (real_invocations, mode_counts) for blood_probe.py in a shell command line."""
    invocations = 0
    counts: dict[str, int] = {}
    if _depth > 4 or "blood_probe.py" not in cmdline:
        return invocations, counts
    for seg in _split_shell_segments(cmdline):
        if "blood_probe.py" not in seg:
            continue
        try:
            toks = shlex.split(seg, posix=False)
        except ValueError:
            toks = seg.split()
        idx = 0
        while idx < len(toks):
            t_clean = _strip_outer_quotes(toks[idx])
            t_base = t_clean.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if "=" in t_clean and t_clean.split("=", 1)[0].isidentifier():
                idx += 1
                continue
            if t_base == "env":
                idx += 1
                while idx < len(toks):
                    et = _strip_outer_quotes(toks[idx])
                    if et == "--":
                        idx += 1
                        break
                    if et in ("-u", "--unset", "-C", "--chdir"):
                        idx += 2
                        continue
                    if et.startswith("-") or ("=" in et and et.split("=", 1)[0].isidentifier()):
                        idx += 1
                        continue
                    break
                continue
            if t_base in ("uv", "uv.exe") and idx + 1 < len(toks) and _strip_outer_quotes(toks[idx + 1]) == "run":
                idx += 2
                while idx < len(toks) and _strip_outer_quotes(toks[idx]).startswith("-"):
                    idx += 1
                continue
            break
        if idx >= len(toks):
            continue
        head_tok = _strip_outer_quotes(toks[idx])
        head_base = head_tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if head_base in _SHELL_WRAPPERS:
            j = idx + 1
            while j < len(toks):
                st = _strip_outer_quotes(toks[j])
                if st == "--":
                    break
                if st == "-c" or st == "--command" or (
                    st.startswith("-") and not st.startswith("--") and "c" in st[1:]
                ):
                    if j + 1 < len(toks):
                        inner_inv, inner_cnts = _analyze_probe_cmdline(
                            _unquote_shell_script(toks[j + 1]),
                            _depth=_depth + 1,
                        )
                        invocations += inner_inv
                        for mode, cnt in inner_cnts.items():
                            counts[mode] = counts.get(mode, 0) + cnt
                    break
                if not st.startswith("-"):
                    break
                j += 1
            continue
        probe_idx = -1
        if _is_probe_script_token(head_tok):
            probe_idx = idx
        elif head_base in _PROBE_RUNNERS or re.fullmatch(r"python3(?:\.\d+)?(?:\.exe)?", head_base):
            j = idx + 1
            while j < len(toks) and _strip_outer_quotes(toks[j]).startswith("-"):
                j += 1
            if j < len(toks) and _is_probe_script_token(toks[j]):
                probe_idx = j
        if probe_idx < 0:
            continue
        invocations += 1
        for raw_tok in toks[probe_idx + 1 :]:
            tok = _strip_outer_quotes(raw_tok)
            if tok == "--":
                break
            flag = tok.split("=", 1)[0]
            if flag in _BLOOD_PROBE_MODE_SET:
                counts[flag] = counts.get(flag, 0) + 1
    return invocations, counts


def _count_probe_modes(cmdline: str) -> dict[str, int]:
    """Count blood_probe.py mode flags per shell segment invoking blood_probe.py."""
    return _analyze_probe_cmdline(cmdline)[1]


def _contains_any_marker(val: Any, markers: tuple[str, ...]) -> bool:
    if isinstance(val, str):
        return any(m in val for m in markers)
    if isinstance(val, dict):
        return any(_contains_any_marker(v, markers) for v in val.values())
    if isinstance(val, list):
        return any(_contains_any_marker(item, markers) for item in val)
    return False


_SESSION_START_SKIP_TYPES = frozenset(
    {"PLANNER_RESPONSE", "TOOL_RESPONSE", "TOOL_RESULT", "COMMAND_OUTPUT", "FUNCTION_RESPONSE"}
)
_SESSION_START_RECORD_TYPES = frozenset({"SYSTEM_MESSAGE", "USER_INPUT", "HOOK_OUTPUT", "SESSION_START"})
_SESSION_START_TEXT_KEYS = (
    "content",
    "message",
    "text",
    "system_message",
    "additionalContext",
    "hookSpecificOutput",
)


def _obj_has_session_start_marker(obj: dict[str, Any], markers: tuple[str, ...]) -> bool:
    rec_type = str(obj.get("type", "")).upper()
    if rec_type in _SESSION_START_SKIP_TYPES:
        return False
    if (
        rec_type in _SESSION_START_RECORD_TYPES
        or obj.get("role") == "system"
        or obj.get("hook_event") == "SessionStart"
    ):
        for key, val in obj.items():
            if key == "tool_calls":
                continue
            if _contains_any_marker(val, markers):
                return True
        return False
    if "tool_calls" in obj or "tool_name" in obj or "stdout" in obj or "stderr" in obj:
        return False
    for key in _SESSION_START_TEXT_KEYS:
        if key in obj and _contains_any_marker(obj[key], markers):
            return True
    return False


def score_transcript(
    path: pathlib.Path,
    *,
    skill_markers: tuple[str, ...] = DEFAULT_SKILL_MARKERS,
    session_start_markers: tuple[str, ...] = DEFAULT_SESSION_START_MARKERS,
) -> dict[str, Any]:
    if path.name == "transcript.jsonl":
        raise ValueError(f"refusing truncated {path.name}; pass transcript_full.jsonl instead")
    if not path.exists():
        raise FileNotFoundError(f"transcript not found: {path}")

    turn1_cold_tax: int | None = None
    uncached_in = 0
    cache_read = 0
    output_tokens = 0
    turns = 0
    tool_calls = 0
    nonzero_cmd_count = 0
    search_web_calls = 0
    blood_probe_calls = 0
    blood_probe_modes: dict[str, int] = {}
    skill_reads = 0
    hook_denials = 0
    hook_asks = 0
    session_start_hits = 0

    for lineno, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON in {path}:{lineno}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"expected JSON object in {path}:{lineno}")
        if "truncated_fields" in obj:
            raise ValueError(
                f"refusing compact transcript with truncated_fields at {path}:{lineno}; "
                "pass transcript_full.jsonl instead"
            )

        if session_start_markers and _obj_has_session_start_marker(obj, session_start_markers):
            session_start_hits += 1

        if obj.get("type") == "PLANNER_RESPONSE":
            in_tok = _safe_token_int(obj.get("input_tokens"), "input_tokens", path, lineno)
            cr_tok = _safe_token_int(obj.get("cache_read_tokens"), "cache_read_tokens", path, lineno)
            out_tok = _safe_token_int(obj.get("output_tokens"), "output_tokens", path, lineno)
            if in_tok or cr_tok or out_tok:
                turns += 1
                if turn1_cold_tax is None and (in_tok + cr_tok) > 0:
                    turn1_cold_tax = in_tok + cr_tok
                uncached_in += in_tok
                cache_read += cr_tok
                output_tokens += out_tok

        for tc in obj.get("tool_calls") or []:
            if not isinstance(tc, dict):
                continue
            tool_calls += 1
            name = str(tc.get("name", ""))
            args = tc.get("args") or {}
            if not isinstance(args, dict):
                args = {}
            if name == "search_web":
                search_web_calls += 1
            elif name == "run_command":
                cmdline = _unquote_arg_str(args.get("CommandLine", ""))
                invocations, modes = _analyze_probe_cmdline(cmdline)
                if invocations > 0:
                    blood_probe_calls += 1
                    for mode, cnt in modes.items():
                        blood_probe_modes[mode] = blood_probe_modes.get(mode, 0) + cnt
            elif name == "read_file":
                fpath = _unquote_arg_str(args.get("Path", "")).replace("\\", "/")
                if (
                    fpath.endswith("/SKILL.md")
                    and "/skills/" in fpath
                    and any(marker in fpath for marker in skill_markers)
                ):
                    skill_reads += 1

        ec_int = _parse_exit_code(obj.get("exit_code"), path, lineno)
        if ec_int is not None and ec_int != 0:
            nonzero_cmd_count += 1

        decision = obj.get("decision")
        if not isinstance(decision, str) and isinstance(obj.get("hook_result"), dict):
            decision = obj["hook_result"].get("decision")
        err_low = _extract_error_text(obj).lower()
        if decision == "deny" or (
            err_low and ("denied by pre-tool hook" in err_low or "hook denied" in err_low)
        ):
            hook_denials += 1
        elif decision == "ask" or (
            err_low and ("ask by pre-tool hook" in err_low or ("requires user approval" in err_low and "hook" in err_low))
        ):
            hook_asks += 1

    if turns == 0:
        raise ValueError(f"no PLANNER_RESPONSE turns with tokens parsed from {path}")

    total_tokens = uncached_in + cache_read + output_tokens
    return {
        "turn1_cold_tax": turn1_cold_tax or 0,
        "uncached_in": uncached_in,
        "cache_read": cache_read,
        "output": output_tokens,
        "total_tokens": total_tokens,
        "turns": turns,
        "tool_calls": tool_calls,
        "nonzero_cmd_count": nonzero_cmd_count,
        "search_web_calls": search_web_calls,
        "blood_probe_calls": blood_probe_calls,
        "blood_probe_modes": blood_probe_modes,
        "skill_reads": skill_reads,
        "hook_denials": hook_denials,
        "hook_asks": hook_asks,
        "session_start_markers": session_start_hits,
    }


def grade_workspace(task_id: str, workspace: pathlib.Path, *, timeout: float = 120.0) -> bool:
    # Ensure blood CLI is discoverable before spawning grade.py.
    get_blood_bin()
    try:
        proc = subprocess.run(
            [
                sys.executable,
                str(EVALS_DIR / "grade.py"),
                "--task",
                task_id,
                "--workspace",
                str(workspace),
                "--json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"grade.py timed out after {timeout}s for task {task_id}") from exc
    return proc.returncode == 0


def macro_summary(rows: list[dict[str, Any]], *, require_paired: bool = True) -> dict[str, Any]:
    # Balanced 1 task = 1 outcome per arm: average binary_pass within each (arm, task_id),
    # then average equally across tasks. Reject mismatched task ID sets across arms.
    by_arm_task: dict[str, dict[str, list[float]]] = {}
    for row in rows:
        arm = str(row["arm"])
        tid = str(row["task_id"])
        bp = _parse_binary_pass(row["binary_pass"], f"{arm}/{tid}")
        by_arm_task.setdefault(arm, {}).setdefault(tid, []).append(float(bp))

    arms = sorted(by_arm_task.keys())
    if require_paired and set(arms) != {"A", "B"}:
        raise ValueError(f"expected both arms A and B in macro summary, got {arms}")
    if len(arms) >= 2:
        ref_arm = arms[0]
        ref_tasks = set(by_arm_task[ref_arm].keys())
        for arm in arms[1:]:
            arm_tasks = set(by_arm_task[arm].keys())
            if arm_tasks != ref_tasks:
                raise ValueError(
                    f"mismatched task sets across arms: {ref_arm}={sorted(ref_tasks)} vs {arm}={sorted(arm_tasks)}"
                )

    out: dict[str, Any] = {}
    for arm in arms:
        task_map = by_arm_task[arm]
        per_task = {tid: sum(vals) / len(vals) for tid, vals in sorted(task_map.items())}
        macro_rate = sum(per_task.values()) / len(per_task) if per_task else None
        out[arm] = {
            "tasks": len(per_task),
            "per_task_pass_rate": per_task,
            "macro_pass_rate": macro_rate,
        }
    return out


def cmd_score(args: argparse.Namespace) -> int:
    grade_timeout = float(getattr(args, "grade_timeout", 120.0))
    if grade_timeout <= 0:
        raise ValueError(f"--grade-timeout must be > 0, got {grade_timeout}")
    rows: list[dict[str, Any]] = []
    if args.transcript:
        if not args.task or not args.arm:
            raise ValueError("--task and --arm are required with --transcript")
        metrics = score_transcript(pathlib.Path(args.transcript))
        if args.binary_pass is not None:
            bp: int | None = _parse_binary_pass(args.binary_pass, f"{args.arm}/{args.task}")
        elif args.workspace:
            bp = 1 if grade_workspace(args.task, pathlib.Path(args.workspace), timeout=grade_timeout) else 0
        else:
            bp = None
        rows.append(
            {
                "task_id": args.task,
                "arm": args.arm,
                **metrics,
                "binary_pass": bp,
            }
        )
    elif args.results:
        spec = json.loads(pathlib.Path(args.results).read_text(encoding="utf-8"))
        entries = spec.get("runs", spec) if isinstance(spec, dict) else spec
        if not isinstance(entries, list):
            raise ValueError("results JSON must contain a list of runs")
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("each run entry must be an object")
            tp = entry.get("transcript_path")
            if not tp:
                raise ValueError(f"run {entry.get('run_id')} is missing transcript_path")
            metrics = score_transcript(pathlib.Path(tp))
            run_label = str(entry.get("run_id") or entry.get("task_id") or "run")
            if "binary_pass" in entry and entry["binary_pass"] is not None:
                bp = _parse_binary_pass(entry["binary_pass"], run_label)
            elif entry.get("workspace"):
                bp = 1 if grade_workspace(str(entry["task_id"]), pathlib.Path(entry["workspace"]), timeout=grade_timeout) else 0
            else:
                raise ValueError(f"run {run_label} needs binary_pass or workspace to grade")
            rows.append(
                {
                    "run_id": entry.get("run_id"),
                    "task_id": str(entry["task_id"]),
                    "arm": str(entry["arm"]),
                    **metrics,
                    "binary_pass": bp,
                }
            )
    else:
        raise ValueError("provide either --transcript or --results")

    graded_rows = [r for r in rows if r["binary_pass"] is not None]
    contaminated_a = [
        str(r.get("run_id") or r["task_id"])
        for r in rows
        if r["arm"] == "A"
        and (
            r["skill_reads"] > 0
            or r["blood_probe_calls"] > 0
            or r["hook_denials"] > 0
            or r["hook_asks"] > 0
            or r.get("session_start_markers", 0) > 0
        )
    ]
    report = {
        "schema_version": 1,
        "rows": rows,
        "macro": macro_summary(graded_rows, require_paired=bool(args.results)) if graded_rows else {},
        "arm_a_contaminated": bool(contaminated_a),
        "contaminated_arm_a_runs": contaminated_a,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for r in rows:
            print(
                f"{r.get('task_id')} [{r.get('arm')}] pass={r['binary_pass']} "
                f"t1={r['turn1_cold_tax']} total={r['total_tokens']} turns={r['turns']} "
                f"tools={r['tool_calls']} err={r['nonzero_cmd_count']} "
                f"web={r['search_web_calls']} probe={r['blood_probe_calls']} "
                f"skills={r['skill_reads']} deny={r['hook_denials']} ask={r['hook_asks']} "
                f"sess={r.get('session_start_markers', 0)}"
            )
        for arm, info in report["macro"].items():
            print(f"MACRO [{arm}]: tasks={info['tasks']} pass_rate={info['macro_pass_rate']:.4f}")
        if contaminated_a:
            print(
                f"ERROR: Arm A contamination detected in {contaminated_a} "
                "(global agy-blood was likely enabled in Antigravity config; disable it before running Arm A).",
                file=sys.stderr,
            )
    if contaminated_a and not getattr(args, "allow_contaminated_a", False):
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ABBA eval workspace helper and transcript_full.jsonl scorer.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_prep = sub.add_parser("prepare", help="Create isolated Arm A / Arm B ABBA workspaces.")
    p_prep.add_argument("--task", help="Single task ID to prepare (default: all).")
    p_prep.add_argument("--out", help="Output directory root (default: fresh temp dir).")
    p_prep.add_argument("--plugin-dir", help="Plugin root to install into Arm B (default: agy-blood root).")
    p_prep.add_argument("--dry-run", action="store_true", help="Print plan without creating workspaces.")
    p_prep.add_argument("--allow-global-plugin", action="store_true", help="Allow prepare even if global plugin.json omits disabled: true.")
    p_prep.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_prep.set_defaults(func=cmd_prepare)

    p_score = sub.add_parser("score", help="Score transcript_full.jsonl logs (refuses truncated transcript.jsonl).")
    p_score.add_argument("--transcript", help="Single transcript_full.jsonl file to score.")
    p_score.add_argument("--task", help="Task ID for single-transcript scoring.")
    p_score.add_argument("--arm", choices=("A", "B"), help="Arm label for single-transcript scoring.")
    p_score.add_argument("--workspace", help="Workspace to grade with grade.py if binary_pass is omitted.")
    p_score.add_argument("--binary-pass", type=int, choices=(0, 1), help="Explicit graded result (0 or 1).")
    p_score.add_argument("--grade-timeout", type=float, default=120.0, help="Per-workspace grade.py timeout in seconds (default: 120).")
    p_score.add_argument("--results", help="JSON manifest/list of completed runs with transcript_path.")
    p_score.add_argument("--allow-contaminated-a", action="store_true", help="Exit 0 even if Arm A transcripts show agy-blood skill/probe/hook/SessionStart usage.")
    p_score.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_score.set_defaults(func=cmd_score)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

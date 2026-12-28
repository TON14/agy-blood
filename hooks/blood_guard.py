#!/usr/bin/env python3
"""Lightweight merged PreToolUse guard for Blood workspaces.

Follows the Antigravity PreToolUse protojson contract strictly:
  - allow: {}
  - deny:  {"decision": "deny", "reason": "..."}
  - ask:   {"decision": "ask", "reason": "..."}

Fails open ({}) on malformed input or unexpected errors. Avoids importing
blood_probe or touching the filesystem on unrelated commands/queries.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import sys

UNAUDITED_CRYPTO_PKGS = frozenset(
    {
        "bls",
        "jwt",
        "kzg",
        "merkle",
        "secp256k1",
        "tls",
        "tls.io",
        "http.tls",
        "http/tls",
        "tls/io",
    }
)
BLOOD_GLOBAL_VALUE_FLAGS = frozenset(
    {
        "--db",
        "--slot",
        "--store-branch",
        "--color",
        "--format",
        "--self-profile-trace",
    }
)
PKG_ADD_VALUE_FLAGS = frozenset(
    {
        "--name",
        "--path",
        "--tag",
        "--branch",
        "--rev",
        "--hash",
        "--caps",
        "--allow-callback",
    }
) | BLOOD_GLOBAL_VALUE_FLAGS
REWRITE_VALUE_FLAGS = frozenset({"--in", "--from", "--to"}) | BLOOD_GLOBAL_VALUE_FLAGS
WRAPPER_CMDS = frozenset({"env", "command", "exec", "sudo", "time", "nice", "nohup"})
WRAPPER_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-a", "--argv0"}),
    "sudo": frozenset({"-u", "--user", "-g", "--group", "-p", "--prompt", "-h", "--host"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "exec": frozenset({"-a"}),
}
TIMEOUT_VALUE_FLAGS = frozenset({"-k", "--kill-after", "-s", "--signal"})
SHELL_CMDS = frozenset({"sh", "bash", "dash", "zsh"})
SHELL_KEYWORDS = frozenset({"if", "then", "do", "else", "elif", "{", "!", "while", "until"})
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
SEARCH_CUE_RE = re.compile(
    r"(?:"
    r"\.blood\b"
    r"|\bblood-"
    r"|\bblood\s+guide\b"
    r"|\bstd\.[A-Za-z_]"
    r"|\bpkg/[A-Za-z0-9_-]+"
    r"|\b(?:live_view|moved_read_param|region_escape_return|view_escapes|callee_facts)\b"
    r"|\b(?:needs|fails)\s*\{"
    r")",
    re.IGNORECASE,
)


def _parse_heredoc_delim(cmd: str, start: int) -> tuple[str | None, bool, int]:
    """Parse `<<[-]?['"]?WORD['"]?` starting right after `<<`.

    Returns (delimiter_or_none, strip_tabs, new_index).
    """
    n = len(cmd)
    j = start
    strip_tabs = False
    if j < n and cmd[j] == "-":
        strip_tabs = True
        j += 1
    while j < n and cmd[j] in (" ", "\t"):
        j += 1
    if j >= n:
        return None, strip_tabs, start
    delim_chars: list[str] = []
    q: str | None = None
    while j < n:
        c = cmd[j]
        if q is not None:
            if c == q:
                q = None
            else:
                delim_chars.append(c)
            j += 1
            continue
        if c in ("'", '"'):
            q = c
            j += 1
            continue
        if c == "\\" and j + 1 < n:
            delim_chars.append(cmd[j + 1])
            j += 2
            continue
        if c in (" ", "\t", "\n", "\r", ";", "&", "|", "<", ">", "(", ")", "`"):
            break
        delim_chars.append(c)
        j += 1
    if not delim_chars or q is not None:
        return None, strip_tabs, start
    return "".join(delim_chars), strip_tabs, j


def _skip_heredocs(cmd: str, start: int, pending: list[tuple[str, bool]]) -> int:
    """Advance past pending heredoc bodies starting at the line after newline."""
    n = len(cmd)
    pos = start
    for delim, strip_tabs in pending:
        while pos < n:
            nl = cmd.find("\n", pos)
            if nl == -1:
                line = cmd[pos:]
                next_pos = n
            else:
                line = cmd[pos:nl]
                next_pos = nl + 1
            cmp_line = line.rstrip("\r")
            if strip_tabs:
                cmp_line = cmp_line.lstrip("\t")
            pos = next_pos
            if cmp_line == delim:
                break
    return pos


def _split_shell_segments(cmd: str) -> list[str]:
    """Split a shell command line into simple command segments.

    Tracks nested quotes, `$(...)`, backticks, and subshells so double-quoted
    command substitutions do not desync outer quotes, and skips simple heredoc
    bodies so literal text inside `<<EOF ... EOF` does not false-positive.
    """
    segments: list[str] = []
    # Each frame is [kind, buf, quote] where kind is "top"|"subst"|"paren"|"backtick".
    frames: list[list] = [["top", [], None]]
    pending_heredocs: list[tuple[str, bool]] = []
    escaped = False
    i = 0
    n = len(cmd)

    def flush(frame: list) -> None:
        buf: list[str] = frame[1]
        seg = "".join(buf).strip()
        if seg:
            segments.append(seg)
        buf.clear()

    while i < n:
        frame = frames[-1]
        kind: str = frame[0]
        buf: list[str] = frame[1]
        quote: str | None = frame[2]
        ch = cmd[i]

        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue

        if quote == "'":
            buf.append(ch)
            if ch == "'":
                frame[2] = None
            i += 1
            continue

        if quote == '"':
            if ch == "\\":
                buf.append(ch)
                escaped = True
                i += 1
                continue
            if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                buf.append("$(...)")
                frames.append(["subst", [], None])
                i += 2
                continue
            if ch == "`":
                buf.append("`...`")
                frames.append(["backtick", [], None])
                i += 1
                continue
            buf.append(ch)
            if ch == '"':
                frame[2] = None
            i += 1
            continue

        # Unquoted context inside current frame.
        if ch == "\\":
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'":
            frame[2] = "'"
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            frame[2] = '"'
            buf.append(ch)
            i += 1
            continue
        if ch == "<" and i + 1 < n and cmd[i + 1] == "<":
            if i + 2 < n and cmd[i + 2] == "<":
                buf.append("<<<")
                i += 3
                continue
            delim, strip_tabs, new_i = _parse_heredoc_delim(cmd, i + 2)
            if delim is not None:
                pending_heredocs.append((delim, strip_tabs))
                buf.append(cmd[i:new_i])
                i = new_i
                continue
            buf.append("<<")
            i += 2
            continue
        if ch == "\n":
            flush(frame)
            i += 1
            if pending_heredocs:
                i = _skip_heredocs(cmd, i, pending_heredocs)
                pending_heredocs.clear()
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            buf.append("$(...)")
            frames.append(["subst", [], None])
            i += 2
            continue
        if ch == "`":
            if kind == "backtick":
                flush(frame)
                frames.pop()
            else:
                buf.append("`...`")
                frames.append(["backtick", [], None])
            i += 1
            continue
        if ch == "(":
            flush(frame)
            frames.append(["paren", [], None])
            i += 1
            continue
        if ch == ")":
            flush(frame)
            if kind in ("subst", "paren"):
                frames.pop()
            i += 1
            continue
        if ch in (";", "\r"):
            flush(frame)
            i += 1
            continue
        if ch in ("|", "&"):
            if i + 1 < n and cmd[i + 1] == ch:
                flush(frame)
                i += 2
                continue
            if ch == "|":
                flush(frame)
                i += 1
                continue
            # Preserve redirections like 2>&1 or &>/dev/null within the segment.
            prev_ch = cmd[i - 1] if i > 0 else ""
            next_ch = cmd[i + 1] if i + 1 < n else ""
            if prev_ch == ">" or next_ch == ">":
                buf.append(ch)
                i += 1
                continue
            flush(frame)
            i += 1
            continue
        buf.append(ch)
        i += 1

    while frames:
        flush(frames.pop())
    return segments


def _tokenize_segment(seg: str) -> list[str]:
    import shlex

    try:
        return shlex.split(seg, posix=True)
    except ValueError:
        return seg.split()


def _skip_value_flag_args(tokens: list[str], i: int, value_flags: frozenset[str]) -> int:
    """Advance past wrapper option flags (including value args) and env assignments."""
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok == "--":
            return i + 1
        if ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        if tok in value_flags:
            i += 2
            continue
        if tok.startswith("--") and "=" in tok:
            i += 1
            continue
        if len(tok) > 2 and tok[:2] in value_flags and not tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break
    return i


def _extract_shell_c_arg(tokens: list[str]) -> str | None:
    """Return the command string passed to `sh|bash|dash|zsh -c <cmd>`, or None."""
    i = 0
    n = len(tokens)
    has_c = False
    while i < n:
        tok = tokens[i]
        if tok == "--":
            i += 1
            break
        if tok in ("-o", "+o", "-O", "+O"):
            i += 2
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if len(tok) >= 2 and tok[0] in ("-", "+"):
            if tok[0] == "-" and "c" in tok[1:]:
                has_c = True
            i += 1
            continue
        break
    if has_c and i < n:
        return tokens[i]
    return None


def _extract_command_target(tokens: list[str]) -> tuple[str, list[str] | str] | None:
    """Return ("blood", args) or ("shell_c", cmd_str), or None if unrelated."""
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok in SHELL_KEYWORDS or ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        base = tok.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
        if base == "command":
            i += 1
            while i < n:
                ft = tokens[i]
                if ft == "--":
                    i += 1
                    break
                if ft.startswith("-") and len(ft) >= 2 and not ft.startswith("--"):
                    if "v" in ft[1:] or "V" in ft[1:]:
                        return None
                    i += 1
                    continue
                if ft.startswith("-"):
                    i += 1
                    continue
                break
            continue
        if base == "timeout":
            i = _skip_value_flag_args(tokens, i + 1, TIMEOUT_VALUE_FLAGS)
            if i < n:
                i += 1  # skip DURATION argument
            continue
        if base in WRAPPER_CMDS:
            i = _skip_value_flag_args(tokens, i + 1, WRAPPER_VALUE_FLAGS.get(base, frozenset()))
            continue
        if base in SHELL_CMDS:
            inner = _extract_shell_c_arg(tokens[i + 1 :])
            if inner is not None:
                return ("shell_c", inner)
            return None
        if base in ("blood", "blood.exe"):
            return ("blood", tokens[i + 1 :])
        return None
    return None


def _normalize_pkg_spec(spec: str) -> str:
    base = spec.split("@", 1)[0].strip().lower().replace("\\", "/")
    base = posixpath.normpath(base)
    while base.startswith("./"):
        base = base[2:]
    if base.startswith("pkg/"):
        base = base[4:]
    return base


def _is_unaudited_path(val: str) -> bool:
    norm = _normalize_pkg_spec(val)
    if norm in UNAUDITED_CRYPTO_PKGS:
        return True
    return any(norm.endswith("/" + pkg) for pkg in UNAUDITED_CRYPTO_PKGS)


def _find_unaudited_pkg(rest: list[str]) -> str | None:
    i = 0
    n = len(rest)
    saw_add = False
    after_double_dash = False
    pending_path_hit: str | None = None
    while i < n:
        tok = rest[i]
        if not after_double_dash:
            if tok == "--":
                after_double_dash = True
                i += 1
                continue
            if tok == "--path":
                if i + 1 < n and _is_unaudited_path(rest[i + 1]):
                    if saw_add:
                        return rest[i + 1]
                    pending_path_hit = rest[i + 1]
                i += 2
                continue
            if tok.startswith("--path="):
                val = tok.split("=", 1)[1]
                if _is_unaudited_path(val):
                    if saw_add:
                        return val
                    pending_path_hit = val
                i += 1
                continue
            if tok in PKG_ADD_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
        if not saw_add:
            if tok != "add":
                return None
            saw_add = True
            if pending_path_hit is not None:
                return pending_path_hit
            i += 1
            continue
        if _is_unaudited_path(tok):
            return tok
        i += 1
    return None


def check_run_command(cmd: str, _depth: int = 0) -> dict:
    if _depth > 5:
        return {}
    ask_result: dict | None = None
    for seg in _split_shell_segments(cmd):
        if "blood" not in seg.lower():
            continue
        tokens = _tokenize_segment(seg)
        target = _extract_command_target(tokens)
        if target is None:
            continue
        if target[0] == "shell_c":
            inner_res = check_run_command(str(target[1]), _depth=_depth + 1)
            if inner_res.get("decision") == "deny":
                return inner_res
            if inner_res and ask_result is None:
                ask_result = inner_res
            continue
        blood_args = target[1]
        assert isinstance(blood_args, list)

        # Skip global flags before the subcommand verb.
        i = 0
        while i < len(blood_args):
            tok = blood_args[i]
            if tok in BLOOD_GLOBAL_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            break
        if i >= len(blood_args):
            continue
        sub = blood_args[i]
        rest = blood_args[i + 1 :]

        if sub == "rewrite":
            flags: list[str] = []
            has_flip_visibility = False
            j = 0
            while j < len(rest):
                tok = rest[j]
                if tok == "--":
                    break
                flags.append(tok)
                if tok == "--pass=flip-visibility":
                    has_flip_visibility = True
                elif tok == "--pass":
                    if j + 1 < len(rest) and rest[j + 1] == "flip-visibility":
                        has_flip_visibility = True
                    j += 2
                    continue
                elif tok in REWRITE_VALUE_FLAGS:
                    j += 2
                    continue
                elif tok.startswith("-"):
                    j += 1
                    continue
                elif tok == "flip-visibility":
                    has_flip_visibility = True
                j += 1
            if has_flip_visibility:
                return {
                    "decision": "deny",
                    "reason": (
                        "Blocked: `blood rewrite --pass flip-visibility` is a reserved, disabled cutover pass. "
                        "Use `blood rewrite --list` to inspect enabled passes (for visibility prep, use `explicit-visibility`)."
                    ),
                }
            if "--apply" in flags and "--allow-dirty" in flags and ask_result is None:
                ask_result = {
                    "decision": "ask",
                    "reason": (
                        "`blood rewrite --apply --allow-dirty` rewrites files in place on a dirty working tree. "
                        "Confirm, or commit/stash changes first (omit `--apply` to preview diffs)."
                    ),
                }
        elif sub == "pkg" and ask_result is None:
            hit = _find_unaudited_pkg(rest)
            if hit is not None:
                ask_result = {
                    "decision": "ask",
                    "reason": (
                        f"Unaudited pre-alpha Blood crypto/TLS package (`{hit}`): Blood's crypto and TLS "
                        "(`std.crypto`, BLAKE3 in `std.hash`, `bls`, `jwt`, `kzg`, `merkle`, `secp256k1`, "
                        "`tls`, `tls.io`, `http.tls`) are unaudited and not for production. Confirm adding it."
                    ),
                }

    return ask_result or {}


def _has_blood_root(payload: dict) -> tuple[bool, str]:
    """Lazily detect Blood workspace roots without importing blood_probe on normal calls."""
    import importlib.util
    import shlex
    import subprocess
    from pathlib import Path

    probe_path = Path(__file__).resolve().parent.parent / "scripts" / "blood_probe.py"
    try:
        spec = importlib.util.spec_from_file_location("_agy_blood_probe_guard", probe_path)
        if spec is None or spec.loader is None:
            return False, ""
        probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe)
    except Exception:
        return False, ""

    candidates: list[Path] = []
    for p in payload.get("workspacePaths") or []:
        if isinstance(p, str):
            candidates.append(Path(p))
    if not candidates and isinstance(payload.get("cwd"), str):
        candidates.append(Path(payload["cwd"]))

    found = False
    for base in candidates:
        if not probe.safe_is_dir(base):
            continue
        if probe.safe_is_file(base / "workspace.blood") or probe.safe_is_file(base / "package.blood"):
            found = True
            break
        try:
            children = sorted(base.iterdir())
        except OSError:
            continue
        if any(probe.safe_is_file(p) and p.suffix == ".blood" for p in children):
            found = True
            break
        for child in children:
            if not probe.safe_is_dir(child) or child.name in probe.SKIP_DIRS or child.name.startswith("."):
                continue
            if probe.safe_is_file(child / "workspace.blood") or probe.safe_is_file(child / "package.blood"):
                found = True
                break
        if found:
            break

    if not found:
        return False, ""
    if probe.safe_is_file(probe_path):
        quoted = subprocess.list2cmdline([str(probe_path)]) if os.name == "nt" else shlex.quote(str(probe_path))
        return True, quoted
    return True, ""


def check_search_web(query: str, payload: dict) -> dict:
    has_root, quoted_probe = _has_blood_root(payload)
    if not has_root:
        return {}
    probe_hint = (
        f", or `python3 {quoted_probe} --search TERM --deep-guides`"
        if quoted_probe
        else ""
    )
    return {
        "decision": "ask",
        "reason": (
            "Active Blood workspace detected — check live local toolchain docs first instead of web search: "
            f"`blood guide <topic>`, `blood map --sig`, `blood show --docs`{probe_hint}. "
            "Continue with web search?"
        ),
    }


def evaluate(payload: dict) -> dict:
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return {}
    name = tool_call.get("name")
    args = tool_call.get("args")
    if not isinstance(args, dict):
        return {}

    if name == "run_command":
        cmd = args.get("CommandLine")
        if not isinstance(cmd, str) or "blood" not in cmd.lower():
            return {}
        return check_run_command(cmd)

    if name == "search_web":
        query = args.get("query")
        if not isinstance(query, str) or not SEARCH_CUE_RE.search(query):
            return {}
        return check_search_web(query, payload)

    return {}


def main() -> int:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            print("{}")
            return 0
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            print("{}")
            return 0
        out = evaluate(payload)
        print(json.dumps(out) if out else "{}")
    except Exception:
        print("{}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

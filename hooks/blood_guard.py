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
import urllib.parse

SINGLE_UNAUDITED_PKGS = frozenset({"bls", "jwt", "kzg", "merkle", "secp256k1", "tls"})
PAIR_UNAUDITED_PKGS = frozenset({("tls", "io"), ("http", "tls")})
UNAUDITED_CRYPTO_PKGS = SINGLE_UNAUDITED_PKGS | frozenset({"tls.io", "http.tls", "http/tls", "tls/io"})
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
WRAPPER_CMDS = frozenset({"env", "command", "exec", "sudo", "time", "nice", "nohup", "setsid", "stdbuf", "xargs", "chrt", "taskset"})
WRAPPER_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-a", "--argv0"}),
    "sudo": frozenset(
        {
            "-u", "--user", "-g", "--group", "-p", "--prompt", "-h", "--host",
            "-C", "--close-from", "-D", "--chdir", "-r", "--role", "-t", "--type",
            "-T", "--command-timeout", "-U", "--other-user", "-R", "--chroot",
        }
    ),
    "time": frozenset({"-o", "--output", "-f", "--format"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "exec": frozenset({"-a"}),
    "stdbuf": frozenset({"-i", "--input", "-o", "--output", "-e", "--error"}),
    "xargs": frozenset(
        {
            "-a", "--arg-file", "-d", "--delimiter", "-E", "--eof",
            "-I", "--replace", "-L", "--max-lines", "-n", "--max-args",
            "-P", "--max-procs", "-s", "--max-chars",
        }
    ),
    "chrt": frozenset({"-p", "--pid", "-T", "--sched-runtime", "-P", "--sched-period", "-D", "--sched-deadline"}),
    "taskset": frozenset({"-p", "--pid", "-c", "--cpu-list"}),
}
TIMEOUT_VALUE_FLAGS = frozenset({"-k", "--kill-after", "-s", "--signal"})
POWERSHELL_VALUE_FLAGS = frozenset(
    {
        "-executionpolicy", "-ep", "-windowstyle", "-inputformat",
        "-outputformat", "-workingdirectory", "-configurationname", "-version",
    }
)
SHELL_CMDS = frozenset({"sh", "bash", "dash", "zsh"})
POWERSHELL_CMDS = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
CMD_CMDS = frozenset({"cmd", "cmd.exe"})
SHELL_KEYWORDS = frozenset({"if", "then", "do", "else", "elif", "{", "!", "while", "until"})
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:[\\/]")
REL_WIN_PREFIX_RE = re.compile(r"^\.\.?\\$")
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^/]*(/.*)?$")
SCP_GIT_RE = re.compile(r"^[^/@\s]+@[^:/\s]+:(.+)$")
WIN_PKG_PREFIXES = frozenset({"pkg", "http", "tls", "bls", "jwt", "kzg", "merkle", "secp256k1"})
BLOOD_WORD_RE = re.compile(r"\bblood\b")
BLOOD_CMD_RE = re.compile(
    r"\bblood\s+(?:v?\d+\.\d+(?:\.\d+)?|guide|cli|pkg|rewrite|check|lint|test|bench|profile|map|show)\b"
)
BLOOD_IDENT_RE = re.compile(
    r"\.blood\b"
    r"|\bblood[-_](?:lang|lint|pkg|std|cli|toolchain|rewrite)\b"
    r"|\bblood\.pkg\b"
    r"|\b(?:live_view|moved_read_param|region_escape_return|view_escapes|callee_facts)\b"
    r"|\b(?:needs|fails)\s*\{\s*(?:std\.|pkg\.)"
)
BLOOD_PARTNER_RE = re.compile(
    r"\bstd\.(?!deviation\b|err\b|error\b)[a-z_]"
    r"|\bpkg/[a-z0-9_-]+"
    r"|\b(?:needs|fails)\s*\{"
)


def _has_search_cue(query: str) -> bool:
    ql = query.lower()
    if (".blood" in ql or "blood-" in ql or "blood_" in ql or "blood.pkg" in ql or "_" in ql or "{" in ql) and BLOOD_IDENT_RE.search(ql):
        return True
    if "blood" not in ql:
        return False
    if BLOOD_CMD_RE.search(ql):
        return True
    if ("std." in ql or "pkg/" in ql or "{" in ql) and BLOOD_WORD_RE.search(ql) and BLOOD_PARTNER_RE.search(ql):
        return True
    return False


def _has_obfuscation_chars(text: str) -> bool:
    for ch in ("\\", "'", '"', "$", "`"):
        if ch in text:
            return True
    return False


def _parse_heredoc_delim(cmd: str, start: int) -> tuple[str | None, bool, bool, int]:
    """Parse `<<[-]?['"]?WORD['"]?` starting right after `<<`.

    Returns (delimiter_or_none, strip_tabs, is_quoted, new_index).
    """
    n = len(cmd)
    j = start
    strip_tabs = False
    quoted = False
    if j < n and cmd[j] == "-":
        strip_tabs = True
        j += 1
    while j < n and cmd[j] in (" ", "\t"):
        j += 1
    if j >= n:
        return None, strip_tabs, False, start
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
            quoted = True
            q = c
            j += 1
            continue
        if c == "\\" and j + 1 < n:
            quoted = True
            delim_chars.append(cmd[j + 1])
            j += 2
            continue
        if c in (" ", "\t", "\n", "\r", ";", "&", "|", "<", ">", "(", ")", "`"):
            break
        delim_chars.append(c)
        j += 1
    if not delim_chars or q is not None:
        return None, strip_tabs, False, start
    return "".join(delim_chars), strip_tabs, quoted, j


def _extract_heredoc_substitutions(body: str) -> list[str]:
    """Extract `$(...)` and backtick command substitutions from an unquoted heredoc body."""
    subs: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "$" and i + 1 < n and body[i + 1] == "(":
            if i + 2 < n and body[i + 2] == "(":
                # Arithmetic expansion $((...)) — advance scanning inside for nested $( / `.
                i += 3
                continue
            start = i + 2
            depth = 1
            quote: str | None = None
            j = start
            while j < n and depth > 0:
                c = body[j]
                if c == "\\" and quote != "'" and j + 1 < n:
                    j += 2
                    continue
                if quote == "'":
                    if c == "'":
                        quote = None
                elif quote == '"':
                    if c == '"':
                        quote = None
                else:
                    if c in ("'", '"'):
                        quote = c
                    elif c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                j += 1
            end = j - 1 if depth == 0 else n
            inner = body[start:end].strip()
            if inner:
                subs.append(inner)
            i = j
            continue
        if ch == "`":
            start = i + 1
            j = start
            chars: list[str] = []
            while j < n:
                c = body[j]
                if c == "\\" and j + 1 < n and body[j + 1] in ("`", "\\", "$"):
                    chars.append(body[j + 1])
                    j += 2
                    continue
                if c == "`":
                    j += 1
                    break
                chars.append(c)
                j += 1
            inner = "".join(chars).strip()
            if inner:
                subs.append(inner)
            i = j
            continue
        i += 1
    return subs


def _consume_heredocs(cmd: str, start: int, pending: list[tuple[str, bool, bool]]) -> tuple[int, list[str]]:
    """Advance past pending heredoc bodies; scan unquoted bodies for command substitutions."""
    n = len(cmd)
    pos = start
    found_subs: list[str] = []
    for delim, strip_tabs, is_quoted in pending:
        body_lines: list[str] = []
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
            if not is_quoted:
                body_lines.append(line)
        if not is_quoted and body_lines:
            found_subs.extend(_extract_heredoc_substitutions("\n".join(body_lines)))
    return pos, found_subs


def _is_comment_start(cmd: str, idx: int) -> bool:
    if idx == 0:
        return True
    return cmd[idx - 1] in (" ", "\t", "\n", "\r", ";", "|", "&", "(")


def _first_cmd_word(seg: str) -> str | None:
    for tok in seg.split():
        if tok in SHELL_KEYWORDS or ENV_ASSIGN_RE.match(tok):
            continue
        return tok
    return None


def _split_shell_segments_scoped(cmd: str) -> list[tuple[str, str]]:
    """Split a shell command line into scoped events: `("seg", text)`, `("push", "")`, `("pop", "")`.

    Entering/leaving `(...)`, `$(...)`, or backticks emits balanced push/pop events so
    `cd`/`pushd`/`popd` takes effect inside its subshell and restores outer cwd on exit.
    """
    events: list[tuple[str, str]] = []
    # Each frame is [kind, buf, quote, arith_depth, case_depth].
    # kind is "top"|"subst"|"paren"|"backtick"|"arith".
    frames: list[list] = [["top", [], None, 0, 0]]
    pending_heredocs: list[tuple[str, bool, bool]] = []
    escaped = False
    i = 0
    n = len(cmd)

    def flush(frame: list) -> None:
        buf: list[str] = frame[1]
        seg = "".join(buf).strip()
        if seg:
            word = _first_cmd_word(seg)
            if word == "case":
                frame[4] += 1
            elif word == "esac" and frame[4] > 0:
                frame[4] -= 1
            events.append(("seg", seg))
        buf.clear()

    def push_frame(kind_name: str) -> None:
        frames.append([kind_name, [], None, 0, 0])
        if kind_name in ("paren", "subst", "backtick"):
            events.append(("push", ""))

    def pop_frame() -> None:
        popped = frames.pop()
        if popped[0] in ("paren", "subst", "backtick"):
            events.append(("pop", ""))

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

        if quote == "$'":
            if ch == "\\" and i + 1 < n:
                buf.append(ch)
                buf.append(cmd[i + 1])
                i += 2
                continue
            buf.append(ch)
            if ch == "'":
                frame[2] = None
            i += 1
            continue

        if quote == '"':
            if ch == "\\":
                if i + 1 < n and cmd[i + 1] == "\n":
                    i += 2
                    continue
                if i + 2 < n and cmd[i + 1] == "\r" and cmd[i + 2] == "\n":
                    i += 3
                    continue
                buf.append(ch)
                escaped = True
                i += 1
                continue
            if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                if i + 2 < n and cmd[i + 2] == "(":
                    buf.append("$((...))")
                    push_frame("arith")
                    i += 3
                    continue
                buf.append("$(...)")
                push_frame("subst")
                i += 2
                continue
            if ch == "`":
                buf.append("`...`")
                push_frame("backtick")
                i += 1
                continue
            buf.append(ch)
            if ch == '"':
                frame[2] = None
            i += 1
            continue

        # Unquoted context inside current frame.
        if ch == "\\":
            if i + 1 < n and cmd[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and cmd[i + 1] == "\r" and cmd[i + 2] == "\n":
                i += 3
                continue
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "#" and kind != "arith" and _is_comment_start(cmd, i):
            nl = cmd.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "'":
            frame[2] = "$'"
            buf.append("$'")
            i += 2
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
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            if i + 2 < n and cmd[i + 2] == "(":
                buf.append("$((...))")
                push_frame("arith")
                i += 3
                continue
            buf.append("$(...)")
            push_frame("subst")
            i += 2
            continue
        if ch == "`":
            if kind == "backtick":
                flush(frame)
                pop_frame()
            else:
                buf.append("`...`")
                push_frame("backtick")
            i += 1
            continue
        if kind == "arith":
            if ch == "(":
                frame[3] += 1
                buf.append(ch)
                i += 1
                continue
            if ch == ")":
                if frame[3] > 0:
                    frame[3] -= 1
                    buf.append(ch)
                    i += 1
                    continue
                if i + 1 < n and cmd[i + 1] == ")":
                    flush(frame)
                    pop_frame()
                    i += 2
                    continue
            buf.append(ch)
            i += 1
            continue
        if ch == "<" and i + 1 < n and cmd[i + 1] == "<":
            if i + 2 < n and cmd[i + 2] == "<":
                buf.append("<<<")
                i += 3
                continue
            delim, strip_tabs, is_quoted, new_i = _parse_heredoc_delim(cmd, i + 2)
            if delim is not None:
                pending_heredocs.append((delim, strip_tabs, is_quoted))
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
                i, heredoc_subs = _consume_heredocs(cmd, i, pending_heredocs)
                pending_heredocs.clear()
                for sub in heredoc_subs:
                    events.append(("push", ""))
                    events.extend(_split_shell_segments_scoped(sub))
                    events.append(("pop", ""))
            continue
        if ch == "(":
            if i + 1 < n and cmd[i + 1] == "(":
                flush(frame)
                push_frame("arith")
                i += 2
                continue
            flush(frame)
            push_frame("paren")
            i += 1
            continue
        if ch == ")":
            flush(frame)
            if kind in ("subst", "paren") and frame[4] == 0:
                pop_frame()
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
        flush(frames[-1])
        pop_frame()
    return events


def _split_shell_segments(cmd: str) -> list[str]:
    """Split a shell command line into simple command segments."""
    return [val for kind, val in _split_shell_segments_scoped(cmd) if kind == "seg"]


_ANSI_SIMPLE_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}


def _decode_ansi_escape(seg: str, i: int) -> tuple[str, int]:
    """Decode ANSI-C escape starting right after `\\` inside `$'...'`."""
    n = len(seg)
    if i >= n:
        return "\\", i
    c = seg[i]
    if c in _ANSI_SIMPLE_ESCAPES:
        return _ANSI_SIMPLE_ESCAPES[c], i + 1
    if c == "x":
        j = i + 1
        while j < n and j < i + 3 and seg[j] in "0123456789abcdefABCDEF":
            j += 1
        if j > i + 1:
            return chr(int(seg[i + 1 : j], 16)), j
        return "\\x", i + 1
    if c == "u" or c == "U":
        width = 4 if c == "u" else 8
        j = i + 1
        while j < n and j < i + 1 + width and seg[j] in "0123456789abcdefABCDEF":
            j += 1
        if j > i + 1:
            code = int(seg[i + 1 : j], 16)
            if 0 <= code <= 0x10FFFF:
                return chr(code), j
        return "\\" + c, i + 1
    if c in "01234567":
        j = i
        while j < n and j < i + 3 and seg[j] in "01234567":
            j += 1
        return chr(int(seg[i:j], 8) & 0xFF), j
    return c, i + 1


def _looks_like_win_prefix(cur: list[str], eq_idx: int | None) -> bool:
    """O(1) check whether `cur + ['\\\\']` starts a Windows drive, relative path, or pkg path."""
    start = eq_idx + 1 if eq_idx is not None else 0
    rem = len(cur) - start
    if rem <= 0 or rem > 9:
        return False
    head = "".join(cur[start:])
    if rem <= 2:
        tail = head + "\\"
        if DRIVE_PREFIX_RE.match(tail) or REL_WIN_PREFIX_RE.match(tail):
            return True
    return head.lower() in WIN_PKG_PREFIXES


def _tokenize_segment(seg: str, *, preserve_bs: bool = False) -> list[str]:
    """POSIX-aware tokenizer with ANSI-C $'...' support and Windows path preservation."""
    tokens: list[str] = []
    cur: list[str] = []
    in_tok = False
    quote: str | None = None
    win_tok = preserve_bs
    eq_idx: int | None = None
    i = 0
    n = len(seg)

    while i < n:
        ch = seg[i]
        if quote == "'":
            if ch == "'":
                quote = None
            else:
                if eq_idx is None and ch == "=":
                    eq_idx = len(cur)
                cur.append(ch)
            i += 1
            continue

        if quote == "$'":
            if ch == "'":
                quote = None
                i += 1
                continue
            if ch == "\\" and i + 1 < n:
                decoded, i = _decode_ansi_escape(seg, i + 1)
                if eq_idx is None and decoded == "=":
                    eq_idx = len(cur)
                cur.append(decoded)
                continue
            if eq_idx is None and ch == "=":
                eq_idx = len(cur)
            cur.append(ch)
            i += 1
            continue

        if quote == '"':
            if ch == '"':
                quote = None
                i += 1
                continue
            if ch == "\\" and i + 1 < n:
                nxt = seg[i + 1]
                if nxt in ('"', "\\", "$", "`"):
                    cur.append(nxt)
                    i += 2
                    continue
                if nxt == "\n":
                    i += 2
                    continue
                cur.append("\\")
                cur.append(nxt)
                i += 2
                continue
            if eq_idx is None and ch == "=":
                eq_idx = len(cur)
            cur.append(ch)
            i += 1
            continue

        # Unquoted context.
        if ch in (" ", "\t", "\r", "\n"):
            if in_tok:
                tokens.append("".join(cur))
                cur.clear()
                in_tok = False
                win_tok = preserve_bs
                eq_idx = None
            i += 1
            continue
        if ch == "$" and i + 1 < n and seg[i + 1] == "'":
            in_tok = True
            quote = "$'"
            i += 2
            continue
        if ch == "'":
            in_tok = True
            quote = "'"
            i += 1
            continue
        if ch == '"':
            in_tok = True
            quote = '"'
            i += 1
            continue
        if ch == "\\":
            in_tok = True
            if not win_tok and _looks_like_win_prefix(cur, eq_idx):
                win_tok = True
            if win_tok:
                cur.append("\\")
                i += 1
                continue
            if i + 1 < n:
                if seg[i + 1] == "\n":
                    i += 2
                    continue
                cur.append(seg[i + 1])
                i += 2
                continue
            cur.append("\\")
            i += 1
            continue
        in_tok = True
        if eq_idx is None and ch == "=":
            eq_idx = len(cur)
        cur.append(ch)
        i += 1

    if in_tok:
        tokens.append("".join(cur))
    return tokens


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


def _join_shell_tokens(parts: list[str], *, windows: bool) -> str:
    """Reassemble inner command tokens without losing whitespace quoting."""
    if len(parts) == 1:
        return parts[0]
    if windows:
        import subprocess

        return " ".join(
            subprocess.list2cmdline([t]) if any(ch.isspace() for ch in t) else t
            for t in parts
        )
    import shlex

    return " ".join(
        shlex.quote(t) if any(ch.isspace() for ch in t) else t
        for t in parts
    )


def _skip_taskset_args(tokens: list[str], i: int) -> int:
    """Advance past `taskset` options and optional hex mask positional argument."""
    n = len(tokens)
    value_flags = WRAPPER_VALUE_FLAGS["taskset"]
    has_cpulist_or_pid = False
    while i < n:
        tok = tokens[i]
        if tok == "--":
            i += 1
            break
        if ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        if tok in value_flags:
            has_cpulist_or_pid = True
            i += 2
            continue
        if tok.startswith("--") and "=" in tok:
            if tok.split("=", 1)[0] in ("--cpu-list", "--pid"):
                has_cpulist_or_pid = True
            i += 1
            continue
        if len(tok) > 2 and tok[:2] in value_flags and not tok.startswith("--"):
            has_cpulist_or_pid = True
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break
    if not has_cpulist_or_pid and i < n:
        i += 1  # skip hex mask positional arg
    return i


def _extract_env_split_or_skip(tokens: list[str], i: int) -> tuple[str | None, int]:
    """Advance past `env` options; return inner command string if `-S`/`--split-string` is used."""
    n = len(tokens)
    value_flags = WRAPPER_VALUE_FLAGS["env"]
    while i < n:
        tok = tokens[i]
        if tok == "--":
            return None, i + 1
        if ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        if tok in ("-S", "--split-string"):
            if i + 1 < n:
                tail = _join_shell_tokens(tokens[i + 2 :], windows=False) if i + 2 < n else ""
                return (f"{tokens[i + 1]} {tail}" if tail else tokens[i + 1]), n
            return None, n
        if tok.startswith("--split-string="):
            first = tok.split("=", 1)[1]
            tail = _join_shell_tokens(tokens[i + 1 :], windows=False) if i + 1 < n else ""
            return (f"{first} {tail}" if tail else first), n
        if tok.startswith("-S") and len(tok) > 2:
            first = tok[2:]
            tail = _join_shell_tokens(tokens[i + 1 :], windows=False) if i + 1 < n else ""
            return (f"{first} {tail}" if tail else first), n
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
    return None, i


def _extract_shell_c_arg(tokens: list[str]) -> str | None:
    """Return the command string passed to `sh|bash|dash|zsh -c <cmd>`, or None."""
    i = 0
    n = len(tokens)
    has_c = False
    shell_value_flags = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})
    while i < n:
        tok = tokens[i]
        if tok == "--":
            i += 1
            break
        if tok in shell_value_flags:
            i += 2
            continue
        if tok.startswith("--") and "=" in tok:
            i += 1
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


def _extract_powershell_cmd(tokens: list[str]) -> str | None:
    """Return inner command string from `powershell|pwsh ... -Command <cmd>`."""
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        low = tok.lower()
        if low in ("-command", "-c", "-cmd"):
            if i + 1 < n:
                return _join_shell_tokens(tokens[i + 1 :], windows=True)
            return None
        for prefix in ("-command:", "-c:", "-cmd:"):
            if low.startswith(prefix):
                tail = tok[len(prefix) :]
                parts = [tail, *tokens[i + 1 :]] if tail else list(tokens[i + 1 :])
                return _join_shell_tokens(parts, windows=True) if parts else None
        if low in POWERSHELL_VALUE_FLAGS:
            i += 2
            continue
        if low.startswith("-"):
            i += 1
            continue
        return None
    return None


def _extract_cmd_exe_cmd(tokens: list[str]) -> str | None:
    """Return inner command string from `cmd [/d /s ...] /c <cmd>`."""
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        low = tok.lower()
        if low in ("/c", "/k"):
            if i + 1 < n:
                return _join_shell_tokens(tokens[i + 1 :], windows=True)
            return None
        if low.startswith(("/c", "/k")) and len(tok) > 2:
            tail = tok[2:].lstrip()
            parts = [tail, *tokens[i + 1 :]] if tail else list(tokens[i + 1 :])
            return _join_shell_tokens(parts, windows=True) if parts else None
        if low.startswith("/"):
            i += 1
            continue
        return None
    return None


def _unwrap_win_shell_tail(tail: str) -> str:
    """Unwrap one outer quoting layer from raw `cmd /c` or `powershell -Command` tail."""
    tail = tail.strip()
    if len(tail) >= 3 and tail.startswith('""') and tail.endswith('"'):
        return tail[1:-1].strip()
    if tail.startswith('""'):
        return tail[1:].strip()
    if len(tail) >= 2 and tail.startswith('"') and tail.endswith('"'):
        i = 1
        while i < len(tail):
            if tail[i] == '"':
                bs = 0
                k = i - 1
                while k >= 1 and tail[k] == "\\":
                    bs += 1
                    k -= 1
                if bs % 2 == 0:
                    if i == len(tail) - 1:
                        inner = tail[1:-1]
                        return inner.replace(r'\"', '"').strip() if r'\"' in inner else inner.strip()
                    break
            i += 1
    if len(tail) >= 2 and tail.startswith("'") and tail.endswith("'") and tail.count("'") == 2:
        return tail[1:-1].strip()
    return tail


def _extract_raw_win_tail(raw_seg: str | None, base: str, *, is_powershell: bool) -> str | None:
    """Extract raw tail after `cmd /c|/k` or `powershell -Command` preserving backslashes and quotes."""
    if not raw_seg:
        return None
    m_cmd = re.search(rf'(?i)(?:^|[\s"\'/\\]){re.escape(base)}["\']?(?=$|\s)', raw_seg)
    if not m_cmd:
        return None
    after = raw_seg[m_cmd.end() :]
    if is_powershell:
        m_sw = re.search(r'(?i)(?:^|\s)-(?:command|cmd|c)(?::|\s+)', after)
    else:
        m_sw = re.search(r'(?i)(?:^|\s)/(?:c|k)(?:\s+|(?=["\']))', after)
    if not m_sw:
        return None
    tail = after[m_sw.end() :].strip()
    if not tail:
        return None
    return _unwrap_win_shell_tail(tail)


def _extract_chdir_from_wrapper(
    tokens: list[str],
    start: int,
    end: int,
    flags: tuple[str, ...],
    all_value_flags: frozenset[str] = frozenset(),
) -> str | None:
    """Extract directory argument from `-C DIR` / `--chdir=DIR` / `-D DIR` inside wrapper options."""
    chdir: str | None = None
    i = start
    while i < end:
        tok = tokens[i]
        if tok == "--":
            break
        if tok in flags:
            if i + 1 < end:
                chdir = tokens[i + 1]
            i += 2
            continue
        if tok in all_value_flags:
            i += 2
            continue
        for fl in flags:
            if fl.startswith("--") and tok.startswith(fl + "="):
                chdir = tok.split("=", 1)[1]
                break
            if len(fl) == 2 and fl.startswith("-") and tok.startswith(fl) and len(tok) > 2:
                chdir = tok[2:]
                break
        i += 1
    return chdir


def _resolve_dir(target: str, base_cwd: str | None) -> str | None:
    if not target or target.startswith("$"):
        return base_cwd
    if target == "~":
        return os.path.expanduser("~")
    if target.startswith("~/"):
        return os.path.expanduser(target)
    base = base_cwd or os.getcwd()
    return os.path.abspath(target if os.path.isabs(target) else os.path.join(base, target))


def _extract_command_target(
    tokens: list[str],
    *,
    skip_env_opts: bool = False,
    raw_seg: str | None = None,
    base_cwd: str | None = None,
) -> tuple[str, list[str] | str, bool, str | None] | None:
    """Return (kind, args_or_cmd, preserve_bs, effective_cwd) or None."""
    i = 0
    cmd_cwd = base_cwd
    if skip_env_opts:
        split_cmd, next_i = _extract_env_split_or_skip(tokens, 0)
        env_cd = _extract_chdir_from_wrapper(tokens, 0, next_i, ("-C", "--chdir"), WRAPPER_VALUE_FLAGS["env"])
        if env_cd:
            cmd_cwd = _resolve_dir(env_cd, cmd_cwd)
        if split_cmd is not None:
            return ("env_s", split_cmd, False, cmd_cwd)
        i = next_i
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok in SHELL_KEYWORDS or ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        base = tok.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
        if base == "eval":
            j = i + 1
            if j < n and tokens[j] == "--":
                j += 1
            if j < n:
                return ("shell_c", _join_shell_tokens(tokens[j:], windows=False), False, cmd_cwd)
            return None
        if base == "env":
            split_cmd, next_i = _extract_env_split_or_skip(tokens, i + 1)
            env_cd = _extract_chdir_from_wrapper(tokens, i + 1, next_i, ("-C", "--chdir"), WRAPPER_VALUE_FLAGS["env"])
            if env_cd:
                cmd_cwd = _resolve_dir(env_cd, cmd_cwd)
            if split_cmd is not None:
                return ("env_s", split_cmd, False, cmd_cwd)
            i = next_i
            continue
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
        if base == "chrt":
            i = _skip_value_flag_args(tokens, i + 1, WRAPPER_VALUE_FLAGS["chrt"])
            if i < n and tokens[i].isdigit():
                i += 1  # skip PRIORITY argument
            continue
        if base == "taskset":
            i = _skip_taskset_args(tokens, i + 1)
            continue
        if base in WRAPPER_CMDS:
            next_i = _skip_value_flag_args(tokens, i + 1, WRAPPER_VALUE_FLAGS.get(base, frozenset()))
            if base == "sudo":
                sudo_cd = _extract_chdir_from_wrapper(tokens, i + 1, next_i, ("-D", "--chdir"), WRAPPER_VALUE_FLAGS["sudo"])
                if sudo_cd:
                    cmd_cwd = _resolve_dir(sudo_cd, cmd_cwd)
            i = next_i
            continue
        if base in SHELL_CMDS:
            inner = _extract_shell_c_arg(tokens[i + 1 :])
            if inner is not None:
                return ("shell_c", inner, False, cmd_cwd)
            return None
        if base in POWERSHELL_CMDS:
            raw_inner = _extract_raw_win_tail(raw_seg, base, is_powershell=True)
            inner = raw_inner if raw_inner is not None else _extract_powershell_cmd(tokens[i + 1 :])
            if inner is not None:
                return ("shell_c", inner, True, cmd_cwd)
            return None
        if base in CMD_CMDS:
            raw_inner = _extract_raw_win_tail(raw_seg, base, is_powershell=False)
            inner = raw_inner if raw_inner is not None else _extract_cmd_exe_cmd(tokens[i + 1 :])
            if inner is not None:
                return ("shell_c", inner, True, cmd_cwd)
            return None
        if base in ("blood", "blood.exe"):
            return ("blood", tokens[i + 1 :], False, cmd_cwd)
        return None
    return None


def _normalize_pkg_spec(spec: str) -> str:
    base = spec.strip().lower().replace("\\", "/")
    base = base.split("#", 1)[0].split("?", 1)[0]
    m_scheme = SCHEME_RE.match(base)
    if m_scheme:
        base = m_scheme.group(1) or ""
    else:
        m_scp = SCP_GIT_RE.match(base)
        if m_scp:
            base = "/" + m_scp.group(1)
    # Strip @version only after the last slash so git@host:path was already handled above.
    last_slash = base.rfind("/")
    at_idx = base.rfind("@")
    if at_idx > last_slash:
        base = base[:at_idx]
    base = base.rstrip("/")
    if base.endswith(".git"):
        base = base[:-4]
    if not base:
        return ""
    base = posixpath.normpath(base)
    while base.startswith("./"):
        base = base[2:]
    return base


def _unquote_bounded(val: str) -> str:
    cur = val
    for _ in range(2):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_unaudited_path(val: str, *, _check_query: bool = True) -> bool:
    raw_low = val.strip().lower().replace("\\", "/")
    # Inspect explicit path-like query parameters (e.g. ?subdir=pkg%2Ftls or ?a=1?path=tls/io)
    # without recursion or false positives on git branch/tag fragments like `csv.git#tls`.
    if _check_query and "?" in raw_low:
        qpart = raw_low.split("?", 1)[1].split("#", 1)[0]
        for pair in re.split(r"[&?]", qpart):
            if "=" in pair:
                k, v = pair.split("=", 1)
                if k in ("subdir", "path", "pkg", "dir") and v:
                    decoded = _unquote_bounded(v)
                    if _is_unaudited_path(decoded, _check_query=False):
                        return True
    norm = _normalize_pkg_spec(_unquote_bounded(val) if "%" in val else val)
    if not norm:
        return False
    stripped = norm[4:] if norm.startswith("pkg/") else norm
    if stripped in UNAUDITED_CRYPTO_PKGS:
        return True
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts:
        return False
    if parts[-1] in SINGLE_UNAUDITED_PKGS or parts[-1] in ("tls.io", "http.tls"):
        return True
    if len(parts) >= 2 and (parts[-2], parts[-1]) in PAIR_UNAUDITED_PKGS:
        return True
    for idx, part in enumerate(parts):
        if part in SINGLE_UNAUDITED_PKGS or part in ("tls.io", "http.tls"):
            return True
        if idx + 1 < len(parts) and (part, parts[idx + 1]) in PAIR_UNAUDITED_PKGS:
            return True
    return False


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


def _is_rewrite_pass_enabled(pass_name: str, cwd: str | None = None) -> bool:
    """Query live `blood rewrite --list`; returns False (fail-safe deny) if missing/failed."""
    import importlib.util
    from pathlib import Path

    probe_path = Path(__file__).resolve().parent.parent / "scripts" / "blood_probe.py"
    try:
        spec = importlib.util.spec_from_file_location("_agy_blood_probe_guard_pass", probe_path)
        if spec is None or spec.loader is None:
            return False
        probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe)
        blood_bin = probe.locate_blood()
        if blood_bin is None:
            return False
        cwd_path = Path(cwd) if isinstance(cwd, str) and cwd else None
        passes, err = probe.fetch_rewrite_passes(blood_bin, cwd=cwd_path, timeout=2.0)
        return err is None and pass_name in passes
    except Exception:
        return False


def _is_git_tree_dirty(cwd: str | None) -> bool:
    """Return True if cwd is inside a git repo with modified or untracked files (fails open)."""
    import importlib.util
    from pathlib import Path

    if not cwd:
        return False
    probe_path = Path(__file__).resolve().parent.parent / "scripts" / "blood_probe.py"
    try:
        spec = importlib.util.spec_from_file_location("_agy_blood_probe_guard_git", probe_path)
        if spec is None or spec.loader is None:
            return False
        probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe)
        info = probe.inspect_git_status(Path(cwd))
        return bool(info.get("in_repo")) and int(info.get("total_changed", 0)) > 0
    except Exception:
        return False


def _update_cwd_state(
    tokens: list[str],
    current_cwd: str | None,
    prev_cwd: str | None,
    dir_stack: list[str],
) -> tuple[str | None, str | None]:
    """Track `cd`, `pushd`, and `popd` directory changes (outside subshells)."""
    if not tokens:
        return current_cwd, prev_cwd
    i = 0
    while i < len(tokens) and (tokens[i] in SHELL_KEYWORDS or ENV_ASSIGN_RE.match(tokens[i])):
        i += 1
    if i >= len(tokens):
        return current_cwd, prev_cwd
    cmd = tokens[i]
    if cmd == "popd":
        if dir_stack:
            old = current_cwd
            return dir_stack.pop(), old
        return current_cwd, prev_cwd
    if cmd not in ("cd", "pushd"):
        return current_cwd, prev_cwd
    j = i + 1
    while j < len(tokens) and tokens[j].startswith("-") and tokens[j] != "-":
        if tokens[j] == "--":
            j += 1
            break
        j += 1
    if j >= len(tokens):
        if cmd == "cd":
            return os.path.expanduser("~"), current_cwd
        return current_cwd, prev_cwd
    target = tokens[j]
    if target == "-":
        if prev_cwd:
            return prev_cwd, current_cwd
        return current_cwd, prev_cwd
    resolved = _resolve_dir(target, current_cwd)
    if resolved is None:
        return current_cwd, prev_cwd
    if cmd == "pushd" and current_cwd:
        dir_stack.append(current_cwd)
    return resolved, current_cwd


def _any_lint_target_dirty(effective_cwd: str | None, operands: list[str]) -> bool:
    checked: set[str] = set()
    dirs_to_check: list[str] = []
    if effective_cwd:
        dirs_to_check.append(effective_cwd)
    for op in operands:
        resolved = _resolve_dir(op, effective_cwd)
        if not resolved:
            continue
        if os.path.isdir(resolved):
            dirs_to_check.append(resolved)
        elif os.path.isfile(resolved):
            dirs_to_check.append(os.path.dirname(resolved))
    for d in dirs_to_check:
        if d in checked:
            continue
        checked.add(d)
        if _is_git_tree_dirty(d):
            return True
    return False


def check_run_command(
    cmd: str,
    _depth: int = 0,
    _preserve_bs: bool = False,
    _cwd: str | None = None,
    _skip_env_opts: bool = False,
) -> dict:
    if _depth > 5:
        if "blood" in cmd.lower() or _has_obfuscation_chars(cmd):
            return {
                "decision": "ask",
                "reason": "Command nesting exceeds guard inspection depth while referencing `blood`. Confirm running it.",
            }
        return {}
    ask_result: dict | None = None
    effective_cwd = _cwd
    prev_cwd: str | None = None
    dir_stack: list[str] = []
    scope_stack: list[tuple[str | None, str | None, list[str]]] = []
    seg_idx = 0
    for ev_kind, seg in _split_shell_segments_scoped(cmd):
        if ev_kind == "push":
            scope_stack.append((effective_cwd, prev_cwd, list(dir_stack)))
            continue
        if ev_kind == "pop":
            if scope_stack:
                effective_cwd, prev_cwd, dir_stack = scope_stack.pop()
            continue
        cur_seg_idx = seg_idx
        seg_idx += 1
        seg_low = seg.lower()
        has_dir_builtin = bool(re.search(r"\b(?:cd|pushd|popd)\b", seg))
        if "blood" not in seg_low and not _has_obfuscation_chars(seg):
            if has_dir_builtin:
                effective_cwd, prev_cwd = _update_cwd_state(
                    _tokenize_segment(seg, preserve_bs=_preserve_bs),
                    effective_cwd,
                    prev_cwd,
                    dir_stack,
                )
            continue
        tokens = _tokenize_segment(seg, preserve_bs=_preserve_bs)
        effective_cwd, prev_cwd = _update_cwd_state(tokens, effective_cwd, prev_cwd, dir_stack)
        target = _extract_command_target(
            tokens,
            skip_env_opts=(_skip_env_opts and cur_seg_idx == 0),
            raw_seg=seg,
            base_cwd=effective_cwd,
        )
        if target is None and _preserve_bs and "\\" in seg:
            # On Windows, POSIX shells (Git Bash / MSYS2) still interpret `b\lood` escapes.
            posix_tokens = _tokenize_segment(seg, preserve_bs=False)
            target = _extract_command_target(
                posix_tokens,
                skip_env_opts=(_skip_env_opts and cur_seg_idx == 0),
                raw_seg=seg,
                base_cwd=effective_cwd,
            )
        if target is None:
            continue
        kind, payload_arg, child_preserve_bs, cmd_cwd = target
        if kind in ("shell_c", "env_s"):
            inner_res = check_run_command(
                str(payload_arg),
                _depth=_depth + 1,
                _preserve_bs=child_preserve_bs,
                _cwd=cmd_cwd,
                _skip_env_opts=(kind == "env_s"),
            )
            if inner_res.get("decision") == "deny":
                return inner_res
            if inner_res and ask_result is None:
                ask_result = inner_res
            continue
        assert isinstance(payload_arg, list)
        blood_args = payload_arg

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
                j += 1
            if has_flip_visibility and not _is_rewrite_pass_enabled("flip-visibility", cmd_cwd):
                return {
                    "decision": "deny",
                    "reason": (
                        "Blocked: `blood rewrite --pass flip-visibility` is not enabled in the active "
                        "toolchain (`blood rewrite --list`). Use `explicit-visibility` for visibility prep."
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
        elif sub == "cache" and ask_result is None:
            has_prune = False
            has_dry_run = False
            j = 0
            while j < len(rest):
                tok = rest[j]
                if tok == "--":
                    break
                if tok == "--dry-run":
                    has_dry_run = True
                elif tok == "--max-gb" or tok in BLOOD_GLOBAL_VALUE_FLAGS:
                    j += 2
                    continue
                elif not tok.startswith("-") and tok == "prune":
                    has_prune = True
                j += 1
            if has_prune and not has_dry_run:
                ask_result = {
                    "decision": "ask",
                    "reason": (
                        "`blood cache prune` clears `objs/`, `pkgs/`, and active caches, triggering cold rebuilds. "
                        "Confirm, or preview first with `blood cache prune --dry-run`."
                    ),
                }
        elif sub == "lint" and ask_result is None:
            has_fix = False
            has_dry_run = False
            lint_operands: list[str] = []
            after_dd = False
            j = 0
            while j < len(rest):
                tok = rest[j]
                if not after_dd:
                    if tok == "--":
                        after_dd = True
                        j += 1
                        continue
                    if tok == "--fix":
                        has_fix = True
                        j += 1
                        continue
                    if tok == "--dry-run":
                        has_dry_run = True
                        j += 1
                        continue
                    if tok == "--entry" or tok in BLOOD_GLOBAL_VALUE_FLAGS:
                        j += 2
                        continue
                    if tok.startswith("-"):
                        j += 1
                        continue
                lint_operands.append(tok)
                j += 1
            if has_fix and not has_dry_run and _any_lint_target_dirty(cmd_cwd, lint_operands):
                ask_result = {
                    "decision": "ask",
                    "reason": (
                        "`blood lint --fix` modifies files in place with no built-in clean-tree guard, and the "
                        "git working tree has uncommitted changes. Confirm, commit/stash first, or preview with "
                        "`blood lint --fix --dry-run`."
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

    candidates = probe.ordered_payload_candidates(payload)
    if not probe.has_blood_root(candidates):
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


_DEP_VALUE_FIELDS = frozenset({"path", "git", "url", "subdir", "source", "pkg", "package"})
_MANIFEST_PUNCT = frozenset({"{", "}", "[", "]", ":", ","})


def _tokenize_manifest(text: str) -> list[tuple[str, str]]:
    """Single-pass O(N) Blood manifest tokenizer.

    Emits `(kind, value)` tokens where `kind` is one of:
      - "IDENT": identifier `[A-Za-z_][A-Za-z0-9_]*`
      - "STR":   decoded string literal (`"..."` or raw `r#*"..."#*`)
      - "CHAR":  char literal (`'a'`, `'\\''`, `'\\"'`, `'\\\\'`, etc.)
      - "PUNCT": `{`, `}`, `[`, `]`, `:`, `,`
      - "OTHER": any other single non-whitespace character
    Skips whitespace and `//` line comments. Tracks an integer offset with no
    quadratic string joining.
    """
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        # Char literal ('a', '\'', '\"', '\\', '\xHH', '\u{...}')
        if ch == "'" and i + 1 < n:
            if text[i + 1] == "\\":
                if i + 3 < n and text[i + 3] == "'":
                    tokens.append(("CHAR", text[i : i + 4]))
                    i += 4
                    continue
                if i + 5 < n and text[i + 2] == "x" and text[i + 5] == "'":
                    tokens.append(("CHAR", text[i : i + 6]))
                    i += 6
                    continue
                if i + 4 < n and text[i + 2] == "u" and text[i + 3] == "{":
                    end_u = text.find("}'", i + 4)
                    if end_u != -1 and end_u - (i + 4) <= 8:
                        tokens.append(("CHAR", text[i : end_u + 2]))
                        i = end_u + 2
                        continue
            elif i + 2 < n and text[i + 2] == "'" and text[i + 1] != "\n":
                tokens.append(("CHAR", text[i : i + 3]))
                i += 3
                continue
        # Raw string literal: r"...", r#"..."#, r##"..."##
        if ch == "r" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            j = i + 1
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                start_val = j + 1
                close_seq = '"' + ("#" * hashes)
                end = text.find(close_seq, start_val)
                if end == -1:
                    tokens.append(("STR", text[start_val:]))
                    break
                tokens.append(("STR", text[start_val:end]))
                i = end + len(close_seq)
                continue
        # Normal string literal: "..."
        if ch == '"':
            buf: list[str] = []
            j = i + 1
            while j < n:
                c = text[j]
                if c == "\\" and j + 1 < n:
                    nxt = text[j + 1]
                    if nxt in ("\\", '"', "'"):
                        buf.append(nxt)
                    else:
                        buf.append("\\")
                        buf.append(nxt)
                    j += 2
                    continue
                if c == '"':
                    break
                buf.append(c)
                j += 1
            tokens.append(("STR", "".join(buf)))
            i = j + 1 if j < n else n
            continue
        if ch in _MANIFEST_PUNCT:
            tokens.append(("PUNCT", ch))
            i += 1
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            tokens.append(("IDENT", text[i:j]))
            i = j
            continue
        tokens.append(("OTHER", ch))
        i += 1
    return tokens


def _has_parent_workspace_blood(manifest_path: str) -> bool:
    """Return True if an ancestor directory above `manifest_path`'s parent contains `workspace.blood`."""
    from pathlib import Path

    try:
        p = Path(manifest_path).resolve()
    except OSError:
        p = Path(manifest_path)
    pkg_dir = p.parent
    for anc in pkg_dir.parents:
        try:
            if (anc / "workspace.blood").is_file():
                return True
        except OSError:
            continue
    return False


def _unaudited_manifest_ask(base: str, lit: str) -> dict:
    return {
        "decision": "ask",
        "reason": (
            f"Manifest edit to `{base}` references `{lit}` — Blood crypto/TLS packages "
            "(pkg/tls, pkg/tls/io, pkg/http/tls, pkg/jwt, pkg/bls, pkg/kzg, pkg/merkle, "
            "pkg/secp256k1) are unaudited and not for production use. Confirm this change?"
        ),
    }


def _scan_manifest_snippet(snip: str, base: str) -> tuple[dict | None, bool, bool]:
    """Walk tokenized manifest snippet once.

    Returns `(ask_decision_or_none, saw_package, package_missing_caps)`.
    """
    tokens = _tokenize_manifest(snip)
    stack: list[dict] = [
        {
            "kind": "root",
            "tag": None,
            "field": None,
            "has_caps": False,
            "prev_str": None,
            "is_symbols": False,
            "is_grant_via": False,
        }
    ]
    saw_package = False
    package_missing_caps = False
    prev_tok: tuple[str, str] | None = None
    prev_prev_tok: tuple[str, str] | None = None

    for kind, val in tokens:
        top = stack[-1]

        if kind == "PUNCT" and val == ":":
            if prev_tok is not None and prev_tok[0] == "IDENT" and prev_prev_tok != ("OTHER", "."):
                field_name = prev_tok[1]
                top["field"] = field_name
                if field_name == "caps" and top["kind"] == "{" and top["tag"] == "Package":
                    top["has_caps"] = True
            else:
                top["field"] = None
            if top["kind"] == "[":
                top["prev_str"] = None
        elif kind == "PUNCT" and val == "{":
            tag = prev_tok[1] if (prev_tok is not None and prev_tok[0] == "IDENT") else None
            top["field"] = None
            if top["kind"] == "[":
                top["prev_str"] = None
            if tag == "Package":
                saw_package = True
            stack.append(
                {
                    "kind": "{",
                    "tag": tag,
                    "field": None,
                    "has_caps": False,
                    "prev_str": None,
                    "is_symbols": False,
                    "is_grant_via": False,
                }
            )
        elif kind == "PUNCT" and val == "[":
            is_symbols = top["field"] == "symbols"
            is_grant_via = top["kind"] == "{" and top["tag"] == "Grant" and top["field"] == "via"
            top["field"] = None
            if top["kind"] == "[":
                top["prev_str"] = None
            stack.append(
                {
                    "kind": "[",
                    "tag": None,
                    "field": None,
                    "has_caps": False,
                    "prev_str": None,
                    "is_symbols": is_symbols,
                    "is_grant_via": is_grant_via,
                }
            )
        elif kind == "PUNCT" and val == "}":
            if len(stack) > 1 and stack[-1]["kind"] == "{":
                popped = stack.pop()
                if popped["tag"] == "Package" and not popped["has_caps"]:
                    package_missing_caps = True
            stack[-1]["field"] = None
            if stack[-1]["kind"] == "[":
                stack[-1]["prev_str"] = None
        elif kind == "PUNCT" and val == "]":
            if len(stack) > 1 and stack[-1]["kind"] == "[":
                stack.pop()
            stack[-1]["field"] = None
            if stack[-1]["kind"] == "[":
                stack[-1]["prev_str"] = None
        elif kind == "STR":
            cur_field = top["field"]
            # Check 2: Wildcard entry in balanced `symbols: [...]`
            if top["kind"] == "[" and top["is_symbols"] and "*" in val:
                return (
                    {
                        "decision": "ask",
                        "reason": (
                            f"Manifest edit to `{base}` uses wildcard `ffi.symbols` entry `{val}`. "
                            "Prefer an explicit symbol allowlist. Confirm this change?"
                        ),
                    },
                    saw_package,
                    package_missing_caps,
                )
            # Check 1: Unaudited crypto/TLS reference
            check_unaudited = False
            if cur_field in _DEP_VALUE_FIELDS:
                check_unaudited = True
            elif cur_field == "name" and top["kind"] == "{" and top["tag"] == "Dep":
                check_unaudited = True
            elif cur_field == "via" and top["kind"] == "{" and top["tag"] == "Grant":
                check_unaudited = True
            elif ("/" in val) or ("\\" in val):
                check_unaudited = True

            if check_unaudited and _is_unaudited_path(val):
                return _unaudited_manifest_ask(base, val), saw_package, package_missing_caps

            if top["kind"] == "[" and top["is_grant_via"]:
                if _is_unaudited_path(val):
                    return _unaudited_manifest_ask(base, val), saw_package, package_missing_caps
                prev_s = top["prev_str"]
                if isinstance(prev_s, str):
                    joined = f"{prev_s}/{val}"
                    if _is_unaudited_path(joined):
                        return _unaudited_manifest_ask(base, joined), saw_package, package_missing_caps
                top["prev_str"] = val
            elif top["kind"] == "[":
                top["prev_str"] = None

            top["field"] = None
        elif kind == "PUNCT" and val == ",":
            top["field"] = None
            # Keep `prev_str` across commas inside `Grant { via: [...] }` lists.
        else:
            top["field"] = None
            if top["kind"] == "[":
                top["prev_str"] = None

        prev_prev_tok = prev_tok
        prev_tok = (kind, val)

    for frame in stack[1:]:
        if frame["kind"] == "{" and frame["tag"] == "Package" and not frame["has_caps"]:
            package_missing_caps = True

    return None, saw_package, package_missing_caps


def check_manifest_edit(tool_name: str, args: dict, payload: dict) -> dict:
    """Guard direct write_file/edit_file edits to package.blood and workspace.blood."""
    raw_path = args.get("Path") if isinstance(args.get("Path"), str) else args.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        return {}
    base = re.split(r"[/\\]", raw_path.strip().rstrip("/\\"))[-1].lower()
    if base not in ("package.blood", "workspace.blood"):
        return {}

    snippets: list[str] = []
    is_full_write = False
    if tool_name == "write_file":
        content = args.get("Content")
        if isinstance(content, str):
            snippets.append(content)
        is_full_write = not bool(args.get("Append"))
    elif tool_name == "edit_file":
        repl = args.get("Replacement")
        if isinstance(repl, str):
            snippets.append(repl)
        edits = args.get("Edits")
        if isinstance(edits, list):
            for item in edits:
                if isinstance(item, dict) and isinstance(item.get("Replacement"), str):
                    snippets.append(item["Replacement"])
    if not snippets:
        return {}

    for snip in snippets:
        decision, saw_package, package_missing_caps = _scan_manifest_snippet(snip, base)
        if decision is not None:
            return decision
        # 3. Full write of a workspace member `package.blood` omitting depth-1 `caps:` (grants all host caps)
        if is_full_write and base == "package.blood" and saw_package and package_missing_caps:
            cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
            target_for_walk = raw_path
            if cwd and not os.path.isabs(raw_path):
                target_for_walk = os.path.join(cwd, raw_path)
            if _has_parent_workspace_blood(target_for_walk):
                return {
                    "decision": "ask",
                    "reason": (
                        "Writing workspace member `package.blood` without an explicit `caps:` field "
                        "grants ALL host capabilities by default (even under a caller with `caps: []`). "
                        "Add `caps: []` (or minimal explicit caps) or confirm."
                    ),
                }

    return {}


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
        if not isinstance(cmd, str):
            return {}
        if "blood" not in cmd.lower() and not _has_obfuscation_chars(cmd):
            return {}
        cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
        return check_run_command(cmd, _preserve_bs=(os.name == "nt"), _cwd=cwd)

    if name == "search_web":
        query = args.get("query")
        if not isinstance(query, str) or not _has_search_cue(query):
            return {}
        return check_search_web(query, payload)

    if name in ("write_file", "edit_file"):
        return check_manifest_edit(name, args, payload)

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

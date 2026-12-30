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
import time
import urllib.parse

HOOK_DEADLINE_SECS = 2.2

SINGLE_UNAUDITED_PKGS = frozenset({"bls", "crypto", "jwt", "kzg", "merkle", "quic", "secp256k1", "tls"})
PAIR_UNAUDITED_PKGS = frozenset({("crypto", "awslc"), ("crypto", "openssl"), ("tls", "io"), ("tls", "awslc"), ("tls", "openssl"), ("http", "tls"), ("http", "h3")})
UNAUDITED_CRYPTO_PKGS = SINGLE_UNAUDITED_PKGS | frozenset(
    {
        "crypto.awslc",
        "crypto/awslc",
        "crypto.openssl",
        "crypto/openssl",
        "tls.io",
        "tls/io",
        "tls.awslc",
        "tls/awslc",
        "tls.openssl",
        "tls/openssl",
        "http.tls",
        "http/tls",
        "http.h3",
        "http/h3",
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
TEST_VALUE_FLAGS = frozenset(
    {
        "-k",
        "--tag",
        "--skip-tag",
        "--seed",
        "--seeds",
        "--fuzz",
        "--replay",
        "--trials",
        "--shrink-probes",
        "--engine",
        "--timeout",
        "--slowest",
    }
) | BLOOD_GLOBAL_VALUE_FLAGS
HYPHEN_UNAUDITED_PKGS = frozenset(
    f"{pfx}{pkg}"
    for pfx in ("blood-", "blood_")
    for pkg in (
        SINGLE_UNAUDITED_PKGS
        | frozenset(
            {
                "crypto-awslc",
                "crypto_awslc",
                "crypto.awslc",
                "crypto-openssl",
                "crypto_openssl",
                "crypto.openssl",
                "tls-io",
                "tls_io",
                "tls.io",
                "tls-awslc",
                "tls_awslc",
                "tls.awslc",
                "tls-openssl",
                "tls_openssl",
                "tls.openssl",
                "http-tls",
                "http_tls",
                "http.tls",
                "http-h3",
                "http_h3",
                "http.h3",
            }
        )
    )
)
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
WIN_PKG_PREFIXES = frozenset({"pkg", "http", "tls", "bls", "crypto", "jwt", "kzg", "merkle", "quic", "secp256k1"})
BLOOD_WORD_RE = re.compile(r"\bblood\b")
BLOOD_CMD_RE = re.compile(
    r"\bblood\s+(?:v?\d+\.\d+(?:\.\d+)?|cli|new|check|test|build|run|lint|map|show|profile|bench|pkg|toolchain|rewrite|load|cache|update|daemon|lsp|guide)\b"
)
BLOOD_IDENT_RE = re.compile(
    r"\.blood\b"
    r"|\bblood[-_](?:lang|lint|pkg|std|cli|toolchain|rewrite)\b"
    r"|\bblood_(?:ui|last_trap_code|cdylib_last_trap|alloc|free|thread_enter)[a-z0-9_]*\b"
    r"|\bblood\.pkg\b"
    r"|\b(?:live_view|moved_read_param|region_escape_return|view_escapes|callee_facts)\b"
    r"|\bstd\.(?:slotmap|securemap|orderedmap|btreemap|vecdeque|bitmatrix|worklist|mmaptable|sharedreadwritemap|nonzerou64|nonmaxu64|redacted|soa|jsonschema|sim|perf\.stats|bytes\.(?:bytes|reader|writer|byteset)|tasks\.tasks|sys\.(?:host|memfs|poll|uring|atomicfile|caps_snapshot))\b"
    r"|\b(?:abi\.(?:c|metal|wgsl|hlsl|swift)|bind\.pack)\b"
    r"|\b(?:needs|fails)\s*\{\s*(?:std\.|pkg\.)"
)
BLOOD_MEDICAL_RE = re.compile(
    r"\bblood\s+(?:moon|marathon|netflix|hulu|disney|spotify|movie|series|episode|season|song|album|lyrics|game|novel|book|comic|manga|anime|cast|muscles|cholesterol|panel|donor|donation|pressure|sugar|glucose|count|bank|type|clot|cell|vessel|stream|transfusion|clinic|lab|labs|testosterone|vitamin|oxygen|alcohol|work|results|york|cost|price|fees|brother|brothers|money|oath|pact|line|feud|sport|diamond|orange|red|blue|cold|bad|good|true|first)\b"
)
BLOOD_TEST_MEDICAL_RE = re.compile(
    r"\bblood\s+(?:"
    r"tests?\s+(?:results?|panel|labs?|cholesterol|glucose|sugar|fasting|cost|price|fees)"
    r"|show\s+(?:netflix|hulu|disney|spotify|movie|series|episode|season|song|album|lyrics|game|novel|book|comic|manga|anime|cast)"
    r"|new\s+(?:york|moon|blood|brother|brothers|movie|series|season|episode|book|novel|comic|manga|anime|game|song|album)"
    r")\b"
)
BLOOD_EXTERNAL_WEB_RE = re.compile(
    r"\b(?:release\s+notes|changelog|blog|announcement|roadmap|hacker\s+news|youtube|reddit|discussion)\b"
    r"|github\.com/anomalyco/blood/releases"
    r"|\bissue\s*#\d*"
)
BLOOD_PARTNER_RE = re.compile(
    r"\bstd\.(?!deviation\b|dev\b|err\b|error\b|normal\b|mean\b|var\b|variance\b)[a-z_]"
    r"|\bpkg/[a-z0-9_-]+"
    r"|\b(?:needs|fails)\s*\{"
)
BLOOD_LOCAL_API_RE = re.compile(
    r"\bstd\.(?!deviation\b|dev\b|err\b|error\b|normal\b|mean\b|var\b|variance\b)[a-z_]"
    r"|\bpkg/[a-z0-9_-]+"
    r"|\b(?:needs|fails)\s*\{\s*(?:std\.|pkg\.)"
    r"|\bblood_[a-z0-9_]+\b"
)


def _has_search_cue(query: str, domain: str = "") -> bool:
    ql = query.lower()
    dl = domain.lower()
    has_local_api = (
        ("std." in ql or "pkg/" in ql or "{" in ql or "blood_" in ql)
        and bool(BLOOD_LOCAL_API_RE.search(ql))
    )
    if (BLOOD_EXTERNAL_WEB_RE.search(ql) or BLOOD_EXTERNAL_WEB_RE.search(dl)) and not has_local_api:
        return False
    if "blood-lang" in dl or "anomalyco/blood" in dl:
        return True
    if (
        ".blood" in ql
        or "blood-" in ql
        or "blood_" in ql
        or "blood.pkg" in ql
        or "std." in ql
        or "abi." in ql
        or "bind." in ql
        or "_" in ql
        or "{" in ql
    ) and BLOOD_IDENT_RE.search(ql):
        return True
    if "blood" not in ql:
        return False
    is_medical = bool(BLOOD_MEDICAL_RE.search(ql)) or (
        bool(BLOOD_TEST_MEDICAL_RE.search(ql)) and not has_local_api and "--" not in ql and ".blood" not in ql
    )
    if is_medical:
        return False
    if BLOOD_CMD_RE.search(ql):
        return True
    if (
        ("std." in ql or "pkg/" in ql or "{" in ql)
        and BLOOD_WORD_RE.search(ql)
        and BLOOD_PARTNER_RE.search(ql)
    ):
        return True
    return False


def _has_blood_subseq(text_low: str) -> bool:
    idx = 0
    for ch in "blood":
        pos = text_low.find(ch, idx)
        if pos == -1:
            return False
        idx = pos + 1
    return True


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
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            consumed_step = 1
            for idx in range(1, len(tok)):
                ch = tok[idx]
                if ch == "S":
                    if idx + 1 < len(tok):
                        first = tok[idx + 1 :]
                        tail = _join_shell_tokens(tokens[i + 1 :], windows=False) if i + 1 < n else ""
                        return (f"{first} {tail}" if tail else first), n
                    if i + 1 < n:
                        tail = _join_shell_tokens(tokens[i + 2 :], windows=False) if i + 2 < n else ""
                        return (f"{tokens[i + 1]} {tail}" if tail else tokens[i + 1]), n
                    return None, n
                if f"-{ch}" in value_flags:
                    if idx + 1 >= len(tok):
                        consumed_step = 2
                    break
            i += consumed_step
            continue
        if tok.startswith("--") and "=" in tok:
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
    *,
    stop_on_split_string: bool = False,
) -> str | None:
    """Extract directory argument from `-C DIR` / `--chdir=DIR` / `-D DIR` inside wrapper options."""
    chdir: str | None = None
    short_chdir = {fl for fl in flags if len(fl) == 2 and fl.startswith("-")}
    long_chdir = {fl for fl in flags if fl.startswith("--")}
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
        if tok.startswith("--"):
            for fl in long_chdir:
                if tok.startswith(fl + "="):
                    chdir = tok.split("=", 1)[1]
                    break
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            step = 1
            stop_scan = False
            for idx in range(1, len(tok)):
                ch = tok[idx]
                fl = f"-{ch}"
                if stop_on_split_string and ch == "S":
                    stop_scan = True
                    break
                if fl in short_chdir:
                    if idx + 1 < len(tok):
                        chdir = tok[idx + 1 :]
                    elif i + 1 < end:
                        chdir = tokens[i + 1]
                        step = 2
                    break
                if fl in all_value_flags:
                    if idx + 1 >= len(tok):
                        step = 2
                    break
            if stop_scan:
                break
            i += step
            continue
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


_TOOLCHAIN_ENV_KEYS = frozenset({"BLOOD_TOOLCHAIN"})


def _record_toolchain_env(tok: str, env_overrides: dict[str, str | None]) -> None:
    if "=" in tok and ENV_ASSIGN_RE.match(tok):
        key, val = tok.split("=", 1)
        if key in _TOOLCHAIN_ENV_KEYS:
            env_overrides[key] = val


def _extract_toolchain_env_in_range(
    tokens: list[str],
    start: int,
    end: int,
    value_flags: frozenset[str],
    env_overrides: dict[str, str | None],
) -> None:
    i = start
    while i < end:
        tok = tokens[i]
        if tok == "--":
            break
        if tok in ("-S", "--split-string") or tok.startswith("--split-string=") or (tok.startswith("-S") and len(tok) > 2):
            break
        if ENV_ASSIGN_RE.match(tok):
            _record_toolchain_env(tok, env_overrides)
            i += 1
            continue
        if tok in ("-i", "--ignore-environment"):
            for key in _TOOLCHAIN_ENV_KEYS:
                env_overrides[key] = None
            i += 1
            continue
        if tok in ("-u", "--unset"):
            if i + 1 < end and tokens[i + 1] in _TOOLCHAIN_ENV_KEYS:
                env_overrides[tokens[i + 1]] = None
            i += 2
            continue
        if tok.startswith("--unset="):
            name = tok.split("=", 1)[1]
            if name in _TOOLCHAIN_ENV_KEYS:
                env_overrides[name] = None
            i += 1
            continue
        if len(tok) > 2 and tok.startswith("-u"):
            name = tok[2:]
            if name in _TOOLCHAIN_ENV_KEYS:
                env_overrides[name] = None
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
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 2:
            consumed_next = False
            for idx in range(1, len(tok)):
                ch = tok[idx]
                if ch == "i":
                    for key in _TOOLCHAIN_ENV_KEYS:
                        env_overrides[key] = None
                elif ch == "u":
                    rest = tok[idx + 1 :]
                    if rest:
                        if rest in _TOOLCHAIN_ENV_KEYS:
                            env_overrides[rest] = None
                    elif i + 1 < end:
                        if tokens[i + 1] in _TOOLCHAIN_ENV_KEYS:
                            env_overrides[tokens[i + 1]] = None
                        consumed_next = True
                    break
                elif f"-{ch}" in value_flags:
                    if idx + 1 >= len(tok):
                        consumed_next = True
                    break
                elif ch == "S":
                    return
            i += 2 if consumed_next else 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break


def _extract_command_target(
    tokens: list[str],
    *,
    skip_env_opts: bool = False,
    raw_seg: str | None = None,
    base_cwd: str | None = None,
    base_env: dict[str, str | None] | None = None,
) -> tuple[str, list[str] | str, bool, str | None, dict[str, str | None]] | None:
    """Return (kind, args_or_cmd, preserve_bs, effective_cwd, env_overrides) or None."""
    i = 0
    cmd_cwd = base_cwd
    env_overrides: dict[str, str | None] = dict(base_env) if base_env else {}
    if skip_env_opts:
        split_cmd, next_i = _extract_env_split_or_skip(tokens, 0)
        _extract_toolchain_env_in_range(tokens, 0, next_i, WRAPPER_VALUE_FLAGS["env"], env_overrides)
        env_cd = _extract_chdir_from_wrapper(
            tokens, 0, next_i, ("-C", "--chdir"), WRAPPER_VALUE_FLAGS["env"], stop_on_split_string=True
        )
        if env_cd:
            cmd_cwd = _resolve_dir(env_cd, cmd_cwd)
        if split_cmd is not None:
            return ("env_s", split_cmd, False, cmd_cwd, env_overrides)
        i = next_i
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok in SHELL_KEYWORDS:
            i += 1
            continue
        if ENV_ASSIGN_RE.match(tok):
            _record_toolchain_env(tok, env_overrides)
            i += 1
            continue
        base = tok.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
        if base == "eval":
            j = i + 1
            if j < n and tokens[j] == "--":
                j += 1
            if j < n:
                return ("shell_c", _join_shell_tokens(tokens[j:], windows=False), False, cmd_cwd, env_overrides)
            return None
        if base == "env":
            split_cmd, next_i = _extract_env_split_or_skip(tokens, i + 1)
            _extract_toolchain_env_in_range(tokens, i + 1, next_i, WRAPPER_VALUE_FLAGS["env"], env_overrides)
            env_cd = _extract_chdir_from_wrapper(
                tokens, i + 1, next_i, ("-C", "--chdir"), WRAPPER_VALUE_FLAGS["env"], stop_on_split_string=True
            )
            if env_cd:
                cmd_cwd = _resolve_dir(env_cd, cmd_cwd)
            if split_cmd is not None:
                return ("env_s", split_cmd, False, cmd_cwd, env_overrides)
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
                return ("shell_c", inner, False, cmd_cwd, env_overrides)
            return None
        if base in POWERSHELL_CMDS:
            raw_inner = _extract_raw_win_tail(raw_seg, base, is_powershell=True)
            inner = raw_inner if raw_inner is not None else _extract_powershell_cmd(tokens[i + 1 :])
            if inner is not None:
                return ("shell_c", inner, True, cmd_cwd, env_overrides)
            return None
        if base in CMD_CMDS:
            raw_inner = _extract_raw_win_tail(raw_seg, base, is_powershell=False)
            inner = raw_inner if raw_inner is not None else _extract_cmd_exe_cmd(tokens[i + 1 :])
            if inner is not None:
                return ("shell_c", inner, True, cmd_cwd, env_overrides)
            return None
        if base in ("blood", "blood.exe"):
            return ("blood", tokens[i + 1 :], False, cmd_cwd, env_overrides)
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


def _matches_unaudited_token(tok: str) -> bool:
    return tok in UNAUDITED_CRYPTO_PKGS or tok in HYPHEN_UNAUDITED_PKGS


def _is_unaudited_path(val: str, *, _check_query: bool = True) -> bool:
    raw_low = val.strip().lower().replace("\\", "/")
    # Inspect explicit path-like query parameters (e.g. ?subdir=pkg%2Ftls or ?a=1?path=tls/io)
    # without recursion or false positives on git branch/tag fragments like `csv.git#tls`.
    if _check_query and "?" in raw_low:
        qpart = raw_low.split("?", 1)[1].split("#", 1)[0]
        for pair in re.split(r"[&?]", qpart):
            if "=" in pair:
                k, v = pair.split("=", 1)
                if k in ("subdir", "path", "pkg", "dir", "sub_path", "subpath", "folder", "directory") and v:
                    decoded = _unquote_bounded(v)
                    if _is_unaudited_path(decoded, _check_query=False):
                        return True
    norm = _normalize_pkg_spec(_unquote_bounded(val) if "%" in val else val)
    if not norm:
        return False
    stripped = norm[4:] if norm.startswith("pkg/") else norm
    if stripped in UNAUDITED_CRYPTO_PKGS or stripped in HYPHEN_UNAUDITED_PKGS:
        return True
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts:
        return False
    if _matches_unaudited_token(parts[-1]):
        return True
    if len(parts) >= 2 and (parts[-2], parts[-1]) in PAIR_UNAUDITED_PKGS:
        return True
    if not norm.startswith("/") and len(parts) >= 2 and (parts[0], parts[1]) in PAIR_UNAUDITED_PKGS:
        return True
    for idx, part in enumerate(parts):
        if part == "pkg" and idx + 1 < len(parts):
            if _matches_unaudited_token(parts[idx + 1]):
                return True
            if idx + 2 < len(parts) and (parts[idx + 1], parts[idx + 2]) in PAIR_UNAUDITED_PKGS:
                return True
    return False


def _find_unaudited_pkg(rest: list[str]) -> str | None:
    i = 0
    n = len(rest)
    saw_add = False
    after_double_dash = False
    has_dry_run = False
    first_hit: str | None = None
    pending_path_hit: str | None = None
    while i < n:
        tok = rest[i]
        if not after_double_dash:
            if tok == "--":
                after_double_dash = True
                i += 1
                continue
            if tok == "--dry-run":
                has_dry_run = True
                i += 1
                continue
            if tok == "--path":
                if i + 1 < n and _is_unaudited_path(rest[i + 1]):
                    if saw_add and first_hit is None:
                        first_hit = rest[i + 1]
                    elif not saw_add and pending_path_hit is None:
                        pending_path_hit = rest[i + 1]
                i += 2
                continue
            if tok.startswith("--path="):
                val = tok.split("=", 1)[1]
                if _is_unaudited_path(val):
                    if saw_add and first_hit is None:
                        first_hit = val
                    elif not saw_add and pending_path_hit is None:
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
            if pending_path_hit is not None and first_hit is None:
                first_hit = pending_path_hit
            i += 1
            continue
        if first_hit is None and _is_unaudited_path(tok):
            first_hit = tok
        i += 1
    if has_dry_run:
        return None
    return first_hit


_PROBE_CACHE: object | None = None
_PROBE_FAILED = False


def _load_blood_probe():
    """Lazily load and cache sibling scripts/blood_probe.py without mutating sys.path/sys.modules."""
    global _PROBE_CACHE, _PROBE_FAILED
    if _PROBE_CACHE is not None:
        return _PROBE_CACHE
    if _PROBE_FAILED:
        return None
    try:
        import importlib.util
        from pathlib import Path

        probe_path = Path(__file__).resolve().parent.parent / "scripts" / "blood_probe.py"
        spec = importlib.util.spec_from_file_location("_agy_blood_probe_guard", probe_path)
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


def _remaining_timeout(deadline: float | None, cap: float) -> float:
    if deadline is None:
        return cap
    return max(0.1, min(cap, deadline - time.monotonic()))


def _is_rewrite_pass_enabled(
    pass_name: str,
    cwd: str | None = None,
    env_overrides: dict[str, str | None] | None = None,
    deadline: float | None = None,
) -> bool:
    """Query live `blood rewrite --list`; returns False (fail-safe deny) if missing/failed."""
    import subprocess
    from pathlib import Path

    if deadline is not None and time.monotonic() >= deadline - 0.15:
        return False
    probe = _load_blood_probe()
    if probe is None:
        return False
    try:
        blood_bin = probe.locate_blood()
        if blood_bin is None:
            return False
        cwd_path = Path(cwd) if isinstance(cwd, str) and cwd else None
        merged_env = os.environ.copy()
        if env_overrides:
            for k, v in env_overrides.items():
                if v is None:
                    merged_env.pop(k, None)
                else:
                    merged_env[k] = v
        merged_env["BLOOD_TOOLCHAIN_AUTO"] = "0"
        merged_env["BLOOD_OFFLINE"] = "1"
        proc = subprocess.run(
            [str(blood_bin), "rewrite", "--list"],
            cwd=str(cwd_path) if cwd_path else None,
            env=merged_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_remaining_timeout(deadline, 1.5),
            check=False,
        )
        if proc.returncode != 0:
            return False
        out = "\n".join(part for part in ((proc.stdout or "").strip(), (proc.stderr or "").strip()) if part)
        passes = [
            line.strip()
            for line in out.splitlines()
            if probe.PASS_NAME_RE.match(line.strip())
        ]
        return pass_name in passes
    except Exception:
        return False


def _is_git_tree_dirty(cwd: str | None, deadline: float | None = None) -> bool:
    """Return True if cwd is inside a git repo with modified or untracked files (fails open)."""
    from pathlib import Path

    if not cwd:
        return False
    if deadline is not None and time.monotonic() >= deadline - 0.15:
        return False
    probe = _load_blood_probe()
    if probe is None:
        return False
    try:
        git_timeout = _remaining_timeout(deadline, 0.8)
        try:
            info = probe.inspect_git_status(Path(cwd), timeout=git_timeout)
        except TypeError:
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


def _any_lint_target_dirty(
    effective_cwd: str | None,
    operands: list[str],
    deadline: float | None = None,
) -> bool:
    import glob

    checked: set[str] = set()
    dirs_to_check: list[str] = []
    if effective_cwd:
        dirs_to_check.append(effective_cwd)
    for op in operands:
        resolved = _resolve_dir(op, effective_cwd)
        if not resolved:
            continue
        expanded = glob.glob(resolved) if any(ch in resolved for ch in ("*", "?", "[")) else [resolved]
        for item in expanded:
            if os.path.isdir(item):
                dirs_to_check.append(item)
            elif os.path.isfile(item):
                dirs_to_check.append(os.path.dirname(item))
            else:
                parent = os.path.dirname(item)
                while parent and parent != os.path.dirname(parent) and not os.path.isdir(parent):
                    parent = os.path.dirname(parent)
                if parent and os.path.isdir(parent):
                    dirs_to_check.append(parent)
    for d in dirs_to_check:
        if deadline is not None and time.monotonic() >= deadline - 0.15:
            break
        if d in checked:
            continue
        checked.add(d)
        if _is_git_tree_dirty(d, deadline=deadline):
            return True
    return False


def check_run_command(
    cmd: str,
    _depth: int = 0,
    _preserve_bs: bool = False,
    _cwd: str | None = None,
    _skip_env_opts: bool = False,
    _env_overrides: dict[str, str | None] | None = None,
    _deadline: float | None = None,
) -> dict:
    if _deadline is None:
        _deadline = time.monotonic() + HOOK_DEADLINE_SECS
    if _depth > 5:
        if "blood" in cmd.lower() or _has_obfuscation_chars(cmd):
            return {
                "decision": "ask",
                "reason": "Command nesting exceeds guard inspection depth while referencing `blood`. Confirm running it.",
            }
        return {}
    if len(cmd) > 10240 and not _has_blood_subseq(cmd.lower()):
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
            base_env=_env_overrides,
        )
        if target is None and _preserve_bs and "\\" in seg:
            # On Windows, POSIX shells (Git Bash / MSYS2) still interpret `b\lood` escapes.
            posix_tokens = _tokenize_segment(seg, preserve_bs=False)
            target = _extract_command_target(
                posix_tokens,
                skip_env_opts=(_skip_env_opts and cur_seg_idx == 0),
                raw_seg=seg,
                base_cwd=effective_cwd,
                base_env=_env_overrides,
            )
        if target is None:
            continue
        kind, payload_arg, child_preserve_bs, cmd_cwd, cmd_env = target
        if kind in ("shell_c", "env_s"):
            inner_res = check_run_command(
                str(payload_arg),
                _depth=_depth + 1,
                _preserve_bs=child_preserve_bs,
                _cwd=cmd_cwd,
                _skip_env_opts=(kind == "env_s"),
                _env_overrides=cmd_env or None,
                _deadline=_deadline,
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
            if has_flip_visibility and not _is_rewrite_pass_enabled("flip-visibility", cmd_cwd, cmd_env or None, deadline=_deadline):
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
                        "(`std.crypto`, BLAKE3 in `std.hash`, `bls`, `crypto`, `crypto.awslc`, `crypto.openssl`, `jwt`, `kzg`, "
                        "`merkle`, `secp256k1`, `tls`, `tls.io`, `tls.awslc`, `tls.openssl`, `http.tls`, `quic`, `http.h3`) are unaudited and "
                        "not for production. Confirm adding it."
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
            if has_fix and not has_dry_run and _any_lint_target_dirty(cmd_cwd, lint_operands, deadline=_deadline):
                ask_result = {
                    "decision": "ask",
                    "reason": (
                        "`blood lint --fix` modifies files in place with no built-in clean-tree guard, and the "
                        "git working tree has uncommitted changes. Confirm, commit/stash first, or preview with "
                        "`blood lint --fix --dry-run`."
                    ),
                }
        elif sub == "test" and ask_result is None:
            has_update = False
            test_operands: list[str] = []
            after_dd = False
            j = 0
            while j < len(rest):
                tok = rest[j]
                if not after_dd:
                    if tok == "--":
                        after_dd = True
                        j += 1
                        continue
                    if tok == "--update":
                        has_update = True
                        j += 1
                        continue
                    if tok in TEST_VALUE_FLAGS:
                        j += 2
                        continue
                    if tok.startswith("-"):
                        j += 1
                        continue
                test_operands.append(tok)
                j += 1
            if has_update and _any_lint_target_dirty(cmd_cwd, test_operands, deadline=_deadline):
                ask_result = {
                    "decision": "ask",
                    "reason": (
                        "`blood test --update` rewrites files in place, and the git working tree has "
                        "uncommitted changes. Confirm, or commit/stash changes first."
                    ),
                }

    return ask_result or {}


def _has_blood_root(payload: dict) -> tuple[bool, str]:
    """Lazily detect Blood workspace roots without importing blood_probe on normal calls."""
    import shlex
    import subprocess
    from pathlib import Path

    probe = _load_blood_probe()
    if probe is None:
        return False, ""
    probe_path = Path(__file__).resolve().parent.parent / "scripts" / "blood_probe.py"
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
_PROSE_MANIFEST_FIELDS = frozenset({"desc", "description", "summary", "readme", "homepage", "license", "author"})
_NON_DEP_PATH_FIELDS = _PROSE_MANIFEST_FIELDS | frozenset({"c_sources", "libs", "include_dirs"})
_MANIFEST_PUNCT = frozenset({"{", "}", "[", "]", ":", ","})
_CRITICAL_LINT_NORMS = frozenset({"silentcatch", "emptycatchswallow"})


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


def _find_parent_workspace_blood(manifest_path: str) -> str | None:
    """Return the nearest ancestor `workspace.blood` path above `manifest_path`'s parent, or None."""
    from pathlib import Path

    try:
        p = Path(manifest_path).resolve()
    except OSError:
        p = Path(manifest_path)
    pkg_dir = p.parent
    for anc in pkg_dir.parents:
        ws_file = anc / "workspace.blood"
        try:
            if ws_file.is_file():
                return str(ws_file)
        except OSError:
            continue
    return None


def _has_parent_workspace_blood(manifest_path: str) -> bool:
    """Return True if an ancestor directory above `manifest_path`'s parent contains `workspace.blood`."""
    return _find_parent_workspace_blood(manifest_path) is not None


def _merge_ui_grant(
    grants: dict[tuple[str, str], tuple[bool, set[str]]],
    via_vals: list[str],
    allow_ffi: bool,
    callbacks: set[str],
) -> None:
    if len(via_vals) < 2:
        return
    target = via_vals[-1]
    if target not in ("ui", "ui.app"):
        return
    key = (via_vals[0], target)
    prev_ffi, prev_cbs = grants.get(key, (False, set()))
    grants[key] = (prev_ffi or allow_ffi, prev_cbs | callbacks)


def _extract_ui_grants_from_text(text: str) -> dict[tuple[str, str], tuple[bool, set[str]]]:
    """Extract `Grant` allow_ffi/allow_callbacks entries targeting `ui` or `ui.app`."""
    grants: dict[tuple[str, str], tuple[bool, set[str]]] = {}
    tokens = _tokenize_manifest(text)
    stack: list[dict] = [_new_manifest_frame("root")]
    prev_tok: tuple[str, str] | None = None
    prev_prev_tok: tuple[str, str] | None = None
    for kind, val in tokens:
        top = stack[-1]
        if kind == "PUNCT" and val == ":":
            if prev_tok is not None and prev_tok[0] == "IDENT" and prev_prev_tok != ("OTHER", "."):
                top["field"] = prev_tok[1]
            else:
                top["field"] = None
        elif kind == "PUNCT" and val == "{":
            tag = prev_tok[1] if (prev_tok is not None and prev_tok[0] == "IDENT") else None
            top["field"] = None
            stack.append(_new_manifest_frame("{", tag))
        elif kind == "PUNCT" and val == "[":
            is_grant_via = top["kind"] == "{" and top["tag"] == "Grant" and top["field"] == "via"
            is_allow_callbacks = top["field"] == "allow_callbacks"
            list_field = top["field"]
            top["field"] = None
            stack.append(
                _new_manifest_frame(
                    "[",
                    list_field=list_field,
                    is_grant_via=is_grant_via,
                    is_allow_callbacks=is_allow_callbacks,
                )
            )
        elif kind == "PUNCT" and val == "}":
            if len(stack) > 1 and stack[-1]["kind"] == "{":
                popped = stack.pop()
                if popped["tag"] == "Grant" and len(popped["grant_via_vals"]) >= 2:
                    _merge_ui_grant(
                        grants,
                        popped["grant_via_vals"],
                        popped["has_allow_ffi_true"],
                        popped["allow_callbacks_vals"],
                    )
            stack[-1]["field"] = None
        elif kind == "PUNCT" and val == "]":
            if len(stack) > 1 and stack[-1]["kind"] == "[":
                stack.pop()
            stack[-1]["field"] = None
        elif kind == "STR":
            if top["kind"] == "{" and top["tag"] == "Grant" and top["field"] == "via":
                top["grant_via_vals"].append(val)
            elif top["kind"] == "[" and top["is_grant_via"] and len(stack) >= 2:
                stack[-2]["grant_via_vals"].append(val)
            if top["kind"] == "[" and top["is_allow_callbacks"] and len(stack) >= 2:
                stack[-2]["allow_callbacks_vals"].add(val)
            top["field"] = None
        elif kind == "IDENT":
            if top["kind"] == "{" and top["tag"] == "Grant" and top["field"] == "allow_ffi":
                top["has_allow_ffi_true"] = (val == "true")
            top["field"] = None
        elif kind == "PUNCT" and val == ",":
            top["field"] = None
        else:
            top["field"] = None
        prev_prev_tok = prev_tok
        prev_tok = (kind, val)
    return grants


def _collect_workspace_ui_grants(manifest_path: str) -> dict[tuple[str, str], tuple[bool, set[str]]]:
    ws_path = _find_parent_workspace_blood(manifest_path)
    if not ws_path:
        return {}
    try:
        with open(ws_path, encoding="utf-8", errors="replace") as fh:
            return _extract_ui_grants_from_text(fh.read())
    except OSError:
        return {}


def _unaudited_manifest_ask(base: str, lit: str) -> dict:
    return {
        "decision": "ask",
        "reason": (
            f"Manifest edit to `{base}` references `{lit}` — Blood crypto/TLS packages "
            "(pkg/crypto, pkg/crypto/awslc, pkg/crypto/openssl, pkg/tls, pkg/tls/io, pkg/tls/awslc, pkg/tls/openssl, pkg/http/tls, "
            "pkg/quic, pkg/http/h3, pkg/jwt, pkg/bls, pkg/kzg, pkg/merkle, pkg/secp256k1) are unaudited and not for "
            "production use. Confirm this change?"
        ),
    }


def _new_manifest_frame(
    kind: str,
    tag: str | None = None,
    *,
    list_field: str | None = None,
    is_symbols: bool = False,
    is_grant_via: bool = False,
    is_allow_callbacks: bool = False,
    is_pkg_caps: bool = False,
    is_pkg_test_caps: bool = False,
) -> dict:
    return {
        "kind": kind,
        "tag": tag,
        "field": None,
        "list_field": list_field,
        "pkg_name": None,
        "has_caps": False,
        "caps_vals": set(),
        "has_test_caps": False,
        "test_caps_vals": set(),
        "has_toolchain": False,
        "dep_name": None,
        "has_path_field": False,
        "dep_path_val": None,
        "has_git_field": False,
        "dep_git_val": None,
        "has_url_field": False,
        "dep_url_val": None,
        "dep_source_tag": None,
        "pending_source_dot": False,
        "pending_cap_dot": False,
        "has_allow_ffi_true": False,
        "allow_callbacks_vals": set(),
        "grant_via_vals": [],
        "prev_str": None,
        "is_symbols": is_symbols,
        "is_grant_via": is_grant_via,
        "is_allow_callbacks": is_allow_callbacks,
        "is_pkg_caps": is_pkg_caps,
        "is_pkg_test_caps": is_pkg_test_caps,
    }


def _propagate_dep_overrides(parent: dict, child: dict) -> None:
    if parent["kind"] != "{" or parent["tag"] != "Dep":
        return
    if child["has_path_field"]:
        parent["has_path_field"] = True
        if not parent["dep_path_val"] and child["dep_path_val"]:
            parent["dep_path_val"] = child["dep_path_val"]
    if child["has_git_field"]:
        parent["has_git_field"] = True
        if not parent["dep_git_val"] and child["dep_git_val"]:
            parent["dep_git_val"] = child["dep_git_val"]
    if child["has_url_field"]:
        parent["has_url_field"] = True
        if not parent["dep_url_val"] and child["dep_url_val"]:
            parent["dep_url_val"] = child["dep_url_val"]


def _scan_manifest_findings(
    snip: str,
    base: str,
    *,
    workspace_ui_grants: dict[tuple[str, str], tuple[bool, set[str]]] | None = None,
) -> dict:
    """Walk tokenized manifest snippet once and return structured findings + package metadata."""
    tokens = _tokenize_manifest(snip)
    stack: list[dict] = [_new_manifest_frame("root")]
    findings: dict[tuple, dict] = {}
    packages: list[dict] = []
    collected_deps: list[dict] = []
    collected_grants: list[dict] = []
    local_ui_grants: dict[tuple[str, str], tuple[bool, set[str]]] = {}
    saw_package = False
    package_missing_caps = False
    package_has_toolchain = False
    prev_tok: tuple[str, str] | None = None
    prev_prev_tok: tuple[str, str] | None = None

    def _add_finding(key: tuple, decision: dict) -> None:
        if key not in findings:
            findings[key] = decision

    for kind, val in tokens:
        top = stack[-1]

        if kind == "PUNCT" and val == ":":
            top["pending_source_dot"] = False
            top["pending_cap_dot"] = False
            if prev_tok is not None and prev_tok[0] == "IDENT" and prev_prev_tok != ("OTHER", "."):
                field_name = prev_tok[1]
                top["field"] = field_name
                if top["kind"] == "{" and top["tag"] == "Package":
                    if field_name == "caps":
                        top["has_caps"] = True
                    elif field_name == "test_caps":
                        top["has_test_caps"] = True
                    elif field_name == "toolchain":
                        top["has_toolchain"] = True
                elif top["kind"] == "{" and (
                    top["tag"] == "Dep"
                    or (len(stack) >= 2 and stack[-2]["kind"] == "{" and stack[-2]["tag"] == "Dep")
                ):
                    if field_name == "path":
                        top["has_path_field"] = True
                    elif field_name == "git":
                        top["has_git_field"] = True
                    elif field_name == "url":
                        top["has_url_field"] = True
            else:
                top["field"] = None
            if top["kind"] == "[":
                top["prev_str"] = None
        elif kind == "PUNCT" and val == "{":
            top["pending_source_dot"] = False
            top["pending_cap_dot"] = False
            tag = prev_tok[1] if (prev_tok is not None and prev_tok[0] == "IDENT") else None
            top["field"] = None
            if top["kind"] == "[":
                top["prev_str"] = None
            if tag == "Package":
                saw_package = True
            stack.append(_new_manifest_frame("{", tag))
        elif kind == "PUNCT" and val == "[":
            top["pending_source_dot"] = False
            top["pending_cap_dot"] = False
            list_field = top["field"]
            is_symbols = list_field == "symbols"
            is_grant_via = top["kind"] == "{" and top["tag"] == "Grant" and list_field == "via"
            is_allow_callbacks = list_field == "allow_callbacks"
            is_pkg_caps = top["kind"] == "{" and top["tag"] == "Package" and list_field == "caps"
            is_pkg_test_caps = top["kind"] == "{" and top["tag"] == "Package" and list_field == "test_caps"
            top["field"] = None
            if top["kind"] == "[":
                top["prev_str"] = None
            stack.append(
                _new_manifest_frame(
                    "[",
                    list_field=list_field,
                    is_symbols=is_symbols,
                    is_grant_via=is_grant_via,
                    is_allow_callbacks=is_allow_callbacks,
                    is_pkg_caps=is_pkg_caps,
                    is_pkg_test_caps=is_pkg_test_caps,
                )
            )
        elif kind == "PUNCT" and val == "}":
            top["pending_source_dot"] = False
            top["pending_cap_dot"] = False
            if len(stack) > 1 and stack[-1]["kind"] == "{":
                popped = stack.pop()
                _propagate_dep_overrides(stack[-1], popped)
                if popped["tag"] == "Package":
                    if not popped["has_caps"]:
                        package_missing_caps = True
                    if popped["has_toolchain"]:
                        package_has_toolchain = True
                    packages.append(
                        {
                            "name": popped["pkg_name"],
                            "has_caps": popped["has_caps"],
                            "caps_vals": frozenset(popped["caps_vals"]),
                            "has_test_caps": popped["has_test_caps"],
                            "test_caps_vals": frozenset(popped["test_caps_vals"]),
                            "has_toolchain": popped["has_toolchain"],
                        }
                    )
                elif popped["tag"] == "Grant":
                    collected_grants.append(popped)
                    if len(popped["grant_via_vals"]) >= 2:
                        _merge_ui_grant(
                            local_ui_grants,
                            popped["grant_via_vals"],
                            popped["has_allow_ffi_true"],
                            popped["allow_callbacks_vals"],
                        )
                elif popped["tag"] == "Dep":
                    enc_pkg = next(
                        (f for f in reversed(stack) if f["kind"] == "{" and f["tag"] == "Package"),
                        None,
                    )
                    popped["_pkg_frame"] = enc_pkg
                    collected_deps.append(popped)
            stack[-1]["field"] = None
            if stack[-1]["kind"] == "[":
                stack[-1]["prev_str"] = None
        elif kind == "PUNCT" and val == "]":
            top["pending_source_dot"] = False
            top["pending_cap_dot"] = False
            if len(stack) > 1 and stack[-1]["kind"] == "[":
                stack.pop()
            stack[-1]["field"] = None
            if stack[-1]["kind"] == "[":
                stack[-1]["prev_str"] = None
        elif kind == "STR":
            top["pending_source_dot"] = False
            top["pending_cap_dot"] = False
            cur_field = top["field"]
            eff_field = top.get("list_field") if top["kind"] == "[" else cur_field
            # Check 2: Wildcard or @indirect entry in balanced `symbols: [...]` strictly inside `Ffi { ... }`
            if top["kind"] == "[" and top["is_symbols"] and ("*" in val or val == "@indirect"):
                enclosing = stack[-2] if len(stack) >= 2 else None
                in_ffi = enclosing is not None and (enclosing["kind"] == "root" or enclosing["tag"] == "Ffi")
                if in_ffi:
                    reason = (
                        f"Manifest edit to `{base}` uses wildcard `ffi.symbols` entry `{val}`. "
                        "Prefer an explicit symbol allowlist. Confirm this change?"
                        if "*" in val
                        else (
                            f"Manifest edit to `{base}` enables `{val}` in `ffi.symbols`, which permits "
                            "indirect C calls. Confirm this change?"
                        )
                    )
                    fkey = ("ffi_wildcard_symbol", val) if "*" in val else ("ffi_indirect", val)
                    _add_finding(fkey, {"decision": "ask", "reason": reason})
            if top["kind"] == "[" and top["is_allow_callbacks"]:
                if "*" in val:
                    _add_finding(
                        ("allow_callbacks_wildcard", val),
                        {
                            "decision": "ask",
                            "reason": (
                                f"Manifest edit to `{base}` uses wildcard `allow_callbacks` entry `{val}`. "
                                "Prefer explicit callback names. Confirm this change?"
                            ),
                        },
                    )
                if len(stack) >= 2 and stack[-2]["tag"] in ("Dep", "Grant"):
                    stack[-2]["allow_callbacks_vals"].add(val)
            if top["kind"] == "{" and top["tag"] == "Package" and cur_field == "name":
                top["pkg_name"] = val
            elif top["kind"] == "{" and (
                top["tag"] == "Dep"
                or (len(stack) >= 2 and stack[-2]["kind"] == "{" and stack[-2]["tag"] == "Dep")
            ):
                if top["tag"] == "Dep" and cur_field == "name":
                    top["dep_name"] = val
                elif cur_field == "path":
                    top["has_path_field"] = True
                    top["dep_path_val"] = val
                elif cur_field == "git":
                    top["has_git_field"] = True
                    top["dep_git_val"] = val
                elif cur_field == "url":
                    top["has_url_field"] = True
                    top["dep_url_val"] = val
            elif top["kind"] == "{" and top["tag"] == "Grant" and cur_field == "via":
                top["grant_via_vals"].append(val)

            # Check 1: Unaudited crypto/TLS reference
            check_unaudited = False
            if cur_field in _DEP_VALUE_FIELDS:
                check_unaudited = True
            elif cur_field == "name" and top["kind"] == "{" and top["tag"] == "Dep":
                check_unaudited = True
            elif cur_field == "via" and top["kind"] == "{" and top["tag"] == "Grant":
                check_unaudited = True
            elif (
                (("/" in val) or ("\\" in val))
                and not any(ch.isspace() for ch in val)
                and eff_field not in _NON_DEP_PATH_FIELDS
            ):
                check_unaudited = True

            if check_unaudited and _is_unaudited_path(val):
                _add_finding(("unaudited_ref", val.strip().lower()), _unaudited_manifest_ask(base, val))

            if top["kind"] == "[" and top["is_grant_via"]:
                if len(stack) >= 2 and stack[-2]["tag"] == "Grant":
                    stack[-2]["grant_via_vals"].append(val)
                if _is_unaudited_path(val):
                    _add_finding(("unaudited_ref", val.strip().lower()), _unaudited_manifest_ask(base, val))
                prev_s = top["prev_str"]
                if isinstance(prev_s, str):
                    joined = f"{prev_s}/{val}"
                    if _is_unaudited_path(joined):
                        _add_finding(("unaudited_ref", joined.strip().lower()), _unaudited_manifest_ask(base, joined))
                top["prev_str"] = val
            elif top["kind"] == "[":
                top["prev_str"] = None

            top["field"] = None
        elif kind == "PUNCT" and val == ",":
            top["pending_source_dot"] = False
            top["pending_cap_dot"] = False
            top["field"] = None
            # Keep `prev_str` across commas inside `Grant { via: [...] }` lists.
        elif kind == "IDENT":
            if top["kind"] == "{" and top["tag"] in ("Dep", "Grant"):
                if top["field"] == "allow_ffi":
                    top["has_allow_ffi_true"] = (val == "true")
                elif top["tag"] == "Dep" and top["pending_source_dot"]:
                    top["dep_source_tag"] = f".{val}"
                elif top["tag"] == "Dep" and top["field"] == "source":
                    top["dep_source_tag"] = val
            elif top["kind"] == "[" and top["pending_cap_dot"] and len(stack) >= 2:
                if top["is_pkg_caps"]:
                    stack[-2]["caps_vals"].add(f".{val}")
                elif top["is_pkg_test_caps"]:
                    stack[-2]["test_caps_vals"].add(f".{val}")
            top["pending_source_dot"] = False
            top["pending_cap_dot"] = False
            top["field"] = None
            if top["kind"] == "[":
                top["prev_str"] = None
        elif kind == "OTHER" and val == ".":
            if top["kind"] == "{" and top["tag"] == "Dep" and top["field"] == "source":
                top["pending_source_dot"] = True
            elif top["kind"] == "[" and (top["is_pkg_caps"] or top["is_pkg_test_caps"]):
                top["pending_cap_dot"] = True
            else:
                top["pending_source_dot"] = False
                top["pending_cap_dot"] = False
            top["field"] = None
        else:
            top["pending_source_dot"] = False
            top["pending_cap_dot"] = False
            top["field"] = None
            if top["kind"] == "[":
                top["prev_str"] = None

        prev_prev_tok = prev_tok
        prev_tok = (kind, val)

    for idx in range(len(stack) - 1, 0, -1):
        frame = stack[idx]
        _propagate_dep_overrides(stack[idx - 1], frame)
        if frame["kind"] == "{" and frame["tag"] == "Package":
            if not frame["has_caps"]:
                package_missing_caps = True
            if frame["has_toolchain"]:
                package_has_toolchain = True
            packages.append(
                {
                    "name": frame["pkg_name"],
                    "has_caps": frame["has_caps"],
                    "caps_vals": frozenset(frame["caps_vals"]),
                    "has_test_caps": frame["has_test_caps"],
                    "test_caps_vals": frozenset(frame["test_caps_vals"]),
                    "has_toolchain": frame["has_toolchain"],
                }
            )
        elif frame["kind"] == "{" and frame["tag"] == "Grant":
            collected_grants.append(frame)
        elif frame["kind"] == "{" and frame["tag"] == "Dep":
            enc_pkg = next(
                (f for f in reversed(stack[:idx]) if f["kind"] == "{" and f["tag"] == "Package"),
                None,
            )
            frame["_pkg_frame"] = enc_pkg
            collected_deps.append(frame)

    ws_grants = workspace_ui_grants or {}
    allow_ffi_counts: dict[tuple[str, str, str, str], int] = {}

    for grant in collected_grants:
        if not grant["has_allow_ffi_true"]:
            continue
        via_vals = grant["grant_via_vals"]
        is_valid_ui_grant = len(via_vals) >= 2 and via_vals[-1] in ("ui", "ui.app")
        if not is_valid_ui_grant:
            label = "/".join(via_vals) if via_vals else "<empty>"
            ckey = ("grant", label, "", "")
            cnt = allow_ffi_counts.get(ckey, 0) + 1
            allow_ffi_counts[ckey] = cnt
            _add_finding(
                ("dep_allow_ffi", "grant", label, "", "", cnt),
                {
                    "decision": "ask",
                    "reason": (
                        f"Manifest edit to `{base}` enables `allow_ffi: true` in `Grant` "
                        f"for `{label}`. Confirm granting FFI access?"
                    ),
                },
            )

    for dep in collected_deps:
        dep_name = dep["dep_name"]
        has_override = dep["has_path_field"] or dep["has_git_field"] or dep["has_url_field"]
        is_official_blood_ui = (
            dep_name in ("ui", "ui.app")
            and dep["dep_source_tag"] == ".Blood"
            and not has_override
        )
        is_local_path = dep["dep_source_tag"] == ".Path" or (
            dep["dep_source_tag"] is None and dep["has_path_field"]
        )
        if dep["has_allow_ffi_true"] and not is_official_blood_ui:
            label = dep_name or "<unnamed>"
            source_key = dep["dep_source_tag"] or ""
            override_key = dep["dep_path_val"] or dep["dep_git_val"] or dep["dep_url_val"] or ""
            ckey = ("dep", label, source_key, override_key)
            cnt = allow_ffi_counts.get(ckey, 0) + 1
            allow_ffi_counts[ckey] = cnt
            _add_finding(
                ("dep_allow_ffi", "dep", label, source_key, override_key, cnt),
                {
                    "decision": "ask",
                    "reason": (
                        f"Manifest edit to `{base}` enables `allow_ffi: true` on dependency `{label}`. "
                        "Confirm granting FFI access?"
                    ),
                },
            )
        if is_local_path:
            continue
        if dep_name in ("ui", "ui.app"):
            pkg_frame = dep.get("_pkg_frame")
            owner_pkg_name = pkg_frame["pkg_name"] if pkg_frame is not None else None
            if owner_pkg_name:
                gkey = (owner_pkg_name, dep_name)
                ws_ffi, ws_cbs = ws_grants.get(gkey, (False, set()))
                loc_ffi, loc_cbs = local_ui_grants.get(gkey, (False, set()))
            else:
                ws_ffi, ws_cbs = (False, set())
                loc_ffi, loc_cbs = (False, set())
            has_ffi = dep["has_allow_ffi_true"] or ws_ffi or loc_ffi
            all_cbs = dep["allow_callbacks_vals"] | ws_cbs | loc_cbs
            if dep_name == "ui":
                if not has_ffi:
                    _add_finding(
                        ("ui_missing_allow_ffi", "ui"),
                        {
                            "decision": "ask",
                            "reason": (
                                f'Manifest edit to `{base}` declares `Dep {{ name: "ui" }}` missing '
                                "`allow_ffi: true`. Confirm this change?"
                            ),
                        },
                    )
                if "blood_ui_live_relayout_cb" not in all_cbs:
                    _add_finding(
                        ("ui_missing_callback", "ui"),
                        {
                            "decision": "ask",
                            "reason": (
                                f'Manifest edit to `{base}` declares `Dep {{ name: "ui" }}` missing '
                                '`allow_callbacks: ["blood_ui_live_relayout_cb"]`. Confirm this change?'
                            ),
                        },
                    )
            elif not has_ffi:
                _add_finding(
                    ("ui_missing_allow_ffi", "ui.app"),
                    {
                        "decision": "ask",
                        "reason": (
                            f'Manifest edit to `{base}` declares `Dep {{ name: "ui.app" }}` missing '
                            "`allow_ffi: true`. Confirm this change?"
                        ),
                    },
                )

    return {
        "findings": findings,
        "saw_package": saw_package,
        "packages": packages,
        "package_missing_caps": package_missing_caps,
        "package_has_toolchain": package_has_toolchain,
    }


def _scan_manifest_snippet(snip: str, base: str) -> tuple[dict | None, bool, bool, bool]:
    """Walk tokenized manifest snippet once.

    Returns `(ask_decision_or_none, saw_package, package_missing_caps, package_has_toolchain)`.
    """
    res = _scan_manifest_findings(snip, base)
    first_decision = next(iter(res["findings"].values()), None)
    return first_decision, res["saw_package"], res["package_missing_caps"], res["package_has_toolchain"]


def _reconstruct_edit_text(target_path: str, args: dict) -> str | None:
    """Simulate applying edit_file Target/Replacement or Edits atomically to the original file."""
    if not os.path.isfile(target_path):
        return None
    try:
        with open(target_path, encoding="utf-8", errors="replace") as fh:
            orig_text = fh.read()
    except OSError:
        return None
    edits = args.get("Edits")
    tgt_top = args.get("Target")
    if isinstance(edits, list) and len(edits) > 0:
        edit_items = edits
    elif isinstance(tgt_top, str) and tgt_top:
        edit_items = [{"Target": tgt_top, "Replacement": args.get("Replacement")}]
    elif isinstance(edits, list):
        return None
    else:
        edit_items = [{"Target": tgt_top, "Replacement": args.get("Replacement")}]
    if not edit_items:
        return None

    spans: list[tuple[int, int, str]] = []
    for item in edit_items:
        if not isinstance(item, dict):
            return None
        tgt = item.get("Target")
        repl = item.get("Replacement")
        if not isinstance(tgt, str) or not tgt or not isinstance(repl, str):
            return None
        pos = 0
        matched = False
        tgt_len = len(tgt)
        while True:
            idx = orig_text.find(tgt, pos)
            if idx == -1:
                break
            spans.append((idx, idx + tgt_len, repl))
            matched = True
            pos = idx + tgt_len
        if not matched:
            return None

    if not spans:
        return None
    spans.sort(key=lambda s: (s[0], s[1]))
    for idx in range(1, len(spans)):
        if spans[idx][0] < spans[idx - 1][1]:
            return None

    parts: list[str] = []
    cursor = 0
    for start, end, repl in spans:
        parts.append(orig_text[cursor:start])
        parts.append(repl)
        cursor = end
    parts.append(orig_text[cursor:])
    return "".join(parts)


def _strip_jsonc_comments(text: str) -> str:
    """Strip // and /* */ comments and trailing commas outside double-quoted JSON strings."""
    no_comments: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            no_comments.append(ch)
            if ch == "\\" and i + 1 < n:
                no_comments.append(text[i + 1])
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
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            if nl == -1:
                break
            no_comments.append("\n")
            i = nl + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end_c = text.find("*/", i + 2)
            if end_c == -1:
                break
            no_comments.append(" ")
            i = end_c + 2
            continue
        no_comments.append(ch)
        i += 1

    stripped = "".join(no_comments)
    out: list[str] = []
    i = 0
    n = len(stripped)
    in_str = False
    while i < n:
        ch = stripped[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(stripped[i + 1])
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
            while j < n and stripped[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < n and stripped[j] in ("}", "]"):
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _read_json_string(text: str, start: int) -> tuple[str | None, int]:
    """Read a double-quoted JSON string starting at `start`, returning (value, next_index)."""
    n = len(text)
    if start >= n or text[start] != '"':
        return None, start
    i = start + 1
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            raw = text[start : i + 1]
            try:
                val = json.loads(raw)
                return (val if isinstance(val, str) else raw[1:-1]), i + 1
            except ValueError:
                return raw[1:-1], i + 1
        i += 1
    return None, n


def _norm_lint_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _find_suppressed_critical_lints(text: str) -> list[str]:
    """Return offending lint names if JSON/JSONC (or partial snippet) allows critical soundness lints."""
    hits: list[str] = []

    def _walk(obj: object) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(k, str) and k.lower() == "allow":
                    if isinstance(v, list):
                        for item in v:
                            if isinstance(item, str) and _norm_lint_name(item) in _CRITICAL_LINT_NORMS:
                                hits.append(item)
                    elif isinstance(v, str) and _norm_lint_name(v) in _CRITICAL_LINT_NORMS:
                        hits.append(v)
                    elif isinstance(v, dict):
                        for item in v:
                            if isinstance(item, str) and _norm_lint_name(item) in _CRITICAL_LINT_NORMS:
                                hits.append(item)
                _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    cleaned = _strip_jsonc_comments(text)
    try:
        parsed = json.loads(cleaned)
    except ValueError:
        i = 0
        n = len(cleaned)
        while i < n:
            if cleaned[i] != '"':
                i += 1
                continue
            key, next_i = _read_json_string(cleaned, i)
            if key is None:
                break
            i = next_i
            if key.lower() != "allow":
                continue
            j = i
            while j < n and cleaned[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j >= n or cleaned[j] != ":":
                continue
            j += 1
            while j < n and cleaned[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j >= n:
                break
            if cleaned[j] == '"':
                val, j = _read_json_string(cleaned, j)
                if val is not None and _norm_lint_name(val) in _CRITICAL_LINT_NORMS:
                    hits.append(val)
                i = j
            elif cleaned[j] == "[":
                depth = 1
                j += 1
                while j < n and depth > 0:
                    ch = cleaned[j]
                    if ch == '"':
                        val, j = _read_json_string(cleaned, j)
                        if val is None:
                            break
                        if depth == 1 and _norm_lint_name(val) in _CRITICAL_LINT_NORMS:
                            hits.append(val)
                        continue
                    if ch == "[":
                        depth += 1
                    elif ch == "]":
                        depth -= 1
                    j += 1
                i = j
            elif cleaned[j] == "{":
                depth = 1
                expect_key = True
                j += 1
                while j < n and depth > 0:
                    ch = cleaned[j]
                    if ch in (" ", "\t", "\r", "\n"):
                        j += 1
                        continue
                    if ch == '"':
                        val, j = _read_json_string(cleaned, j)
                        if val is None:
                            break
                        if depth == 1 and expect_key:
                            k = j
                            while k < n and cleaned[k] in (" ", "\t", "\r", "\n"):
                                k += 1
                            if k < n and cleaned[k] == ":":
                                if _norm_lint_name(val) in _CRITICAL_LINT_NORMS:
                                    hits.append(val)
                                expect_key = False
                        continue
                    if ch == "," and depth == 1:
                        expect_key = True
                    elif ch in ("{", "["):
                        depth += 1
                    elif ch in ("}", "]"):
                        depth -= 1
                    j += 1
                i = j
        return hits
    _walk(parsed)
    return hits


def _find_suppressed_critical_lint(text: str) -> str | None:
    """Return the offending lint name if JSON/JSONC (or partial snippet) allows critical soundness lints."""
    hits = _find_suppressed_critical_lints(text)
    return hits[0] if hits else None


def check_manifest_edit(tool_name: str, args: dict, payload: dict) -> dict:
    """Guard direct write_file/edit_file edits to package.blood, workspace.blood, and blood-lint.json."""
    raw_path = args.get("Path") if isinstance(args.get("Path"), str) else args.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        return {}
    base = re.split(r"[/\\]", raw_path.strip().rstrip("/\\"))[-1].lower()
    if base not in ("package.blood", "workspace.blood", "blood-lint.json"):
        return {}

    snippets: list[str] = []
    is_full_write = False
    if tool_name == "write_file":
        content = args.get("Content")
        if isinstance(content, str):
            snippets.append(content)
        is_full_write = not bool(args.get("Append"))
    elif tool_name == "edit_file":
        edits = args.get("Edits")
        if isinstance(edits, list) and len(edits) > 0:
            for item in edits:
                if isinstance(item, dict) and isinstance(item.get("Replacement"), str):
                    snippets.append(item["Replacement"])
        else:
            repl = args.get("Replacement")
            if isinstance(repl, str):
                snippets.append(repl)
    if not snippets:
        return {}

    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
    target_for_walk = raw_path.strip()
    if cwd and not os.path.isabs(target_for_walk):
        target_for_walk = os.path.join(cwd, target_for_walk)

    orig_text: str | None = None
    reconstructed: str | None = None
    if os.path.isfile(target_for_walk) and (tool_name == "edit_file" or (tool_name == "write_file" and is_full_write)):
        try:
            with open(target_for_walk, encoding="utf-8", errors="replace") as fh:
                orig_text = fh.read()
        except OSError:
            orig_text = None
        if orig_text is not None:
            reconstructed = _reconstruct_edit_text(target_for_walk, args) if tool_name == "edit_file" else snippets[0]

    if base == "blood-lint.json":
        if tool_name == "edit_file" and orig_text is not None and reconstructed is not None:
            orig_norms = {_norm_lint_name(h) for h in _find_suppressed_critical_lints(orig_text)}
            for hit in _find_suppressed_critical_lints(reconstructed):
                if _norm_lint_name(hit) not in orig_norms:
                    return {
                        "decision": "ask",
                        "reason": (
                            f"Editing `blood-lint.json` allows `{hit}`, which suppresses an "
                            "error-swallowing soundness lint (`silent_catch` / `empty_catch_swallow`). "
                            "Confirm this change?"
                        ),
                    }
            return {}
        for text in snippets:
            hit = _find_suppressed_critical_lint(text)
            if hit is not None:
                return {
                    "decision": "ask",
                    "reason": (
                        f"Editing `blood-lint.json` allows `{hit}`, which suppresses an "
                        "error-swallowing soundness lint (`silent_catch` / `empty_catch_swallow`). "
                        "Confirm this change?"
                    ),
                }
        return {}

    is_member_ws: bool | None = None

    def _check_is_member_ws() -> bool:
        nonlocal is_member_ws
        if is_member_ws is None:
            is_member_ws = base == "package.blood" and _has_parent_workspace_blood(target_for_walk)
        return is_member_ws

    ws_ui_grants = _collect_workspace_ui_grants(target_for_walk) if base == "package.blood" else {}

    if orig_text is not None and reconstructed is not None:
        orig_res = _scan_manifest_findings(orig_text, base, workspace_ui_grants=ws_ui_grants)
        new_res = _scan_manifest_findings(reconstructed, base, workspace_ui_grants=ws_ui_grants)
        for key, decision in new_res["findings"].items():
            if key not in orig_res["findings"]:
                return decision
        if (
            base == "package.blood"
            and new_res["package_has_toolchain"]
            and (not orig_res["package_has_toolchain"] or (tool_name == "write_file" and is_full_write))
            and _check_is_member_ws()
        ):
            return {
                "decision": "ask",
                "reason": (
                    "Workspace member `package.blood` declares `toolchain:`, which is root-only "
                    "and rejected by Blood. Hoist `toolchain:` to `workspace.blood` or confirm."
                ),
            }
        if base == "package.blood" and new_res["packages"]:
            for orig_pkg, new_pkg in zip(orig_res["packages"], new_res["packages"]):
                if orig_pkg["has_caps"] and not new_pkg["has_caps"]:
                    return {
                        "decision": "ask",
                        "reason": (
                            "Editing `package.blood` removes the explicit `caps:` field, which "
                            "grants ALL host capabilities by default. Confirm this change?"
                        ),
                    }
                if (
                    tool_name == "write_file"
                    and is_full_write
                    and not new_pkg["has_caps"]
                    and _check_is_member_ws()
                ):
                    return {
                        "decision": "ask",
                        "reason": (
                            "Writing workspace member `package.blood` without an explicit `caps:` field "
                            "grants ALL host capabilities by default (even under a caller with `caps: []`). "
                            "Add `caps: []` (or minimal explicit caps) or confirm."
                        ),
                    }
                if orig_pkg["has_caps"] and new_pkg["has_caps"]:
                    added_caps = sorted(new_pkg["caps_vals"] - orig_pkg["caps_vals"])
                    if added_caps:
                        return {
                            "decision": "ask",
                            "reason": (
                                f"Editing `{base}` broadens `caps:` by adding {', '.join(added_caps)}. "
                                "Confirm granting these host capabilities?"
                            ),
                        }
                added_tcaps = sorted(new_pkg["test_caps_vals"] - orig_pkg["test_caps_vals"])
                if added_tcaps:
                    return {
                        "decision": "ask",
                        "reason": (
                            f"Editing `{base}` broadens `test_caps:` by adding {', '.join(added_tcaps)}. "
                            "Confirm granting these test capabilities?"
                        ),
                    }
            if len(new_res["packages"]) > len(orig_res["packages"]):
                added_pkgs = new_res["packages"][len(orig_res["packages"]):]
                if any(not pkg["has_caps"] for pkg in added_pkgs) and _check_is_member_ws():
                    return {
                        "decision": "ask",
                        "reason": (
                            "Editing workspace member `package.blood` adds a `Package` block without an "
                            "explicit `caps:` field, which grants ALL host capabilities by default. "
                            "Add `caps: []` (or minimal explicit caps) or confirm."
                        ),
                    }
                for pkg in added_pkgs:
                    if pkg["test_caps_vals"]:
                        added_tcaps = sorted(pkg["test_caps_vals"])
                        return {
                            "decision": "ask",
                            "reason": (
                                f"Editing `{base}` adds a `Package` block with `test_caps:` granting "
                                f"{', '.join(added_tcaps)}. Confirm granting these test capabilities?"
                            ),
                        }
        return {}

    for snip in snippets:
        res = _scan_manifest_findings(snip, base, workspace_ui_grants=ws_ui_grants)
        first_decision = next(iter(res["findings"].values()), None)
        if first_decision is not None:
            return first_decision
        if base == "package.blood" and res["package_has_toolchain"] and _check_is_member_ws():
            return {
                "decision": "ask",
                "reason": (
                    "Workspace member `package.blood` declares `toolchain:`, which is root-only "
                    "and rejected by Blood. Hoist `toolchain:` to `workspace.blood` or confirm."
                ),
            }
        # 3. Full write of a workspace member `package.blood` omitting depth-1 `caps:`
        if is_full_write and base == "package.blood" and res["saw_package"] and res["package_missing_caps"] and _check_is_member_ws():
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
        cmd_low = cmd.lower()
        if len(cmd) > 10240:
            if not _has_blood_subseq(cmd_low):
                return {}
        elif "blood" not in cmd_low and not _has_obfuscation_chars(cmd):
            return {}
        cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
        return check_run_command(cmd, _preserve_bs=(os.name == "nt"), _cwd=cwd)

    if name == "search_web":
        query = args.get("query")
        domain = args.get("domain")
        q_str = query if isinstance(query, str) else ""
        d_str = domain if isinstance(domain, str) else ""
        if not _has_search_cue(q_str, d_str):
            return {}
        return check_search_web(q_str, payload)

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

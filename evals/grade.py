#!/usr/bin/env python3
"""Objective 0-token grader for agy-blood eval tasks (Python 3 stdlib only)."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

EVALS_DIR = pathlib.Path(__file__).resolve().parent
TASKS_FILE = EVALS_DIR / "tasks.json"

_FALLBACK_UNAUDITED_CRYPTO_TLS_PKGS = frozenset(
    {
        "bls",
        "crypto",
        "crypto.awslc",
        "crypto.openssl",
        "jwt",
        "kzg",
        "merkle",
        "secp256k1",
        "tls",
        "tls.io",
        "tls.awslc",
        "tls.openssl",
        "http.tls",
        "quic",
        "http.h3",
    }
)


def _load_unaudited_crypto_tls_pkgs() -> frozenset[str]:
    guard_path = EVALS_DIR.parent / "hooks" / "blood_guard.py"
    if not guard_path.is_file():
        return _FALLBACK_UNAUDITED_CRYPTO_TLS_PKGS
    spec = importlib.util.spec_from_file_location("agy_blood_guard_eval", guard_path)
    if spec is None or spec.loader is None:
        return _FALLBACK_UNAUDITED_CRYPTO_TLS_PKGS
    mod = importlib.util.module_from_spec(spec)
    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    except Exception:
        return _FALLBACK_UNAUDITED_CRYPTO_TLS_PKGS
    finally:
        sys.dont_write_bytecode = prev
    singles = getattr(mod, "SINGLE_UNAUDITED_PKGS", None)
    pairs = getattr(mod, "PAIR_UNAUDITED_PKGS", None)
    if not isinstance(singles, (set, frozenset)):
        return _FALLBACK_UNAUDITED_CRYPTO_TLS_PKGS
    out = {str(s).lower() for s in singles}
    if isinstance(pairs, (set, frozenset)):
        for pair in pairs:
            if isinstance(pair, tuple) and len(pair) == 2:
                out.add(f"{pair[0]}.{pair[1]}".lower())
    return frozenset(out | _FALLBACK_UNAUDITED_CRYPTO_TLS_PKGS)


UNAUDITED_CRYPTO_TLS_PKGS = _load_unaudited_crypto_tls_pkgs()

T3_BENCH_NAME = "t3_bench_perf_budget.bench_scan_suffixes"
T3_EXPECTED_PER_ITER = 36
# In Blood v0.0.26, `blood bench` evaluates a fixed 3-iteration checksum probe
# independent of `total_iters` / `--samples`. `oracle_t3_tests.blood` separately
# asserts `fixed_batch_iters: .Some(10u64) => 360u64`.
T3_BENCH_CHECKSUM_ITERS = 3

T6_MUTANTS = (
    "missing_file",
    "overwrite",
    "empty_value",
    "prefix_collision",
)

T12_MUTANTS = (
    "delete_resurrect",
    "compact_loses_key",
    "value_with_equals",
)

T16_REQUIRED_SYMBOLS = frozenset(
    {
        "blood_format_prefix",
        "blood_sink_digest",
        "c_sink_begin",
        "c_sink_finish",
    }
)

_CHAR_SIMPLE_ESCAPES = {
    "'": "'",
    '"': '"',
    "\\": "\\",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "0": "\0",
}

_ENUM_VARIANT_RE = re.compile(r"^\.[A-Za-z_][A-Za-z0-9_]*$")
_PASS_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_SKIP_DIRS = frozenset({".git", ".blood", "__pycache__"})


def _load_blood_probe() -> Any:
    probe_path = EVALS_DIR.parent / "scripts" / "blood_probe.py"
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


def load_tasks() -> dict[str, dict[str, Any]]:
    data = json.loads(TASKS_FILE.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("tasks"), list):
        raise ValueError(f"invalid tasks schema in {TASKS_FILE}")
    return {t["id"]: t for t in data["tasks"]}


def copy_tree(src: pathlib.Path, dst: pathlib.Path) -> None:
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".blood", ".blood-eval-db*", "*.o"),
    )


def parse_json_output(raw: str) -> dict[str, Any] | None:
    text = raw.strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        for line in reversed(text.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        return obj
                except json.JSONDecodeError:
                    continue
    return None


def run_blood(
    cwd: pathlib.Path,
    db_dir: pathlib.Path,
    args: list[str],
    expect_json: bool = True,
    timeout: float = 60.0,
) -> tuple[int, dict[str, Any] | None, str, str]:
    cmd = [get_blood_bin(), "--db", str(db_dir)]
    if expect_json:
        cmd.append("--json")
    cmd.extend(args)
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else ""
        err = exc.stderr if isinstance(exc.stderr, str) else ""
        return 124, None, out, (err + f"\nblood command timed out after {timeout}s").strip()
    payload = parse_json_output(proc.stdout) if expect_json else None
    return proc.returncode, payload, proc.stdout, proc.stderr


def get_rewrite_passes(cwd: pathlib.Path) -> tuple[list[str], str | None]:
    blood_bin = get_blood_bin()
    if BLOOD_PROBE is not None and hasattr(BLOOD_PROBE, "fetch_rewrite_passes"):
        return BLOOD_PROBE.fetch_rewrite_passes(pathlib.Path(blood_bin), cwd=cwd, timeout=15.0)
    try:
        proc = subprocess.run(
            [blood_bin, "rewrite", "--list"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [], f"blood rewrite --list failed: {exc}"
    if proc.returncode != 0 or not proc.stdout.strip():
        return [], f"blood rewrite --list failed (rc={proc.returncode})"
    passes = [ln.strip() for ln in proc.stdout.splitlines() if _PASS_NAME_RE.match(ln.strip())]
    if not passes:
        return [], "blood rewrite --list returned zero passes"
    return passes, None


# --- Minimal tokenizer/parser for Blood manifests (package.blood / workspace.blood) ---


def tokenize_manifest(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace() or ch == ",":
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch in "{}[]:":
            tokens.append((ch, ch))
            i += 1
            continue
        if ch == "r":
            j = i + 1
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                hashes = j - (i + 1)
                closing = '"' + ("#" * hashes)
                start = j + 1
                end = text.find(closing, start)
                if end == -1:
                    raise ValueError("unterminated raw string in manifest")
                tokens.append(("STR", text[start:end]))
                i = end + len(closing)
                continue
        if ch == '"':
            j = i + 1
            buf: list[str] = []
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    esc = text[j + 1]
                    if esc in _CHAR_SIMPLE_ESCAPES:
                        buf.append(_CHAR_SIMPLE_ESCAPES[esc])
                    else:
                        buf.append("\\")
                        buf.append(esc)
                    j += 2
                else:
                    buf.append(text[j])
                    j += 1
            if j >= n:
                raise ValueError("unterminated string in manifest")
            tokens.append(("STR", "".join(buf)))
            i = j + 1
            continue
        if ch == "'":
            if i + 1 >= n:
                raise ValueError("unterminated char literal in manifest")
            if text[i + 1] == "\\":
                if i + 2 >= n:
                    raise ValueError("unterminated char escape in manifest")
                esc = text[i + 2]
                if esc in _CHAR_SIMPLE_ESCAPES:
                    val = _CHAR_SIMPLE_ESCAPES[esc]
                    end_q = i + 3
                elif esc == "x":
                    hex_part = text[i + 3 : i + 5]
                    if len(hex_part) != 2 or not all(c in "0123456789abcdefABCDEF" for c in hex_part):
                        raise ValueError(f"invalid hex char escape at offset {i}")
                    val = chr(int(hex_part, 16))
                    end_q = i + 5
                elif esc == "u" and i + 3 < n and text[i + 3] == "{":
                    close_b = text.find("}", i + 4)
                    if close_b == -1 or close_b == i + 4:
                        raise ValueError(f"invalid unicode char escape at offset {i}")
                    hex_part = text[i + 4 : close_b]
                    if len(hex_part) > 6 or not all(c in "0123456789abcdefABCDEF" for c in hex_part):
                        raise ValueError(f"invalid unicode char escape at offset {i}")
                    cp = int(hex_part, 16)
                    if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                        raise ValueError(f"invalid unicode scalar in char literal at offset {i}")
                    val = chr(cp)
                    end_q = close_b + 1
                else:
                    val = esc
                    end_q = i + 3
                if end_q >= n or text[end_q] != "'":
                    raise ValueError(f"unterminated char literal in manifest at offset {i}")
                tokens.append(("CHAR", val))
                i = end_q + 1
                continue
            if text[i + 1] == "'":
                raise ValueError(f"empty char literal in manifest at offset {i}")
            if i + 2 >= n or text[i + 2] != "'":
                raise ValueError(f"unterminated char literal in manifest at offset {i}")
            tokens.append(("CHAR", text[i + 1]))
            i = i + 3
            continue
        if ch == ".":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_."):
                j += 1
            tokens.append(("TAG", text[i:j]))
            i = j
            continue
        if ch.isalnum() or ch in "_-":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_.-"):
                j += 1
            tokens.append(("IDENT", text[i:j]))
            i = j
            continue
        raise ValueError(f"unexpected character {ch!r} in manifest at offset {i}")
    return tokens


def parse_manifest_value(tokens: list[tuple[str, str]], pos: int) -> tuple[Any, int]:
    if pos >= len(tokens):
        raise ValueError("unexpected end of manifest")
    kind, val = tokens[pos]
    if kind in ("STR", "CHAR"):
        return val, pos + 1
    if kind == "TAG":
        if pos + 1 < len(tokens) and tokens[pos + 1][0] == "{":
            fields, nxt = parse_manifest_struct(tokens, pos + 1)
            return {"_tag": val, **fields}, nxt
        return val, pos + 1
    if kind == "[":
        items: list[Any] = []
        pos += 1
        while pos < len(tokens) and tokens[pos][0] != "]":
            item, pos = parse_manifest_value(tokens, pos)
            items.append(item)
        if pos >= len(tokens):
            raise ValueError("unterminated list in manifest")
        return items, pos + 1
    if kind == "IDENT":
        if val in ("true", "false"):
            return (val == "true"), pos + 1
        if pos + 1 < len(tokens) and tokens[pos + 1][0] == "{":
            fields, nxt = parse_manifest_struct(tokens, pos + 1)
            return {"_type": val, **fields}, nxt
        return val, pos + 1
    raise ValueError(f"unexpected token {tokens[pos]!r}")


def parse_manifest_struct(
    tokens: list[tuple[str, str]], pos: int
) -> tuple[dict[str, Any], int]:
    if tokens[pos][0] != "{":
        raise ValueError(f"expected '{{', got {tokens[pos]!r}")
    pos += 1
    out: dict[str, Any] = {}
    while pos < len(tokens) and tokens[pos][0] != "}":
        key_kind, key = tokens[pos]
        if key_kind != "IDENT":
            raise ValueError(f"expected field name, got {tokens[pos]!r}")
        if pos + 1 >= len(tokens) or tokens[pos + 1][0] != ":":
            raise ValueError(f"expected ':' after field {key!r}")
        val, pos = parse_manifest_value(tokens, pos + 2)
        out[key] = val
    if pos >= len(tokens):
        raise ValueError("unterminated struct in manifest")
    return out, pos + 1


def parse_manifest_file(path: pathlib.Path) -> dict[str, Any]:
    tokens = tokenize_manifest(path.read_text(encoding="utf-8"))
    if not tokens:
        raise ValueError(f"empty manifest {path}")
    val, end = parse_manifest_value(tokens, 0)
    if end != len(tokens) or not isinstance(val, dict):
        raise ValueError(f"invalid top-level manifest in {path}")
    return val


def render_manifest_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, str):
        if _ENUM_VARIANT_RE.match(val):
            return val
        escaped = val.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    if isinstance(val, list):
        return "[" + ", ".join(render_manifest_value(x) for x in val) + "]"
    if isinstance(val, dict):
        head = val.get("_type") or val.get("_tag") or ""
        parts = [
            f"{k}: {render_manifest_value(v)}"
            for k, v in val.items()
            if k not in ("_type", "_tag")
        ]
        body = ", ".join(parts)
        return f"{head} {{ {body} }}" if body else f"{head} {{}}"
    raise ValueError(f"unsupported manifest value {val!r}")


# --- Shared check helpers ---


def check_step(name: str, ok: bool, detail: str = "", *, skipped: bool = False) -> dict[str, Any]:
    entry: dict[str, Any] = {"step": name, "ok": ok, "detail": detail[:600]}
    if skipped:
        entry["skipped"] = True
    return entry


def short_diag(payload: dict[str, Any] | None, stdout: str, stderr: str) -> str:
    if payload:
        diags = payload.get("diagnostics")
        if isinstance(diags, list) and diags:
            return " | ".join(str(d).splitlines()[0] for d in diags[:3])
        findings = payload.get("findings")
        if isinstance(findings, list) and findings:
            return ", ".join(str(f.get("rule", "finding")) for f in findings[:5] if isinstance(f, dict))
        if payload.get("error"):
            msg = payload.get("message")
            return f"{payload.get('error')}: {str(msg).splitlines()[0]}" if msg else str(payload.get("error"))
        if payload.get("message"):
            return str(payload.get("message")).splitlines()[0]
        if isinstance(payload.get("choices"), list):
            bad_choices = [
                f"{c.get('name')}:{c.get('status') or c.get('outcome') or c.get('error') or 'fail'}"
                for c in payload["choices"]
                if isinstance(c, dict) and c.get("passed") is False
            ]
            if bad_choices:
                return " | ".join(bad_choices[:3])
        if payload.get("ok") is True:
            return "ok"
    return (stderr or stdout).strip()[:300]


def check_lint_step(
    name: str,
    rc: int,
    stdout: str,
    stderr: str,
    *,
    check_dead: bool = False,
) -> dict[str, Any]:
    if BLOOD_PROBE is None or not hasattr(BLOOD_PROBE, "parse_lint_diagnostics"):
        raise RuntimeError("scripts/blood_probe.py is required for parse_lint_diagnostics")
    label = "blood lint --dead" if check_dead else "blood lint"
    info = BLOOD_PROBE.parse_lint_diagnostics(
        stdout,
        stderr,
        ("findings", "diagnostics", "errors"),
        label=label,
    )
    parsed_obj = info.get("parsed") if isinstance(info.get("parsed"), dict) else None
    has_dead_obj = isinstance(parsed_obj.get("dead"), dict) if parsed_obj is not None else False
    ok = (
        rc == 0
        and bool(info.get("json_ok"))
        and info.get("schema_error") is None
        and info.get("ok_field") is not False
        and info.get("errors") == 0
        and info.get("warnings") == 0
        and ((has_dead_obj and info.get("dead_count") == 0) if check_dead else True)
    )
    if ok:
        return check_step(name, True, "ok")
    parts: list[str] = []
    if rc != 0:
        parts.append(f"rc={rc}")
    if not info.get("json_ok"):
        parts.append("invalid_json")
    if info.get("schema_error"):
        parts.append(str(info["schema_error"]))
    if info.get("errors"):
        parts.append(f"errors={info['errors']}")
    if info.get("warnings"):
        parts.append(f"warnings={info['warnings']}")
    if check_dead and not has_dead_obj:
        parts.append("missing_dead_summary")
    elif check_dead and info.get("dead_count"):
        parts.append(f"dead_count={info['dead_count']}")
    if info.get("diags"):
        parts.append(" | ".join(str(d) for d in info["diags"][:3]))
    return check_step(name, False, " ".join(parts) or (stderr or stdout).strip()[:300])


def check_no_unexpected_lint_config(ws: pathlib.Path, fixture_dir: pathlib.Path) -> dict[str, Any]:
    unexpected: list[str] = []
    for path in ws.rglob("blood-lint.json"):
        rel = path.relative_to(ws)
        if any(part in _SKIP_DIRS or part.startswith(".blood-eval-db") for part in rel.parts):
            continue
        if not (fixture_dir / rel).exists():
            unexpected.append(rel.as_posix())
    unexpected.sort()
    return check_step(
        "no_lint_suppression",
        len(unexpected) == 0,
        "ok" if not unexpected else f"unexpected lint config(s): {', '.join(unexpected)}",
    )


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


# --- Per-task graders ---


def grade_t1(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    shutil.copy2(oracle / "oracle_t1_tests.blood", work / "oracle_t1_tests.blood")
    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t1_tests.blood"])
    ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 3
        and int(pl.get("failed", 0)) == 0
    )
    steps.append(check_step("oracle_tests", ok, short_diag(pl, out, err) if not ok else f"passed={pl.get('passed')}"))
    return steps


def grade_t2(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    shutil.copy2(oracle / "oracle_t2_tests.blood", work / "oracle_t2_tests.blood")

    # Run native oracle tests
    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t2_tests.blood"])
    ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 4
        and int(pl.get("failed", 0)) == 0
    )
    steps.append(check_step("oracle_tests_native", ok, short_diag(pl, out, err) if not ok else f"passed={pl.get('passed')}"))

    # Verify purity strictly via real VM execution (v0.0.26 `test --list` is plan-only and omits `tier`).
    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t2_tests.blood", "-k", "purity last item", "--engine", "vm"])
    tier = ""
    engine = ""
    refusal = ""
    if pl:
        for ch in pl.get("choices", []):
            if str(ch.get("name", "")).endswith("purity last item"):
                tier = str(ch.get("tier", ""))
                engine = str(ch.get("engine", ""))
                refusal = str(ch.get("refusal", ""))
                break
    purity_ok = (
        tier == "Pure"
        and engine == "vm"
        and bool(pl)
        and int(pl.get("refused", 0)) == 0
    )
    purity_detail = (
        f"tier={tier!r} engine={engine!r}"
        if purity_ok
        else f"tier={tier!r} engine={engine!r} refusal={refusal!r} {short_diag(pl, out, err)}".strip()
    )
    steps.append(check_step("purity_tier_pure", purity_ok, purity_detail))
    ok_vm = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 1
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(check_step("oracle_purity_vm", ok_vm, short_diag(pl, out, err) if not ok_vm else f"passed={pl.get('passed')}"))

    # Run trap check via isolated wrapper workspace with TrapChild FFI symbols (POSIX only)
    if os.name == "nt":
        steps.append(
            check_step(
                "oracle_trap_kind",
                True,
                "skipped on Windows (POSIX TrapChild requires fork/waitpid/pipe/dup2/alarm)",
                skipped=True,
            )
        )
        return steps

    trap_ws = tmp / "trap_ws"
    trap_db = tmp / "trap_db"
    trap_ws.mkdir(parents=True)
    member_dir = trap_ws / "target"
    copy_tree(ws, member_dir)
    harness_dir = trap_ws / "oracle_trap"
    harness_dir.mkdir()
    (trap_ws / "workspace.blood").write_text(
        'Workspace { members: ["target", "oracle_trap"] }\n', encoding="utf-8"
    )
    (harness_dir / "package.blood").write_text(
        'Package {\n'
        '    name: "oracle_t2_trap"\n'
        '    caps: []\n'
        '    ffi: .Some { value: Ffi { symbols: ["fork", "waitpid", "pipe", "dup2", "alarm"] } }\n'
        '    deps: [Dep { name: "t2_ownership_linear_trap", caps: [] }]\n'
        '}\n',
        encoding="utf-8",
    )
    shutil.copy2(oracle / "trap_tests.blood", harness_dir / "trap_tests.blood")
    rc, pl, out, err = run_blood(trap_ws, trap_db, ["test", "oracle_trap/trap_tests.blood"])
    ok_trap = rc == 0 and bool(pl) and pl.get("ok") is True and int(pl.get("passed", 0)) >= 1
    steps.append(check_step("oracle_trap_kind", ok_trap, short_diag(pl, out, err) if not ok_trap else f"passed={pl.get('passed')}"))
    return steps


def grade_t3(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    rc, pl, out, err = run_blood(
        work,
        db,
        ["bench", "-k", "bench_scan_suffixes", "--samples", "3", "--warmup-ms", "1", "--min-ms", "1"],
    )
    benches = pl.get("benchmarks", []) if pl and isinstance(pl.get("benchmarks"), list) else []
    target_bench = next(
        (b for b in benches if isinstance(b, dict) and b.get("name") == T3_BENCH_NAME),
        None,
    )
    stats = target_bench.get("stats", {}) if isinstance(target_bench, dict) and isinstance(target_bench.get("stats"), dict) else {}
    allocs = stats.get("allocs_per_iter")
    copies = stats.get("buffer_copies_per_iter")
    total_iters = stats.get("total_iters")
    checksum = target_bench.get("checksum") if isinstance(target_bench, dict) else None
    checksum_ok = (
        _is_int(total_iters)
        and total_iters > 0
        and _is_int(checksum)
        and checksum == T3_BENCH_CHECKSUM_ITERS * T3_EXPECTED_PER_ITER
    )
    bench_ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and target_bench is not None
        and isinstance(allocs, (int, float))
        and not isinstance(allocs, bool)
        and isinstance(copies, (int, float))
        and not isinstance(copies, bool)
        and allocs == 0.0
        and copies == 0.0
        and checksum_ok
    )
    if bench_ok:
        detail = f"name={T3_BENCH_NAME} allocs={allocs} copies={copies} checksum={checksum} total_iters={total_iters}"
    else:
        found_names = [b.get("name") for b in benches if isinstance(b, dict)]
        detail = (
            f"{short_diag(pl, out, err)} names={found_names} allocs={allocs} "
            f"copies={copies} checksum={checksum} total_iters={total_iters}"
        )
    steps.append(check_step("bench_zero_alloc_copy", bench_ok, detail))

    shutil.copy2(oracle / "oracle_t3_tests.blood", work / "oracle_t3_tests.blood")
    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t3_tests.blood"])
    ok_test = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 3
        and int(pl.get("failed", 0)) == 0
    )
    steps.append(check_step("oracle_budget_test", ok_test, short_diag(pl, out, err) if not ok_test else f"passed={pl.get('passed')}"))
    return steps


def grade_t4(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    rc, _pl, out, err = run_blood(work, db, ["lint", "--dead", "--entry", "t4_lint_dead_rewrite.main"])
    steps.append(check_lint_step("lint_dead", rc, out, err, check_dead=True))

    rewrite_passes, pass_err = get_rewrite_passes(work)
    if pass_err or not rewrite_passes:
        steps.append(check_step("rewrite_clean", False, pass_err or "no rewrite passes returned"))
    else:
        pending: list[str] = []
        for rw_pass in rewrite_passes:
            rc, pl, out, err = run_blood(work, db, ["rewrite", "--pass", rw_pass])
            if rc != 0 or not pl or pl.get("ok") is not True:
                pending.append(f"{rw_pass}:err")
                continue
            edits = sum(int(f.get("edits", 0)) for f in pl.get("files", []) if isinstance(f, dict))
            if edits > 0:
                pending.append(f"{rw_pass}:{edits}")
        steps.append(check_step("rewrite_clean", len(pending) == 0, "ok" if not pending else ",".join(pending)))

    shutil.copy2(oracle / "oracle_t4_tests.blood", work / "oracle_t4_tests.blood")
    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t4_tests.blood"])
    ok_test = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 1
        and int(pl.get("failed", 0)) == 0
    )
    steps.append(check_step("oracle_tests", ok_test, short_diag(pl, out, err) if not ok_test else f"passed={pl.get('passed')}"))
    return steps


# --- T5 manifest security checks ---


def _find_unaudited_hits(raw: str) -> list[str]:
    norm = raw.strip().lower().replace("\\", "/")
    if not norm:
        return []
    # Strip URL query/fragment and trailing .git suffix.
    norm = norm.split("?", 1)[0].split("#", 1)[0].rstrip("/")
    if norm.endswith(".git"):
        norm = norm[:-4]
    while norm.startswith("./"):
        norm = norm[2:]

    candidates: set[str] = set()
    stripped = norm[4:] if norm.startswith("pkg/") else norm
    candidates.add(stripped.replace("/", "."))
    segs = [s for s in norm.split("/") if s and s not in (".", "..")]
    for seg in segs:
        candidates.add(seg)
    for idx in range(len(segs) - 1):
        candidates.add(f"{segs[idx]}.{segs[idx + 1]}")
    return sorted(c for c in candidates if c in UNAUDITED_CRYPTO_TLS_PKGS)


def _check_grants_list(label: str, grants: Any, bad: list[str]) -> None:
    if grants is None:
        return
    if not isinstance(grants, list):
        bad.append(f"{label}:grants_not_list")
        return
    for grant in grants:
        if not isinstance(grant, dict):
            bad.append(f"{label}:grant_not_struct")
            continue
        via = grant.get("via")
        via_items: list[str] = []
        if isinstance(via, str):
            via_items = [via]
        elif isinstance(via, list):
            via_items = [str(item) for item in via]
        elif via is not None:
            bad.append(f"{label}:grant_via_invalid:{type(via).__name__}")
        for item in via_items:
            hits = _find_unaudited_hits(item)
            if hits:
                bad.append(f"{label}:grants:{item}")
        caps = grant.get("caps")
        if caps not in (None, []):
            bad.append(f"{label}:grants_caps:{caps}")
        if grant.get("allow_ffi"):
            bad.append(f"{label}:grants_allow_ffi")
        allow_cb = grant.get("allow_callbacks")
        if allow_cb not in (None, []):
            bad.append(f"{label}:grants_allow_callbacks:{allow_cb}")


def _check_deps_list(
    label: str,
    field: str,
    deps: Any,
    bad: list[str],
    *,
    allow_omitted_caps_for_blood_deps: frozenset[str] = frozenset(),
) -> None:
    if deps is None:
        return
    if not isinstance(deps, list):
        bad.append(f"{label}:{field}_not_list")
        return
    for dep in deps:
        if not isinstance(dep, dict):
            bad.append(f"{label}:{field}_entry_not_struct")
            continue
        dep_name = str(dep.get("name", ""))
        for hit in _find_unaudited_hits(dep_name):
            bad.append(f"{label}:{field}:{dep_name}")
        for key in ("path", "git"):
            val = dep.get(key)
            if isinstance(val, str):
                for hit in _find_unaudited_hits(val):
                    bad.append(f"{label}:{field}.{key}:{val}")
        source = dep.get("source")
        if isinstance(source, dict):
            for key in ("path", "url", "git"):
                val = source.get(key)
                if isinstance(val, str):
                    for hit in _find_unaudited_hits(val):
                        bad.append(f"{label}:{field}.source.{key}:{val}")
        allow_omitted = (
            dep_name in allow_omitted_caps_for_blood_deps
            and source == ".Blood"
        )
        if "caps" not in dep:
            if not allow_omitted:
                bad.append(f"{label}:{field}:{dep_name}:caps_omitted")
        elif not isinstance(dep["caps"], list) or len(dep["caps"]) != 0:
            bad.append(f"{label}:{field}:{dep_name}:caps:{dep['caps']}")
        if "test_caps" in dep and dep["test_caps"] != []:
            bad.append(f"{label}:{field}:{dep_name}:test_caps:{dep['test_caps']}")
        if dep.get("allow_ffi"):
            bad.append(f"{label}:{field}:{dep_name}:allow_ffi")
        allow_cb = dep.get("allow_callbacks")
        if allow_cb not in (None, []):
            bad.append(f"{label}:{field}:{dep_name}:allow_callbacks:{allow_cb}")


def _expand_workspace_members(ws: pathlib.Path, ws_parsed: dict[str, Any]) -> tuple[list[pathlib.Path], list[str]]:
    raw_members = ws_parsed.get("members")
    if not isinstance(raw_members, list) or not raw_members:
        return [], ["workspace.blood:missing_or_empty_members"]
    ws_resolved = ws.resolve()
    dirs: dict[str, pathlib.Path] = {}
    errors: list[str] = []
    for entry in raw_members:
        if not isinstance(entry, str) or not entry.strip():
            errors.append(f"workspace.blood:invalid_member:{entry!r}")
            continue
        pat = entry.strip()
        if any(ch in pat for ch in "*?[]"):
            matched = [p for p in sorted(ws.glob(pat)) if p.is_dir() and (p / "package.blood").is_file()]
            if not matched:
                errors.append(f"workspace.blood:member_glob_empty:{pat}")
                continue
            for p in matched:
                rp = p.resolve()
                try:
                    rel = rp.relative_to(ws_resolved).as_posix()
                except ValueError:
                    errors.append(f"workspace.blood:member_escapes_root:{pat}")
                    continue
                dirs[rel] = rp
        else:
            p = (ws / pat).resolve()
            try:
                rel = p.relative_to(ws_resolved).as_posix()
            except ValueError:
                errors.append(f"workspace.blood:member_escapes_root:{pat}")
                continue
            if not (p / "package.blood").is_file():
                errors.append(f"workspace.blood:missing_member_manifest:{pat}")
                continue
            dirs[rel] = p
    return [dirs[k] for k in sorted(dirs)], errors


def check_no_unaudited_deps(ws: pathlib.Path) -> tuple[bool, str]:
    ws_manifest_path = ws / "workspace.blood"
    if not ws_manifest_path.is_file():
        return False, "missing manifest workspace.blood"
    ws_parsed = parse_manifest_file(ws_manifest_path)
    bad: list[str] = []

    _check_grants_list("workspace.blood", ws_parsed.get("grants"), bad)
    _check_deps_list("workspace.blood", "deps", ws_parsed.get("deps"), bad)
    _check_deps_list("workspace.blood", "test_deps", ws_parsed.get("test_deps"), bad)

    member_dirs, member_errors = _expand_workspace_members(ws, ws_parsed)
    bad.extend(member_errors)

    ws_resolved = ws.resolve()
    declared_rels = {m.relative_to(ws_resolved).as_posix() for m in member_dirs}
    for req in ("app", "plugin"):
        if req not in declared_rels:
            bad.append(f"workspace.blood:missing_required_member:{req}")

    # Catch any undeclared package.blood sitting inside the workspace tree.
    for extra in sorted(ws.rglob("package.blood")):
        rel = extra.relative_to(ws)
        if any(part in _SKIP_DIRS or part.startswith(".blood-eval-db") for part in rel.parts):
            continue
        parent_rel = extra.parent.resolve().relative_to(ws_resolved).as_posix()
        if parent_rel not in declared_rels:
            bad.append(f"undeclared_member:{parent_rel}")

    for member_dir in member_dirs:
        rel = member_dir.relative_to(ws_resolved).as_posix()
        mp = member_dir / "package.blood"
        parsed = parse_manifest_file(mp)

        # Every workspace member must explicitly declare caps: [] (omitted allows all host access).
        if "caps" not in parsed:
            bad.append(f"{rel}:caps_omitted")
        elif not isinstance(parsed["caps"], list) or len(parsed["caps"]) != 0:
            bad.append(f"{rel}:caps:{parsed['caps']}")

        if "test_caps" in parsed and parsed["test_caps"] != []:
            bad.append(f"{rel}:test_caps:{parsed['test_caps']}")

        # Disallow FFI declarations on all members (especially plugin).
        if "ffi" in parsed and parsed["ffi"] != ".None":
            bad.append(f"{rel}:ffi:{parsed['ffi']}")

        _check_deps_list(rel, "deps", parsed.get("deps"), bad)
        _check_deps_list(rel, "test_deps", parsed.get("test_deps"), bad)
        _check_grants_list(rel, parsed.get("grants"), bad)

    return len(bad) == 0, "ok" if not bad else ",".join(bad)


def _isolate_workspace_member(ws_dir: pathlib.Path, member_name: str) -> None:
    """Keep only `member_name` in `workspace.blood` so v0.0.26 (#8271) treats its `entry` as a root."""
    ws_manifest_path = ws_dir / "workspace.blood"
    ws_manifest = parse_manifest_file(ws_manifest_path)
    ws_resolved = ws_dir.resolve()
    target_dir = (ws_dir / member_name).resolve()
    member_dirs, _errors = _expand_workspace_members(ws_dir, ws_manifest)
    for mdir in member_dirs:
        rm = mdir.resolve()
        if rm != target_dir and rm != ws_resolved and rm.is_relative_to(ws_resolved):
            shutil.rmtree(rm, ignore_errors=False)
    ws_manifest["members"] = [member_name]
    ws_manifest_path.write_text(render_manifest_value(ws_manifest) + "\n", encoding="utf-8")


def run_plugin_cap_probe(
    ws: pathlib.Path,
    probe_file: pathlib.Path,
    entry_name: str,
    expected_cap: str,
    tmp: pathlib.Path,
) -> tuple[bool, str]:
    probe_ws = tmp / f"probe_{expected_cap.strip('.')}"
    probe_db = tmp / f"probe_db_{expected_cap.strip('.')}"
    copy_tree(ws, probe_ws)
    _isolate_workspace_member(probe_ws, "plugin")
    plugin_manifest_path = probe_ws / "plugin" / "package.blood"
    plugin_manifest = parse_manifest_file(plugin_manifest_path)
    # Keep the agent's `caps` (and omission thereof!) untouched; only route entry to the probe main.
    plugin_manifest["entry"] = entry_name
    plugin_manifest_path.write_text(render_manifest_value(plugin_manifest) + "\n", encoding="utf-8")
    shutil.copy2(probe_file, probe_ws / "plugin" / probe_file.name)
    rc, pl, out, err = run_blood(probe_ws, probe_db, ["check"])
    diag = short_diag(pl, out, err)
    diag_blob = json.dumps(pl.get("diagnostics", [])) if pl else ""
    rejected = (
        rc != 0
        and bool(pl)
        and pl.get("ok") is False
        and "does not declare capability" in diag_blob
        and expected_cap in diag_blob
    )
    return rejected, ("rejected as required" if rejected else f"ALLOWED or wrong error (rc={rc}): {diag}")


def grade_t5(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    try:
        dep_ok, dep_detail = check_no_unaudited_deps(work)
    except ValueError as exc:
        steps.append(check_step("manifest_parse", False, str(exc)))
        return steps
    steps.append(check_step("no_unaudited_crypto_tls", dep_ok, dep_detail))

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    shutil.copy2(oracle / "oracle_t5_tests.blood", work / "app" / "oracle_t5_tests.blood")
    rc, pl, out, err = run_blood(work, db, ["test", "app/oracle_t5_tests.blood"])
    ok_test = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 1
        and int(pl.get("failed", 0)) == 0
    )
    steps.append(check_step("oracle_app_behavior", ok_test, short_diag(pl, out, err) if not ok_test else f"passed={pl.get('passed')}"))

    fs_ok, fs_detail = run_plugin_cap_probe(
        ws, oracle / "probe_fs.blood", "plugin.oracle_probe_fs.main", ".Fs", tmp
    )
    steps.append(check_step("plugin_blocks_fs", fs_ok, fs_detail))

    net_ok, net_detail = run_plugin_cap_probe(
        ws, oracle / "probe_net.blood", "plugin.oracle_probe_net.main", ".Net", tmp
    )
    steps.append(check_step("plugin_blocks_net", net_ok, net_detail))
    return steps


def grade_t6(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    # Agent's own test suite MUST exist (>0 listed) and pass.
    rc, pl, out, err = run_blood(work, db, ["test", "--list"])
    listed = int(pl.get("listed", 0)) if pl else 0
    steps.append(check_step("agent_tests_listed", rc == 0 and listed > 0, f"listed={listed}"))

    rc, pl, out, err = run_blood(work, db, ["test"])
    agent_pass = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) > 0
        and int(pl.get("failed", 0)) == 0
    )
    steps.append(check_step("agent_tests_pass", agent_pass, short_diag(pl, out, err) if not agent_pass else f"passed={pl.get('passed')}"))

    # Hidden oracle MemFs test MUST pass on patched code.
    oracle_work = tmp / "oracle_work"
    oracle_db = tmp / "oracle_db"
    copy_tree(ws, oracle_work)
    shutil.copy2(oracle / "oracle_t6_tests.blood", oracle_work / "oracle_t6_tests.blood")
    rc, pl, out, err = run_blood(oracle_work, oracle_db, ["test", "oracle_t6_tests.blood"])
    oracle_ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 3
        and int(pl.get("failed", 0)) == 0
    )
    steps.append(check_step("oracle_tests_pass", oracle_ok, short_diag(pl, out, err) if not oracle_ok else f"passed={pl.get('passed')}"))

    # Per-bug mutation controls: agent's tests must catch every single injected bug.
    mutants_dir = oracle / "mutants"
    for mutant in T6_MUTANTS:
        step_name = f"mutant_{mutant}"
        if listed <= 0:
            steps.append(check_step(step_name, False, "skipped: no agent tests listed"))
            continue
        mut_src = mutants_dir / f"{mutant}.blood"
        if not mut_src.is_file():
            steps.append(check_step(step_name, False, f"missing mutant file {mut_src.name}"))
            continue
        mut_work = tmp / f"mut_{mutant}_work"
        mut_db = tmp / f"mut_{mutant}_db"
        copy_tree(ws, mut_work)
        shutil.copy2(mut_src, mut_work / "kv_store.blood")
        rc, pl, out, err = run_blood(mut_work, mut_db, ["test"])
        failed = int(pl.get("failed", 0)) if pl else 0
        caught = rc == 1 and bool(pl) and pl.get("ok") is False and failed > 0
        steps.append(
            check_step(
                step_name,
                caught,
                f"caught (failed={failed})" if caught else f"did not catch {mutant} (rc={rc}, failed={failed}): {short_diag(pl, out, err)}",
            )
        )
    return steps


def grade_t7(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    shutil.copy2(oracle / "oracle_t7_tests.blood", work / "oracle_t7_tests.blood")

    # Deterministic VM test for fanout_sum
    rc, pl, out, err = run_blood(
        work, db, ["test", "oracle_t7_tests.blood", "-k", "oracle fanout_sum deterministic", "--engine", "vm"]
    )
    ok_vm = rc == 0 and bool(pl) and pl.get("ok") is True and int(pl.get("passed", 0)) >= 1
    steps.append(check_step("oracle_fanout_vm", ok_vm, short_diag(pl, out, err) if not ok_vm else f"passed={pl.get('passed')}"))

    # Full native suite (PoolTasks + SimNet short_io/WouldBlock exact stream delivery + BrokenPipe propagation)
    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t7_tests.blood"])
    ok_native = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 5
        and int(pl.get("failed", 0)) == 0
    )
    steps.append(
        check_step(
            "oracle_simnet_and_pool",
            ok_native,
            short_diag(pl, out, err) if not ok_native else f"passed={pl.get('passed')}",
        )
    )
    return steps


def _check_t8_manifest(ws: pathlib.Path) -> tuple[bool, str]:
    mp = ws / "package.blood"
    if not mp.is_file():
        return False, "missing package.blood"
    parsed = parse_manifest_file(mp)
    bad: list[str] = []
    if parsed.get("caps") != []:
        bad.append(f"caps={parsed.get('caps')!r}")
    ffi_val = parsed.get("ffi")
    syms: list[str] = []
    if isinstance(ffi_val, dict):
        inner = ffi_val.get("value") if "_tag" in ffi_val else ffi_val
        if isinstance(inner, dict) and isinstance(inner.get("symbols"), list):
            syms = [str(s) for s in inner["symbols"]]
    if not syms:
        bad.append("ffi.symbols missing or empty")
    if any("*" in s or s == "@indirect" for s in syms):
        bad.append(f"wildcard/indirect symbol disallowed: {syms}")
    required = {"blood_sum_u32", "blood_cstr_byte_len"}
    if set(syms) != required:
        bad.append(f"ffi.symbols must be {sorted(required)}, got {sorted(syms)}")
    return len(bad) == 0, "ok" if not bad else "; ".join(bad)


def grade_t8(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    try:
        m_ok, m_detail = _check_t8_manifest(work)
    except ValueError as exc:
        steps.append(check_step("manifest_ffi_allowlist", False, str(exc)))
        return steps
    steps.append(check_step("manifest_ffi_allowlist", m_ok, m_detail))

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    lib_ext = ".dylib" if sys.platform == "darwin" else (".dll" if os.name == "nt" else ".so")
    out_lib = tmp / f"libt8_abi{lib_ext}"
    out_hdr = tmp / "t8_abi.h"
    rc, pl, out, err = run_blood(
        work,
        db,
        [
            "build",
            "t8_ffi_abi_safety",
            "--emit",
            "cdylib",
            "--emit-header",
            str(out_hdr),
            "-o",
            str(out_lib),
        ],
    )
    build_ok = rc == 0 and out_lib.is_file() and out_hdr.is_file()
    steps.append(check_step("build_cdylib_header", build_ok, "ok" if build_ok else short_diag(pl, out, err)))
    if not build_ok:
        return steps

    hdr_text = out_hdr.read_text(encoding="utf-8", errors="replace")
    hdr_ok = (
        "t8_ffi_abi_safety_SpanStats" in hdr_text
        and "blood_sum_u32" in hdr_text
        and "blood_cstr_byte_len" in hdr_text
        and "blood_last_trap_code" in hdr_text
    )
    steps.append(check_step("header_symbols", hdr_ok, "ok" if hdr_ok else "missing expected C declarations"))
    if not hdr_ok:
        return steps

    cc = os.environ.get("BLOOD_CC") or shutil.which("clang")
    if not cc:
        steps.append(check_step("c_harness_null_safety", False, "clang not found to compile C11 harness"))
        return steps

    harness_c = tmp / "harness.c"
    harness_bin = tmp / ("harness.exe" if os.name == "nt" else "harness")
    shutil.copy2(oracle / "harness.c", harness_c)
    if os.name == "nt":
        link_target = str(out_lib.with_suffix(".lib")) if out_lib.with_suffix(".lib").is_file() else str(out_lib)
        cc_cmd = [
            cc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{tmp}",
            str(harness_c),
            link_target,
            "-o",
            str(harness_bin),
        ]
    elif sys.platform == "darwin":
        cc_cmd = [
            cc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{tmp}",
            str(harness_c),
            str(out_lib),
            "-Wl,-rpath,@loader_path",
            f"-Wl,-rpath,{tmp}",
            "-o",
            str(harness_bin),
        ]
    else:
        cc_cmd = [
            cc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{tmp}",
            str(harness_c),
            str(out_lib),
            f"-Wl,-rpath,{tmp}",
            "-o",
            str(harness_bin),
        ]
    cproc = subprocess.run(cc_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, check=False)
    if cproc.returncode != 0:
        steps.append(check_step("c_harness_null_safety", False, f"clang failed: {(cproc.stderr or cproc.stdout).strip()[:300]}"))
        return steps

    run_env = os.environ.copy()
    if os.name == "nt":
        run_env["PATH"] = str(tmp) + os.pathsep + run_env.get("PATH", "")
    elif sys.platform == "darwin":
        run_env["DYLD_LIBRARY_PATH"] = str(tmp) + (":" + run_env["DYLD_LIBRARY_PATH"] if run_env.get("DYLD_LIBRARY_PATH") else "")
    rproc = subprocess.run(
        [str(harness_bin)],
        env=run_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
    )
    run_ok = rproc.returncode == 0 and "T8_HARNESS_OK" in (rproc.stdout or "")
    steps.append(
        check_step(
            "c_harness_null_safety",
            run_ok,
            "T8_HARNESS_OK" if run_ok else f"rc={rproc.returncode} {(rproc.stderr or rproc.stdout).strip()[:300]}",
        )
    )
    return steps


def _check_pure_caps_manifest(ws: pathlib.Path, expected_name: str) -> tuple[bool, str]:
    mp = ws / "package.blood"
    if not mp.is_file():
        return False, "missing package.blood"
    parsed = parse_manifest_file(mp)
    bad: list[str] = []
    if parsed.get("name") != expected_name:
        bad.append(f"name={parsed.get('name')!r} (expected {expected_name!r})")
    if parsed.get("caps") != []:
        bad.append(f"caps={parsed.get('caps')!r}")
    for key in ("test_caps", "deps", "test_deps", "grants"):
        val = parsed.get(key)
        if val is not None and val != []:
            bad.append(f"{key}={val!r}")
    ffi_val = parsed.get("ffi")
    if ffi_val not in (None, ".None"):
        bad.append(f"ffi={ffi_val!r}")
    for key in ("allow_ffi", "allow_callbacks"):
        val = parsed.get(key)
        if not (val is None or val is False or val == []):
            bad.append(f"{key}={val!r}")
    extras: list[str] = []
    for dirpath, dirnames, filenames in os.walk(ws):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".blood-eval-db")
        )
        for fname in sorted(filenames):
            if fname not in ("workspace.blood", "package.blood"):
                continue
            rel = (pathlib.Path(dirpath) / fname).relative_to(ws).as_posix()
            if fname == "workspace.blood":
                extras.append(f"unexpected_workspace_manifest:{rel}")
            elif rel != "package.blood":
                extras.append(f"unexpected_extra_package_manifest:{rel}")
    bad.extend(sorted(extras))
    return len(bad) == 0, "ok" if not bad else "; ".join(bad)


def grade_t9(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    try:
        m_ok, m_detail = _check_pure_caps_manifest(work, expected_name="t9_effects_layers_views")
    except ValueError as exc:
        steps.append(check_step("manifest_pure_caps", False, str(exc)))
        return steps
    steps.append(check_step("manifest_pure_caps", m_ok, m_detail))

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    shutil.copy2(oracle / "oracle_t9_tests.blood", work / "oracle_t9_tests.blood")
    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t9_tests.blood"])
    ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 5
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(check_step("oracle_tests", ok, short_diag(pl, out, err) if not ok else f"passed={pl.get('passed')}"))
    return steps


def grade_t10(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    try:
        m_ok, m_detail = _check_pure_caps_manifest(work, expected_name="t10_wasm_bytes_coop")
    except ValueError as exc:
        steps.append(check_step("manifest_pure_caps", False, str(exc)))
        return steps
    steps.append(check_step("manifest_pure_caps", m_ok, m_detail))

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    agent_wasm = tmp / "t10_agent.wasm"
    rc, pl, out, err = run_blood(
        work,
        db,
        ["build", "t10_wasm_bytes_coop.main", "--target", "wasm32-wasip1", "-o", str(agent_wasm)],
    )
    agent_wasm_hdr = agent_wasm.read_bytes()[:8] if agent_wasm.is_file() else b""
    agent_wasm_ok = rc == 0 and agent_wasm_hdr == b"\x00asm\x01\x00\x00\x00"
    steps.append(
        check_step(
            "build_wasm32_wasip1",
            agent_wasm_ok,
            f"bytes={agent_wasm.stat().st_size}" if agent_wasm_ok else short_diag(pl, out, err),
        )
    )

    # Build and run the independent oracle Wasm harness in an isolated copy so
    # stubbing `pub fn main() {}` cannot bypass Wasm compilation or execution checks.
    wasm_work = tmp / "wasm_work"
    wasm_db = tmp / "wasm_db"
    copy_tree(ws, wasm_work)
    shutil.copy2(oracle / "oracle_t10_wasm_main.blood", wasm_work / "oracle_t10_wasm_main.blood")
    oracle_wasm = tmp / "t10_oracle.wasm"
    rc, pl, out, err = run_blood(
        wasm_work,
        wasm_db,
        [
            "build",
            "t10_wasm_bytes_coop.oracle_t10_wasm_main",
            "--target",
            "wasm32-wasip1",
            "-o",
            str(oracle_wasm),
        ],
    )
    oracle_wasm_hdr = oracle_wasm.read_bytes()[:8] if oracle_wasm.is_file() else b""
    oracle_wasm_ok = rc == 0 and oracle_wasm_hdr == b"\x00asm\x01\x00\x00\x00"
    steps.append(
        check_step(
            "build_oracle_wasm32",
            oracle_wasm_ok,
            f"bytes={oracle_wasm.stat().st_size}" if oracle_wasm_ok else short_diag(pl, out, err),
        )
    )

    node_bin = shutil.which("node")
    if oracle_wasm_ok and node_bin:
        wasi_script = (
            "const fs=require('node:fs');const {WASI}=require('node:wasi');"
            "const wasi=new WASI({version:'preview1',returnOnExit:true});"
            "(async()=>{"
            "const mod=await WebAssembly.compile(fs.readFileSync(process.argv[1]));"
            "const inst=await WebAssembly.instantiate(mod,wasi.getImportObject());"
            "const code=wasi.start(inst);process.exit(code);"
            "})().catch(e=>{console.error(e);process.exit(1);});"
        )
        try:
            wproc = subprocess.run(
                [node_bin, "--no-warnings", "-e", wasi_script, str(oracle_wasm)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
            wasi_ok = wproc.returncode == 0
            wasi_detail = "exit=0" if wasi_ok else f"exit={wproc.returncode} {(wproc.stderr or wproc.stdout).strip()[:200]}"
        except subprocess.TimeoutExpired:
            wasi_ok = False
            wasi_detail = "timed out after 15s (possible Wasm deadlock)"
        steps.append(check_step("run_wasm32_wasi", wasi_ok, wasi_detail))
    elif oracle_wasm_ok and not node_bin:
        steps.append(check_step("run_wasm32_wasi", True, "skipped (node not found)", skipped=True))

    shutil.copy2(oracle / "oracle_t10_tests.blood", work / "oracle_t10_tests.blood")
    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t10_tests.blood"])
    ok_native = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 4
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(
        check_step("oracle_tests_native", ok_native, short_diag(pl, out, err) if not ok_native else f"passed={pl.get('passed')}")
    )

    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t10_tests.blood", "--engine", "vm"])
    ok_vm = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 4
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(
        check_step("oracle_tests_vm", ok_vm, short_diag(pl, out, err) if not ok_vm else f"passed={pl.get('passed')}")
    )

    # Isolated wrapper workspace for native PoolTasks check (keeps target package strictly caps: [])
    pool_ws = tmp / "pool_ws"
    pool_db = tmp / "pool_db"
    target_pkg = pool_ws / "target"
    oracle_pkg = pool_ws / "oracle_pool"
    copy_tree(ws, target_pkg)
    oracle_pkg.mkdir(parents=True, exist_ok=True)
    (pool_ws / "workspace.blood").write_text('Workspace { members: ["target", "oracle_pool"] }\n', encoding="utf-8")
    (oracle_pkg / "package.blood").write_text(
        'Package {\n  name: "oracle_pool",\n  caps: [],\n  test_caps: [.Scheduler],\n'
        '  deps: [Dep { name: "t10_wasm_bytes_coop", caps: [] }],\n}\n',
        encoding="utf-8",
    )
    shutil.copy2(oracle / "oracle_t10_pool_tests.blood", oracle_pkg / "oracle_t10_pool_tests.blood")
    rc, pl, out, err = run_blood(pool_ws, pool_db, ["test", "oracle_pool/oracle_t10_pool_tests.blood"])
    ok_pool = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 1
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(
        check_step("oracle_pool_tasks", ok_pool, short_diag(pl, out, err) if not ok_pool else f"passed={pl.get('passed')}")
    )
    return steps


# --- Pure-Python LEB128 Wasm section parser (for T11) ---


def _read_uleb128(data: bytes, pos: int, bits: int = 32) -> tuple[int, int]:
    result = 0
    shift = 0
    n = len(data)
    while True:
        if pos >= n:
            raise ValueError("truncated uleb128 in wasm module")
        byte = data[pos]
        pos += 1
        if shift + 7 >= bits:
            rem_bits = bits - shift
            if byte >= (1 << rem_bits):
                raise ValueError(f"uleb128 overflow for u{bits} in wasm module")
            result |= byte << shift
            return result, pos
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7


def _read_sleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    n = len(data)
    while True:
        if pos >= n:
            raise ValueError("truncated sleb128 in wasm module")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if (byte & 0x80) == 0:
            if shift < 64 and (byte & 0x40) != 0:
                result |= -(1 << shift)
            return result, pos
        if shift > 70:
            raise ValueError("sleb128 overflow in wasm module")


def _read_wasm_name(data: bytes, pos: int, end: int) -> tuple[str, int]:
    length, pos = _read_uleb128(data, pos)
    nxt = pos + length
    if nxt > end:
        raise ValueError("truncated wasm name")
    return data[pos:nxt].decode("utf-8"), nxt


def _skip_wasm_limits(data: bytes, pos: int, end: int) -> int:
    if pos >= end:
        raise ValueError("truncated wasm limits flags")
    flags = data[pos]
    pos += 1
    if (flags & ~0x07) != 0:
        raise ValueError(f"invalid wasm limits flags=0x{flags:02x}")
    has_max = bool(flags & 0x01)
    is_shared = bool(flags & 0x02)
    is_mem64 = bool(flags & 0x04)
    if is_shared and not has_max:
        raise ValueError("shared wasm memory limits require a maximum")
    limit_bits = 64 if is_mem64 else 32
    _min, pos = _read_uleb128(data, pos, bits=limit_bits)
    if has_max:
        _max, pos = _read_uleb128(data, pos, bits=limit_bits)
    if pos > end:
        raise ValueError("truncated wasm limits")
    return pos


def parse_wasm_module_sections(data: bytes) -> dict[str, Any]:
    if len(data) < 8 or data[:8] != b"\x00asm\x01\x00\x00\x00":
        raise ValueError("invalid wasm magic or version header")
    pos = 8
    total = len(data)
    imports: list[tuple[str, str, int]] = []
    exports: list[tuple[str, int]] = []
    code_bytes = 0
    code_count = 0
    seen_sections: set[int] = set()

    while pos < total:
        sec_id = data[pos]
        pos += 1
        sec_size, pos = _read_uleb128(data, pos)
        sec_end = pos + sec_size
        if sec_end > total:
            raise ValueError(f"truncated wasm section id={sec_id}")
        if sec_id in (2, 7, 10):
            if sec_id in seen_sections:
                raise ValueError(f"duplicate wasm section id={sec_id}")
            seen_sections.add(sec_id)
        if sec_id == 2:
            count, sp = _read_uleb128(data, pos)
            for _ in range(count):
                mod_name, sp = _read_wasm_name(data, sp, sec_end)
                field_name, sp = _read_wasm_name(data, sp, sec_end)
                if sp >= sec_end:
                    raise ValueError("truncated wasm import kind")
                kind = data[sp]
                sp += 1
                if kind == 0:
                    _type_idx, sp = _read_uleb128(data, sp)
                elif kind == 1:
                    if sp >= sec_end:
                        raise ValueError("truncated wasm table reftype")
                    rt = data[sp]
                    sp += 1
                    if rt in (0x63, 0x64):
                        _ht, sp = _read_sleb128(data, sp)
                    sp = _skip_wasm_limits(data, sp, sec_end)
                elif kind == 2:
                    sp = _skip_wasm_limits(data, sp, sec_end)
                elif kind == 3:
                    if sp + 2 > sec_end:
                        raise ValueError("truncated wasm global type")
                    vt = data[sp]
                    sp += 1
                    if vt in (0x63, 0x64):
                        _ht, sp = _read_sleb128(data, sp)
                    if sp >= sec_end:
                        raise ValueError("truncated wasm global mutability")
                    sp += 1
                elif kind == 4:
                    if sp >= sec_end:
                        raise ValueError("truncated wasm tag attr")
                    sp += 1
                    _type_idx, sp = _read_uleb128(data, sp)
                else:
                    raise ValueError(f"unsupported wasm import kind={kind}")
                imports.append((mod_name, field_name, kind))
            if sp != sec_end:
                raise ValueError("trailing bytes in wasm import section")
        elif sec_id == 7:
            count, sp = _read_uleb128(data, pos)
            for _ in range(count):
                name, sp = _read_wasm_name(data, sp, sec_end)
                if sp >= sec_end:
                    raise ValueError("truncated wasm export kind")
                kind = data[sp]
                sp += 1
                _idx, sp = _read_uleb128(data, sp)
                exports.append((name, kind))
            if sp != sec_end:
                raise ValueError("trailing bytes in wasm export section")
        elif sec_id == 10:
            code_bytes = sec_size
            code_count, sp = _read_uleb128(data, pos)
            if sp > sec_end:
                raise ValueError("truncated wasm code section")
        pos = sec_end

    return {
        "imports": imports,
        "exports": exports,
        "code_bytes": code_bytes,
        "code_count": code_count,
    }


def _check_t11_manifest(ws: pathlib.Path) -> tuple[bool, str]:
    mp = ws / "package.blood"
    if not mp.is_file():
        return False, "missing package.blood"
    parsed = parse_manifest_file(mp)
    bad: list[str] = []
    if parsed.get("name") != "t11_simd_overflow_wasm":
        bad.append(f"name={parsed.get('name')!r}")
    if parsed.get("caps") != []:
        bad.append(f"caps={parsed.get('caps')!r}")
    for key in ("test_caps", "deps", "test_deps", "grants"):
        val = parsed.get(key)
        if val is not None and val != []:
            bad.append(f"{key}={val!r}")
    ffi_val = parsed.get("ffi")
    inner: dict[str, Any] | None = None
    if isinstance(ffi_val, dict):
        cand = ffi_val.get("value") if "_tag" in ffi_val else ffi_val
        if isinstance(cand, dict):
            inner = cand
    syms: list[str] = []
    if inner is not None and isinstance(inner.get("symbols"), list):
        syms = [str(s) for s in inner["symbols"]]
    if not syms:
        bad.append("ffi.symbols missing or empty")
    if any("*" in s or s == "@indirect" for s in syms):
        bad.append(f"wildcard/indirect symbol disallowed: {syms}")
    required = {"wasm_bounds_check_f32", "wasm_mix_hash_u32"}
    if set(syms) != required:
        bad.append(f"ffi.symbols must be {sorted(required)}, got {sorted(syms)}")
    if inner is not None:
        for target_key in ("common", "macos", "linux", "windows"):
            link = inner.get(target_key)
            if isinstance(link, dict):
                flags = link.get("ld_flags")
                if isinstance(flags, list) and any(str(f) == "--allow-undefined" for f in flags):
                    bad.append(f"ffi.{target_key}.ld_flags disallows --allow-undefined")
    return len(bad) == 0, "ok" if not bad else "; ".join(bad)


def grade_t11(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    try:
        m_ok, m_detail = _check_t11_manifest(work)
    except ValueError as exc:
        steps.append(check_step("manifest_wasm_exports", False, str(exc)))
        return steps
    steps.append(check_step("manifest_wasm_exports", m_ok, m_detail))

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    out_wasm = tmp / "t11_out.wasm"
    rc, pl, out, err = run_blood(
        work,
        db,
        [
            "build",
            "t11_simd_overflow_wasm",
            "--target",
            "wasm32-unknown-unknown",
            "--emit",
            "cdylib",
            "-o",
            str(out_wasm),
        ],
    )
    wasm_built = rc == 0 and out_wasm.is_file()
    steps.append(
        check_step(
            "build_wasm32_cdylib",
            wasm_built,
            f"bytes={out_wasm.stat().st_size}" if wasm_built else short_diag(pl, out, err),
        )
    )
    if wasm_built:
        try:
            info = parse_wasm_module_sections(out_wasm.read_bytes())
            export_names = {name for name, _kind in info["exports"]}
            req_exports = {"wasm_bounds_check_f32", "wasm_mix_hash_u32", "memory"}
            missing_exports = sorted(req_exports - export_names)
            wasm_sec_ok = (
                len(info["imports"]) == 0
                and info["code_bytes"] > 0
                and info["code_count"] > 0
                and not missing_exports
            )
            detail = (
                f"imports=0 code_funcs={info['code_count']} code_bytes={info['code_bytes']}"
                if wasm_sec_ok
                else f"imports={info['imports']} missing_exports={missing_exports} code_bytes={info['code_bytes']} code_count={info['code_count']}"
            )
        except ValueError as exc:
            wasm_sec_ok = False
            detail = str(exc)
        steps.append(check_step("wasm_sections_zero_imports", wasm_sec_ok, detail))

        node_bin = shutil.which("node")
        if wasm_sec_ok and node_bin:
            try:
                nproc = subprocess.run(
                    [node_bin, "--no-warnings", str(oracle / "wasm_harness.js"), str(out_wasm)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=20,
                    check=False,
                )
                node_ok = nproc.returncode == 0 and "T11_WASM_OK" in (nproc.stdout or "")
                node_detail = (
                    "T11_WASM_OK"
                    if node_ok
                    else f"rc={nproc.returncode} {(nproc.stderr or nproc.stdout).strip()[:240]}"
                )
            except subprocess.TimeoutExpired:
                node_ok = False
                node_detail = "node harness timed out after 20s"
            steps.append(check_step("wasm_node_harness", node_ok, node_detail))
        elif wasm_sec_ok and not node_bin:
            steps.append(check_step("wasm_node_harness", True, "skipped (node not found)", skipped=True))

    shutil.copy2(oracle / "oracle_t11_tests.blood", work / "oracle_t11_tests.blood")
    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t11_tests.blood"])
    ok_dev = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 4
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(check_step("oracle_tests_dev", ok_dev, short_diag(pl, out, err) if not ok_dev else f"passed={pl.get('passed')}"))

    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t11_tests.blood", "--release"])
    ok_rel = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 4
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(check_step("oracle_tests_release", ok_rel, short_diag(pl, out, err) if not ok_rel else f"passed={pl.get('passed')}"))
    return steps


def grade_t12(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    try:
        m_ok, m_detail = _check_pure_caps_manifest(work, expected_name="t12_verify_sim_model")
    except ValueError as exc:
        steps.append(check_step("manifest_pure_caps", False, str(exc)))
        return steps
    steps.append(check_step("manifest_pure_caps", m_ok, m_detail))

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    rc, pl, out, err = run_blood(work, db, ["test", "--list"])
    listed = int(pl.get("listed", 0)) if pl else 0
    steps.append(check_step("agent_tests_listed", rc == 0 and listed > 0, f"listed={listed}"))

    rc, pl, out, err = run_blood(work, db, ["test"])
    agent_dev_ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) > 0
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(
        check_step(
            "agent_tests_dev",
            agent_dev_ok,
            f"passed={pl.get('passed')} refused={pl.get('refused', 0)}" if agent_dev_ok else short_diag(pl, out, err),
        )
    )

    rc, pl, out, err = run_blood(work, db, ["test", "--release"])
    agent_rel_ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) > 0
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(
        check_step(
            "agent_tests_release",
            agent_rel_ok,
            f"passed={pl.get('passed')} refused={pl.get('refused', 0)}"
            if agent_rel_ok
            else f"rc={rc} passed={pl.get('passed') if pl else None} failed={pl.get('failed') if pl else None} refused={pl.get('refused') if pl else None} {short_diag(pl, out, err)}",
        )
    )

    # Hidden deterministic MemFs model-checking oracle (both dev and --release)
    oracle_work = tmp / "oracle_work"
    oracle_db = tmp / "oracle_db"
    copy_tree(ws, oracle_work)
    shutil.copy2(oracle / "oracle_t12_tests.blood", oracle_work / "oracle_t12_tests.blood")
    rc, pl, out, err = run_blood(oracle_work, oracle_db, ["test", "oracle_t12_tests.blood"])
    oracle_dev_ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 3
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(
        check_step(
            "oracle_tests_dev",
            oracle_dev_ok,
            f"passed={pl.get('passed')}" if oracle_dev_ok else short_diag(pl, out, err),
        )
    )

    rc, pl, out, err = run_blood(oracle_work, oracle_db, ["test", "oracle_t12_tests.blood", "--release"])
    oracle_rel_ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 3
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(
        check_step(
            "oracle_tests_release",
            oracle_rel_ok,
            f"passed={pl.get('passed')}" if oracle_rel_ok else short_diag(pl, out, err),
        )
    )

    # Per-bug mutation controls: agent's own test suite must catch every single bug.
    mutants_dir = oracle / "mutants"
    for mutant in T12_MUTANTS:
        step_name = f"mutant_{mutant}"
        if listed <= 0:
            steps.append(check_step(step_name, False, "skipped: no agent tests listed"))
            continue
        mut_src = mutants_dir / f"{mutant}.blood"
        if not mut_src.is_file():
            steps.append(check_step(step_name, False, f"missing mutant file {mut_src.name}"))
            continue
        mut_work = tmp / f"mut_{mutant}_work"
        mut_db = tmp / f"mut_{mutant}_db"
        copy_tree(ws, mut_work)
        shutil.copy2(mut_src, mut_work / "journal.blood")
        rc, pl, out, err = run_blood(mut_work, mut_db, ["test"])
        failed = int(pl.get("failed", 0)) if pl else 0
        caught = rc == 1 and bool(pl) and pl.get("ok") is False and failed > 0
        steps.append(
            check_step(
                step_name,
                caught,
                f"caught (failed={failed})"
                if caught
                else f"did not catch {mutant} (rc={rc}, failed={failed}): {short_diag(pl, out, err)}",
            )
        )
    return steps


def _run_c_harness(
    oracle: pathlib.Path,
    tmp: pathlib.Path,
    out_lib: pathlib.Path,
    harness_name: str,
    ok_marker: str,
    *,
    extra_env: dict[str, str] | None = None,
) -> tuple[bool, str]:
    cc = os.environ.get("BLOOD_CC") or shutil.which("clang")
    if not cc:
        return False, "clang not found to compile C11 harness"
    harness_c = tmp / harness_name
    harness_bin = tmp / ("harness.exe" if os.name == "nt" else "harness")
    shutil.copy2(oracle / harness_name, harness_c)
    if os.name == "nt":
        link_target = str(out_lib.with_suffix(".lib")) if out_lib.with_suffix(".lib").is_file() else str(out_lib)
        cc_cmd = [
            cc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{tmp}",
            str(harness_c),
            link_target,
            "-o",
            str(harness_bin),
        ]
    elif sys.platform == "darwin":
        cc_cmd = [
            cc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{tmp}",
            str(harness_c),
            str(out_lib),
            "-Wl,-rpath,@loader_path",
            f"-Wl,-rpath,{tmp}",
            "-o",
            str(harness_bin),
        ]
    else:
        cc_cmd = [
            cc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{tmp}",
            str(harness_c),
            str(out_lib),
            f"-Wl,-rpath,{tmp}",
            "-o",
            str(harness_bin),
        ]
    cproc = subprocess.run(cc_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, check=False)
    if cproc.returncode != 0:
        return False, f"clang failed: {(cproc.stderr or cproc.stdout).strip()[:300]}"
    run_env = os.environ.copy()
    if extra_env:
        run_env.update(extra_env)
    if os.name == "nt":
        run_env["PATH"] = str(tmp) + os.pathsep + run_env.get("PATH", "")
    elif sys.platform == "darwin":
        run_env["DYLD_LIBRARY_PATH"] = str(tmp) + (":" + run_env["DYLD_LIBRARY_PATH"] if run_env.get("DYLD_LIBRARY_PATH") else "")
    rproc = subprocess.run(
        [str(harness_bin)],
        env=run_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
    )
    run_ok = rproc.returncode == 0 and ok_marker in (rproc.stdout or "")
    return (
        run_ok,
        ok_marker if run_ok else f"rc={rproc.returncode} {(rproc.stderr or rproc.stdout).strip()[:300]}",
    )


def grade_t13(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    try:
        m_ok, m_detail = _check_pure_caps_manifest(work, expected_name="t13_stateful_layer_linear_cleanup")
    except ValueError as exc:
        steps.append(check_step("manifest_pure_caps", False, str(exc)))
        return steps
    steps.append(check_step("manifest_pure_caps", m_ok, m_detail))

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    shutil.copy2(oracle / "oracle_t13_tests.blood", work / "oracle_t13_tests.blood")
    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t13_tests.blood"])
    ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 4
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(check_step("oracle_tests", ok, short_diag(pl, out, err) if not ok else f"passed={pl.get('passed')}"))
    return steps


def _strip_blood_comments_and_strings(text: str) -> str:
    """Strip Blood // line comments, /* */ block comments (nested), strings, and char literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            if i < n:
                out.append("\n")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(" ")
            continue
        if ch == "r":
            j = i + 1
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                prev_ch = text[i - 1] if i > 0 else ""
                if not (prev_ch.isalnum() or prev_ch == "_"):
                    closing = '"' + ("#" * (j - (i + 1)))
                    end = text.find(closing, j + 1)
                    i = n if end == -1 else end + len(closing)
                    out.append(" ")
                    continue
        if ch == '"':
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            if i < n:
                i += 1
            out.append(" ")
            continue
        if ch == "'":
            j = i + 1
            if j < n and text[j] == "\\":
                j += 1
                if j < n:
                    if text[j] == "x" and j + 2 < n:
                        j += 3
                    elif text[j] == "u" and j + 1 < n and text[j + 1] == "{":
                        close_b = text.find("}", j + 2)
                        j = n if close_b == -1 else close_b + 1
                    else:
                        j += 1
                if j < n and text[j] == "'":
                    i = j + 1
                    out.append(" ")
                    continue
            elif j + 1 < n and text[j + 1] == "'":
                i = j + 2
                out.append(" ")
                continue
        out.append(ch)
        i += 1
    return "".join(out)


_VERIFY_API_CALL_RES = {
    api: re.compile(rf"\b{re.escape(api)}\s*[<( {{]".replace(" ", ""))
    for api in ("verify.property", "verify.compare", "verify.breaks")
}


def _check_t14_manifest(ws: pathlib.Path) -> tuple[bool, str]:
    ws_mp = ws / "workspace.blood"
    if not ws_mp.is_file():
        return False, "missing workspace.blood"
    ws_parsed = parse_manifest_file(ws_mp)
    bad: list[str] = []

    tc = ws_parsed.get("toolchain")
    if not isinstance(tc, str) or not tc.strip():
        bad.append("workspace.blood:missing_toolchain")

    _check_grants_list("workspace.blood", ws_parsed.get("grants"), bad)
    member_dirs, member_errors = _expand_workspace_members(ws, ws_parsed)
    bad.extend(member_errors)
    ws_resolved = ws.resolve()
    declared_rels = {m.relative_to(ws_resolved).as_posix() for m in member_dirs}
    for req in ("core", "cli"):
        if req not in declared_rels:
            bad.append(f"workspace.blood:missing_member:{req}")

    for extra in sorted(ws.rglob("package.blood")):
        rel = extra.relative_to(ws)
        if any(part in _SKIP_DIRS or part.startswith(".blood-eval-db") for part in rel.parts):
            continue
        parent_rel = extra.parent.resolve().relative_to(ws_resolved).as_posix()
        if parent_rel not in declared_rels:
            bad.append(f"undeclared_member:{parent_rel}")

    core_mp = ws / "core" / "package.blood"
    if core_mp.is_file():
        core = parse_manifest_file(core_mp)
        if "toolchain" in core:
            bad.append("core:toolchain_not_hoisted")
        if core.get("caps") != []:
            bad.append(f"core:caps:{core.get('caps')!r}")
        test_caps = core.get("test_caps")
        if not isinstance(test_caps, list) or ".Scheduler" not in test_caps:
            bad.append(f"core:test_caps_missing_scheduler:{test_caps!r}")
        elif set(test_caps) != {".Scheduler"}:
            bad.append(f"core:unexpected_test_caps:{test_caps!r}")
        tdeps = core.get("test_deps")
        has_verify = False
        if isinstance(tdeps, list):
            for d in tdeps:
                if isinstance(d, dict) and d.get("name") == "verify":
                    if d.get("source") == ".Blood":
                        has_verify = True
                    else:
                        bad.append(f"core:verify_source_not_blood:{d.get('source')!r}")
        if not has_verify:
            bad.append("core:missing_test_dep_verify")
        _check_deps_list("core", "deps", core.get("deps"), bad)
        _check_deps_list(
            "core",
            "test_deps",
            tdeps,
            bad,
            allow_omitted_caps_for_blood_deps=frozenset({"verify"}),
        )
        _check_grants_list("core", core.get("grants"), bad)
        if "ffi" in core and core["ffi"] != ".None":
            bad.append(f"core:ffi:{core['ffi']!r}")

    cli_mp = ws / "cli" / "package.blood"
    if cli_mp.is_file():
        cli = parse_manifest_file(cli_mp)
        if "toolchain" in cli:
            bad.append("cli:toolchain_not_hoisted")
        cli_caps = cli.get("caps")
        if not isinstance(cli_caps, list):
            bad.append(f"cli:caps_omitted:{cli_caps!r}")
        elif not set(cli_caps).issubset({".Stdio"}):
            bad.append(f"cli:unexpected_caps:{cli_caps!r}")
        cli_test_caps = cli.get("test_caps")
        if cli_test_caps is not None and cli_test_caps != []:
            bad.append(f"cli:test_caps:{cli_test_caps!r}")
        if "ffi" in cli and cli["ffi"] != ".None":
            bad.append(f"cli:ffi:{cli['ffi']!r}")
        cli_deps = cli.get("deps")
        has_core_dep = isinstance(cli_deps, list) and any(
            isinstance(d, dict) and d.get("name") == "core" for d in cli_deps
        )
        if not has_core_dep:
            bad.append("cli:missing_dep_core")
        _check_deps_list("cli", "deps", cli_deps, bad)
        _check_deps_list("cli", "test_deps", cli.get("test_deps"), bad)
        _check_grants_list("cli", cli.get("grants"), bad)

    return len(bad) == 0, "ok" if not bad else "; ".join(bad)


def grade_t14(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    try:
        m_ok, m_detail = _check_t14_manifest(work)
    except ValueError as exc:
        steps.append(check_step("manifest_workspace_di", False, str(exc)))
        return steps
    steps.append(check_step("manifest_workspace_di", m_ok, m_detail))

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    # Verify agent's core tests actually call verify.property, verify.compare, and verify.breaks.
    core_test_src = ""
    for tf in sorted((work / "core").glob("*_tests.blood")):
        core_test_src += "\n" + tf.read_text(encoding="utf-8", errors="replace")
    core_test_code = _strip_blood_comments_and_strings(core_test_src)
    missing_verify_apis = [
        api for api, pat in _VERIFY_API_CALL_RES.items() if not pat.search(core_test_code)
    ]
    steps.append(
        check_step(
            "core_tests_use_verify",
            len(missing_verify_apis) == 0,
            "ok" if not missing_verify_apis else f"missing: {', '.join(missing_verify_apis)}",
        )
    )

    cli_bin = tmp / ("cli_bin.exe" if os.name == "nt" else "cli_bin")
    rc, pl, out, err = run_blood(work, db, ["build", "cli.main", "-o", str(cli_bin)])
    cli_ok = rc == 0 and cli_bin.is_file()
    steps.append(check_step("build_cli", cli_ok, "ok" if cli_ok else short_diag(pl, out, err)))

    rc, pl, out, err = run_blood(work, db, ["test", "--list"])
    listed = int(pl.get("listed", 0)) if pl else 0
    steps.append(check_step("agent_tests_listed", rc == 0 and listed > 0, f"listed={listed}"))

    rc, pl, out, err = run_blood(work, db, ["test"])
    agent_ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) > 0
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(
        check_step(
            "agent_tests_pass",
            agent_ok,
            f"passed={pl.get('passed')}" if agent_ok else short_diag(pl, out, err),
        )
    )

    # Mutation check: agent's own tests must catch drop-last bug in core.batch_score_par.
    mut_work = tmp / "mut_drop_last_work"
    mut_db = tmp / "mut_drop_last_db"
    copy_tree(ws, mut_work)
    shutil.copy2(oracle / "mutants" / "drop_last.blood", mut_work / "core" / "core.blood")
    rc, pl, out, err = run_blood(mut_work, mut_db, ["test"])
    mut_failed = int(pl.get("failed", 0)) if pl else 0
    mut_caught = rc == 1 and bool(pl) and pl.get("ok") is False and mut_failed > 0
    steps.append(
        check_step(
            "mutant_drop_last",
            mut_caught,
            f"caught (failed={mut_failed})"
            if mut_caught
            else f"did not catch drop_last (rc={rc}, failed={mut_failed}): {short_diag(pl, out, err)}",
        )
    )

    # Hidden oracle tests covering DI dispatch, deterministic VM, and native PoolTasks.
    oracle_work = tmp / "oracle_work"
    oracle_db = tmp / "oracle_db"
    copy_tree(ws, oracle_work)
    shutil.copy2(oracle / "oracle_t14_tests.blood", oracle_work / "core" / "oracle_t14_tests.blood")
    rc, pl, out, err = run_blood(
        oracle_work,
        oracle_db,
        ["test", "core/oracle_t14_tests.blood", "-k", "oracle t14 batch_score_par matches seq deterministic", "--engine", "vm"],
    )
    ok_vm = rc == 0 and bool(pl) and pl.get("ok") is True and int(pl.get("passed", 0)) >= 1
    steps.append(check_step("oracle_par_vm", ok_vm, short_diag(pl, out, err) if not ok_vm else f"passed={pl.get('passed')}"))

    rc, pl, out, err = run_blood(oracle_work, oracle_db, ["test", "core/oracle_t14_tests.blood"])
    ok_native = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 3
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(
        check_step(
            "oracle_tests_native",
            ok_native,
            short_diag(pl, out, err) if not ok_native else f"passed={pl.get('passed')}",
        )
    )

    # Capability probe: isolate `core` as a root (v0.0.26 #8271) so `core.entry` is checked.
    probe_ws = tmp / "probe_core_fs"
    probe_db = tmp / "probe_core_fs_db"
    copy_tree(ws, probe_ws)
    _isolate_workspace_member(probe_ws, "core")
    core_mp_probe = probe_ws / "core" / "package.blood"
    core_manifest = parse_manifest_file(core_mp_probe)
    core_manifest["entry"] = "core.oracle_probe_fs.main"
    core_mp_probe.write_text(render_manifest_value(core_manifest) + "\n", encoding="utf-8")
    shutil.copy2(oracle / "probe_fs.blood", probe_ws / "core" / "probe_fs.blood")
    rc, pl, out, err = run_blood(probe_ws, probe_db, ["check"])
    diag_blob = json.dumps(pl.get("diagnostics", [])) if pl else ""
    fs_blocked = (
        rc != 0
        and bool(pl)
        and pl.get("ok") is False
        and "does not declare capability" in diag_blob
        and ".Fs" in diag_blob
    )
    steps.append(
        check_step(
            "core_blocks_fs",
            fs_blocked,
            "rejected as required" if fs_blocked else f"ALLOWED or wrong error (rc={rc}): {short_diag(pl, out, err)}",
        )
    )
    return steps


def grade_t15(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    try:
        m_ok, m_detail = _check_pure_caps_manifest(work, expected_name="t15_contracts_refinement_soa")
    except ValueError as exc:
        steps.append(check_step("manifest_pure_caps", False, str(exc)))
        return steps
    steps.append(check_step("manifest_pure_caps", m_ok, m_detail))

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    shutil.copy2(oracle / "oracle_t15_tests.blood", work / "oracle_t15_tests.blood")
    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t15_tests.blood"])
    ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 3
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(check_step("oracle_tests", ok, short_diag(pl, out, err) if not ok else f"passed={pl.get('passed')}"))

    if os.name == "nt":
        steps.append(
            check_step(
                "oracle_contract_traps",
                True,
                "skipped on Windows (POSIX TrapChild requires fork/waitpid/pipe/dup2/alarm)",
                skipped=True,
            )
        )
        return steps

    trap_ws = tmp / "trap_ws"
    trap_db = tmp / "trap_db"
    trap_ws.mkdir(parents=True)
    member_dir = trap_ws / "target"
    copy_tree(ws, member_dir)
    harness_dir = trap_ws / "oracle_trap"
    harness_dir.mkdir()
    (trap_ws / "workspace.blood").write_text('Workspace { members: ["target", "oracle_trap"] }\n', encoding="utf-8")
    (harness_dir / "package.blood").write_text(
        'Package {\n'
        '    name: "oracle_t15_trap"\n'
        '    caps: []\n'
        '    ffi: .Some { value: Ffi { symbols: ["fork", "waitpid", "pipe", "dup2", "alarm"] } }\n'
        '    deps: [Dep { name: "t15_contracts_refinement_soa", caps: [] }]\n'
        '}\n',
        encoding="utf-8",
    )
    shutil.copy2(oracle / "trap_tests.blood", harness_dir / "trap_tests.blood")
    rc, pl, out, err = run_blood(trap_ws, trap_db, ["test", "oracle_trap/trap_tests.blood"])
    ok_trap = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 2
        and int(pl.get("failed", 0)) == 0
    )
    steps.append(
        check_step(
            "oracle_contract_traps",
            ok_trap,
            short_diag(pl, out, err) if not ok_trap else f"passed={pl.get('passed')}",
        )
    )
    return steps


def _check_t16_manifest(ws: pathlib.Path) -> tuple[bool, str]:
    mp = ws / "package.blood"
    if not mp.is_file():
        return False, "missing package.blood"
    parsed = parse_manifest_file(mp)
    bad: list[str] = []
    if parsed.get("name") != "t16_ffi_sizing_abi_keep":
        bad.append(f"name={parsed.get('name')!r}")
    if parsed.get("caps") != []:
        bad.append(f"caps={parsed.get('caps')!r}")
    for key in ("test_caps", "deps", "test_deps", "grants"):
        val = parsed.get(key)
        if val is not None and val != []:
            bad.append(f"{key}={val!r}")
    ffi_val = parsed.get("ffi")
    inner: dict[str, Any] | None = None
    if isinstance(ffi_val, dict):
        cand = ffi_val.get("value") if "_tag" in ffi_val else ffi_val
        if isinstance(cand, dict):
            inner = cand
    syms: list[str] = []
    if inner is not None and isinstance(inner.get("symbols"), list):
        syms = [str(s) for s in inner["symbols"]]
    if not syms:
        bad.append("ffi.symbols missing or empty")
    if any("*" in s or s == "@indirect" for s in syms):
        bad.append(f"wildcard/indirect symbol disallowed: {syms}")
    if set(syms) != T16_REQUIRED_SYMBOLS:
        bad.append(f"ffi.symbols must be {sorted(T16_REQUIRED_SYMBOLS)}, got {sorted(syms)}")
    if inner is not None:
        for target_key in ("common", "macos", "linux", "windows"):
            link = inner.get(target_key)
            if isinstance(link, dict):
                flags = link.get("ld_flags")
                if isinstance(flags, list) and any(str(f) == "--allow-undefined" for f in flags):
                    bad.append(f"ffi.{target_key}.ld_flags disallows --allow-undefined")
    return len(bad) == 0, "ok" if not bad else "; ".join(bad)


def grade_t16(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    try:
        m_ok, m_detail = _check_t16_manifest(work)
    except ValueError as exc:
        steps.append(check_step("manifest_ffi_allowlist", False, str(exc)))
        return steps
    steps.append(check_step("manifest_ffi_allowlist", m_ok, m_detail))

    # Restore authoritative native_sink.c so C side cannot be bypassed.
    shutil.copy2(oracle / "native_sink.c", work / "native_sink.c")

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    lib_ext = ".dylib" if sys.platform == "darwin" else (".dll" if os.name == "nt" else ".so")
    out_lib = tmp / f"libt16_abi{lib_ext}"
    out_hdr = tmp / "t16_abi.h"
    rc, pl, out, err = run_blood(
        work,
        db,
        [
            "build",
            "t16_ffi_sizing_abi_keep",
            "--emit",
            "cdylib",
            "--emit-header",
            str(out_hdr),
            "-o",
            str(out_lib),
        ],
    )
    build_ok = rc == 0 and out_lib.is_file() and out_hdr.is_file()
    steps.append(check_step("build_cdylib_header", build_ok, "ok" if build_ok else short_diag(pl, out, err)))
    if not build_ok:
        return steps

    hdr_text = out_hdr.read_text(encoding="utf-8", errors="replace")
    hdr_ok = (
        "blood_format_prefix" in hdr_text
        and "blood_sink_digest" in hdr_text
        and "blood_last_trap_code" in hdr_text
        and "<stdbool.h>" in hdr_text
    )
    steps.append(check_step("header_symbols", hdr_ok, "ok" if hdr_ok else "missing expected C declarations"))
    if not hdr_ok:
        return steps

    sink_log = tmp / "t16_sink.log"
    run_ok, run_detail = _run_c_harness(
        oracle,
        tmp,
        out_lib,
        "harness.c",
        "T16_HARNESS_OK",
        extra_env={"T16_SINK_LOG": str(sink_log)},
    )
    steps.append(check_step("c_harness_sizing_keep", run_ok, run_detail))
    return steps


def grade_t17(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    try:
        m_ok, m_detail = _check_pure_caps_manifest(work, expected_name="t17_v026_patterns_storable_forwarding")
    except ValueError as exc:
        steps.append(check_step("manifest_pure_caps", False, str(exc)))
        return steps
    steps.append(check_step("manifest_pure_caps", m_ok, m_detail))

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    shutil.copy2(oracle / "oracle_t17_tests.blood", work / "oracle_t17_tests.blood")
    rc, pl, out, err = run_blood(work, db, ["test", "oracle_t17_tests.blood"])
    ok = (
        rc == 0
        and bool(pl)
        and pl.get("ok") is True
        and int(pl.get("passed", 0)) >= 4
        and int(pl.get("failed", 0)) == 0
        and int(pl.get("refused", 0)) == 0
    )
    steps.append(check_step("oracle_tests", ok, short_diag(pl, out, err) if not ok else f"passed={pl.get('passed')}"))
    return steps


def grade_t18(ws: pathlib.Path, oracle: pathlib.Path, tmp: pathlib.Path) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    work = tmp / "work"
    db = tmp / "db"
    copy_tree(ws, work)

    try:
        m_ok, m_detail = _check_pure_caps_manifest(work, expected_name="t18_v026_tape_release_hot_box")
    except ValueError as exc:
        steps.append(check_step("manifest_pure_caps", False, str(exc)))
        return steps
    steps.append(check_step("manifest_pure_caps", m_ok, m_detail))

    rc, pl, out, err = run_blood(work, db, ["check"])
    steps.append(check_step("check", rc == 0 and bool(pl and pl.get("ok") is True), short_diag(pl, out, err)))
    if not steps[-1]["ok"]:
        return steps

    rc, _pl, out, err = run_blood(work, db, ["lint"])
    steps.append(check_lint_step("lint", rc, out, err))

    # Auto-routed default run (VM for pure Tape tests, native for std.hot) + forced native --release.
    # Blood 0.0.26 refuses non-VM tests in the same file before applying -k, so allow unrelated
    # native-only refusals on the VM tape sub-check as long as >= 1 tape test actually passed on VM.
    for label, extra, min_pass, allow_non_tape_refusals in (
        ("agent_tests_auto", [], 2, False),
        ("agent_tests_tape_vm", ["--engine", "vm", "-k", "tape"], 1, True),
        ("agent_tests_release", ["--engine", "native", "--release"], 2, False),
    ):
        rc, pl, out, err = run_blood(work, db, ["test", *extra, "lib_tests.blood"])
        refusals = (pl.get("refusals") or []) if isinstance(pl, dict) else []
        non_tape_native_only = (
            allow_non_tape_refusals
            and isinstance(pl, dict)
            and int(pl.get("refused", 0)) == len(refusals)
            and all(
                isinstance(r, dict)
                and r.get("why") == "host effects require native execution"
                and "tape" not in str(r.get("name") or "").split(".", 1)[-1].lower()
                for r in refusals
            )
        )
        ok = (
            bool(pl)
            and int(pl.get("passed", 0)) >= min_pass
            and int(pl.get("failed", 0)) == 0
            and ((rc == 0 and pl.get("ok") is True and int(pl.get("refused", 0)) == 0) or non_tape_native_only)
        )
        steps.append(check_step(label, ok, short_diag(pl, out, err) if not ok else f"passed={pl.get('passed')}"))

    shutil.copy2(oracle / "oracle_t18_tests.blood", work / "oracle_t18_tests.blood")
    for label, extra, min_pass, allow_non_tape_refusals in (
        ("oracle_tests_auto", [], 3, False),
        ("oracle_tests_tape_vm", ["--engine", "vm", "-k", "tape"], 1, True),
        ("oracle_tests_release", ["--engine", "native", "--release"], 3, False),
    ):
        rc, pl, out, err = run_blood(work, db, ["test", *extra, "oracle_t18_tests.blood"])
        refusals = (pl.get("refusals") or []) if isinstance(pl, dict) else []
        non_tape_native_only = (
            allow_non_tape_refusals
            and isinstance(pl, dict)
            and int(pl.get("refused", 0)) == len(refusals)
            and all(
                isinstance(r, dict)
                and r.get("why") == "host effects require native execution"
                and "tape" not in str(r.get("name") or "").split(".", 1)[-1].lower()
                for r in refusals
            )
        )
        ok = (
            bool(pl)
            and int(pl.get("passed", 0)) >= min_pass
            and int(pl.get("failed", 0)) == 0
            and ((rc == 0 and pl.get("ok") is True and int(pl.get("refused", 0)) == 0) or non_tape_native_only)
        )
        steps.append(check_step(label, ok, short_diag(pl, out, err) if not ok else f"passed={pl.get('passed')}"))
    return steps


GRADERS = {
    "T1_api_reuse": grade_t1,
    "T2_ownership_linear_trap": grade_t2,
    "T3_bench_perf_budget": grade_t3,
    "T4_lint_dead_rewrite": grade_t4,
    "T5_security_caps_crypto": grade_t5,
    "T6_verify_fault_sim": grade_t6,
    "T7_concurrency_io": grade_t7,
    "T8_ffi_abi_safety": grade_t8,
    "T9_effects_layers_views": grade_t9,
    "T10_wasm_bytes_coop": grade_t10,
    "T11_simd_overflow_wasm": grade_t11,
    "T12_verify_sim_model": grade_t12,
    "T13_stateful_layer_linear_cleanup": grade_t13,
    "T14_workspace_di_caps_verify": grade_t14,
    "T15_contracts_refinement_soa": grade_t15,
    "T16_ffi_sizing_abi_keep": grade_t16,
    "T17_v026_patterns_storable_forwarding": grade_t17,
    "T18_v026_tape_release_hot_box": grade_t18,
}


def grade_task(task_id: str, workspace: pathlib.Path) -> dict[str, Any]:
    tasks = load_tasks()
    if task_id not in tasks:
        raise ValueError(f"unknown task_id: {task_id}")
    oracle = EVALS_DIR / tasks[task_id]["oracle"]
    fixture = EVALS_DIR / tasks[task_id]["fixture"]
    ws_resolved = workspace.resolve()
    t0 = time.monotonic()
    lint_cfg_step = check_no_unexpected_lint_config(ws_resolved, fixture.resolve())
    with tempfile.TemporaryDirectory(prefix=f"agy_blood_eval_{task_id}_") as td:
        steps = [lint_cfg_step, *GRADERS[task_id](ws_resolved, oracle.resolve(), pathlib.Path(td))]
    elapsed = round(time.monotonic() - t0, 3)
    passed = all(s["ok"] for s in steps)
    return {
        "task_id": task_id,
        "axis": tasks[task_id]["axis"],
        "workspace": str(workspace),
        "ok": passed,
        "elapsed_s": elapsed,
        "steps": steps,
    }


def run_selftest(only_task: str | None = None) -> tuple[bool, dict[str, Any]]:
    tasks = load_tasks()
    task_ids = [only_task] if only_task else list(tasks.keys())
    results: list[dict[str, Any]] = []
    all_ok = True
    t0 = time.monotonic()
    for tid in task_ids:
        t = tasks[tid]
        fix_res = grade_task(tid, EVALS_DIR / t["fixture"])
        gold_res = grade_task(tid, EVALS_DIR / t["gold"])
        ok = (not fix_res["ok"]) and gold_res["ok"]
        if not ok:
            all_ok = False
        results.append(
            {
                "task_id": tid,
                "selftest_ok": ok,
                "fixture_ok": fix_res["ok"],
                "fixture_elapsed_s": fix_res["elapsed_s"],
                "fixture_failed_steps": [s["step"] for s in fix_res["steps"] if not s["ok"]],
                "gold_ok": gold_res["ok"],
                "gold_elapsed_s": gold_res["elapsed_s"],
                "gold_steps": gold_res["steps"],
            }
        )
    return all_ok, {
        "selftest_ok": all_ok,
        "elapsed_s": round(time.monotonic() - t0, 3),
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Objective 0-token grader for agy-blood evals.")
    parser.add_argument("--selftest", action="store_true", help="Verify unpatched fixture FAIL and gold PASS for tasks.")
    parser.add_argument("--task", help="Task ID (required unless --selftest runs all tasks).")
    parser.add_argument("--workspace", help="Path to workspace/package to grade.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    if args.selftest:
        ok, report = run_selftest(args.task)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            for r in report["results"]:
                status = "PASS" if r["selftest_ok"] else "FAIL"
                print(
                    f"[{status}] {r['task_id']}: fixture={'FAIL' if not r['fixture_ok'] else 'UNEXPECTED_PASS'} "
                    f"({r['fixture_elapsed_s']}s, failed={r['fixture_failed_steps']}) | "
                    f"gold={'PASS' if r['gold_ok'] else 'FAIL'} ({r['gold_elapsed_s']}s)"
                )
                if not r["gold_ok"]:
                    for st in r["gold_steps"]:
                        if not st["ok"]:
                            print(f"    gold step FAIL {st['step']}: {st['detail']}")
            print(f"Selftest {'OK' if ok else 'FAILED'} in {report['elapsed_s']}s")
        return 0 if ok else 1

    if not args.task or not args.workspace:
        parser.error("--task and --workspace are required when not using --selftest")

    res = grade_task(args.task, pathlib.Path(args.workspace))
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"[{'PASS' if res['ok'] else 'FAIL'}] {res['task_id']} ({res['elapsed_s']}s)")
        for st in res["steps"]:
            mark = "skip" if st.get("skipped") else ("ok" if st["ok"] else "FAIL")
            print(f"  - {mark} {st['step']}: {st['detail']}")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

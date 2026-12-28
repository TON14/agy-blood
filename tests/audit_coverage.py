#!/usr/bin/env python3
"""Deterministic coverage oracle for agy-blood against the live Blood toolchain.

Queries the installed `blood` binary (`--help-all`, `<verb> -h`, `guide list`,
`guide packages`) and `share/skill/{std.sig,pkg.sig}` and audits 7 strict axes:

  1. cli_verbs:         Every verb from `blood --help-all` (word-boundary match)
  2. cli_flags:         High-leverage verb flags parsed from BOTH `usage:` and `flags:`
  3. guide_topics:      Every topic from `blood guide list` (word-boundary match)
  4. language_features: Core syntax/attributes/traits (regex-anchored)
  5. std_gems:          High-leverage std/bind/cli/ws gems (regex-anchored)
  6. pkg_categories:    All real categories under `# Blood packages` in `blood guide packages`
  7. live_probe:        Exact parity of `scripts/blood_probe.py` against live Blood
                        (verbs, all flags_by_verb incl. test, topics, pkg_categories,
                        std/pkg namespaces, --scope cli|guide|std|pkg, error exit)

Fails loudly on zero-parsed axes (never reports 0/0 = 100%).
Also performs a reverse check confirming cited `blood <verb>` flags exist live.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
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

# Only genuinely low-signal/formatting flags are excluded; every workflow flag is audited.
LOW_SIGNAL_FLAGS = {
    "--allow-exit",
    "--bytes",
    "--color",
    "--db",
    "--entry",
    "--file",
    "--format",
    "--help",
    "--in",
    "--limit",
    "--name",
    "--names",
    "--no-color",
    "--path",
    "--sample",
    "--sampler",
    "--slot",
    "--stage-only",
    "--store-branch",
    "--symbols",
    "--version",
    "--all",
    "--all-errors",
    "--bin",
    "--kind",
}


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, timeout: float = 15.0) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def plugin_corpus() -> str:
    chunks: list[str] = []
    for sub in ("rules", "skills", "agents"):
        d = ROOT / sub
        if not d.is_dir():
            continue
        for f in sorted(d.rglob("*.md")):
            chunks.append(f.read_text(encoding="utf-8", errors="replace"))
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
    pct = round((found / len(items)) * 100.0, 1)
    return {"found": found, "total": len(items), "pct": pct, "missing": missing}


def check_live_probe(
    verbs: list[str],
    flags_by_verb: dict[str, list[str]],
    topics: list[str],
    pkg_cats: list[str],
) -> dict:
    probe = ROOT / "scripts" / "blood_probe.py"
    checks: list[tuple[str, bool]] = []
    if not probe.is_file():
        return {"found": 0, "total": 1, "pct": 0.0, "missing": ["scripts/blood_probe.py missing"]}

    rc, out, _ = run_cmd([sys.executable, str(probe), "--catalog", "--json"])
    if rc != 0:
        return {"found": 0, "total": 1, "pct": 0.0, "missing": [f"probe --catalog exited {rc}"]}
    cat = json.loads(out)
    checks.append(("catalog.verbs_exact", cat.get("verbs") == verbs))
    checks.append(("catalog.flags_exact", cat.get("flags_by_verb") == flags_by_verb))
    checks.append(("catalog.test_flags_nonempty", len(cat.get("flags_by_verb", {}).get("test", [])) >= 15))
    checks.append(("catalog.topics_exact", [t["id"] for t in cat.get("topics", [])] == topics))
    checks.append(("catalog.pkg_categories_exact", cat.get("pkg_categories") == pkg_cats))
    checks.append(("catalog.std_sig_indexed", bool(cat.get("has_std_sig")) and len(cat.get("std_namespaces", [])) >= 200))
    checks.append(("catalog.pkg_sig_indexed", bool(cat.get("has_pkg_sig")) and len(cat.get("pkg_namespaces", [])) >= 50))

    for scope, term, field in (
        ("cli", "diff-asm", "cli"),
        ("guide", "concurrency", "guide"),
        ("std", "SlotMap", "std"),
        ("pkg", "bsqlite", "packages"),
    ):
        src, sout, _ = run_cmd([sys.executable, str(probe), "--search", term, "--scope", scope, "--json"])
        ok = src == 0 and bool(json.loads(sout).get(field))
        checks.append((f"search.{scope}({term})", ok))

    # Missing blood CLI must fail non-zero on --catalog.
    clean_env = {k: v for k, v in os.environ.items() if k != "LOCALAPPDATA"}
    clean_env["HOME"] = "/nonexistent"
    clean_env["USERPROFILE"] = "/nonexistent"
    clean_env["PATH"] = "/nonexistent"
    mrc, _, _ = run_cmd([sys.executable, str(probe), "--catalog", "--json"], env=clean_env)
    checks.append(("catalog.missing_blood_rc_nonzero", mrc != 0))

    missing = [name for name, ok in checks if not ok]
    found = len(checks) - len(missing)
    return {"found": found, "total": len(checks), "pct": round((found / len(checks)) * 100.0, 1), "missing": missing}


def parse_global_flag_info(blood_bin: Path, verbs: list[str]) -> tuple[dict[str, set[str]], set[str]]:
    """Parse per-verb `global:` flags and value-taking global flags from live CLI help."""
    rc, help_all, _ = run_cmd([str(blood_bin), "--help-all"])
    if rc != 0 or not help_all:
        raise RuntimeError(f"blood --help-all failed (rc={rc})")
    m = re.search(r"^Global flags:\s*(.+)$", help_all, re.M)
    if not m:
        raise RuntimeError("blood --help-all missing Global flags line")
    value_global_flags = set(re.findall(r"(--[a-z][a-z0-9-]*)[ =][A-Za-z0-9_|]+", m.group(1)))
    if not value_global_flags:
        raise RuntimeError("blood --help-all parsed zero value-taking global flags")

    global_flags_by_verb: dict[str, set[str]] = {}
    for verb in verbs:
        vrc, vout, _ = run_cmd([str(blood_bin), verb, "-h"])
        if vrc != 0 or not vout:
            raise RuntimeError(f"blood {verb} -h failed (rc={vrc})")
        gm = re.search(r"^global:\s*(.+)$", vout, re.M)
        if not gm:
            raise RuntimeError(f"blood {verb} -h missing global: line")
        gflags = set(re.findall(r"--[a-z][a-z0-9-]*", gm.group(1)))
        if not gflags:
            raise RuntimeError(f"blood {verb} -h parsed zero global flags")
        global_flags_by_verb[verb] = gflags
    return global_flags_by_verb, value_global_flags


def check_ghost_flags(
    corpus: str,
    flags_by_verb: dict[str, list[str]],
    global_flags_by_verb: dict[str, set[str]],
    value_global_flags: set[str],
) -> dict:
    """Confirm every `blood ... <verb> ... --flag` exists on that verb or its `global:` line."""
    ghost_flags: list[str] = []
    for span in re.findall(r"`([^`]+)`", corpus):
        for seg in re.split(r"\s*&&\s*|\s*;\s*|\s+\|\s+", span):
            seg = re.split(r"\s+--\s+", seg, maxsplit=1)[0].strip()
            toks = seg.split()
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
                continue
            verb_globals = global_flags_by_verb.get(verb, set())
            allowed = set(flags_by_verb[verb]) | verb_globals
            for fname in leading_globals:
                if fname not in verb_globals and f"{verb}:{fname}" not in ghost_flags:
                    ghost_flags.append(f"{verb}:{fname}")
            for tok in toks[i + 1 :]:
                for f in re.findall(r"--[a-z][a-z0-9-]*", tok):
                    if f not in allowed and f"{verb}:{f}" not in ghost_flags:
                        ghost_flags.append(f"{verb}:{f}")
    return {
        "found": 0 if ghost_flags else 1,
        "total": 1,
        "pct": 0.0 if ghost_flags else 100.0,
        "missing": ghost_flags,
    }


def evaluate(blood_bin: Path) -> dict:
    corpus = plugin_corpus()
    verbs, flags_by_verb, cli_err = blood_probe.parse_cli_catalog(blood_bin)
    topics_raw, guide_err = blood_probe.parse_guide_topics(blood_bin)
    pkg_cats, _, pkg_err = blood_probe.parse_pkg_guide(blood_bin)
    if cli_err or guide_err or pkg_err:
        raise RuntimeError("; ".join(x for x in (cli_err, guide_err, pkg_err) if x))
    global_flags_by_verb, value_global_flags = parse_global_flag_info(blood_bin, verbs)

    topics = [t["id"] for t in topics_raw]
    all_flags = sorted({f for fl in flags_by_verb.values() for f in fl if f not in LOW_SIGNAL_FLAGS})

    verb_items = [(v, rf"\b{re.escape(v)}\b") for v in verbs]
    flag_items = [(f, re.escape(f) + r"(?![a-z0-9-])") for f in all_flags]
    topic_items = [(t, rf"(?:`{re.escape(t)}`|\bblood guide {re.escape(t)}\b)") for t in topics]
    cat_items = [(c, re.escape(c)) for c in pkg_cats]

    axes = {
        "cli_verbs": score_regex("cli_verbs", corpus, verb_items),
        "cli_flags": score_regex("cli_flags", corpus, flag_items),
        "guide_topics": score_regex("guide_topics", corpus, topic_items),
        "language_features": score_regex("language_features", corpus, LANGUAGE_FEATURES),
        "std_gems": score_regex("std_gems", corpus, STD_GEMS),
        "pkg_categories": score_regex("pkg_categories", corpus, cat_items),
        "live_probe": check_live_probe(verbs, flags_by_verb, topics, pkg_cats),
        "no_ghost_flags": check_ghost_flags(corpus, flags_by_verb, global_flags_by_verb, value_global_flags),
    }

    macro_pct = round(sum(a["pct"] for a in axes.values()) / len(axes), 1)
    ok = all(not a["missing"] for a in axes.values())
    return {"ok": ok, "macro_pct": macro_pct, "axes": axes}


def main() -> int:
    as_json = "--json" in sys.argv[1:]
    blood_bin = blood_probe.locate_blood()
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
            print(f"  [{status}] {name:<18} {res['found']:>3}/{res['total']:<3} ({res['pct']:>5.1f}%)")
            if res["missing"]:
                print(
                    f"         missing: {', '.join(res['missing'][:25])}"
                    + (f" (+{len(res['missing']) - 25} more)" if len(res["missing"]) > 25 else "")
                )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

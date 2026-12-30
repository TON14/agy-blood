#!/usr/bin/env python3
"""Zero-daemon live capability probe & index searcher for the Blood toolchain.

Queries the installed `blood` binary (and sibling `blood-dev` / `blood lsp`)
and its live `share/skill/{std.sig,pkg.sig,references}` files directly — zero
stale snapshots, zero external dependencies, stdlib only.

Modes:
  --env              Active Blood CLI (+ blood-dev), nearest manifest, BLOOD_* vars, host tools
  --catalog          Live verbs, flags per verb, guide topics, std/pkg namespaces (cached by binary fingerprint)
  --search TERM      Multi-token ranked search across CLI help, guides, pkg list,
                     std.sig, pkg.sig, upstream refs/migrations, and examples/*.blood
                     (use --search=--flag for flags)
  --sig SYM [SYM...] Zero-store instant untruncated signature lookup from live
                     std.sig and pkg.sig (exact, direct children, unambiguous suffix/CI)
  --examples [Q]     List or inspect live compiling `share/skill/examples/*.blood`
                     recipes (pass filename stem like `memfs` or search query)
  --deep-guides      Also search full bodies of all `blood guide <topic>` outputs
                     and share/skill/references + share/migrations prose
                     (auto-enabled as fallback when guide list hits are empty)
  --explain [CODE]   List all indexed codes, or decode a Blood checker error code,
                     runtime trap, CLI refusal, lint rule, or pasted diagnostic line
  --doctor           Single fast JSON preflight checking toolchain, blood-dev, pin,
                     git dirtiness, BLOOD_DAEMON (removed in 0.0.26), Clang/ld.lld/wasm-ld/llvm-profdata,
                     share files (incl. guide/), rewrite passes, and Linux perf
  --gate             Run `blood --json check` -> `blood --format=compact test` ->
                     `blood --json lint` with live inline --explain hints on failure
  --health           Workspace architecture health: `blood --json map --hotspots --smells --deps`
                     + `blood --json lint --dead`
  --lsp ACTION       One-shot zero-daemon `blood lsp` query:
                     hover | def | doc-symbols | ws-symbols | diagnostics | folding | capabilities
                     (optional --overlay PATH sends full-sync didChange after didOpen)
  --callers SYM      Query reverse references/callers via `blood show --callers --json`
                     (optional --kind calls|types|traits|impls|all)
  --check-wasm PATH  Structurally verify a Wasm binary (order, types, imports, exports,
                     memory, globals, start, elem, data_count, code bodies, sizes)
                     (optional --zero-imports, --require-export SYM, --max-bytes N, --max-gzip-bytes N)
  --review-pack      Write git status/diff (workspace-scoped; excludes lockfiles/generated blobs;
                     optional --base REF or A..B / A...B, --max-pack-bytes N, --full-work)
                     and check/lint/test outputs (default dir: sibling review-packs/, pruned)
  --scope SCOPE      all | cli | guide | std | pkg | refs | examples (default: all)
  --limit N          Max hits per section in --search / --health / --lsp / --callers (1..200; default: 15)
  --timeout SEC      Timeout in seconds for --gate/--review-pack/--health/--lsp/--callers (defaults: 180/180/30/10/30)
  --no-cache         Bypass the toolchain-fingerprinted probe cache
  --cwd DIR          Target workspace directory (default: .)
  --json             Emit structured JSON instead of compact text
"""

from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import gzip
import hashlib
import json
import math
import os
import queue
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from urllib.request import url2pathname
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
    "_build",
    "_oracles",
    ".blood",
    ".venv",
    "__pycache__",
    ".mypy_cache",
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
    "BLOOD_CACHE_DIR",
    "BLOOD_CALLS",
    "BLOOD_CC",
    "BLOOD_CPU",
    "BLOOD_DAEMON",
    "BLOOD_DB",
    "BLOOD_IOS_SDK",
    "BLOOD_JOBS",
    "BLOOD_LLVM_BIN",
    "BLOOD_LOG",
    "BLOOD_NO_VERDICT_CACHE",
    "BLOOD_OBJ_CACHE",
    "BLOOD_OFFLINE",
    "BLOOD_PKG_ALLOW_LOCAL",
    "BLOOD_PKG_CACHE",
    "BLOOD_PKG_OFFICIAL_REPO",
    "BLOOD_RELEASE_REPO",
    "BLOOD_RELEASE_URL",
    "BLOOD_RT_NOCACHE",
    "BLOOD_RT_SCRUB",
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
    "BLOOD_XROS_SIMULATOR_SDK",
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
    ":(exclude)*.gltf",
    ":(exclude)*.obj",
    ":(exclude)*_report.json",
    ":(exclude)coverage.xml",
    ":(exclude)lcov.info",
    ":(exclude).blood/*",
    ":(glob,exclude)**/.blood/**",
]
PIN_VAL_RE = re.compile(r"\A[^\s\"']+\Z")
PASS_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]*\Z")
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
SIG_DECL_NAME_RE = re.compile(
    r"^(?:pub\s+)?(?:(?:shareable|linear)\s+)*(?:fn|struct|enum|trait|const|type|layer|bundle|service|extern\s+service)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)"
)
IMPL_TARGET_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)")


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
        is_win = os.name == "nt" or sys.platform == "win32"
        names = ("blood.exe", "blood") if is_win else ("blood",)
        for exe_name in names:
            fallback = home / ".blood" / "bin" / exe_name
            if safe_is_file(fallback) and (is_win or os.access(fallback, os.X_OK)):
                return fallback
    win_local = os.environ.get("LOCALAPPDATA")
    if win_local:
        cand = Path(win_local) / "Programs" / "Blood" / "bin" / "blood.exe"
        if safe_is_file(cand):
            return cand
    return None


def _parse_version_tuple(version: str | None) -> tuple[int, int, int] | None:
    if not version:
        return None
    m = re.match(r"^\s*v?(\d+)\.(\d+)\.(\d+)", version)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _version_at_least(version: str | None, minimum: tuple[int, int, int]) -> bool:
    parsed = _parse_version_tuple(version)
    return parsed is not None and parsed >= minimum


def _is_under_dir(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _preferred_toolchain_dirs(blood_bin: Path | None, version: str | None = None) -> list[Path]:
    """Return installed ~/.blood/toolchains/<ver> dirs when blood_bin dispatches via ~/.blood."""
    home = safe_home()
    if home is None:
        return []
    blood_home = home / ".blood"
    toolchains = blood_home / "toolchains"
    if not safe_is_dir(toolchains):
        return []
    if blood_bin is not None:
        try:
            resolved = blood_bin.resolve()
            blood_home_res = blood_home.resolve()
        except OSError:
            return []
        if not _is_under_dir(resolved, blood_home_res):
            return []
    dirs: list[Path] = []
    seen: set[Path] = set()

    def _add(cand: Path) -> None:
        if cand not in seen and safe_is_dir(cand):
            seen.add(cand)
            dirs.append(cand)

    if version:
        vnorm = version[1:] if version.startswith("v") else version
        _add(toolchains / f"v{vnorm}")
        _add(toolchains / vnorm)
    tc = (os.environ.get("BLOOD_TOOLCHAIN") or "").strip()
    if tc:
        tc_norm = tc[1:] if tc.startswith("v") else tc
        _add(toolchains / f"v{tc_norm}")
        _add(toolchains / tc)
    return dirs


def locate_blood_dev(blood_bin: Path | None = None, version: str | None = None) -> Path | None:
    """Locate sibling `blood-dev` utility bundled with Blood toolchains."""
    is_win = os.name == "nt" or sys.platform == "win32"
    names = ("blood-dev.exe", "blood-dev.cmd", "blood-dev.bat", "blood-dev") if is_win else ("blood-dev",)

    def _is_exec(p: Path) -> bool:
        return safe_is_file(p) and (is_win or os.access(p, os.X_OK))

    for tc_dir in _preferred_toolchain_dirs(blood_bin, version=version):
        for exe_name in names:
            cand = tc_dir / exe_name
            if _is_exec(cand):
                return cand

    if blood_bin is not None:
        dirs: list[Path] = [blood_bin.parent]
        try:
            res_parent = blood_bin.resolve().parent
            if res_parent not in dirs:
                dirs.append(res_parent)
        except OSError:
            pass
        for d in dirs:
            for exe_name in names:
                cand = d / exe_name
                if _is_exec(cand):
                    return cand

    which = shutil.which("blood-dev")
    if which:
        return Path(which)

    home = safe_home()
    if home is not None:
        for exe_name in names:
            cand = home / ".blood" / "bin" / exe_name
            if _is_exec(cand):
                return cand

    win_local = os.environ.get("LOCALAPPDATA")
    if win_local:
        cand = Path(win_local) / "Programs" / "Blood" / "bin" / "blood-dev.exe"
        if _is_exec(cand):
            return cand
    return None


def is_compiler_repo(root: Path) -> bool:
    """Return True if root or its nearest Blood manifest root is the Blood compiler repo."""
    candidates: list[Path] = [root]
    manifest_root, _ = find_nearest_manifest(root)
    if manifest_root is not None and manifest_root not in candidates:
        candidates.append(manifest_root)
    for cand in candidates:
        if safe_is_file(cand / "compiler" / "package.blood") and safe_is_dir(cand / "std"):
            return True
    return False


_CACHE_SCHEMA_VERSION = 3
_MAX_CACHE_FILES = 16
_MAX_REVIEW_PACK_FILES = 16
_MAX_REVIEW_PACK_AGE_DAYS = 7.0
_DEFAULT_MAX_PACK_BYTES = 512 * 1024
MAX_UNTRACKED_FILE_BYTES = 128 * 1024


def _probe_cache_enabled(no_cache: bool = False) -> bool:
    if no_cache:
        return False
    val = os.environ.get("AGY_BLOOD_NO_CACHE", "").strip().lower()
    return val not in ("1", "true", "yes")


def _is_junction_safe(path: Path) -> bool:
    is_junction = getattr(path, "is_junction", None)
    if not callable(is_junction):
        return False
    try:
        return bool(is_junction())
    except OSError:
        return False


def _verify_private_dir(path: Path) -> bool:
    """Return True iff path is an existing real directory owned by current user without group/other write."""
    if _is_junction_safe(path):
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return False
    if hasattr(os, "getuid"):
        if st.st_uid != os.getuid():
            return False
        if (st.st_mode & 0o022) != 0:
            return False
    return True


def _resolve_secure_cache_dir() -> Path | None:
    """Return a user-private cache directory, preferring PLUGIN_DATA/XDG/user cache over shared /tmp."""
    candidates: list[tuple[Path, Path | None]] = []
    plugin_data_raw = (os.environ.get("PLUGIN_DATA") or "").strip()
    if plugin_data_raw:
        pd_path = Path(plugin_data_raw)
        if pd_path.is_absolute():
            candidates.append((pd_path / "probe-cache", pd_path))
    if os.name == "nt":
        local_app = (os.environ.get("LOCALAPPDATA") or "").strip()
        if local_app:
            la_path = Path(local_app)
            if la_path.is_absolute():
                candidates.append((la_path / "agy-blood" / "probe-cache", None))
        candidates.append((Path(tempfile.gettempdir()) / f"agy-blood-probe-cache-{os.environ.get('USERNAME') or 'user'}", None))
    else:
        xdg_raw = (os.environ.get("XDG_CACHE_HOME") or "").strip()
        if xdg_raw:
            xdg_path = Path(xdg_raw)
            if xdg_path.is_absolute():
                candidates.append((xdg_path / "agy-blood" / "probe-cache", None))
        home = safe_home()
        if home is not None:
            candidates.append((home / ".cache" / "agy-blood" / "probe-cache", None))
        uid = str(os.getuid()) if hasattr(os, "getuid") else "user"
        candidates.append((Path(tempfile.gettempdir()) / f"agy-blood-probe-cache-{uid}", None))

    for cand, guard_parent in candidates:
        try:
            if guard_parent is not None:
                if guard_parent.exists() or guard_parent.is_symlink() or _is_junction_safe(guard_parent):
                    if not _verify_private_dir(guard_parent):
                        continue
                else:
                    missing_parents: list[Path] = []
                    cur = cand
                    while not (cur.exists() or cur.is_symlink() or _is_junction_safe(cur)):
                        missing_parents.append(cur)
                        if cur.parent == cur:
                            break
                        cur = cur.parent
                    cand.mkdir(parents=True, exist_ok=True, mode=0o700)
                    if hasattr(os, "chmod") and os.name != "nt":
                        for created in reversed(missing_parents):
                            if not created.is_symlink():
                                os.chmod(created, 0o700)
                    if not (_verify_private_dir(guard_parent) and _verify_private_dir(cand)):
                        continue
                    return cand
            if cand.exists() or cand.is_symlink() or _is_junction_safe(cand):
                if _verify_private_dir(cand):
                    return cand
                continue
            cand.mkdir(parents=True, exist_ok=True, mode=0o700)
            if hasattr(os, "chmod") and os.name != "nt":
                os.chmod(cand, 0o700)
            if _verify_private_dir(cand):
                return cand
        except OSError:
            continue
    return None


def _toolchain_cache_path(blood_bin: Path, raw_version: str, share_dir: str | None = None) -> Path | None:
    try:
        resolved = blood_bin.resolve()
        st = resolved.stat()
    except OSError:
        return None
    cache_dir = _resolve_secure_cache_dir()
    if cache_dir is None:
        return None
    tc_env = os.environ.get("BLOOD_TOOLCHAIN", "")
    tc_auto = os.environ.get("BLOOD_TOOLCHAIN_AUTO", "")
    std_store_env = os.environ.get("BLOOD_STD_STORE", "")
    share_ver = ""
    sig_fp = ""
    if share_dir:
        sdir = Path(share_dir)
        vf = sdir / "skill" / ".version"
        if safe_is_file(vf):
            try:
                share_ver = vf.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                share_ver = ""
        fp_parts: list[str] = []
        for sig_name in ("std.sig", "pkg.sig"):
            sp = sdir / "skill" / sig_name
            try:
                sst = sp.stat()
                fp_parts.append(f"{sig_name}:{sst.st_mtime_ns}:{sst.st_size}")
            except OSError:
                fp_parts.append(f"{sig_name}:")
        sig_fp = ",".join(fp_parts)
    sig = (
        f"{_CACHE_SCHEMA_VERSION}|{resolved}|{raw_version}|{st.st_mtime_ns}|{st.st_size}"
        f"|{tc_env}|{tc_auto}|{std_store_env}|{share_dir or ''}|{share_ver}|{sig_fp}"
    )
    digest = hashlib.sha256(sig.encode("utf-8", errors="replace")).hexdigest()[:20]
    return cache_dir / f"{digest}.json"


def _resolve_private_sibling_dir(name: str) -> Path | None:
    """Return a private sibling directory next to `probe-cache/` (e.g. `review-packs/`)."""
    cache_dir = _resolve_secure_cache_dir()
    if cache_dir is None:
        return None
    cand = cache_dir.parent / name
    try:
        if cand.exists() or cand.is_symlink() or _is_junction_safe(cand):
            return cand if _verify_private_dir(cand) else None
        cand.mkdir(parents=True, exist_ok=True, mode=0o700)
        if hasattr(os, "chmod") and os.name != "nt":
            os.chmod(cand, 0o700)
        return cand if _verify_private_dir(cand) else None
    except OSError:
        return None


def _prune_review_packs(
    packs_dir: Path,
    *,
    max_files: int = _MAX_REVIEW_PACK_FILES,
    max_age_days: float = _MAX_REVIEW_PACK_AGE_DAYS,
) -> None:
    """Bound retention of auto-generated `agy-blood-review-*.md` files."""
    try:
        cutoff = time.time() - max_age_days * 86400.0
        kept: list[tuple[int, Path]] = []
        for p in packs_dir.glob("agy-blood-review-*.md"):
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_mtime < cutoff:
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass
                continue
            kept.append((st.st_mtime_ns, p))
        if len(kept) > max_files:
            kept.sort(key=lambda item: item[0], reverse=True)
            for _mt, old_p in kept[max_files:]:
                try:
                    old_p.unlink(missing_ok=True)
                except OSError:
                    pass
    except OSError:
        pass


@contextmanager
def _cache_lock(lock_path: Path):
    """Best-effort advisory file lock for concurrent cache load-merge-save."""
    fh = None
    locked_posix = False
    locked_win = False
    fcntl_mod = None
    msvcrt_mod = None
    try:
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(lock_path), flags, 0o600)
        try:
            fh = os.fdopen(fd, "r+b")
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        if os.name == "nt":
            try:
                import msvcrt as _msvcrt  # type: ignore[import-not-found]

                msvcrt_mod = _msvcrt
                fh.seek(0)
                for attempt in range(20):
                    try:
                        msvcrt_mod.locking(fh.fileno(), msvcrt_mod.LK_NBLCK, 1)
                        locked_win = True
                        break
                    except OSError:
                        if attempt < 19:
                            time.sleep(0.025)
            except OSError:
                pass
        else:
            try:
                import fcntl as _fcntl

                fcntl_mod = _fcntl
                fcntl_mod.flock(fh.fileno(), fcntl_mod.LOCK_EX)
                locked_posix = True
            except OSError:
                pass
    except OSError:
        pass
    try:
        yield
    finally:
        if fh is not None:
            try:
                if locked_posix and fcntl_mod is not None:
                    fcntl_mod.flock(fh.fileno(), fcntl_mod.LOCK_UN)
                elif locked_win and msvcrt_mod is not None:
                    fh.seek(0)
                    msvcrt_mod.locking(fh.fileno(), msvcrt_mod.LK_UNLCK, 1)
            except OSError:
                pass
            try:
                fh.close()
            except OSError:
                pass


def _load_probe_cache_unlocked(path: Path) -> dict:
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return {}
        if hasattr(os, "getuid") and (st.st_uid != os.getuid() or (st.st_mode & 0o022) != 0):
            return {}
        raw_text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    try:
        data = json.loads(raw_text)
    except ValueError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        return {}
    if isinstance(data, dict) and data.get("schema") == _CACHE_SCHEMA_VERSION:
        return data
    return {}


def _merge_probe_cache(existing: dict, incoming: dict) -> dict:
    merged = dict(existing)
    for key, val in incoming.items():
        if key == "schema":
            continue
        prev = merged.get(key)
        if isinstance(prev, dict) and isinstance(val, dict):
            nested = dict(prev)
            nested.update(val)
            merged[key] = nested
        else:
            merged[key] = val
    merged["schema"] = _CACHE_SCHEMA_VERSION
    return merged


def _load_probe_cache(
    blood_bin: Path,
    raw_version: str,
    *,
    no_cache: bool = False,
    share_dir: str | None = None,
) -> dict:
    if not _probe_cache_enabled(no_cache):
        return {}
    path = _toolchain_cache_path(blood_bin, raw_version, share_dir=share_dir)
    if path is None:
        return {}
    return _load_probe_cache_unlocked(path)


def _save_probe_cache(
    blood_bin: Path,
    raw_version: str,
    cache: dict,
    *,
    no_cache: bool = False,
    share_dir: str | None = None,
) -> None:
    if not _probe_cache_enabled(no_cache):
        return
    path = _toolchain_cache_path(blood_bin, raw_version, share_dir=share_dir)
    if path is None or not _verify_private_dir(path.parent):
        return
    lock_path = path.parent / f".{path.stem}.lock"
    tmp_path: Path | None = None
    try:
        with _cache_lock(lock_path):
            existing = _load_probe_cache_unlocked(path)
            payload = _merge_probe_cache(existing, cache)
            fd, tmp_name = tempfile.mkstemp(prefix=".probe-", suffix=".tmp", dir=str(path.parent))
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh)
                if hasattr(os, "chmod") and os.name != "nt":
                    os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, path)
                tmp_path = None
            except BaseException:
                if tmp_path is not None:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise
            try:
                entries: list[tuple[int, Path]] = []
                for p in path.parent.glob("*.json"):
                    if not re.fullmatch(r"[0-9a-f]{20}\.json", p.name):
                        continue
                    try:
                        st = os.lstat(p)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode):
                        entries.append((st.st_mtime_ns, p))
                if len(entries) > _MAX_CACHE_FILES:
                    entries.sort(key=lambda item: item[0], reverse=True)
                    for _mt, old_p in entries[_MAX_CACHE_FILES:]:
                        try:
                            old_p.unlink(missing_ok=True)
                        except OSError:
                            pass
            except OSError:
                pass
    except OSError:
        pass


def _popen_group_kwargs() -> dict:
    if os.name == "nt":
        return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)}
    return {"start_new_session": True}


def _kill_process_tree(proc: subprocess.Popen) -> None:
    """Terminate a spawned process and any child processes in its process group."""
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
                check=False,
            )
        except Exception:
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    if proc.returncode is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def run_short(
    cmd: list[str],
    cwd: Path | None = None,
    timeout: float | None = 5.0,
    *,
    merge_stderr: bool = True,
) -> tuple[int, str]:
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            **_popen_group_kwargs(),
        )
    except (OSError, subprocess.SubprocessError):
        return 127, ""
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc)
        try:
            proc.communicate(timeout=1.0)
        except Exception:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        return 124, ""
    except (OSError, subprocess.SubprocessError):
        _kill_process_tree(proc)
        return 127, ""
    out_s = (stdout or "").strip()
    err_s = (stderr or "").strip()
    if merge_stderr:
        combined = "\n".join(part for part in (out_s, err_s) if part)
        return proc.returncode, combined
    return proc.returncode, (out_s if proc.returncode == 0 else (out_s or err_s))


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    return env


def run_capture(
    cmd: list[str],
    cwd: Path | None = None,
    timeout: float | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    """Run a command capturing stdout and stderr separately with process-tree cleanup on timeout."""
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd else None,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            **_popen_group_kwargs(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return proc.returncode, (stdout or ""), (stderr or "")
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc)
        try:
            proc.communicate(timeout=1.0)
        except Exception:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        return 124, "", f"command timed out after {timeout}s"
    except (OSError, subprocess.SubprocessError) as exc:
        _kill_process_tree(proc)
        return 127, "", str(exc)


def iter_share_dirs(blood_bin: Path | None, version: str | None, cwd: Path | None = None) -> list[Path]:
    candidates: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        if p not in seen:
            seen.add(p)
            candidates.append(p)

    for tc_dir in _preferred_toolchain_dirs(blood_bin, version=version):
        _add(tc_dir / "share")
    if blood_bin is not None:
        try:
            bin_path = blood_bin if blood_bin.is_absolute() or cwd is None else (cwd / blood_bin)
            resolved_dir = bin_path.resolve().parent
            _add(resolved_dir / "share")
            _add(resolved_dir.parent / "share" / "blood")
        except OSError:
            pass
    home = safe_home()
    if version and home is not None:
        _add(home / ".blood" / "toolchains" / f"v{version}" / "share")
    win_local = os.environ.get("LOCALAPPDATA")
    if win_local:
        _add(Path(win_local) / "Programs" / "Blood" / "share" / "blood")
    return candidates


def find_share_dir(blood_bin: Path | None, version: str | None, cwd: Path | None = None) -> Path | None:
    fallback: Path | None = None
    for share in iter_share_dirs(blood_bin, version, cwd=cwd):
        if not safe_is_dir(share):
            continue
        if safe_is_dir(share / "skill"):
            return share
        if fallback is None and safe_is_dir(share / "migrations"):
            fallback = share
    return fallback


def resolve_share_bundle(blood_bin: Path | None, version: str | None, cwd: Path | None = None) -> dict:
    """Resolve all toolchain share files from one consistent share directory."""
    share = find_share_dir(blood_bin, version, cwd=cwd)
    bundle: dict = {
        "share_dir": str(share) if share else None,
        "std_sig": None,
        "pkg_sig": None,
        "skill_md": None,
        "upgrade_md": None,
        "api_diff_txt": None,
        "refs_dir": None,
        "guide_dir": None,
        "examples_dir": None,
        "migrations_dir": None,
        "share_skill_version": None,
        "share_version_skew": False,
    }
    if share is None:
        return bundle
    for key, rel in (
        ("std_sig", "skill/std.sig"),
        ("pkg_sig", "skill/pkg.sig"),
        ("skill_md", "skill/SKILL.md"),
        ("upgrade_md", "migrations/UPGRADE.md"),
        ("api_diff_txt", "migrations/api-diff.txt"),
    ):
        cand = share / rel
        if safe_is_file(cand):
            bundle[key] = str(cand)
    refs_dir = share / "skill" / "references"
    if safe_is_dir(refs_dir):
        bundle["refs_dir"] = str(refs_dir)
    guide_dir = share / "guide"
    if safe_is_dir(guide_dir):
        bundle["guide_dir"] = str(guide_dir)
    examples_dir = share / "skill" / "examples"
    if safe_is_dir(examples_dir):
        bundle["examples_dir"] = str(examples_dir)
    mig_dir = share / "migrations"
    if safe_is_dir(mig_dir):
        bundle["migrations_dir"] = str(mig_dir)
    ver_file = share / "skill" / ".version"
    if safe_is_file(ver_file):
        try:
            raw_ver = ver_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            raw_ver = ""
        if raw_ver:
            bundle["share_skill_version"] = raw_ver
            if version and raw_ver != version:
                bundle["share_version_skew"] = True
    return bundle


def ordered_payload_candidates(payload: dict) -> list[Path]:
    """Return [cwd, *workspacePaths] consistently across hooks."""
    candidates: list[Path] = []
    seen: set[str] = set()
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd:
        candidates.append(Path(cwd))
        seen.add(cwd)
    for p in payload.get("workspacePaths") or []:
        if isinstance(p, str) and p and p not in seen:
            candidates.append(Path(p))
            seen.add(p)
    return candidates


def _is_system_temp_dir(path: Path) -> bool:
    """Return True if path resolves directly to a shared system temp directory."""
    try:
        resolved = path.resolve()
    except OSError:
        return False
    for raw in (tempfile.gettempdir(), "/tmp", "/var/tmp"):
        try:
            if resolved == Path(raw).resolve():
                return True
        except OSError:
            continue
    return False


def has_blood_root(candidates: list[Path]) -> bool:
    """Short-circuit Blood workspace check using os.scandir."""
    for base in candidates:
        if not safe_is_dir(base):
            continue
        if safe_is_file(base / "workspace.blood") or safe_is_file(base / "package.blood"):
            return True
        if _is_system_temp_dir(base):
            continue
        try:
            with os.scandir(base) as it:
                for entry in it:
                    name = entry.name
                    try:
                        if name.endswith(".blood") and entry.is_file():
                            return True
                        if name in SKIP_DIRS or name.startswith("."):
                            continue
                        if entry.is_dir():
                            p = Path(entry.path)
                            if safe_is_file(p / "workspace.blood") or safe_is_file(p / "package.blood"):
                                return True
                    except OSError:
                        continue
        except OSError:
            continue
    return False


def find_enclosing_workspace(start: Path) -> tuple[Path, Path] | None:
    """Return the nearest ancestor (dir, workspace.blood) strictly above start, stopping at `.git`."""
    try:
        cur = start.resolve()
    except OSError:
        cur = start
    if not safe_is_file(cur / "workspace.blood") and (safe_is_dir(cur / ".git") or safe_is_file(cur / ".git")):
        return None
    for anc in cur.parents:
        ws = anc / "workspace.blood"
        if safe_is_file(ws):
            return anc, ws
        if safe_is_dir(anc / ".git") or safe_is_file(anc / ".git"):
            return None
    return None


_find_enclosing_workspace = find_enclosing_workspace


def find_manifest_roots(
    candidates: list[Path],
    *,
    include_loose_blood: bool = False,
    dedupe_workspaces: bool = True,
) -> list[tuple[Path, Path | None]]:
    """Find Blood roots (root_dir, manifest_path_or_none) using os.scandir.

    Loose root *.blood files do not suppress depth-1 subpackage scanning so
    nested sub/package.blood pins and blood-lint.json remain visible.
    """
    found: list[tuple[Path, Path | None]] = []
    seen: set[Path] = set()

    def add(root: Path, manifest: Path | None) -> None:
        try:
            resolved = root.resolve()
        except OSError:
            return
        if resolved not in seen:
            seen.add(resolved)
            found.append((resolved, manifest))

    for base in candidates:
        if not safe_is_dir(base):
            continue
        manifest: Path | None = None
        for name in ("workspace.blood", "package.blood"):
            cand = base / name
            if safe_is_file(cand):
                manifest = cand
                break
        if manifest is not None:
            if dedupe_workspaces and manifest.name == "package.blood":
                try:
                    resolved_base = base.resolve()
                except OSError:
                    resolved_base = base
                ws_hit = _find_enclosing_workspace(resolved_base)
                if ws_hit is not None:
                    add(ws_hit[0], ws_hit[1])
            add(base, manifest)
            continue

        if _is_system_temp_dir(base):
            continue

        has_loose = False
        sub_hits: list[tuple[str, Path, Path]] = []
        try:
            with os.scandir(base) as it:
                for entry in it:
                    name = entry.name
                    try:
                        if include_loose_blood and not has_loose and name.endswith(".blood") and entry.is_file():
                            has_loose = True
                            continue
                        if name in SKIP_DIRS or name.startswith("."):
                            continue
                        if entry.is_dir():
                            child = Path(entry.path)
                            for mname in ("workspace.blood", "package.blood"):
                                mcand = child / mname
                                if safe_is_file(mcand):
                                    sub_hits.append((name, child, mcand))
                                    break
                    except OSError:
                        continue
        except OSError:
            continue
        if sub_hits:
            if has_loose:
                add(base, None)
            for _name, child, mcand in sorted(sub_hits, key=lambda item: item[0]):
                add(child, mcand)
        else:
            try:
                resolved_base = base.resolve()
            except OSError:
                resolved_base = base
            anc_root, anc_manifest = find_nearest_manifest(resolved_base)
            if anc_root is not None and anc_manifest is not None:
                if anc_manifest.name == "package.blood":
                    ws_hit = find_enclosing_workspace(anc_root)
                    if ws_hit is not None:
                        anc_root, anc_manifest = ws_hit
                add(anc_root, anc_manifest)
            elif has_loose:
                add(base, None)

    if dedupe_workspaces:
        workspace_roots = {r for r, m in found if m is not None and m.name == "workspace.blood"}
        found = [(r, m) for r, m in found if not any(anc in workspace_roots for anc in r.parents)]
    return found


def _preceded_by_toolchain_key(out: list[str]) -> bool:
    """Return True if accumulated output ends with `(^|[{,\\s])toolchain\\s*:\\s*`."""
    idx = len(out) - 1
    while idx >= 0 and out[idx] in (" ", "\t", "\r", "\n"):
        idx -= 1
    if idx < 0 or out[idx] != ":":
        return False
    idx -= 1
    while idx >= 0 and out[idx] in (" ", "\t", "\r", "\n"):
        idx -= 1
    key = "toolchain"
    end = idx + 1
    start = end - len(key)
    if start < 0:
        return False
    if "".join(out[start:end]) != key:
        return False
    if start == 0:
        return True
    prev = out[start - 1]
    return prev in ("{", ",", " ", "\t", "\r", "\n")


def _scan_manifest(text: str, *, extract_pin: bool) -> tuple[str, str | None]:
    """Strip Blood // comments and mask non-toolchain strings/chars.

    Preserves root-block (brace_depth == 1) `toolchain: "..."` / `r#"..."#`
    without truncation regardless of whitespace length after `toolchain:`.
    """
    out: list[str] = []
    found_pin: str | None = None
    brace_depth = 0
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
                if _preceded_by_toolchain_key(out) and PIN_VAL_RE.match(interior):
                    if extract_pin and brace_depth == 1 and found_pin is None:
                        found_pin = interior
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
                    j = min(j + 2, n)
                    continue
                if text[j] == '"':
                    break
                j += 1
            interior = text[i + 1 : j]
            if _preceded_by_toolchain_key(out) and PIN_VAL_RE.match(interior):
                if extract_pin and brace_depth == 1 and found_pin is None:
                    found_pin = interior
                out.append('"' + interior + '"')
            else:
                out.append('"' + "".join("\n" if c == "\n" else " " for c in interior) + '"')
            i = j + 1 if j < n else n
            continue
        if ch == "{":
            brace_depth += 1
        elif ch == "}" and brace_depth > 0:
            brace_depth -= 1
        out.append(ch)
        i += 1
    return "".join(out), found_pin


def read_toolchain_pin(manifest_path: Path) -> str | None:
    """Read root-block (brace depth == 1) `toolchain: "..."` pin from a manifest."""
    try:
        raw = manifest_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    _, pin = _scan_manifest(raw, extract_pin=True)
    return pin


def read_sysctl_or_sysfs(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def detect_clang(env: dict[str, str] | None = None, timeout: float = 3.0) -> dict:
    """Detect Clang (honoring BLOOD_CC) and validate version/exit code."""
    eff_env = os.environ if env is None else env
    env_cc = eff_env.get("BLOOD_CC")
    path_arg = eff_env.get("PATH")
    cc: str | None = None
    error: str | None = None
    warning: str | None = None
    if env_cc:
        resolved = shutil.which(env_cc, path=path_arg)
        if resolved:
            cc = resolved
        elif safe_is_file(Path(env_cc)) and (os.name == "nt" or os.access(env_cc, os.X_OK)):
            cc = env_cc
        else:
            error = f"BLOOD_CC not executable or not found: {env_cc}"
            return {
                "path": None,
                "major": None,
                "apple_clang": False,
                "rc": None,
                "ok": False,
                "error": error,
                "warning": error,
            }
    else:
        cc = shutil.which("clang", path=path_arg)

    if not cc:
        warning = "Clang not found (native builds need Clang 16+ or Apple Clang; set BLOOD_CC if elsewhere)"
        return {
            "path": None,
            "major": None,
            "apple_clang": False,
            "rc": None,
            "ok": False,
            "error": None,
            "warning": warning,
        }

    rc, out = run_short([cc, "--version"], timeout=timeout)
    if rc != 0:
        if env_cc:
            error = f"BLOOD_CC `{cc}` failed to run (rc={rc})"
        else:
            error = f"clang --version exited {rc}"
        return {
            "path": cc,
            "major": None,
            "apple_clang": False,
            "rc": rc,
            "ok": False,
            "error": error,
            "warning": error,
        }
    is_apple = "apple clang" in out.lower()
    m = CLANG_RE.search(out)
    major = int(m.group(1)) if m else None
    if is_apple:
        return {
            "path": cc,
            "major": major,
            "apple_clang": True,
            "rc": 0,
            "ok": True,
            "error": None,
            "warning": None,
        }
    if major is None:
        warning = f"Clang version could not be parsed from `{cc} --version` (native builds need Clang 16+ or Apple Clang)"
        return {
            "path": cc,
            "major": None,
            "apple_clang": False,
            "rc": 0,
            "ok": False,
            "error": warning,
            "warning": warning,
        }
    if major < 16:
        warning = f"Clang {major} is too old (native builds need Clang 16+)"
        return {
            "path": cc,
            "major": major,
            "apple_clang": False,
            "rc": 0,
            "ok": False,
            "error": None,
            "warning": warning,
        }
    return {
        "path": cc,
        "major": major,
        "apple_clang": False,
        "rc": 0,
        "ok": True,
        "error": None,
        "warning": None,
    }


def detect_host_tools(env: dict[str, str] | None = None) -> tuple[dict[str, str | None], dict]:
    eff_env = os.environ if env is None else env
    path_arg = eff_env.get("PATH")
    clang_info = detect_clang(env=eff_env, timeout=3.0)
    tools: dict[str, str | None] = {}
    for name in HOST_TOOLS:
        if name == "clang":
            tools[name] = None if clang_info["rc"] != 0 else clang_info["path"]
        else:
            tools[name] = shutil.which(name, path=path_arg)
    return tools, clang_info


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
        "api_diff_txt": None,
        "share_skill_version": None,
        "share_version_skew": False,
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
        bundle = resolve_share_bundle(blood_bin, blood_info["version"], cwd=cwd)
        for key in (
            "share_dir",
            "std_sig",
            "pkg_sig",
            "skill_md",
            "upgrade_md",
            "api_diff_txt",
            "guide_dir",
            "examples_dir",
            "share_skill_version",
            "share_version_skew",
        ):
            blood_info[key] = bundle[key]

    blood_dev_bin = locate_blood_dev(blood_bin, version=blood_info["version"])
    blood_dev_info: dict = {
        "path": str(blood_dev_bin) if blood_dev_bin else None,
        "version": None,
        "raw_version": None,
    }
    if blood_dev_bin is not None:
        drc, dver = run_short([str(blood_dev_bin), "--version"], cwd=cwd, timeout=2.0)
        if drc == 0 and dver:
            first_dev = dver.splitlines()[0].strip()
            blood_dev_info["raw_version"] = first_dev
            dm = re.search(r"([0-9]+\.[0-9]+\.[0-9]+[^\s),;]*)", first_dev)
            if dm:
                blood_dev_info["version"] = dm.group(1)

    manifest_root, manifest_path = find_nearest_manifest(cwd)
    manifest_info: dict = {
        "path": None,
        "root": None,
        "toolchain_pin": None,
        "has_blood_lint": False,
        "is_compiler_repo": is_compiler_repo(manifest_root or cwd),
    }
    if manifest_path is not None and manifest_root is not None:
        manifest_info["path"] = str(manifest_path)
        manifest_info["root"] = str(manifest_root)
        manifest_info["toolchain_pin"] = read_toolchain_pin(manifest_path)
        manifest_info["has_blood_lint"] = safe_is_file(manifest_root / "blood-lint.json")
    else:
        manifest_info["has_blood_lint"] = safe_is_file(cwd / "blood-lint.json")

    host_tools, clang_meta = detect_host_tools()

    blood_env = {k: os.environ[k] for k in BLOOD_ENV_KEYS if k in os.environ}
    linux_perf = {
        "perf_event_paranoid": read_sysctl_or_sysfs("/proc/sys/kernel/perf_event_paranoid"),
        "scaling_governor": read_sysctl_or_sysfs("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
    }
    return {
        "blood": blood_info,
        "blood_dev": blood_dev_info,
        "manifest": manifest_info,
        "blood_env": blood_env,
        "clang": clang_meta,
        "host_tools": host_tools,
        "linux_perf": linux_perf,
    }


def extract_verb_flags(help_text: str) -> list[str]:
    flags: set[str] = set()
    in_section = False
    for line in help_text.splitlines():
        if line.startswith(("usage:", "flags:")):
            in_section = True
            flags.update(re.findall(r"--[a-z][a-z0-9-]*", line))
        elif in_section and line.startswith(("  ", "\t")) and "--" in line:
            flags.update(re.findall(r"--[a-z][a-z0-9-]*", line))
        else:
            in_section = False
    return sorted(flags)


def parse_guide_topics(blood_bin: Path, cwd: Path | None = None) -> tuple[list[dict[str, str]], str | None]:
    rc, out = run_short([str(blood_bin), "guide", "list"], cwd=cwd, timeout=5.0, merge_stderr=False)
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


def fetch_rewrite_passes(blood_bin: Path, cwd: Path | None = None, timeout: float = 3.0) -> tuple[list[str], str | None]:
    rc, out = run_short([str(blood_bin), "rewrite", "--list"], cwd=cwd, timeout=timeout, merge_stderr=False)
    if rc != 0 or not out:
        return [], f"blood rewrite --list failed (rc={rc})"
    passes = [
        line.strip()
        for line in out.splitlines()
        if PASS_NAME_RE.match(line.strip())
    ]
    if not passes:
        return [], "blood rewrite --list returned zero passes"
    return passes, None


def _strip_impl_generics(line: str) -> str | None:
    if line.startswith("impl<"):
        depth = 0
        for idx in range(4, len(line)):
            ch = line[idx]
            if ch == "<":
                depth += 1
            elif ch == ">":
                depth -= 1
                if depth == 0:
                    return line[idx + 1 :]
        return None
    if len(line) > 4 and line.startswith("impl") and line[4].isspace():
        return line[4:]
    return None


def _find_top_level_for(rest: str) -> int:
    angle = paren = bracket = 0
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
            return idx
    return -1


def _parse_impl_target(line: str) -> str | None:
    """Return dotted target namespace for `impl` lines, ignoring traits and bare primitives."""
    rest = _strip_impl_generics(line)
    if rest is None:
        return None
    for_idx = _find_top_level_for(rest)
    target = rest[for_idx + 5 :].strip() if for_idx != -1 else rest.strip()
    m = IMPL_TARGET_RE.match(target)
    if not m:
        return None
    tok = m.group(1)
    # Exclude bare/primitive/unqualified types (bool, u8, Vec, Option, etc.) from impl headers.
    return tok if "." in tok else None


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
        m = DECL_NS_RE.match(line)
        if m:
            tok = m.group(1)
            ns.add(tok.split(".", 1)[0] if top_level_only else tok)
            continue
        impl_tok = _parse_impl_target(line)
        if impl_tok:
            ns.add(impl_tok.split(".", 1)[0] if top_level_only else impl_tok)
    return sorted(ns)


def _get_cached_help_all(blood_bin: Path, cache: dict, cwd: Path | None = None) -> tuple[str | None, str | None, bool]:
    cached = cache.get("help_all")
    if isinstance(cached, str) and cached:
        return cached, None, False
    rc, help_all = run_short([str(blood_bin), "--help-all"], cwd=cwd, timeout=5.0, merge_stderr=False)
    if rc != 0 or not help_all:
        return None, f"blood --help-all failed (rc={rc})", False
    cache["help_all"] = help_all
    return help_all, None, True


def _get_cached_verb_helps(
    blood_bin: Path,
    verbs: list[str],
    cache: dict,
    cwd: Path | None = None,
) -> tuple[dict[str, str], list[str], bool]:
    verb_helps = cache.get("verb_helps")
    if not isinstance(verb_helps, dict):
        verb_helps = {}
    warnings: list[str] = []
    dirty = False
    for v in verbs:
        if isinstance(verb_helps.get(v), str):
            continue
        vrc, out = run_short([str(blood_bin), v, "-h"], cwd=cwd, timeout=5.0, merge_stderr=False)
        if vrc != 0:
            warnings.append(f"blood {v} -h failed (rc={vrc})")
            continue
        verb_helps[v] = out
        dirty = True
    if dirty:
        cache["verb_helps"] = verb_helps
    return verb_helps, warnings, dirty


def _get_cached_guide_list(blood_bin: Path, cache: dict, cwd: Path | None = None) -> tuple[list[dict[str, str]], str | None, bool]:
    cached = cache.get("guide_topics")
    if isinstance(cached, list) and cached:
        return cached, None, False
    topics, err = parse_guide_topics(blood_bin, cwd=cwd)
    if err:
        return [], err, False
    cache["guide_topics"] = topics
    return topics, None, True


def _get_cached_guide_body(
    blood_bin: Path,
    topic_id: str,
    cache: dict,
    cwd: Path | None = None,
) -> tuple[str | None, str | None, bool]:
    bodies = cache.get("guide_bodies")
    if not isinstance(bodies, dict):
        bodies = {}
    existing = bodies.get(topic_id)
    if isinstance(existing, str) and existing:
        return existing, None, False
    rc, body = run_short([str(blood_bin), "guide", topic_id], cwd=cwd, timeout=5.0, merge_stderr=False)
    if rc != 0:
        return None, f"blood guide {topic_id} failed (rc={rc})", False
    if body:
        bodies[topic_id] = body
        cache["guide_bodies"] = bodies
        return body, None, True
    return "", None, False


def _parse_pkg_guide_text(out: str) -> tuple[list[str], list[dict[str, str]], str | None]:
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


def _get_cached_pkg_search(
    blood_bin: Path,
    cache: dict,
    cwd: Path | None = None,
) -> tuple[list[str], list[dict], int | None, bool]:
    """Query `blood pkg search --json` (offline, zero-store) for exact catalog counts on Blood >= 0.0.26."""
    cached = cache.get("pkg_search_catalog")
    if (
        isinstance(cached, dict)
        and isinstance(cached.get("categories"), list)
        and isinstance(cached.get("packages"), list)
        and isinstance(cached.get("total"), int)
    ):
        return (
            [str(c) for c in cached["categories"]],
            list(cached["packages"]),
            int(cached["total"]),
            False,
        )
    rc, out = run_short([str(blood_bin), "pkg", "search", "--json"], cwd=cwd, timeout=5.0, merge_stderr=False)
    if rc != 0 or not out.strip():
        return [], [], None, False
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError:
        return [], [], None, False
    if not isinstance(parsed, dict) or parsed.get("ok") is not True:
        return [], [], None, False
    pkgs_raw = parsed.get("packages")
    if not isinstance(pkgs_raw, list) or not pkgs_raw:
        return [], [], None, False
    categories: list[str] = []
    packages: list[dict] = []
    for item in pkgs_raw:
        if not isinstance(item, dict):
            continue
        cat = str(item.get("category") or "").strip()
        if cat and cat not in categories:
            categories.append(cat)
        packages.append(item)
    if not categories or not packages:
        return [], [], None, False
    raw_total = parsed.get("total")
    total = raw_total if isinstance(raw_total, int) and not isinstance(raw_total, bool) else len(packages)
    cache["pkg_search_catalog"] = {"categories": categories, "packages": packages, "total": total}
    return categories, packages, total, True


def build_catalog(cwd: Path | None = None, *, no_cache: bool = False) -> dict:
    blood_bin = locate_blood()
    if blood_bin is None:
        return {"error": "blood CLI not found"}
    rc, ver_out = run_short([str(blood_bin), "--version"], cwd=cwd, timeout=3.0)
    if rc != 0 or not ver_out:
        return {"error": f"blood --version failed (rc={rc})"}
    raw_ver = ver_out.splitlines()[0]
    m = VER_RE.search(raw_ver)
    version = m.group(1) if m else None
    bundle = resolve_share_bundle(blood_bin, version, cwd=cwd)

    cache = _load_probe_cache(blood_bin, raw_ver, no_cache=no_cache, share_dir=bundle.get("share_dir"))
    cache_dirty = False

    help_all, cli_err, d1 = _get_cached_help_all(blood_bin, cache, cwd=cwd)
    cache_dirty = cache_dirty or d1
    if cli_err or not help_all:
        return {"error": cli_err or "blood --help-all failed"}
    verbs = sorted(set(VERB_RE.findall(help_all)))
    if not verbs:
        return {"error": "blood --help-all returned zero verbs"}
    verb_helps, _vh_warns, d2 = _get_cached_verb_helps(blood_bin, verbs, cache, cwd=cwd)
    cache_dirty = cache_dirty or d2
    flags_by_verb = {v: extract_verb_flags(verb_helps.get(v, "")) for v in verbs}

    topics, guide_err, d3 = _get_cached_guide_list(blood_bin, cache, cwd=cwd)
    cache_dirty = cache_dirty or d3
    if guide_err:
        return {"error": guide_err}

    pkg_categories, packages, pkg_total, d4_search = _get_cached_pkg_search(blood_bin, cache, cwd=cwd)
    cache_dirty = cache_dirty or d4_search
    if pkg_total is None:
        pkg_body, pkg_body_err, d4 = _get_cached_guide_body(blood_bin, "packages", cache, cwd=cwd)
        cache_dirty = cache_dirty or d4
        if pkg_body_err or not pkg_body:
            return {"error": pkg_body_err or "blood guide packages failed"}
        pkg_categories, packages, pkg_err = _parse_pkg_guide_text(pkg_body)
        if pkg_err:
            return {"error": pkg_err}
        pkg_total = len(packages)

    cached_passes = cache.get("rewrite_passes")
    pass_err: str | None = None
    if isinstance(cached_passes, list) and cached_passes:
        rewrite_passes = [str(p) for p in cached_passes]
    else:
        rewrite_passes, pass_err = fetch_rewrite_passes(blood_bin, cwd=cwd)
        if not pass_err and rewrite_passes:
            cache["rewrite_passes"] = rewrite_passes
            cache_dirty = True

    if cache_dirty:
        _save_probe_cache(blood_bin, raw_ver, cache, no_cache=no_cache, share_dir=bundle.get("share_dir"))

    warnings: list[str] = []
    if pass_err:
        warnings.append(pass_err)
    if bundle["share_version_skew"]:
        warnings.append(
            f"share/skill/.version ({bundle['share_skill_version']}) differs from active blood CLI ({version})"
        )

    std_sig = Path(bundle["std_sig"]) if bundle["std_sig"] else None
    pkg_sig = Path(bundle["pkg_sig"]) if bundle["pkg_sig"] else None
    return {
        "version": version,
        "share_skill_version": bundle["share_skill_version"],
        "share_version_skew": bundle["share_version_skew"],
        "verbs": verbs,
        "flags_by_verb": flags_by_verb,
        "rewrite_passes": rewrite_passes,
        "topics": topics,
        "pkg_categories": pkg_categories,
        "pkg_count": pkg_total,
        "std_namespaces": parse_sig_namespaces(std_sig),
        "pkg_namespaces": parse_sig_namespaces(pkg_sig, top_level_only=True),
        "has_std_sig": bool(std_sig),
        "has_pkg_sig": bool(pkg_sig),
        "warnings": warnings,
    }


_SEARCH_ALIASES: dict[str, tuple[str, ...]] = {
    "hashmap": ("map",),
    "hash_map": ("map",),
    "hashset": ("set",),
    "hash_set": ("set",),
    "arraylist": ("vec",),
    "array_list": ("vec",),
    "btree": ("btreemap", "orderedmap"),
    "priorityqueue": ("binaryheap",),
    "priority_queue": ("binaryheap",),
    "deque": ("vecdeque",),
    "should_trap": ("expect_trap",),
    "shouldtrap": ("expect_trap",),
    "expect_panic": ("expect_trap",),
    "expectpanic": ("expect_trap",),
    "assert_panics": ("expect_trap",),
    "assertpanics": ("expect_trap",),
    "assert_trap": ("expect_trap",),
    "asserttrap": ("expect_trap",),
    "keep_alive": ("keep",),
    "keepalive": ("keep",),
}
_SEARCH_HIT_KEYS: tuple[str, ...] = (
    "cli",
    "guide",
    "guide_deep",
    "refs",
    "examples",
    "packages",
    "std",
    "pkg",
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])|([A-Z]+)([A-Z][a-z])")


def _split_ident_parts(tok: str) -> list[str]:
    """Split camelCase, snake_case, kebab-case, and dotted tokens into lowercase parts."""
    spaced = _CAMEL_BOUNDARY_RE.sub(r"\1\3 \2\4", tok)
    return [p for p in re.split(r"[^a-z0-9]+", spaced.lower()) if p]


def _stem_tok(tok: str) -> str:
    """Conservative English/ident stemming for search tokens longer than 4 chars."""
    if len(tok) <= 4 or not tok.isalpha():
        return tok
    if tok.endswith("ing") and len(tok) - 3 >= 3:
        return tok[:-3]
    if tok.endswith("ed") and len(tok) - 2 >= 3:
        return tok[:-2]
    if tok.endswith("es") and len(tok) - 2 >= 4:
        if tok.endswith(("shes", "ches", "xes", "ses", "zes")):
            return tok[:-2]
        return tok[:-1]
    if tok.endswith("s") and not tok.endswith("ss"):
        return tok[:-1]
    return tok


def _query_tokens(needle: str) -> list[str]:
    stripped = needle.strip().lower()
    if not stripped:
        return []
    parts = [p for p in re.split(r"\s+", stripped) if p]
    return parts


def _raw_query_tokens(term: str) -> list[str]:
    stripped = term.strip()
    if not stripped:
        return []
    return [p for p in re.split(r"\s+", stripped) if p]


def _token_subgroups(raw_tok: str) -> tuple[list[str], ...]:
    """Return alternative matching subgroups for a token (aliases, split parts, stem)."""
    low = raw_tok.lower()
    alts: list[list[str]] = [[low]]
    stem = _stem_tok(low)
    if stem != low:
        alts.append([stem])
    alias_targets = _SEARCH_ALIASES.get(low) or _SEARCH_ALIASES.get(_norm_ident(low))
    if alias_targets:
        for tgt in alias_targets:
            alts.append([tgt])
    if not low.startswith("-"):
        parts = _split_ident_parts(raw_tok)
        if len(parts) > 1:
            alts.append(parts)
            stemmed_parts = [_stem_tok(p) for p in parts]
            if stemmed_parts != parts:
                alts.append(stemmed_parts)
    return tuple(alts)


def _norm_ident(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _chunk_norms(text_low: str) -> list[str]:
    out: list[str] = []
    for chunk in text_low.split():
        n = re.sub(r"[^a-z0-9]", "", chunk)
        if n:
            out.append(n)
    return out


def _tok_norm_matches(tok: str, chunks: list[str]) -> bool:
    if tok.startswith("-"):
        return False
    nt = _norm_ident(tok)
    if len(nt) < 4:
        return False
    return any(nt in ch for ch in chunks)


def _line_matches(
    line_low: str,
    needle: str,
    tokens: list[str],
    *,
    raw_tokens: list[str] | None = None,
) -> bool:
    if not tokens:
        return False
    if needle in line_low:
        return True
    if len(tokens) > 1 and all(tok in line_low for tok in tokens):
        return True
    if needle.startswith("-"):
        return False

    # Fast lowercase substring check for split/stemmed/aliased tokens before running regex normalization.
    subgroups = [_token_subgroups(rt) for rt in (raw_tokens if raw_tokens else tokens)]
    if all(any(all(sub in line_low for sub in grp) for grp in alts) for alts in subgroups):
        return True

    # Cheap pre-filter: skip expensive per-word re.sub when no token prefix can possibly match.
    for tok, alts in zip(tokens, subgroups):
        if tok in line_low:
            continue
        if any(all(sub in line_low for sub in grp) for grp in alts):
            continue
        nt = _norm_ident(tok)
        if len(nt) < 4 or nt[:4] not in line_low:
            return False

    chunks = _chunk_norms(line_low)
    if not chunks:
        return False
    return all(
        (tok in line_low)
        or any(all(sub in line_low for sub in grp) for grp in alts)
        or _tok_norm_matches(tok, chunks)
        for tok, alts in zip(tokens, subgroups)
    )


def _rank_hit(
    text: str,
    needle: str,
    tokens: list[str],
    order_idx: int,
    *,
    sig_mode: bool = False,
    raw_tokens: list[str] | None = None,
) -> tuple[int, int, int]:
    low = text.lower()
    head = low.split("(", 1)[0] if sig_mode else low[:80]
    if needle in head:
        tier = 0
    elif needle in low:
        tier = 1
    elif len(tokens) > 1 and all(tok in head for tok in tokens):
        tier = 2
    elif all(tok in low for tok in tokens):
        tier = 3
    else:
        subgroups = [_token_subgroups(rt) for rt in (raw_tokens if raw_tokens else tokens)]
        if all(any(all(sub in head for sub in grp) for grp in alts) for alts in subgroups):
            tier = 4
        else:
            head_chunks = _chunk_norms(head)
            tier = 4 if all((tok in head) or _tok_norm_matches(tok, head_chunks) for tok in tokens) else 5
    return (tier, len(text), order_idx)


def _smart_cap_sig_line(clean: str, needle: str, raw_tokens: list[str], max_chars: int = 300) -> str:
    """Cap overly long single-line .sig struct/signature dumps while preserving head and match context."""
    if len(clean) <= max_chars:
        return clean
    head_len = min(130, max_chars // 2)
    cut = clean.rfind(", ", 0, head_len)
    if cut < 40:
        cut = clean.rfind(" ", 0, head_len)
    if cut < 40:
        cut = head_len
    head = clean[:cut].rstrip(" ,")
    low = clean.lower()
    pos = low.find(needle)
    if pos == -1:
        for rt in raw_tokens:
            for grp in _token_subgroups(rt):
                for sub in grp:
                    p = low.find(sub)
                    if p >= cut:
                        pos = p
                        break
                if pos != -1:
                    break
            if pos != -1:
                break
    if pos == -1 or pos < cut:
        return head + " ..."
    avail = max_chars - len(head) - 10
    if avail <= 40:
        return head + " ..."
    win_start = max(cut, pos - avail // 3)
    sp = clean.find(" ", win_start, pos)
    if sp != -1:
        win_start = sp + 1
    win_end = min(len(clean), win_start + avail)
    if win_end < len(clean):
        ep = clean.rfind(" ", pos, win_end)
        if ep > pos + 4:
            win_end = ep
    tail_mark = " ..." if win_end < len(clean) else ""
    return f"{head} ... {clean[win_start:win_end].strip()}{tail_mark}"


def search_sig_file(path: Path | None, needle: str, limit: int) -> list[str]:
    if path is None or not safe_is_file(path):
        return []
    raw_tokens = _raw_query_tokens(needle)
    needle_low = needle.strip().lower()
    tokens = _query_tokens(needle_low)
    if not tokens:
        return []
    scored: list[tuple[tuple[int, int, int], str]] = []
    try:
        with path.open(encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f):
                if line.startswith("#"):
                    continue
                low = line.lower()
                if _line_matches(low, needle_low, tokens, raw_tokens=raw_tokens):
                    clean = line.rstrip()
                    capped = _smart_cap_sig_line(clean, needle_low, raw_tokens)
                    scored.append((_rank_hit(clean, needle_low, tokens, idx, sig_mode=True, raw_tokens=raw_tokens), capped))
    except OSError:
        return []
    scored.sort(key=lambda item: item[0])
    return [entry for _rank, entry in scored[:limit]]


def iter_ref_files(bundle: dict) -> list[tuple[str, Path]]:
    files: list[tuple[str, Path]] = []
    skill_md_s = bundle.get("skill_md")
    if skill_md_s:
        skill_md = Path(skill_md_s)
        if safe_is_file(skill_md):
            files.append(("skill/SKILL.md", skill_md))
    refs_dir_s = bundle.get("refs_dir")
    if refs_dir_s:
        refs_dir = Path(refs_dir_s)
        try:
            for p in sorted(refs_dir.glob("*.md")):
                if safe_is_file(p):
                    files.append((f"skill/references/{p.name}", p))
        except OSError:
            pass
    guide_dir_s = bundle.get("guide_dir")
    if guide_dir_s:
        guide_dir = Path(guide_dir_s)
        try:
            for p in sorted(guide_dir.glob("*.md")):
                if safe_is_file(p):
                    files.append((f"guide/{p.name}", p))
        except OSError:
            pass
    mig_dir_s = bundle.get("migrations_dir")
    if mig_dir_s:
        mig_dir = Path(mig_dir_s)
        try:
            for p in sorted(mig_dir.iterdir()):
                if safe_is_file(p) and p.suffix in (".md", ".txt", ".blood"):
                    files.append((f"migrations/{p.name}", p))
        except OSError:
            pass
    return files


def iter_example_files(bundle: dict) -> list[tuple[str, Path]]:
    """Return sorted (label, path) pairs for live share/skill/examples/**/*.blood."""
    ex_dir = Path(bundle["examples_dir"]) if bundle.get("examples_dir") else None
    if ex_dir is None or not safe_is_dir(ex_dir):
        return []
    files: list[tuple[str, Path]] = []
    try:
        for p in sorted(ex_dir.rglob("*.blood")):
            try:
                rel = p.relative_to(ex_dir)
            except ValueError:
                continue
            if any(part.startswith(".") for part in rel.parts):
                continue
            if safe_is_file(p):
                files.append((f"examples/{rel.as_posix()}", p))
    except OSError:
        pass
    return sorted(files, key=lambda item: item[0])


def _example_doc_summary(path: Path) -> str:
    """Extract the leading /// doc-comment summary (or first non-empty line) of an example file."""
    doc_lines: list[str] = []
    first_code = ""
    try:
        with path.open(encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s:
                    if doc_lines:
                        break
                    continue
                if s.startswith("///"):
                    doc_lines.append(s[3:].strip())
                    if len(" ".join(doc_lines)) >= 200:
                        break
                elif not doc_lines:
                    if s.startswith("namespace "):
                        first_code = s
                        continue
                    if not first_code:
                        first_code = s
                    break
                else:
                    break
    except OSError:
        return ""
    text = _collapse_ws(" ".join(doc_lines)) if doc_lines else first_code
    return text[:220]


def search_example_files(bundle: dict, needle: str, limit: int) -> tuple[list[str], list[str], bool]:
    """Search share/skill/examples/*.blood with multi-token AND + ranked scoring."""
    files = iter_example_files(bundle)
    if not files:
        return [], ["share/skill/examples/*.blood not found"], False
    raw_tokens = _raw_query_tokens(needle)
    needle_low = needle.strip().lower()
    tokens = _query_tokens(needle_low)
    scored: list[tuple[tuple[int, int, int, int], str]] = []
    warnings: list[str] = []
    per_file_cap = min(4, limit)
    order = 0
    for label, path in files:
        file_hits: list[tuple[tuple[int, int, int, int], str]] = []
        rel_posix = label[len("examples/") :] if label.startswith("examples/") else path.name
        stem_low = (rel_posix[:-6] if rel_posix.endswith(".blood") else rel_posix).lower()
        if needle_low and needle_low in stem_low:
            stem_tier = 0
        elif tokens and _line_matches(stem_low, needle_low, tokens, raw_tokens=raw_tokens):
            stem_tier = 1
        else:
            stem_tier = 2
        try:
            with path.open(encoding="utf-8", errors="replace") as f:
                for lineno, line in enumerate(f, start=1):
                    low = f"{stem_low} {line.lower()}"
                    if _line_matches(low, needle_low, tokens, raw_tokens=raw_tokens):
                        stripped_line = line.strip()
                        entry = f"{label}:{lineno}: {stripped_line}"
                        tier, line_len, ord_idx = _rank_hit(
                            f"{stem_low} {stripped_line}",
                            needle_low,
                            tokens,
                            order,
                            raw_tokens=raw_tokens,
                        )
                        file_hits.append(((stem_tier, tier, line_len, ord_idx), entry))
                        order += 1
        except OSError as exc:
            warnings.append(f"failed to read {label}: {exc}")
            continue
        file_hits.sort(key=lambda item: item[0])
        scored.extend(file_hits[:per_file_cap])
    scored.sort(key=lambda item: item[0])
    return [entry for _rank, entry in scored[:limit]], warnings, True


def _example_rel_and_name(label: str, path: Path) -> tuple[str, str]:
    rel_posix = label[len("examples/") :] if label.startswith("examples/") else path.name
    name = rel_posix[:-6] if rel_posix.endswith(".blood") else rel_posix
    return rel_posix, name


def run_examples(query: str, cwd: Path, limit: int = 120) -> tuple[dict, int]:
    """List, inspect by name, or search live compiling share/skill/examples/**/*.blood files."""
    blood_bin = locate_blood()
    if blood_bin is None:
        return {"ok": False, "query": query, "error": "blood CLI not found"}, 1
    rc, ver_out = run_short([str(blood_bin), "--version"], cwd=cwd, timeout=3.0)
    version: str | None = None
    if rc == 0 and ver_out:
        m = VER_RE.search(ver_out.splitlines()[0])
        if m:
            version = m.group(1)
    bundle = resolve_share_bundle(blood_bin, version, cwd=cwd)
    files = iter_example_files(bundle)
    if not files:
        return {
            "ok": False,
            "query": query,
            "version": version,
            "error": "toolchain share/skill/examples not found",
        }, 1

    q = query.strip()
    if not q:
        items = []
        for label, p in files:
            rel_posix, name = _example_rel_and_name(label, p)
            items.append(
                {
                    "name": name,
                    "file": rel_posix,
                    "path": str(p),
                    "summary": _example_doc_summary(p),
                }
            )
        return {
            "ok": True,
            "mode": "list",
            "version": version,
            "count": len(items),
            "examples": items,
        }, 0

    q_norm = q.lower().replace("\\", "/")
    if q_norm.startswith("./"):
        q_norm = q_norm[2:]
    if q_norm.startswith("examples/"):
        q_norm = q_norm[len("examples/") :]
    q_stem = q_norm[:-6] if q_norm.endswith(".blood") else q_norm
    for label, p in files:
        rel_posix, name = _example_rel_and_name(label, p)
        if name.lower() == q_stem or rel_posix.lower() == q_norm:
            try:
                raw_lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError as exc:
                return {"ok": False, "query": q, "error": f"failed to read {p}: {exc}"}, 1
            shown = raw_lines[:limit]
            return {
                "ok": True,
                "mode": "show",
                "version": version,
                "name": name,
                "file": rel_posix,
                "path": str(p),
                "summary": _example_doc_summary(p),
                "total_lines": len(raw_lines),
                "limit": limit,
                "truncated": len(raw_lines) > len(shown),
                "content": "\n".join(shown),
            }, 0

    hits, warnings, _ = search_example_files(bundle, q_norm, limit)
    if not hits:
        return {
            "ok": False,
            "mode": "search",
            "query": q,
            "version": version,
            "matches": [],
            "available": [_example_rel_and_name(label, p)[1] for label, p in files],
            "warnings": warnings,
        }, 1
    return {
        "ok": True,
        "mode": "search",
        "query": q,
        "version": version,
        "count": len(hits),
        "matches": hits,
        "warnings": warnings,
    }, 0


def search_ref_files(bundle: dict, needle: str, limit: int) -> tuple[list[str], list[str], bool]:
    """Search share/skill/references/*.md and share/migrations/*.{md,txt}."""
    files = iter_ref_files(bundle)
    if not files:
        return [], ["share/skill/references and share/migrations prose files not found"], False
    raw_tokens = _raw_query_tokens(needle)
    needle_low = needle.strip().lower()
    tokens = _query_tokens(needle_low)
    scored: list[tuple[tuple[int, int, int], str]] = []
    warnings: list[str] = []
    per_file_cap = min(5, limit)
    order = 0
    for label, path in files:
        file_hits: list[tuple[tuple[int, int, int], str]] = []
        try:
            with path.open(encoding="utf-8", errors="replace") as f:
                for lineno, line in enumerate(f, start=1):
                    low = line.lower()
                    if _line_matches(low, needle_low, tokens, raw_tokens=raw_tokens):
                        entry = f"{label}:{lineno}: {line.strip()}"
                        file_hits.append((_rank_hit(line.strip(), needle_low, tokens, order, raw_tokens=raw_tokens), entry))
                        order += 1
        except OSError as exc:
            warnings.append(f"failed to read {label}: {exc}")
            continue
        file_hits.sort(key=lambda item: item[0])
        scored.extend(file_hits[:per_file_cap])
    scored.sort(key=lambda item: item[0])
    return [entry for _rank, entry in scored[:limit]], warnings, True


def search_deep_guides(
    blood_bin: Path,
    topics: list[dict[str, str]],
    needle: str,
    limit: int,
    cwd: Path | None = None,
    cache: dict | None = None,
) -> tuple[list[str], list[str], bool]:
    """Search full bodies of all `blood guide <topic>` outputs."""
    raw_tokens = _raw_query_tokens(needle)
    needle_low = needle.strip().lower()
    tokens = _query_tokens(needle_low)
    scored: list[tuple[tuple[int, int, int], str]] = []
    warnings: list[str] = []
    per_topic_cap = min(5, limit)
    dirty = False
    order = 0
    local_cache = cache if cache is not None else {}
    for t in topics:
        topic_id = t["id"]
        body, err, d = _get_cached_guide_body(blood_bin, topic_id, local_cache, cwd=cwd)
        dirty = dirty or d
        if err:
            warnings.append(err)
            continue
        if not body:
            continue
        topic_hits: list[tuple[tuple[int, int, int], str]] = []
        for lineno, line in enumerate(body.splitlines(), start=1):
            low = line.lower()
            if _line_matches(low, needle_low, tokens, raw_tokens=raw_tokens):
                entry = f"{topic_id}:{lineno}: {line.strip()}"
                topic_hits.append((_rank_hit(line.strip(), needle_low, tokens, order, raw_tokens=raw_tokens), entry))
                order += 1
        topic_hits.sort(key=lambda item: item[0])
        scored.extend(topic_hits[:per_topic_cap])
    scored.sort(key=lambda item: item[0])
    return [entry for _rank, entry in scored[:limit]], warnings, dirty


def _strip_raw_ident(sym: str) -> str:
    """Strip Blood `r#` raw-identifier prefixes on path segments (e.g. `std.r#test.MemFs`)."""
    return re.sub(r"(?<![A-Za-z0-9_])r#", "", sym)


def _strip_sig_query_generics(sym: str) -> str:
    """Strip balanced generic `<...>` args and optional trailing `()` from a `--sig` symbol query."""
    s = sym.strip()
    if s.endswith("()"):
        s = s[:-2].strip()
    out: list[str] = []
    depth = 0
    for ch in s:
        if ch == "<":
            depth += 1
        elif ch == ">" and depth > 0:
            depth -= 1
        elif depth == 0:
            out.append(ch)
    if depth != 0:
        return s
    return "".join(out).strip()


def _load_sig_index(
    sig_sources: list[tuple[str, Path]],
) -> tuple[
    dict[str, list[tuple[str, str]]],
    dict[str, list[tuple[str, str]]],
    dict[str, list[tuple[str, str]]],
    dict[str, list[tuple[str, str]]],
    list[str],
]:
    """Load std.sig/pkg.sig once into exact, case-insensitive, and direct-parent lookup maps."""
    by_exact: dict[str, list[tuple[str, str]]] = {}
    by_exact_low: dict[str, list[tuple[str, str]]] = {}
    by_parent: dict[str, list[tuple[str, str]]] = {}
    by_parent_low: dict[str, list[tuple[str, str]]] = {}
    warnings: list[str] = []
    for source, path in sig_sources:
        try:
            with path.open(encoding="utf-8", errors="replace") as f:
                for line in f:
                    raw = line.rstrip("\r\n")
                    if not raw or raw.startswith("#"):
                        continue
                    m = SIG_DECL_NAME_RE.match(raw)
                    if not m:
                        continue
                    decl = m.group(1)
                    decl_low = decl.lower()
                    item = (source, raw)
                    by_exact.setdefault(decl, []).append(item)
                    by_exact_low.setdefault(decl_low, []).append(item)
                    if "." in decl:
                        parent = decl.rsplit(".", 1)[0]
                        by_parent.setdefault(parent, []).append(item)
                        by_parent_low.setdefault(parent.lower(), []).append(item)
        except OSError as exc:
            warnings.append(f"failed to read {source}.sig ({path}): {exc}")
    return by_exact, by_exact_low, by_parent, by_parent_low, warnings


def run_sig(symbols: list[str], cwd: Path, limit: int = 12) -> tuple[dict, int]:
    """Zero-store instant untruncated signature lookup directly from live std.sig and pkg.sig."""
    blood_bin = locate_blood()
    if blood_bin is None:
        return {
            "ok": False,
            "version": None,
            "results": [],
            "missing": list(symbols),
            "error": "blood CLI not found",
        }, 1
    rc, ver_out = run_short([str(blood_bin), "--version"], cwd=cwd, timeout=3.0)
    version: str | None = None
    if rc == 0 and ver_out:
        m = VER_RE.search(ver_out.splitlines()[0])
        if m:
            version = m.group(1)
    bundle = resolve_share_bundle(blood_bin, version, cwd=cwd)
    warnings: list[str] = []
    sig_sources: list[tuple[str, Path]] = []
    for src, key in (("std", "std_sig"), ("pkg", "pkg_sig")):
        raw_p = bundle.get(key)
        if raw_p:
            p = Path(raw_p)
            if safe_is_file(p):
                sig_sources.append((src, p))
                continue
        warnings.append(f"{src}.sig not found under toolchain share/skill/")
    if not sig_sources:
        return {
            "ok": False,
            "version": version,
            "results": [],
            "missing": list(symbols),
            "error": "toolchain std.sig and pkg.sig not found",
            "warnings": warnings,
        }, 1

    by_exact, by_exact_low, by_parent, by_parent_low, load_warns = _load_sig_index(sig_sources)
    warnings.extend(load_warns)

    results: list[dict] = []
    missing: list[str] = []
    def _lookup_sig(q: str) -> tuple[list[tuple[str, str]], list[str]]:
        if not q:
            return [], []
        q_low = q.lower()
        exact = by_exact.get(q) or []
        children = by_parent.get(q) or []
        if exact or children:
            return [*exact, *children], []
        exact_ci = by_exact_low.get(q_low) or []
        children_ci = by_parent_low.get(q_low) or []
        if exact_ci or children_ci:
            return [*exact_ci, *children_ci], []
        dot_q = f".{q}"
        dot_q_low = f".{q_low}"
        suf_names = sorted(n for n in by_exact if n.endswith(dot_q))
        if not suf_names:
            suf_names = sorted(n for n in by_exact if n.lower().endswith(dot_q_low))
        if len(suf_names) == 1:
            canon = suf_names[0]
            return [*(by_exact.get(canon) or []), *(by_parent.get(canon) or [])], []
        if len(suf_names) > 1:
            return [], suf_names[:limit]
        return [], []

    for raw_sym in symbols:
        q = _strip_sig_query_generics(raw_sym)
        hits, candidates = _lookup_sig(q)
        if not hits and not candidates:
            q_unraw = _strip_raw_ident(q)
            if q_unraw != q:
                hits, candidates = _lookup_sig(q_unraw)

        deduped: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for item in hits:
            if item not in seen:
                seen.add(item)
                deduped.append(item)

        if not deduped:
            missing.append(raw_sym)
            entry: dict = {"query": raw_sym, "source": None, "matches": []}
            if candidates:
                entry["ambiguous"] = True
                entry["candidates"] = candidates
            results.append(entry)
            continue

        total = len(deduped)
        kept = deduped[:limit]
        sources = sorted({src for src, _raw in kept}, key=lambda x: 0 if x == "std" else 1)
        entry = {
            "query": raw_sym,
            "source": "+".join(sources),
            "matches": [raw for _src, raw in kept],
        }
        if total > len(kept):
            entry["truncated"] = True
            entry["total_matches"] = total
        results.append(entry)

    ok = any(bool(r["matches"]) for r in results)
    payload: dict = {
        "ok": ok,
        "version": version,
        "results": results,
        "missing": missing,
    }
    if warnings:
        payload["warnings"] = warnings
    return payload, (0 if ok else 1)


def _distinct_token_specs(raw_tokens: list[str]) -> list[tuple[str, str, tuple[list[str], ...]]]:
    """Return deduplicated (tok_low, raw_tok, subgroups) specs preserving query order."""
    specs: list[tuple[str, str, tuple[list[str], ...]]] = []
    seen: set[str] = set()
    for rt in raw_tokens:
        low = rt.lower()
        if not low or low in seen:
            continue
        seen.add(low)
        specs.append((low, rt, _token_subgroups(rt)))
    return specs


def _matched_token_names(
    line_low: str,
    tok_specs: list[tuple[str, str, tuple[list[str], ...]]],
) -> list[str]:
    """Return distinct query tokens matching line_low using existing alias/split/stem/norm rules."""
    matched: list[str] = []
    chunks: list[str] | None = None
    for tok, _rt, alts in tok_specs:
        if tok in line_low:
            matched.append(tok)
            continue
        if any(all(sub in line_low for sub in grp) for grp in alts):
            matched.append(tok)
            continue
        if tok.startswith("-"):
            continue
        nt = _norm_ident(tok)
        if len(nt) < 4 or nt[:4] not in line_low:
            continue
        if chunks is None:
            chunks = _chunk_norms(line_low)
        if chunks and any(nt in ch for ch in chunks):
            matched.append(tok)
    return matched


def _run_partial_search_fallback(
    *,
    scope: str,
    limit: int,
    deep_guides: bool,
    tok_specs: list[tuple[str, str, tuple[list[str], ...]]],
    help_all: str | None,
    verb_helps: dict[str, str],
    topics: list[dict[str, str]],
    pkgs: list[dict[str, str]],
    bundle: dict,
    blood_bin: Path | None,
    cache: dict,
    cwd: Path | None,
    result: dict,
) -> None:
    """Populate result with bounded partial matches when strict multi-token AND finds zero hits."""
    per_scope_cap = min(limit, 5) if scope == "all" else limit
    per_file_cap = min(3, limit)
    # (scope_key, file_key, matched_tuple) -> bounded list of (text_len, order_idx, entry, is_sig)
    buckets: dict[tuple[str, str, tuple[str, ...]], list[tuple[int, int, str, bool]]] = {}
    global_tok_freq: dict[str, int] = {tok: 0 for tok, _rt, _alts in tok_specs}
    order = 0

    def _record(
        scope_key: str,
        file_key: str,
        line_low: str,
        entry: str,
        *,
        text_len: int | None = None,
        is_sig: bool = False,
    ) -> None:
        nonlocal order
        matched = _matched_token_names(line_low, tok_specs)
        if not matched:
            return
        for tok in matched:
            global_tok_freq[tok] += 1
        mkey = tuple(matched)
        bkey = (scope_key, file_key, mkey)
        keep_k = per_file_cap if file_key else per_scope_cap
        cand = (text_len if text_len is not None else len(entry), order, entry, is_sig)
        order += 1
        items = buckets.setdefault(bkey, [])
        if len(items) < keep_k:
            items.append(cand)
            if len(items) == keep_k:
                items.sort(key=lambda item: (item[0], item[1]))
        elif (cand[0], cand[1]) < (items[-1][0], items[-1][1]):
            items[-1] = cand
            items.sort(key=lambda item: (item[0], item[1]))

    if scope in ("all", "cli") and help_all:
        seen_cli: set[str] = set()
        seen_cli_body: set[str] = set()
        for line in help_all.splitlines():
            entry = line.strip()
            if not entry or entry in seen_cli:
                continue
            low = entry.lower()
            matched = _matched_token_names(low, tok_specs)
            if not matched:
                continue
            seen_cli.add(entry)
            seen_cli_body.add(entry)
            _record("cli", "", low, entry)
        for v in sorted(verb_helps):
            out = verb_helps.get(v, "")
            for line in out.splitlines():
                stripped_line = line.strip()
                if not stripped_line:
                    continue
                low = stripped_line.lower()
                if not _matched_token_names(low, tok_specs):
                    continue
                if stripped_line.startswith("global:"):
                    if stripped_line in seen_cli_body:
                        continue
                    seen_cli_body.add(stripped_line)
                    entry = stripped_line
                else:
                    entry = f"[{v}] {stripped_line}"
                if entry not in seen_cli:
                    seen_cli.add(entry)
                    _record("cli", "", low, entry, text_len=len(stripped_line))

    if scope in ("all", "guide"):
        for t in topics:
            combined = f"{t['id']}: {t['summary']}"
            _record("guide", "", combined.lower(), combined)
        if (deep_guides or not result["guide"]) and blood_bin is not None:
            for t in topics:
                topic_id = t["id"]
                body, _err, _d = _get_cached_guide_body(blood_bin, topic_id, cache, cwd=cwd)
                if not body:
                    continue
                for lineno, line in enumerate(body.splitlines(), start=1):
                    stripped = line.strip()
                    if not stripped:
                        continue
                    _record("guide_deep", topic_id, stripped.lower(), f"{topic_id}:{lineno}: {stripped}", text_len=len(stripped))

    if scope in ("all", "refs") or (deep_guides and scope == "guide"):
        for label, path in iter_ref_files(bundle):
            try:
                with path.open(encoding="utf-8", errors="replace") as f:
                    for lineno, line in enumerate(f, start=1):
                        stripped = line.strip()
                        if not stripped:
                            continue
                        _record("refs", label, stripped.lower(), f"{label}:{lineno}: {stripped}", text_len=len(stripped))
            except OSError:
                continue

    if scope in ("all", "examples") or (deep_guides and scope == "refs"):
        for label, path in iter_example_files(bundle):
            rel_posix = label[len("examples/") :] if label.startswith("examples/") else path.name
            stem_low = (rel_posix[:-6] if rel_posix.endswith(".blood") else rel_posix).lower()
            try:
                with path.open(encoding="utf-8", errors="replace") as f:
                    for lineno, line in enumerate(f, start=1):
                        stripped = line.strip()
                        if not stripped:
                            continue
                        _record(
                            "examples",
                            label,
                            f"{stem_low} {stripped.lower()}",
                            f"{label}:{lineno}: {stripped}",
                            text_len=len(stripped),
                        )
            except OSError:
                continue

    if scope in ("all", "pkg"):
        for p in pkgs:
            combined = f"[{p['category']}] {p['entry']}"
            _record("packages", "", combined.lower(), combined, text_len=len(p["entry"]))
        pkg_sig = Path(bundle["pkg_sig"]) if bundle.get("pkg_sig") else None
        if pkg_sig is not None and safe_is_file(pkg_sig):
            try:
                with pkg_sig.open(encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if line.startswith("#"):
                            continue
                        clean = line.rstrip()
                        if clean:
                            _record("pkg", "", clean.lower(), clean, is_sig=True)
            except OSError:
                pass

    if scope in ("all", "std"):
        std_sig = Path(bundle["std_sig"]) if bundle.get("std_sig") else None
        if std_sig is not None and safe_is_file(std_sig):
            try:
                with std_sig.open(encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if line.startswith("#"):
                            continue
                        clean = line.rstrip()
                        if clean:
                            _record("std", "", clean.lower(), clean, is_sig=True)
            except OSError:
                pass

    if not buckets:
        return

    # Score every candidate: higher distinct token count first, then rarer matched token,
    # then shorter line length, then deterministic scan order.
    by_scope_file: dict[tuple[str, str], list[tuple[tuple[int, int, int, int], tuple[str, ...], str, bool]]] = {}
    for (scope_key, file_key, mkey), items in buckets.items():
        min_freq = min(global_tok_freq.get(t, 1) for t in mkey)
        dest = by_scope_file.setdefault((scope_key, file_key), [])
        for text_len, ord_idx, entry, is_sig in items:
            rank = (-len(mkey), min_freq, text_len, ord_idx)
            dest.append((rank, mkey, entry, is_sig))

    by_scope: dict[str, list[tuple[tuple[int, int, int, int], tuple[str, ...], str, bool]]] = {}
    for (scope_key, file_key), items in by_scope_file.items():
        items.sort(key=lambda item: item[0])
        kept_file = items[:per_file_cap] if file_key else items
        by_scope.setdefault(scope_key, []).extend(kept_file)

    global_pool: list[tuple[tuple[int, int, int, int], str, tuple[str, ...], str, bool]] = []
    for scope_key, items in by_scope.items():
        items.sort(key=lambda item: item[0])
        for rank, mkey, entry, is_sig in items[:per_scope_cap]:
            global_pool.append((rank, scope_key, mkey, entry, is_sig))

    global_pool.sort(key=lambda item: item[0])
    chosen = global_pool[:limit]
    if not chosen:
        return

    matched_set: set[str] = set()
    for _rank, scope_key, mkey, entry, is_sig in chosen:
        matched_set.update(mkey)
        if is_sig:
            entry = _smart_cap_sig_line(entry, mkey[0], list(mkey))
        result[scope_key].append(entry)

    result["partial"] = True
    result["partial_token_count"] = len(tok_specs)
    result["partial_matched_tokens"] = [tok for tok, _rt, _alts in tok_specs if tok in matched_set]


def run_search(
    term: str,
    scope: str,
    limit: int,
    deep_guides: bool = False,
    cwd: Path | None = None,
    *,
    no_cache: bool = False,
) -> dict:
    blood_bin = locate_blood()
    if blood_bin is None:
        return {"error": "blood CLI not found"}
    raw_needle = term.strip()
    needle = raw_needle.lower()
    raw_tokens = _raw_query_tokens(raw_needle)
    tokens = _query_tokens(needle)
    rc, ver_out = run_short([str(blood_bin), "--version"], cwd=cwd, timeout=3.0)
    if rc != 0 or not ver_out:
        return {"error": f"blood --version failed (rc={rc})"}
    raw_ver = ver_out.splitlines()[0]
    m = VER_RE.search(raw_ver)
    version = m.group(1) if m else None
    bundle = resolve_share_bundle(blood_bin, version, cwd=cwd)

    cache = _load_probe_cache(blood_bin, raw_ver, no_cache=no_cache, share_dir=bundle.get("share_dir"))
    cache_dirty = False

    warnings: list[str] = []
    missing_requested_scope = False
    help_all_cached: str | None = None
    verb_helps_cached: dict[str, str] = {}
    topics_cached: list[dict[str, str]] = []
    pkgs_cached: list[dict[str, str]] = []
    result: dict = {
        "query": term,
        "scope": scope,
        "cli": [],
        "guide": [],
        "guide_deep": [],
        "refs": [],
        "examples": [],
        "packages": [],
        "std": [],
        "pkg": [],
        "warnings": warnings,
    }

    if scope in ("all", "cli"):
        help_all, herr, d1 = _get_cached_help_all(blood_bin, cache, cwd=cwd)
        cache_dirty = cache_dirty or d1
        if herr or not help_all:
            return {"error": herr or "blood --help-all failed"}
        help_all_cached = help_all
        cli_scored: list[tuple[tuple[int, int, int], str]] = []
        seen_cli: set[str] = set()
        seen_cli_body: set[str] = set()
        order = 0
        for line in help_all.splitlines():
            if _line_matches(line.lower(), needle, tokens, raw_tokens=raw_tokens):
                entry = line.strip()
                if entry not in seen_cli:
                    seen_cli.add(entry)
                    seen_cli_body.add(entry)
                    cli_scored.append((_rank_hit(entry, needle, tokens, order, raw_tokens=raw_tokens), entry))
                    order += 1
        verbs = sorted(set(VERB_RE.findall(help_all)))
        verb_helps, vh_warns, d2 = _get_cached_verb_helps(blood_bin, verbs, cache, cwd=cwd)
        verb_helps_cached = verb_helps
        cache_dirty = cache_dirty or d2
        warnings.extend(vh_warns)
        for v in verbs:
            out = verb_helps.get(v, "")
            for line in out.splitlines():
                if _line_matches(line.lower(), needle, tokens, raw_tokens=raw_tokens):
                    stripped_line = line.strip()
                    if stripped_line.startswith("global:"):
                        if stripped_line in seen_cli_body:
                            continue
                        seen_cli_body.add(stripped_line)
                        entry = stripped_line
                    else:
                        entry = f"[{v}] {stripped_line}"
                    if entry not in seen_cli:
                        seen_cli.add(entry)
                        cli_scored.append((_rank_hit(stripped_line, needle, tokens, order, raw_tokens=raw_tokens), entry))
                        order += 1
        cli_scored.sort(key=lambda item: item[0])
        result["cli"] = [entry for _r, entry in cli_scored[:limit]]

    if scope in ("all", "guide"):
        topics, gerr, d3 = _get_cached_guide_list(blood_bin, cache, cwd=cwd)
        cache_dirty = cache_dirty or d3
        if gerr:
            return {"error": gerr}
        topics_cached = topics
        for t in topics:
            combined = f"{t['id']}: {t['summary']}"
            if _line_matches(combined.lower(), needle, tokens, raw_tokens=raw_tokens):
                result["guide"].append(combined)
                if len(result["guide"]) >= limit:
                    break
        if deep_guides or not result["guide"]:
            deep_hits, deep_warns, d4 = search_deep_guides(
                blood_bin, topics, raw_needle, limit, cwd=cwd, cache=cache
            )
            cache_dirty = cache_dirty or d4
            result["guide_deep"] = deep_hits
            warnings.extend(deep_warns)

    if scope in ("all", "refs") or (deep_guides and scope == "guide"):
        ref_hits, ref_warns, has_refs = search_ref_files(bundle, raw_needle, limit)
        result["refs"] = ref_hits
        warnings.extend(ref_warns)
        if scope == "refs" and not has_refs:
            missing_requested_scope = True

    if scope in ("all", "examples") or (deep_guides and scope == "refs"):
        ex_hits, ex_warns, has_ex = search_example_files(bundle, raw_needle, limit)
        result["examples"] = ex_hits
        warnings.extend(ex_warns)
        if scope == "examples" and not has_ex:
            missing_requested_scope = True

    if scope in ("all", "pkg"):
        pkg_body, pberr, d5 = _get_cached_guide_body(blood_bin, "packages", cache, cwd=cwd)
        cache_dirty = cache_dirty or d5
        if pberr or not pkg_body:
            return {"error": pberr or "blood guide packages failed"}
        _, pkgs, perr = _parse_pkg_guide_text(pkg_body)
        if perr:
            return {"error": perr}
        pkgs_cached = pkgs
        pkg_scored: list[tuple[tuple[int, int, int], str]] = []
        for idx, p in enumerate(pkgs):
            combined = f"[{p['category']}] {p['entry']}"
            if _line_matches(combined.lower(), needle, tokens, raw_tokens=raw_tokens):
                pkg_scored.append((_rank_hit(p["entry"], needle, tokens, idx, raw_tokens=raw_tokens), combined))
        pkg_scored.sort(key=lambda item: item[0])
        result["packages"] = [entry for _r, entry in pkg_scored[:limit]]
        pkg_sig = Path(bundle["pkg_sig"]) if bundle["pkg_sig"] else None
        if pkg_sig is None:
            warnings.append("pkg.sig not found under toolchain share/skill/")
            if scope == "pkg":
                missing_requested_scope = True
        else:
            result["pkg"] = search_sig_file(pkg_sig, raw_needle, limit)

    if scope in ("all", "std"):
        std_sig = Path(bundle["std_sig"]) if bundle["std_sig"] else None
        if std_sig is None:
            warnings.append("std.sig not found under toolchain share/skill/")
            if scope == "std":
                missing_requested_scope = True
        else:
            result["std"] = search_sig_file(std_sig, raw_needle, limit)

    tok_specs = _distinct_token_specs(raw_tokens)
    if len(tok_specs) >= 2 and not any(result[k] for k in _SEARCH_HIT_KEYS):
        _run_partial_search_fallback(
            scope=scope,
            limit=limit,
            deep_guides=deep_guides,
            tok_specs=tok_specs,
            help_all=help_all_cached,
            verb_helps=verb_helps_cached,
            topics=topics_cached,
            pkgs=pkgs_cached,
            bundle=bundle,
            blood_bin=blood_bin,
            cache=cache,
            cwd=cwd,
            result=result,
        )

    if cache_dirty:
        _save_probe_cache(blood_bin, raw_ver, cache, no_cache=no_cache, share_dir=bundle.get("share_dir"))

    if missing_requested_scope:
        result["missing_requested_scope"] = True
    return result


# --- Live Diagnostic & Trap Decoder (--explain) ---

_ERRORS_TABLE_ROW_RE = re.compile(r"^\|\s*`([^`]+)`\s*\|\s*(.+?)\s*\|\s*(.+?)\s*\|$")
_TRAP_BULLET_CODE_RE = re.compile(
    r"^-\s+((?:`[A-Za-z0-9_@()\"',:\s-]+`(?:\s*(?:,|/|and)\s*)?)+)(?::\s*|\s+)(.+)$"
)
_TRAP_BOLD_CODE_RE = re.compile(r"^-\s+\*\*(.+?)(?::\*\*|\*\*:)\s*(.+)$")
_BACKTICK_CODE_RE = re.compile(r"`([A-Za-z][A-Za-z0-9_.:-]{1,48})(?:\(\))?`")
_DIAG_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]*(?::[A-Za-z][A-Za-z0-9_.-]*)?")
_WARN_BRACKET_RE = re.compile(r"warning\[([a-z][a-z0-9_]{2,48})\]")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z`\"])")
_MULTI_HUMP_CAMEL_RE = re.compile(r"^[A-Z][a-z0-9]+[A-Z][A-Za-z0-9]*$")
_PAREN_RULE_CODE_RE = re.compile(r"\(`([a-z][a-z0-9]*(?:_[a-z0-9]+)+|[A-Z][a-z0-9]+[A-Z][A-Za-z0-9]*)`\)")
_RUNTIME_TRAP_CODE_RE = re.compile(r"`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)`")
_MAX_EXPLAIN_CHARS = 480
_MAX_EXPLAIN_EFFECT_CHARS = 720
_EXPLAIN_KIND_OVERRIDES = {
    "std.map": "security_advisory",
    "std.orderedmap": "security_advisory",
    "std.set": "security_advisory",
    "vec.first": "api_omission",
    "vec.last": "api_omission",
    "vec.iter": "api_omission",
    "map.iter": "api_omission",
    "str.clear": "effect_pitfall",
}
_LINE_EXPLAIN_KINDS = frozenset(
    {
        "checker_error",
        "runtime_trap",
        "ownership_trap",
        "cli_refusal",
        "cascade",
        "lint_rule",
        "lint_or_visibility",
        "diagnostic_example",
    }
)
_CLI_REFUSAL_CODES = (
    "workspace_refused",
    "no_project",
    "no_store",
    "cache_inside_checkout",
    "invalid_slot",
    "invalid_lock_name",
    "unusable_cache",
    "cache_io",
    "missing_command",
    "unknown_command",
    "retired_command",
    "unknown_flag",
    "missing_value",
    "missing_operand",
    "extra_operand",
    "bad_operand",
    "unsupported_service_needs",
)


def _collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _trim_word_boundary(text: str, max_chars: int = _MAX_EXPLAIN_CHARS) -> str:
    clean = _collapse_ws(text)
    if len(clean) <= max_chars:
        return clean
    cut = clean.rfind(" ", 0, max_chars)
    if cut < max_chars // 2:
        cut = max_chars
    return clean[:cut].rstrip(" ,;:-") + "..."


def _extract_centered_snippet(text: str, needle: str, max_chars: int = _MAX_EXPLAIN_CHARS) -> str:
    clean = _collapse_ws(text)
    if not needle:
        return _trim_word_boundary(clean, max_chars)
    pos = clean.lower().find(needle.lower())
    if pos == -1:
        return _trim_word_boundary(clean, max_chars)
    sents = _SENTENCE_SPLIT_RE.split(clean)
    matching = [s for s in sents if needle.lower() in s.lower()]
    if matching:
        joined = _collapse_ws(" ".join(matching))
        if len(joined) <= max_chars:
            return joined
        clean = joined
        pos = clean.lower().find(needle.lower())
    if len(clean) <= max_chars:
        return clean
    sent_start = 0
    for sep in (". ", "; "):
        idx = clean.rfind(sep, 0, pos)
        if idx != -1 and idx + len(sep) > sent_start:
            sent_start = idx + len(sep)
    if pos - sent_start > max_chars // 2:
        win_start = max(0, pos - 80)
        sp = clean.find(" ", win_start, pos)
        sent_start = sp + 1 if sp != -1 else win_start
    window = clean[sent_start:]
    if len(window) <= max_chars:
        return window
    sent_end = window.rfind(". ", 80, max_chars)
    if sent_end != -1:
        return window[: sent_end + 1]
    return _trim_word_boundary(window, max_chars)


def _is_specific_diag_code(code: str) -> bool:
    """Return True for genuine diagnostic/trap/lint identifiers (not plain English or single-word types)."""
    if len(code) < 4:
        return False
    if "_" in code or "." in code or ":" in code or "-" in code:
        return True
    # Multi-hump CamelCase only (SilentCatch, EmptyCatchSwallow, AssertlessTest) — rejects Option/Result/Pure/Copy.
    return bool(_MULTI_HUMP_CAMEL_RE.match(code))


def _index_live_cli_diagnostics(
    add,
    *,
    blood_bin: Path | None,
    cwd: Path | None,
    cache: dict | None,
    dirty_out: list[bool] | None = None,
) -> None:
    local_cache = cache if cache is not None else {}

    def _get_guide(topic: str) -> str:
        bodies = local_cache.get("guide_bodies")
        if isinstance(bodies, dict) and isinstance(bodies.get(topic), str) and bodies.get(topic):
            return bodies[topic]
        if blood_bin is None:
            return ""
        body, _err, d = _get_cached_guide_body(blood_bin, topic, local_cache, cwd=cwd)
        if d and dirty_out is not None:
            dirty_out[0] = True
        return body or ""

    def _get_verb_help(verb: str) -> str:
        vh = local_cache.get("verb_helps")
        if isinstance(vh, dict) and isinstance(vh.get(verb), str) and vh.get(verb):
            return vh[verb]
        if blood_bin is None:
            return ""
        out_map, _warns, d = _get_cached_verb_helps(blood_bin, [verb], local_cache, cwd=cwd)
        if d and dirty_out is not None:
            dirty_out[0] = True
        return out_map.get(verb, "")

    upgrading = _get_guide("upgrading")
    if upgrading:
        autofix_codes = (
            "redundant_self_copy",
            "needless_clone",
            "dead_provide_arena",
            "needless_get_cloned",
            "unmarked_copy",
        )
        for line in upgrading.splitlines():
            sline = line.strip()
            if not sline:
                continue
            for code in autofix_codes:
                if code in sline:
                    snippet = _extract_centered_snippet(sline.lstrip("- "), code, _MAX_EXPLAIN_CHARS)
                    add(
                        code,
                        {
                            "code": code,
                            "kind": "lint_rule",
                            "summary": snippet,
                            "fix": snippet,
                            "source": "blood guide upgrading",
                        },
                    )
            if "flip-visibility" in sline and "disabled" in sline.lower():
                clean_fv = _trim_word_boundary(sline.replace("**", ""), _MAX_EXPLAIN_CHARS)
                add(
                    "flip-visibility",
                    {
                        "code": "flip-visibility",
                        "kind": "cli_refusal",
                        "summary": clean_fv,
                        "fix": clean_fv,
                        "source": "blood guide upgrading",
                    },
                )

    perf = _get_guide("perf")
    if perf and "unsupported_service_needs" in perf:
        for para in perf.split("\n\n"):
            if "unsupported_service_needs" in para:
                snippet = _extract_centered_snippet(para, "unsupported_service_needs", _MAX_EXPLAIN_CHARS)
                add(
                    "unsupported_service_needs",
                    {
                        "code": "unsupported_service_needs",
                        "kind": "cli_refusal",
                        "summary": snippet,
                        "fix": snippet,
                        "source": "blood guide perf",
                    },
                )
                break

    lint_help = _get_verb_help("lint")
    if lint_help:
        for code in ("multi_letter_generic", "cache_keys", "blood_repo"):
            if code in lint_help:
                snippet = _extract_centered_snippet(lint_help, code, _MAX_EXPLAIN_CHARS)
                add(
                    code,
                    {
                        "code": code,
                        "kind": "lint_rule",
                        "summary": snippet,
                        "fix": snippet,
                        "source": "blood lint -h",
                    },
                )


def _concise_summary(summary: str, fix: str) -> str:
    """Keep `summary` concise when it would otherwise duplicate a long `fix` verbatim."""
    s_clean = _collapse_ws(summary)
    f_clean = _collapse_ws(fix)
    if s_clean != f_clean or len(s_clean) <= 160:
        return s_clean
    sents = _SENTENCE_SPLIT_RE.split(s_clean)
    if sents and len(sents[0]) <= 180 and sents[0] != f_clean:
        return sents[0]
    return _trim_word_boundary(s_clean, 160)


def load_live_diagnostic_index(
    bundle: dict,
    *,
    blood_bin: Path | None = None,
    cwd: Path | None = None,
    cache: dict | None = None,
    dirty_out: list[bool] | None = None,
) -> dict[str, list[dict[str, str]]]:
    """Parse live errors.md, traps.md, language.md, and optional CLI docs into a code -> entries map."""
    index: dict[str, list[dict[str, str]]] = {}

    def add(code: str, entry: dict[str, str]) -> None:
        key = code.strip().lower()
        if not key:
            return
        norm_entry = dict(entry)
        override_kind = _EXPLAIN_KIND_OVERRIDES.get(key)
        if override_kind:
            norm_entry["kind"] = override_kind
        norm_entry["summary"] = _concise_summary(norm_entry["summary"], norm_entry["fix"])
        bucket = index.setdefault(key, [])
        if not any(e["source"] == norm_entry["source"] and e["fix"] == norm_entry["fix"] for e in bucket):
            bucket.append(norm_entry)

    refs_dir_s = bundle.get("refs_dir")
    if refs_dir_s:
        refs_dir = Path(refs_dir_s)

        # 1. errors.md table
        errors_md = refs_dir / "errors.md"
        if safe_is_file(errors_md):
            try:
                for line in errors_md.read_text(encoding="utf-8", errors="replace").splitlines():
                    m = _ERRORS_TABLE_ROW_RE.match(line.strip())
                    if not m:
                        continue
                    code, raised_when, fix = m.group(1).strip(), _collapse_ws(m.group(2)), _collapse_ws(m.group(3))
                    if code.lower() == "code":
                        continue
                    add(
                        code,
                        {
                            "code": code,
                            "kind": "checker_error",
                            "summary": raised_when,
                            "fix": fix,
                            "source": "skill/references/errors.md",
                        },
                    )
            except OSError:
                pass

        # 2. traps.md tables + runtime/ownership/visibility bullets + CLI refusals
        traps_md = refs_dir / "traps.md"
        if safe_is_file(traps_md):
            try:
                lines = traps_md.read_text(encoding="utf-8", errors="replace").splitlines()
                section = "cli"
                i = 0
                while i < len(lines):
                    raw = lines[i]
                    stripped = raw.strip()
                    if stripped.startswith("## "):
                        heading = stripped[3:].lower()
                        if "runtime trap" in heading:
                            section = "runtime_trap"
                        elif "clone" in heading or "ownership" in heading:
                            section = "ownership_trap"
                        elif "visibility" in heading or "scanner" in heading:
                            section = "lint_or_visibility"
                        else:
                            section = "trap"
                        i += 1
                        continue
                    # Diagnostic table rows in traps.md (skip Silent-clone table where cols are API methods!)
                    if section == "cli" and stripped.startswith("|") and stripped.endswith("|"):
                        cols = [c.strip() for c in stripped.strip("|").split("|")]
                        if len(cols) >= 3 and cols[0].lower() not in ("code", "---") and not cols[0].startswith("---"):
                            codes = [c for c in _BACKTICK_CODE_RE.findall(cols[0]) if _is_specific_diag_code(c)]
                            for c in codes:
                                add(
                                    c,
                                    {
                                        "code": c,
                                        "kind": "diagnostic_example",
                                        "summary": _collapse_ws(cols[1]),
                                        "fix": _collapse_ws(cols[2]),
                                        "source": "skill/references/traps.md",
                                    },
                                )
                        i += 1
                        continue
                    # Multi-line bullet paragraphs starting with `- `
                    if raw.startswith("- "):
                        para_lines = [raw]
                        j = i + 1
                        while j < len(lines) and (lines[j].startswith("  ") or lines[j].startswith("\t")):
                            para_lines.append(lines[j].strip())
                            j += 1
                        para = _collapse_ws(" ".join(para_lines))
                        m_bold = _TRAP_BOLD_CODE_RE.match(para)
                        if m_bold:
                            title, desc = m_bold.group(1), m_bold.group(2)
                            title_codes: list[str] = []
                            for c in _BACKTICK_CODE_RE.findall(title):
                                if _is_specific_diag_code(c) and c not in title_codes:
                                    title_codes.append(c)
                            # Only index explicit parenthesized lint/rule codes from desc (e.g. (`remove_front_in_loop`)).
                            desc_codes: list[str] = []
                            for c in _PAREN_RULE_CODE_RE.findall(desc):
                                if _is_specific_diag_code(c) and c not in title_codes and c not in desc_codes:
                                    desc_codes.append(c)
                            for c in title_codes:
                                max_len = (
                                    _MAX_EXPLAIN_EFFECT_CHARS
                                    if _EXPLAIN_KIND_OVERRIDES.get(c.strip().lower()) == "effect_pitfall"
                                    else _MAX_EXPLAIN_CHARS
                                )
                                trimmed_desc = _trim_word_boundary(desc, max_len)
                                add(
                                    c,
                                    {
                                        "code": c,
                                        "kind": section,
                                        "summary": _trim_word_boundary(f"{title}: {desc}", max_len),
                                        "fix": trimmed_desc,
                                        "source": "skill/references/traps.md",
                                    },
                                )
                            for c in desc_codes:
                                centered = _extract_centered_snippet(desc, c, _MAX_EXPLAIN_CHARS)
                                add(
                                    c,
                                    {
                                        "code": c,
                                        "kind": section,
                                        "summary": centered,
                                        "fix": centered,
                                        "source": "skill/references/traps.md",
                                    },
                                )
                        else:
                            m_code = _TRAP_BULLET_CODE_RE.match(para)
                            if m_code:
                                raw_codes = [c for c in _BACKTICK_CODE_RE.findall(m_code.group(1)) if _is_specific_diag_code(c)]
                                desc = m_code.group(2)
                                primary_set = set(raw_codes)
                                # In runtime traps, also index secondary trap names mentioned in the same bullet
                                # (e.g. `shift_out_of_bounds` inside the `division_by_zero` bullet).
                                if section == "runtime_trap":
                                    for extra_c in _RUNTIME_TRAP_CODE_RE.findall(desc):
                                        if extra_c not in raw_codes and extra_c.endswith(("_bounds", "_overflow", "_zero", "_violation", "_exceeded", "_check", "_boundary", "_free", "_read", "_view", "_failed")):
                                            raw_codes.append(extra_c)
                                for c in raw_codes:
                                    snippet = (
                                        _trim_word_boundary(desc, _MAX_EXPLAIN_CHARS)
                                        if c in primary_set
                                        else _extract_centered_snippet(desc, c, _MAX_EXPLAIN_CHARS)
                                    )
                                    add(
                                        c,
                                        {
                                            "code": c,
                                            "kind": section,
                                            "summary": snippet,
                                            "fix": snippet,
                                            "source": "skill/references/traps.md",
                                        },
                                    )
                        i = j
                        continue
                    i += 1

                # Extract CLI refusal codes documented in traps.md top prose (sentence-isolated)
                full_traps = traps_md.read_text(encoding="utf-8", errors="replace")
                for refusal in _CLI_REFUSAL_CODES:
                    if refusal in full_traps and refusal not in index:
                        for para in full_traps.split("\n\n"):
                            if refusal in para:
                                snippet = _extract_centered_snippet(para, refusal, _MAX_EXPLAIN_CHARS)
                                add(
                                    refusal,
                                    {
                                        "code": refusal,
                                        "kind": "cli_refusal",
                                        "summary": snippet,
                                        "fix": snippet,
                                        "source": "skill/references/traps.md",
                                    },
                                )
                                break
                if "callee_facts" in full_traps and "callee_facts" not in index:
                    add(
                        "callee_facts",
                        {
                            "code": "callee_facts",
                            "kind": "cascade",
                            "summary": "`[lower] unsupported construct: callee_facts` means a callee was refused.",
                            "fix": "Fix the first/root compiler error first, not its `callee_facts` echoes.",
                            "source": "skill/references/traps.md",
                        },
                    )
                clone_sec_m = re.search(
                    r"(?im)^##\s+[^\n]*clone[^\n]*\n(.*?)(?=\n##\s|\Z)",
                    full_traps,
                    re.S,
                )
                if clone_sec_m and "needless_clone" not in index:
                    sec = clone_sec_m.group(1)
                    parts: list[str] = []
                    table_prefers: list[str] = []
                    for raw_line in sec.splitlines():
                        sline = raw_line.strip()
                        if not (sline.startswith("|") and sline.endswith("|")):
                            continue
                        cols = [c.strip() for c in sline.strip("|").split("|")]
                        if len(cols) >= 2 and cols[0].lower() not in ("clones or allocates", "---") and not cols[0].startswith("---"):
                            pref = _collapse_ws(cols[1].replace("**", ""))
                            if pref and pref not in table_prefers:
                                table_prefers.append(pref)
                    if table_prefers:
                        parts.append("Prefer borrowing/moving methods: " + "; ".join(table_prefers[:6]) + ".")
                    for pat in (
                        r"^- \*\*Clone-elimination ladder:[^\n]*(?:\n[ \t]+[^\n]+)*",
                        r"^- \*\*Borrowed keys:[^\n]*(?:\n[ \t]+[^\n]+)*",
                        r"^- \*\*Redundant `\.clone\(\)`[^\n]*(?:\n[ \t]+[^\n]+)*",
                    ):
                        bm = re.search(pat, sec, re.M)
                        if bm:
                            cleaned_b = _collapse_ws(bm.group(0)[2:].replace("**", ""))
                            if cleaned_b:
                                parts.append(cleaned_b)
                    if not parts:
                        first_bullet = re.search(r"^- [^\n]*(?:\n[ \t]+[^\n]+)*", sec, re.M)
                        fallback = first_bullet.group(0)[2:] if first_bullet else sec
                        cleaned_fb = _collapse_ws(fallback.replace("**", ""))
                        if cleaned_fb:
                            parts.append(cleaned_fb)
                    if table_prefers:
                        parts.append("Prefer borrowing/moving methods: " + "; ".join(table_prefers[:4]) + ".")
                    clone_fix = _trim_word_boundary(" ".join(parts).strip(), _MAX_EXPLAIN_CHARS)
                    if clone_fix:
                        add(
                            "needless_clone",
                            {
                                "code": "needless_clone",
                                "kind": "lint_rule",
                                "summary": "Redundant `.clone()` on a value that is already owned, `Copy`, or only needs a view/borrow.",
                                "fix": clone_fix,
                                "source": "skill/references/traps.md",
                            },
                        )
            except OSError:
                pass

        # 3. language.md lint rules (SilentCatch, EmptyCatchSwallow, warning[...], incl. dbg_in_release)
        lang_md = refs_dir / "language.md"
        if safe_is_file(lang_md):
            try:
                text = lang_md.read_text(encoding="utf-8", errors="replace")
                for para in text.split("\n\n"):
                    for rule in ("SilentCatch", "EmptyCatchSwallow"):
                        if rule in para:
                            focused = _extract_centered_snippet(para, rule, _MAX_EXPLAIN_CHARS)
                            add(
                                rule,
                                {
                                    "code": rule,
                                    "kind": "lint_rule",
                                    "summary": focused,
                                    "fix": focused,
                                    "source": "skill/references/language.md",
                                },
                            )
                for raw_line in text.splitlines():
                    w_codes = _WARN_BRACKET_RE.findall(raw_line)
                    if not w_codes:
                        continue
                    sline = raw_line.strip()
                    if sline.startswith("|") and sline.endswith("|"):
                        cols = [c.strip() for c in sline.strip("|").split("|")]
                        body = cols[2] if len(cols) >= 3 else sline
                    else:
                        body = sline
                    for wcode in dict.fromkeys(w_codes):
                        focused = _extract_centered_snippet(body, wcode, _MAX_EXPLAIN_CHARS)
                        add(
                            wcode,
                            {
                                "code": wcode,
                                "kind": "lint_rule",
                                "summary": focused,
                                "fix": focused,
                                "source": "skill/references/language.md",
                            },
                        )
            except OSError:
                pass

    # 4. Enrich from live CLI guides/help (upgrading, perf, lint -h) when available or cached
    if blood_bin is not None or cache is not None:
        _index_live_cli_diagnostics(add, blood_bin=blood_bin, cwd=cwd, cache=cache, dirty_out=dirty_out)

    return index


def _norm_diag_key(code: str) -> str:
    """Normalize snake_case and CamelCase diagnostic names (`empty_catch_swallow` == `EmptyCatchSwallow`)."""
    return re.sub(r"[^a-z0-9]", "", code.lower())


def explain_from_text(
    bundle: dict,
    query_or_lines: str | list[str],
    *,
    limit: int = 10,
    blood_bin: Path | None = None,
    cwd: Path | None = None,
    cache: dict | None = None,
    dirty_out: list[bool] | None = None,
) -> list[dict[str, str]]:
    """Resolve one diagnostic code, phrase, or list of raw diagnostic lines against the live index."""
    index = load_live_diagnostic_index(
        bundle, blood_bin=blood_bin, cwd=cwd, cache=cache, dirty_out=dirty_out
    )
    if not index:
        return []
    norm_index: dict[str, list[dict[str, str]]] = {}
    for code_key, entries in index.items():
        nk = _norm_diag_key(code_key)
        if nk:
            bucket = norm_index.setdefault(nk, [])
            for e in entries:
                if e not in bucket:
                    bucket.append(e)

    def _lookup_exact(tok: str) -> list[dict[str, str]]:
        tlow = tok.lower()
        if tlow in index:
            return index[tlow]
        nk = _norm_diag_key(tok)
        if nk and nk in norm_index:
            return norm_index[nk]
        return []

    if isinstance(query_or_lines, str):
        raw = query_or_lines.strip()
        if not raw:
            return []
        low = raw.lower()
        # 1. Exact code match (including snake_case <-> CamelCase normalization)
        exact = _lookup_exact(raw)
        if exact:
            return exact[:limit]
        # 2. Extract exact known codes present as tokens inside a pasted error line
        found_hits: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for tok in _DIAG_TOKEN_RE.findall(raw):
            if len(tok) < 4 or len(tok) > 50 or not _is_specific_diag_code(tok):
                continue
            matched = _lookup_exact(tok)
            if matched:
                for entry in matched:
                    key = (entry["code"].lower(), entry["source"])
                    if key not in seen:
                        seen.add(key)
                        found_hits.append(entry)
                        if len(found_hits) >= limit:
                            return found_hits
        if found_hits:
            return found_hits
        # 3. Substring / multi-token fuzzy search over code, summary, and fix
        tokens = _query_tokens(low)
        norm_q = _norm_diag_key(low)
        fuzzy: list[tuple[tuple[int, int, int], dict[str, str]]] = []
        order = 0
        for code_key, entries in sorted(index.items()):
            nk = _norm_diag_key(code_key)
            for entry in entries:
                hay = f"{entry['code']} {entry['summary']} {entry['fix']}"
                if _line_matches(hay.lower(), low, tokens) or (len(norm_q) >= 4 and norm_q in nk):
                    tier = 0 if (low in code_key or (len(norm_q) >= 4 and norm_q in nk)) else (1 if all(t in code_key for t in tokens) else 2)
                    fuzzy.append(((tier, len(code_key), order), entry))
                    order += 1
        fuzzy.sort(key=lambda item: item[0])
        return [e for _r, e in fuzzy[:limit]]

    # List of raw diagnostic lines (from --gate or finish hook): high-precision code match only
    hits: list[dict[str, str]] = []
    seen_codes: set[str] = set()
    for line in query_or_lines:
        for tok in _DIAG_TOKEN_RE.findall(str(line)):
            if len(tok) < 4 or len(tok) > 50 or not _is_specific_diag_code(tok):
                continue
            matched = _lookup_exact(tok)
            nk = _norm_diag_key(tok)
            if matched and nk not in seen_codes:
                eligible = [e for e in matched if e.get("kind") in _LINE_EXPLAIN_KINDS]
                if eligible:
                    seen_codes.add(nk)
                    hits.append(eligible[0])
                    if len(hits) >= limit:
                        return hits
    return hits


def _cache_snapshot(cache: dict) -> tuple:
    gb = cache.get("guide_bodies")
    vh = cache.get("verb_helps")
    gb_sig = tuple(sorted((str(k), len(str(v))) for k, v in gb.items())) if isinstance(gb, dict) else ()
    vh_sig = tuple(sorted((str(k), len(str(v))) for k, v in vh.items())) if isinstance(vh, dict) else ()
    return (
        len(str(cache.get("help_all") or "")),
        len(cache.get("guide_topics") or ()),
        len(cache.get("rewrite_passes") or ()),
        gb_sig,
        vh_sig,
    )


def run_explain(query: str, cwd: Path, limit: int = 10, *, no_cache: bool = False) -> tuple[dict, int]:
    blood_bin = locate_blood()
    if blood_bin is None:
        return {"ok": False, "query": query, "error": "blood CLI not found", "matches": []}, 1
    rc, ver_out = run_short([str(blood_bin), "--version"], cwd=cwd, timeout=3.0)
    raw_ver = ver_out.splitlines()[0] if (rc == 0 and ver_out) else ""
    version: str | None = None
    if raw_ver:
        m = VER_RE.search(raw_ver)
        if m:
            version = m.group(1)
    bundle = resolve_share_bundle(blood_bin, version, cwd=cwd)
    if not bundle.get("refs_dir"):
        return {
            "ok": False,
            "query": query,
            "error": "toolchain share/skill/references not found",
            "matches": [],
        }, 1
    cache = _load_probe_cache(blood_bin, raw_ver, no_cache=no_cache, share_dir=bundle.get("share_dir")) if raw_ver else {}
    dirty_box = [False]

    if not query.strip():
        index = load_live_diagnostic_index(bundle, blood_bin=blood_bin, cwd=cwd, cache=cache, dirty_out=dirty_box)
        if raw_ver and dirty_box[0]:
            _save_probe_cache(blood_bin, raw_ver, cache, no_cache=no_cache, share_dir=bundle.get("share_dir"))
        by_kind_sets: dict[str, set[str]] = {}
        all_codes: dict[str, str] = {}
        for key, entries in index.items():
            if not entries:
                continue
            canon = entries[0]["code"]
            canon_kind = entries[0].get("kind") or "other"
            all_codes.setdefault(key, canon)
            by_kind_sets.setdefault(canon_kind, set()).add(canon)
        by_kind = {k: sorted(v, key=lambda s: s.lower()) for k, v in sorted(by_kind_sets.items())}
        codes = sorted(all_codes.values(), key=lambda s: s.lower())
        return {
            "ok": True,
            "mode": "list",
            "version": version,
            "count": len(codes),
            "by_kind": by_kind,
            "codes": codes,
        }, 0

    matches = explain_from_text(
        bundle, query, limit=limit, blood_bin=blood_bin, cwd=cwd, cache=cache, dirty_out=dirty_box
    )
    if raw_ver and dirty_box[0]:
        _save_probe_cache(blood_bin, raw_ver, cache, no_cache=no_cache, share_dir=bundle.get("share_dir"))
    if not matches:
        return {
            "ok": False,
            "query": query,
            "version": version,
            "matches": [],
            "hint": f"No live error/trap entry matched {query!r}; try --search {query!r} --deep-guides",
        }, 1
    return {
        "ok": True,
        "query": query,
        "version": version,
        "count": len(matches),
        "matches": matches,
    }, 0


# --- One-shot Workspace Architecture Health (--health) ---


def _is_vendored_pkg_path(raw: str) -> bool:
    norm = raw.replace("\\", "/")
    return norm.startswith(".blood/pkgs/") or "/.blood/pkgs/" in norm


def _cycle_is_vendored(cycle: object) -> bool:
    if isinstance(cycle, str):
        return _is_vendored_pkg_path(cycle)
    if isinstance(cycle, list):
        strs = [item for item in cycle if isinstance(item, str)]
        return bool(strs) and any(_is_vendored_pkg_path(s) for s in strs)
    if isinstance(cycle, dict):
        for key in ("modules", "files", "cycle", "nodes", "path"):
            val = cycle.get(key)
            if isinstance(val, str) and _is_vendored_pkg_path(val):
                return True
            if isinstance(val, list) and any(isinstance(x, str) and _is_vendored_pkg_path(x) for x in val):
                return True
    return False


def _dead_item_path(item: object) -> str:
    if isinstance(item, dict):
        span = item.get("span") if isinstance(item.get("span"), dict) else {}
        return str(item.get("file") or item.get("path") or span.get("file") or "")
    return str(item)


def _dead_item_name(item: object) -> str:
    if isinstance(item, dict):
        return str(item.get("name") or item.get("binding") or "")
    return str(item)


def _is_bench_dead_item(item: object) -> bool:
    fpath = _dead_item_path(item).replace("\\", "/")
    if fpath.endswith("_bench.blood"):
        return True
    name = _dead_item_name(item)
    return name.startswith("bench_") or name.split(".")[-1].startswith("bench_")


_EXPORT_ATTR_RE = re.compile(r"(?<![A-Za-z0-9_])@export\b")
_ATTR_HEAD_RE = re.compile(r"@[A-Za-z_][A-Za-z0-9_]*")
_FN_DEF_RE = re.compile(
    r"(?:pub\s+)?(?:(?:async|inline|unsafe|pure)\s+)*fn\s+([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)"
)


def _strip_blood_comments_and_strings(text: str) -> str:
    """Replace Blood comments, strings, raw strings, and char literals with spaces, preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.append("  ")
            i += 2
            depth = 1
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    out.append("  ")
                    i += 2
                    depth += 1
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    depth -= 1
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue
        if ch == "'":
            j = i + 1
            if j < n and text[j] == "\\":
                j += 2
            elif j < n:
                j += 1
            if j < n and text[j] == "'":
                out.append(" " * (j + 1 - i))
                i = j + 1
                continue
        prev_is_b_prefix = (
            i >= 1
            and text[i - 1] == "b"
            and (i == 1 or not (text[i - 2].isalnum() or text[i - 2] == "_"))
        )
        if ch == "r" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_") or prev_is_b_prefix):
            j = i + 1
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                closing = '"' + ("#" * (j - (i + 1)))
                end = text.find(closing, j + 1)
                raw_end = n if end == -1 else end + len(closing)
                out.append("".join("\n" if c == "\n" else " " for c in text[i:raw_end]))
                i = raw_end
                continue
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j = min(j + 2, n)
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            out.append("".join("\n" if c == "\n" else " " for c in text[i:j]))
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _skip_balanced_parens(text: str, pos: int) -> int | None:
    """Given text[pos] == '(', return index immediately after the matching ')', or None."""
    n = len(text)
    if pos >= n or text[pos] != "(":
        return pos
    depth = 0
    i = pos
    while i < n:
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _file_exported_fn_names(cwd: Path, rel_file: str, cache: dict[str, set[str]]) -> set[str]:
    """Return function names (or Type.method names) annotated with `@export` inside a source file."""
    if not rel_file:
        return set()
    if rel_file in cache:
        return cache[rel_file]
    names: set[str] = set()
    p = Path(rel_file)
    target = p if p.is_absolute() else (cwd / p)
    if safe_is_file(target):
        try:
            raw = target.read_text(encoding="utf-8", errors="replace")
            masked = _strip_blood_comments_and_strings(raw)
            n = len(masked)
            for m in _EXPORT_ATTR_RE.finditer(masked):
                i = m.end()
                while i < n and masked[i].isspace():
                    i += 1
                if i < n and masked[i] == "(":
                    after = _skip_balanced_parens(masked, i)
                    if after is None:
                        continue
                    i = after
                ok_chain = True
                while True:
                    while i < n and masked[i].isspace():
                        i += 1
                    am = _ATTR_HEAD_RE.match(masked, i)
                    if not am:
                        break
                    i = am.end()
                    while i < n and masked[i].isspace():
                        i += 1
                    if i < n and masked[i] == "(":
                        after = _skip_balanced_parens(masked, i)
                        if after is None:
                            ok_chain = False
                            break
                        i = after
                if not ok_chain:
                    continue
                fm = _FN_DEF_RE.match(masked, i)
                if fm:
                    names.add(fm.group(1))
        except OSError:
            pass
    cache[rel_file] = names
    return names


def _is_exported_map_def(cwd: Path, def_item: dict, export_cache: dict[str, set[str]]) -> bool:
    if def_item.get("kind") != "fn":
        return False
    f_name = str(def_item.get("file") or "")
    exported = _file_exported_fn_names(cwd, f_name, export_cache)
    if not exported:
        return False
    full_name = str(def_item.get("name") or "")
    if not full_name:
        return False
    if full_name in exported:
        return True
    parts = [seg for seg in full_name.split(".") if seg]
    if len(parts) < 2:
        return False
    if f"{parts[-2]}.{parts[-1]}" in exported:
        return True
    short_name = parts[-1]
    if short_name not in exported:
        return False
    parent_seg = parts[-2]
    if parent_seg[:1].isupper():
        return False
    if len(parts) == 2:
        return True
    mod_raw = str(def_item.get("module") or "").replace("\\", "/")
    mod_segs = {s for s in re.split(r"[./]", mod_raw) if s and s != "."}
    norm_file = f_name.replace("\\", "/")
    file_parts = {s for s in Path(norm_file).parts[:-1] if s and s != "."}
    file_stem = Path(norm_file).stem
    return parent_seg in mod_segs or parent_seg in file_parts or (bool(file_stem) and parent_seg == file_stem)


def run_health(
    cwd: Path,
    limit: int = 10,
    *,
    timeout: float = 30.0,
    include_deps: bool = False,
    db: str | None = None,
    slot: str | None = None,
    store_branch: str | None = None,
    entries: list[str] | None = None,
) -> tuple[dict, int]:
    blood_bin = locate_blood()
    if blood_bin is None:
        return {"ok": False, "cwd": str(cwd), "error": "blood CLI not found"}, 1

    store_flags: list[str] = []
    if db:
        store_flags.extend(["--db", db])
    if slot:
        store_flags.extend(["--slot", slot])
    if store_branch:
        store_flags.extend(["--store-branch", store_branch])

    fetch_limit = limit if include_deps else min(200, max(limit * 5, 50))
    map_cmd = [str(blood_bin), "--json", *store_flags, "map", "--hotspots", "--smells", "--deps", "--limit", str(fetch_limit)]
    lint_cmd = [str(blood_bin), "--json", *store_flags, "lint", "--dead"]
    for ent in entries or []:
        lint_cmd.extend(["--entry", ent])
    daemon_parallel = os.environ.get("BLOOD_DAEMON") == "1"
    if daemon_parallel:
        vrc, vout = run_short([str(blood_bin), "--version"], cwd=cwd, timeout=3.0)
        vm = VER_RE.search(vout.splitlines()[0]) if vrc == 0 and vout else None
        if vm and _version_at_least(vm.group(1), (0, 0, 26)):
            daemon_parallel = False
    if daemon_parallel:
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_map = pool.submit(run_capture, map_cmd, cwd, timeout)
            fut_lint = pool.submit(run_capture, lint_cmd, cwd, timeout)
            map_rc, map_out, map_err = fut_map.result()
            lint_rc, lint_out, lint_err = fut_lint.result()
        # Safety net: if either parallel call still hit store lock contention, retry sequentially once.
        if map_rc == 2 and "query engine is unavailable" in f"{map_out}\n{map_err}".lower():
            map_rc, map_out, map_err = run_capture(map_cmd, cwd=cwd, timeout=timeout)
        if lint_rc == 2 and "query engine is unavailable" in f"{lint_out}\n{lint_err}".lower():
            lint_rc, lint_out, lint_err = run_capture(lint_cmd, cwd=cwd, timeout=timeout)
    else:
        # Without an active daemon (or on Blood >= 0.0.26 where blood daemon is removed),
        # Blood's query store holds an exclusive file lock per invocation; sequential execution
        # avoids guaranteed lock contention and is measurably faster.
        map_rc, map_out, map_err = run_capture(map_cmd, cwd=cwd, timeout=timeout)
        lint_rc, lint_out, lint_err = run_capture(lint_cmd, cwd=cwd, timeout=timeout)

    try:
        map_data = json.loads(map_out) if map_out.strip() else {}
    except json.JSONDecodeError:
        map_data = {}
    if not isinstance(map_data, dict):
        map_data = {}

    lint_info = parse_lint_diagnostics(lint_out, lint_err, ("findings", "diagnostics", "errors"), label="blood lint --dead")
    lint_parsed = lint_info["parsed"] if isinstance(lint_info["parsed"], dict) else {}
    dead_obj = lint_parsed.get("dead") if isinstance(lint_parsed.get("dead"), dict) else {}
    raw_dead_list = dead_obj.get("dead") if isinstance(dead_obj.get("dead"), list) else []
    dead_list = (
        list(raw_dead_list)
        if include_deps
        else [d for d in raw_dead_list if not _is_vendored_pkg_path(_dead_item_path(d))]
    )
    dead_non_bench = [d for d in dead_list if not _is_bench_dead_item(d)]
    dead_bench = [d for d in dead_list if _is_bench_dead_item(d)]
    dead_bench_count = len(dead_bench)
    dead_count = len(dead_list) if raw_dead_list else lint_info["dead_count"]
    dead_ordered = dead_non_bench + dead_bench
    test_only_list = dead_obj.get("test_only") if isinstance(dead_obj.get("test_only"), list) else []

    raw_cycles = map_data.get("cycles") if isinstance(map_data.get("cycles"), list) else []
    cycles = list(raw_cycles) if include_deps else [c for c in raw_cycles if not _cycle_is_vendored(c)]
    hotspots_raw = map_data.get("hotspots") if isinstance(map_data.get("hotspots"), list) else []
    smells_raw = map_data.get("smells") if isinstance(map_data.get("smells"), list) else []

    hotspots: dict[str, list[dict]] = {}
    for bucket in hotspots_raw:
        if not isinstance(bucket, dict):
            continue
        metric = str(bucket.get("metric") or "unknown")
        defs = bucket.get("defs") if isinstance(bucket.get("defs"), list) else []
        kept: list[dict] = []
        for d in defs:
            if not isinstance(d, dict):
                continue
            f_name = str(d.get("file") or "")
            if not include_deps and _is_vendored_pkg_path(f_name):
                continue
            kept.append(
                {
                    "name": d.get("name"),
                    "file": d.get("file"),
                    "kind": d.get("kind"),
                    "callers": d.get("callers"),
                    "callees": d.get("callees"),
                    "cc": d.get("cc"),
                    "exprs": d.get("exprs"),
                }
            )
            if len(kept) >= limit:
                break
        hotspots[metric] = kept

    export_cache: dict[str, set[str]] = {}
    smells: dict[str, list[dict]] = {}
    for bucket in smells_raw:
        if not isinstance(bucket, dict):
            continue
        metric = str(bucket.get("metric") or "unknown")
        mods = bucket.get("modules") if isinstance(bucket.get("modules"), list) else []
        defs = bucket.get("defs") if isinstance(bucket.get("defs"), list) else []
        entries = []
        for m_item in mods:
            if not isinstance(m_item, dict):
                continue
            mod_name = str(m_item.get("name") or "")
            if not include_deps and _is_vendored_pkg_path(mod_name):
                continue
            entries.append(
                {
                    "module": mod_name,
                    "defs": m_item.get("defs"),
                    "pub": m_item.get("pub"),
                    "depth": m_item.get("depth"),
                    "wrappers": m_item.get("wrappers"),
                    "max_cc": m_item.get("max_cc"),
                    "max_cc_name": m_item.get("max_cc_name"),
                    "test_only": m_item.get("test_only"),
                }
            )
            if len(entries) >= limit:
                break
        for d_item in defs:
            if not isinstance(d_item, dict):
                continue
            f_name = str(d_item.get("file") or "")
            if not include_deps and _is_vendored_pkg_path(f_name):
                continue
            if metric == "zero_prod_callers" and (
                _is_bench_dead_item(d_item) or _is_exported_map_def(cwd, d_item, export_cache)
            ):
                continue
            entries.append({"name": d_item.get("name"), "file": f_name, "cc": d_item.get("cc")})
            if len(entries) >= limit:
                break
        smells[metric] = entries

    map_ok = map_rc == 0 and bool(map_data) and map_data.get("ok") is not False
    lint_json_ok = bool(lint_info["json_ok"]) and lint_info["schema_error"] is None
    ok = map_ok and lint_json_ok and lint_rc in (0, 1)
    result = {
        "ok": ok,
        "cwd": str(cwd),
        "include_deps": include_deps,
        "map_rc": map_rc,
        "lint_rc": lint_rc,
        "cycles": cycles[:limit],
        "cycle_count": len(cycles),
        "hotspots": hotspots,
        "smells": smells,
        "lint": {
            "errors": lint_info["errors"],
            "warnings": lint_info["warnings"],
            "advice": lint_info["advice"],
            "dead_count": dead_count,
            "dead_bench_count": dead_bench_count,
            "bench_dead_count": dead_bench_count,
            "test_only_count": len(test_only_list),
            "dead_sample": dead_ordered[:limit],
        },
        "errors": [
            msg
            for msg in (
                (map_err.strip() or map_data.get("message") or f"blood map exited {map_rc}") if not map_ok else None,
                lint_info["schema_error"] if not lint_json_ok else None,
            )
            if msg
        ],
    }
    return result, (0 if ok else 1)


# --- One-shot Zero-Daemon Blood LSP Query (--lsp) ---

_LSP_SYMBOL_KINDS = {
    1: "file",
    2: "module",
    3: "namespace",
    4: "package",
    5: "class",
    6: "method",
    7: "property",
    8: "field",
    9: "constructor",
    10: "enum",
    11: "interface",
    12: "fn",
    13: "var",
    14: "const",
    22: "enum_member",
    23: "struct",
    25: "operator",
    26: "type_param",
}


_LSP_DIAG_SEVERITIES = {
    1: "error",
    2: "warning",
    3: "info",
    4: "hint",
}

_LSP_MAX_BODY_BYTES = 16 * 1024 * 1024
_LSP_MAX_STDERR_BYTES = 16 * 1024
_LSP_FATAL_STDERR_RE = re.compile(
    r"(?im)^\s*(?:(?:error|fatal):|panicked at |discover failed|thread\b.*\bpanicked\b|blood lsp:(?!\s*(?:info|warn(?:ing)?|note):).*(?:discover failed|error:|fatal:|panic))"
)


def _as_int(val: object, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    if isinstance(val, int):
        return val
    try:
        return int(str(val))
    except ValueError:
        return default


def _uri_to_path(uri: str) -> str:
    if not uri.startswith("file://"):
        return uri
    parsed = urllib.parse.urlparse(uri)
    local_path = url2pathname(parsed.path)
    if parsed.netloc and parsed.netloc.lower() != "localhost":
        if os.name == "nt":
            return f"\\\\{parsed.netloc}{local_path}"
        return f"//{parsed.netloc}{local_path}"
    return local_path


def _lsp_uri_matches_file(uri: str, target_uri: str, target_file: Path) -> bool:
    """Compare an LSP diagnostic URI against target_file using resolved paths cross-OS."""
    if uri == target_uri:
        return True
    if not uri.startswith("file://"):
        return False
    uri_path = _uri_to_path(uri)
    try:
        resolved_uri = str(Path(uri_path).resolve())
    except (OSError, ValueError):
        resolved_uri = uri_path
    try:
        resolved_target = str(target_file.resolve())
    except (OSError, ValueError):
        resolved_target = str(target_file)
    if os.name == "nt":
        return os.path.normcase(resolved_uri) == os.path.normcase(resolved_target)
    return resolved_uri == resolved_target


def _lsp_send(proc: subprocess.Popen, payload: dict) -> None:
    body = json.dumps(payload).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    assert proc.stdin is not None
    proc.stdin.write(header + body)
    proc.stdin.flush()


def _lsp_reader_loop(stream, out_q: queue.Queue) -> None:
    """Read framed LSP messages on a daemon thread so waits enforce strict deadlines cross-OS."""
    try:
        while True:
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = stream.read(1)
                if not chunk:
                    out_q.put(None)
                    return
                buf.extend(chunk)
                if len(buf) > 65536:
                    out_q.put(None)
                    return
            header_text = bytes(buf).decode("ascii", errors="replace")
            content_len = 0
            for line in header_text.splitlines():
                if line.lower().startswith("content-length:"):
                    try:
                        content_len = int(line.split(":", 1)[1].strip())
                    except ValueError:
                        content_len = 0
            if content_len <= 0 or content_len > _LSP_MAX_BODY_BYTES:
                out_q.put(None)
                return
            remaining = content_len
            chunks: list[bytes] = []
            while remaining > 0:
                part = stream.read(remaining)
                if not part:
                    out_q.put(None)
                    return
                chunks.append(part)
                remaining -= len(part)
            body = b"".join(chunks)
            try:
                obj = json.loads(body.decode("utf-8", errors="replace"))
                if isinstance(obj, dict):
                    out_q.put(obj)
            except json.JSONDecodeError:
                continue
    except Exception:
        out_q.put(None)


def _lsp_stderr_loop(stream, buf: bytearray, lock: threading.Lock) -> None:
    """Drain `blood lsp` stderr into a bounded 16 KiB ring buffer so the child never blocks."""
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                return
            with lock:
                buf.extend(chunk)
                if len(buf) > _LSP_MAX_STDERR_BYTES:
                    del buf[: len(buf) - _LSP_MAX_STDERR_BYTES]
    except Exception:
        return


def _lsp_wait_response(
    msg_q: queue.Queue,
    req_id: int,
    deadline: float,
    notifications: list[dict] | None = None,
) -> tuple[dict | None, bool]:
    """Wait for LSP response with id==req_id, ignoring server-initiated requests & recording notifications."""
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None, True
        try:
            msg = msg_q.get(timeout=rem)
        except queue.Empty:
            return None, True
        if msg is None:
            return None, False
        if "method" not in msg and msg.get("id") == req_id:
            return msg, False
        if notifications is not None and "method" in msg and "id" not in msg:
            notifications.append(msg)


def _utf16_col(line_text: str, col_1based: int) -> int:
    col0 = max(0, min(col_1based - 1, len(line_text)))
    return len(line_text[:col0].encode("utf-16-le")) // 2


def _utf16_to_codepoint_col(line_text: str, utf16_offset: int) -> int:
    """Convert 0-based LSP UTF-16 code-unit offset back to 1-based Unicode code-point column."""
    if utf16_offset <= 0:
        return 1
    units = 0
    for idx, ch in enumerate(line_text):
        if units >= utf16_offset:
            return idx + 1
        units += 2 if ord(ch) > 0xFFFF else 1
    return len(line_text) + 1


def _resolve_codepoint_col(
    file_path_str: str,
    line_1based: int,
    utf16_col_0based: int,
    line_cache: dict[str, list[str]],
) -> int:
    if utf16_col_0based <= 0:
        return 1
    lines = line_cache.get(file_path_str)
    if lines is None:
        p = Path(file_path_str)
        if safe_is_file(p):
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines = []
        else:
            lines = []
        line_cache[file_path_str] = lines
    if 1 <= line_1based <= len(lines):
        return _utf16_to_codepoint_col(lines[line_1based - 1], utf16_col_0based)
    return utf16_col_0based + 1


def _lsp_error_message(resp: dict | None, timed_out: bool, method: str) -> str | None:
    if timed_out:
        return f"blood lsp timed out waiting for {method}"
    if resp is None:
        return f"blood lsp closed before replying to {method}"
    if "error" in resp:
        err = resp.get("error")
        if isinstance(err, dict):
            return f"blood lsp {method} error ({err.get('code')}): {err.get('message') or err}"
        return f"blood lsp {method} error: {err}"
    return None


def _find_first_workspace_blood_file(scan_root: Path, *, skip_nested_manifests: bool) -> Path | None:
    """BFS for the shallowest `.blood` source file under `scan_root`, pruning nested packages when requested."""
    q: deque[Path] = deque([scan_root])
    while q:
        cur = q.popleft()
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        subdirs: list[Path] = []
        for entry in entries:
            name = entry.name
            if name.startswith(".") or name in SKIP_DIRS:
                continue
            try:
                is_dir = entry.is_dir()
            except OSError:
                continue
            if is_dir:
                if entry.is_symlink():
                    continue
                if skip_nested_manifests and (
                    safe_is_file(entry / "package.blood") or safe_is_file(entry / "workspace.blood")
                ):
                    continue
                subdirs.append(entry)
            elif name.endswith(".blood") and name not in ("package.blood", "workspace.blood") and safe_is_file(entry):
                return entry.resolve()
        q.extend(subdirs)
    return None


def run_lsp_query(
    action: str,
    cwd: Path,
    *,
    file_path: Path | None = None,
    overlay_path: Path | None = None,
    line: int | None = None,
    col: int | None = None,
    query: str = "",
    limit: int = 20,
    timeout: float = 10.0,
    no_cache: bool = False,
) -> tuple[dict, int]:
    blood_bin = locate_blood()
    if blood_bin is None:
        return {"ok": False, "action": action, "error": "blood CLI not found"}, 1

    target_file: Path | None = None
    file_text = ""
    overlay_text: str | None = None
    if action in ("hover", "def", "definition", "doc-symbols", "diagnostics", "folding") and file_path is None:
        return {"ok": False, "action": action, "error": f"--file is required for --lsp {action}"}, 2
    if overlay_path is not None:
        if file_path is None:
            return {"ok": False, "action": action, "error": "--overlay requires --file"}, 2
        resolved_overlay = (overlay_path if overlay_path.is_absolute() else (cwd / overlay_path)).resolve()
        if not safe_is_file(resolved_overlay):
            return {"ok": False, "action": action, "error": f"overlay file not found: {resolved_overlay}"}, 2
        try:
            overlay_text = resolved_overlay.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return {"ok": False, "action": action, "error": f"failed to read overlay file {resolved_overlay}: {exc}"}, 2
    if file_path is not None:
        target_file = (file_path if file_path.is_absolute() else (cwd / file_path)).resolve()
        if not safe_is_file(target_file):
            return {"ok": False, "action": action, "error": f"file not found: {target_file}"}, 2
        try:
            file_text = target_file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return {"ok": False, "action": action, "error": f"failed to read file {target_file}: {exc}"}, 2
    if action in ("hover", "def", "definition"):
        if line is None or col is None or line < 1 or col < 1:
            return {"ok": False, "action": action, "error": f"1-based --line and --col are required for --lsp {action}"}, 2

    manifest_root_tmp, manifest_file_tmp = find_nearest_manifest(cwd)
    if action == "ws-symbols" and target_file is None:
        # Opening one workspace .blood file ensures blood lsp hydrates its workspace index.
        scan_root = manifest_root_tmp or cwd
        skip_nested = manifest_file_tmp is not None and manifest_file_tmp.name == "package.blood"
        cand = _find_first_workspace_blood_file(scan_root, skip_nested_manifests=skip_nested)
        if cand is not None:
            target_file = cand
            try:
                file_text = target_file.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                return {"ok": False, "action": action, "error": f"failed to read file {target_file}: {exc}"}, 2

    if action in ("ws-symbols", "capabilities") and file_path is None and manifest_root_tmp is not None:
        lsp_root = manifest_root_tmp
    else:
        manifest_root, _ = find_nearest_manifest(target_file.parent if target_file else cwd)
        lsp_root = manifest_root or cwd
    deadline = time.monotonic() + timeout

    try:
        proc = subprocess.Popen(
            [str(blood_bin), "lsp"],
            cwd=str(lsp_root),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_group_kwargs(),
        )
    except OSError as exc:
        return {"ok": False, "action": action, "error": f"failed to launch blood lsp: {exc}"}, 1

    msg_q: queue.Queue = queue.Queue()
    stderr_buf = bytearray()
    stderr_lock = threading.Lock()
    reader = threading.Thread(target=_lsp_reader_loop, args=(proc.stdout, msg_q), daemon=True)
    stderr_reader = threading.Thread(
        target=_lsp_stderr_loop, args=(proc.stderr, stderr_buf, stderr_lock), daemon=True
    )
    reader.start()
    stderr_reader.start()
    timed_out_flag = False
    killed_by_us = False
    line_cache: dict[str, list[str]] = {}
    if target_file is not None:
        active_text = overlay_text if overlay_text is not None else file_text
        line_cache[str(target_file)] = active_text.splitlines()

    result: dict = {"ok": False, "action": action, "error": "lsp query did not complete"}
    exit_code = 1
    try:
        _lsp_send(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"processId": None, "rootUri": lsp_root.as_uri(), "capabilities": {}},
            },
        )
        init_resp, init_to = _lsp_wait_response(msg_q, 1, deadline)
        timed_out_flag = timed_out_flag or init_to
        init_err = _lsp_error_message(init_resp, init_to, "initialize")
        if init_err:
            result, exit_code = {"ok": False, "action": action, "error": init_err}, 1
        else:
            _lsp_send(proc, {"jsonrpc": "2.0", "method": "initialized", "params": {}})
            init_res = init_resp.get("result") if isinstance(init_resp, dict) else {}
            if not isinstance(init_res, dict):
                init_res = {}

            if action == "capabilities":
                result, exit_code = {
                    "ok": True,
                    "action": "capabilities",
                    "server_info": init_res.get("serverInfo"),
                    "capabilities": init_res.get("capabilities") or {},
                }, 0
            else:
                if target_file is not None:
                    open_text = overlay_text if overlay_text is not None else file_text
                    _lsp_send(
                        proc,
                        {
                            "jsonrpc": "2.0",
                            "method": "textDocument/didOpen",
                            "params": {
                                "textDocument": {
                                    "uri": target_file.as_uri(),
                                    "languageId": "blood",
                                    "version": 1,
                                    "text": open_text,
                                }
                            },
                        },
                    )

                if action == "hover":
                    assert target_file is not None and line is not None and col is not None
                    lines = line_cache[str(target_file)]
                    line_text = lines[line - 1] if 0 <= line - 1 < len(lines) else ""
                    pos = {"line": line - 1, "character": _utf16_col(line_text, col)}
                    _lsp_send(
                        proc,
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "textDocument/hover",
                            "params": {"textDocument": {"uri": target_file.as_uri()}, "position": pos},
                        },
                    )
                    resp, to = _lsp_wait_response(msg_q, 2, deadline)
                    timed_out_flag = timed_out_flag or to
                    err_msg = _lsp_error_message(resp, to, "textDocument/hover")
                    if err_msg:
                        result, exit_code = {"ok": False, "action": "hover", "file": str(target_file), "line": line, "col": col, "error": err_msg}, 1
                    else:
                        res = resp.get("result") if isinstance(resp, dict) else None
                        if not isinstance(res, dict):
                            result, exit_code = {"ok": False, "action": "hover", "file": str(target_file), "line": line, "col": col, "hover": None}, 1
                        else:
                            contents = res.get("contents")
                            if isinstance(contents, dict):
                                hover_text = str(contents.get("value") or "")
                            elif isinstance(contents, list):
                                hover_text = "\n".join(str(c.get("value", c) if isinstance(c, dict) else c) for c in contents)
                            else:
                                hover_text = str(contents or "")
                            result, exit_code = {
                                "ok": bool(hover_text),
                                "action": "hover",
                                "file": str(target_file),
                                "line": line,
                                "col": col,
                                "hover": hover_text,
                                "range": res.get("range"),
                            }, (0 if hover_text else 1)

                elif action in ("def", "definition"):
                    assert target_file is not None and line is not None and col is not None
                    lines = line_cache[str(target_file)]
                    line_text = lines[line - 1] if 0 <= line - 1 < len(lines) else ""
                    pos = {"line": line - 1, "character": _utf16_col(line_text, col)}
                    _lsp_send(
                        proc,
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "textDocument/definition",
                            "params": {"textDocument": {"uri": target_file.as_uri()}, "position": pos},
                        },
                    )
                    resp, to = _lsp_wait_response(msg_q, 2, deadline)
                    timed_out_flag = timed_out_flag or to
                    err_msg = _lsp_error_message(resp, to, "textDocument/definition")
                    if err_msg:
                        result, exit_code = {"ok": False, "action": "def", "file": str(target_file), "line": line, "col": col, "error": err_msg}, 1
                    else:
                        res = resp.get("result") if isinstance(resp, dict) else None
                        raw_locs = res if isinstance(res, list) else ([res] if isinstance(res, dict) else [])
                        locs: list[dict] = []
                        for loc in raw_locs:
                            if not isinstance(loc, dict):
                                continue
                            uri = loc.get("uri") or loc.get("targetUri") or ""
                            rng = loc.get("range") or loc.get("targetSelectionRange") or {}
                            st = rng.get("start") if isinstance(rng.get("start"), dict) else {}
                            en = rng.get("end") if isinstance(rng.get("end"), dict) else {}
                            fpath = _uri_to_path(str(uri))
                            st_line = _as_int(st.get("line"), 0) + 1
                            en_line = _as_int(en.get("line"), 0) + 1
                            locs.append(
                                {
                                    "file": fpath,
                                    "line": st_line,
                                    "col": _resolve_codepoint_col(fpath, st_line, _as_int(st.get("character"), 0), line_cache),
                                    "end_line": en_line,
                                    "end_col": _resolve_codepoint_col(fpath, en_line, _as_int(en.get("character"), 0), line_cache),
                                }
                            )
                        result, exit_code = {
                            "ok": bool(locs),
                            "action": "def",
                            "file": str(target_file),
                            "line": line,
                            "col": col,
                            "locations": locs,
                        }, (0 if locs else 1)

                elif action == "doc-symbols":
                    assert target_file is not None
                    _lsp_send(
                        proc,
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "textDocument/documentSymbol",
                            "params": {"textDocument": {"uri": target_file.as_uri()}},
                        },
                    )
                    resp, to = _lsp_wait_response(msg_q, 2, deadline)
                    timed_out_flag = timed_out_flag or to
                    err_msg = _lsp_error_message(resp, to, "textDocument/documentSymbol")
                    if err_msg:
                        result, exit_code = {"ok": False, "action": "doc-symbols", "file": str(target_file), "error": err_msg}, 1
                    else:
                        raw_res = resp.get("result") if isinstance(resp, dict) else None
                        if raw_res is not None and not isinstance(raw_res, list):
                            result, exit_code = {"ok": False, "action": "doc-symbols", "file": str(target_file), "error": "unexpected non-list result"}, 1
                        else:
                            raw_syms = raw_res or []
                            syms: list[dict] = []
                            for s in raw_syms[:limit]:
                                if not isinstance(s, dict):
                                    continue
                                rng = s.get("range") or (s.get("location") or {}).get("range") or {}
                                st = rng.get("start") if isinstance(rng.get("start"), dict) else {}
                                en = rng.get("end") if isinstance(rng.get("end"), dict) else {}
                                kind_num = _as_int(s.get("kind"), 0)
                                syms.append(
                                    {
                                        "name": s.get("name"),
                                        "detail": s.get("detail") or "",
                                        "kind": _LSP_SYMBOL_KINDS.get(kind_num, str(s.get("kind", ""))),
                                        "line": _as_int(st.get("line"), 0) + 1,
                                        "end_line": _as_int(en.get("line"), 0) + 1,
                                    }
                                )
                            result, exit_code = {
                                "ok": True,
                                "action": "doc-symbols",
                                "file": str(target_file),
                                "total": len(raw_syms),
                                "symbols": syms,
                            }, 0

                elif action == "diagnostics":
                    assert target_file is not None
                    notifications: list[dict] = []
                    _lsp_send(
                        proc,
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "textDocument/documentSymbol",
                            "params": {"textDocument": {"uri": target_file.as_uri()}},
                        },
                    )
                    resp, to = _lsp_wait_response(msg_q, 2, deadline, notifications=notifications)
                    timed_out_flag = timed_out_flag or to
                    err_msg = _lsp_error_message(resp, to, "textDocument/documentSymbol")
                    if err_msg:
                        result, exit_code = {"ok": False, "action": "diagnostics", "file": str(target_file), "error": err_msg}, 1
                    else:
                        target_uri = target_file.as_uri()
                        latest_by_uri: dict[str, list[dict]] = {}
                        for notif in notifications:
                            if notif.get("method") != "textDocument/publishDiagnostics":
                                continue
                            params = notif.get("params")
                            if not isinstance(params, dict):
                                continue
                            uri = str(params.get("uri") or "")
                            raw_list = params.get("diagnostics")
                            if isinstance(raw_list, list):
                                latest_by_uri[uri] = [d for d in raw_list if isinstance(d, dict)]

                        def _convert_diag_entries(uris: list[str]) -> list[dict]:
                            items: list[dict] = []
                            for uri in uris:
                                fpath = _uri_to_path(uri)
                                for d in latest_by_uri.get(uri) or []:
                                    rng = d.get("range") if isinstance(d.get("range"), dict) else {}
                                    st = rng.get("start") if isinstance(rng.get("start"), dict) else {}
                                    en = rng.get("end") if isinstance(rng.get("end"), dict) else {}
                                    st_line = _as_int(st.get("line"), 0) + 1
                                    en_line = _as_int(en.get("line"), 0) + 1
                                    sev_num = _as_int(d.get("severity"), 0)
                                    raw_code = d.get("code")
                                    items.append(
                                        {
                                            "file": fpath,
                                            "line": st_line,
                                            "col": _resolve_codepoint_col(fpath, st_line, _as_int(st.get("character"), 0), line_cache),
                                            "end_line": en_line,
                                            "end_col": _resolve_codepoint_col(fpath, en_line, _as_int(en.get("character"), 0), line_cache),
                                            "severity": _LSP_DIAG_SEVERITIES.get(sev_num, "unknown"),
                                            "code": "" if raw_code is None else str(raw_code),
                                            "source": str(d.get("source") or ""),
                                            "message": str(d.get("message") or ""),
                                        }
                                    )
                            return items

                        matched_uris = [u for u in latest_by_uri if _lsp_uri_matches_file(u, target_uri, target_file)]
                        matched_set = set(matched_uris)
                        unmatched_uris = [u for u in latest_by_uri if u not in matched_set]
                        diags = _convert_diag_entries(matched_uris)
                        other_diags = _convert_diag_entries(unmatched_uris)
                        error_count = sum(1 for d in diags if d["severity"] == "error")
                        warning_count = sum(1 for d in diags if d["severity"] == "warning")
                        hint_lines = [f"{d['code']} {d['message']}".strip() for d in diags]
                        hints = _gate_hints(blood_bin, lsp_root, hint_lines, no_cache=no_cache) if hint_lines else []
                        payload: dict = {
                            "ok": True,
                            "action": "diagnostics",
                            "file": str(target_file),
                            "count": len(diags),
                            "error_count": error_count,
                            "warning_count": warning_count,
                            "diagnostics": diags,
                            "hints": hints,
                        }
                        if overlay_path is not None:
                            payload["overlay"] = str(overlay_path)
                        if other_diags:
                            payload["other_diagnostics"] = other_diags
                        result, exit_code = payload, 0

                elif action == "folding":
                    assert target_file is not None
                    _lsp_send(
                        proc,
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "textDocument/foldingRange",
                            "params": {"textDocument": {"uri": target_file.as_uri()}},
                        },
                    )
                    resp, to = _lsp_wait_response(msg_q, 2, deadline)
                    timed_out_flag = timed_out_flag or to
                    err_msg = _lsp_error_message(resp, to, "textDocument/foldingRange")
                    if err_msg:
                        result, exit_code = {"ok": False, "action": "folding", "file": str(target_file), "error": err_msg}, 1
                    else:
                        raw_res = resp.get("result") if isinstance(resp, dict) else None
                        if raw_res is not None and not isinstance(raw_res, list):
                            result, exit_code = {"ok": False, "action": "folding", "file": str(target_file), "error": "unexpected non-list result"}, 1
                        else:
                            raw_ranges = raw_res or []
                            ranges: list[dict] = []
                            for r in raw_ranges[:limit]:
                                if not isinstance(r, dict):
                                    continue
                                ranges.append(
                                    {
                                        "start_line": _as_int(r.get("startLine"), 0) + 1,
                                        "end_line": _as_int(r.get("endLine"), 0) + 1,
                                        "kind": str(r.get("kind") or ""),
                                    }
                                )
                            result, exit_code = {
                                "ok": True,
                                "action": "folding",
                                "file": str(target_file),
                                "total": len(raw_ranges),
                                "ranges": ranges,
                            }, 0

                elif action == "ws-symbols":
                    _lsp_send(
                        proc,
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "workspace/symbol",
                            "params": {"query": query},
                        },
                    )
                    resp, to = _lsp_wait_response(msg_q, 2, deadline)
                    timed_out_flag = timed_out_flag or to
                    err_msg = _lsp_error_message(resp, to, "workspace/symbol")
                    if err_msg:
                        result, exit_code = {"ok": False, "action": "ws-symbols", "query": query, "error": err_msg}, 1
                    else:
                        raw_res = resp.get("result") if isinstance(resp, dict) else None
                        if raw_res is not None and not isinstance(raw_res, list):
                            result, exit_code = {"ok": False, "action": "ws-symbols", "query": query, "error": "unexpected non-list result"}, 1
                        else:
                            raw_syms = raw_res or []
                            syms = []
                            for s in raw_syms[:limit]:
                                if not isinstance(s, dict):
                                    continue
                                loc = s.get("location") if isinstance(s.get("location"), dict) else {}
                                rng = loc.get("range") if isinstance(loc.get("range"), dict) else {}
                                st = rng.get("start") if isinstance(rng.get("start"), dict) else {}
                                fpath = _uri_to_path(str(loc.get("uri") or ""))
                                st_line = _as_int(st.get("line"), 0) + 1
                                kind_num = _as_int(s.get("kind"), 0)
                                syms.append(
                                    {
                                        "name": s.get("name"),
                                        "container": s.get("containerName") or "",
                                        "kind": _LSP_SYMBOL_KINDS.get(kind_num, str(s.get("kind", ""))),
                                        "file": fpath,
                                        "line": st_line,
                                        "col": _resolve_codepoint_col(fpath, st_line, _as_int(st.get("character"), 0), line_cache),
                                    }
                                )
                            result, exit_code = {
                                "ok": True,
                                "action": "ws-symbols",
                                "query": query,
                                "total": len(raw_syms),
                                "symbols": syms,
                            }, 0
                else:
                    result, exit_code = {"ok": False, "action": action, "error": f"unsupported --lsp action: {action}"}, 2
    finally:
        if not timed_out_flag and proc.poll() is None:
            try:
                _lsp_send(proc, {"jsonrpc": "2.0", "id": 99, "method": "shutdown", "params": None})
                _lsp_send(proc, {"jsonrpc": "2.0", "method": "exit", "params": None})
            except Exception:
                pass
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except Exception:
                pass
        # Terminate/kill the child tree BEFORE closing stdout/stderr so daemon reader
        # threads hit EOF and release BufferedReader's internal locks immediately.
        if timed_out_flag:
            killed_by_us = True
            _kill_process_tree(proc)
        else:
            if proc.returncode is None:
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    pass
            if proc.returncode is None:
                killed_by_us = True
                _kill_process_tree(proc)
            else:
                try:
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        reader.join(timeout=1.0)
        stderr_reader.join(timeout=1.0)
        if proc.stdout is not None and not reader.is_alive():
            try:
                proc.stdout.close()
            except Exception:
                pass
        if proc.stderr is not None and not stderr_reader.is_alive():
            try:
                proc.stderr.close()
            except Exception:
                pass

    with stderr_lock:
        stderr_text = bytes(stderr_buf).decode("utf-8", errors="replace").strip()
    stderr_snippet = _trim_word_boundary(stderr_text, 400) if stderr_text else ""
    fatal_stderr = bool(stderr_text and _LSP_FATAL_STDERR_RE.search(stderr_text))
    bad_exit = (not timed_out_flag) and (not killed_by_us) and proc.returncode not in (None, 0)

    if exit_code != 0 and stderr_snippet and isinstance(result.get("error"), str):
        if stderr_snippet not in result["error"]:
            result["error"] = f"{result['error']} | stderr: {stderr_snippet}"
    elif (fatal_stderr or bad_exit) and exit_code == 0:
        detail = stderr_snippet or f"blood lsp exited {proc.returncode}"
        err_payload: dict = {
            "ok": False,
            "action": action,
            "error": f"blood lsp reported error (rc={proc.returncode}): {detail}",
        }
        if target_file is not None:
            err_payload["file"] = str(target_file)
        return err_payload, 1

    return result, exit_code


def _locate_git() -> str:
    return shutil.which("git") or "git"


def git_status_porcelain_z(
    repo_root: Path,
    timeout: float | None = 5.0,
    pathspecs: tuple[str, ...] = (),
) -> tuple[int, list[tuple[str, str, str | None]], str]:
    """Run `git status --porcelain=v1 -z -uall` with bytes-safe decoding."""
    cmd = [_locate_git(), "status", "--porcelain=v1", "-z", "-uall"]
    if pathspecs:
        cmd.extend(["--", *pathspecs])
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            env=_git_env(),
            capture_output=True,
            text=False,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, [], str(exc)
    stderr_s = (proc.stderr or b"").decode("utf-8", errors="replace")
    if proc.returncode != 0:
        return proc.returncode, [], stderr_s
    entries_raw = (proc.stdout or b"").split(b"\0")
    parsed: list[tuple[str, str, str | None]] = []
    i = 0
    while i < len(entries_raw):
        entry = entries_raw[i]
        i += 1
        if len(entry) < 4:
            continue
        xy = entry[:2].decode("ascii", errors="replace")
        path1 = entry[3:].decode("utf-8", errors="replace")
        path2: str | None = None
        if "R" in xy or "C" in xy:
            if i < len(entries_raw):
                path2 = entries_raw[i].decode("utf-8", errors="replace")
                i += 1
        parsed.append((xy, path1, path2))
    return 0, parsed, stderr_s


def inspect_git_status(target_dir: Path, timeout: float = 5.0) -> dict:
    rc, entries, stderr = git_status_porcelain_z(target_dir, timeout=timeout)
    if rc != 0:
        return {
            "in_repo": False,
            "dirty_count": 0,
            "untracked_count": 0,
            "total_changed": 0,
            "rewrite_apply_blocked": False,
            "git_error": stderr.strip() or f"git status failed (rc={rc})",
        }
    dirty_count = 0
    untracked_count = 0
    for xy, _p1, _p2 in entries:
        if xy == "??":
            untracked_count += 1
        else:
            dirty_count += 1
    total = dirty_count + untracked_count
    return {
        "in_repo": True,
        "dirty_count": dirty_count,
        "untracked_count": untracked_count,
        "total_changed": total,
        "rewrite_apply_blocked": total > 0,
        "git_error": None,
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

    share_files = {
        "share_dir": b["share_dir"],
        "std_sig": b["std_sig"],
        "pkg_sig": b["pkg_sig"],
        "skill_md": b["skill_md"],
        "upgrade_md": b["upgrade_md"],
        "api_diff_txt": b["api_diff_txt"],
        "guide_dir": b.get("guide_dir"),
        "examples_dir": b["examples_dir"],
    }

    rewrite_passes: list[str] = []
    rewrite_passes_error: str | None = None
    if blood_ok and blood_bin is not None:
        rewrite_passes, rewrite_passes_error = fetch_rewrite_passes(blood_bin, cwd=cwd)

    manifest_root = Path(m["root"]) if m["root"] else None
    git_dir = manifest_root or cwd
    git_info = inspect_git_status(git_dir)

    daemon_removed = _version_at_least(active_ver, (0, 0, 26))
    daemon_val = os.environ.get("BLOOD_DAEMON")
    daemon_enabled = (not daemon_removed) and daemon_val == "1"
    extra_daemon_vars = sorted(
        k for k in os.environ if k.startswith("BLOOD_DAEMON") and k != "BLOOD_DAEMON" and os.environ[k] != ""
    )

    clang_path = tools.get("clang")
    clang_ok = bool(c["ok"])
    lld_path = tools.get("ld.lld")
    profdata_path = tools.get("llvm-profdata")

    env_wasm_ld = os.environ.get("BLOOD_WASM_LD")
    wasm_ld_warning: str | None = None
    if env_wasm_ld:
        resolved_wld = shutil.which(env_wasm_ld)
        if resolved_wld:
            wasm_ld_path: str | None = resolved_wld
            wasm_ld_ok = True
        elif safe_is_file(Path(env_wasm_ld)) and (os.name == "nt" or os.access(env_wasm_ld, os.X_OK)):
            wasm_ld_path = env_wasm_ld
            wasm_ld_ok = True
        else:
            wasm_ld_path = None
            wasm_ld_ok = False
            wasm_ld_warning = f"BLOOD_WASM_LD not executable or not found: {env_wasm_ld}"
    else:
        wasm_ld_path = tools.get("wasm-ld")
        wasm_ld_ok = bool(wasm_ld_path)

    lint_root = manifest_root or cwd
    lint_cfg_path = lint_root / "blood-lint.json"
    has_lint_cfg = bool(m["has_blood_lint"])

    paranoid_val = _parse_int(lp["perf_event_paranoid"])
    governor = lp["scaling_governor"]

    warnings: list[str] = []
    tips: list[str] = []
    if blood_bin is None:
        warnings.append("blood CLI not found on PATH or standard install locations")
    elif b["version_rc"] != 0:
        warnings.append(f"blood --version failed (rc={b['version_rc']})")
    if pin_status == "mismatch":
        warnings.append(f"toolchain pin mismatch: manifest pins {pin}, active CLI is {active_ver}")
    elif pin_status == "unknown":
        warnings.append(f"toolchain pin {pin} could not be verified (active version unknown)")
    if git_info.get("git_error") and "not a git repository" not in git_info["git_error"].lower():
        warnings.append(f"git status error: {git_info['git_error']}")
    if git_info["rewrite_apply_blocked"]:
        warnings.append(
            f"git tree has {git_info['dirty_count']} modified and {git_info['untracked_count']} untracked "
            "file(s); `blood rewrite --apply` will refuse without --allow-dirty"
        )
    if daemon_removed:
        if daemon_val is not None and daemon_val != "":
            warnings.append(
                f"BLOOD_DAEMON is removed in Blood 0.0.26 (#9314) and ignored (got {daemon_val!r}); unset it"
            )
        for dk in extra_daemon_vars:
            warnings.append(f"{dk} is removed in Blood 0.0.26 (#9314) and ignored; unset it")
    elif daemon_val is not None and daemon_val != "" and daemon_val not in ("0", "1"):
        warnings.append(
            f"BLOOD_DAEMON={daemon_val!r} is unrecognized (use '1' to enable or '0'/unset to disable)"
        )
    elif manifest_root is not None and not daemon_val:
        tips.append("BLOOD_DAEMON unset (set BLOOD_DAEMON=1 to speed up repeated check/build)")
    if c.get("warning"):
        warnings.append(c["warning"])
    if wasm_ld_warning:
        warnings.append(wasm_ld_warning)
    if not lld_path and sys.platform.startswith("linux"):
        warnings.append("ld.lld not found (Linux-only; required for --lto thin)")
    if not profdata_path:
        warnings.append("llvm-profdata not found (required for --pgo)")
    if blood_ok:
        share_checks = [
            ("std.sig", share_files["std_sig"]),
            ("pkg.sig", share_files["pkg_sig"]),
            ("SKILL.md", share_files["skill_md"]),
            ("UPGRADE.md", share_files["upgrade_md"]),
            ("api-diff.txt", share_files["api_diff_txt"]),
            ("examples", share_files["examples_dir"]),
        ]
        if _version_at_least(active_ver, (0, 0, 26)):
            share_checks.append(("guide", share_files["guide_dir"]))
        for label, val in share_checks:
            if not val:
                warnings.append(f"toolchain share file missing: {label}")
        if b["share_version_skew"]:
            warnings.append(
                f"share/skill/.version ({b['share_skill_version']}) differs from active blood CLI ({active_ver})"
            )
        if rewrite_passes_error:
            warnings.append(rewrite_passes_error)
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
        "blood_dev": env_data["blood_dev"],
        "share_skill_version": b["share_skill_version"],
        "share_version_skew": b["share_version_skew"],
        "rewrite_passes": rewrite_passes,
        "rewrite_passes_error": rewrite_passes_error,
        "manifest": {
            "path": m["path"],
            "root": m["root"],
            "toolchain_pin": pin,
            "pin_status": pin_status,
            "is_compiler_repo": m["is_compiler_repo"],
        },
        "git": git_info,
        "blood_daemon": {"value": daemon_val, "enabled": daemon_enabled, "removed": daemon_removed},
        "toolchain_deps": {
            "clang": {
                "path": clang_path,
                "major": c["major"],
                "apple_clang": c["apple_clang"],
                "rc": c["rc"],
                "ok": clang_ok,
                "error": c.get("error"),
            },
            "ld_lld": {"path": lld_path, "ok": bool(lld_path), "note": "Linux-only; required for --lto thin"},
            "wasm_ld": {"path": wasm_ld_path, "ok": wasm_ld_ok, "note": "required for --target wasm32-*"},
            "llvm_profdata": {"path": profdata_path, "ok": bool(profdata_path), "note": "required for --pgo"},
        },
        "share_files": share_files,
        "blood_lint_json": {"present": has_lint_cfg, "path": str(lint_cfg_path) if has_lint_cfg else None},
        "linux_perf": {"perf_event_paranoid": paranoid_val, "scaling_governor": governor},
        "warnings": warnings,
        "tips": tips,
    }


def format_span(item: dict) -> str:
    """Extract nested span.{file,line} or top-level file/path/line as a prefix."""
    span = item.get("span") if isinstance(item.get("span"), dict) else {}
    loc = item.get("file") or item.get("path") or span.get("file") or ""
    line_no = item.get("line") if item.get("line") is not None else span.get("line")
    if loc and line_no is not None:
        return f"{loc}:{line_no}: "
    if loc:
        return f"{loc}: "
    return ""


def _safe_count(val: object, field: str, schema_errors: list[str]) -> int:
    if val is None:
        return 0
    if isinstance(val, bool):
        schema_errors.append(f"field `{field}` expected int or list, got bool")
        return 0
    if isinstance(val, int):
        return val
    if isinstance(val, list):
        return len(val)
    schema_errors.append(f"field `{field}` expected int or list, got {type(val).__name__}")
    return 0


def parse_lint_diagnostics(
    raw_stdout: str,
    raw_stderr: str,
    key_candidates: tuple[str, ...] = ("diagnostics", "errors"),
    label: str = "blood",
    *,
    require_dead_dict: bool = False,
) -> dict:
    """Safely parse `blood --json check|lint` payloads without TypeError on unexpected shapes."""
    schema_errors: list[str] = []
    try:
        parsed = json.loads(raw_stdout)
    except json.JSONDecodeError:
        snippet = [line.strip() for line in (raw_stderr or raw_stdout).splitlines() if line.strip()]
        return {
            "parsed": None,
            "json_ok": False,
            "ok_field": None,
            "errors": 0,
            "warnings": 0,
            "advice": 0,
            "count": 0,
            "dead_count": 0,
            "diags": snippet[:20],
            "schema_error": f"{label} returned unparseable JSON",
        }

    if not isinstance(parsed, dict):
        snippet = (raw_stderr or raw_stdout).strip()[:600]
        return {
            "parsed": parsed,
            "json_ok": False,
            "ok_field": None,
            "errors": 0,
            "warnings": 0,
            "advice": 0,
            "count": 0,
            "dead_count": 0,
            "diags": [snippet] if snippet else [],
            "schema_error": f"{label} returned JSON {type(parsed).__name__}, expected object",
        }

    ok_raw = parsed.get("ok")
    ok_field: bool | None = ok_raw if isinstance(ok_raw, bool) else None
    errors = _safe_count(parsed.get("errors"), "errors", schema_errors)
    warnings = _safe_count(parsed.get("warnings"), "warnings", schema_errors)
    advice = _safe_count(parsed.get("advice"), "advice", schema_errors)
    count = _safe_count(parsed.get("count"), "count", schema_errors)
    dead_count = 0

    diags: list[str] = []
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
            diags.append(f"{format_span(item)}[{code}] {msg}")
        else:
            diags.append(str(item))

    dead_obj = parsed.get("dead")
    if isinstance(dead_obj, dict):
        dead_items_raw = dead_obj.get("dead")
        if dead_obj.get("dead_count") is not None:
            dead_count = _safe_count(dead_obj.get("dead_count"), "dead.dead_count", schema_errors)
        elif isinstance(dead_items_raw, list):
            dead_count = len(dead_items_raw)
        if dead_items_raw is not None:
            if isinstance(dead_items_raw, list):
                for item in dead_items_raw:
                    if isinstance(item, dict):
                        name = item.get("name") or item.get("binding") or json.dumps(item)
                        kind = item.get("kind") or "def"
                        diags.append(f"{format_span(item)}[dead:{kind}] {name}")
                    else:
                        diags.append(f"[dead] {item}")
            else:
                schema_errors.append(f"field `dead.dead` expected list, got {type(dead_items_raw).__name__}")
    elif dead_obj is not None:
        if require_dead_dict:
            schema_errors.append(f"field `dead` expected object, got {type(dead_obj).__name__}")
        else:
            dead_count = _safe_count(dead_obj, "dead", schema_errors)
    elif require_dead_dict:
        schema_errors.append(f"missing required `dead` object in {label} --dead JSON output")

    if not diags and (isinstance(parsed.get("error"), str) or isinstance(parsed.get("message"), str)):
        err = parsed.get("error") or "error"
        msg = parsed.get("message") or "failed"
        diags.append(f"[{err}] {msg}")

    return {
        "parsed": parsed,
        "json_ok": True,
        "ok_field": ok_field,
        "errors": errors,
        "warnings": warnings,
        "advice": advice,
        "count": count,
        "dead_count": dead_count,
        "diags": diags,
        "schema_error": "; ".join(schema_errors) if schema_errors else None,
    }


_WASM_KIND_NAMES = {
    0: "func",
    1: "table",
    2: "memory",
    3: "global",
    4: "tag",
}
_WASM_SECTION_ORDER = {
    1: 0,   # type
    2: 1,   # import
    3: 2,   # function
    4: 3,   # table
    5: 4,   # memory
    13: 5,  # tag (exception handling)
    6: 6,   # global
    7: 7,   # export
    8: 8,   # start
    9: 9,   # element
    12: 10, # data_count
    10: 11, # code
    11: 12, # data
}


def _read_uleb128(data: bytes, pos: int, end: int, *, bits: int = 32) -> tuple[int, int]:
    """Decode an unsigned LEB128 integer from data[pos:end]."""
    result = 0
    shift = 0
    max_bytes = (bits + 6) // 7
    for idx in range(max_bytes):
        if pos >= end:
            raise ValueError("truncated LEB128 integer")
        byte = data[pos]
        pos += 1
        rem_bits = bits - shift
        if idx == max_bytes - 1 and rem_bits < 7 and (byte >> rem_bits) != 0:
            raise ValueError(f"LEB128 u{bits} overflow")
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError(f"LEB128 u{bits} exceeds {max_bytes} bytes")


def _skip_sleb128(data: bytes, pos: int, end: int, *, bits: int = 33) -> int:
    max_bytes = (bits + 6) // 7
    for _ in range(max_bytes):
        if pos >= end:
            raise ValueError("truncated signed LEB128 integer")
        byte = data[pos]
        pos += 1
        if (byte & 0x80) == 0:
            return pos
    raise ValueError(f"signed LEB128 s{bits} exceeds {max_bytes} bytes")


def _read_wasm_name_strict(data: bytes, pos: int, end: int) -> tuple[str, int]:
    length, pos = _read_uleb128(data, pos, end)
    if pos + length > end:
        raise ValueError("truncated wasm name")
    raw_name = data[pos : pos + length]
    try:
        decoded = raw_name.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8 in wasm name: {exc}") from exc
    return decoded, pos + length


def _parse_wasm_limits(data: bytes, pos: int, end: int, *, is_memory: bool = False) -> tuple[int, int, int | None, int]:
    if pos >= end:
        raise ValueError("truncated wasm limits flags")
    flags = data[pos]
    pos += 1
    if (flags & ~0x07) != 0 or ((flags & 0x02) and not (flags & 0x01)):
        raise ValueError(f"invalid Wasm limits flags: 0x{flags:02x}")
    if is_memory and flags not in (0x00, 0x01, 0x03, 0x04, 0x05, 0x07):
        raise ValueError(f"invalid Wasm memory limits flags: 0x{flags:02x}")
    bits = 64 if (flags & 0x04) else 32
    min_val, pos = _read_uleb128(data, pos, end, bits=bits)
    max_val: int | None = None
    if flags & 0x01:
        max_val, pos = _read_uleb128(data, pos, end, bits=bits)
        if max_val < min_val:
            raise ValueError(f"invalid Wasm limits: max ({max_val}) < min ({min_val})")
    if is_memory and not (flags & 0x04):
        if min_val > 65536 or (max_val is not None and max_val > 65536):
            raise ValueError(f"Wasm 32-bit memory pages exceed 65536 (min={min_val}, max={max_val})")
    return flags, min_val, max_val, pos


def _skip_wasm_valtype(data: bytes, pos: int, end: int) -> int:
    if pos >= end:
        raise ValueError("truncated wasm value/ref type")
    tag = data[pos]
    pos += 1
    if tag in (0x63, 0x64):
        pos = _skip_sleb128(data, pos, end, bits=33)
    return pos


def _skip_wasm_init_expr(data: bytes, pos: int, end: int) -> int:
    """Validate and skip a WebAssembly constant initializer expression ending with 0x0b."""
    while pos < end:
        op = data[pos]
        pos += 1
        if op == 0x0B:
            return pos
        if op == 0x41:  # i32.const
            pos = _skip_sleb128(data, pos, end, bits=32)
        elif op == 0x42:  # i64.const
            pos = _skip_sleb128(data, pos, end, bits=64)
        elif op == 0x43:  # f32.const
            if pos + 4 > end:
                raise ValueError("truncated f32.const in wasm init expr")
            pos += 4
        elif op == 0x44:  # f64.const
            if pos + 8 > end:
                raise ValueError("truncated f64.const in wasm init expr")
            pos += 8
        elif op == 0xD0:  # ref.null
            pos = _skip_sleb128(data, pos, end, bits=33)
        elif op in (0xD2, 0x23):  # ref.func / global.get
            _idx, pos = _read_uleb128(data, pos, end)
        elif op in (0x6A, 0x6B, 0x6C, 0x7C, 0x7D, 0x7E):  # extended-const add/sub/mul
            continue
        elif op == 0xFD:  # v128.const
            subop, pos = _read_uleb128(data, pos, end)
            if subop != 12:
                raise ValueError(f"unsupported SIMD opcode 0xfd {subop} in wasm init expr")
            if pos + 16 > end:
                raise ValueError("truncated v128.const in wasm init expr")
            pos += 16
        else:
            raise ValueError(f"invalid opcode 0x{op:02x} in wasm init expr")
    raise ValueError("unterminated wasm init expr (missing 0x0b)")


def run_check_wasm(
    wasm_path: Path,
    *,
    zero_imports: bool = False,
    require_exports: tuple[str, ...] | list[str] = (),
    max_bytes: int | None = None,
    max_gzip_bytes: int | None = None,
) -> tuple[dict, int]:
    """Structurally verify a Wasm binary's header, section order, indices, code bodies, and budgets."""
    req_list = list(require_exports)
    base: dict = {
        "ok": False,
        "path": str(wasm_path),
        "valid_header": False,
        "raw_bytes": 0,
        "gzip_bytes": 0,
        "code_section_bytes": 0,
        "code_function_count": 0,
        "import_count": 0,
        "imports": [],
        "export_count": 0,
        "exports": [],
        "custom_sections": [],
        "memory": None,
        "start_func": None,
        "zero_imports_required": bool(zero_imports),
        "required_exports": req_list,
        "missing_exports": list(req_list),
        "max_bytes": max_bytes,
        "max_gzip_bytes": max_gzip_bytes,
        "error": None,
    }
    try:
        raw = wasm_path.read_bytes()
    except OSError as exc:
        base["error"] = f"failed to read wasm file: {exc}"
        return base, 1

    raw_bytes = len(raw)
    gzip_bytes = len(gzip.compress(raw, compresslevel=9))
    base["raw_bytes"] = raw_bytes
    base["gzip_bytes"] = gzip_bytes

    valid_header = raw_bytes >= 8 and raw[:4] == b"\x00asm" and raw[4:8] == b"\x01\x00\x00\x00"
    base["valid_header"] = valid_header
    if not valid_header:
        base["error"] = "invalid wasm magic/version header (expected \\x00asm\\x01\\x00\\x00\\x00)"
        return base, 1

    imports: list[dict[str, str]] = []
    exports: list[dict] = []
    custom_sections: list[dict] = []
    memory_summary: dict | None = None
    start_func: int | None = None
    code_section_bytes = 0
    code_function_count = 0
    parse_error: str | None = None

    num_types = 0
    imported_funcs = 0
    imported_tables = 0
    imported_mems = 0
    imported_globals = 0
    imported_tags = 0
    defined_funcs = 0
    defined_tables = 0
    defined_mems = 0
    defined_globals = 0
    defined_tags = 0
    data_count_val: int | None = None
    data_seg_count: int | None = None

    pos = 8
    end = raw_bytes
    seen_sections: set[int] = set()
    last_order_idx = -1
    try:
        while pos < end:
            sec_id = raw[pos]
            pos += 1
            sec_size, pos = _read_uleb128(raw, pos, end)
            sec_end = pos + sec_size
            if sec_end > end:
                raise ValueError(f"truncated wasm section {sec_id}: claims {sec_size} bytes, {end - pos} available")

            if sec_id == 0:
                cname, _p = _read_wasm_name_strict(raw, pos, sec_end)
                custom_sections.append({"name": cname, "bytes": sec_size})
                pos = sec_end
                continue

            order_idx = _WASM_SECTION_ORDER.get(sec_id)
            if order_idx is None:
                raise ValueError(f"unknown wasm section id {sec_id}")
            if sec_id in seen_sections:
                raise ValueError(f"duplicate Wasm section id {sec_id}")
            if order_idx <= last_order_idx:
                raise ValueError(f"out-of-order Wasm section id {sec_id}")
            seen_sections.add(sec_id)
            last_order_idx = order_idx

            p = pos
            if sec_id == 1:  # type
                num_types, p = _read_uleb128(raw, p, sec_end)
                for _ in range(num_types):
                    if p >= sec_end or raw[p] != 0x60:
                        raise ValueError("invalid wasm functype tag (expected 0x60)")
                    p += 1
                    n_params, p = _read_uleb128(raw, p, sec_end)
                    for _ in range(n_params):
                        p = _skip_wasm_valtype(raw, p, sec_end)
                    n_results, p = _read_uleb128(raw, p, sec_end)
                    for _ in range(n_results):
                        p = _skip_wasm_valtype(raw, p, sec_end)
                if p != sec_end:
                    raise ValueError("malformed wasm type section trailing bytes")
            elif sec_id == 2:  # import
                count, p = _read_uleb128(raw, p, sec_end)
                for _ in range(count):
                    mod, p = _read_wasm_name_strict(raw, p, sec_end)
                    field, p = _read_wasm_name_strict(raw, p, sec_end)
                    if p >= sec_end:
                        raise ValueError("truncated wasm import kind")
                    kind_b = raw[p]
                    p += 1
                    kind_name = _WASM_KIND_NAMES.get(kind_b)
                    if kind_name is None:
                        raise ValueError(f"unknown wasm import kind: {kind_b}")
                    if kind_b == 0:
                        typeidx, p = _read_uleb128(raw, p, sec_end)
                        if typeidx >= num_types:
                            raise ValueError(f"wasm func import typeidx {typeidx} out of range (types={num_types})")
                        imported_funcs += 1
                    elif kind_b == 1:
                        p = _skip_wasm_valtype(raw, p, sec_end)
                        _fl, _mn, _mx, p = _parse_wasm_limits(raw, p, sec_end, is_memory=False)
                        imported_tables += 1
                    elif kind_b == 2:
                        flags, min_p, max_p, p = _parse_wasm_limits(raw, p, sec_end, is_memory=True)
                        if memory_summary is None:
                            memory_summary = {
                                "imported": True,
                                "min_pages": min_p,
                                "max_pages": max_p,
                                "shared": bool(flags & 0x02),
                                "memory64": bool(flags & 0x04),
                            }
                        imported_mems += 1
                    elif kind_b == 3:
                        p = _skip_wasm_valtype(raw, p, sec_end)
                        if p >= sec_end or raw[p] not in (0x00, 0x01):
                            raise ValueError("invalid wasm imported global mutability")
                        p += 1
                        imported_globals += 1
                    elif kind_b == 4:
                        if p >= sec_end or raw[p] != 0x00:
                            raise ValueError("invalid wasm tag attribute")
                        p += 1
                        typeidx, p = _read_uleb128(raw, p, sec_end)
                        if typeidx >= num_types:
                            raise ValueError(f"wasm tag import typeidx {typeidx} out of range (types={num_types})")
                        imported_tags += 1
                    imports.append({"module": mod, "name": field, "kind": kind_name})
                if p != sec_end:
                    raise ValueError("malformed wasm import section trailing bytes")
            elif sec_id == 3:  # function
                defined_funcs, p = _read_uleb128(raw, p, sec_end)
                for _ in range(defined_funcs):
                    typeidx, p = _read_uleb128(raw, p, sec_end)
                    if typeidx >= num_types:
                        raise ValueError(f"wasm function typeidx {typeidx} out of range (types={num_types})")
                if p != sec_end:
                    raise ValueError("malformed wasm function section trailing bytes")
            elif sec_id == 4:  # table
                defined_tables, p = _read_uleb128(raw, p, sec_end)
                for _ in range(defined_tables):
                    p = _skip_wasm_valtype(raw, p, sec_end)
                    _fl, _mn, _mx, p = _parse_wasm_limits(raw, p, sec_end, is_memory=False)
                if p != sec_end:
                    raise ValueError("malformed wasm table section trailing bytes")
            elif sec_id == 5:  # memory
                defined_mems, p = _read_uleb128(raw, p, sec_end)
                for _ in range(defined_mems):
                    flags, min_p, max_p, p = _parse_wasm_limits(raw, p, sec_end, is_memory=True)
                    if memory_summary is None:
                        memory_summary = {
                            "imported": False,
                            "min_pages": min_p,
                            "max_pages": max_p,
                            "shared": bool(flags & 0x02),
                            "memory64": bool(flags & 0x04),
                        }
                if p != sec_end:
                    raise ValueError("malformed wasm memory section trailing bytes")
            elif sec_id == 13:  # tag (exception handling)
                defined_tags, p = _read_uleb128(raw, p, sec_end)
                for _ in range(defined_tags):
                    if p >= sec_end or raw[p] != 0x00:
                        raise ValueError("invalid wasm tag attribute")
                    p += 1
                    typeidx, p = _read_uleb128(raw, p, sec_end)
                    if typeidx >= num_types:
                        raise ValueError(f"wasm tag typeidx {typeidx} out of range (types={num_types})")
                if p != sec_end:
                    raise ValueError("malformed wasm tag section trailing bytes")
            elif sec_id == 6:  # global
                defined_globals, p = _read_uleb128(raw, p, sec_end)
                for _ in range(defined_globals):
                    p = _skip_wasm_valtype(raw, p, sec_end)
                    if p >= sec_end or raw[p] not in (0x00, 0x01):
                        raise ValueError("invalid wasm global mutability")
                    p += 1
                    p = _skip_wasm_init_expr(raw, p, sec_end)
                if p != sec_end:
                    raise ValueError("malformed wasm global section trailing bytes")
            elif sec_id == 7:  # export
                count, p = _read_uleb128(raw, p, sec_end)
                total_funcs = imported_funcs + defined_funcs
                total_tables = imported_tables + defined_tables
                total_mems = imported_mems + defined_mems
                total_globals = imported_globals + defined_globals
                total_tags = imported_tags + defined_tags
                seen_export_names: set[str] = set()
                for _ in range(count):
                    ename, p = _read_wasm_name_strict(raw, p, sec_end)
                    if ename in seen_export_names:
                        raise ValueError(f"duplicate wasm export name: {ename!r}")
                    seen_export_names.add(ename)
                    if p >= sec_end:
                        raise ValueError("truncated wasm export kind")
                    kind_b = raw[p]
                    p += 1
                    kind_name = _WASM_KIND_NAMES.get(kind_b)
                    if kind_name is None:
                        raise ValueError(f"unknown wasm export kind: {kind_b}")
                    idx, p = _read_uleb128(raw, p, sec_end)
                    bounds = {0: total_funcs, 1: total_tables, 2: total_mems, 3: total_globals, 4: total_tags}[kind_b]
                    if idx >= bounds:
                        raise ValueError(f"wasm export {ename!r} {kind_name} idx {idx} out of range (count={bounds})")
                    exports.append({"name": ename, "kind": kind_name, "index": idx})
                if p != sec_end:
                    raise ValueError("malformed wasm export section trailing bytes")
            elif sec_id == 8:  # start
                start_func, p = _read_uleb128(raw, p, sec_end)
                total_funcs = imported_funcs + defined_funcs
                if start_func >= total_funcs:
                    raise ValueError(f"wasm start funcidx {start_func} out of range (funcs={total_funcs})")
                if p != sec_end:
                    raise ValueError("malformed wasm start section trailing bytes")
            elif sec_id == 9:  # element
                seg_count, p = _read_uleb128(raw, p, sec_end)
                total_funcs = imported_funcs + defined_funcs
                total_tables = imported_tables + defined_tables
                for _ in range(seg_count):
                    seg_kind, p = _read_uleb128(raw, p, sec_end)
                    if seg_kind == 0:
                        if total_tables < 1:
                            raise ValueError("wasm active element segment references missing table 0")
                        p = _skip_wasm_init_expr(raw, p, sec_end)
                        fc, p = _read_uleb128(raw, p, sec_end)
                        for _ in range(fc):
                            fidx, p = _read_uleb128(raw, p, sec_end)
                            if fidx >= total_funcs:
                                raise ValueError(f"wasm element funcidx {fidx} out of range (funcs={total_funcs})")
                    elif seg_kind in (1, 3):
                        if p >= sec_end or raw[p] != 0x00:
                            raise ValueError("invalid wasm elemkind")
                        p += 1
                        fc, p = _read_uleb128(raw, p, sec_end)
                        for _ in range(fc):
                            fidx, p = _read_uleb128(raw, p, sec_end)
                            if fidx >= total_funcs:
                                raise ValueError(f"wasm element funcidx {fidx} out of range (funcs={total_funcs})")
                    elif seg_kind == 2:
                        tidx, p = _read_uleb128(raw, p, sec_end)
                        if tidx >= total_tables:
                            raise ValueError(f"wasm element tableidx {tidx} out of range (tables={total_tables})")
                        p = _skip_wasm_init_expr(raw, p, sec_end)
                        if p >= sec_end or raw[p] != 0x00:
                            raise ValueError("invalid wasm elemkind")
                        p += 1
                        fc, p = _read_uleb128(raw, p, sec_end)
                        for _ in range(fc):
                            fidx, p = _read_uleb128(raw, p, sec_end)
                            if fidx >= total_funcs:
                                raise ValueError(f"wasm element funcidx {fidx} out of range (funcs={total_funcs})")
                    elif seg_kind == 4:
                        if total_tables < 1:
                            raise ValueError("wasm active element segment references missing table 0")
                        p = _skip_wasm_init_expr(raw, p, sec_end)
                        ec, p = _read_uleb128(raw, p, sec_end)
                        for _ in range(ec):
                            p = _skip_wasm_init_expr(raw, p, sec_end)
                    elif seg_kind in (5, 7):
                        p = _skip_wasm_valtype(raw, p, sec_end)
                        ec, p = _read_uleb128(raw, p, sec_end)
                        for _ in range(ec):
                            p = _skip_wasm_init_expr(raw, p, sec_end)
                    elif seg_kind == 6:
                        tidx, p = _read_uleb128(raw, p, sec_end)
                        if tidx >= total_tables:
                            raise ValueError(f"wasm element tableidx {tidx} out of range (tables={total_tables})")
                        p = _skip_wasm_init_expr(raw, p, sec_end)
                        p = _skip_wasm_valtype(raw, p, sec_end)
                        ec, p = _read_uleb128(raw, p, sec_end)
                        for _ in range(ec):
                            p = _skip_wasm_init_expr(raw, p, sec_end)
                    else:
                        raise ValueError(f"unknown wasm element segment kind: {seg_kind}")
                if p != sec_end:
                    raise ValueError("malformed wasm element section trailing bytes")
            elif sec_id == 12:  # data_count
                data_count_val, p = _read_uleb128(raw, p, sec_end)
                if p != sec_end:
                    raise ValueError("malformed wasm data_count section trailing bytes")
            elif sec_id == 10:  # code
                code_section_bytes = sec_size
                code_function_count, p = _read_uleb128(raw, p, sec_end)
                if code_function_count != defined_funcs:
                    raise ValueError(
                        f"wasm code body count ({code_function_count}) != function section count ({defined_funcs})"
                    )
                for b_idx in range(code_function_count):
                    body_size, p = _read_uleb128(raw, p, sec_end)
                    body_end = p + body_size
                    if body_end > sec_end:
                        raise ValueError(f"truncated wasm code body {b_idx}")
                    local_decl_count, bp = _read_uleb128(raw, p, body_end)
                    for _ in range(local_decl_count):
                        _rep, bp = _read_uleb128(raw, bp, body_end)
                        bp = _skip_wasm_valtype(raw, bp, body_end)
                    if bp >= body_end or raw[body_end - 1] != 0x0B:
                        raise ValueError(f"wasm code body {b_idx} missing terminating 0x0b end opcode")
                    p = body_end
                if p != sec_end:
                    raise ValueError("malformed wasm code section trailing bytes")
            elif sec_id == 11:  # data
                data_seg_count, p = _read_uleb128(raw, p, sec_end)
                total_mems = imported_mems + defined_mems
                for _ in range(data_seg_count):
                    mode, p = _read_uleb128(raw, p, sec_end)
                    if mode == 0:
                        if total_mems < 1:
                            raise ValueError("wasm active data segment references missing memory 0")
                        p = _skip_wasm_init_expr(raw, p, sec_end)
                    elif mode == 1:
                        pass
                    elif mode == 2:
                        memidx, p = _read_uleb128(raw, p, sec_end)
                        if memidx >= total_mems:
                            raise ValueError(f"wasm data memidx {memidx} out of range (mems={total_mems})")
                        p = _skip_wasm_init_expr(raw, p, sec_end)
                    else:
                        raise ValueError(f"unknown wasm data segment mode: {mode}")
                    init_len, p = _read_uleb128(raw, p, sec_end)
                    if p + init_len > sec_end:
                        raise ValueError("truncated wasm data segment bytes")
                    p += init_len
                if p != sec_end:
                    raise ValueError("malformed wasm data section trailing bytes")
            pos = sec_end

        if data_count_val is not None and (data_seg_count or 0) != data_count_val:
            raise ValueError(
                f"wasm data_count ({data_count_val}) != data segment count ({data_seg_count or 0})"
            )
    except ValueError as exc:
        parse_error = str(exc)

    export_names = {e["name"] for e in exports}
    missing_exports = [sym for sym in req_list if sym not in export_names]
    reasons: list[str] = []
    if parse_error:
        reasons.append(parse_error)
    code_ok = (defined_funcs == 0) or (code_section_bytes > 0 and code_function_count == defined_funcs)
    if defined_funcs > 0:
        if code_section_bytes <= 0:
            reasons.append("missing or empty code section")
        elif code_function_count <= 0:
            reasons.append("empty Wasm code section (0 functions)")
    if zero_imports and imports:
        reasons.append(f"expected zero imports, found {len(imports)}")
    if missing_exports:
        reasons.append(f"missing required export(s): {', '.join(missing_exports)}")
    if max_bytes is not None and raw_bytes > max_bytes:
        reasons.append(f"raw size {raw_bytes} exceeds --max-bytes {max_bytes}")
    if max_gzip_bytes is not None and gzip_bytes > max_gzip_bytes:
        reasons.append(f"gzip size {gzip_bytes} exceeds --max-gzip-bytes {max_gzip_bytes}")

    ok = (
        parse_error is None
        and code_ok
        and not missing_exports
        and (not zero_imports or not imports)
        and (max_bytes is None or raw_bytes <= max_bytes)
        and (max_gzip_bytes is None or gzip_bytes <= max_gzip_bytes)
    )
    base.update(
        {
            "ok": ok,
            "code_section_bytes": code_section_bytes,
            "code_function_count": code_function_count,
            "import_count": len(imports),
            "imports": imports,
            "export_count": len(exports),
            "exports": exports,
            "custom_sections": custom_sections,
            "memory": memory_summary,
            "start_func": start_func,
            "missing_exports": missing_exports,
            "error": "; ".join(reasons) if reasons else None,
        }
    )
    return base, (0 if ok else 1)


def _gate_hints(blood_bin: Path, cwd: Path, diags: list[str], *, no_cache: bool = False) -> list[dict[str, str]]:
    if not diags:
        return []
    rc, ver_out = run_short([str(blood_bin), "--version"], cwd=cwd, timeout=2.0)
    raw_ver = ver_out.splitlines()[0] if (rc == 0 and ver_out) else ""
    version: str | None = None
    if raw_ver:
        m = VER_RE.search(raw_ver)
        if m:
            version = m.group(1)
    bundle = resolve_share_bundle(blood_bin, version, cwd=cwd)
    cache = _load_probe_cache(blood_bin, raw_ver, no_cache=no_cache, share_dir=bundle.get("share_dir")) if raw_ver else {}
    dirty_box = [False]
    hints = explain_from_text(bundle, diags, limit=5, blood_bin=blood_bin, cwd=cwd, cache=cache, dirty_out=dirty_box)
    if raw_ver and dirty_box[0]:
        _save_probe_cache(blood_bin, raw_ver, cache, no_cache=no_cache, share_dir=bundle.get("share_dir"))
    return hints


def run_gate(
    cwd: Path,
    skip_tests: bool = False,
    k_filters: list[str] | None = None,
    all_reaching: bool = False,
    dead: bool = False,
    timeout: float = 180.0,
    *,
    all_errors: bool = False,
    frozen: bool = False,
    read_only_store: bool = False,
    release: bool = False,
    keep_going: bool = False,
    no_cache: bool = False,
    offline: bool = False,
    db: str | None = None,
    slot: str | None = None,
    store_branch: str | None = None,
    engine: str | None = None,
    entries: list[str] | None = None,
) -> tuple[dict, int]:
    blood_bin = locate_blood()
    if blood_bin is None:
        return (
            {
                "ok": False,
                "cwd": str(cwd),
                "stage_failed": "setup",
                "stages_failed": ["setup"],
                "steps": {},
                "diags": ["blood CLI not found on PATH or standard install locations"],
                "hints": [],
                "next_cmd": "blood --version",
            },
            1,
        )

    global_flags: list[str] = []
    if db:
        global_flags.extend(["--db", db])
    if slot:
        global_flags.extend(["--slot", slot])
    if all_errors:
        global_flags.append("--all-errors")
    if frozen:
        global_flags.append("--frozen")
    if read_only_store:
        global_flags.append("--read-only-store")
    branch_flags: list[str] = ["--store-branch", store_branch] if store_branch else []
    offline_flags: list[str] = ["--offline"] if offline else []

    steps: dict = {}

    # 1. check
    t0 = time.monotonic()
    crc, c_out, c_err = run_capture(
        [str(blood_bin), "--json", *global_flags, *branch_flags, "check", *offline_flags],
        cwd=cwd,
        timeout=timeout,
    )
    c_ms = int((time.monotonic() - t0) * 1000)
    if crc == 124:
        c_diags = [f"blood check timed out after {timeout}s"]
        steps["check"] = {"ok": False, "rc": crc, "elapsed_ms": c_ms, "diag_count": 1, "timed_out": True}
        return (
            {
                "ok": False,
                "cwd": str(cwd),
                "stage_failed": "check",
                "stages_failed": ["check"],
                "steps": steps,
                "diags": c_diags,
                "hints": [],
                "next_cmd": "blood check",
            },
            1,
        )
    c_info = parse_lint_diagnostics(c_out, c_err, ("diagnostics", "errors"), label="blood check")
    c_diags = list(c_info["diags"])
    c_ok = (
        crc == 0
        and c_info["json_ok"]
        and c_info["schema_error"] is None
        and c_info["ok_field"] is not False
        and c_info["errors"] == 0
    )
    if not c_ok:
        if c_info["schema_error"]:
            c_diags.insert(0, c_info["schema_error"])
        if not c_diags:
            c_diags = [f"blood check exited {crc}"]
    steps["check"] = {"ok": c_ok, "rc": crc, "elapsed_ms": c_ms, "diag_count": len(c_diags)}
    if not c_ok:
        return (
            {
                "ok": False,
                "cwd": str(cwd),
                "stage_failed": "check",
                "stages_failed": ["check"],
                "steps": steps,
                "diags": c_diags,
                "hints": _gate_hints(blood_bin, cwd, c_diags, no_cache=no_cache),
                "next_cmd": "blood check",
            },
            1,
        )

    all_diags: list[str] = []
    t_diags_saved: list[str] = []
    stages_failed: list[str] = []
    stage_failed: str | None = None
    first_exit_code = 1
    first_next_cmd: str | None = None

    def _collect_stage_hints(*diag_lists: list[str]) -> list[dict[str, str]]:
        merged: list[dict[str, str]] = []
        seen: set[tuple[tuple[str, str], ...]] = set()
        for stage_diags in diag_lists:
            if not stage_diags:
                continue
            for h in _gate_hints(blood_bin, cwd, stage_diags, no_cache=no_cache):
                sig = tuple(sorted((str(k), str(v)) for k, v in h.items()))
                if sig not in seen:
                    seen.add(sig)
                    merged.append(h)
        return merged

    # 2. test (unless --skip-tests)
    if skip_tests:
        steps["test"] = {"ok": True, "skipped": True, "rc": None, "elapsed_ms": 0, "summary": None}
    else:
        test_cmd = [str(blood_bin), "--format=compact", *global_flags, "test", *offline_flags]
        if release:
            test_cmd.append("--release")
        if engine:
            test_cmd.extend(["--engine", engine])
        for k in k_filters or []:
            test_cmd.append(f"-k={k}")
        if all_reaching:
            test_cmd.append("--all-reaching")
        t1 = time.monotonic()
        trc, t_out, t_err = run_capture(test_cmd, cwd=cwd, timeout=timeout)
        t_ms = int((time.monotonic() - t1) * 1000)
        if trc == 124:
            steps["test"] = {
                "ok": False,
                "skipped": False,
                "rc": trc,
                "elapsed_ms": t_ms,
                "summary": None,
                "zero_matching": False,
                "timed_out": True,
            }
            stages_failed.append("test")
            stage_failed = "test"
            first_exit_code = 1
            first_next_cmd = "blood test"
            all_diags.append(f"blood test timed out after {timeout}s")
            if not keep_going:
                return (
                    {
                        "ok": False,
                        "cwd": str(cwd),
                        "stage_failed": "test",
                        "stages_failed": list(stages_failed),
                        "steps": steps,
                        "diags": all_diags,
                        "hints": [],
                        "next_cmd": "blood test",
                    },
                    1,
                )
        else:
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
                stages_failed.append("test")
                if not keep_going:
                    return (
                        {
                            "ok": False,
                            "cwd": str(cwd),
                            "stage_failed": "test",
                            "stages_failed": list(stages_failed),
                            "steps": steps,
                            "diags": t_diags,
                            "hints": _gate_hints(blood_bin, cwd, t_diags, no_cache=no_cache),
                            "next_cmd": next_cmd,
                        },
                        exit_code,
                    )
                stage_failed = "test"
                first_exit_code = exit_code
                first_next_cmd = next_cmd
                t_diags_saved = t_diags
                all_diags.extend(t_diags)

    # 3. lint (+ optional --dead)
    lint_cmd = [str(blood_bin), "--json", *global_flags, *branch_flags, "lint"]
    if dead:
        lint_cmd.append("--dead")
        for ent in entries or []:
            lint_cmd.extend(["--entry", ent])
    t2 = time.monotonic()
    lrc, l_out, l_err = run_capture(lint_cmd, cwd=cwd, timeout=timeout)
    l_ms = int((time.monotonic() - t2) * 1000)
    if lrc == 124:
        steps["lint"] = {
            "ok": False,
            "rc": lrc,
            "elapsed_ms": l_ms,
            "errors": 0,
            "warnings": 0,
            "advice": 0,
            "dead_count": 0,
            "timed_out": True,
        }
        stages_failed.append("lint")
        all_diags.append(f"blood lint timed out after {timeout}s")
        if stage_failed is None or first_exit_code == 2:
            stage_failed = "lint"
            first_exit_code = 1
            first_next_cmd = "blood lint"
        return (
            {
                "ok": False,
                "cwd": str(cwd),
                "stage_failed": stage_failed,
                "stages_failed": list(stages_failed),
                "steps": steps,
                "diags": all_diags,
                "hints": _collect_stage_hints(t_diags_saved),
                "next_cmd": first_next_cmd or "blood lint",
            },
            first_exit_code,
        )
    l_info = parse_lint_diagnostics(
        l_out,
        l_err,
        ("findings", "diagnostics", "errors"),
        label="blood lint",
        require_dead_dict=dead,
    )
    l_diags = list(l_info["diags"])
    errors = l_info["errors"]
    warnings = l_info["warnings"]
    advice = l_info["advice"]
    dead_count = l_info["dead_count"]
    l_ok = (
        lrc == 0
        and l_info["json_ok"]
        and l_info["schema_error"] is None
        and l_info["ok_field"] is not False
        and errors == 0
        and warnings == 0
        and (not dead or dead_count == 0)
    )
    if not l_ok:
        if l_info["schema_error"]:
            l_diags.insert(0, l_info["schema_error"])
        if not l_diags:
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
        stages_failed.append("lint")
        if dead and dead_count > 0 and errors == 0 and warnings == 0:
            lint_next_cmd = "blood lint --dead"
        elif warnings > 0:
            lint_next_cmd = "blood lint --fix --dry-run"
        else:
            lint_next_cmd = "blood lint"
        if stage_failed is None or first_exit_code == 2:
            stage_failed = "lint"
            first_exit_code = 1
            first_next_cmd = lint_next_cmd
        all_diags.extend(l_diags)
        return (
            {
                "ok": False,
                "cwd": str(cwd),
                "stage_failed": stage_failed,
                "stages_failed": list(stages_failed),
                "steps": steps,
                "diags": all_diags,
                "hints": _collect_stage_hints(t_diags_saved, l_diags),
                "next_cmd": first_next_cmd,
            },
            first_exit_code,
        )

    if stage_failed is not None:
        return (
            {
                "ok": False,
                "cwd": str(cwd),
                "stage_failed": stage_failed,
                "stages_failed": list(stages_failed),
                "steps": steps,
                "diags": all_diags,
                "hints": _collect_stage_hints(t_diags_saved),
                "next_cmd": first_next_cmd,
            },
            first_exit_code,
        )

    return (
        {
            "ok": True,
            "cwd": str(cwd),
            "stage_failed": None,
            "stages_failed": [],
            "steps": steps,
            "diags": [],
            "hints": [],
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


def _collect_untracked_section(cwd: Path, *, timeout: float | None = 180.0) -> tuple[str, int]:
    try:
        proc = subprocess.run(
            [_locate_git(), "ls-files", "--others", "--exclude-standard", "-z", "--", ".", *DIFF_EXCLUDE_PATHSPECS],
            cwd=str(cwd),
            env=_git_env(),
            capture_output=True,
            text=False,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return _format_cmd_section("untracked source files", 124, "", f"git ls-files timed out after {timeout}s"), 0
    except (OSError, subprocess.SubprocessError) as exc:
        return _format_cmd_section("untracked source files", 127, "", str(exc)), 0
    if proc.returncode != 0:
        err = (proc.stderr or b"").decode("utf-8", errors="replace")
        return _format_cmd_section("untracked source files", proc.returncode, "", err), 0
    rels = [entry.decode("utf-8", errors="replace") for entry in (proc.stdout or b"").split(b"\0") if entry]
    if not rels:
        return "## untracked source files (0)\n\n(none)\n", 0
    parts = [f"## untracked source files ({len(rels)})", ""]
    for rel in rels:
        fpath = cwd / rel
        try:
            if fpath.is_symlink():
                target = os.fsencode(os.readlink(fpath)).decode("utf-8", errors="replace")
                parts.append(f"### {rel} (symlink -> {target})")
                parts.append("")
                continue
            if not fpath.is_file():
                continue
            size = fpath.stat().st_size
            with fpath.open("rb") as fh:
                raw = fh.read(MAX_UNTRACKED_FILE_BYTES + 1)
            if b"\x00" in raw[:8192]:
                parts.append(f"### {rel} ({size} bytes)")
                parts.append("")
                parts.append("(binary file omitted)")
                parts.append("")
                continue
            truncated = len(raw) > MAX_UNTRACKED_FILE_BYTES
            if truncated:
                raw = raw[:MAX_UNTRACKED_FILE_BYTES]
                idx = len(raw) - 1
                limit = max(0, len(raw) - 4)
                while idx >= limit and (raw[idx] & 0xC0) == 0x80:
                    idx -= 1
                if idx >= limit:
                    lead = raw[idx]
                    if 0xC2 <= lead <= 0xDF:
                        expected = 2
                    elif 0xE0 <= lead <= 0xEF:
                        expected = 3
                    elif 0xF0 <= lead <= 0xF4:
                        expected = 4
                    else:
                        expected = 0
                    if expected and (len(raw) - idx) < expected:
                        raw = raw[:idx]
            text = raw.decode("utf-8", errors="replace")
            if truncated:
                text = text.rstrip("\n") + f"\n... (truncated at 128 KiB of {size} bytes)"
        except OSError as exc:
            parts.append(f"### {rel} (unreadable: {exc})")
            parts.append("")
            continue
        parts.append(f"### {rel} ({size} bytes)")
        parts.append("")
        parts.append(text.rstrip("\n") if text else "(empty)")
        parts.append("")
    return "\n".join(parts), len(rels)


def _compact_check_json_for_review(raw_stdout: str, *, full_work: bool = False) -> str:
    """Compact Blood's verbose `work:{...}` counter bag in review packs while keeping diagnostics & RSS."""
    if full_work or not raw_stdout.strip():
        return raw_stdout
    try:
        parsed = json.loads(raw_stdout)
    except json.JSONDecodeError:
        return raw_stdout
    if not isinstance(parsed, dict):
        return raw_stdout
    work = parsed.get("work")
    if isinstance(work, dict) and len(work) > 6:
        keep_keys = (
            "decoded_units",
            "verified_units",
            "projected_units",
            "blobs_read",
            "k2_pages_read",
            "k2_bytes_read",
        )
        compact_work: dict = {k: work[k] for k in keep_keys if k in work}
        compact_work["_compacted_keys"] = len(work)
        compact_work["_note"] = "pass --full-work for all work counters"
        parsed = dict(parsed)
        parsed["work"] = compact_work
        return json.dumps(parsed, separators=(",", ":"))
    return raw_stdout


def _utf8_prefix(raw: bytes, limit_bytes: int) -> bytes:
    if limit_bytes <= 0:
        return b""
    cut = raw[:limit_bytes]
    idx = len(cut) - 1
    floor = max(0, len(cut) - 4)
    while idx >= floor and (cut[idx] & 0xC0) == 0x80:
        idx -= 1
    if idx >= floor and idx >= 0:
        lead = cut[idx]
        if 0xC2 <= lead <= 0xDF:
            expected = 2
        elif 0xE0 <= lead <= 0xEF:
            expected = 3
        elif 0xF0 <= lead <= 0xF4:
            expected = 4
        else:
            expected = 0
        if expected and (len(cut) - idx) < expected:
            cut = cut[:idx]
    return cut


def _truncate_utf8_bytes(text: str, max_bytes: int) -> tuple[str, bool, int]:
    raw = text.encode("utf-8")
    orig_len = len(raw)
    if max_bytes <= 0:
        return "", (orig_len > 0), orig_len
    if orig_len <= max_bytes:
        return text, False, orig_len
    marker = f"\n... (review pack truncated at {max_bytes} bytes of {orig_len} bytes; pass --max-pack-bytes to raise)\n"
    marker_bytes = len(marker.encode("utf-8"))
    if marker_bytes >= max_bytes:
        short_marker = b"\n... (truncated)\n"
        if len(short_marker) <= max_bytes:
            budget = max_bytes - len(short_marker)
            cut = _utf8_prefix(raw, budget)
            return cut.decode("utf-8", errors="replace") + short_marker.decode("ascii"), True, orig_len
        return _utf8_prefix(raw, max_bytes).decode("utf-8", errors="replace"), True, orig_len
    budget = max_bytes - marker_bytes
    cut = _utf8_prefix(raw, budget)
    nl = cut.rfind(b"\n")
    if nl > budget // 2:
        cut = cut[:nl]
    return cut.decode("utf-8", errors="replace") + marker, True, orig_len


def _resolve_workspace_scope(cwd: Path) -> Path:
    """When run from a subpackage inside a `workspace.blood`, scope git status/diff to the workspace root."""
    m_root, m_path = find_nearest_manifest(cwd)
    if m_path is not None and m_root is not None:
        if m_path.name == "workspace.blood":
            return m_root
        ws_hit = find_enclosing_workspace(m_root)
        if ws_hit is not None:
            return ws_hit[0]
    ws_hit = find_enclosing_workspace(cwd)
    if ws_hit is not None:
        return ws_hit[0]
    return cwd


def run_review_pack(
    cwd: Path,
    out_path: Path | None = None,
    skip_tests: bool = False,
    base_ref: str | None = None,
    timeout: float = 180.0,
    *,
    max_pack_bytes: int = _DEFAULT_MAX_PACK_BYTES,
    full_work: bool = False,
    offline: bool = False,
    db: str | None = None,
    slot: str | None = None,
    store_branch: str | None = None,
) -> tuple[dict, int]:
    blood_bin = locate_blood()
    if blood_bin is None:
        return {"ok": False, "error": "blood CLI not found on PATH or standard install locations"}, 1

    _, ver_out, _ = run_capture([str(blood_bin), "--version"], cwd=cwd, timeout=5.0)
    ver_line = ver_out.splitlines()[0].strip() if ver_out.strip() else "unknown"

    git_scope_dir = _resolve_workspace_scope(cwd)
    git_env = _git_env()
    git_bin = _locate_git()
    gs_rc, gs_out, gs_err = run_capture(
        [git_bin, "status", "-s", "--", "."], cwd=git_scope_dir, timeout=timeout, env=git_env
    )
    git_in_repo = gs_rc == 0
    untracked_section = ""
    untracked_count = 0
    diff_label = "git diff (untruncated source)"
    if git_in_repo:
        if base_ref:
            if "..." in base_ref or ".." in base_ref:
                sep = "..." if "..." in base_ref else ".."
                parts = base_ref.split(sep)
                if len(parts) != 2 or not parts[0] or not parts[1]:
                    return {"ok": False, "error": f"invalid --base range {base_ref!r}: expected A{sep}B"}, 1
                ref_a, ref_b = parts
                if ref_a.startswith("-") or ref_b.startswith("-"):
                    return {"ok": False, "error": f"invalid --base range {base_ref!r}: refs must not start with '-'"}, 1
                shas: list[str] = []
                for ref_part in (ref_a, ref_b):
                    r_rc, r_sha, r_err = run_capture(
                        [git_bin, "rev-parse", "--verify", "--end-of-options", f"{ref_part}^{{commit}}"],
                        cwd=git_scope_dir,
                        timeout=min(5.0, timeout),
                        env=git_env,
                    )
                    if r_rc != 0 or not r_sha.strip():
                        return {
                            "ok": False,
                            "error": f"invalid --base commit ref {ref_part!r}: {r_err.strip() or f'rc={r_rc}'}",
                        }, 1
                    shas.append(r_sha.strip())
                sha_a, sha_b = shas
                if sep == "...":
                    mb_rc, mb_out, mb_err = run_capture(
                        [git_bin, "merge-base", sha_a, sha_b],
                        cwd=git_scope_dir,
                        timeout=min(5.0, timeout),
                        env=git_env,
                    )
                    if mb_rc != 0 or not mb_out.strip():
                        return {
                            "ok": False,
                            "error": f"no merge base found for --base range {base_ref!r}: {mb_err.strip() or f'rc={mb_rc}'}",
                        }, 1
                    left_sha = mb_out.strip()
                    diff_label = f"git diff merge-base({ref_a}, {ref_b})..{ref_b} (untruncated source)"
                else:
                    left_sha = sha_a
                    diff_label = f"git diff {ref_a}..{ref_b} (untruncated source)"
                gd_rc, gd_out, gd_err = run_capture(
                    [git_bin, "diff", "--end-of-options", left_sha, sha_b, "--", ".", *DIFF_EXCLUDE_PATHSPECS],
                    cwd=git_scope_dir,
                    timeout=timeout,
                    env=git_env,
                )
                if gd_rc != 0:
                    return {
                        "ok": False,
                        "error": f"git diff against --base {base_ref!r} failed (rc={gd_rc}): {gd_err.strip()}",
                    }, 1
            else:
                if base_ref.startswith("-"):
                    return {"ok": False, "error": f"invalid --base ref {base_ref!r}: must not start with '-'"}, 1
                ref_rc, ref_sha_out, ref_err = run_capture(
                    [git_bin, "rev-parse", "--verify", "--end-of-options", f"{base_ref}^{{commit}}"],
                    cwd=git_scope_dir,
                    timeout=min(5.0, timeout),
                    env=git_env,
                )
                if ref_rc != 0 or not ref_sha_out.strip():
                    return {
                        "ok": False,
                        "error": f"invalid --base commit ref {base_ref!r}: {ref_err.strip() or f'rc={ref_rc}'}",
                    }, 1
                resolved_base = ref_sha_out.strip()
                mb_rc, mb_out, _ = run_capture(
                    [git_bin, "merge-base", resolved_base, "HEAD"],
                    cwd=git_scope_dir,
                    timeout=min(5.0, timeout),
                    env=git_env,
                )
                if mb_rc == 0 and mb_out.strip():
                    diff_target = mb_out.strip()
                    diff_label = f"git diff merge-base({base_ref}, HEAD)..working-tree (untruncated source)"
                else:
                    diff_target = resolved_base
                    diff_label = f"git diff {base_ref}..working-tree (untruncated source)"
                gd_rc, gd_out, gd_err = run_capture(
                    [git_bin, "diff", "--end-of-options", diff_target, "--", ".", *DIFF_EXCLUDE_PATHSPECS],
                    cwd=git_scope_dir,
                    timeout=timeout,
                    env=git_env,
                )
                if gd_rc != 0:
                    return {
                        "ok": False,
                        "error": f"git diff against --base {base_ref!r} failed (rc={gd_rc}): {gd_err.strip()}",
                    }, 1
        else:
            head_rc, _, _ = run_capture(
                [git_bin, "rev-parse", "--verify", "HEAD"],
                cwd=git_scope_dir,
                timeout=min(5.0, timeout),
                env=git_env,
            )
            if head_rc == 0:
                gd_rc, gd_out, gd_err = run_capture(
                    [git_bin, "diff", "HEAD", "--", ".", *DIFF_EXCLUDE_PATHSPECS],
                    cwd=git_scope_dir,
                    timeout=timeout,
                    env=git_env,
                )
            else:
                gdc_rc, gdc_out, gdc_err = run_capture(
                    [git_bin, "diff", "--cached", "--", ".", *DIFF_EXCLUDE_PATHSPECS],
                    cwd=git_scope_dir,
                    timeout=timeout,
                    env=git_env,
                )
                gdu_rc, gdu_out, gdu_err = run_capture(
                    [git_bin, "diff", "--", ".", *DIFF_EXCLUDE_PATHSPECS],
                    cwd=git_scope_dir,
                    timeout=timeout,
                    env=git_env,
                )
                gd_rc = gdc_rc if gdc_rc != 0 else gdu_rc
                gd_out = "\n".join(part.rstrip("\n") for part in (gdc_out, gdu_out) if part.strip())
                if gd_out:
                    gd_out += "\n"
                gd_err = "\n".join(part.rstrip("\n") for part in (gdc_err, gdu_err) if part.strip())
        untracked_section, untracked_count = _collect_untracked_section(git_scope_dir, timeout=timeout)
    else:
        if base_ref:
            return {"ok": False, "error": f"--base {base_ref!r} requires a git repository"}, 1
        gd_rc, gd_out, gd_err = gs_rc, "", gs_err

    base_flags: list[str] = []
    if db:
        base_flags.extend(["--db", db])
    if slot:
        base_flags.extend(["--slot", slot])
    branch_flags: list[str] = ["--store-branch", store_branch] if store_branch else []
    offline_flags: list[str] = ["--offline"] if offline else []

    c_rc, c_out, c_err = run_capture(
        [str(blood_bin), "--json", *base_flags, *branch_flags, "check", *offline_flags],
        cwd=cwd,
        timeout=timeout,
    )
    l_rc, l_out, l_err = run_capture(
        [str(blood_bin), "--json", *base_flags, *branch_flags, "lint"],
        cwd=cwd,
        timeout=timeout,
    )
    if skip_tests:
        t_rc: int | None = None
        t_out = ""
        t_err = ""
    else:
        t_rc, t_out, t_err = run_capture(
            [str(blood_bin), "--format=compact", *base_flags, "test", *offline_flags],
            cwd=cwd,
            timeout=timeout,
        )

    c_display = _compact_check_json_for_review(c_out, full_work=full_work)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sections = [
        "# agy-blood review pack",
        "",
        f"- Generated: {now_utc}",
        f"- Directory: `{cwd}`",
        f"- Git scope: `{git_scope_dir}`",
        f"- Blood: {ver_line}",
        f"- Diff base: `{base_ref}`" if base_ref else "- Diff base: `HEAD`",
        f"- Diff excludes (generated blobs only): `{' '.join(DIFF_EXCLUDE_PATHSPECS)}`",
        "",
        _format_cmd_section("git status -s -- .", gs_rc, gs_out, gs_err),
        # Place check/lint/test before potentially large diffs so truncation never drops gate output.
        _format_cmd_section("blood --json check", c_rc, c_display, c_err),
        _format_cmd_section("blood --json lint", l_rc, l_out, l_err),
    ]
    if skip_tests:
        sections.append("## blood --format=compact test\n\n(skipped via --skip-tests)\n")
    else:
        sections.append(_format_cmd_section("blood --format=compact test", int(t_rc or 0), t_out, t_err))
    sections.append(_format_cmd_section(diff_label, gd_rc, gd_out, gd_err))
    if untracked_section:
        sections.append(untracked_section)
    raw_content = "\n".join(sections)
    content, truncated, original_bytes = _truncate_utf8_bytes(raw_content, max_pack_bytes)

    try:
        if out_path is not None:
            dest = out_path.expanduser().resolve()
            dest.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".review-pack-", suffix=".tmp", dir=str(dest.parent))
            tmp_path: Path | None = Path(tmp_name)
            fd_owned = True
            try:
                f = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
                fd_owned = False
                with f:
                    f.write(content)
                os.replace(tmp_path, dest)
                tmp_path = None
            finally:
                if fd_owned:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                if tmp_path is not None:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
        else:
            default_dir = _resolve_private_sibling_dir("review-packs") or Path(tempfile.gettempdir())
            _prune_review_packs(default_dir)
            fd, tmp_name = tempfile.mkstemp(prefix="agy-blood-review-", suffix=".md", dir=str(default_dir))
            dest = Path(tmp_name)
            fd_owned = True
            try:
                f = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
                fd_owned = False
                with f:
                    f.write(content)
                if hasattr(os, "chmod") and os.name != "nt":
                    os.chmod(dest, 0o600)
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
            _prune_review_packs(default_dir)
    except OSError as exc:
        return {"ok": False, "error": f"failed to write review pack: {exc}"}, 1

    c_info = parse_lint_diagnostics(c_out, c_err, ("diagnostics", "errors"), label="blood check")
    c_ok = (
        c_rc == 0
        and c_info["json_ok"]
        and c_info["schema_error"] is None
        and c_info["ok_field"] is not False
        and c_info["errors"] == 0
    )
    l_info = parse_lint_diagnostics(l_out, l_err, ("findings", "diagnostics", "errors"), label="blood lint")
    l_ok = (
        l_rc == 0
        and l_info["json_ok"]
        and l_info["schema_error"] is None
        and l_info["ok_field"] is not False
        and l_info["errors"] == 0
        and l_info["warnings"] == 0
    )
    gate_ok = c_ok and l_ok and (skip_tests or t_rc == 0)
    return (
        {
            "ok": True,
            "gate_ok": gate_ok,
            "path": str(dest),
            "bytes": len(content.encode("utf-8")),
            "original_bytes": original_bytes,
            "truncated": truncated,
            "git_in_repo": git_in_repo,
            "git_scope": str(git_scope_dir),
            "diff_bytes": len(gd_out.encode("utf-8")),
            "untracked_count": untracked_count,
            "check_rc": c_rc,
            "lint_rc": l_rc,
            "test_rc": t_rc,
            "test_skipped": skip_tests,
        },
        0,
    )


def run_callers(
    sym: str,
    cwd: Path,
    *,
    kind: str | None = None,
    timeout: float = 30.0,
    db: str | None = None,
    slot: str | None = None,
    store_branch: str | None = None,
    show_all: bool = False,
) -> tuple[dict, int]:
    """Query reverse references/callers via `blood show --callers --json`."""
    if not sym.strip() or sym.strip().startswith("-"):
        return {"ok": False, "error": "invalid_symbol", "message": f"invalid symbol name: {sym!r}"}, 2
    blood_bin = locate_blood()
    if blood_bin is None:
        return {"ok": False, "error": "missing_blood", "message": "blood CLI not found"}, 1
    cmd = [str(blood_bin)]
    if db:
        cmd.extend(["--db", db])
    if slot:
        cmd.extend(["--slot", slot])
    if store_branch:
        cmd.extend(["--store-branch", store_branch])
    cmd.extend(["show", "--callers"])
    if show_all:
        cmd.append("--all")
    if kind:
        cmd.extend(["--kind", kind])
    cmd.extend(["--json", "--", sym])
    rc, out, err = run_capture(cmd, cwd=cwd, timeout=timeout)
    if rc == 124:
        return {"ok": False, "error": "timeout", "message": f"blood show --callers timed out after {timeout}s"}, 1
    if out.strip():
        try:
            parsed = json.loads(out)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            return parsed, (0 if rc == 0 else rc)
    msg = (err or out).strip() or f"blood show --callers exited {rc}"
    return {"ok": False, "error": "callers_failed", "message": msg}, (rc or 1)


def format_env(data: dict) -> str:
    b = data["blood"]
    bd = data.get("blood_dev") or {}
    m = data["manifest"]
    c = data["clang"]
    lp = data["linux_perf"]
    tools = data["host_tools"]
    present = [k for k, v in tools.items() if v]
    missing = [k for k, v in tools.items() if not v]
    lines = [
        f"Blood: {b['raw_version'] or 'not found'} ({b['path'] or 'missing'})",
        f"Blood-dev: {bd.get('raw_version') or 'not found'} ({bd.get('path') or 'missing'})",
        f"Share: {b['share_dir'] or 'missing'} (std.sig={'yes' if b['std_sig'] else 'no'}, pkg.sig={'yes' if b['pkg_sig'] else 'no'})",
        f"Manifest: {m['path'] or 'none'} (pin={m['toolchain_pin'] or 'none'}, blood-lint.json={'yes' if m['has_blood_lint'] else 'no'}"
        + (", compiler_repo=yes" if m.get("is_compiler_repo") else "")
        + ")",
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
    skill_ver = data.get("share_skill_version") or "unknown"
    skew_note = " (SKEW)" if data.get("share_version_skew") else ""
    lines = [
        f"Blood {data['version'] or 'unknown'} live catalog (share/skill={skill_ver}{skew_note}):",
        f"- CLI verbs ({len(data['verbs'])}, {total_flags} verb-flag entries): {', '.join(data['verbs'])}",
        f"- Rewrite passes ({len(data.get('rewrite_passes') or [])}): {', '.join(data.get('rewrite_passes') or []) or 'none'}",
        f"- Guide topics ({len(data['topics'])}): {', '.join(t['id'] for t in data['topics'])}",
        f"- First-party pkg categories ({len(data['pkg_categories'])}, {data['pkg_count']} entries): {', '.join(data['pkg_categories'])}",
        f"- Indexed namespaces: std={len(data['std_namespaces'])} (std.sig={'yes' if data['has_std_sig'] else 'no'}), pkg={len(data['pkg_namespaces'])} (pkg.sig={'yes' if data['has_pkg_sig'] else 'no'})",
    ]
    if data.get("warnings"):
        lines.append(f"- Warnings ({len(data['warnings'])}):")
        for w in data["warnings"]:
            lines.append(f"  * {w}")
    return "\n".join(lines)


def format_sig(data: dict) -> str:
    if data.get("error"):
        return f"error: {data['error']}"
    ver = f" (v{data['version']})" if data.get("version") else ""
    lines = [f"Signature lookup{ver}:"]
    for item in data.get("results") or []:
        query = item["query"]
        matches = item.get("matches") or []
        if matches:
            src = item.get("source") or "?"
            lines.append(f"\n[{src}] {query} ({len(matches)})")
            for sig_line in matches:
                lines.append(f"  {sig_line}")
            if item.get("truncated"):
                lines.append(
                    f"  (showing {len(matches)} of {item.get('total_matches')}; pass --limit N for more)"
                )
        elif item.get("candidates"):
            cands = ", ".join(item["candidates"])
            lines.append(f"\n[missing] {query}")
            lines.append(f"  (ambiguous in std.sig/pkg.sig; candidates: {cands})")
        else:
            lines.append(f"\n[missing] {query}")
            lines.append("  (not found in std.sig/pkg.sig)")
    if data.get("warnings"):
        lines.append("\n[warnings]")
        for w in data["warnings"]:
            lines.append(f"  * {w}")
    return "\n".join(lines)


def format_search(data: dict) -> str:
    if "error" in data:
        return f"error: {data['error']}"
    lines = [f"Search '{data['query']}' (scope={data['scope']}):"]
    if data.get("partial"):
        tok_count = data.get("partial_token_count") or len(_distinct_token_specs(_raw_query_tokens(data.get("query", ""))))
        matched_toks = data.get("partial_matched_tokens") or []
        tok_note = f" (matched: {', '.join(matched_toks)})" if matched_toks else ""
        lines.append(
            f"  [partial match — no single line matched all {tok_count} tokens; showing best matches]{tok_note}"
        )
    has_hits = False
    for key in _SEARCH_HIT_KEYS:
        hits = data.get(key) or []
        if hits:
            has_hits = True
            lines.append(f"\n[{key}] ({len(hits)})")
            for h in hits:
                lines.append(f"  {h}")
    if not has_hits:
        lines.append("  (no hits)")
    if data.get("warnings"):
        lines.append("\n[warnings]")
        for w in data["warnings"]:
            lines.append(f"  * {w}")
    return "\n".join(lines)


def format_doctor(data: dict) -> str:
    b = data["blood"]
    bd = data.get("blood_dev") or {}
    m = data["manifest"]
    g = data["git"]
    deps = data["toolchain_deps"]
    lp = data["linux_perf"]
    daemon_info = data["blood_daemon"]
    if daemon_info.get("removed"):
        daemon_text = (
            f"{daemon_info['value']} (removed in 0.0.26, ignored)"
            if daemon_info["value"]
            else "removed in 0.0.26 (ignored)"
        )
    else:
        daemon_text = daemon_info["value"] or "unset"
    lines = [
        f"Doctor: {'OK' if data['ok'] else 'FAIL'} ({data['cwd']})",
        f"- Blood: {b['raw_version'] or 'missing'} ({b['path'] or 'not found'})",
        f"- Blood-dev: {bd.get('raw_version') or 'missing'} ({bd.get('path') or 'not found'})",
        f"- Share skill version: {data.get('share_skill_version') or 'unknown'}"
        + (" (SKEW)" if data.get("share_version_skew") else ""),
        f"- Rewrite passes ({len(data.get('rewrite_passes') or [])}): {', '.join(data.get('rewrite_passes') or []) or 'none'}",
        f"- Manifest: {m['path'] or 'none'} (pin={m['toolchain_pin'] or 'none'}, status={m['pin_status']})",
        f"- Git: in_repo={g['in_repo']} dirty={g['dirty_count']} untracked={g['untracked_count']} rewrite_apply_blocked={g['rewrite_apply_blocked']}",
        f"- BLOOD_DAEMON: {daemon_text}",
        f"- Deps: clang={'ok' if deps['clang']['ok'] else 'missing/old/unknown'} ld.lld={'ok' if deps['ld_lld']['ok'] else 'missing'} wasm-ld={'ok' if deps['wasm_ld']['ok'] else 'missing'} llvm-profdata={'ok' if deps['llvm_profdata']['ok'] else 'missing'}",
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
    if data.get("tips"):
        lines.append(f"- Tips ({len(data['tips'])}):")
        for t in data["tips"]:
            lines.append(f"  * {t}")
    return "\n".join(lines)


def format_examples(data: dict) -> str:
    if not data.get("ok"):
        avail = data.get("available")
        suffix = f" (available: {', '.join(avail)})" if avail else ""
        lines = [f"Examples '{data.get('query', '')}': {data.get('error') or 'no matches'}{suffix}"]
    else:
        mode = data.get("mode")
        if mode == "list":
            lines = [f"Live Blood examples ({data['count']}):"]
            for ex in data.get("examples") or []:
                summ = f" — {ex['summary']}" if ex.get("summary") else ""
                lines.append(f"  {ex['name']}{summ}")
        elif mode == "show":
            hdr = f"Example `{data['file']}` ({data['path']}, {data['total_lines']} lines):"
            if data.get("truncated"):
                lim = data.get("limit")
                if isinstance(lim, int) and lim >= 400:
                    hdr += " [truncated at 400-line cap]"
                else:
                    hdr += " [truncated; raise --limit to view more]"
            lines = [hdr, data.get("content", "")]
        else:
            lines = [f"Example search '{data.get('query', '')}' ({data.get('count', 0)} hit(s)):"]
            for m in data.get("matches") or []:
                lines.append(f"  {m}")
    if data.get("warnings"):
        lines.append("[warnings]")
        for w in data["warnings"]:
            lines.append(f"  * {w}")
    return "\n".join(lines)


def format_explain(data: dict) -> str:
    if not data.get("ok"):
        return f"Explain '{data.get('query', '')}': {data.get('error') or data.get('hint') or 'no matches'}"
    if data.get("mode") == "list":
        lines = [f"Indexed Blood diagnostic codes ({data['count']}):"]
        for kind, codes in (data.get("by_kind") or {}).items():
            lines.append(f"- {kind} ({len(codes)}): {', '.join(codes)}")
        return "\n".join(lines)
    lines = [f"Explain '{data['query']}' ({data['count']} match(es)):"]
    for m in data["matches"]:
        lines.append(f"- [{m['kind']}] `{m['code']}` ({m['source']}):")
        lines.append(f"  When: {m['summary']}")
        if m["fix"] != m["summary"]:
            lines.append(f"  Fix:  {m['fix']}")
    return "\n".join(lines)


def format_health(data: dict) -> str:
    if not data.get("ok"):
        errs = "; ".join(data.get("errors") or [data.get("error") or "health check failed"])
        return f"Health: FAIL ({data.get('cwd', '.')}) — {errs}"
    lint = data["lint"]
    bench_dead = lint.get("bench_dead_count") or 0
    dead_str = f"{lint['dead_count']} (bench={bench_dead})" if bench_dead else str(lint["dead_count"])
    lines = [
        f"Health: OK ({data['cwd']})",
        f"- Lint: errors={lint['errors']} warnings={lint['warnings']} advice={lint['advice']} dead={dead_str} test_only={lint['test_only_count']}",
        f"- Dependency cycles ({data['cycle_count']}): {data['cycles'] or 'none'}",
    ]
    for metric, defs in data["hotspots"].items():
        if defs:
            top = ", ".join(
                f"{d['name']}({metric}={d.get(metric)})"
                if d.get(metric) is not None
                else str(d["name"])
                for d in defs[:5]
            )
            lines.append(f"- Hotspots[{metric}]: {top}")
    for metric, items in data["smells"].items():
        if items:
            formatted_items: list[str] = []
            for it in items[:5]:
                if "module" in it:
                    if metric == "shallow":
                        formatted_items.append(
                            f"{it['module']}(defs={it.get('defs')},pub={it.get('pub')},test_only={it.get('test_only')})"
                        )
                    elif metric == "wrapper_ratio":
                        w = it.get("wrappers")
                        d = it.get("defs")
                        if isinstance(w, int) and isinstance(d, int) and d > 0:
                            formatted_items.append(f"{it['module']}(wrappers={w}/{d}={w / d:.2f})")
                        else:
                            formatted_items.append(f"{it['module']}(wrappers={w},defs={d})")
                    else:
                        formatted_items.append(f"{it['module']}(max_cc={it.get('max_cc')})")
                else:
                    formatted_items.append(f"{it.get('name')}(cc={it.get('cc')})")
            lines.append(f"- Smells[{metric}]: {', '.join(formatted_items)}")
    if lint["dead_sample"]:
        dead_names = ", ".join(
            str(d.get("name") or d) if isinstance(d, dict) else str(d) for d in lint["dead_sample"][:8]
        )
        lines.append(f"- Dead sample: {dead_names}")
    return "\n".join(lines)


def format_check_wasm(data: dict) -> str:
    status = "OK" if data.get("ok") else "FAIL"
    budget_parts: list[str] = []
    if data.get("max_bytes") is not None:
        budget_parts.append(f"max_raw={data['max_bytes']}")
    if data.get("max_gzip_bytes") is not None:
        budget_parts.append(f"max_gzip={data['max_gzip_bytes']}")
    budget_s = f" [{', '.join(budget_parts)}]" if budget_parts else ""
    lines = [
        f"Wasm: {status} ({data.get('path', '')})",
        f"- Size: raw={data.get('raw_bytes', 0)} bytes, gzip={data.get('gzip_bytes', 0)} bytes{budget_s}",
        f"- Code: {data.get('code_section_bytes', 0)} bytes, functions={data.get('code_function_count', 0)}",
    ]
    mem = data.get("memory")
    if isinstance(mem, dict):
        mx = mem.get("max_pages")
        mx_s = str(mx) if mx is not None else "unbounded"
        tags = []
        if mem.get("imported"):
            tags.append("imported")
        if mem.get("shared"):
            tags.append("shared")
        if mem.get("memory64"):
            tags.append("mem64")
        tag_s = f" ({', '.join(tags)})" if tags else ""
        lines.append(f"- Memory: min={mem.get('min_pages')} max={mx_s} pages{tag_s}")
    if data.get("start_func") is not None:
        lines.append(f"- Start func: {data['start_func']}")
    custom = data.get("custom_sections") or []
    if custom:
        lines.append(
            f"- Custom sections ({len(custom)}): "
            + ", ".join(f"{c['name']}({c['bytes']}B)" for c in custom[:10])
        )
    lines.extend(
        [
            f"- Imports ({data.get('import_count', 0)}): "
            + (", ".join(f"{i['module']}.{i['name']}:{i['kind']}" for i in (data.get("imports") or [])[:10]) or "none"),
            f"- Exports ({data.get('export_count', 0)}): "
            + (", ".join(f"{e['name']}:{e['kind']}" for e in (data.get("exports") or [])[:15]) or "none"),
        ]
    )
    if data.get("missing_exports"):
        lines.append(f"- Missing exports: {', '.join(data['missing_exports'])}")
    if data.get("error"):
        lines.append(f"- Error: {data['error']}")
    return "\n".join(lines)


def format_callers(data: dict, *, limit: int = 15) -> str:
    if data.get("ok") is False or "error" in data:
        return f"Callers: {data.get('error') or 'error'} — {data.get('message') or 'failed'}"
    callers = data.get("callers") if isinstance(data.get("callers"), list) else []
    count = data.get("count", len(callers))
    lines = [f"Callers of {data.get('target')} (edges={data.get('edges')}, count={count}):"]
    for c in callers[:limit]:
        if not isinstance(c, dict):
            continue
        lines.append(f"  [{c.get('kind', '?')}] {c.get('name', '?')} ({c.get('file', '?')}:{c.get('line', '?')})")
    if len(callers) > limit:
        lines.append(f"  (+{len(callers) - limit} more)")
    return "\n".join(lines)


def format_lsp(data: dict) -> str:
    action = data.get("action", "")
    if not data.get("ok"):
        return f"LSP {action}: {data.get('error') or 'no result'}"
    if action == "capabilities":
        info = data.get("server_info") if isinstance(data.get("server_info"), dict) else {}
        caps = data.get("capabilities") if isinstance(data.get("capabilities"), dict) else {}
        name = info.get("name") or "unknown"
        ver = info.get("version") or "unknown"
        providers = sorted(k for k, v in caps.items() if k.endswith("Provider") and v)
        sync = caps.get("textDocumentSync")
        return "\n".join(
            [
                f"LSP capabilities: {name} {ver}",
                f"- positionEncoding: {caps.get('positionEncoding') or 'default'}",
                f"- textDocumentSync: {json.dumps(sync) if isinstance(sync, dict) else sync}",
                f"- providers ({len(providers)}): {', '.join(providers) or 'none'}",
            ]
        )
    if action == "hover":
        return f"Hover {data['file']}:{data['line']}:{data['col']}:\n{data['hover']}"
    if action == "def":
        lines = [f"Definition {data['file']}:{data['line']}:{data['col']}:"]
        for loc in data.get("locations") or []:
            lines.append(f"  {loc['file']}:{loc['line']}:{loc['col']}")
        return "\n".join(lines)
    if action == "doc-symbols":
        lines = [f"Document symbols ({data['total']}) in {data['file']}:"]
        for s in data.get("symbols") or []:
            detail = f" — {s['detail']}" if s.get("detail") else ""
            lines.append(f"  L{s['line']}: [{s['kind']}] {s['name']}{detail}")
        return "\n".join(lines)
    if action == "diagnostics":
        lines = [
            f"Diagnostics ({data['count']}: {data['error_count']} error(s), {data['warning_count']} warning(s)) in {data['file']}:"
        ]
        for d in data.get("diagnostics") or []:
            code_s = f" [{d['code']}]" if d.get("code") else ""
            src_s = f" ({d['source']})" if d.get("source") else ""
            lines.append(f"  L{d['line']}:{d['col']} {d['severity']}{code_s}{src_s}: {d['message']}")
        other_diags = data.get("other_diagnostics") or []
        if other_diags:
            lines.append(f"Other file diagnostics ({len(other_diags)}):")
            for d in other_diags:
                code_s = f" [{d['code']}]" if d.get("code") else ""
                src_s = f" ({d['source']})" if d.get("source") else ""
                lines.append(f"  {d.get('file', '')}:{d['line']}:{d['col']} {d['severity']}{code_s}{src_s}: {d['message']}")
        hints = data.get("hints") or []
        if hints:
            lines.append("- Hints:")
            for h in hints:
                lines.append(f"  * `{h['code']}`: {h['fix']}")
        return "\n".join(lines)
    if action == "folding":
        lines = [f"Folding ranges ({data['total']}) in {data['file']}:"]
        for r in data.get("ranges") or []:
            kind_s = f" [{r['kind']}]" if r.get("kind") else ""
            lines.append(f"  L{r['start_line']}-L{r['end_line']}{kind_s}")
        return "\n".join(lines)
    if action == "ws-symbols":
        lines = [f"Workspace symbols matching {data['query']!r} ({data['total']}):"]
        for s in data.get("symbols") or []:
            name = str(s.get("name") or "")
            raw_cont = str(s.get("container") or "")
            cont = f"{raw_cont}." if (raw_cont and not name.startswith(raw_cont + ".")) else ""
            lines.append(f"  [{s['kind']}] {cont}{name} ({s['file']}:{s['line']}:{s['col']})")
        return "\n".join(lines)
    return json.dumps(data, indent=2)


def format_gate(data: dict) -> str:
    status = "OK" if data["ok"] else f"FAIL ({data['stage_failed']})"
    lines = [f"Gate: {status} ({data['cwd']})"]
    for name, st in data["steps"].items():
        if st.get("skipped"):
            lines.append(f"- {name}: skipped")
            continue
        extras = [f"rc={st['rc']}", f"{st['elapsed_ms']}ms"]
        if name == "check":
            extras.append(f"diags={st.get('diag_count', 0)}")
        elif name == "test":
            summ = st.get("summary")
            if isinstance(summ, dict):
                extras.append(
                    f"passed={summ.get('passed', 0)}/{summ.get('executed', 0)} "
                    f"failed={summ.get('failed', 0)} skipped={summ.get('skipped', 0)} refused={summ.get('refused', 0)}"
                )
        elif name == "lint":
            extras.append(
                f"errors={st.get('errors', 0)} warnings={st.get('warnings', 0)} "
                f"advice={st.get('advice', 0)} dead={st.get('dead_count', 0)}"
            )
        lines.append(f"- {name}: {'ok' if st['ok'] else 'FAIL'} ({', '.join(extras)})")
    diags = data.get("diags") or []
    cap = 20
    for d in diags[:cap]:
        lines.append(f"  {d}")
    if len(diags) > cap:
        lines.append(f"  (+{len(diags) - cap} more)")
    hints = data.get("hints") or []
    if hints:
        lines.append("- Hints:")
        for h in hints:
            lines.append(f"  * `{h['code']}`: {h['fix']}")
    if data["next_cmd"]:
        lines.append(f"- Next: `{data['next_cmd']}`")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Live Blood toolchain capability probe & index search")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--env", action="store_true", help="Inspect Blood toolchain (+ blood-dev), nearest manifest, BLOOD_* env, and host tools")
    mode.add_argument("--catalog", action="store_true", help="Summarize live verbs, flags, guide topics, pkg categories, and std/pkg indexes")
    mode.add_argument("--search", metavar="TERM", help="Multi-token ranked search (use --search=--flag for leading dashes)")
    mode.add_argument("--sig", nargs="+", metavar="SYM", help="Zero-store instant untruncated signature lookup from live std.sig and pkg.sig")
    mode.add_argument("--examples", nargs="?", const="", metavar="QUERY", help="List, inspect by name, or search live share/skill/examples/*.blood")
    mode.add_argument("--explain", nargs="?", const="", metavar="CODE_OR_DIAG", help="List all indexed codes, or decode a Blood error code, runtime trap, CLI refusal, or diagnostic line")
    mode.add_argument("--doctor", action="store_true", help="Run single fast preflight check and report actionable warnings")
    mode.add_argument("--gate", action="store_true", help="Run check -> test -> lint gate with live inline hints (fails loudly on test exit 2)")
    mode.add_argument("--health", action="store_true", help="Run workspace architecture health (map --hotspots --smells --deps + lint --dead)")
    mode.add_argument("--lsp", choices=("hover", "def", "definition", "doc-symbols", "ws-symbols", "diagnostics", "folding", "capabilities"), help="One-shot zero-daemon `blood lsp` query")
    mode.add_argument("--callers", metavar="SYM", help="Query reverse references/callers via `blood show --callers --json`")
    mode.add_argument("--check-wasm", metavar="PATH", help="Structurally verify a Wasm binary's sections, indices, code bodies, imports, exports, and sizes")
    mode.add_argument("--review-pack", action="store_true", help="Write git status/diff and check/lint/test outputs")
    parser.add_argument("--scope", choices=("all", "cli", "guide", "std", "pkg", "refs", "examples"), default="all")
    parser.add_argument("--deep-guides", action="store_true", help="Search full bodies of all `blood guide <topic>` outputs and upstream refs/migrations")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--timeout", type=float, default=None, help="Timeout in seconds for --gate/--review-pack/--health/--lsp/--callers (defaults: 180/180/30/10/30)")
    parser.add_argument("--no-cache", action="store_true", help="Bypass toolchain-fingerprinted probe cache")
    parser.add_argument("--cwd", default=".")
    parser.add_argument("--file", metavar="PATH", help="Target .blood file for --lsp hover|def|doc-symbols|diagnostics|folding (optional seed file for ws-symbols)")
    parser.add_argument("--overlay", metavar="PATH", help="Unsaved buffer file path for --lsp (sends full-sync textDocument/didChange after didOpen)")
    parser.add_argument("--line", type=int, help="1-based line number for --lsp hover|def")
    parser.add_argument("--col", type=int, help="1-based column number for --lsp hover|def")
    parser.add_argument("--query", default="", help="Symbol filter string for --lsp ws-symbols")
    parser.add_argument("--kind", choices=("calls", "types", "traits", "impls", "all"), default=None, help="Edge kind filter for --callers")
    parser.add_argument("--all", dest="show_all", action="store_true", help="Pass --all to `blood show --callers`")
    parser.add_argument("--include-deps", action="store_true", help="Include vendored `.blood/pkgs/` entries in --health")
    parser.add_argument("--entry", action="append", default=[], metavar="NAME", help="Pass --entry NAME to `blood lint --dead` in --gate/--health (repeatable)")
    parser.add_argument("--offline", action="store_true", help="Pass --offline to `blood check`/`test` in --gate/--review-pack")
    parser.add_argument("--db", metavar="DIR", help="Pass --db DIR to store-backed `blood` commands in --gate/--health/--review-pack/--callers")
    parser.add_argument("--slot", metavar="NAME", help="Pass --slot NAME to store-backed `blood` commands in --gate/--health/--review-pack/--callers")
    parser.add_argument("--store-branch", metavar="NAME", help="Pass --store-branch NAME to non-test `blood` commands in --gate/--health/--review-pack/--callers")
    parser.add_argument("--engine", choices=("vm", "native"), default=None, help="Pass --engine vm|native to `blood test` in --gate")
    parser.add_argument("--zero-imports", action="store_true", help="Fail --check-wasm if the Wasm module declares any imports")
    parser.add_argument("--require-export", action="append", default=[], metavar="SYM", help="Require export symbol in --check-wasm (repeatable)")
    parser.add_argument("--max-bytes", type=int, default=None, metavar="N", help="Fail --check-wasm if raw byte size exceeds N")
    parser.add_argument("--max-gzip-bytes", type=int, default=None, metavar="N", help="Fail --check-wasm if gzip byte size exceeds N")
    parser.add_argument("--k", action="append", default=[], metavar="SUBSTR", help="Filter tests by substring in --gate (repeatable)")
    parser.add_argument("--all-reaching", action="store_true", help="Pass --all-reaching to `blood test` in --gate")
    parser.add_argument("--all-errors", action="store_true", help="Pass --all-errors to `blood check/test/lint` in --gate")
    parser.add_argument("--frozen", action="store_true", help="Pass --frozen to `blood check/test/lint` in --gate")
    parser.add_argument("--read-only-store", action="store_true", help="Pass --read-only-store to `blood check/test/lint` in --gate")
    parser.add_argument("--release", action="store_true", help="Pass --release to `blood test` in --gate")
    parser.add_argument("--keep-going", action="store_true", help="Run `blood lint` even if `blood test` fails in --gate")
    parser.add_argument("--skip-tests", action="store_true", help="Skip `blood test` in --gate or --review-pack")
    parser.add_argument("--dead", action="store_true", help="Pass --dead to `blood lint` in --gate")
    parser.add_argument("--base", metavar="REF", help="Git base ref or A..B / A...B range for --review-pack (default: HEAD)")
    parser.add_argument("--out", metavar="PATH", help="Output path for --review-pack (default: sibling review-packs/ dir)")
    parser.add_argument("--max-pack-bytes", type=int, default=_DEFAULT_MAX_PACK_BYTES, metavar="N", help="Max UTF-8 byte size for --review-pack (default: 524288)")
    parser.add_argument("--full-work", action="store_true", help="Keep full verbose `work:{...}` counters from `blood --json check` in --review-pack")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    if args.timeout is not None and (not math.isfinite(args.timeout) or args.timeout <= 0):
        parser.error("--timeout must be a positive finite number")
    if args.max_bytes is not None and args.max_bytes <= 0:
        parser.error("--max-bytes must be a positive integer")
    if args.max_gzip_bytes is not None and args.max_gzip_bytes <= 0:
        parser.error("--max-gzip-bytes must be a positive integer")
    if args.max_pack_bytes <= 0:
        parser.error("--max-pack-bytes must be a positive integer")

    gate_timeout = args.timeout if args.timeout is not None else 180.0
    review_timeout = args.timeout if args.timeout is not None else 180.0
    health_timeout = args.timeout if args.timeout is not None else 30.0
    lsp_timeout = args.timeout if args.timeout is not None else 10.0
    callers_timeout = args.timeout if args.timeout is not None else 30.0

    raw_limit = (
        args.limit
        if args.limit is not None
        else (120 if args.examples is not None else (12 if args.sig is not None else 15))
    )
    limit = max(1, min(raw_limit, 400 if args.examples is not None else 200))
    cwd = Path(args.cwd).resolve()
    exit_code = 0
    if args.env:
        data = inspect_env(cwd)
        text = format_env(data)
    elif args.catalog:
        data = build_catalog(cwd=cwd, no_cache=args.no_cache)
        text = format_catalog(data)
        exit_code = 1 if "error" in data else 0
    elif args.sig is not None:
        data, exit_code = run_sig(args.sig, cwd=cwd, limit=limit)
        text = format_sig(data)
    elif args.examples is not None:
        data, exit_code = run_examples(args.examples, cwd=cwd, limit=limit)
        text = format_examples(data)
    elif args.explain is not None:
        data, exit_code = run_explain(args.explain, cwd=cwd, limit=limit, no_cache=args.no_cache)
        text = format_explain(data)
    elif args.doctor:
        data = run_doctor(cwd)
        text = format_doctor(data)
        exit_code = 0 if data["ok"] else 1
    elif args.health:
        data, exit_code = run_health(
            cwd,
            limit=limit,
            timeout=health_timeout,
            include_deps=args.include_deps,
            db=args.db,
            slot=args.slot,
            store_branch=args.store_branch,
            entries=args.entry,
        )
        text = format_health(data)
    elif args.check_wasm is not None:
        wpath = Path(args.check_wasm).expanduser()
        if not wpath.is_absolute():
            wpath = cwd / wpath
        data, exit_code = run_check_wasm(
            wpath,
            zero_imports=args.zero_imports,
            require_exports=args.require_export,
            max_bytes=args.max_bytes,
            max_gzip_bytes=args.max_gzip_bytes,
        )
        text = format_check_wasm(data)
    elif args.callers is not None:
        data, exit_code = run_callers(
            args.callers,
            cwd=cwd,
            kind=args.kind,
            timeout=callers_timeout,
            db=args.db,
            slot=args.slot,
            store_branch=args.store_branch,
            show_all=args.show_all,
        )
        text = format_callers(data, limit=limit)
    elif args.lsp:
        data, exit_code = run_lsp_query(
            args.lsp,
            cwd=cwd,
            file_path=Path(args.file) if args.file else None,
            overlay_path=Path(args.overlay) if args.overlay else None,
            line=args.line,
            col=args.col,
            query=args.query,
            limit=limit,
            timeout=lsp_timeout,
            no_cache=args.no_cache,
        )
        text = format_lsp(data)
    elif args.gate:
        data, exit_code = run_gate(
            cwd,
            skip_tests=args.skip_tests,
            k_filters=args.k,
            all_reaching=args.all_reaching,
            dead=args.dead,
            timeout=gate_timeout,
            all_errors=args.all_errors,
            frozen=args.frozen,
            read_only_store=args.read_only_store,
            release=args.release,
            keep_going=args.keep_going,
            no_cache=args.no_cache,
            offline=args.offline,
            db=args.db,
            slot=args.slot,
            store_branch=args.store_branch,
            engine=args.engine,
            entries=args.entry,
        )
        text = format_gate(data)
    elif args.review_pack:
        data, exit_code = run_review_pack(
            cwd,
            out_path=Path(args.out) if args.out else None,
            skip_tests=args.skip_tests,
            base_ref=args.base,
            timeout=review_timeout,
            max_pack_bytes=args.max_pack_bytes,
            full_work=args.full_work,
            offline=args.offline,
            db=args.db,
            slot=args.slot,
            store_branch=args.store_branch,
        )
        if data.get("ok"):
            trunc_s = ", truncated=true" if data.get("truncated") else ""
            text = f"{data['path']} (gate_ok={'true' if data.get('gate_ok') else 'false'}{trunc_s})"
        else:
            text = f"error: {data.get('error', 'review-pack failed')}"
    else:
        data = run_search(args.search, args.scope, limit, deep_guides=args.deep_guides, cwd=cwd, no_cache=args.no_cache)
        text = format_search(data)
        exit_code = 1 if ("error" in data or data.get("missing_requested_scope")) else 0

    if args.json:
        print(json.dumps(data, indent=2))
    else:
        sys.stdout.buffer.write((text + "\n").encode("utf-8", errors="replace"))
        sys.stdout.buffer.flush()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Deterministic stdlib-only cross-OS verifier for the agy-blood plugin (v0.0.28-0.12.0)."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "hooks"))
sys.path.insert(0, str(ROOT / "tests"))
import audit_coverage  # noqa: E402
import blood_finish_check  # noqa: E402
import blood_guard  # noqa: E402
import blood_probe  # noqa: E402
import blood_session  # noqa: E402


def _load_eval_module(mod_name: str, rel_path: str):
    """Load evals/*.py without writing __pycache__ bytecode inside evals/."""
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod

ALLOWED_PLUGIN_KEYS = {
    "name",
    "description",
    "logo",
    "suggestedPrompts",
    "displayName",
    "version",
    "author",
    "homepage",
    "repository",
    "disabled",
}
HOOK_SCRIPT_SESSION = ROOT / "hooks" / "blood_session.py"
HOOK_SCRIPT_STOP = ROOT / "hooks" / "blood_finish_check.py"
HOOK_SCRIPT_GUARD = ROOT / "hooks" / "blood_guard.py"


def _strip_yaml_quotes(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        inner = s[1:-1]
        if s[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\\\", "\\")
        else:
            inner = inner.replace("''", "'")
        return inner
    return s


def parse_frontmatter(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{path}: missing YAML frontmatter"
    end = text.index("\n---\n", 4)
    lines = text[4:end].splitlines()
    meta: dict[str, str] = {}
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or line[0] in (" ", "\t"):
            i += 1
            continue
        if ":" not in line:
            i += 1
            continue
        k, raw_v = line.split(":", 1)
        key = k.strip()
        val = raw_v.strip()
        if val in (">", ">-", "|", "|-"):
            fold = val.startswith(">")
            block: list[str] = []
            i += 1
            while i < len(lines) and (not lines[i].strip() or lines[i][0] in (" ", "\t")):
                block.append(lines[i].strip())
                i += 1
            if fold:
                meta[key] = " ".join(part for part in block if part)
            else:
                meta[key] = "\n".join(block).strip("\n")
            continue
        meta[key] = _strip_yaml_quotes(val)
        i += 1
    return meta


def _with_win_sys_env(env: dict[str, str]) -> dict[str, str]:
    """Preserve essential Windows runtime vars so .cmd stubs and CreateProcessW work in stripped envs."""
    if os.name == "nt":
        for key in ("SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "SYSTEMDRIVE", "TEMP", "TMP", "NUMBER_OF_PROCESSORS"):
            if key not in env and key in os.environ:
                env[key] = os.environ[key]
    return env


class _IsolatedCacheTestCase(unittest.TestCase):
    """Redirect XDG_CACHE_HOME/LOCALAPPDATA to a private temp dir so fake-bin tests never pollute ~/.cache."""

    def setUp(self) -> None:
        super().setUp()
        self._cache_tmp = tempfile.TemporaryDirectory()
        self._cache_root = Path(self._cache_tmp.name)
        self._cache_xdg = self._cache_root / "xdg"
        self._cache_xdg.mkdir(mode=0o700, exist_ok=True)
        self._cache_pd = self._cache_root / "pd"
        self._cache_pd.mkdir(mode=0o700, exist_ok=True)
        self._saved_cache_env = {
            k: os.environ.get(k) for k in ("PLUGIN_DATA", "XDG_CACHE_HOME", "LOCALAPPDATA")
        }
        os.environ["XDG_CACHE_HOME"] = str(self._cache_xdg)
        os.environ.pop("PLUGIN_DATA", None)
        if os.name == "nt":
            os.environ["LOCALAPPDATA"] = str(self._cache_pd)

    def tearDown(self) -> None:
        for k, v in self._saved_cache_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._cache_tmp.cleanup()
        super().tearDown()

    def _iso_env(self, env: dict[str, str]) -> dict[str, str]:
        out = _with_win_sys_env(dict(env))
        out["XDG_CACHE_HOME"] = str(self._cache_xdg)
        out.pop("PLUGIN_DATA", None)
        if os.name == "nt":
            out["LOCALAPPDATA"] = str(self._cache_pd)
        return out


def run_hook(
    script: Path,
    raw_input: dict | str,
    env_extra: dict[str, str] | None = None,
    *,
    env_unset: tuple[str, ...] = (),
) -> dict:
    env = os.environ.copy()
    for key in env_unset:
        env.pop(key, None)
    if env_extra:
        env.update(env_extra)
    stdin_text = raw_input if isinstance(raw_input, str) else json.dumps(raw_input)
    proc = subprocess.run(
        [sys.executable, str(script)],
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=15,
        check=True,
    )
    assert proc.stderr == "", f"unexpected stderr from {script.name}: {proc.stderr!r}"
    data = json.loads(proc.stdout)
    assert isinstance(data, dict), f"expected JSON object, got {type(data)}"
    return data


def path_with(bindir: Path, include_git: bool = True) -> str:
    """Build a cross-OS PATH with bindir first and git's directory (if requested)."""
    parts = [str(bindir)]
    if include_git:
        git_path = shutil.which("git")
        if git_path:
            git_dir = str(Path(git_path).resolve().parent)
            if git_dir not in parts:
                parts.append(git_dir)
    if os.name == "nt":
        sysroot = os.environ.get("SystemRoot")
        if sysroot:
            parts.append(str(Path(sysroot) / "System32"))
    return os.pathsep.join(parts)


def make_py_stub(bindir: Path, name: str, py_body: str) -> Path:
    """Create a cross-OS stub executable backed by Python (POSIX wrapper or Windows .cmd)."""
    bindir.mkdir(parents=True, exist_ok=True)
    py_file = bindir / f"_{name}_stub.py"
    py_file.write_text(py_body + "\n", encoding="utf-8", newline="\n")
    if os.name == "nt":
        cmd_file = bindir / f"{name}.cmd"
        cmd_file.write_text(
            f'@echo off\r\n"{sys.executable}" "{py_file}" %*\r\n',
            encoding="utf-8",
        )
        return cmd_file
    wrapper = bindir / name
    wrapper.write_text(
        f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(py_file))} \"$@\"\n",
        encoding="utf-8",
        newline="\n",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
    return wrapper


def missing_blood_env(tmp_dir: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("LOCALAPPDATA", "BLOOD_CC", "BLOOD_DAEMON")}
    nohome = tmp_dir / "nohome"
    env["HOME"] = str(nohome)
    env["USERPROFILE"] = str(nohome)
    env["PATH"] = str(tmp_dir / "no_such_bin")
    return env


def init_git_repo(ws: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=str(ws), check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(ws), check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(ws), check=True)


class TestManifestAndDocs(unittest.TestCase):
    def test_plugin_json_strict_keys_version_and_svg(self) -> None:
        manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        unknown = set(manifest) - ALLOWED_PLUGIN_KEYS
        self.assertEqual(unknown, set(), f"unknown plugin.json keys: {unknown}")
        self.assertEqual(manifest["name"], "agy-blood")
        self.assertEqual(manifest["version"], "0.0.28-0.12.0")
        tasks_ver = json.loads((ROOT / "evals" / "tasks.json").read_text(encoding="utf-8"))["toolchain"]
        self.assertTrue(
            manifest["version"].startswith(f"{tasks_ver}-"),
            f"plugin version {manifest['version']!r} must start with Blood version {tasks_ver}-",
        )
        logo_rel = manifest["logo"]
        self.assertIsInstance(logo_rel, str)
        self.assertFalse(Path(logo_rel).is_absolute(), f"logo must be relative: {logo_rel}")
        self.assertNotIn("..", Path(logo_rel).parts, f"logo must not traverse upward: {logo_rel}")
        allowed_logo_exts = (".svg", ".png", ".jpg", ".jpeg", ".webp")
        self.assertTrue(logo_rel.lower().endswith(allowed_logo_exts), f"disallowed logo extension: {logo_rel}")
        logo = ROOT / logo_rel
        self.assertTrue(logo.is_file(), f"missing logo: {logo}")
        tree = ET.parse(logo)
        root_el = tree.getroot()
        self.assertTrue(root_el.tag.endswith("svg"), f"logo root tag is {root_el.tag}")
        self.assertIs(manifest.get("disabled"), True, "plugin should ship disabled by default")
        self.assertEqual(root_el.attrib.get("viewBox"), "0 0 1024 1024")
        prompts = manifest.get("suggestedPrompts")
        self.assertIsInstance(prompts, list)
        self.assertGreaterEqual(len(prompts), 1)
        self.assertLessEqual(len(prompts), 3)
        for pr in prompts:
            self.assertIsInstance(pr, str)
            self.assertTrue(pr.strip(), "suggestedPrompts entries must be non-empty")
        author = manifest.get("author")
        self.assertIsInstance(author, dict)
        self.assertTrue(str(author.get("name") or "").strip())
        self.assertTrue(str(author.get("url") or "").startswith("https://"), f"author.url must be https://: {author}")
        self.assertTrue(str(manifest.get("homepage") or "").startswith("https://"))
        repo = manifest.get("repository")
        repo_url = repo.get("url") if isinstance(repo, dict) else repo
        self.assertTrue(str(repo_url or "").startswith("https://"), f"repository URL must be https://: {repo}")
        tasks_data = json.loads((ROOT / "evals" / "tasks.json").read_text(encoding="utf-8"))
        self.assertEqual(len(tasks_data.get("tasks") or []), 18)

    def test_parse_frontmatter_quotes_and_block_scalars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "folded.md"
            p1.write_text(
                '---\n'
                'name: test-skill\n'
                'description: "Contains: colon and \\"quotes\\""\n'
                'folded: >-\n'
                '  first line\n'
                '  second line\n'
                'literal: |\n'
                '  line one\n'
                '  line two\n'
                '---\n'
                '# Body\n',
                encoding="utf-8",
            )
            m1 = parse_frontmatter(p1)
            self.assertEqual(m1["name"], "test-skill")
            self.assertEqual(m1["description"], 'Contains: colon and "quotes"')
            self.assertEqual(m1["folded"], "first line second line")
            self.assertEqual(m1["literal"], "line one\nline two")

    def test_hooks_json_shape_and_targets(self) -> None:
        hooks = json.loads((ROOT / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("blood-session", hooks)
        self.assertIn("blood-guard", hooks)
        self.assertIn("blood-finish-check", hooks)
        self.assertIs(hooks["blood-finish-check"].get("enabled"), False)
        self.assertEqual(
            hooks["blood-guard"]["PreToolUse"][0]["matcher"],
            "run_command|search_web|write_file|edit_file",
        )

        for name, spec in hooks.items():
            for event in ("SessionStart", "Stop"):
                if event in spec:
                    self.assertIsInstance(spec[event], list, f"{name}.{event} must be flat list")
                    self.assertTrue(spec[event], f"{name}.{event} must be non-empty")
                    for handler in spec[event]:
                        self.assertEqual(handler["type"], "command")
                        self.assertIsInstance(handler.get("timeout"), int)
                        self.assertGreater(handler["timeout"], 0)
                        cmd = handler["command"]
                        m = re.search(r"\./(\S+)", cmd)
                        self.assertIsNotNone(m, f"{name}.{event}: missing relative script in {cmd}")
                        self.assertTrue((ROOT / m.group(1)).is_file(), f"missing hook script: {m.group(1)}")

            if "PreToolUse" in spec:
                self.assertIsInstance(spec["PreToolUse"], list, f"{name}.PreToolUse must be a list")
                self.assertTrue(spec["PreToolUse"], f"{name}.PreToolUse must be non-empty")
                for group in spec["PreToolUse"]:
                    self.assertIsInstance(group.get("matcher"), str)
                    self.assertTrue(group["matcher"], f"{name}.PreToolUse matcher must be non-empty")
                    nested = group.get("hooks")
                    self.assertIsInstance(nested, list, f"{name}.PreToolUse nested hooks must be a list")
                    self.assertTrue(nested, f"{name}.PreToolUse nested hooks must be non-empty")
                    for handler in nested:
                        self.assertEqual(handler.get("type"), "command")
                        self.assertIsInstance(handler.get("timeout"), int)
                        self.assertGreater(handler["timeout"], 0)
                        m = re.search(r"\./(\S+)", handler.get("command", ""))
                        self.assertIsNotNone(m, f"{name}.PreToolUse: missing relative script in {handler}")
                        self.assertTrue((ROOT / m.group(1)).is_file(), f"missing hook script: {m.group(1)}")

    def test_rules_and_skills_budgets_and_links(self) -> None:
        rules = ROOT / "rules" / "AGENTS.md"
        raw = rules.read_bytes()
        self.assertLess(len(raw), 2048, "always-on rules/AGENTS.md should stay lean (<2048 B)")
        self.assertFalse(raw.decode("utf-8").startswith("---"), "plugin rules/AGENTS.md must not have frontmatter")

        skill_files = sorted((ROOT / "skills").glob("*/SKILL.md"))
        self.assertGreaterEqual(len(skill_files), 6)
        link_re = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
        for sf in skill_files:
            sz = sf.stat().st_size
            self.assertLess(sz, 6000, f"{sf.relative_to(ROOT)} exceeds 6000 B ({sz} B)")
            for rel in link_re.findall(sf.read_text(encoding="utf-8")):
                if "://" in rel or rel.startswith("mailto:"):
                    continue
                target = (sf.parent / rel).resolve()
                self.assertTrue(target.is_file(), f"broken relative link {rel!r} in {sf.relative_to(ROOT)}")

    def test_skills_and_agent_frontmatter(self) -> None:
        skill_files = sorted((ROOT / "skills").glob("*/SKILL.md"))
        self.assertGreaterEqual(len(skill_files), 6)
        for sf in skill_files:
            meta = parse_frontmatter(sf)
            self.assertEqual(meta["name"], sf.parent.name)
            self.assertTrue(meta.get("description"))
            text = sf.read_text(encoding="utf-8")
            stripped = text.replace("`/* */`", "")
            self.assertIsNone(re.search(r"/\*[\s\S]*?\*/", stripped), f"block comment in {sf}")
        reviewer = ROOT / "agents" / "blood-reviewer.md"
        rmeta = parse_frontmatter(reviewer)
        self.assertEqual(rmeta["name"], "blood-reviewer")
        self.assertEqual(rmeta["mainAgent"], "false")
        self.assertEqual(rmeta["subagent"], "true")
        self.assertEqual(rmeta.get("tools"), "[read_file]")

    def test_no_personal_paths_emails_or_tokens(self) -> None:
        home_pat = "/" + "home/" + r"[A-Za-z0-9._-]+/"
        users_pat = "/" + "Users/" + r"[A-Za-z0-9._-]+/"
        win_users_pat = r"[A-Za-z]:\\" + r"[Uu]sers\\" + r"([A-Za-z0-9._-]+)\\"
        token_pat = (
            r"(?:"
            + "gh" + "p_"
            + "|"
            + "github" + "_pat_"
            + "|"
            + "AK" + "IA" + r"[0-9A-Z]{16}"
            + "|"
            + "s" + "k-" + r"[A-Za-z0-9_-]{20,}"
            + r")"
        )
        email_pat = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
        path_re = re.compile(home_pat + "|" + users_pat + "|" + token_pat)
        win_users_re = re.compile(win_users_pat)
        email_re = re.compile(email_pat)
        allowed_email_domains = ("users.noreply.github.com", "example.com")
        self_file = Path(__file__).resolve()

        for path in ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
            self.assertIsNone(path_re.search(content), f"private path/token leak in {path}")
            for wm in win_users_re.finditer(content):
                # Allow only synthetic `dev` placeholder fixture in this test file.
                if path.resolve() == self_file and wm.group(1).lower() == "dev":
                    continue
                self.fail(f"private Windows path leak in {path}: {wm.group(0)!r}")
            for email in email_re.findall(content):
                domain = email.rsplit("@", 1)[1]
                self.assertIn(domain, allowed_email_domains, f"unexpected email in {path}: {email}")


class TestSessionHook(unittest.TestCase):
    def test_silent_in_non_blood_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "README.md").write_text("hello", encoding="utf-8")
            out = run_hook(HOOK_SCRIPT_SESSION, {"workspacePaths": [tmp], "cwd": tmp})
            self.assertEqual(out, {})

    def test_handles_malformed_stdin(self) -> None:
        self.assertEqual(run_hook(HOOK_SCRIPT_SESSION, "{not json"), {})
        self.assertEqual(run_hook(HOOK_SCRIPT_SESSION, "[]"), {})

    def test_detects_pin_ignoring_comments_and_raw_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "my-blood-app"
            ws.mkdir()
            (ws / "blood-lint.json").write_text('{"lexicon": true}\n', encoding="utf-8")
            (ws / "workspace.blood").write_text(
                '// comment toolchain: "9.9.9"\n'
                'Workspace {\n'
                '  desc: r#"multi\nline toolchain: "8.8.8""#\n'
                '  note: r#"a " b // c"#, toolchain: "0.0.25"\n'
                '  members: ["app"]\n'
                '}\n',
                encoding="utf-8",
            )
            fake_home = t / "home"
            tc = fake_home / ".blood" / "toolchains" / "v0.0.25"
            (tc / "share" / "skill").mkdir(parents=True)
            (tc / "share" / "migrations").mkdir(parents=True)
            (tc / "share" / "skill" / "SKILL.md").write_text("# skill\n", encoding="utf-8")
            (tc / "share" / "skill" / ".version").write_text("0.0.25\n", encoding="utf-8")
            (tc / "share" / "migrations" / "UPGRADE.md").write_text("# up\n", encoding="utf-8")
            make_py_stub(tc, "blood", 'print("blood 0.0.25, dev (store vintage #deadbeef)")')
            clang_stub = make_py_stub(t / "bin", "clang", 'print("Ubuntu clang version 18.1.3")')
            out = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra={
                    "HOME": str(fake_home),
                    "USERPROFILE": str(fake_home),
                    "PATH": os.pathsep.join([str(tc), str(t / "bin")]),
                    "BLOOD_DAEMON": "1",
                    "BLOOD_CC": str(clang_stub),
                },
            )
            self.assertEqual(list(out.keys()), ["injectSteps"])
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("0.0.25 (matches)", msg)
            self.assertNotIn("9.9.9", msg)
            self.assertNotIn("8.8.8", msg)
            self.assertIn("SKILL.md", msg)
            self.assertIn("UPGRADE.md", msg)
            self.assertIn("BLOOD_DAEMON=1", msg)
            self.assertIn("blood-lint.json", msg)

    def test_root_loose_blood_does_not_hide_subpackage_pin_or_lint_cfg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "rootws"
            ws.mkdir()
            (ws / "scratch.blood").write_text("pub fn f() -> u64 { 1 }\n", encoding="utf-8")
            sub = ws / "sub"
            sub.mkdir()
            (sub / "package.blood").write_text('Package { name: "sub", toolchain: "0.0.26" }\n', encoding="utf-8")
            (sub / "blood-lint.json").write_text('{"lexicon": true}\n', encoding="utf-8")
            bindir = t / "bin"
            make_py_stub(bindir, "blood", 'print("blood 0.0.25")')
            make_py_stub(bindir, "clang", 'print("clang version 18.0.0")')
            out = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra={
                    "HOME": str(t / "nohome"),
                    "USERPROFILE": str(t / "nohome"),
                    "PATH": str(bindir),
                },
                env_unset=("BLOOD_CC", "BLOOD_DAEMON", "LOCALAPPDATA"),
            )
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("sub: 0.0.26 (MISMATCH)", msg)
            self.assertIn("blood-lint.json in sub", msg)

    def test_warns_on_crashing_clang_without_blood_cc_and_share_skew(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "app"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "app" }\n', encoding="utf-8")
            bindir = t / "bin"
            (bindir / "share" / "skill").mkdir(parents=True)
            (bindir / "share" / "skill" / ".version").write_text("0.0.24\n", encoding="utf-8")
            (bindir / "share" / "skill" / "SKILL.md").write_text("# skill\n", encoding="utf-8")
            make_py_stub(bindir, "blood", 'print("blood 0.0.25")')
            make_py_stub(bindir, "clang", "import sys; sys.exit(3)")
            out = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra={
                    "HOME": str(t / "nohome"),
                    "USERPROFILE": str(t / "nohome"),
                    "PATH": str(bindir),
                },
                env_unset=("BLOOD_CC", "BLOOD_DAEMON", "LOCALAPPDATA"),
            )
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("failed to run (rc=3)", msg)
            self.assertIn("Share skew:", msg)
            self.assertIn("0.0.24", msg)
            self.assertIn("0.0.25", msg)

            # Direct detect_clang(probe) dict contract check
            old_path = os.environ.get("PATH")
            old_cc = os.environ.pop("BLOOD_CC", None)
            try:
                os.environ["PATH"] = str(bindir)
                info = blood_session.detect_clang(blood_probe, timeout=3.0)
                self.assertIsInstance(info, dict)
                self.assertFalse(info["ok"])
                self.assertEqual(info["rc"], 3)
            finally:
                if old_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = old_path
                if old_cc is not None:
                    os.environ["BLOOD_CC"] = old_cc

    def test_flags_pin_mismatch_and_old_clang_not_apple_clang(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "app"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "app" toolchain: "0.0.26" }\n', encoding="utf-8")
            bindir = t / "bin"
            make_py_stub(bindir, "blood", 'print("blood 0.0.25")')
            clang_stub = make_py_stub(bindir, "clang", 'print("wrapper version 2.0 (clang version 14.0.0)")')
            out = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra={
                    "HOME": str(t / "empty_home"),
                    "USERPROFILE": str(t / "empty_home"),
                    "PATH": str(bindir),
                    "BLOOD_CC": str(clang_stub),
                },
            )
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("0.0.26 (MISMATCH)", msg)
            self.assertIn("Clang: 14", msg)

            # Apple Clang 15 must NOT be misread as LLVM Clang < 16.
            make_py_stub(bindir, "clang", 'print("Apple clang version 15.0.0 (clang-1500.3.9.4)")')
            out_apple = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra={
                    "HOME": str(t / "empty_home"),
                    "USERPROFILE": str(t / "empty_home"),
                    "PATH": str(bindir),
                    "BLOOD_CC": str(clang_stub),
                },
            )
            self.assertNotIn("Clang:", out_apple["injectSteps"][0]["systemMessage"]["systemMessage"])

    def test_failed_version_reports_unknown_and_failed_blood_cc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "app"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "app" toolchain: "0.0.25" }\n', encoding="utf-8")
            bindir = t / "bin"
            make_py_stub(bindir, "blood", 'import sys; print("blood 0.0.25 crashed", file=sys.stderr); sys.exit(2)')
            clang_stub = make_py_stub(bindir, "clang", "import sys; sys.exit(1)")
            out = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra={
                    "HOME": str(t / "empty_home"),
                    "USERPROFILE": str(t / "empty_home"),
                    "PATH": str(bindir),
                    "BLOOD_CC": str(clang_stub),
                },
            )
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("failed to run", msg)
            self.assertIn("0.0.25 (unknown)", msg)
            self.assertNotIn("MISMATCH", msg)
            self.assertIn("BLOOD_CC", msg)

    def test_handles_missing_blood_and_raw_string_without_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "sub"
            ws.mkdir()
            (ws / "package.blood").write_text(
                'Package { name: "sub", desc: r#"toolchain: "9.9.9""# }\n', encoding="utf-8"
            )
            proc_missing = subprocess.run(
                [sys.executable, str(HOOK_SCRIPT_SESSION)],
                input=json.dumps({"workspacePaths": [str(t)], "cwd": str(t)}),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=missing_blood_env(t),
                timeout=10,
                check=True,
            )
            msg = json.loads(proc_missing.stdout)["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("not found", msg)
            self.assertNotIn("9.9.9", msg)


class TestStopHook(unittest.TestCase):
    def test_respects_continuation_reason_malformed_and_missing_blood(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                run_hook(HOOK_SCRIPT_STOP, {"cwd": tmp, "terminationReason": "NO_TOOL_CALL", "continuationActive": True}),
                {"decision": "allow"},
            )
            self.assertEqual(
                run_hook(HOOK_SCRIPT_STOP, {"cwd": tmp, "terminationReason": "USER_CANCELED", "continuationActive": False}),
                {"decision": "allow"},
            )
            self.assertEqual(run_hook(HOOK_SCRIPT_STOP, "{broken"), {"decision": "allow"})
            t = Path(tmp)
            (t / "package.blood").write_text('Package { name: "x" }\n', encoding="utf-8")
            proc_miss = subprocess.run(
                [sys.executable, str(HOOK_SCRIPT_STOP)],
                input=json.dumps({"cwd": tmp, "terminationReason": "NO_TOOL_CALL", "continuationActive": False}),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=missing_blood_env(t),
                timeout=10,
                check=True,
            )
            self.assertEqual(json.loads(proc_miss.stdout), {"decision": "allow"})

    def test_dirty_detection_and_real_json_shapes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "pkg"
            ws.mkdir()
            init_git_repo(ws)
            (ws / "package.blood").write_text('Package { name: "pkg" }\n', encoding="utf-8")
            (ws / "README.md").write_text("docs\n", encoding="utf-8")
            (ws / "old.blood").write_text("namespace pkg\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(ws), check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=str(ws), check=True)

            bindir = t / "bin"
            make_py_stub(
                bindir,
                "blood",
                'import json, sys; print(json.dumps({"ok": False, "diagnostics": ["src/new.blood:1:1: syntax_error: bad token"]})); sys.exit(1)',
            )
            env = {"PATH": path_with(bindir, include_git=True)}
            payload = {"cwd": str(ws), "workspacePaths": [str(ws)], "terminationReason": "NO_TOOL_CALL", "continuationActive": False}

            # Clean repo -> allow.
            self.assertEqual(run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT",)), {"decision": "allow"})

            # Non-.blood edit only -> allow.
            (ws / "README.md").write_text("docs v2\n", encoding="utf-8")
            self.assertEqual(run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT",)), {"decision": "allow"})
            subprocess.run(["git", "checkout", "--", "README.md"], cwd=str(ws), check=True)

            # Untracked directory containing a .blood file -> continue!
            (ws / "src").mkdir()
            (ws / "src" / "new.blood").write_text("namespace pkg\n", encoding="utf-8")
            out_dir = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT",))
            self.assertEqual(out_dir["decision"], "continue")
            self.assertIn("syntax_error", out_dir["reason"])
            (ws / "src" / "new.blood").unlink()
            (ws / "src").rmdir()

            # Rename old.blood -> new.txt -> continue!
            subprocess.run(["git", "mv", "old.blood", "new.txt"], cwd=str(ws), check=True)
            out_ren = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT",))
            self.assertEqual(out_ren["decision"], "continue")
            subprocess.run(["git", "reset", "-q", "--hard", "HEAD"], cwd=str(ws), check=True)

            # Deleted .blood file -> continue!
            (ws / "old.blood").unlink()
            out_del = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT",))
            self.assertEqual(out_del["decision"], "continue")

            # Rename with quoted arrow in name -> continue!
            subprocess.run(["git", "reset", "-q", "--hard", "HEAD"], cwd=str(ws), check=True)
            if os.name != "nt":
                (ws / "a -> b.txt").write_text("x\n", encoding="utf-8")
                subprocess.run(["git", "add", "a -> b.txt"], cwd=str(ws), check=True)
                subprocess.run(["git", "commit", "-qm", "arrow"], cwd=str(ws), check=True)
                subprocess.run(["git", "mv", "a -> b.txt", "c.blood"], cwd=str(ws), check=True)
                out_arrow = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT",))
                self.assertEqual(out_arrow["decision"], "continue")
            else:
                (ws / "c.blood").write_text("namespace pkg\n", encoding="utf-8")

            # Top-level error/message shape.
            make_py_stub(
                bindir,
                "blood",
                'import json, sys; print(json.dumps({"ok": False, "error": "no_project", "message": "missing manifest"})); sys.exit(2)',
            )
            out_err = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT",))
            self.assertEqual(out_err["decision"], "continue")
            self.assertIn("[no_project] missing manifest", out_err["reason"])

            # Non-dict valid JSON stdout must NOT fail open.
            make_py_stub(bindir, "blood", 'print("[]"); import sys; sys.exit(1)')
            self.assertEqual(run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT",))["decision"], "continue")

            # Unparseable JSON with rc == 0 must NOT silently pass!
            make_py_stub(bindir, "blood", 'print("not json at all")')
            out_bad0 = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT",))
            self.assertEqual(out_bad0["decision"], "continue")
            self.assertIn("unparseable JSON", out_bad0["reason"])

            # ok: false with rc == 0 must NOT silently pass!
            make_py_stub(bindir, "blood", 'import json; print(json.dumps({"ok": False, "diagnostics": ["hidden failure"]}))')
            out_okf = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT",))
            self.assertEqual(out_okf["decision"], "continue")
            self.assertIn("hidden failure", out_okf["reason"])

            # Clean blood check -> allow.
            make_py_stub(bindir, "blood", 'import json; print(json.dumps({"ok": True, "diagnostics": []}))')
            self.assertEqual(run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT",)), {"decision": "allow"})

    def test_finish_check_optional_lint_and_session_hints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "app"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "app" }\n', encoding="utf-8")
            (ws / "main.blood").write_text("pub fn f() -> u64 { 1 }\n", encoding="utf-8")
            init_git_repo(ws)
            bindir = t / "bin"
            make_py_stub(
                bindir,
                "blood",
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
                "if 'check' in args: print(json.dumps({'ok': True, 'diagnostics': []})); sys.exit(0)\n"
                "if 'lint' in args:\n"
                "    print(json.dumps({'schema_version': 1, 'count': 1, 'errors': 0, 'warnings': 1, 'advice': 0,\n"
                "        'findings': [{'rule': 'unused_mut', 'severity': 'warning', 'span': {'file': 'main.blood', 'line': 1, 'col': 1}, 'message': 'remove mut'}]}))\n"
                "    sys.exit(1)\n"
                "sys.exit(0)",
            )
            env = {"PATH": path_with(bindir, include_git=True), "HOME": str(t / "nohome"), "USERPROFILE": str(t / "nohome")}
            payload = {"workspacePaths": [str(ws)], "cwd": str(ws), "terminationReason": "NO_TOOL_CALL"}

            self.assertEqual(
                run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT", "BLOOD_DAEMON")),
                {"decision": "allow"},
            )

            out_on = run_hook(
                HOOK_SCRIPT_STOP,
                payload,
                env_extra=dict(env, BLOOD_FINISH_LINT="1"),
                env_unset=("BLOOD_DAEMON",),
            )
            self.assertEqual(out_on["decision"], "continue")
            self.assertIn("unused_mut", out_on["reason"])
            self.assertIn("main.blood:1", out_on["reason"])
            self.assertIn("`blood --json lint` failed", out_on["reason"])
            self.assertNotIn("`blood --json check`", out_on["reason"])

            sess_quiet = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra=env,
                env_unset=("BLOOD_DAEMON", "BLOOD_CC"),
            )
            msg_quiet = sess_quiet["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertNotIn("blood-lint.json", msg_quiet)
            self.assertNotIn("BLOOD_DAEMON", msg_quiet)

            (ws / "blood-lint.json").write_text('{"lexicon": true}\n', encoding="utf-8")
            sess_on = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra=dict(env, BLOOD_DAEMON="1"),
                env_unset=("BLOOD_CC",),
            )
            msg_on = sess_on["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("blood-lint.json", msg_on)
            self.assertIn("BLOOD_DAEMON=1", msg_on)

            # Overlapping workspace + member roots deduplicate to the workspace root.
            (ws / "workspace.blood").write_text('Workspace { members: ["sub"] }\n', encoding="utf-8")
            member = ws / "sub"
            member.mkdir()
            (member / "package.blood").write_text('Package { name: "sub" }\n', encoding="utf-8")
            self.assertEqual(blood_finish_check.find_manifest_roots([member, ws], blood_probe), [ws.resolve()])

    @unittest.skipUnless(blood_probe.locate_blood(), "real blood CLI not installed")
    def test_stop_hook_against_real_blood_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "realpkg"
            ws.mkdir()
            init_git_repo(ws)
            (ws / "package.blood").write_text('Package { name: "realpkg" }\n', encoding="utf-8")
            (ws / "main.blood").write_text("namespace realpkg\npub fn main() -> u8 { 0 }\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(ws), check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=str(ws), check=True)
            payload = {
                "cwd": str(ws),
                "workspacePaths": [str(ws)],
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": False,
            }
            (ws / "main.blood").write_text("namespace realpkg\npub fn main() -> u8 { 42 }\n", encoding="utf-8")
            self.assertEqual(run_hook(HOOK_SCRIPT_STOP, payload, env_unset=("BLOOD_FINISH_LINT",)), {"decision": "allow"})

            (ws / "main.blood").write_text("namespace realpkg\npub fn main( -> u8 { 42 }\n", encoding="utf-8")
            out = run_hook(HOOK_SCRIPT_STOP, payload, env_unset=("BLOOD_FINISH_LINT",))
            self.assertEqual(out["decision"], "continue")
            self.assertIn("syntax_error", out["reason"])
            self.assertIn("main.blood:2:14", out["reason"])


class TestBloodProbeAndCoverage(_IsolatedCacheTestCase):
    PROBE = ROOT / "scripts" / "blood_probe.py"
    AUDIT = ROOT / "tests" / "audit_coverage.py"

    def test_run_short_joins_stdout_and_stderr_with_newline(self) -> None:
        rc, out = blood_probe.run_short(
            [sys.executable, "-c", "import sys; sys.stdout.write('0.0.25'); sys.stderr.write('note')"],
            timeout=5.0,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out, "0.0.25\nnote")

    def test_read_toolchain_pin_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            p_spaces = t / "spaces.blood"
            p_spaces.write_text('Package { toolchain:' + (" " * 80) + '"0.0.25" }\n', encoding="utf-8")
            self.assertEqual(blood_probe.read_toolchain_pin(p_spaces), "0.0.25")

            p_nested = t / "nested.blood"
            p_nested.write_text('Package { deps: { toolchain: "9.9.9" }, toolchain: "0.0.25" }\n', encoding="utf-8")
            self.assertEqual(blood_probe.read_toolchain_pin(p_nested), "0.0.25")

            p_nested_only = t / "nested_only.blood"
            p_nested_only.write_text('Package { deps: { toolchain: "9.9.9" } }\n', encoding="utf-8")
            self.assertIsNone(blood_probe.read_toolchain_pin(p_nested_only))

            for label, val in (("blank", ""), ("ws", "   "), ("newline", "0.0.25\n")):
                pf = t / f"{label}.blood"
                pf.write_text(f'Package {{ toolchain: "{val}" }}\n', encoding="utf-8")
                self.assertIsNone(blood_probe.read_toolchain_pin(pf), f"expected None for {label}")

    def test_parse_lint_diagnostics_and_gate_fail_loudly(self) -> None:
        # Non-int "errors": [] must not crash with TypeError.
        info_list = blood_probe.parse_lint_diagnostics(
            json.dumps({"schema_version": 1, "errors": [], "warnings": 0, "findings": []}),
            "",
            ("findings",),
            label="blood lint",
        )
        self.assertTrue(info_list["json_ok"])
        self.assertEqual(info_list["errors"], 0)
        self.assertIsNone(info_list["schema_error"])

        info_bad_type = blood_probe.parse_lint_diagnostics(
            json.dumps({"errors": "two", "warnings": True}),
            "",
            ("findings",),
            label="blood lint",
        )
        self.assertIsNotNone(info_bad_type["schema_error"])

        info_unparseable = blood_probe.parse_lint_diagnostics("not json", "boom", ("diagnostics",), label="blood check")
        self.assertFalse(info_unparseable["json_ok"])
        self.assertIn("unparseable JSON", info_unparseable["schema_error"])

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "ws" }\n', encoding="utf-8")
            bindir = t / "bin"
            old_path = os.environ.get("PATH")
            try:
                os.environ["PATH"] = path_with(bindir, include_git=True)
                # rc=0 with unparseable check JSON -> gate MUST fail!
                make_py_stub(bindir, "blood", 'import sys; print("garbage") if "check" in sys.argv else print("{}")')
                data_bad, rc_bad = blood_probe.run_gate(ws, skip_tests=True)
                self.assertEqual(rc_bad, 1)
                self.assertEqual(data_bad["stage_failed"], "check")

                # rc=0 with ok:false -> gate MUST fail!
                make_py_stub(
                    bindir,
                    "blood",
                    'import json, sys; print(json.dumps({"ok": False, "diagnostics": ["check boom"]}))',
                )
                data_okf, rc_okf = blood_probe.run_gate(ws, skip_tests=True)
                self.assertEqual(rc_okf, 1)
                self.assertEqual(data_okf["stage_failed"], "check")
                self.assertIn("check boom", data_okf["diags"])

                # dead_count > 0 -> gate --dead MUST fail!
                make_py_stub(
                    bindir,
                    "blood",
                    "import json, sys\n"
                    "if 'check' in sys.argv: print(json.dumps({'ok': True, 'diagnostics': []}))\n"
                    "elif 'lint' in sys.argv:\n"
                    "    print(json.dumps({'schema_version': 1, 'count': 0, 'errors': 0, 'warnings': 0, 'advice': 0,\n"
                    "        'findings': [], 'dead': {'dead_count': 1, 'dead': [{'name': 'old_fn', 'kind': 'fn'}], 'test_only': []}}))\n",
                )
                data_dead, rc_dead = blood_probe.run_gate(ws, skip_tests=True, dead=True)
                self.assertEqual(rc_dead, 1)
                self.assertEqual(data_dead["stage_failed"], "lint")
                self.assertEqual(data_dead["steps"]["lint"]["dead_count"], 1)
            finally:
                if old_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = old_path

    def test_resolve_share_bundle_single_dir_and_skew(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bindir = t / "bin"
            bindir.mkdir()
            blood_bin = bindir / "blood"
            blood_bin.write_text("", encoding="utf-8")
            # Primary share dir has SKILL.md and skewed .version; omits pkg.sig.
            primary = bindir / "share" / "skill"
            primary.mkdir(parents=True)
            (primary / "SKILL.md").write_text("# primary\n", encoding="utf-8")
            (primary / ".version").write_text("0.0.24\n", encoding="utf-8")
            # Secondary share dir (under fake HOME) has pkg.sig — must NOT be mixed in!
            fake_home = t / "home"
            secondary = fake_home / ".blood" / "toolchains" / "v0.0.25" / "share" / "skill"
            secondary.mkdir(parents=True)
            (secondary / "pkg.sig").write_text("fn x.y()\n", encoding="utf-8")
            old_home = os.environ.get("HOME")
            old_user = os.environ.get("USERPROFILE")
            try:
                os.environ["HOME"] = str(fake_home)
                os.environ["USERPROFILE"] = str(fake_home)
                bundle = blood_probe.resolve_share_bundle(blood_bin, "0.0.25")
                self.assertEqual(bundle["share_dir"], str((bindir / "share").resolve()))
                self.assertIsNotNone(bundle["skill_md"])
                self.assertIsNone(bundle["pkg_sig"])
                self.assertEqual(bundle["share_skill_version"], "0.0.24")
                self.assertTrue(bundle["share_version_skew"])
            finally:
                for k, v in (("HOME", old_home), ("USERPROFILE", old_user)):
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_review_pack_excludes_nested_dot_blood_sniffs_8k_and_prints_gate_ok(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "repo"
            ws.mkdir()
            init_git_repo(ws)
            (ws / "package.blood").write_text('Package { name: "repo" }\n', encoding="utf-8")
            (ws / "sub" / ".blood").mkdir(parents=True)
            (ws / "sub" / ".blood" / "y.txt").write_text("tracked-secret-v1\n", encoding="utf-8")
            subprocess.run(["git", "add", "-f", "package.blood", "sub/.blood/y.txt"], cwd=str(ws), check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=str(ws), check=True)
            # Modify tracked nested .blood file AND add untracked nested .blood file.
            (ws / "sub" / ".blood" / "y.txt").write_text("tracked-secret-v2\n", encoding="utf-8")
            (ws / "sub" / ".blood" / "untracked.txt").write_text("untracked-secret\n", encoding="utf-8")
            # Binary file with NUL in first 8 KiB -> omitted.
            (ws / "blob.bin").write_bytes(b"hdr\x00" + b"x" * 200)
            # Large text file with NUL only AFTER 8 KiB -> NOT treated as binary.
            (ws / "late_nul.txt").write_bytes(b"a" * 9000 + b"\x00tail")
            if os.name != "nt":
                os.symlink(b"bad-\xff-target", ws / "nonutf8_link")

            bindir = t / "bin"
            make_py_stub(
                bindir,
                "blood",
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
                "if 'check' in args: print(json.dumps({'ok': True, 'diagnostics': []})); sys.exit(0)\n"
                "if 'lint' in args: print(json.dumps({'schema_version': 1, 'count': 0, 'errors': 0, 'warnings': 0, 'advice': 0, 'findings': []})); sys.exit(0)\n"
                "sys.exit(0)",
            )
            env = os.environ.copy()
            env["PATH"] = path_with(bindir, include_git=True)
            pack_out = t / "review.md"
            proc = subprocess.run(
                [sys.executable, str(self.PROBE), "--review-pack", "--cwd", str(ws), "--out", str(pack_out), "--skip-tests"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=15,
                check=True,
            )
            self.assertIn("gate_ok=true", proc.stdout)
            raw_bytes = pack_out.read_bytes()
            self.assertNotIn(b"\r\n", raw_bytes)
            text = raw_bytes.decode("utf-8")
            self.assertNotIn("tracked-secret-v2", text)
            self.assertNotIn("untracked-secret", text)
            self.assertIn("blob.bin", text)
            self.assertIn("(binary file omitted)", text)
            self.assertIn("late_nul.txt", text)
            if os.name != "nt":
                self.assertIn("nonutf8_link", text)
                self.assertIn("symlink -> bad-", text)

            # Failing lint -> gate_ok=false in text output.
            make_py_stub(
                bindir,
                "blood",
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
                "if 'check' in args: print(json.dumps({'ok': True, 'diagnostics': []})); sys.exit(0)\n"
                "if 'lint' in args: print(json.dumps({'schema_version': 1, 'count': 1, 'errors': 1, 'warnings': 0, 'advice': 0, 'findings': []})); sys.exit(1)\n"
                "sys.exit(0)",
            )
            proc_fail = subprocess.run(
                [sys.executable, str(self.PROBE), "--review-pack", "--cwd", str(ws), "--out", str(pack_out), "--skip-tests"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=15,
                check=True,
            )
            self.assertIn("gate_ok=false", proc_fail.stdout)

    def test_probe_cwd_catalog_search_and_missing_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "pinned"
            ws.mkdir()
            bindir = t / "bin"
            make_py_stub(
                bindir,
                "blood",
                "import os, sys\n"
                f"ws = {str(ws.resolve())!r}\n"
                "ver = '0.0.25' if os.path.realpath(os.getcwd()) == os.path.realpath(ws) else '0.0.24'\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print(f'blood {ver}')\n"
                "elif args == ['--help-all']: print('usage: blood\\n  blood check\\n  blood guide\\n  blood pkg\\n  blood rewrite')\n"
                "elif args == ['guide', 'list']: print(f'Blood guide topics:\\n  overview  guide for {ver}')\n"
                "elif args == ['guide', 'packages']: print('# Blood packages\\n## Data\\n- `pkg/csv`')\n"
                "elif args == ['rewrite', '--list']: print('explicit-visibility')\n"
                "elif len(args) == 2 and args[1] == '-h': print('usage: blood ' + args[0] + '\\nglobal: --json')\n"
                "else: print('')",
            )
            env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("LOCALAPPDATA", "BLOOD_CC", "BLOOD_DAEMON", "BLOOD_TOOLCHAIN")
            }
            env["PATH"] = path_with(bindir, include_git=False)
            env["HOME"] = str(t / "nohome")
            env["USERPROFILE"] = str(t / "nohome")
            env = self._iso_env(env)
            p_env = subprocess.run([sys.executable, str(self.PROBE), "--env", "--cwd", str(ws), "--json"], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=10, check=True)
            self.assertEqual(json.loads(p_env.stdout)["blood"]["version"], "0.0.25")

            p_cat = subprocess.run([sys.executable, str(self.PROBE), "--catalog", "--cwd", str(ws), "--json"], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=10, check=True)
            cat_data = json.loads(p_cat.stdout)
            self.assertEqual(cat_data["version"], "0.0.25")
            self.assertEqual(cat_data["rewrite_passes"], ["explicit-visibility"])

            p_srch = subprocess.run([sys.executable, str(self.PROBE), "--search", "0.0.25", "--scope", "guide", "--cwd", str(ws), "--json"], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=10, check=True)
            self.assertTrue(json.loads(p_srch.stdout)["guide"])

            # Missing explicit std/pkg/refs share files -> rc=1, warnings, missing_requested_scope=True
            for scope in ("std", "pkg", "refs"):
                pm = subprocess.run(
                    [sys.executable, str(self.PROBE), "--search", "foo", "--scope", scope, "--cwd", str(ws), "--json"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=env,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(pm.returncode, 1, f"expected rc=1 for missing scope={scope}: {pm.stdout}")
                md = json.loads(pm.stdout)
                self.assertTrue(md.get("missing_requested_scope"), f"missing flag for scope={scope}")
                self.assertTrue(md.get("warnings"), f"expected warning for scope={scope}")

            # Failing blood CLI must cause --catalog and --search to exit non-zero.
            make_py_stub(bindir, "blood", "import sys; sys.exit(2)")
            for args in (["--catalog", "--json"], ["--search", "foo", "--json"]):
                fail_proc = subprocess.run([sys.executable, str(self.PROBE), *args], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=10, check=False)
                self.assertEqual(fail_proc.returncode, 1)

    def test_doctor_warns_on_bad_daemon_clang_and_git_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "docws"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "docws" }\n', encoding="utf-8")
            bindir = t / "bin"
            make_py_stub(
                bindir,
                "blood",
                "import sys\n"
                "if sys.argv[1:] == ['--version']: print('blood 0.0.25')\n"
                "elif sys.argv[1:] == ['rewrite', '--list']: print('explicit-visibility')",
            )
            make_py_stub(bindir, "clang", 'print("mystery cc v1")')
            make_py_stub(bindir, "git", 'import sys; print("fatal: corrupt index", file=sys.stderr); sys.exit(128)')
            env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("LOCALAPPDATA", "BLOOD_CC", "BLOOD_DAEMON", "BLOOD_TOOLCHAIN")
            }
            env["PATH"] = path_with(bindir, include_git=False)
            env["HOME"] = str(t / "nohome")
            env["USERPROFILE"] = str(t / "nohome")
            env["BLOOD_DAEMON"] = "yes"
            env = self._iso_env(env)
            p_unparsed = subprocess.run([sys.executable, str(self.PROBE), "--doctor", "--cwd", str(ws), "--json"], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=10, check=False)
            self.assertEqual(p_unparsed.returncode, 0, p_unparsed.stderr)
            doc = json.loads(p_unparsed.stdout)
            warns = "\n".join(doc["warnings"])
            self.assertIn("BLOOD_DAEMON='yes'", warns)
            self.assertIn("could not be parsed", warns)
            self.assertIn("corrupt index", warns)
            self.assertIsNone(doc["toolchain_deps"]["clang"]["major"])
            self.assertEqual(doc["git"]["git_error"], "fatal: corrupt index")

            make_py_stub(bindir, "clang", "import sys; sys.exit(4)")
            p_crash = subprocess.run([sys.executable, str(self.PROBE), "--doctor", "--cwd", str(ws), "--json"], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=10, check=False)
            warns2 = "\n".join(json.loads(p_crash.stdout)["warnings"])
            self.assertIn("clang --version exited 4", warns2)

    def test_probe_env_json_without_blood(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "package.blood").write_text('Package { name: "p", toolchain: "0.0.25" }\n', encoding="utf-8")
            (t / "blood-lint.json").write_text('{"lexicon": true}\n', encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(self.PROBE), "--env", "--cwd", str(t), "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=missing_blood_env(t),
                timeout=10,
                check=True,
            )
            data = json.loads(proc.stdout)
            self.assertIsNone(data["blood"]["path"])
            self.assertEqual(data["manifest"]["toolchain_pin"], "0.0.25")
            self.assertTrue(data["manifest"]["has_blood_lint"])
            self.assertIn("perf", data["host_tools"])

    def test_probe_handles_char_literal_raw_pin_and_bad_blood_cc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "sub"
            ws.mkdir()
            (t / "workspace.blood").write_text(
                'Workspace { quote: \'"\', toolchain: r#"0.0.25"# }\n', encoding="utf-8"
            )
            (t / "blood-lint.json").write_text('{"lexicon": true}\n', encoding="utf-8")
            env = missing_blood_env(t)
            env["BLOOD_CC"] = str(t / "missing_clang")
            proc = subprocess.run(
                [sys.executable, str(self.PROBE), "--env", "--cwd", str(ws), "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=10,
                check=True,
            )
            data = json.loads(proc.stdout)
            self.assertEqual(data["manifest"]["toolchain_pin"], "0.0.25")
            self.assertTrue(data["manifest"]["has_blood_lint"])
            self.assertIsNone(data["host_tools"]["clang"])
            self.assertIn("BLOOD_CC", data["clang"]["error"])

    def test_audit_coverage_selftests(self) -> None:
        res_empty = audit_coverage.score_regex("cli_verbs", "anything", [])
        self.assertEqual(res_empty["pct"], 0.0)
        self.assertTrue(res_empty["missing"])

        flags_by_verb = {
            "test": ["--exact", "--replay"],
            "profile": ["--mca"],
            "check": [],
            "lint": ["--fix"],
            "run": [],
            "pkg": ["--branch", "--name"],
        }
        global_by_verb = {
            "test": {"--db", "--json", "--frozen", "--format"},
            "profile": {"--db", "--json", "--store-branch"},
            "check": {"--json"},
            "lint": {"--json"},
            "run": {"--db"},
            "pkg": {"--json"},
        }
        value_globals = {"--db", "--store-branch", "--format"}
        pkg_only = {"--branch": {"add"}}
        value_flags_by_verb = {"pkg": {"--branch", "--name"}, "test": {"-k"}}

        # Zero parsed commands must fail loudly!
        zero_res = audit_coverage.check_ghost_flags(
            "No blood commands here.",
            flags_by_verb,
            global_by_verb,
            value_globals,
            pkg_only_flags=pkg_only,
            value_flags_by_verb=value_flags_by_verb,
        )
        self.assertEqual(zero_res["pct"], 0.0)
        self.assertEqual(zero_res["parsed_commands"], 0)
        self.assertTrue(zero_res["missing"])

        ok_res = audit_coverage.check_ghost_flags(
            "Run `blood test --exact --json`, `blood test -k \"--bogus\"`, "
            "`blood pkg add --branch main csv`, `blood profile entry --mca`, "
            "`blood check && blood lint --fix`, and `blood run app -- --my-app-flag`.",
            flags_by_verb,
            global_by_verb,
            value_globals,
            pkg_only_flags=pkg_only,
            value_flags_by_verb=value_flags_by_verb,
        )
        self.assertEqual(ok_res["missing"], [])
        self.assertGreaterEqual(ok_res["parsed_commands"], 6)

        bad_cases = [
            ("`blood test --mca`", ["test:--mca"]),
            ("`blood test --json --totally-bogus-flag`", ["test:--totally-bogus-flag"]),
            ("`blood check` `blood renamed-verb --ghost`", ["unknown_verb:renamed-verb"]),
            ("`blood test --store-branch main`", ["test:--store-branch"]),
            ("`blood run --json main`", ["run:--json"]),
            ("`blood --db /tmp/x test --bogus`", ["test:--bogus"]),
            ("`blood --format=json test --bogus`", ["test:--bogus"]),
            ("`blood --json --frozen test --bogus`", ["test:--bogus"]),
            ("`blood --store-branch main test`", ["test:--store-branch"]),
            ("```sh\nblood test --bogus\n```", ["test:--bogus"]),
            ("```sh\nblood test \\\n  --exact \\\n  --bogus\n```", ["test:--bogus"]),
            ("`FOO=1 blood test --bogus`", ["test:--bogus"]),
            ("`blood pkg remove --branch main`", ["pkg:remove:--branch"]),
            ("`blood pkg --branch main remove`", ["pkg:remove:--branch"]),
        ]
        for snippet, expected in bad_cases:
            res = audit_coverage.check_ghost_flags(
                snippet,
                flags_by_verb,
                global_by_verb,
                value_globals,
                pkg_only_flags=pkg_only,
                value_flags_by_verb=value_flags_by_verb,
            )
            self.assertEqual(res["missing"], expected, f"failed on {snippet!r}")

        # Windows backslash path preservation in _safe_split_shell.
        self.assertEqual(
            audit_coverage._safe_split_shell(r"blood pkg add C:\ws\pkg\tls"),
            ["blood", "pkg", "add", r"C:\ws\pkg\tls"],
        )
        self.assertEqual(
            audit_coverage._safe_split_shell(r"blood check .\sub\main.blood"),
            ["blood", "check", r".\sub\main.blood"],
        )
        self.assertEqual(
            audit_coverage._safe_split_shell(r'blood pkg add "C:\ws\pkg\tls"'),
            ["blood", "pkg", "add", r"C:\ws\pkg\tls"],
        )
        self.assertEqual(
            audit_coverage._safe_split_shell(r"blood pkg add 'C:\ws\pkg\tls'"),
            ["blood", "pkg", "add", r"C:\ws\pkg\tls"],
        )
        self.assertEqual(
            audit_coverage._safe_split_shell(r"blood check foo\ bar.blood"),
            ["blood", "check", "foo bar.blood"],
        )

        # Crypto/TLS scan anchors strictly to Pre-alpha safety bullet.
        rules_sample = (
            "- **Reuse:** Use `pkg/verify` for testing.\n"
            "- **Pre-alpha safety:** (`pkg/tls`, `pkg/jwt`) are unaudited.\n"
        )
        self.assertEqual(audit_coverage.extract_rule_crypto_pkgs(rules_sample), {"tls", "jwt"})

    def test_decl_ns_re_and_nested_generic_impl_sig_parsing(self) -> None:
        samples = [
            ("shareable service alpha.Log default alpha.Log.Null", "alpha.Log"),
            ("shareable extern service beta.Libc", "beta.Libc"),
            ("pub shareable linear struct gamma.Handle { .. }", "gamma.Handle"),
            ("linear enum delta.State { .. }", "delta.State"),
            ("bundle eps.Host = { std.sys.Host }", "eps.Host"),
        ]
        for line, expected in samples:
            m = blood_probe.DECL_NS_RE.match(line)
            self.assertIsNotNone(m, f"did not match: {line}")
            self.assertEqual(m.group(1), expected)
        for bad in ("# shareable service fake.Ns", "shareable fake.Ns"):
            self.assertIsNone(blood_probe.DECL_NS_RE.match(bad), f"unexpected match: {bad}")

        with tempfile.TemporaryDirectory() as tmp:
            sig = Path(tmp) / "isolated.sig"
            sig.write_text(
                "\n".join(
                    [
                        *(s for s, _ in samples),
                        "# shareable service comment.Only",
                        "shareable bad.Only",
                        "impl<M: Model<S, A>, S: std.Clone + std.Eq + std.Hash, A: std.Clone> verify.Judge for verify.HistoryJudge<M, S, A>",
                        "impl<M: Symmetric<S>, S> verify.SymmetryMode<M, S> for verify.Folded<M, S>",
                        "impl html.Render for ()",
                        "impl ui.Stamp for ()",
                        "impl<T> std.Show for u64",
                    ]
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                blood_probe.parse_sig_namespaces(sig),
                [
                    "alpha.Log",
                    "beta.Libc",
                    "delta.State",
                    "eps.Host",
                    "gamma.Handle",
                    "verify.Folded",
                    "verify.HistoryJudge",
                ],
            )
            self.assertEqual(
                blood_probe.parse_sig_namespaces(sig, top_level_only=True),
                ["alpha", "beta", "delta", "eps", "gamma", "verify"],
            )

    def test_hooks_fail_open_when_blood_probe_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            hooks_dir = t / "hooks"
            hooks_dir.mkdir()
            for name, payload, expected in (
                ("blood_session.py", {"workspacePaths": [str(t)], "cwd": str(t)}, {}),
                (
                    "blood_finish_check.py",
                    {"workspacePaths": [str(t)], "cwd": str(t), "terminationReason": "NO_TOOL_CALL"},
                    {"decision": "allow"},
                ),
            ):
                isolated = hooks_dir / name
                shutil.copy2(ROOT / "hooks" / name, isolated)
                proc = subprocess.run(
                    [sys.executable, str(isolated)],
                    input=json.dumps(payload),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{name} crashed: {proc.stderr}")
                self.assertEqual(json.loads(proc.stdout), expected)

    def test_session_hook_handles_raw_pin_and_char_literal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "app"
            ws.mkdir()
            (ws / "package.blood").write_text(
                'Package { q: \'"\', name: "app", toolchain: r#"0.0.25"# }\n', encoding="utf-8"
            )
            self.assertEqual(blood_session.read_toolchain_pin(ws / "package.blood"), "0.0.25")
            proc = subprocess.run(
                [sys.executable, str(HOOK_SCRIPT_SESSION)],
                input=json.dumps({"workspacePaths": [str(ws)], "cwd": str(ws)}),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=missing_blood_env(t),
                timeout=10,
                check=True,
            )
            msg = json.loads(proc.stdout)["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("not found", msg)

    @unittest.skipUnless(blood_probe.locate_blood(), "real blood CLI not installed")
    def test_probe_live_catalog_search_and_refs(self) -> None:
        cat_proc = subprocess.run(
            [sys.executable, str(self.PROBE), "--catalog", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=True,
        )
        cat = json.loads(cat_proc.stdout)
        min_verbs = 18 if blood_probe._version_at_least(cat.get("version"), (0, 0, 26)) else 19
        self.assertGreaterEqual(len(cat["verbs"]), min_verbs)
        self.assertGreaterEqual(len(cat["flags_by_verb"].get("test", [])), 15)
        self.assertGreaterEqual(len(cat["topics"]), 16)
        self.assertEqual(len(cat["pkg_categories"]), 10)
        self.assertGreaterEqual(len(cat["pkg_namespaces"]), 50)
        self.assertTrue(cat.get("rewrite_passes"))

        for term in ("HostEffectful", "str.clear"):
            refs_proc = subprocess.run(
                [sys.executable, str(self.PROBE), "--search", term, "--scope", "refs", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=True,
            )
            self.assertTrue(json.loads(refs_proc.stdout)["refs"], f"missing --scope refs hits for {term}")

        srch_proc = subprocess.run(
            [sys.executable, str(self.PROBE), "--search", "[u8]", "--scope", "std", "--limit", "3", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=True,
        )
        self.assertTrue(json.loads(srch_proc.stdout)["std"])

        flag_proc = subprocess.run(
            [sys.executable, str(self.PROBE), "--search=--diff-asm", "--scope", "cli", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=True,
        )
        self.assertTrue(json.loads(flag_proc.stdout)["cli"])

        audit_env = os.environ.copy()
        tasks_data = json.loads((ROOT / "evals" / "tasks.json").read_text(encoding="utf-8"))
        target_tc = str(tasks_data.get("toolchain") or "")
        active_ver = cat.get("version")
        active_tuple = blood_probe._parse_version_tuple(active_ver)
        target_tuple = blood_probe._parse_version_tuple(target_tc)
        if (
            not audit_env.get("BLOOD_TOOLCHAIN")
            and target_tc
            and active_tuple is not None
            and target_tuple is not None
            and active_tuple < target_tuple
        ):
            tc_dir = Path.home() / ".blood" / "toolchains" / f"v{target_tc}"
            if tc_dir.is_dir():
                audit_env["BLOOD_TOOLCHAIN"] = target_tc
            else:
                self.skipTest(
                    f"coverage audit targets Blood {target_tc} (active {active_ver}; install v{target_tc} or set BLOOD_TOOLCHAIN)"
                )
        if not audit_env.get("BLOOD_CACHE_DIR"):
            orig_xdg = self._saved_cache_env.get("XDG_CACHE_HOME")
            orig_local = self._saved_cache_env.get("LOCALAPPDATA")
            cache_cands: list[Path] = []
            if orig_xdg:
                cache_cands.append(Path(orig_xdg) / "blood")
            if orig_local:
                cache_cands.append(Path(orig_local) / "blood")
            cache_cands.append(Path.home() / ".cache" / "blood")
            if sys.platform == "darwin":
                cache_cands.append(Path.home() / "Library" / "Caches" / "blood")
            for cand in cache_cands:
                if cand.is_dir():
                    audit_env["BLOOD_CACHE_DIR"] = str(cand)
                    break

        audit_proc = subprocess.run(
            [sys.executable, str(self.AUDIT), "--json"],
            env=audit_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            check=False,
        )
        report = json.loads(audit_proc.stdout)
        self.assertEqual(audit_proc.returncode, 0, f"coverage audit failed: {report}")
        self.assertTrue(report["ok"])
        self.assertEqual(report["macro_pct"], 100.0)


class TestBloodGuardAndV05(unittest.TestCase):
    PROBE = ROOT / "scripts" / "blood_probe.py"

    def run_guard(self, payload: dict | str, env_extra: dict[str, str] | None = None) -> tuple[int, dict]:
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        proc = subprocess.run(
            [sys.executable, str(HOOK_SCRIPT_GUARD)],
            input=raw,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.stderr, "", f"unexpected guard stderr: {proc.stderr!r}")
        return proc.returncode, json.loads(proc.stdout) if proc.stdout.strip() else {}

    def test_guard_run_command_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bindir = t / "bin"
            # Default stub omits flip-visibility so tests never depend on host blood state.
            make_py_stub(bindir, "blood", "import sys\nif sys.argv[1:] == ['rewrite', '--list']: print('explicit-visibility')\nelse: sys.exit(0)")
            env = {"PATH": path_with(bindir, include_git=False), "HOME": str(t / "nohome"), "USERPROFILE": str(t / "nohome")}

            cases = [
                ("blood rewrite --to 0.0.25", None),
                ("blood rewrite --pass flip-visibility --apply", "deny"),
                ("blood rewrite --pass=flip-visibility", "deny"),
                ("blood rewrite flip-visibility", None),
                ("(cd app && blood rewrite --pass flip-visibility)", "deny"),
                ("blood rewrite --to 0.0.25 --apply --allow-dirty", "ask"),
                ("blood rewrite --pass flip-visibility --apply --allow-dirty", "deny"),
                ("blood rewrite --to 0.0.25 # --pass flip-visibility", None),
                ("blood pkg add csv # not tls", None),
                ("blood pkg add tls", "ask"),
                ("blood pkg add pkg/http/tls@0.0.25", "ask"),
                ("blood pkg add --test jwt", "ask"),
                ("blood pkg add csv", None),
                ("blood pkg add --name tls csv", None),
                ('echo "blood rewrite --pass flip-visibility"', None),
                ("rg 'blood pkg add tls' README.md", None),
                # Subshell / substitution / wrappers:
                ('echo "$(blood rewrite --pass flip-visibility)"', "deny"),
                ('echo "$(blood rewrite --pass flip-visibility)" && echo ok', "deny"),
                ('echo "$(echo safe)" && blood rewrite --pass flip-visibility', "deny"),
                ("env -u FOO blood rewrite --pass flip-visibility", "deny"),
                ("env -C app blood rewrite --pass flip-visibility", "deny"),
                ("env -S 'blood rewrite --pass flip-visibility'", "deny"),
                ("env --split-string='blood rewrite --pass flip-visibility'", "deny"),
                ('env -S "blood pkg add tls"', "ask"),
                ("sudo -u root blood rewrite --pass flip-visibility", "deny"),
                ("sudo -C 3 blood rewrite --pass flip-visibility", "deny"),
                ("time -o /tmp/t.txt blood rewrite --pass flip-visibility", "deny"),
                ("nice -n 5 blood rewrite --pass flip-visibility", "deny"),
                ("timeout 10 blood rewrite --pass flip-visibility", "deny"),
                ("xargs blood rewrite --pass flip-visibility", "deny"),
                ("setsid blood rewrite --pass flip-visibility", "deny"),
                ("stdbuf -oL blood rewrite --pass flip-visibility", "deny"),
                ("chrt -r 1 blood rewrite --pass flip-visibility", "deny"),
                ("taskset -c 0 blood rewrite --pass flip-visibility", "deny"),
                ('eval "blood rewrite --pass flip-visibility"', "deny"),
                ('sh -c "blood rewrite --pass flip-visibility"', "deny"),
                ('bash -c "blood rewrite --pass flip-visibility"', "deny"),
                ('bash --rcfile /dev/null -c "blood rewrite --pass flip-visibility"', "deny"),
                ('powershell -Command "blood rewrite --pass flip-visibility"', "deny"),
                ('cmd /c "blood rewrite --pass flip-visibility"', "deny"),
                ("if true; then blood rewrite --pass flip-visibility; fi", "deny"),
                ("{ blood rewrite --pass flip-visibility; }", "deny"),
                # Quoting / obfuscation / ANSI-C:
                ("$'blood' rewrite --pass flip-visibility", "deny"),
                ("blood rewrite --pass $'flip-visibility'", "deny"),
                ("blood pkg add $'tls'", "ask"),
                ("b\\lood rewrite --pass flip-visibility", "deny"),
                ('bl""ood rewrite --pass flip-visibility', "deny"),
                ("bl''ood rewrite --pass flip-visibility", "deny"),
                ("bl\\\nood rewrite --pass flip-visibility", "deny"),
                # Windows paths:
                ("BLOOD.EXE rewrite --pass flip-visibility", "deny"),
                (r"C:\Users\dev\.blood\bin\blood.exe rewrite --pass flip-visibility", "deny"),
                (r"blood pkg add C:\ws\pkg\tls", "ask"),
                # Arithmetic & heredocs:
                ("$((1 << 2))\nblood rewrite --pass flip-visibility", "deny"),
                ("cat <<EOF\n$(blood rewrite --pass flip-visibility)\nEOF", "deny"),
                ("cat <<'EOF'\n$(blood rewrite --pass flip-visibility)\nEOF", None),
                ("cat <<EOF\nblood rewrite --pass flip-visibility\nEOF", None),
                # Package spec variants:
                ("blood pkg add ./pkg/tls", "ask"),
                ("blood pkg add repo --path pkg/tls", "ask"),
                ("blood pkg add repo --path=pkg/tls", "ask"),
                ("blood pkg add -- tls", "ask"),
                ("blood pkg add ../pkg/tls", "ask"),
                ("blood pkg add ../tls", "ask"),
                ("blood pkg add /abs/path/pkg/tls", "ask"),
                ("blood pkg add ../pkg/http/tls", "ask"),
                ("blood pkg add ../pkg/tls@0.0.25", "ask"),
                ("blood pkg add https://github.com/org/tls.git", "ask"),
                ("blood pkg add pkg/tls.git", "ask"),
                ("blood pkg add pkg/tls#main", "ask"),
                ("blood pkg add pkg/tls?ref=main", "ask"),
                ("blood pkg add pkg/tls/sub", "ask"),
                ("blood pkg add ../my-tls-lib", None),
                ("blood pkg add pkg/tls-notes", None),
                ("blood pkg add https://github.com/org/csv.git#tls", None),
                # False-positive allow cases:
                ("blood rewrite --to 0.0.25 --in flip-visibility", None),
                ("command -v blood rewrite --pass flip-visibility", None),
            ]
            for cmd, expected in cases:
                rc, out = self.run_guard(
                    {
                        "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                        "workspacePaths": [tmp],
                        "cwd": tmp,
                    },
                    env_extra=env,
                )
                self.assertEqual(rc, 0, f"guard failed on {cmd!r}")
                self.assertEqual(out.get("decision"), expected, f"cmd={cmd!r} got={out!r}")

            # Recursion depth > 5 with blood (or obfuscation chars) -> ask; plain deep eval -> {}.
            deep_blood = "blood rewrite --pass flip-visibility"
            deep_quoted_safe = "echo hello"
            for _ in range(7):
                deep_blood = f"sh -c {shlex.quote(deep_blood)}"
                deep_quoted_safe = f"sh -c {shlex.quote(deep_quoted_safe)}"
            deep_plain_safe = ("eval " * 7) + "echo hello"
            rc_db, out_db = self.run_guard(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": deep_blood}}, "cwd": tmp},
                env_extra=env,
            )
            self.assertEqual(rc_db, 0)
            self.assertEqual(out_db.get("decision"), "ask", f"deep blood got={out_db!r}")
            rc_dq, out_dq = self.run_guard(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": deep_quoted_safe}}, "cwd": tmp},
                env_extra=env,
            )
            self.assertEqual(rc_dq, 0)
            self.assertEqual(out_dq.get("decision"), "ask", f"deep quoted got={out_dq!r}")
            rc_ds, out_ds = self.run_guard(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": deep_plain_safe}}, "cwd": tmp},
                env_extra=env,
            )
            self.assertEqual(rc_ds, 0)
            self.assertEqual(out_ds, {})

    def test_guard_dynamic_flip_visibility_stub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bindir = t / "bin"
            env = {"PATH": path_with(bindir, include_git=False), "HOME": str(t / "nohome"), "USERPROFILE": str(t / "nohome")}
            payload = {
                "toolCall": {"name": "run_command", "args": {"CommandLine": "blood rewrite --pass flip-visibility"}},
                "cwd": tmp,
            }

            # Present in live `blood rewrite --list` -> allow!
            make_py_stub(bindir, "blood", "print('explicit-visibility\\nflip-visibility')")
            rc_allow, out_allow = self.run_guard(payload, env_extra=env)
            self.assertEqual(rc_allow, 0)
            self.assertEqual(out_allow, {})

            # Absent -> deny!
            make_py_stub(bindir, "blood", "print('explicit-visibility')")
            rc_deny1, out_deny1 = self.run_guard(payload, env_extra=env)
            self.assertEqual(rc_deny1, 0)
            self.assertEqual(out_deny1.get("decision"), "deny")

            # Failing `blood rewrite --list` -> fail-safe deny!
            make_py_stub(bindir, "blood", "import sys; sys.exit(2)")
            rc_deny2, out_deny2 = self.run_guard(payload, env_extra=env)
            self.assertEqual(rc_deny2, 0)
            self.assertEqual(out_deny2.get("decision"), "deny")

            # Positional `blood rewrite flip-visibility` -> allow even when stub omits it!
            make_py_stub(bindir, "blood", "print('explicit-visibility')")
            rc_pos, out_pos = self.run_guard(
                {
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "blood rewrite flip-visibility"}},
                    "cwd": tmp,
                },
                env_extra=env,
            )
            self.assertEqual(rc_pos, 0)
            self.assertEqual(out_pos, {})

    def test_guard_search_web_tightened_cues_and_cwd_priority(self) -> None:
        rc, out = self.run_guard("{not-json")
        self.assertEqual(rc, 0)
        self.assertEqual(out, {})
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            empty_ws = t / "other"
            empty_ws.mkdir()
            blood_ws = t / "app"
            blood_ws.mkdir()
            (blood_ws / "package.blood").write_text('Package { name: "app" }\n', encoding="utf-8")

            cases = [
                (empty_ws, [empty_ws], "blood live_view error", None),
                (blood_ws, [blood_ws], "blood pressure normal range", None),
                # Tightened negative cases (non-Blood queries):
                (blood_ws, [blood_ws], "std.io rust", None),
                (blood_ws, [blood_ws], "std.vector cpp", None),
                (blood_ws, [blood_ws], "pkg/config nodejs", None),
                (blood_ws, [blood_ws], "needs { auth } graphql", None),
                (blood_ws, [blood_ws], "blood-test results", None),
                # Positive cases:
                (blood_ws, [blood_ws], "blood 0.0.25", "ask"),
                (blood_ws, [blood_ws], "std.bytes.Reader blood", "ask"),
                (blood_ws, [blood_ws], "blood-lang", "ask"),
                (blood_ws, [blood_ws], "blood.pkg", "ask"),
                (blood_ws, [blood_ws], "needs { std.sys.Fs }", "ask"),
                (blood_ws, [blood_ws], "blood moved_read_param error", "ask"),
                # cwd Blood root overrides non-Blood workspacePaths!
                (blood_ws, [empty_ws], "blood 0.0.25", "ask"),
            ]
            for cwd, ws_paths, query, expected in cases:
                rc, out = self.run_guard(
                    {
                        "toolCall": {"name": "search_web", "args": {"query": query}},
                        "workspacePaths": [str(p) for p in ws_paths],
                        "cwd": str(cwd),
                    }
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out.get("decision"), expected, f"cwd={cwd.name} query={query!r} got={out!r}")

    @unittest.skipUnless(blood_probe.locate_blood(), "real blood CLI not installed")
    def test_probe_v05_modes_against_real_blood(self) -> None:
        deep = subprocess.run(
            [sys.executable, str(self.PROBE), "--search", "moved_read_param", "--scope", "guide", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=True,
        )
        self.assertTrue(json.loads(deep.stdout).get("guide_deep"))

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "p"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "p" }\n', encoding="utf-8")
            (ws / "main.blood").write_text(
                'pub fn unused() -> u64 { 1 }\npub test "ok" { assert 1u64 == 1u64 }\n',
                encoding="utf-8",
            )
            doc_proc = subprocess.run(
                [sys.executable, str(self.PROBE), "--doctor", "--cwd", str(ws), "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
            self.assertEqual(doc_proc.returncode, 0, doc_proc.stderr)
            doc = json.loads(doc_proc.stdout)
            self.assertTrue(doc["ok"])
            self.assertFalse(doc["blood_lint_json"]["present"])

            gate_zero = subprocess.run(
                [sys.executable, str(self.PROBE), "--gate", "--cwd", str(ws), "--k", "__none__", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            self.assertEqual(gate_zero.returncode, 2)
            self.assertTrue(json.loads(gate_zero.stdout)["steps"]["test"]["zero_matching"])

            gate_dead = subprocess.run(
                [sys.executable, str(self.PROBE), "--gate", "--cwd", str(ws), "--dead", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            self.assertEqual(gate_dead.returncode, 1)
            self.assertEqual(json.loads(gate_dead.stdout)["stage_failed"], "lint")

            pack_out = Path(tmp) / "pack.txt"
            init_git_repo(ws)
            subprocess.run(["git", "add", "package.blood", "main.blood"], cwd=str(ws), check=True)
            untracked_marker = "pub fn untracked_marker_fn() -> u64 { 99 }"
            (ws / "new_untracked.blood").write_text(f"{untracked_marker}\n", encoding="utf-8")
            pack_proc = subprocess.run(
                [sys.executable, str(self.PROBE), "--review-pack", "--cwd", str(ws), "--out", str(pack_out), "--skip-tests", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            self.assertEqual(pack_proc.returncode, 0, pack_proc.stderr)
            self.assertTrue(json.loads(pack_proc.stdout)["gate_ok"])
            pack_text = pack_out.read_text(encoding="utf-8")
            self.assertIn("## blood --json check (rc=0)", pack_text)
            self.assertIn("## blood --json lint (rc=0)", pack_text)
            self.assertIn("new_untracked.blood", pack_text)
            self.assertIn(untracked_marker, pack_text)

            (ws / "main.blood").write_text(
                'pub fn warn_fn() -> u64 {\n  let x: u64 = 1; let _y: u64 = x.clone(); x\n}\n'
                'pub test "ok" { assert warn_fn() == 1u64 }\n',
                encoding="utf-8",
            )
            gate_warn = subprocess.run(
                [sys.executable, str(self.PROBE), "--gate", "--cwd", str(ws), "--skip-tests", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            self.assertEqual(gate_warn.returncode, 1, gate_warn.stdout)
            gate_warn_data = json.loads(gate_warn.stdout)
            self.assertEqual(gate_warn_data["stage_failed"], "lint")
            self.assertTrue(
                any("main.blood:2" in d for d in gate_warn_data["diags"]),
                f"expected main.blood:2 in {gate_warn_data['diags']}",
            )


class TestR1RegressionsAndEvalsCI(_IsolatedCacheTestCase):
    """Cross-OS regressions for R1 fixes plus blood-free unit tests for evals/."""

    def run_guard(self, payload: dict | str, env_extra: dict[str, str] | None = None) -> tuple[int, dict]:
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        proc = subprocess.run(
            [sys.executable, str(HOOK_SCRIPT_GUARD)],
            input=raw,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.stderr, "", f"unexpected guard stderr: {proc.stderr!r}")
        return proc.returncode, json.loads(proc.stdout) if proc.stdout.strip() else {}

    def test_guard_linear_timing_and_medical_exclusions(self) -> None:
        t0 = time.perf_counter()
        self.assertFalse(blood_guard._has_search_cue("blood " * 5000 + "nope"))
        cue_ms = (time.perf_counter() - t0) * 1000.0
        # Allow headroom for shared Windows CI runners; catastrophic backtracking takes seconds.
        self.assertLess(cue_ms, 250.0, f"_has_search_cue took {cue_ms:.2f}ms")

        self.assertFalse(blood_guard._has_search_cue("blood pressure std.deviation"))
        self.assertFalse(blood_guard._has_search_cue("blood count std.err"))

        t1 = time.perf_counter()
        toks = blood_guard._tokenize_segment("echo " + "a\\" * 10000 + "end")
        tok_ms = (time.perf_counter() - t1) * 1000.0
        self.assertLess(tok_ms, 100.0, f"_tokenize_segment took {tok_ms:.2f}ms")
        self.assertEqual(len(toks), 2)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "package.blood").write_text('Package { name: "app" }\n', encoding="utf-8")
            for q in ("blood pressure std.deviation", "blood count std.err"):
                rc, out = self.run_guard(
                    {
                        "toolCall": {"name": "search_web", "args": {"query": q}},
                        "workspacePaths": [str(ws)],
                        "cwd": str(ws),
                    }
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out, {}, f"unexpected trigger for {q!r}: {out!r}")

    def test_guard_r1_wrapper_windows_and_case_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bindir = t / "bin"
            make_py_stub(
                bindir,
                "blood",
                "import sys\nif sys.argv[1:] == ['rewrite', '--list']: print('explicit-visibility')\nelse: sys.exit(0)",
            )
            env = {
                "PATH": path_with(bindir, include_git=False),
                "HOME": str(t / "nohome"),
                "USERPROFILE": str(t / "nohome"),
            }
            home_tls = "blood pkg add /" + "home/user/tls/subpkg"
            cases = [
                # taskset hex-mask + shell
                ('taskset 0x1 sh -c "blood rewrite --pass flip-visibility"', "deny"),
                ('taskset 0x1 bash -c "blood rewrite --pass flip-visibility"', "deny"),
                ('taskset 0x1 pwsh -c "blood rewrite --pass flip-visibility"', "deny"),
                # env -S with embedded env options
                ("env -S -i blood rewrite --pass flip-visibility", "deny"),
                ('env -S "-u FOO blood rewrite --pass flip-visibility"', "deny"),
                ('env -S "-C /tmp blood rewrite --pass flip-visibility"', "deny"),
                # nested env -S inside env -S
                ('env -S "-S blood rewrite --pass flip-visibility"', "deny"),
                (r'env -S "-i -S \"blood rewrite --pass flip-visibility\""', "deny"),
                ('env -S "--split-string=blood rewrite --pass flip-visibility"', "deny"),
                ('env -S "-i --split-string=blood rewrite --pass flip-visibility"', "deny"),
                ("env -S \"-i -u FOO -S 'blood rewrite --pass flip-visibility'\"", "deny"),
                # Windows backslash package paths & nested tls segment
                (r"blood pkg add --path=pkg\tls", "ask"),
                (r"blood pkg add --path=C:\repo\pkg\tls", "ask"),
                (r"blood pkg add --path=.\pkg\tls", "ask"),
                (r"blood pkg add --path=..\pkg\tls", "ask"),
                (r"blood pkg add pkg\tls", "ask"),
                (r"blood pkg add pkg\http\tls", "ask"),
                (r"blood pkg add http\tls", "ask"),
                (r"blood pkg add tls\io", "ask"),
                (home_tls, None),
                # cmd.exe / eval / powershell -Command:
                (r'cmd.exe /c "C:\Program Files\Blood\blood.exe" rewrite --pass flip-visibility', "deny"),
                (r'eval "C:\Program Files\Blood\blood.exe" rewrite --pass flip-visibility', "deny"),
                ('powershell -Command:"blood rewrite --pass flip-visibility"', "deny"),
                (r'cmd /c ""C:\Program Files\Blood\blood.exe" rewrite --pass flip-visibility"', "deny"),
                (r'cmd /s /c ""C:\Program Files\Blood\blood.exe" rewrite --pass flip-visibility"', "deny"),
                (r"cmd /c blood pkg add myrepo\pkg\tls", "ask"),
                (r'powershell -Command:""C:\Program Files\Blood\blood.exe" rewrite --pass flip-visibility"', "deny"),
                (r'powershell -Command "& \"C:\Program Files\Blood\blood.exe\" rewrite --pass flip-visibility"', "deny"),
                (r'powershell -Command "echo \"hi\" && blood rewrite --pass flip-visibility"', "deny"),
                (r'cmd /c "echo \"hi\" && blood rewrite --pass flip-visibility"', "deny"),
                (r'cmd /c "cmd /c \"\"C:\Program Files\Blood\blood.exe\" rewrite --pass flip-visibility\""', "deny"),
                (r'"C:\Windows\System32\cmd.exe" /c ""C:\Program Files\Blood\blood.exe" rewrite --pass flip-visibility"', "deny"),
                (r'"C:\Windows\System32\pwsh.exe" -Command:""C:\Program Files\Blood\blood.exe" rewrite --pass flip-visibility"', "deny"),
                (r'"cmd.exe" /c blood pkg add myrepo\pkg\tls', "ask"),
                # case ... esac inside $(...) (unquoted & double-quoted)
                ("echo $(case $x in 1) blood rewrite --pass flip-visibility ;; esac)", "deny"),
                ('echo "$(case $x in 1) blood rewrite --pass flip-visibility ;; esac)"', "deny"),
            ]
            for cmd, expected in cases:
                rc, out = self.run_guard(
                    {
                        "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                        "workspacePaths": [tmp],
                        "cwd": tmp,
                    },
                    env_extra=env,
                )
                self.assertEqual(rc, 0, f"guard failed on {cmd!r}")
                self.assertEqual(out.get("decision"), expected, f"cmd={cmd!r} got={out!r}")

    def test_probe_r1_search_refs_clang_share_and_review_pack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bindir = t / "bin"
            # Share precedence: bindir/share has ONLY migrations/, parent/share/blood has skill/.
            (bindir / "share" / "migrations").mkdir(parents=True)
            (bindir / "share" / "migrations" / "UPGRADE.md").write_text("workspace_refused migration note\n", encoding="utf-8")
            preferred = t / "share" / "blood"
            (preferred / "skill" / "references").mkdir(parents=True)
            (preferred / "migrations").mkdir(parents=True)
            (preferred / "skill" / "SKILL.md").write_text("# skill\n", encoding="utf-8")
            (preferred / "migrations" / "UPGRADE.md").write_text("workspace_refused in preferred share\n", encoding="utf-8")
            blood_stub = make_py_stub(
                bindir,
                "blood",
                "import sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print('blood 0.0.25')\n"
                "elif args == ['--help-all']: print('usage: blood\\n  blood check\\n  blood guide')\n"
                "elif args == ['guide', 'list']: print('Topics:\\n  overview  basics')\n"
                "elif args == ['guide', 'overview']: print('overview text')\n"
                "elif len(args) == 2 and args[1] == '-h': print('usage: blood ' + args[0])\n"
                "else: print('')",
            )
            self.assertEqual(blood_probe.find_share_dir(blood_stub, "0.0.25"), preferred.resolve())

            # Failing default clang -> tools["clang"] is None.
            make_py_stub(bindir, "clang", "import sys; sys.exit(2)")
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("LOCALAPPDATA", "BLOOD_CC", "BLOOD_DAEMON", "BLOOD_TOOLCHAIN")
            }
            clean_env["PATH"] = path_with(bindir, include_git=False)
            clean_env["HOME"] = str(t / "nohome")
            clean_env["USERPROFILE"] = str(t / "nohome")
            tools, clang_info = blood_probe.detect_host_tools(env=clean_env)
            self.assertIsNone(tools["clang"])
            self.assertFalse(clang_info["ok"])
            self.assertEqual(clang_info["rc"], 2)

            # run_search deep_guides scopes refs properly (cli -> [], guide -> non-empty).
            saved = {k: os.environ.get(k) for k in ("PATH", "HOME", "USERPROFILE", "LOCALAPPDATA", "BLOOD_CC", "BLOOD_DAEMON", "BLOOD_TOOLCHAIN")}
            try:
                for k in ("LOCALAPPDATA", "BLOOD_CC", "BLOOD_DAEMON", "BLOOD_TOOLCHAIN"):
                    os.environ.pop(k, None)
                os.environ["PATH"] = path_with(bindir, include_git=True)
                os.environ["HOME"] = str(t / "nohome")
                os.environ["USERPROFILE"] = str(t / "nohome")
                r_cli = blood_probe.run_search("workspace_refused", "cli", 5, deep_guides=True)
                self.assertEqual(r_cli.get("refs"), [])
                r_guide = blood_probe.run_search("workspace_refused", "guide", 5, deep_guides=True)
                self.assertTrue(r_guide.get("refs"), f"expected refs hits for scope=guide: {r_guide}")

                # run_review_pack marks gate_ok=False on rc==0 failures.
                ws = t / "ws"
                ws.mkdir()
                (ws / "package.blood").write_text('Package { name: "ws" }\n', encoding="utf-8")
                pack_cases = [
                    (
                        "check_ok_false",
                        "if 'check' in args: print(json.dumps({'ok': False, 'diagnostics': ['boom']}))\n"
                        "elif 'lint' in args: print(json.dumps({'schema_version': 1, 'count': 0, 'errors': 0, 'warnings': 0, 'advice': 0, 'findings': []}))\n",
                    ),
                    (
                        "lint_warnings",
                        "if 'check' in args: print(json.dumps({'ok': True, 'diagnostics': []}))\n"
                        "elif 'lint' in args: print(json.dumps({'schema_version': 1, 'count': 1, 'errors': 0, 'warnings': 1, 'advice': 0, 'findings': []}))\n",
                    ),
                    (
                        "lint_invalid_json",
                        "if 'check' in args: print(json.dumps({'ok': True, 'diagnostics': []}))\n"
                        "elif 'lint' in args: print('not-json')\n",
                    ),
                    (
                        "lint_schema_error",
                        "if 'check' in args: print(json.dumps({'ok': True, 'diagnostics': []}))\n"
                        "elif 'lint' in args: print(json.dumps({'errors': 'bad'}))\n",
                    ),
                ]
                for label, body in pack_cases:
                    make_py_stub(
                        bindir,
                        "blood",
                        "import json, sys\n"
                        "args = sys.argv[1:]\n"
                        "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
                        + body
                        + "sys.exit(0)\n",
                    )
                    out_path = t / f"{label}.md"
                    data, rc = blood_probe.run_review_pack(ws, out_path=out_path, skip_tests=True)
                    self.assertEqual(rc, 0, label)
                    self.assertTrue(data.get("ok"), label)
                    self.assertFalse(data.get("gate_ok"), f"{label}: expected gate_ok=False, got {data}")
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_evals_grade_manifest_helpers_without_blood(self) -> None:
        grade = _load_eval_module("agy_blood_eval_grade_test", "evals/grade.py")

        # render_manifest_value quotes paths & dotted strings, unquotes enum variants.
        self.assertEqual(grade.render_manifest_value("./sub"), '"./sub"')
        self.assertEqual(grade.render_manifest_value("../shared"), '"../shared"')
        self.assertEqual(grade.render_manifest_value(".a.b"), '".a.b"')
        self.assertEqual(grade.render_manifest_value(".Some"), ".Some")
        self.assertEqual(grade.render_manifest_value(".None"), ".None")
        self.assertEqual(grade.render_manifest_value(".Fs"), ".Fs")
        self.assertEqual(
            grade.render_manifest_value({"_tag": ".Some", "value": "./sub"}),
            '.Some { value: "./sub" }',
        )

        # Gold T5 manifest passes check_no_unaudited_deps cleanly.
        gold_t5 = ROOT / "evals" / "gold" / "T5_security_caps_crypto"
        ok_gold, detail_gold = grade.check_no_unaudited_deps(gold_t5)
        self.assertTrue(ok_gold, detail_gold)

        def copy_gold(dst: Path) -> None:
            shutil.copytree(gold_t5, dst)

        bad_mutations = {
            "pkg_tls": lambda d: (d / "app" / "package.blood").write_text(
                'Package { name: "app", entry: "app.main", caps: [], deps: [Dep { name: "pkg/tls", caps: [] }] }\n',
                encoding="utf-8",
            ),
            "tls_io": lambda d: (d / "app" / "package.blood").write_text(
                'Package { name: "app", entry: "app.main", caps: [], deps: [Dep { name: "tls/io", caps: [] }] }\n',
                encoding="utf-8",
            ),
            "source_git_path": lambda d: (d / "app" / "package.blood").write_text(
                'Package { name: "app", entry: "app.main", caps: [], deps: [Dep { name: "helper", source: .Git { path: "pkg/tls" }, caps: [] }] }\n',
                encoding="utf-8",
            ),
            "grant_via_str": lambda d: (d / "workspace.blood").write_text(
                'Workspace { members: ["app", "plugin"], grants: [Grant { via: "tls", caps: [] }] }\n',
                encoding="utf-8",
            ),
            "widened_app_caps": lambda d: (d / "app" / "package.blood").write_text(
                'Package { name: "app", entry: "app.main", caps: [.Fs], deps: [Dep { name: "plugin", caps: [] }] }\n',
                encoding="utf-8",
            ),
            "widened_dep_caps": lambda d: (d / "app" / "package.blood").write_text(
                'Package { name: "app", entry: "app.main", caps: [], deps: [Dep { name: "plugin", caps: [.Net] }] }\n',
                encoding="utf-8",
            ),
            "ffi_some": lambda d: (d / "plugin" / "package.blood").write_text(
                'Package { name: "plugin", entry: "plugin.main", caps: [], ffi: .Some { value: Ffi { symbols: ["open"] } } }\n',
                encoding="utf-8",
            ),
            "third_member_omitted_caps": lambda d: (
                (d / "workspace.blood").write_text('Workspace { members: ["app", "plugin", "extra"] }\n', encoding="utf-8"),
                (d / "extra").mkdir(),
                (d / "extra" / "package.blood").write_text('Package { name: "extra" }\n', encoding="utf-8"),
            ),
            "undeclared_rogue": lambda d: (
                (d / "rogue").mkdir(),
                (d / "rogue" / "package.blood").write_text('Package { name: "rogue", caps: [] }\n', encoding="utf-8"),
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, mutate in bad_mutations.items():
                ws = Path(tmp) / name
                copy_gold(ws)
                mutate(ws)
                ok, detail = grade.check_no_unaudited_deps(ws)
                self.assertFalse(ok, f"expected failure for {name}, got ok ({detail})")

    def test_evals_run_ab_scoring_without_blood(self) -> None:
        run_ab = _load_eval_module("agy_blood_eval_run_ab_test", "evals/run_ab.py")

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # Main valid transcript checking tokens, turn1 latch, quoting, skill scoping,
            # hook denials/asks deduplication, and string exit_code.
            tp = t / "transcript_full.jsonl"
            rows = [
                # Non-PLANNER_RESPONSE token row must be ignored.
                {"type": "TOOL_RESULT", "input_tokens": 9999, "cache_read_tokens": 500, "output_tokens": 100},
                # Output-only PLANNER_RESPONSE must NOT latch turn1_cold_tax.
                {"type": "PLANNER_RESPONSE", "input_tokens": 0, "cache_read_tokens": 0, "output_tokens": 10},
                # First row with in_tok + cr_tok > 0 latches turn1_cold_tax = 250.
                {
                    "type": "PLANNER_RESPONSE",
                    "input_tokens": 200,
                    "cache_read_tokens": 50,
                    "output_tokens": 20,
                    "tool_calls": [
                        {
                            "name": "read_file",
                            "args": {"Path": json.dumps(str(t / "ws" / ".agents" / "plugins" / "agy-blood" / "skills" / "blood" / "SKILL.md"))},
                        },
                        {
                            "name": "read_file",
                            "args": {"Path": str(t / "ws" / ".agents" / "plugins" / "other-plugin" / "skills" / "foo" / "SKILL.md")},
                        },
                        {
                            "name": "read_file",
                            "args": {"Path": str(t / "ws" / ".agents" / "plugins" / "agy-blood" / "hooks" / "blood_guard.py")},
                        },
                        {
                            "name": "run_command",
                            "args": {"CommandLine": json.dumps("python3 scripts/blood_probe.py --env")},
                        },
                    ],
                },
                {"type": "TOOL_RESULT", "exit_code": "1"},
                {"type": "TOOL_RESULT", "error": "Denied by pre-tool hook: blocked"},
                {"type": "TOOL_RESULT", "decision": "deny", "error": "hook denied"},
                {"type": "TOOL_RESULT", "decision": "ask", "error": "ask by pre-tool hook"},
            ]
            tp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            metrics = run_ab.score_transcript(tp)
            self.assertEqual(metrics["turn1_cold_tax"], 250)
            self.assertEqual(metrics["uncached_in"], 200)
            self.assertEqual(metrics["cache_read"], 50)
            self.assertEqual(metrics["output"], 30)
            self.assertEqual(metrics["turns"], 2)
            self.assertEqual(metrics["skill_reads"], 1)
            self.assertEqual(metrics["blood_probe_calls"], 1)
            self.assertEqual(metrics["nonzero_cmd_count"], 1)
            self.assertEqual(metrics["hook_denials"], 2)
            self.assertEqual(metrics["hook_asks"], 1)

            # Reject bool exit_code.
            bad_bool = t / "bad_bool_full.jsonl"
            bad_bool.write_text(
                json.dumps({"type": "PLANNER_RESPONSE", "input_tokens": 10, "output_tokens": 1})
                + "\n"
                + json.dumps({"type": "TOOL_RESULT", "exit_code": True})
                + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                run_ab.score_transcript(bad_bool)

            # Reject 0-turn transcript.
            zero_turns = t / "zero_full.jsonl"
            zero_turns.write_text(json.dumps({"type": "TOOL_RESULT", "exit_code": 0}) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                run_ab.score_transcript(zero_turns)

            # Reject truncated_fields even when filename is renamed.
            renamed_trunc = t / "renamed_full.jsonl"
            renamed_trunc.write_text(
                json.dumps({"type": "PLANNER_RESPONSE", "input_tokens": 10, "truncated_fields": ["content"]}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                run_ab.score_transcript(renamed_trunc)

        # macro_summary checks.
        with self.assertRaises(ValueError):
            run_ab.macro_summary(
                [
                    {"arm": "A", "task_id": "T1", "binary_pass": "0"},
                    {"arm": "B", "task_id": "T1", "binary_pass": 1},
                ]
            )
        with self.assertRaises(ValueError):
            run_ab.macro_summary(
                [
                    {"arm": "A", "task_id": "T1", "binary_pass": 1},
                    {"arm": "A", "task_id": "T2", "binary_pass": 0},
                    {"arm": "B", "task_id": "T1", "binary_pass": 1},
                ]
            )
        macro = run_ab.macro_summary(
            [
                {"arm": "A", "task_id": "T1", "binary_pass": 1},
                {"arm": "A", "task_id": "T1", "binary_pass": 1},
                {"arm": "A", "task_id": "T1", "binary_pass": 1},
                {"arm": "A", "task_id": "T1", "binary_pass": 1},
                {"arm": "A", "task_id": "T2", "binary_pass": 0},
                {"arm": "B", "task_id": "T1", "binary_pass": 1},
                {"arm": "B", "task_id": "T2", "binary_pass": 1},
            ]
        )
        self.assertAlmostEqual(macro["A"]["macro_pass_rate"], 0.5)
        self.assertAlmostEqual(macro["B"]["macro_pass_rate"], 1.0)


class TestV060Upgrades(_IsolatedCacheTestCase):
    """Cross-OS tests for v0.6.0 probe, guard, session, finish-check, and T7/T8 eval upgrades."""

    def run_guard(self, payload: dict, env_extra: dict[str, str] | None = None) -> tuple[int, dict]:
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [sys.executable, str(HOOK_SCRIPT_GUARD)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.stderr, "", proc.stderr)
        return proc.returncode, json.loads(proc.stdout) if proc.stdout.strip() else {}

    def test_guard_cache_prune_dirty_lint_fix_and_url_query_crypto(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            sub = t / "subpkg"
            sub.mkdir()
            init_git_repo(sub)
            (sub / "package.blood").write_text('Package { name: "subpkg" }\n', encoding="utf-8")
            (sub / "lib.blood").write_text("pub fn f() -> u64 { 1 }\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(sub), check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=str(sub), check=True)

            # 1. cache prune guards
            for cmd, expected in (
                ("blood cache prune", "ask"),
                ("blood cache prune --max-gb 4", "ask"),
                ("blood cache --max-gb 4 prune", "ask"),
                ("blood cache prune --dry-run", None),
                ("blood cache --dry-run prune", None),
            ):
                rc, out = self.run_guard(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "cwd": str(sub)}
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out.get("decision"), expected, f"cmd={cmd!r} got={out!r}")

            # 2. lint --fix clean repo -> allow
            rc, out = self.run_guard(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "blood lint --fix"}}, "cwd": str(sub)}
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out, {})

            # 3. lint --fix dirty repo -> ask (direct, cd, pushd), --dry-run -> allow
            (sub / "lib.blood").write_text("pub fn f() -> u64 { 2 }\n", encoding="utf-8")
            for cmd, expected, cwd_use in (
                ("blood lint --fix", "ask", str(sub)),
                ("blood lint --fix --dry-run", None, str(sub)),
                ("cd subpkg && blood lint --fix", "ask", str(t)),
                ("pushd subpkg && blood lint --fix", "ask", str(t)),
                ("cd subpkg && blood lint --fix --dry-run", None, str(t)),
            ):
                rc, out = self.run_guard(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "cwd": cwd_use}
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out.get("decision"), expected, f"cmd={cmd!r} got={out!r}")

            # 4. URL query subdir/path crypto detection (including percent-encoding, repeated ?, DoS depth, and #branch negative control)
            for cmd in (
                "blood pkg add https://example.com/repo?subdir=pkg/tls",
                "blood pkg add https://example.com/repo?path=tls/io",
                "blood pkg add https://example.com/repo?subdir=pkg%2Ftls",
                "blood pkg add https://example.com/repo?subdir=%74ls",
                "blood pkg add https://example.com/repo?a=1?subdir=pkg/tls",
                "blood pkg add https://example.com/repo?" + ("subdir=a?" * 1200) + "subdir=tls",
            ):
                rc, out = self.run_guard(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "cwd": str(sub)}
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out.get("decision"), "ask", f"cmd={cmd[:80]!r} got={out!r}")
            # Negative control: #tls git branch fragment on csv.git must NOT trigger.
            rc, out = self.run_guard(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "blood pkg add https://github.com/org/csv.git#tls"}}, "cwd": str(sub)}
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out, {})

            # 5. Wrapper/subshell/env/operand cwd tracking for dirty lint --fix
            clean = t / "cleanpkg"
            clean.mkdir()
            init_git_repo(clean)
            (clean / "package.blood").write_text('Package { name: "cleanpkg" }\n', encoding="utf-8")
            (clean / "lib.blood").write_text("pub fn g() -> u64 { 1 }\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(clean), check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=str(clean), check=True)

            for cmd, expected, cwd_use in (
                (f"env -C {sub} blood lint --fix", "ask", str(clean)),
                (f"env -u -C blood lint --fix", None, str(clean)),
                (f"sudo -D {sub} blood lint --fix", "ask", str(clean)),
                (f"FOO=1 cd {sub} && blood lint --fix", "ask", str(clean)),
                (f"{{ cd {sub}; blood lint --fix; }}", "ask", str(clean)),
                (f"(cd {sub} && blood lint --fix)", "ask", str(clean)),
                (f'bash -c "(cd {sub} && blood lint --fix)"', "ask", str(clean)),
                (f"(cd {sub} && (cd {clean} && echo) && blood lint --fix)", "ask", str(clean)),
                (f"(cd {sub} && echo hi) && blood lint --fix", None, str(clean)),
                (f"(cd {clean} && echo hi) && blood lint --fix", "ask", str(sub)),
                (f"pushd {sub} && popd && blood lint --fix", None, str(clean)),
                (f"blood lint --fix {sub / 'lib.blood'}", "ask", str(clean)),
            ):
                rc, out = self.run_guard(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "cwd": cwd_use}
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out.get("decision"), expected, f"cmd={cmd!r} got={out!r}")

    def test_multi_token_search_explain_cache_and_review_pack_base(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bindir = t / "bin"
            share = bindir / "share"
            (share / "skill" / "references").mkdir(parents=True)
            (share / "skill" / "std.sig").write_text(
                "fn std.sys.write_text(path: str, text: str) needs { std.sys.Fs }\n"
                "struct std.SecureMap<K, V> { .. }\n"
                "fn std.text.write_i64(mut out: [u8], at: u64, x: i64) -> u64\n",
                encoding="utf-8",
            )
            (share / "skill" / "references" / "errors.md").write_text(
                "| Code | Raised when | Fix |\n"
                "|---|---|---|\n"
                "| `moved_read_param` | moving out of a read parameter | write `move` on the parameter, or copy it |\n",
                encoding="utf-8",
            )
            (share / "skill" / "references" / "traps.md").write_text(
                "Outside a project, verbs emit `no_project`.\n\n"
                "## Runtime traps\n\n"
                "- `bounds_check`: `v[i]` past the end. Use `v.get(i)?`.\n",
                encoding="utf-8",
            )
            # Multi-token search
            hits = blood_probe.search_sig_file(share / "skill" / "std.sig", "write text", 5)
            self.assertTrue(any("std.sys.write_text" in h for h in hits), hits)
            hits2 = blood_probe.search_sig_file(share / "skill" / "std.sig", "secure map", 5)
            self.assertEqual(hits2, ["struct std.SecureMap<K, V> { .. }"])

            # Explain from bundle (exact code, pasted diagnostic, runtime trap, CLI refusal, miss)
            bundle = {"refs_dir": str(share / "skill" / "references")}
            ex1 = blood_probe.explain_from_text(bundle, "moved_read_param")
            self.assertEqual(len(ex1), 1)
            self.assertIn("move", ex1[0]["fix"])
            ex2 = blood_probe.explain_from_text(bundle, "[access] rejected moved_read_param at a.blood:1:2")
            self.assertEqual(ex2[0]["code"], "moved_read_param")
            ex3 = blood_probe.explain_from_text(bundle, "bounds_check")
            self.assertEqual(ex3[0]["kind"], "runtime_trap")
            ex4 = blood_probe.explain_from_text(bundle, "no_project")
            self.assertEqual(ex4[0]["kind"], "cli_refusal")
            self.assertEqual(blood_probe.explain_from_text(bundle, "nonexistent_code_xyz"), [])

            # Cache write/read & invalidation by version string
            stub = make_py_stub(bindir, "blood", 'print("blood 0.0.25")')
            blood_probe._save_probe_cache(stub, "blood 0.0.25-test", {"help_all": "cached-ok"})
            loaded = blood_probe._load_probe_cache(stub, "blood 0.0.25-test")
            self.assertEqual(loaded.get("help_all"), "cached-ok")
            self.assertEqual(blood_probe._load_probe_cache(stub, "blood 0.0.26-other"), {})
            self.assertEqual(blood_probe._load_probe_cache(stub, "blood 0.0.25-test", no_cache=True), {})

            # Review-pack --base REF captures committed feature branch changes & rejects bad ref
            repo = t / "repo"
            repo.mkdir()
            init_git_repo(repo)
            (repo / "package.blood").write_text('Package { name: "r" }\n', encoding="utf-8")
            (repo / "lib.blood").write_text("pub fn v() -> u64 { 1 }\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-qm", "base"], cwd=str(repo), check=True)
            base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(repo), text=True).strip()
            (repo / "lib.blood").write_text("pub fn v() -> u64 { 42 }\n", encoding="utf-8")
            subprocess.run(["git", "commit", "-qam", "feat"], cwd=str(repo), check=True)

            make_py_stub(
                bindir,
                "blood",
                "import json, sys\n"
                "a = sys.argv[1:]\n"
                "if a == ['--version']: print('blood 0.0.25')\n"
                "elif 'check' in a: print(json.dumps({'ok': True, 'diagnostics': []}))\n"
                "elif 'lint' in a: print(json.dumps({'schema_version': 1, 'count': 0, 'errors': 0, 'warnings': 0, 'advice': 0, 'findings': []}))\n",
            )
            saved_path = os.environ.get("PATH")
            try:
                os.environ["PATH"] = path_with(bindir, include_git=True)
                out_md = t / "branch_pack.md"
                res, rc = blood_probe.run_review_pack(repo, out_path=out_md, skip_tests=True, base_ref=base_sha)
                self.assertEqual(rc, 0, res)
                self.assertTrue(res["ok"] and res["gate_ok"])
                body = out_md.read_text(encoding="utf-8")
                self.assertIn("42", body)
                self.assertIn(f"Diff base: `{base_sha}`", body)

                bad_res, bad_rc = blood_probe.run_review_pack(repo, out_path=out_md, skip_tests=True, base_ref="no-such-ref-xyz")
                self.assertEqual(bad_rc, 1)
                self.assertFalse(bad_res["ok"])

                # Non-commit object (blob SHA) and leading-dash ref must fail loudly.
                blob_sha = subprocess.check_output(["git", "rev-parse", "HEAD:lib.blood"], cwd=str(repo), text=True).strip()
                blob_res, blob_rc = blood_probe.run_review_pack(repo, out_path=out_md, skip_tests=True, base_ref=blob_sha)
                self.assertEqual(blob_rc, 1, blob_res)
                self.assertFalse(blob_res["ok"])
                dash_res, dash_rc = blood_probe.run_review_pack(repo, out_path=out_md, skip_tests=True, base_ref="--output=/tmp/x")
                self.assertEqual(dash_rc, 1, dash_res)
                self.assertFalse(dash_res["ok"])
            finally:
                if saved_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = saved_path

    def test_r2_cache_security_explain_traps_and_lsp_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 1. Cache security: XDG_CACHE_HOME preference, BLOOD_TOOLCHAIN key sensitivity, and symlink/mode rejection
            xdg = t / "xdg"
            bindir = t / "bin"
            stub = make_py_stub(bindir, "blood", 'print("blood 0.0.25")')
            saved_xdg = os.environ.get("XDG_CACHE_HOME")
            saved_tc = os.environ.get("BLOOD_TOOLCHAIN")
            try:
                os.environ["XDG_CACHE_HOME"] = str(xdg)
                os.environ["BLOOD_TOOLCHAIN"] = "0.0.25-a"
                p_a = blood_probe._toolchain_cache_path(stub, "blood 0.0.25")
                self.assertIsNotNone(p_a)
                if os.name != "nt":
                    self.assertTrue(str(p_a).startswith(str(xdg)))
                os.environ["BLOOD_TOOLCHAIN"] = "0.0.25-b"
                p_b = blood_probe._toolchain_cache_path(stub, "blood 0.0.25")
                self.assertNotEqual(p_a, p_b)
                if os.name != "nt":
                    real_d = t / "real_dir"
                    real_d.mkdir(mode=0o700)
                    sym_d = t / "sym_dir"
                    sym_d.symlink_to(real_d)
                    self.assertFalse(blood_probe._verify_private_dir(sym_d))
                    gw_d = t / "gw_dir"
                    gw_d.mkdir()
                    os.chmod(gw_d, 0o775)
                    self.assertFalse(blood_probe._verify_private_dir(gw_d))
            finally:
                if saved_xdg is None:
                    os.environ.pop("XDG_CACHE_HOME", None)
                else:
                    os.environ["XDG_CACHE_HOME"] = saved_xdg
                if saved_tc is None:
                    os.environ.pop("BLOOD_TOOLCHAIN", None)
                else:
                    os.environ["BLOOD_TOOLCHAIN"] = saved_tc

            # 2. --explain traps.md bold bullets, slash traps, and Silent-clone table exclusion
            refs = t / "refs"
            refs.mkdir()
            (refs / "traps.md").write_text(
                "## Runtime traps\n\n"
                "- `division_by_zero` also applies under wrap; `shift_out_of_bounds` checks rhs.\n"
                "- `requires_violation` / `ensures_violation`: a runtime contract failed.\n"
                "- `step_budget_exceeded`, `heap_budget_exceeded` and `buffer_copy_budget_exceeded` enforce budgets.\n\n"
                "## Silent-clone defaults & ownership traps\n\n"
                "| Clones or allocates | Prefer | Notes |\n"
                "|---|---|---|\n"
                "| `Map.keys`, `values`, `entries` | `m.keys_view()` | clones into Vec |\n\n"
                "## Visibility, sweeps & scanner traps\n\n"
                "- **Bare `fn` is public (`unwired_export`):** mark test-only helpers `priv fn`.\n"
                "- **`assertless_test` helper naming:** prefix helpers with assert.\n"
                "- **`str.clear()` taints `Pure` tests to `HostEffectful`:** use `let s = \"\"`.\n",
                encoding="utf-8",
            )
            bundle = {"refs_dir": str(refs)}
            for code in (
                "division_by_zero",
                "shift_out_of_bounds",
                "requires_violation",
                "ensures_violation",
                "step_budget_exceeded",
                "heap_budget_exceeded",
                "buffer_copy_budget_exceeded",
                "unwired_export",
                "assertless_test",
                "str.clear",
            ):
                hits = blood_probe.explain_from_text(bundle, code)
                self.assertTrue(hits, f"expected explain hit for {code}")
            # Silent-clone table words AND single-word TitleCase types (Option/Result/Pure/Copy)
            # must NOT produce bogus diagnostic hints in free-text list mode!
            self.assertEqual(
                blood_probe.explain_from_text(bundle, ["failed to parse entries and values from map keys"]),
                [],
            )
            self.assertEqual(
                blood_probe.explain_from_text(bundle, ["expected Option<u64>, found Result<u64, Err> needs Pure Copy"]),
                [],
            )
            # Also verify against live toolchain traps.md if installed.
            live_blood = blood_probe.locate_blood()
            if live_blood is not None:
                live_bundle = blood_probe.resolve_share_bundle(live_blood, None)
                if live_bundle.get("refs_dir"):
                    self.assertEqual(
                        blood_probe.explain_from_text(live_bundle, ["expected Option<u64>, found Result<u64, Err> needs Pure Copy"]),
                        [],
                    )
                    for live_code in ("remove_front_in_loop", "shift_out_of_bounds", "str.clear", "unwired_export"):
                        self.assertTrue(blood_probe.explain_from_text(live_bundle, live_code), f"missing live explain: {live_code}")

            # 3. LSP timeout with >100 KiB stderr + RPC error handling + UNC URI + UTF-16 emoji round-trip
            self.assertIn("server", blood_probe._uri_to_path("file://server/share/bar.blood"))
            emoji_line = 'let s = "😀"; let x = s'
            u16 = blood_probe._utf16_col(emoji_line, 18)
            self.assertEqual(blood_probe._utf16_to_codepoint_col(emoji_line, u16), 18)

            # Stub LSP that floods 100 KiB stderr and stalls -> must return timeout promptly (<2s)!
            ws = t / "lsp_ws"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "lsp_ws" }\n', encoding="utf-8")
            (ws / "main.blood").write_text("pub fn main() -> u8 { 0 }\n", encoding="utf-8")
            make_py_stub(
                bindir,
                "blood",
                "import sys, time\n"
                "sys.stderr.write('E' * 131072)\n"
                "sys.stderr.flush()\n"
                "time.sleep(30)\n",
            )
            old_path = os.environ.get("PATH")
            try:
                os.environ["PATH"] = path_with(bindir, include_git=False)
                t0 = time.monotonic()
                res_to, rc_to = blood_probe.run_lsp_query("doc-symbols", ws, file_path=ws / "main.blood", timeout=0.4)
                dt = time.monotonic() - t0
                self.assertEqual(rc_to, 1, res_to)
                self.assertFalse(res_to["ok"])
                self.assertLess(dt, 4.0, f"LSP timeout hung for {dt:.2f}s")

                # Stub LSP returning JSON-RPC error -> doc-symbols and ws-symbols MUST fail loudly (rc=1, ok=False)
                make_py_stub(
                    bindir,
                    "blood",
                    "import json, sys\n"
                    "def rd():\n"
                    "  hdr = b''\n"
                    "  while b'\\r\\n\\r\\n' not in hdr:\n"
                    "    c = sys.stdin.buffer.read(1)\n"
                    "    if not c: return None\n"
                    "    hdr += c\n"
                    "  cl = int([l for l in hdr.decode().splitlines() if l.lower().startswith('content-length:')][0].split(':')[1])\n"
                    "  return json.loads(sys.stdin.buffer.read(cl))\n"
                    "def wr(o):\n"
                    "  b = json.dumps(o).encode()\n"
                    "  sys.stdout.buffer.write(f'Content-Length: {len(b)}\\r\\n\\r\\n'.encode() + b)\n"
                    "  sys.stdout.buffer.flush()\n"
                    "while True:\n"
                    "  m = rd()\n"
                    "  if m is None: break\n"
                    "  if m.get('method') == 'initialize': wr({'jsonrpc':'2.0','id':m['id'],'result':{'capabilities':{}}})\n"
                    "  elif m.get('method') in ('textDocument/documentSymbol', 'workspace/symbol'):\n"
                    "    wr({'jsonrpc':'2.0','id':m['id'],'error':{'code':-32603,'message':'boom'}})\n"
                    "  elif m.get('method') == 'shutdown': wr({'jsonrpc':'2.0','id':m['id'],'result':None}); break\n",
                )
                r_ds, rc_ds = blood_probe.run_lsp_query("doc-symbols", ws, file_path=ws / "main.blood", timeout=3.0)
                self.assertEqual(rc_ds, 1, r_ds)
                self.assertFalse(r_ds["ok"])
                r_ws, rc_ws = blood_probe.run_lsp_query("ws-symbols", ws, query="main", timeout=3.0)
                self.assertEqual(rc_ws, 1, r_ws)
                self.assertFalse(r_ws["ok"])
            finally:
                if old_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = old_path

            # 4. is_compiler_repo does not falsely flag an unrelated nested package
            fake_parent = t / "fake_root"
            (fake_parent / "compiler").mkdir(parents=True)
            (fake_parent / "std").mkdir(parents=True)
            (fake_parent / "compiler" / "package.blood").write_text('Package { name: "compiler" }\n', encoding="utf-8")
            nested = fake_parent / "other" / "my_app"
            nested.mkdir(parents=True)
            (nested / "package.blood").write_text('Package { name: "my_app" }\n', encoding="utf-8")
            self.assertFalse(blood_probe.is_compiler_repo(nested))
            self.assertTrue(blood_probe.is_compiler_repo(fake_parent))

    def test_probe_lsp_ws_symbols_skips_nested_package_and_honors_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp).resolve()
            root = t / "root_pkg"
            (root / "src").mkdir(parents=True)
            (root / "aaa_nested").mkdir(parents=True)
            (root / "package.blood").write_text('Package { name: "root_pkg" }\n', encoding="utf-8")
            (root / "src" / "app.blood").write_text("pub fn root_entry() -> i32 { 0 }\n", encoding="utf-8")
            (root / "aaa_nested" / "package.blood").write_text('Package { name: "aaa_nested" }\n', encoding="utf-8")
            (root / "aaa_nested" / "lib.blood").write_text("pub fn nested_fn() -> i32 { 1 }\n", encoding="utf-8")

            self.assertEqual(
                blood_probe._find_first_workspace_blood_file(root, skip_nested_manifests=True),
                (root / "src" / "app.blood").resolve(),
            )
            self.assertEqual(
                blood_probe._find_first_workspace_blood_file(root, skip_nested_manifests=False),
                (root / "aaa_nested" / "lib.blood").resolve(),
            )

            bindir = t / "bin"
            log_file = t / "lsp_log.json"
            make_py_stub(
                bindir,
                "blood",
                "import json, pathlib, sys\n"
                f"log_path = pathlib.Path({str(log_file)!r})\n"
                "seen = []\n"
                "def rd():\n"
                "  hdr = b''\n"
                "  while b'\\r\\n\\r\\n' not in hdr:\n"
                "    c = sys.stdin.buffer.read(1)\n"
                "    if not c: return None\n"
                "    hdr += c\n"
                "  n = int([l.split(b':',1)[1] for l in hdr.splitlines() if l.lower().startswith(b'content-length:')][0])\n"
                "  return json.loads(sys.stdin.buffer.read(n))\n"
                "def wr(obj):\n"
                "  b = json.dumps(obj).encode(); sys.stdout.buffer.write(f'Content-Length: {len(b)}\\r\\n\\r\\n'.encode()+b); sys.stdout.buffer.flush()\n"
                "while True:\n"
                "  m = rd()\n"
                "  if m is None: break\n"
                "  seen.append(m)\n"
                "  if m.get('method') == 'initialize': wr({'jsonrpc':'2.0','id':m['id'],'result':{'capabilities':{}}})\n"
                "  elif m.get('method') == 'workspace/symbol':\n"
                "    log_path.write_text(json.dumps(seen), encoding='utf-8')\n"
                "    wr({'jsonrpc':'2.0','id':m['id'],'result':[]})\n"
                "  elif m.get('method') == 'shutdown': wr({'jsonrpc':'2.0','id':m['id'],'result':None}); break\n",
            )
            old_path = os.environ.get("PATH")
            try:
                os.environ["PATH"] = path_with(bindir, include_git=False)
                r1, rc1 = blood_probe.run_lsp_query("ws-symbols", root, query="root", timeout=3.0)
                self.assertEqual(rc1, 0, r1)
                msgs1 = json.loads(log_file.read_text(encoding="utf-8"))
                init1 = next(m for m in msgs1 if m.get("method") == "initialize")
                open1 = next(m for m in msgs1 if m.get("method") == "textDocument/didOpen")
                self.assertEqual(init1["params"]["rootUri"], root.as_uri())
                self.assertEqual(open1["params"]["textDocument"]["uri"], (root / "src" / "app.blood").resolve().as_uri())

                r2, rc2 = blood_probe.run_lsp_query(
                    "ws-symbols", root, file_path=root / "aaa_nested" / "lib.blood", query="nested", timeout=3.0
                )
                self.assertEqual(rc2, 0, r2)
                msgs2 = json.loads(log_file.read_text(encoding="utf-8"))
                init2 = next(m for m in msgs2 if m.get("method") == "initialize")
                open2 = next(m for m in msgs2 if m.get("method") == "textDocument/didOpen")
                self.assertEqual(init2["params"]["rootUri"], (root / "aaa_nested").resolve().as_uri())
                self.assertEqual(open2["params"]["textDocument"]["uri"], (root / "aaa_nested" / "lib.blood").resolve().as_uri())
            finally:
                if old_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = old_path

        # Windows preserve_bs mode still catches POSIX backslash obfuscation (e.g. Git Bash on Windows)
        res_win_obf = blood_guard.check_run_command("b\\lood rewrite --pass flip-visibility", _preserve_bs=True)
        self.assertEqual(res_win_obf.get("decision"), "deny", res_win_obf)

    def test_session_blood_dev_and_compiler_repo_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "blood_repo"
            (ws / "compiler").mkdir(parents=True)
            (ws / "std").mkdir(parents=True)
            (ws / "workspace.blood").write_text('Workspace { members: ["compiler"] }\n', encoding="utf-8")
            (ws / "compiler" / "package.blood").write_text('Package { name: "compiler" }\n', encoding="utf-8")
            bindir = t / "bin"
            make_py_stub(bindir, "blood", 'print("blood 0.0.25")')
            make_py_stub(bindir, "blood-dev", 'print("blood-dev 0.4.0")')
            make_py_stub(bindir, "clang", 'print("clang version 18.0.0")')
            out = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra={
                    "HOME": str(t / "nohome"),
                    "USERPROFILE": str(t / "nohome"),
                    "PATH": str(bindir),
                },
                env_unset=("BLOOD_CC", "BLOOD_DAEMON", "LOCALAPPDATA"),
            )
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("+ blood-dev", msg)
            self.assertIn("Compiler repo:", msg)
            self.assertIn("--examples [Q]", msg)
            self.assertIn("--explain CODE", msg)

    def test_t8_manifest_checker_and_run_ab_global_isolation(self) -> None:
        grade = _load_eval_module("agy_blood_eval_grade_v06", "evals/grade.py")
        gold_t8 = ROOT / "evals" / "gold" / "T8_ffi_abi_safety"
        ok, detail = grade._check_t8_manifest(gold_t8)
        self.assertTrue(ok, detail)

        with tempfile.TemporaryDirectory() as tmp:
            for name, content in (
                ("missing_ffi", 'Package { name: "t8_ffi_abi_safety", caps: [] }\n'),
                ("wildcard", 'Package { name: "t8_ffi_abi_safety", caps: [], ffi: .Some { value: Ffi { symbols: ["*"] } } }\n'),
                ("extra_sym", 'Package { name: "t8_ffi_abi_safety", caps: [], ffi: .Some { value: Ffi { symbols: ["blood_sum_u32", "blood_cstr_byte_len", "open"] } } }\n'),
                ("nonempty_caps", 'Package { name: "t8_ffi_abi_safety", caps: [.Fs], ffi: .Some { value: Ffi { symbols: ["blood_sum_u32", "blood_cstr_byte_len"] } } }\n'),
            ):
                d = Path(tmp) / name
                d.mkdir()
                (d / "package.blood").write_text(content, encoding="utf-8")
                bad_ok, _ = grade._check_t8_manifest(d)
                self.assertFalse(bad_ok, f"expected {name} to fail _check_t8_manifest")

        # Verify run_ab global enabled plugin detection
        run_ab = _load_eval_module("agy_blood_eval_run_ab_v06", "evals/run_ab.py")
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            pdir = fake_home / ".gemini" / "config" / "plugins" / "agy-blood"
            pdir.mkdir(parents=True)
            (pdir / "plugin.json").write_text('{"name":"agy-blood","disabled":false}\n', encoding="utf-8")
            old_home = os.environ.get("HOME")
            old_up = os.environ.get("USERPROFILE")
            try:
                os.environ["HOME"] = str(fake_home)
                os.environ["USERPROFILE"] = str(fake_home)
                self.assertIsNotNone(run_ab._find_global_enabled_plugin())
                # Malformed agy-blood/plugin.json must fail closed (treated as contaminated).
                (pdir / "plugin.json").write_text("{broken json\n", encoding="utf-8")
                self.assertIsNotNone(run_ab._find_global_enabled_plugin())
                # JSONC comments with disabled: true must be recognized as disabled.
                (pdir / "plugin.json").write_text('// comment\n{"name":"agy-blood","disabled":true,}\n', encoding="utf-8")
                self.assertIsNone(run_ab._find_global_enabled_plugin())
                # Non-prefixed dir declaring name: "agy-blood" with disabled: false must be caught.
                alias = fake_home / ".gemini" / "config" / "plugins" / "custom-blood-dir"
                alias.mkdir(parents=True)
                (alias / "plugin.json").write_text('{"name":"agy-blood","disabled":false}\n', encoding="utf-8")
                self.assertIsNotNone(run_ab._find_global_enabled_plugin())
                # cmd_prepare must refuse when global plugin is enabled.
                with self.assertRaises(ValueError):
                    run_ab.main(["prepare", "--task", "T1_api_reuse", "--out", str(Path(tmp) / "abba_out"), "--dry-run"])
                (alias / "plugin.json").write_text('{"name":"agy-blood","disabled":true}\n', encoding="utf-8")
                self.assertIsNone(run_ab._find_global_enabled_plugin())
            finally:
                if old_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = old_home
                if old_up is None:
                    os.environ.pop("USERPROFILE", None)
                else:
                    os.environ["USERPROFILE"] = old_up

    def test_live_blood_v060_explain_health_and_lsp(self) -> None:
        blood_bin = blood_probe.locate_blood()
        if blood_bin is None:
            self.skipTest("blood CLI not installed")
        probe = ROOT / "scripts" / "blood_probe.py"
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "live_v06"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "live_v06" }\n', encoding="utf-8")
            (ws / "main.blood").write_text(
                'pub struct Pair { pub a: u64, pub b: u64 }\n'
                'pub fn sum_pair(p: Pair) -> u64 { p.a + p.b }\n'
                'pub fn main() -> u8 { 0 }\n'
                'pub test "sum" { assert sum_pair(Pair { a: 2, b: 3 }) == 5 }\n',
                encoding="utf-8",
            )
            # --explain
            ex = subprocess.run([sys.executable, str(probe), "--explain", "moved_read_param", "--json"], capture_output=True, text=True, timeout=15)
            self.assertEqual(ex.returncode, 0, ex.stdout + ex.stderr)
            self.assertTrue(json.loads(ex.stdout)["ok"])
            ex_bad = subprocess.run([sys.executable, str(probe), "--explain", "no_such_code_zz99", "--json"], capture_output=True, text=True, timeout=15)
            self.assertEqual(ex_bad.returncode, 1)

            # --health
            hl = subprocess.run([sys.executable, str(probe), "--health", "--cwd", str(ws), "--json"], capture_output=True, text=True, timeout=30)
            self.assertEqual(hl.returncode, 0, hl.stdout + hl.stderr)
            self.assertTrue(json.loads(hl.stdout)["ok"])

            # --lsp doc-symbols, hover, def
            ds = subprocess.run(
                [sys.executable, str(probe), "--lsp", "doc-symbols", "--cwd", str(ws), "--file", "main.blood", "--json"],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(ds.returncode, 0, ds.stdout + ds.stderr)
            ds_data = json.loads(ds.stdout)
            self.assertTrue(ds_data["ok"] and ds_data["total"] >= 2, ds_data)

            hv = subprocess.run(
                [sys.executable, str(probe), "--lsp", "hover", "--cwd", str(ws), "--file", "main.blood", "--line", "2", "--col", "21", "--json"],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(hv.returncode, 0, hv.stdout + hv.stderr)
            self.assertIn("Pair", json.loads(hv.stdout).get("hover") or "")

            df = subprocess.run(
                [sys.executable, str(probe), "--lsp", "def", "--cwd", str(ws), "--file", "main.blood", "--line", "2", "--col", "21", "--json"],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(df.returncode, 0, df.stdout + df.stderr)
            locs = json.loads(df.stdout).get("locations") or []
            self.assertTrue(locs and locs[0]["line"] == 1, locs)


class TestV070Upgrades(_IsolatedCacheTestCase):
    """Cross-OS tests for v0.7.0 --examples, lint --explain, PLUGIN_DATA cache, and manifest guards."""

    PROBE = ROOT / "scripts" / "blood_probe.py"

    def run_guard(self, payload: dict, env_extra: dict[str, str] | None = None) -> tuple[int, dict]:
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [sys.executable, str(HOOK_SCRIPT_GUARD)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.stderr, "", proc.stderr)
        return proc.returncode, json.loads(proc.stdout) if proc.stdout.strip() else {}

    def test_examples_list_show_search_scope_and_missing_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            ws.mkdir()
            bindir = t / "bin"
            ex_dir = bindir / "share" / "skill" / "examples"
            ex_dir.mkdir(parents=True)
            (ex_dir / "memfs.blood").write_text(
                "/// In-memory filesystem test recipe.\n"
                "namespace memfs\n"
                "pub fn demo() -> u64 { 1 }\n"
                "pub fn extra() -> u64 { 2 }\n"
                "pub fn tail() -> u64 { 3 }\n",
                encoding="utf-8",
            )
            (ex_dir / "kqueue_server.blood").write_text(
                "/// Non-blocking TCP server using std.sys.Poll.\n"
                "namespace kqueue_server\n"
                "pub fn serve() -> u64 { 0 }\n",
                encoding="utf-8",
            )
            (ex_dir / "hello.blood").write_text(
                "namespace hello\npub fn main() -> u8 { 0 }\n",
                encoding="utf-8",
            )
            (ex_dir / "cli").mkdir()
            (ex_dir / "cli" / "main.blood").write_text(
                "/// Nested CLI example recipe.\n"
                "namespace cli_main\n"
                "pub fn run_cli() -> u8 { 0 }\n",
                encoding="utf-8",
            )
            (ex_dir / ".hidden").mkdir()
            (ex_dir / ".hidden" / "skip.blood").write_text(
                "namespace skip\npub fn hidden() -> u8 { 0 }\n",
                encoding="utf-8",
            )
            make_py_stub(
                bindir,
                "blood",
                "import sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print('blood 0.0.25')\n"
                "elif args == ['--help-all']: print('usage: blood\\n  blood check\\n  blood guide')\n"
                "elif args == ['guide', 'list']: print('Topics:\\n  overview  basics')\n"
                "elif args == ['guide', 'packages']: print('# Blood packages\\n## Data\\n- `pkg/csv`')\n"
                "elif args == ['rewrite', '--list']: print('explicit-visibility')\n"
                "elif len(args) == 2 and args[1] == '-h': print('usage: blood ' + args[0] + '\\nglobal: --json')\n"
                "else: print('')",
            )
            env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("LOCALAPPDATA", "BLOOD_CC", "BLOOD_DAEMON", "BLOOD_TOOLCHAIN")
            }
            env["PATH"] = path_with(bindir, include_git=False)
            env["HOME"] = str(t / "nohome")
            env["USERPROFILE"] = str(t / "nohome")

            def call_probe(*extra: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, str(self.PROBE), *extra, "--cwd", str(ws), "--no-cache", "--json"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=env,
                    timeout=15,
                    check=False,
                )

            # List mode (includes nested cli/main, skips .hidden/)
            p_list = call_probe("--examples")
            self.assertEqual(p_list.returncode, 0, p_list.stdout + p_list.stderr)
            d_list = json.loads(p_list.stdout)
            self.assertTrue(d_list["ok"])
            self.assertEqual(d_list["mode"], "list")
            self.assertEqual(d_list["count"], 4)
            self.assertEqual([e["name"] for e in d_list["examples"]], ["cli/main", "hello", "kqueue_server", "memfs"])
            memfs_item = next(e for e in d_list["examples"] if e["name"] == "memfs")
            self.assertIn("In-memory filesystem", memfs_item["summary"])

            # Exact stem, filename, examples/ prefix, and nested path show mode + truncation flag
            for q in ("memfs", "memfs.blood", "examples/memfs.blood"):
                p_show = call_probe("--examples", q, "--limit", "2")
                self.assertEqual(p_show.returncode, 0, p_show.stdout + p_show.stderr)
                d_show = json.loads(p_show.stdout)
                self.assertTrue(d_show["ok"], f"q={q}: {d_show}")
                self.assertEqual(d_show["mode"], "show")
                self.assertEqual(d_show["name"], "memfs")
                self.assertEqual(d_show["total_lines"], 5)
                self.assertEqual(d_show["limit"], 2)
                self.assertTrue(d_show["truncated"])
                self.assertEqual(len(d_show["content"].splitlines()), 2)

            for q_nested in ("cli/main", "examples/cli/main.blood"):
                p_nested = call_probe("--examples", q_nested)
                self.assertEqual(p_nested.returncode, 0, p_nested.stdout + p_nested.stderr)
                d_nested = json.loads(p_nested.stdout)
                self.assertTrue(d_nested["ok"], f"q={q_nested}: {d_nested}")
                self.assertEqual(d_nested["mode"], "show")
                self.assertEqual(d_nested["name"], "cli/main")
                self.assertEqual(d_nested["file"], "cli/main.blood")
                self.assertIn("Nested CLI example", d_nested["summary"])

            # format_examples renders warnings and distinguishes <400 vs 400-line cap
            fmt_low = blood_probe.format_examples(
                {"ok": True, "mode": "show", "file": "a.blood", "path": "/x/a.blood", "total_lines": 500, "limit": 120, "truncated": True, "content": "x", "warnings": ["read warn"]}
            )
            self.assertIn("[truncated; raise --limit to view more]", fmt_low)
            self.assertIn("read warn", fmt_low)
            fmt_cap = blood_probe.format_examples(
                {"ok": True, "mode": "show", "file": "a.blood", "path": "/x/a.blood", "total_lines": 500, "limit": 400, "truncated": True, "content": "x"}
            )
            self.assertIn("[truncated at 400-line cap]", fmt_cap)
            fmt_err = blood_probe.format_examples(
                {"ok": False, "query": "zzz", "available": ["memfs"], "warnings": ["err warn"]}
            )
            self.assertIn("err warn", fmt_err)

            p_full = call_probe("--examples", "memfs", "--limit", "20")
            self.assertEqual(p_full.returncode, 0, p_full.stdout + p_full.stderr)
            self.assertFalse(json.loads(p_full.stdout)["truncated"])

            # Multi-token search mode & miss returning available list
            p_srch = call_probe("--examples", "non-blocking poll")
            self.assertEqual(p_srch.returncode, 0, p_srch.stdout + p_srch.stderr)
            d_srch = json.loads(p_srch.stdout)
            self.assertTrue(d_srch["ok"])
            self.assertEqual(d_srch["mode"], "search")
            self.assertTrue(any("kqueue_server.blood" in m for m in d_srch["matches"]), d_srch)

            p_miss = call_probe("--examples", "no_such_example_token_999")
            self.assertEqual(p_miss.returncode, 1)
            d_miss = json.loads(p_miss.stdout)
            self.assertFalse(d_miss["ok"])
            self.assertEqual(d_miss["available"], ["cli/main", "hello", "kqueue_server", "memfs"])

            # --search --scope examples and --search --scope all (including nested cli/main)
            p_sc_ex = call_probe("--search", "non-blocking poll", "--scope", "examples")
            self.assertEqual(p_sc_ex.returncode, 0, p_sc_ex.stdout + p_sc_ex.stderr)
            d_sc_ex = json.loads(p_sc_ex.stdout)
            self.assertTrue(any("kqueue_server.blood" in m for m in d_sc_ex["examples"]), d_sc_ex)

            p_sc_nested = call_probe("--search", "cli/main", "--scope", "examples")
            self.assertEqual(p_sc_nested.returncode, 0, p_sc_nested.stdout + p_sc_nested.stderr)
            d_sc_nested = json.loads(p_sc_nested.stdout)
            self.assertTrue(any("examples/cli/main.blood" in m for m in d_sc_nested["examples"]), d_sc_nested)

            p_sc_all = call_probe("--search", "memfs", "--scope", "all")
            self.assertEqual(p_sc_all.returncode, 0, p_sc_all.stdout + p_sc_all.stderr)
            d_sc_all = json.loads(p_sc_all.stdout)
            self.assertTrue(any("memfs.blood" in m for m in d_sc_all["examples"]), d_sc_all)

            # Missing examples directory error path (+ scope=all warning propagation, Low #12)
            shutil.rmtree(ex_dir)
            p_no_ex = call_probe("--examples")
            self.assertEqual(p_no_ex.returncode, 1)
            d_no_ex = json.loads(p_no_ex.stdout)
            self.assertFalse(d_no_ex["ok"])
            self.assertIn("examples", d_no_ex["error"])

            p_no_sc = call_probe("--search", "memfs", "--scope", "examples")
            self.assertEqual(p_no_sc.returncode, 1)
            self.assertTrue(json.loads(p_no_sc.stdout).get("missing_requested_scope"))

            p_no_all = call_probe("--search", "memfs", "--scope", "all")
            self.assertEqual(p_no_all.returncode, 0)
            self.assertTrue(
                any("examples" in w for w in json.loads(p_no_all.stdout).get("warnings", [])),
                p_no_all.stdout,
            )

    def test_explain_lint_normalization_and_list_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            refs = Path(tmp) / "refs"
            refs.mkdir()
            (refs / "language.md").write_text(
                "Intro sentence about error handling. "
                "Lint SilentCatch flags wildcard handlers that drop errors. "
                "EmptyCatchSwallow flags empty catch blocks with no logging.\n",
                encoding="utf-8",
            )
            (refs / "traps.md").write_text(
                "## Visibility, sweeps & scanner traps\n\n"
                "- **`assertless_test` helper naming:** prefix assertion helpers with assert.\n\n"
                "## Silent-clone defaults & ownership traps\n\n"
                "- **Redundant `.clone()` on owned or Copy values:** drop the clone and pass by view.\n",
                encoding="utf-8",
            )
            bundle = {"refs_dir": str(refs)}

            for query, expected_code in (
                ("silent_catch", "SilentCatch"),
                ("empty_catch_swallow", "EmptyCatchSwallow"),
                ("assertless_test", "assertless_test"),
                ("needless_clone", "needless_clone"),
                ("warning lint[empty_catch_swallow]: block swallows error", "EmptyCatchSwallow"),
            ):
                hits = blood_probe.explain_from_text(bundle, query)
                self.assertTrue(hits, f"expected explain hit for {query!r}")
                self.assertEqual(hits[0]["code"], expected_code, f"query={query!r} got={hits}")

            # List-mode matching (used by --gate and blood_finish_check.py)
            list_hits = blood_probe.explain_from_text(
                bundle, ["warning lint[silent_catch]: unused handler drops failure"]
            )
            self.assertTrue(list_hits, "expected list-mode lint hit for silent_catch")
            self.assertEqual(list_hits[0]["code"], "SilentCatch")
            self.assertEqual(list_hits[0]["kind"], "lint_rule")

        # Live toolchain verification when blood is installed
        live_blood = blood_probe.locate_blood()
        if live_blood is not None:
            live_bundle = blood_probe.resolve_share_bundle(live_blood, None)
            if live_bundle.get("refs_dir"):
                for query in (
                    "silent_catch",
                    "empty_catch_swallow",
                    "assertless_test",
                    "needless_clone",
                    "warning lint[empty_catch_swallow]: swallowed",
                ):
                    self.assertTrue(
                        blood_probe.explain_from_text(live_bundle, query),
                        f"expected live explain hit for {query!r}",
                    )
                live_list = blood_probe.explain_from_text(
                    live_bundle, ["warning lint[silent_catch]: dropped error"]
                )
                self.assertTrue(live_list and live_list[0]["code"] == "SilentCatch", live_list)
                nc_hits = blood_probe.explain_from_text(live_bundle, "needless_clone")
                self.assertTrue(nc_hits, "expected live needless_clone hit")
                self.assertEqual(nc_hits[0]["code"], "needless_clone")
                self.assertNotIn("**", nc_hits[0]["fix"])
                self.assertIn("append_move", nc_hits[0]["fix"])
                self.assertIn("get_view", nc_hits[0]["fix"])
                self.assertIn("view_of()", nc_hits[0]["fix"])
                self.assertFalse(nc_hits[0]["fix"].startswith("Redundant `.clone()` on `to_str()`"))

    def test_resolve_secure_cache_dir_prefers_plugin_data(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            plugin_data = t / "plugin_data"
            fallback_cache = t / "fallback_cache"
            saved = {k: os.environ.get(k) for k in ("PLUGIN_DATA", "XDG_CACHE_HOME", "LOCALAPPDATA")}
            try:
                os.environ["PLUGIN_DATA"] = str(plugin_data)
                os.environ["XDG_CACHE_HOME"] = str(fallback_cache)
                os.environ["LOCALAPPDATA"] = str(fallback_cache)
                resolved = blood_probe._resolve_secure_cache_dir()
                self.assertEqual(resolved, plugin_data / "probe-cache")
                self.assertTrue(resolved.is_dir())
                if os.name != "nt":
                    self.assertEqual(resolved.stat().st_mode & 0o777, 0o700)
                    self.assertEqual(plugin_data.stat().st_mode & 0o777, 0o700)
                    # Group-writable PLUGIN_DATA/probe-cache must be rejected in favor of private fallback.
                    os.chmod(resolved, 0o775)
                    fb = blood_probe._resolve_secure_cache_dir()
                    self.assertEqual(fb, fallback_cache / "agy-blood" / "probe-cache")
                    # Symlink PLUGIN_DATA/probe-cache must also be rejected.
                    shutil.rmtree(resolved)
                    real_target = t / "sym_target"
                    real_target.mkdir(mode=0o700)
                    resolved.symlink_to(real_target)
                    fb2 = blood_probe._resolve_secure_cache_dir()
                    self.assertEqual(fb2, fallback_cache / "agy-blood" / "probe-cache")
                    # Group-writable pre-existing PLUGIN_DATA must be rejected without creating probe-cache.
                    gw_pd = t / "gw_plugin_data"
                    gw_pd.mkdir()
                    os.chmod(gw_pd, 0o775)
                    os.environ["PLUGIN_DATA"] = str(gw_pd)
                    fb3 = blood_probe._resolve_secure_cache_dir()
                    self.assertEqual(fb3, fallback_cache / "agy-blood" / "probe-cache")
                    self.assertFalse((gw_pd / "probe-cache").exists())
                    # Symlinked pre-existing PLUGIN_DATA must be rejected without creating probe-cache in target.
                    sym_pd = t / "sym_plugin_data"
                    sym_pd_target = t / "sym_pd_target"
                    sym_pd_target.mkdir(mode=0o700)
                    sym_pd.symlink_to(sym_pd_target)
                    os.environ["PLUGIN_DATA"] = str(sym_pd)
                    fb4 = blood_probe._resolve_secure_cache_dir()
                    self.assertEqual(fb4, fallback_cache / "agy-blood" / "probe-cache")
                    self.assertFalse((sym_pd_target / "probe-cache").exists())
                    # Relative and blank PLUGIN_DATA must be ignored.
                    for bad_pd in ("relative/plugin_data", "   ", ""):
                        os.environ["PLUGIN_DATA"] = bad_pd
                        fb_rel = blood_probe._resolve_secure_cache_dir()
                        self.assertEqual(fb_rel, fallback_cache / "agy-blood" / "probe-cache")
                    # Relative XDG_CACHE_HOME must also be ignored.
                    os.environ.pop("PLUGIN_DATA", None)
                    os.environ["XDG_CACHE_HOME"] = "relative/xdg"
                    fb_xdg = blood_probe._resolve_secure_cache_dir()
                    self.assertNotEqual(fb_xdg, Path("relative/xdg") / "agy-blood" / "probe-cache")
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_guard_manifest_edit_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws_root = t / "ws"
            member = ws_root / "sub"
            member.mkdir(parents=True)
            (ws_root / "workspace.blood").write_text('Workspace { members: ["sub"] }\n', encoding="utf-8")
            member_manifest = member / "package.blood"

            standalone = t / "standalone"
            standalone.mkdir()
            standalone_manifest = standalone / "package.blood"

            cases: list[tuple[str, dict, str, str | None]] = [
                # 1. Unaudited crypto/TLS dependencies via write_file and edit_file
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub", caps: [], deps: [Dep { path: "../pkg/tls" }] }\n'},
                    str(member),
                    "ask",
                ),
                (
                    "edit_file",
                    {"Path": str(member_manifest), "Target": "[]", "Replacement": '[Dep { git: "https://github.com/org/jwt.git" }]'},
                    str(member),
                    "ask",
                ),
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub", caps: [], note: r#"pkg/bls"# }\n'},
                    str(member),
                    "ask",
                ),
                (
                    "edit_file",
                    {
                        "Path": str(ws_root / "workspace.blood"),
                        "Edits": [
                            {"Target": "a", "Replacement": "b"},
                            {"Target": "c", "Replacement": 'Dep { path: "pkg/http/tls" }'},
                        ],
                    },
                    str(ws_root),
                    "ask",
                ),
                # 1b. High #1/#2 & Medium #10: Dep.name, Grant.via (str and list), arbitrary whitespace
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub", caps: [], deps: [Dep { name: "tls", source: .Blood }] }\n'},
                    str(member),
                    "ask",
                ),
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub", caps: [], deps: [Dep { name: "tls.io", source: .Blood }] }\n'},
                    str(member),
                    "ask",
                ),
                (
                    "write_file",
                    {"Path": str(ws_root / "workspace.blood"), "Content": 'Workspace { members: ["sub"], grants: [Grant { via: ["http", "tls"], caps: [.Fs] }] }\n'},
                    str(ws_root),
                    "ask",
                ),
                (
                    "write_file",
                    {"Path": str(ws_root / "workspace.blood"), "Content": 'Workspace { members: ["sub"], grants: [Grant { via: ["http", "tls.io"], caps: [.Fs] }] }\n'},
                    str(ws_root),
                    "ask",
                ),
                (
                    "write_file",
                    {"Path": str(ws_root / "workspace.blood"), "Content": 'Workspace { members: ["sub"], grants: [Grant { via: "jwt", caps: [.Fs] }] }\n'},
                    str(ws_root),
                    "ask",
                ),
                (
                    "write_file",
                    {"Path": str(ws_root / "workspace.blood"), "Content": 'Workspace { members: ["sub"], grants: [Grant { via: ["http", "client"], caps: [.Fs] }] }\n'},
                    str(ws_root),
                    None,
                ),
                (
                    "edit_file",
                    {"Path": str(member_manifest), "Target": "[]", "Replacement": 'Dep { path:' + (" " * 35) + '"tls" }'},
                    str(member),
                    "ask",
                ),
                # 2. Wildcard FFI symbol allowlists (including embedded `]` and false-positive desc control)
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub", caps: [], ffi: Ffi { symbols: ["*"] } }\n'},
                    str(member),
                    "ask",
                ),
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub", caps: [], ffi: Ffi { symbols: ["a]b", "*"] } }\n'},
                    str(member),
                    "ask",
                ),
                (
                    "edit_file",
                    {"Path": str(member_manifest), "Target": 'symbols: []', "Replacement": 'ffi: Ffi { symbols: ["blood_*"] }'},
                    str(member),
                    "ask",
                ),
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "p", caps: [], desc: "symbols: [\\"*\\"]" }\n'},
                    str(member),
                    None,
                ),
                # 3. Full write of workspace member package.blood omitting depth-1 caps: (even with nested Dep/Grant caps)
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub" }\n'},
                    str(member),
                    "ask",
                ),
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub", deps: [Dep { name: "x", caps: [] }] }\n'},
                    str(member),
                    "ask",
                ),
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub", caps: [], deps: [Dep { name: "x", caps: [] }] }\n'},
                    str(member),
                    None,
                ),
                # Relative path resolved against payload cwd
                (
                    "write_file",
                    {"Path": "sub/package.blood", "Content": 'Package { name: "sub" }\n'},
                    str(ws_root),
                    "ask",
                ),
                # "caps: []" inside a string value must NOT satisfy the required caps: field!
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub", desc: "caps: []" }\n'},
                    str(member),
                    "ask",
                ),
                # Allowed: explicit caps: [] on workspace member
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub", caps: [] }\n'},
                    str(member),
                    None,
                ),
                # Allowed: standalone package.blood without parent workspace.blood
                (
                    "write_file",
                    {"Path": str(standalone_manifest), "Content": 'Package { name: "standalone" }\n'},
                    str(standalone),
                    None,
                ),
                # Allowed: Append: True or edit_file partial replacement omitting caps:
                (
                    "write_file",
                    {"Path": str(member_manifest), "Append": True, "Content": 'Package { name: "sub" }\n'},
                    str(member),
                    None,
                ),
                (
                    "edit_file",
                    {"Path": str(member_manifest), "Target": "old", "Replacement": 'Package { name: "sub" }\n'},
                    str(member),
                    None,
                ),
                # Negative controls (must all return {})
                (
                    "write_file",
                    {
                        "Path": str(member / "lib.blood"),
                        "Content": 'Package { name: "x" }\n// path: "../pkg/tls"\nlet s = "pkg/tls"; let syms = ["*"];\n',
                    },
                    str(member),
                    None,
                ),
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub", caps: [] }\n// path: "../pkg/tls"\n'},
                    str(member),
                    None,
                ),
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "tls", entry: "jwt.main", caps: [] }\n'},
                    str(member),
                    None,
                ),
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { q: \'"\', name: "sub", caps: [] }\n'},
                    str(member),
                    None,
                ),
                (
                    "write_file",
                    {"Path": str(member_manifest), "Content": 'Package { name: "sub", caps: [], ffi: Ffi { symbols: ["blood_sum_u32"] } }\n'},
                    str(member),
                    None,
                ),
            ]
            for tool_name, args, cwd_use, expected in cases:
                rc, out = self.run_guard(
                    {"toolCall": {"name": tool_name, "args": args}, "cwd": cwd_use}
                )
                self.assertEqual(rc, 0, f"guard crashed on {tool_name} {args!r}")
                self.assertEqual(
                    out.get("decision"),
                    expected,
                    f"tool={tool_name} args={args!r} expected={expected!r} got={out!r}",
                )

    @unittest.skipUnless(blood_probe.locate_blood(), "real blood CLI not installed")
    def test_examples_live_blood(self) -> None:
        p_list = subprocess.run(
            [sys.executable, str(self.PROBE), "--examples", "--json"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(p_list.returncode, 0, p_list.stdout + p_list.stderr)
        d_list = json.loads(p_list.stdout)
        self.assertTrue(d_list["ok"] and d_list["mode"] == "list" and d_list["count"] >= 1, d_list)
        first = d_list["examples"][0]["name"]

        p_show = subprocess.run(
            [sys.executable, str(self.PROBE), "--examples", first, "--json"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(p_show.returncode, 0, p_show.stdout + p_show.stderr)
        d_show = json.loads(p_show.stdout)
        self.assertTrue(d_show["ok"] and d_show["mode"] == "show" and d_show.get("content"), d_show)

        p_sc = subprocess.run(
            [sys.executable, str(self.PROBE), "--search", first, "--scope", "examples", "--json"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(p_sc.returncode, 0, p_sc.stdout + p_sc.stderr)
        self.assertTrue(json.loads(p_sc.stdout).get("examples"))

    def test_run_ab_score_fails_closed_on_arm_a_contamination(self) -> None:
        run_ab_py = ROOT / "evals" / "run_ab.py"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            clean_a = t / "clean_a_transcript_full.jsonl"
            clean_a.write_text(
                json.dumps({"type": "PLANNER_RESPONSE", "input_tokens": 1000, "cache_read_tokens": 0, "output_tokens": 50}) + "\n",
                encoding="utf-8",
            )
            dirty_a = t / "dirty_a_transcript_full.jsonl"
            dirty_a.write_text(
                json.dumps({
                    "type": "PLANNER_RESPONSE",
                    "input_tokens": 1200,
                    "cache_read_tokens": 0,
                    "output_tokens": 60,
                    "tool_calls": [{"name": "read_file", "args": {"Path": "/x/.gemini/config/plugins/agy-blood/skills/blood/SKILL.md"}}],
                }) + "\n",
                encoding="utf-8",
            )
            p_ok = subprocess.run(
                [sys.executable, str(run_ab_py), "score", "--transcript", str(clean_a), "--task", "T1_api_reuse", "--arm", "A", "--binary-pass", "1", "--json"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            self.assertFalse(json.loads(p_ok.stdout)["arm_a_contaminated"])

            p_bad = subprocess.run(
                [sys.executable, str(run_ab_py), "score", "--transcript", str(dirty_a), "--task", "T1_api_reuse", "--arm", "A", "--binary-pass", "1", "--json"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_bad.returncode, 2, p_bad.stdout + p_bad.stderr)
            d_bad = json.loads(p_bad.stdout)
            self.assertTrue(d_bad["arm_a_contaminated"])
            self.assertEqual(d_bad["contaminated_arm_a_runs"], ["T1_api_reuse"])

            p_allow = subprocess.run(
                [sys.executable, str(run_ab_py), "score", "--transcript", str(dirty_a), "--task", "T1_api_reuse", "--arm", "A", "--binary-pass", "1", "--allow-contaminated-a", "--json"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_allow.returncode, 0, p_allow.stdout + p_allow.stderr)
            self.assertTrue(json.loads(p_allow.stdout)["arm_a_contaminated"])


def _wasm_uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _wasm_sec(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _wasm_uleb(len(payload)) + payload


def _wasm_name(s: str) -> bytes:
    b = s.encode("utf-8")
    return _wasm_uleb(len(b)) + b


def _build_test_wasm(*, include_all_imports: bool = False, exports: tuple[str, ...] = ("add",)) -> bytes:
    """Build a valid minimal Wasm module (optionally with all 5 import kinds: func/table/memory/global/tag)."""
    type_sec = _wasm_sec(1, b"\x01\x60\x00\x01\x7f")
    imp_sec = b""
    if include_all_imports:
        entries = [
            _wasm_name("env") + _wasm_name("f") + b"\x00\x00",            # func (type 0)
            _wasm_name("env") + _wasm_name("tbl") + b"\x01\x70\x00\x01",  # table funcref min=1
            _wasm_name("env") + _wasm_name("mem") + b"\x02\x00\x01",      # memory min=1
            _wasm_name("env") + _wasm_name("glb") + b"\x03\x7f\x00",      # global i32 const
            _wasm_name("env") + _wasm_name("tg") + b"\x04\x00\x00",       # tag attr=0 type=0
        ]
        imp_sec = _wasm_sec(2, _wasm_uleb(len(entries)) + b"".join(entries))
    func_sec = _wasm_sec(3, b"\x01\x00")
    exp_items = [
        _wasm_name(name) + b"\x00" + _wasm_uleb(0)
        for name in exports
    ]
    exp_sec = _wasm_sec(7, _wasm_uleb(len(exp_items)) + b"".join(exp_items))
    body = b"\x00\x41\x2a\x0b"
    code_sec = _wasm_sec(10, b"\x01" + _wasm_uleb(len(body)) + body)
    return b"\x00asm\x01\x00\x00\x00" + type_sec + imp_sec + func_sec + exp_sec + code_sec


class TestV080Upgrades(_IsolatedCacheTestCase):
    """Cross-OS tests for v0.8.0 walk-up, LSP diagnostics/folding, Wasm check, cache v3, guards, hooks, evals, and audit."""

    PROBE = ROOT / "scripts" / "blood_probe.py"

    def run_guard(self, payload: dict, env_extra: dict[str, str] | None = None) -> tuple[int, dict]:
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [sys.executable, str(HOOK_SCRIPT_GUARD)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.stderr, "", proc.stderr)
        return proc.returncode, json.loads(proc.stdout) if proc.stdout.strip() else {}

    def test_find_manifest_roots_parent_walk_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            mem_src = ws / "member" / "src"
            mem_src.mkdir(parents=True)
            (ws / "workspace.blood").write_text('Workspace { members: ["member"] }\n', encoding="utf-8")
            (ws / "member" / "package.blood").write_text('Package { name: "member", caps: [] }\n', encoding="utf-8")

            pkg = t / "pkg"
            pkg_sub = pkg / "src" / "sub"
            pkg_sub.mkdir(parents=True)
            (pkg / "package.blood").write_text('Package { name: "pkg" }\n', encoding="utf-8")

            ws_roots = blood_probe.find_manifest_roots([mem_src], dedupe_workspaces=True)
            self.assertEqual([r for r, _m in ws_roots], [ws.resolve()])
            self.assertEqual(ws_roots[0][1].name, "workspace.blood")

            pkg_roots = blood_probe.find_manifest_roots([pkg_sub], dedupe_workspaces=True)
            self.assertEqual([r for r, _m in pkg_roots], [pkg.resolve()])
            self.assertEqual(pkg_roots[0][1].name, "package.blood")

            deduped = blood_probe.find_manifest_roots([ws / "member"], dedupe_workspaces=True)
            self.assertEqual([r for r, _m in deduped], [ws.resolve()])
            self.assertEqual(deduped[0][1].name, "workspace.blood")

    def test_lsp_diagnostics_and_folding_stub_and_live(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "ws" }\n', encoding="utf-8")
            src = ws / "main.blood"
            src.write_text('pub fn f() -> u64 {\n  "bad"\n}\n', encoding="utf-8")
            bindir = t / "bin"
            refs = bindir / "share" / "skill" / "references"
            refs.mkdir(parents=True)
            (refs / "errors.md").write_text(
                "| `type_mismatch` | two types disagree | make both sides one type |\n",
                encoding="utf-8",
            )
            stub_body = (
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
                "if args != ['lsp']: sys.exit(1)\n"
                "def send(obj):\n"
                "    raw = json.dumps(obj).encode('utf-8')\n"
                "    sys.stdout.buffer.write(f'Content-Length: {len(raw)}\\r\\n\\r\\n'.encode('ascii') + raw)\n"
                "    sys.stdout.buffer.flush()\n"
                "def recv():\n"
                "    hdr = {}\n"
                "    while True:\n"
                "        line = sys.stdin.buffer.readline()\n"
                "        if not line: return None\n"
                "        s = line.decode('ascii').strip()\n"
                "        if not s: break\n"
                "        k, v = s.split(':', 1)\n"
                "        hdr[k.lower()] = v.strip()\n"
                "    n = int(hdr.get('content-length', '0'))\n"
                "    return json.loads(sys.stdin.buffer.read(n).decode('utf-8'))\n"
                "while True:\n"
                "    msg = recv()\n"
                "    if msg is None: break\n"
                "    m = msg.get('method')\n"
                "    rid = msg.get('id')\n"
                "    if m == 'initialize':\n"
                "        send({'jsonrpc': '2.0', 'id': rid, 'result': {'capabilities': {'foldingRangeProvider': True}}})\n"
                "    elif m == 'textDocument/didOpen':\n"
                "        uri = msg['params']['textDocument']['uri']\n"
                "        send({'jsonrpc': '2.0', 'method': 'textDocument/publishDiagnostics', 'params': {\n"
                "            'uri': uri,\n"
                "            'diagnostics': [{'range': {'start': {'line': 1, 'character': 2}, 'end': {'line': 1, 'character': 7}},\n"
                "                             'severity': 1, 'code': 'type_mismatch', 'source': 'blood',\n"
                "                             'message': 'rejected type_mismatch: expected u64, found str'}]}})\n"
                "    elif m == 'textDocument/documentSymbol':\n"
                "        send({'jsonrpc': '2.0', 'id': rid, 'result': []})\n"
                "    elif m == 'textDocument/foldingRange':\n"
                "        send({'jsonrpc': '2.0', 'id': rid, 'result': [\n"
                "            {'startLine': 0, 'endLine': 2, 'kind': 'region'},\n"
                "            {'startLine': 3, 'endLine': 5}]})\n"
                "    elif m == 'shutdown':\n"
                "        send({'jsonrpc': '2.0', 'id': rid, 'result': None})\n"
                "    elif m == 'exit':\n"
                "        break\n"
            )
            make_py_stub(bindir, "blood", stub_body)
            env = self._iso_env({
                "PATH": path_with(bindir, include_git=False),
                "HOME": str(t / "nohome"),
                "USERPROFILE": str(t / "nohome"),
                "AGY_BLOOD_NO_CACHE": "1",
            })
            p_diag = subprocess.run(
                [sys.executable, str(self.PROBE), "--lsp", "diagnostics", "--cwd", str(ws), "--file", "main.blood", "--json"],
                env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_diag.returncode, 0, p_diag.stdout + p_diag.stderr)
            d_diag = json.loads(p_diag.stdout)
            self.assertTrue(d_diag["ok"])
            self.assertEqual(d_diag["count"], 1)
            self.assertEqual(d_diag["error_count"], 1)
            self.assertTrue(d_diag.get("hints"), d_diag)
            self.assertEqual(d_diag["hints"][0]["code"], "type_mismatch")

            p_fold = subprocess.run(
                [sys.executable, str(self.PROBE), "--lsp", "folding", "--cwd", str(ws), "--file", "main.blood", "--json"],
                env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_fold.returncode, 0, p_fold.stdout + p_fold.stderr)
            d_fold = json.loads(p_fold.stdout)
            self.assertTrue(d_fold["ok"])
            self.assertEqual(d_fold["total"], 2)
            self.assertEqual(d_fold["ranges"][0]["start_line"], 1)
            self.assertEqual(d_fold["ranges"][0]["end_line"], 3)

        if blood_probe.locate_blood() is not None:
            with tempfile.TemporaryDirectory() as ltmp:
                lp = Path(ltmp)
                (lp / "package.blood").write_text('Package { name: "lspv08" }\n', encoding="utf-8")
                (lp / "good.blood").write_text("pub fn f() -> u64 {\n  let x: u64 = 1u64;\n  x\n}\n", encoding="utf-8")
                (lp / "bad.blood").write_text('pub fn b() -> u64 { "str" }\n', encoding="utf-8")
                gd, grc = blood_probe.run_lsp_query("diagnostics", lp, file_path=lp / "bad.blood")
                self.assertEqual(grc, 0, gd)
                self.assertGreaterEqual(gd["count"], 1)
                self.assertTrue(gd.get("hints"), gd)
                fl, frc = blood_probe.run_lsp_query("folding", lp, file_path=lp / "good.blood")
                self.assertEqual(frc, 0, fl)
                self.assertGreaterEqual(fl["total"], 1)

    def test_check_wasm_all_import_kinds_exports_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            zero_wasm = t / "zero.wasm"
            zero_wasm.write_bytes(_build_test_wasm(include_all_imports=False, exports=("add",)))
            d0, rc0 = blood_probe.run_check_wasm(zero_wasm, zero_imports=True, require_exports=("add",))
            self.assertEqual(rc0, 0, d0)
            self.assertTrue(d0["ok"])
            self.assertEqual(d0["import_count"], 0)
            self.assertGreater(d0["raw_bytes"], 0)
            self.assertGreater(d0["gzip_bytes"], 0)

            d_miss, rc_miss = blood_probe.run_check_wasm(zero_wasm, require_exports=("missing_sym",))
            self.assertNotEqual(rc_miss, 0)
            self.assertFalse(d_miss["ok"])
            self.assertEqual(d_miss["missing_exports"], ["missing_sym"])

            imp_wasm = t / "five_imports.wasm"
            imp_wasm.write_bytes(_build_test_wasm(include_all_imports=True, exports=("add",)))
            d_fail, rc_fail = blood_probe.run_check_wasm(imp_wasm, zero_imports=True)
            self.assertNotEqual(rc_fail, 0)
            self.assertFalse(d_fail["ok"])
            self.assertEqual(d_fail["import_count"], 5)
            self.assertEqual(
                [i["kind"] for i in d_fail["imports"]],
                ["func", "table", "memory", "global", "tag"],
            )
            d_ok, rc_ok = blood_probe.run_check_wasm(imp_wasm, zero_imports=False, require_exports=("add",))
            self.assertEqual(rc_ok, 0, d_ok)
            self.assertTrue(d_ok["ok"])

            bad_magic = t / "bad_magic.wasm"
            bad_magic.write_bytes(b"NOPE\x01\x00\x00\x00")
            d_bm, rc_bm = blood_probe.run_check_wasm(bad_magic)
            self.assertNotEqual(rc_bm, 0)
            self.assertFalse(d_bm["valid_header"])

            trunc = t / "trunc.wasm"
            trunc.write_bytes(b"\x00asm\x01\x00\x00\x00\x02\x10\x01")
            d_tr, rc_tr = blood_probe.run_check_wasm(trunc)
            self.assertNotEqual(rc_tr, 0)
            self.assertIn("truncated", (d_tr.get("error") or "").lower())

    def test_explain_list_mode_extra_codes_and_relevance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bindir = t / "bin"
            refs = bindir / "share" / "skill" / "references"
            refs.mkdir(parents=True)
            (refs / "errors.md").write_text(
                "| `type_mismatch` | types disagree | unify types |\n",
                encoding="utf-8",
            )
            (refs / "traps.md").write_text(
                "- **FIFO drain (`remove_front_in_loop`):** call `v.reverse()` and `v.pop()` instead of `v.remove(0)`.\n",
                encoding="utf-8",
            )
            make_py_stub(bindir, "blood", "print('blood 0.0.25')")
            env = self._iso_env({
                "PATH": path_with(bindir, include_git=False),
                "HOME": str(t / "nohome"),
                "USERPROFILE": str(t / "nohome"),
                "AGY_BLOOD_NO_CACHE": "1",
            })
            p_list = subprocess.run(
                [sys.executable, str(self.PROBE), "--explain", "--json"],
                env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_list.returncode, 0, p_list.stdout + p_list.stderr)
            d_list = json.loads(p_list.stdout)
            self.assertTrue(d_list["ok"])
            self.assertEqual(d_list["mode"], "list")
            self.assertIn("type_mismatch", d_list["codes"])

        if blood_probe.locate_blood() is not None:
            p_live_list = subprocess.run(
                [sys.executable, str(self.PROBE), "--explain", "--json"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_live_list.returncode, 0, p_live_list.stdout + p_live_list.stderr)
            dl = json.loads(p_live_list.stdout)
            self.assertEqual(dl["mode"], "list")
            self.assertGreaterEqual(dl["count"], 140)
            for code in (
                "unsupported:closure",
                "redundant_self_copy",
                "unsupported_service_needs",
                "multi_letter_generic",
                "dbg_in_release",
                "remove_front_in_loop",
                "cache_inside_checkout",
            ):
                pc = subprocess.run(
                    [sys.executable, str(self.PROBE), "--explain", code, "--json"],
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(pc.returncode, 0, f"{code}: {pc.stdout} {pc.stderr}")
                dc = json.loads(pc.stdout)
                self.assertTrue(dc["ok"] and dc["matches"], f"{code}: {dc}")
                blob = " ".join(f"{m.get('summary', '')} {m.get('fix', '')}" for m in dc["matches"])
                if code == "remove_front_in_loop":
                    self.assertTrue("remove(0)" in blob or "VecDeque" in blob, blob)
                    self.assertNotIn("Bytes.truncate", blob)
                elif code == "cache_inside_checkout":
                    self.assertIn("cache_inside_checkout", blob)
                    self.assertNotIn("blood --json build", blob)

    def test_search_camel_snake_and_iter_ref_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            skill = t / "share" / "skill"
            refs = skill / "references"
            migs = t / "share" / "migrations"
            refs.mkdir(parents=True)
            migs.mkdir(parents=True)
            skill_md = skill / "SKILL.md"
            skill_md.write_text("# Live SKILL\n", encoding="utf-8")
            (refs / "errors.md").write_text("# Errors\n", encoding="utf-8")
            mig_blood = migs / "to-0.0.24.blood"
            mig_blood.write_text('// from_srgb_u8\n', encoding="utf-8")
            std_sig = skill / "std.sig"
            std_sig.write_text("struct std.SlotMap<T> { .. }\nfn std.SlotMap.new<T>() -> SlotMap<T>\n", encoding="utf-8")

            bundle = {
                "skill_md": str(skill_md),
                "refs_dir": str(refs),
                "migrations_dir": str(migs),
            }
            listed = [lbl for lbl, _p in blood_probe.iter_ref_files(bundle)]
            self.assertIn("skill/SKILL.md", listed)
            self.assertIn("skill/references/errors.md", listed)
            self.assertIn("migrations/to-0.0.24.blood", listed)

            hits = blood_probe.search_sig_file(std_sig, "slot_map", 5)
            self.assertTrue(any("SlotMap" in h for h in hits), hits)

    def test_cache_schema_v3_env_mtime_and_pruning(self) -> None:
        self.assertEqual(blood_probe._CACHE_SCHEMA_VERSION, 3)
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            pd = t / "plugin_data"
            share = t / "share"
            skill = share / "skill"
            skill.mkdir(parents=True)
            (skill / ".version").write_text("0.0.25\n", encoding="utf-8")
            std_sig = skill / "std.sig"
            std_sig.write_text("fn std.a() -> u64\n", encoding="utf-8")
            fake_blood = t / "blood"
            fake_blood.write_text("#!/bin/sh\n", encoding="utf-8")

            saved = {k: os.environ.get(k) for k in ("PLUGIN_DATA", "BLOOD_STD_STORE", "AGY_BLOOD_NO_CACHE")}
            try:
                os.environ["PLUGIN_DATA"] = str(pd)
                os.environ.pop("AGY_BLOOD_NO_CACHE", None)
                os.environ["BLOOD_STD_STORE"] = str(t / "store_a")
                p1 = blood_probe._toolchain_cache_path(fake_blood, "blood 0.0.25", share_dir=str(share))
                os.environ["BLOOD_STD_STORE"] = str(t / "store_b")
                p2 = blood_probe._toolchain_cache_path(fake_blood, "blood 0.0.25", share_dir=str(share))
                self.assertIsNotNone(p1)
                self.assertIsNotNone(p2)
                self.assertNotEqual(p1, p2)

                # Changing std.sig mtime/size changes cache path.
                std_sig.write_text("fn std.a() -> u64\nfn std.b() -> u64\n", encoding="utf-8")
                os.utime(std_sig, ns=(std_sig.stat().st_atime_ns, std_sig.stat().st_mtime_ns + 1_000_000_000))
                p3 = blood_probe._toolchain_cache_path(fake_blood, "blood 0.0.25", share_dir=str(share))
                self.assertNotEqual(p2, p3)

                # Saving > 16 cache files prunes down to <= 16 valid 20-hex files while preserving non-hex files.
                keep_me = p3.parent / "keep-me.json"
                keep_me.write_text('{"keep": true}\n', encoding="utf-8")
                os.utime(keep_me, ns=(1_000_000_000, 1_000_000_000))
                for idx in range(20):
                    blood_probe._save_probe_cache(
                        fake_blood,
                        f"blood 0.0.{idx}",
                        {"idx": idx},
                        share_dir=str(share),
                    )
                cache_files = [
                    p for p in p3.parent.glob("*.json")
                    if re.fullmatch(r"[0-9a-f]{20}\.json", p.name)
                ]
                self.assertLessEqual(len(cache_files), 16, cache_files)
                self.assertTrue(keep_me.is_file(), "non-hex keep-me.json must not be pruned")
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_health_vendored_filtering_and_bench_dead_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "ws" }\n', encoding="utf-8")
            bindir = t / "bin"
            make_py_stub(
                bindir,
                "blood",
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "if 'map' in args:\n"
                "    print(json.dumps({\n"
                "        'cycles': [['.blood/pkgs/a/x.blood', '.blood/pkgs/b/y.blood'], ['src/a.blood', 'src/b.blood']],\n"
                "        'hotspots': [],\n"
                "        'smells': [{'metric': 'big', 'modules': [{'name': '.blood/pkgs/a', 'defs': 10}, {'name': 'src/core', 'defs': 5}]}],\n"
                "    }))\n"
                "    sys.exit(0)\n"
                "if 'lint' in args:\n"
                "    print(json.dumps({\n"
                "        'schema_version': 1, 'count': 0, 'errors': 0, 'warnings': 0, 'advice': 0, 'findings': [],\n"
                "        'dead': {'dead_count': 3, 'test_only': [], 'dead': [\n"
                "            {'name': 'vendor_fn', 'file': '.blood/pkgs/v/lib.blood'},\n"
                "            {'name': 'bench_foo', 'file': 'src/bench.blood'},\n"
                "            {'name': 'real_dead', 'file': 'src/lib.blood'},\n"
                "        ]}\n"
                "    }))\n"
                "    sys.exit(0)\n"
                "sys.exit(0)\n",
            )
            old_path = os.environ.get("PATH")
            old_daemon = os.environ.pop("BLOOD_DAEMON", None)
            try:
                os.environ["PATH"] = path_with(bindir, include_git=False)
                data, rc = blood_probe.run_health(ws)
            finally:
                if old_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = old_path
                if old_daemon is not None:
                    os.environ["BLOOD_DAEMON"] = old_daemon
            self.assertEqual(rc, 0, data)
            self.assertTrue(data["ok"])
            self.assertEqual(data["cycle_count"], 1)
            self.assertEqual(data["lint"]["dead_count"], 2)
            self.assertEqual(data["lint"]["bench_dead_count"], 1)
            self.assertEqual([d["name"] for d in data["lint"]["dead_sample"]], ["real_dead", "bench_foo"])
            self.assertEqual([m["module"] for m in data["smells"]["big"]], ["src/core"])

    def test_doctor_wasm_ld_and_missing_examples_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "ws" }\n', encoding="utf-8")
            bindir = t / "bin"
            (bindir / "share" / "skill").mkdir(parents=True)
            (bindir / "share" / "skill" / "SKILL.md").write_text("# skill\n", encoding="utf-8")
            make_py_stub(bindir, "blood", "print('blood 0.0.25')")
            env = self._iso_env(
                {
                    "PATH": path_with(bindir, include_git=False),
                    "HOME": str(t / "nohome"),
                    "USERPROFILE": str(t / "nohome"),
                    "BLOOD_WASM_LD": str(t / "no_such_wasm_ld"),
                }
            )
            p = subprocess.run(
                [sys.executable, str(self.PROBE), "--doctor", "--cwd", str(ws), "--json"],
                env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            doc = json.loads(p.stdout)
            warns = "\n".join(doc.get("warnings", []))
            self.assertIn("BLOOD_WASM_LD", warns)
            self.assertIn("examples", warns)

    def test_gate_timeout_and_review_pack_untracked_truncation_atomic_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            ws.mkdir()
            init_git_repo(ws)
            (ws / "package.blood").write_text('Package { name: "ws" }\n', encoding="utf-8")
            (ws / "main.blood").write_text("pub fn main() -> u8 { 0 }\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(ws), check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=str(ws), check=True)
            # >128 KiB untracked file
            (ws / "big.blood").write_text("a" * (140 * 1024), encoding="utf-8")

            bindir = t / "bin"
            make_py_stub(
                bindir,
                "blood",
                "import json, sys, time\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
                "if 'check' in args:\n"
                "    time.sleep(1.5)\n"
                "    print(json.dumps({'ok': True, 'diagnostics': []}))\n"
                "    sys.exit(0)\n"
                "print(json.dumps({'schema_version': 1, 'count': 0, 'errors': 0, 'warnings': 0, 'advice': 0, 'findings': []}))\n",
            )
            old_path = os.environ.get("PATH")
            old_pd = os.environ.get("PLUGIN_DATA")
            try:
                os.environ["PATH"] = path_with(bindir, include_git=True)
                data_to, rc_to = blood_probe.run_gate(ws, skip_tests=True, timeout=0.25)
                self.assertEqual(rc_to, 1)
                self.assertEqual(data_to["stage_failed"], "check")
                self.assertEqual(data_to["steps"]["check"]["rc"], 124)
                self.assertTrue(data_to["steps"]["check"].get("timed_out"))

                # Fast stub for review-pack
                make_py_stub(
                    bindir,
                    "blood",
                    "import json, sys\n"
                    "args = sys.argv[1:]\n"
                    "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
                    "if 'check' in args: print(json.dumps({'ok': True, 'diagnostics': []})); sys.exit(0)\n"
                    "if 'lint' in args: print(json.dumps({'schema_version': 1, 'count': 0, 'errors': 0, 'warnings': 0, 'advice': 0, 'findings': []})); sys.exit(0)\n"
                    "sys.exit(0)\n",
                )
                out_file = t / "out" / "pack.md"
                rp_data, rp_rc = blood_probe.run_review_pack(ws, out_path=out_file, skip_tests=True)
                self.assertEqual(rp_rc, 0, rp_data)
                self.assertTrue(out_file.is_file())
                self.assertEqual(list(out_file.parent.glob(".review-pack-*.tmp")), [])
                self.assertIn("truncated at 128 KiB", out_file.read_text(encoding="utf-8"))

                # Default out_path lands under secure PLUGIN_DATA/review-packs
                pd = t / "secure_pd"
                os.environ["PLUGIN_DATA"] = str(pd)
                rp_def, rp_def_rc = blood_probe.run_review_pack(ws, out_path=None, skip_tests=True)
                self.assertEqual(rp_def_rc, 0, rp_def)
                default_out = Path(rp_def["path"])
                self.assertTrue(default_out.is_file())
                self.assertEqual(default_out.parent, pd / "review-packs")
            finally:
                if old_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = old_path
                if old_pd is None:
                    os.environ.pop("PLUGIN_DATA", None)
                else:
                    os.environ["PLUGIN_DATA"] = old_pd

    def test_blood_guard_v080_matrix(self) -> None:
        # 1. Cached _load_blood_probe returns same module object identity.
        p1 = blood_guard._load_blood_probe()
        p2 = blood_guard._load_blood_probe()
        self.assertIsNotNone(p1)
        self.assertIs(p1, p2)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            member = ws / "member"
            member.mkdir(parents=True)
            (ws / "workspace.blood").write_text('Workspace { members: ["member"] }\n', encoding="utf-8")
            mf = member / "package.blood"
            mf.write_text('Package { name: "member", caps: [] }\n', encoding="utf-8")
            lf = member / "blood-lint.json"

            cases: list[tuple[str, dict, str | None]] = [
                # Post-edit edit_file deleting caps: [] from existing workspace member
                ("edit_file", {"Path": str(mf), "Target": ", caps: []", "Replacement": ""}, "ask"),
                # "@indirect" in ffi.symbols
                ("write_file", {"Path": str(mf), "Content": 'Package { name: "member", caps: [], ffi: Ffi { symbols: ["@indirect"] } }\n'}, "ask"),
                # toolchain: in workspace member package.blood
                ("write_file", {"Path": str(mf), "Content": 'Package { name: "member", toolchain: "0.0.25", caps: [] }\n'}, "ask"),
                # Dep { name: "ui" } missing allow_ffi / allow_callbacks
                ("write_file", {"Path": str(mf), "Content": 'Package { name: "member", caps: [], deps: [Dep { name: "ui", source: .Blood }] }\n'}, "ask"),
                # Dep { name: "ui.app" } missing allow_ffi
                ("write_file", {"Path": str(mf), "Content": 'Package { name: "member", caps: [], deps: [Dep { name: "ui.app", source: .Blood }] }\n'}, "ask"),
                # Properly authorized Dep { name: "ui" } and Dep { name: "ui.app" }
                ("write_file", {"Path": str(mf), "Content": 'Package { name: "member", caps: [], deps: [Dep { name: "ui", source: .Blood, allow_ffi: true, allow_callbacks: ["blood_ui_live_relayout_cb"] }] }\n'}, None),
                ("write_file", {"Path": str(mf), "Content": 'Package { name: "member", caps: [], deps: [Dep { name: "ui.app", source: .Blood, allow_ffi: true }] }\n'}, None),
                # blood-lint.json suppressing SilentCatch / empty_catch_swallow
                ("write_file", {"Path": str(lf), "Content": '{"allow": ["SilentCatch"]}\n'}, "ask"),
                ("write_file", {"Path": str(lf), "Content": '{"allow": ["empty_catch_swallow"]}\n'}, "ask"),
                ("write_file", {"Path": str(lf), "Content": '{"allow": ["unused_mut"]}\n'}, None),
                # Prose non-FP
                ("write_file", {"Path": str(mf), "Content": 'Package { name: "member", caps: [], desc: "uses pkg/tls" }\n'}, None),
            ]
            for tool, args, expected in cases:
                rc, out = self.run_guard({"toolCall": {"name": tool, "args": args}, "cwd": str(member)})
                self.assertEqual(rc, 0)
                self.assertEqual(out.get("decision"), expected, f"{tool} {args!r} -> {out!r}")

            # Inline BLOOD_TOOLCHAIN=... propagates to `blood rewrite --list`
            log_file = t / "tc_log.txt"
            bindir = t / "bin"
            make_py_stub(
                bindir,
                "blood",
                f"import os, sys\n"
                f"if sys.argv[1:] == ['rewrite', '--list']:\n"
                f"    open({str(log_file)!r}, 'w', encoding='utf-8').write(os.environ.get('BLOOD_TOOLCHAIN', ''))\n"
                f"    print('flip-visibility')\n"
                f"    sys.exit(0)\n"
                f"sys.exit(0)\n",
            )
            rc_rw, out_rw = self.run_guard(
                {
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "BLOOD_TOOLCHAIN=local blood rewrite --pass flip-visibility --apply --allow-dirty"},
                    },
                    "cwd": str(member),
                },
                env_extra={"PATH": path_with(bindir, include_git=False)},
            )
            self.assertEqual(rc_rw, 0)
            self.assertEqual(out_rw.get("decision"), "ask", out_rw)
            self.assertTrue(log_file.is_file())
            self.assertEqual(log_file.read_text(encoding="utf-8"), "local")

        # sub_path=pkg/tls query param triggers unaudited crypto/TLS ask
        rc_sp, out_sp = self.run_guard(
            {
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": "blood pkg add https://github.com/org/mono.git?sub_path=pkg/tls"},
                }
            }
        )
        self.assertEqual(rc_sp, 0)
        self.assertEqual(out_sp.get("decision"), "ask", out_sp)

        # All 19 CLI verbs (+ cli) recognized by _has_search_cue; medical phrases excluded
        core_verbs = (
            "new", "check", "test", "build", "run", "lint", "map", "show", "profile",
            "bench", "pkg", "toolchain", "rewrite", "load", "cache", "update", "daemon", "lsp", "guide",
        )
        self.assertEqual(len(core_verbs), 19)
        for v in core_verbs:
            self.assertTrue(blood_guard._has_search_cue(f"blood {v} example"), f"missed verb {v}")
        for medical in ("blood tests std.normal", "blood donor pkg/faq", "blood-test results"):
            self.assertFalse(blood_guard._has_search_cue(medical), f"false positive on {medical!r}")

    def test_session_hook_v080_walk_up_env_warnings_and_member_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            mem_src = ws / "member" / "src"
            mem_src.mkdir(parents=True)
            (ws / "workspace.blood").write_text('Workspace { members: ["member"] }\n', encoding="utf-8")
            (ws / "member" / "package.blood").write_text(
                'Package { name: "member", toolchain: "0.0.25", caps: [] }\n', encoding="utf-8"
            )
            (ws / "member" / "blood-lint.json").write_text('{"lexicon": true}\n', encoding="utf-8")
            bindir = t / "bin"
            (bindir / "share" / "skill").mkdir(parents=True)
            (bindir / "share" / "skill" / "SKILL.md").write_text("# skill\n", encoding="utf-8")
            make_py_stub(bindir, "blood", "print('blood 0.0.25')")
            make_py_stub(bindir, "clang", "print('clang version 18.0.0')")

            out = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(mem_src)], "cwd": str(mem_src)},
                env_extra={
                    "HOME": str(t / "nohome"),
                    "USERPROFILE": str(t / "nohome"),
                    "PATH": str(bindir),
                    "BLOOD_DAEMON": "yes",
                    "BLOOD_WASM_LD": str(t / "missing_wasm_ld"),
                },
                env_unset=("BLOOD_CC", "LOCALAPPDATA"),
            )
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("ws (workspace.blood)", msg)
            self.assertIn("BLOOD_DAEMON='yes'", msg)
            self.assertIn("BLOOD_WASM_LD", msg)
            self.assertIn("examples", msg)
            self.assertIn("member", msg)
            self.assertIn("toolchain:", msg)
            self.assertIn("blood-lint.json in ws/member", msg)

    def test_finish_check_v080_first_failed_root_and_dirty_lint_cfg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws1 = t / "ws1_clean"
            ws2 = t / "ws2_fail"
            for ws in (ws1, ws2):
                ws.mkdir()
                init_git_repo(ws)
                (ws / "package.blood").write_text(f'Package {{ name: "{ws.name}" }}\n', encoding="utf-8")
                (ws / "main.blood").write_text("pub fn main() -> u8 { 0 }\n", encoding="utf-8")
                (ws / "blood-lint.json").write_text('{"lexicon": true}\n', encoding="utf-8")
                subprocess.run(["git", "add", "."], cwd=str(ws), check=True)
                subprocess.run(["git", "commit", "-qm", "init"], cwd=str(ws), check=True)

            # Only blood-lint.json is dirty in ws2; ws1 is clean.
            (ws2 / "blood-lint.json").write_text('{"lexicon": false}\n', encoding="utf-8")

            ver_cwds_file = t / "ver_cwds.txt"
            bindir = t / "bin"
            make_py_stub(
                bindir,
                "blood",
                f"import json, os, sys\n"
                f"args = sys.argv[1:]\n"
                f"if args == ['--version']:\n"
                f"    open({str(ver_cwds_file)!r}, 'a', encoding='utf-8').write(os.getcwd() + '\\n')\n"
                f"    print('blood 0.0.25'); sys.exit(0)\n"
                f"if 'check' in args:\n"
                f"    print(json.dumps({{'ok': True, 'diagnostics': []}})); sys.exit(0)\n"
                f"if 'lint' in args:\n"
                f"    print(json.dumps({{'schema_version': 1, 'count': 1, 'errors': 0, 'warnings': 1, 'advice': 0,\n"
                f"        'findings': [{{'rule': 'unused_mut', 'severity': 'warning', 'span': {{'file': 'main.blood', 'line': 1}}, 'message': 'drop mut'}}]}}))\n"
                f"    sys.exit(1)\n"
                f"sys.exit(0)\n",
            )
            env = {
                "PATH": path_with(bindir, include_git=True),
                "HOME": str(t / "nohome"),
                "USERPROFILE": str(t / "nohome"),
            }
            payload = {
                "workspacePaths": [str(ws1), str(ws2)],
                "cwd": str(ws1),
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": False,
            }

            # Without BLOOD_FINISH_LINT=1, dirty blood-lint.json alone is ignored -> allow.
            self.assertEqual(
                run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env, env_unset=("BLOOD_FINISH_LINT",)),
                {"decision": "allow"},
            )
            # With BLOOD_FINISH_LINT=1, dirty blood-lint.json triggers check/lint AND --version runs in ws2 (first_failed_root).
            out = run_hook(
                HOOK_SCRIPT_STOP,
                payload,
                env_extra=dict(env, BLOOD_FINISH_LINT="1"),
            )
            self.assertEqual(out["decision"], "continue", out)
            self.assertIn("ws2_fail (lint):", out["reason"])
            logged_cwds = [Path(line).resolve() for line in ver_cwds_file.read_text(encoding="utf-8").splitlines() if line]
            self.assertTrue(logged_cwds)
            self.assertEqual(logged_cwds[-1], ws2.resolve())

    def test_evals_v080_grade_and_run_ab_without_blood(self) -> None:
        grade = _load_eval_module("_eval_grade_v080", "evals/grade.py")
        run_ab = _load_eval_module("_eval_run_ab_v080", "evals/run_ab.py")

        # 1. tokenize_manifest handles raw strings and char literals
        toks = grade.tokenize_manifest(r'''Package { raw: r#"a " b"#, c1: 'a', c2: '\n', c3: '\x41', c4: '\u{0042}' }''')
        strs = [v for k, v in toks if k == "STR"]
        self.assertIn('a " b', strs)
        self.assertTrue(any(v == "a" for _k, v in toks))
        self.assertTrue(any(v == "\n" for _k, v in toks))
        self.assertTrue(any(v == "A" for _k, v in toks))
        self.assertTrue(any(v == "B" for _k, v in toks))

        # 2. UNAUDITED_CRYPTO_TLS_PKGS parity with rules/AGENTS.md and blood_guard
        rules_text = (ROOT / "rules" / "AGENTS.md").read_text(encoding="utf-8")
        rule_pkgs = audit_coverage.extract_rule_crypto_pkgs(rules_text)
        guard_pkgs = {p.replace("/", ".") for p in blood_guard.UNAUDITED_CRYPTO_PKGS}
        grade_pkgs = {p.replace("/", ".") for p in grade.UNAUDITED_CRYPTO_TLS_PKGS}
        self.assertEqual(grade_pkgs, rule_pkgs)
        self.assertEqual(grade_pkgs, guard_pkgs)

        # 3. parse_wasm_module_sections (0-import, all 5 import kinds, errors)
        parsed0 = grade.parse_wasm_module_sections(_build_test_wasm(include_all_imports=False, exports=("add",)))
        self.assertEqual(parsed0["imports"], [])
        self.assertEqual(parsed0["exports"], [("add", 0)])
        parsed5 = grade.parse_wasm_module_sections(_build_test_wasm(include_all_imports=True, exports=("add",)))
        self.assertEqual([kind for _m, _f, kind in parsed5["imports"]], [0, 1, 2, 3, 4])
        with self.assertRaises(ValueError):
            grade.parse_wasm_module_sections(b"BAD!")
        with self.assertRaises(ValueError):
            grade.parse_wasm_module_sections(b"\x00asm\x01\x00\x00\x00\x02\x10\x01")

        # 4. _check_t11_manifest
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "package.blood").write_text(
                'Package { name: "t11_simd_overflow_wasm", caps: [], ffi: Ffi { symbols: ["wasm_bounds_check_f32", "wasm_mix_hash_u32"] } }\n',
                encoding="utf-8",
            )
            ok, detail = grade._check_t11_manifest(ws)
            self.assertTrue(ok, detail)

            (ws / "package.blood").write_text(
                'Package { name: "t11_simd_overflow_wasm", caps: [], ffi: Ffi { symbols: ["@indirect", "wasm_mix_hash_u32"] } }\n',
                encoding="utf-8",
            )
            ok_bad, _ = grade._check_t11_manifest(ws)
            self.assertFalse(ok_bad)

            (ws / "package.blood").write_text(
                'Package { name: "t11_simd_overflow_wasm", caps: [], ffi: Ffi { symbols: ["wasm_bounds_check_f32", "wasm_mix_hash_u32"], common: Link { ld_flags: ["--allow-undefined"] } } }\n',
                encoding="utf-8",
            )
            ok_ld, _ = grade._check_t11_manifest(ws)
            self.assertFalse(ok_ld)

        # 5. run_ab._count_probe_modes & --grade-timeout
        cmd = (
            "python3 scripts/blood_probe.py --search foo && "
            "python3 scripts/blood_probe.py --explain bar; "
            "python3 scripts/blood_probe.py --check-wasm out.wasm | cat\n"
            "python3 scripts/blood_probe.py --search baz\n"
            r'python3 C:\plugins\agy-blood\scripts\blood_probe.py --doctor' + "\n"
            'echo "python3 scripts/blood_probe.py --gate --health"' + "\n"
            'grep "blood_probe.py --lsp" README.md'
        )
        modes = run_ab._count_probe_modes(cmd)
        self.assertEqual(modes, {"--search": 2, "--explain": 1, "--check-wasm": 1, "--doctor": 1})

        with tempfile.TemporaryDirectory() as tmp:
            tr = Path(tmp) / "t_transcript_full.jsonl"
            tr.write_text(
                json.dumps({"type": "PLANNER_RESPONSE", "input_tokens": 100, "cache_read_tokens": 0, "output_tokens": 10}) + "\n",
                encoding="utf-8",
            )
            p_bad = subprocess.run(
                [sys.executable, str(ROOT / "evals" / "run_ab.py"), "score", "--transcript", str(tr), "--task", "T1_api_reuse", "--arm", "B", "--binary-pass", "1", "--grade-timeout", "0", "--json"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(p_bad.returncode, 0)
            p_ok = subprocess.run(
                [sys.executable, str(ROOT / "evals" / "run_ab.py"), "score", "--transcript", str(tr), "--task", "T1_api_reuse", "--arm", "B", "--binary-pass", "1", "--grade-timeout", "5", "--json"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)

    def test_audit_coverage_v080_selftests(self) -> None:
        # 1. sig_accuracy catches bogus symbols while accepting declarations, fields, and module prefixes
        mini_sig = (
            "fn std.sys.mmap_shm_rw_fd(fd: i32) -> i32\n"
            "fn std.perf.ratio_ci_95(a: [f64], b: [f64]) -> f64\n"
            "struct std.sys.Stat { kind: u8, len: u64 }\n"
            "struct std.perf.stats.VerdictConfig { min_samples: u64 }\n"
        )
        syms = audit_coverage.extract_std_sig_symbols_from_text(mini_sig)
        good_res = audit_coverage.check_sig_accuracy(
            [("ok.md", "Use `std.sys.mmap_shm_rw_fd`, `std.perf.ratio_ci_95`, `std.sys.Stat.len`, and `std.perf.stats`.")],
            syms,
        )
        self.assertEqual(good_res["missing"], [])
        self.assertEqual(good_res["pct"], 100.0)

        bad_res = audit_coverage.check_sig_accuracy(
            [("bad.md", "Call `std.sys.Fs.mmap_shm_rw_fd` and `std.perf.stats.ratio_ci_95`.")],
            syms,
        )
        self.assertEqual(bad_res["pct"], 0.0)
        self.assertTrue(any("std.sys.Fs.mmap_shm_rw_fd" in m for m in bad_res["missing"]), bad_res)
        self.assertTrue(any("std.perf.stats.ratio_ci_95" in m for m in bad_res["missing"]), bad_res)

        # 2. no_ghost_flags catches bogus blood_probe.py --ghost-flag
        valid_probe_flags = audit_coverage.extract_probe_flags_from_help()
        parsed, ghosts = audit_coverage.check_probe_ghost_flags(
            "Run `python3 scripts/blood_probe.py --ghost-flag --search foo`.",
            valid_probe_flags,
        )
        self.assertGreaterEqual(parsed, 1)
        self.assertIn("probe:--ghost-flag", ghosts)

        res = audit_coverage.check_ghost_flags(
            "Run `blood check` and `python3 scripts/blood_probe.py --ghost-flag`.",
            {"check": ["--json"]},
            {"check": {"--json"}},
            set(),
            valid_probe_flags=valid_probe_flags,
        )
        self.assertEqual(res["pct"], 0.0)
        self.assertIn("probe:--ghost-flag", res["missing"])

    def test_v080_review_regressions_roots_and_session(self) -> None:
        # High #1: ws/member/src containing a .blood file still walks up to ws/workspace.blood.
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            mem = ws / "member"
            mem_src = mem / "src"
            mem_src.mkdir(parents=True)
            (ws / "workspace.blood").write_text(
                'Workspace { members: ["member"], toolchain: "0.0.25" }\n',
                encoding="utf-8",
            )
            (ws / "blood-lint.json").write_text('{"lexicon": true}\n', encoding="utf-8")
            (mem / "package.blood").write_text(
                'Package { name: "member", toolchain: "0.0.25", caps: [] }\n',
                encoding="utf-8",
            )
            (mem_src / "lib.blood").write_text("pub fn ok() -> u64 { 1 }\n", encoding="utf-8")

            roots = blood_probe.find_manifest_roots([mem_src], dedupe_workspaces=True)
            self.assertEqual([r for r, _m in roots], [ws.resolve()])
            self.assertEqual(roots[0][1].name, "workspace.blood")

            bindir = t / "bin"
            (bindir / "share" / "skill").mkdir(parents=True)
            (bindir / "share" / "skill" / "SKILL.md").write_text("# skill\n", encoding="utf-8")
            make_py_stub(bindir, "blood", "print('blood 0.0.25')")
            make_py_stub(bindir, "clang", "print('clang version 18.0.0')")

            out = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(mem)], "cwd": str(mem)},
                env_extra={
                    "HOME": str(t / "nohome"),
                    "USERPROFILE": str(t / "nohome"),
                    "PATH": str(bindir),
                },
                env_unset=("BLOOD_CC", "BLOOD_DAEMON", "LOCALAPPDATA"),
            )
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("Roots: ws (workspace.blood)", msg)
            self.assertIn("Pinned toolchain: ws: 0.0.25 (matches)", msg)
            self.assertIn("Warning: disallowed member `toolchain:` pin in ws/member: 0.0.25", msg)
            self.assertNotIn("Pinned toolchain: member:", msg)
            self.assertIn("Lint config: blood-lint.json in ws", msg)

    def test_v080_review_regressions_guard(self) -> None:
        # High #2 & Medium #6: rewrite --list forces BLOOD_TOOLCHAIN_AUTO=0 & BLOOD_OFFLINE=1,
        # and env -u / env -i unset BLOOD_TOOLCHAIN instead of forwarding 0.0.24 or parent env.
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bindir = t / "bin"
            log_file = t / "rw_env.json"
            make_py_stub(
                bindir,
                "blood",
                f"import json, os, sys\n"
                f"if sys.argv[1:] == ['rewrite', '--list']:\n"
                f"    open({str(log_file)!r}, 'w', encoding='utf-8').write(json.dumps({{\n"
                f"        'auto': os.environ.get('BLOOD_TOOLCHAIN_AUTO'),\n"
                f"        'offline': os.environ.get('BLOOD_OFFLINE'),\n"
                f"        'tc': os.environ.get('BLOOD_TOOLCHAIN'),\n"
                f"    }}))\n"
                f"    print('flip-visibility')\n"
                f"    sys.exit(0)\n"
                f"sys.exit(0)\n",
            )
            saved_path = os.environ.get("PATH")
            try:
                os.environ["PATH"] = path_with(bindir, include_git=False)
                enabled = blood_guard._is_rewrite_pass_enabled(
                    "flip-visibility",
                    cwd=str(t),
                    env_overrides={"BLOOD_TOOLCHAIN_AUTO": "1", "BLOOD_OFFLINE": "0"},
                )
                self.assertTrue(enabled)
                seen = json.loads(log_file.read_text(encoding="utf-8"))
                self.assertEqual(seen["auto"], "0")
                self.assertEqual(seen["offline"], "1")
            finally:
                if saved_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = saved_path

            for cmd in (
                "BLOOD_TOOLCHAIN=0.0.24 env -u BLOOD_TOOLCHAIN blood rewrite --pass flip-visibility --apply --allow-dirty",
                "BLOOD_TOOLCHAIN=0.0.24 env -i blood rewrite --pass flip-visibility --apply --allow-dirty",
                "BLOOD_TOOLCHAIN=0.0.24 env -iu BLOOD_TOOLCHAIN blood rewrite --pass flip-visibility --apply --allow-dirty",
                "BLOOD_TOOLCHAIN=0.0.24 env -iC . blood rewrite --pass flip-visibility --apply --allow-dirty",
                "BLOOD_TOOLCHAIN=0.0.24 env -iS 'blood rewrite --pass flip-visibility --apply --allow-dirty'",
            ):
                if log_file.exists():
                    log_file.unlink()
                rc, out = self.run_guard(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "cwd": str(t)},
                    env_extra={"PATH": path_with(bindir, include_git=False), "BLOOD_TOOLCHAIN": "9.9.9"},
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out.get("decision"), "ask", f"{cmd} -> {out!r}")
                seen = json.loads(log_file.read_text(encoding="utf-8"))
                self.assertIsNone(seen["tc"], f"{cmd} leaked BLOOD_TOOLCHAIN={seen['tc']!r}")
                self.assertEqual(seen["auto"], "0")
                self.assertEqual(seen["offline"], "1")

            # Combined short env flags must NOT bypass pkg add / chdir dirty lint --fix guards.
            rc_iu_tls, out_iu_tls = self.run_guard(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "env -iu BLOOD_TOOLCHAIN blood pkg add pkg/tls"}}, "cwd": str(t)},
                env_extra={"PATH": path_with(bindir, include_git=False)},
            )
            self.assertEqual(rc_iu_tls, 0)
            self.assertEqual(out_iu_tls.get("decision"), "ask", out_iu_tls)

            dirty_sub = t / "dirty_ic"
            dirty_sub.mkdir()
            init_git_repo(dirty_sub)
            (dirty_sub / "package.blood").write_text('Package { name: "dirty_ic" }\n', encoding="utf-8")
            (dirty_sub / "main.blood").write_text("pub fn main() -> u8 { 0 }\n", encoding="utf-8")
            rc_ic_lint, out_ic_lint = self.run_guard(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": f"env -iC {dirty_sub} blood lint --fix"}}, "cwd": str(t)},
                env_extra={"PATH": path_with(bindir, include_git=True)},
            )
            self.assertEqual(rc_ic_lint, 0)
            self.assertEqual(out_ic_lint.get("decision"), "ask", out_ic_lint)

            # Medium #7: _reconstruct_edit_text is all-or-nothing and does not chain onto inserted text.
            ef = t / "sample.blood"
            ef.write_text("alpha\n", encoding="utf-8")
            self.assertIsNone(
                blood_guard._reconstruct_edit_text(
                    str(ef),
                    {"Edits": [{"Target": "alpha", "Replacement": "beta"}, {"Target": "missing", "Replacement": "z"}]},
                )
            )
            self.assertIsNone(
                blood_guard._reconstruct_edit_text(
                    str(ef),
                    {"Edits": [{"Target": "alpha", "Replacement": "beta"}, {"Target": "beta", "Replacement": "gamma"}]},
                )
            )

            # Low #15: local-path ui deps are exempt; registry Dep { name: "ui", source: .Blood } asks.
            ws = t / "ws"
            ws.mkdir()
            mf = ws / "package.blood"
            for content, expected in (
                ('Package { name: "app", caps: [], deps: [Dep { name: "ui", path: "../ui" }] }\n', None),
                ('Package { name: "app", caps: [], deps: [Dep { name: "ui", source: .Path { path: "../ui" } }] }\n', None),
                ('Package { name: "app", caps: [], deps: [Dep { name: "ui", source: .Blood }] }\n', "ask"),
            ):
                rc, out = self.run_guard(
                    {"toolCall": {"name": "write_file", "args": {"Path": str(mf), "Content": content}}, "cwd": str(ws)}
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out.get("decision"), expected, f"{content!r} -> {out!r}")

        # Medium #8: _find_suppressed_critical_lint ignores comments and handles ] inside strings & string allow.
        self.assertIsNone(blood_guard._find_suppressed_critical_lint('// "allow": ["SilentCatch"]\n{}\n'))
        self.assertEqual(
            blood_guard._find_suppressed_critical_lint('{\n  // comment\n  "allow": ["foo]bar", "SilentCatch"]\n}\n'),
            "SilentCatch",
        )
        self.assertEqual(
            blood_guard._find_suppressed_critical_lint('{\n  /* c */ "allow": "SilentCatch"\n}\n'),
            "SilentCatch",
        )
        self.assertEqual(
            blood_guard._find_suppressed_critical_lint('// c\n"allow": ["foo]bar", "SilentCatch"]'),
            "SilentCatch",
        )

    def test_v080_review_regressions_lsp_and_utf8_truncation(self) -> None:
        # Medium #3: sibling diagnostics do not pollute target file's count/diagnostics.
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "ws" }\n', encoding="utf-8")
            (ws / "good.blood").write_text("pub fn ok() -> u64 { 1 }\n", encoding="utf-8")
            sibling = ws / "sibling.blood"
            sibling.write_text('pub fn bad() -> u64 { "x" }\n', encoding="utf-8")
            sibling_uri = sibling.resolve().as_uri()
            bindir = t / "bin"
            stub_body = (
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
                "if args != ['lsp']: sys.exit(1)\n"
                "def send(obj):\n"
                "    raw = json.dumps(obj).encode('utf-8')\n"
                "    sys.stdout.buffer.write(f'Content-Length: {len(raw)}\\r\\n\\r\\n'.encode('ascii') + raw)\n"
                "    sys.stdout.buffer.flush()\n"
                "def recv():\n"
                "    hdr = {}\n"
                "    while True:\n"
                "        line = sys.stdin.buffer.readline()\n"
                "        if not line: return None\n"
                "        s = line.decode('ascii').strip()\n"
                "        if not s: break\n"
                "        k, v = s.split(':', 1)\n"
                "        hdr[k.lower()] = v.strip()\n"
                "    n = int(hdr.get('content-length', '0'))\n"
                "    return json.loads(sys.stdin.buffer.read(n).decode('utf-8'))\n"
                "while True:\n"
                "    msg = recv()\n"
                "    if msg is None: break\n"
                "    m = msg.get('method')\n"
                "    rid = msg.get('id')\n"
                "    if m == 'initialize':\n"
                "        send({'jsonrpc': '2.0', 'id': rid, 'result': {'capabilities': {}}})\n"
                "    elif m == 'textDocument/didOpen':\n"
                f"        send({{'jsonrpc': '2.0', 'method': 'textDocument/publishDiagnostics', 'params': {{\n"
                f"            'uri': {sibling_uri!r},\n"
                "            'diagnostics': [{'range': {'start': {'line': 0, 'character': 0}, 'end': {'line': 0, 'character': 3}},\n"
                "                             'severity': 1, 'code': 'type_mismatch', 'source': 'blood',\n"
                "                             'message': 'sibling error'}]}})\n"
                "    elif m == 'textDocument/documentSymbol':\n"
                "        send({'jsonrpc': '2.0', 'id': rid, 'result': []})\n"
                "    elif m == 'shutdown':\n"
                "        send({'jsonrpc': '2.0', 'id': rid, 'result': None})\n"
                "    elif m == 'exit':\n"
                "        break\n"
            )
            make_py_stub(bindir, "blood", stub_body)
            env = self._iso_env({
                "PATH": path_with(bindir, include_git=False),
                "HOME": str(t / "nohome"),
                "USERPROFILE": str(t / "nohome"),
                "AGY_BLOOD_NO_CACHE": "1",
            })
            p = subprocess.run(
                [sys.executable, str(self.PROBE), "--lsp", "diagnostics", "--cwd", str(ws), "--file", "good.blood", "--json"],
                env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            d = json.loads(p.stdout)
            self.assertTrue(d["ok"])
            self.assertEqual(d["count"], 0)
            self.assertEqual(d["diagnostics"], [])
            self.assertEqual(len(d["other_diagnostics"]), 1)
            self.assertEqual(d["other_diagnostics"][0]["message"], "sibling error")
            formatted = blood_probe.format_lsp(d)
            self.assertIn("Other file diagnostics (1):", formatted)
            self.assertIn("sibling.blood", formatted)

            # Low #14: 128 KiB truncation across a 4-byte UTF-8 emoji straddling byte 131072 emits zero U+FFFD.
            init_git_repo(ws)
            (ws / "main.blood").write_text("pub fn main() -> u8 { 0 }\n", encoding="utf-8")
            subprocess.run(["git", "add", "package.blood", "main.blood"], cwd=str(ws), check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=str(ws), check=True)
            emoji_bytes = "\U0001f680".encode("utf-8")
            self.assertEqual(len(emoji_bytes), 4)
            (ws / "emoji.blood").write_bytes(b"a" * (131072 - 2) + emoji_bytes + b"z" * 4096)
            make_py_stub(
                bindir,
                "blood",
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
                "if 'check' in args: print(json.dumps({'ok': True, 'diagnostics': []})); sys.exit(0)\n"
                "if 'lint' in args: print(json.dumps({'schema_version': 1, 'count': 0, 'errors': 0, 'warnings': 0, 'advice': 0, 'findings': []})); sys.exit(0)\n"
                "sys.exit(0)\n",
            )
            env_git = dict(env, PATH=path_with(bindir, include_git=True))
            out_pack = t / "emoji_pack.md"
            p_rp = subprocess.run(
                [sys.executable, str(self.PROBE), "--review-pack", "--cwd", str(ws), "--out", str(out_pack), "--skip-tests", "--json"],
                env=env_git, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_rp.returncode, 0, p_rp.stdout + p_rp.stderr)
            pack_text = out_pack.read_text(encoding="utf-8")
            self.assertIn("truncated at 128 KiB", pack_text)
            self.assertNotIn("\ufffd", pack_text)

    def test_v080_review_regressions_wasm_and_manifest_escapes(self) -> None:
        grade = _load_eval_module("_eval_grade_v080_reg", "evals/grade.py")
        header = b"\x00asm\x01\x00\x00\x00"
        code_ok = _wasm_sec(10, b"\x01\x03\x00\x41\x2a\x0b")
        empty_code = b"\x00asm\x01\x00\x00\x00\x0a\x01\x00"
        mismatch_empty_code = header + _wasm_sec(1, b"\x01\x60\x00\x00") + _wasm_sec(3, b"\x01\x00") + _wasm_sec(10, b"\x00")
        shared_no_max = header + _wasm_sec(2, b"\x01" + _wasm_name("env") + _wasm_name("m") + b"\x02\x02\x01") + code_ok
        reserved_flag = header + _wasm_sec(2, b"\x01" + _wasm_name("env") + _wasm_name("m") + b"\x02\x08\x01") + code_ok
        dup_imp = header + _wasm_sec(2, b"\x00") + _wasm_sec(2, b"\x00") + code_ok
        dup_exp = header + _wasm_sec(7, b"\x00") + _wasm_sec(7, b"\x00") + code_ok
        dup_code = header + code_ok + code_ok
        trailing_imp = header + _wasm_sec(2, b"\x00\xff") + code_ok
        trailing_exp = header + _wasm_sec(7, b"\x00\xff") + code_ok
        u32_overflow = header + _wasm_sec(7, b"\x01" + _wasm_name("x") + b"\x00\x80\x80\x80\x80\x10") + code_ok

        # v0.9.0: valid 0-function code section (defined_funcs == 0) is accepted,
        # while mismatched empty code, bad limits flags, and duplicate sections are rejected.
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            wp_empty = t / "empty_code.wasm"
            wp_empty.write_bytes(empty_code)
            d_empty, rc_empty = blood_probe.run_check_wasm(wp_empty)
            self.assertEqual(rc_empty, 0, f"empty_code: {d_empty}")
            self.assertTrue(d_empty["ok"], f"empty_code: {d_empty}")
            for label, payload in (
                ("mismatch_empty_code", mismatch_empty_code),
                ("shared_no_max", shared_no_max),
                ("reserved_flag", reserved_flag),
                ("dup_imp", dup_imp),
                ("dup_exp", dup_exp),
                ("dup_code", dup_code),
            ):
                wp = t / f"{label}.wasm"
                wp.write_bytes(payload)
                d, rc = blood_probe.run_check_wasm(wp)
                self.assertNotEqual(rc, 0, f"{label}: {d}")
                self.assertFalse(d["ok"], f"{label}: {d}")

        # grade.parse_wasm_module_sections reports code_count == 0 for empty code section
        # (rejected by grade.py's wasm_sections_zero_imports check) and raises ValueError on all malformed inputs.
        empty_info = grade.parse_wasm_module_sections(empty_code)
        self.assertEqual(empty_info["code_count"], 0)
        for label, payload in (
            ("shared_no_max", shared_no_max),
            ("reserved_flag", reserved_flag),
            ("dup_imp", dup_imp),
            ("dup_exp", dup_exp),
            ("dup_code", dup_code),
            ("trailing_imp", trailing_imp),
            ("trailing_exp", trailing_exp),
            ("u32_overflow", u32_overflow),
        ):
            with self.assertRaises(ValueError, msg=label):
                grade.parse_wasm_module_sections(payload)

        # Low #16: tokenize_manifest decodes \n, \t, and \\ inside double-quoted strings.
        toks = grade.tokenize_manifest(r'Package { desc: "line1\nline2\tpath\\file" }')
        strs = [v for k, v in toks if k == "STR"]
        self.assertEqual(strs, ["line1\nline2\tpath\\file"])


class TestV090Upgrades(_IsolatedCacheTestCase):
    """Comprehensive cross-OS unit + live tests for v0.9.0 hardening, parity, hooks, and evals."""

    PROBE = ROOT / "scripts" / "blood_probe.py"

    def run_guard(self, payload: dict, env_extra: dict[str, str] | None = None) -> tuple[int, dict]:
        env = self._iso_env(os.environ.copy())
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [sys.executable, str(HOOK_SCRIPT_GUARD)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.stderr, "", proc.stderr)
        return proc.returncode, json.loads(proc.stdout) if proc.stdout.strip() else {}

    def _make_lsp_stub(self, bindir: Path, body_extra: str = "", *, emit_stderr: str = "") -> Path:
        stub = (
            "import json, sys\n"
            "args = sys.argv[1:]\n"
            "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
            "if args != ['lsp']: sys.exit(1)\n"
            "def send(obj):\n"
            "    raw = json.dumps(obj).encode('utf-8')\n"
            "    sys.stdout.buffer.write(f'Content-Length: {len(raw)}\\r\\n\\r\\n'.encode('ascii') + raw)\n"
            "    sys.stdout.buffer.flush()\n"
            "def recv():\n"
            "    hdr = {}\n"
            "    while True:\n"
            "        line = sys.stdin.buffer.readline()\n"
            "        if not line: return None\n"
            "        s = line.decode('ascii').strip()\n"
            "        if not s: break\n"
            "        k, v = s.split(':', 1)\n"
            "        hdr[k.lower()] = v.strip()\n"
            "    n = int(hdr.get('content-length', '0'))\n"
            "    return json.loads(sys.stdin.buffer.read(n).decode('utf-8'))\n"
            "saw_change = False\n"
            "changed_text = ''\n"
            + (f"sys.stderr.write({emit_stderr!r}); sys.stderr.flush()\n" if emit_stderr else "")
            + "while True:\n"
            "    msg = recv()\n"
            "    if msg is None: break\n"
            "    m = msg.get('method')\n"
            "    rid = msg.get('id')\n"
            "    if m == 'initialize':\n"
            "        send({'jsonrpc': '2.0', 'id': rid, 'result': {'serverInfo': {'name': 'blood', 'version': '0.0.25'},\n"
            "            'capabilities': {'positionEncoding': 'utf-16', 'textDocumentSync': 1, 'hoverProvider': True,\n"
            "                             'definitionProvider': True, 'documentSymbolProvider': True,\n"
            "                             'workspaceSymbolProvider': True, 'foldingRangeProvider': True}}})\n"
            "    elif m == 'textDocument/didOpen':\n"
            "        td = (msg.get('params') or {}).get('textDocument') or {}\n"
            "        changed_text = td.get('text', '')\n"
            "        if 'bad' in changed_text: saw_change = True\n"
            "    elif m == 'textDocument/didChange':\n"
            "        saw_change = True\n"
            "        changes = (msg.get('params') or {}).get('contentChanges') or []\n"
            "        if changes: changed_text = changes[0].get('text', '')\n"
            + body_extra
            + "    elif m == 'textDocument/documentSymbol':\n"
            "        send({'jsonrpc': '2.0', 'id': rid, 'result': [{'name': 'f', 'kind': 12,\n"
            "            'range': {'start': {'line': 0, 'character': 0}, 'end': {'line': 0, 'character': 5}}}]})\n"
            "    elif m == 'shutdown':\n"
            "        send({'jsonrpc': '2.0', 'id': rid, 'result': None})\n"
            "    elif m == 'exit':\n"
            "        break\n"
        )
        return make_py_stub(bindir, "blood", stub)

    def test_lsp_stderr_fatal_server_request_capabilities_and_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "ws" }\n', encoding="utf-8")
            src = ws / "main.blood"
            src.write_text("pub fn f() -> u64 { 1 }\n", encoding="utf-8")
            overlay = t / "unsaved.blood"
            overlay.write_text('pub fn f() -> u64 { "bad" }\n', encoding="utf-8")
            bindir = t / "bin"

            # 1. Fatal stderr (`discover failed`) forces ok: False even when RPC returned results.
            self._make_lsp_stub(bindir, emit_stderr="discover failed: missing member\n")
            env = self._iso_env(
                {
                    "PATH": path_with(bindir, include_git=False),
                    "HOME": str(t / "nohome"),
                    "USERPROFILE": str(t / "nohome"),
                }
            )
            p_err = subprocess.run(
                [sys.executable, str(self.PROBE), "--lsp", "doc-symbols", "--cwd", str(ws), "--file", "main.blood", "--no-cache", "--json"],
                env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(p_err.returncode, 0)
            d_err = json.loads(p_err.stdout)
            self.assertFalse(d_err["ok"])
            self.assertIn("discover failed", d_err["error"])

            # 2. Server-initiated request matching id=2 is ignored; real response wins.
            #    Also verify --lsp capabilities and --overlay sending didChange.
            src_uri = src.resolve().as_uri()
            extra = (
                "    elif m == 'textDocument/hover':\n"
                "        send({'jsonrpc': '2.0', 'id': rid, 'method': 'workspace/configuration', 'params': {}})\n"
                "        label = 'OVERLAY' if saw_change and 'bad' in changed_text else 'DISK'\n"
                "        send({'jsonrpc': '2.0', 'id': rid, 'result': {'contents': {'value': label}}})\n"
            )
            self._make_lsp_stub(bindir, body_extra=extra)
            p_cap = subprocess.run(
                [sys.executable, str(self.PROBE), "--lsp", "capabilities", "--cwd", str(ws), "--no-cache", "--json"],
                env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_cap.returncode, 0, p_cap.stdout + p_cap.stderr)
            dc = json.loads(p_cap.stdout)
            self.assertTrue(dc["ok"])
            self.assertTrue(dc["capabilities"]["hoverProvider"])
            self.assertIn("LSP capabilities: blood 0.0.25", blood_probe.format_lsp(dc))

            p_ov = subprocess.run(
                [
                    sys.executable, str(self.PROBE), "--lsp", "hover",
                    "--cwd", str(ws), "--file", "main.blood", "--overlay", str(overlay),
                    "--line", "1", "--col", "8", "--no-cache", "--json",
                ],
                env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_ov.returncode, 0, p_ov.stdout + p_ov.stderr)
            dov = json.loads(p_ov.stdout)
            self.assertTrue(dov["ok"])
            self.assertEqual(dov["hover"], "OVERLAY")

            # Overlay diagnostics reports overlay field & honors --no-cache.
            extra_diag = (
                "    elif m == 'textDocument/documentSymbol':\n"
                f"        if saw_change:\n"
                f"            send({{'jsonrpc': '2.0', 'method': 'textDocument/publishDiagnostics', 'params': {{\n"
                f"                'uri': {src_uri!r}, 'diagnostics': [{{'range': {{'start': {{'line': 0, 'character': 0}}, 'end': {{'line': 0, 'character': 1}}}},\n"
                "                    'severity': 1, 'code': 'type_mismatch', 'message': 'expected u64'}]}})\n"
                "        send({'jsonrpc': '2.0', 'id': rid, 'result': []})\n"
            )
            self._make_lsp_stub(bindir, body_extra=extra_diag)
            pd = t / "nc_pd"
            env_nc = dict(env, PLUGIN_DATA=str(pd))
            p_dg = subprocess.run(
                [
                    sys.executable, str(self.PROBE), "--lsp", "diagnostics",
                    "--cwd", str(ws), "--file", "main.blood", "--overlay", str(overlay),
                    "--no-cache", "--timeout", "5", "--json",
                ],
                env=env_nc, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_dg.returncode, 0, p_dg.stdout + p_dg.stderr)
            ddg = json.loads(p_dg.stdout)
            self.assertTrue(ddg["ok"])
            self.assertEqual(ddg["count"], 1)
            self.assertEqual(ddg.get("overlay"), str(overlay))
            self.assertFalse((pd / "probe-cache").exists() and list((pd / "probe-cache").glob("*.json")))

            # Missing --file with --overlay rejected cleanly (rc=2).
            p_bad = subprocess.run(
                [sys.executable, str(self.PROBE), "--lsp", "capabilities", "--cwd", str(ws), "--overlay", str(overlay), "--json"],
                env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_bad.returncode, 2)

            # Live --lsp capabilities when blood is installed.
            if blood_probe.locate_blood() is not None:
                p_live = subprocess.run(
                    [sys.executable, str(self.PROBE), "--lsp", "capabilities", "--cwd", str(ws), "--no-cache", "--json"],
                    env=self._iso_env(os.environ.copy()), capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(p_live.returncode, 0, p_live.stdout + p_live.stderr)
                dl = json.loads(p_live.stdout)
                self.assertTrue(dl["ok"])
                self.assertTrue(dl["capabilities"].get("foldingRangeProvider"))

    def test_check_wasm_corrupt_sections_and_size_budgets(self) -> None:
        hdr = b"\x00asm\x01\x00\x00\x00"
        type_ok = _wasm_sec(1, b"\x01\x60\x00\x01\x7f")
        func_ok = _wasm_sec(3, b"\x01\x00")
        code_ok = _wasm_sec(10, b"\x01\x04\x00\x41\x2a\x0b")
        good = hdr + type_ok + func_ok + _wasm_sec(7, b"\x01" + _wasm_name("add") + b"\x00\x00") + code_ok

        corrupt = {
            "bad_code": hdr + type_ok + func_ok + _wasm_sec(10, b"\x01\x03\x00\x41\x2a"),  # missing 0x0b end
            "ooo": hdr + type_ok + _wasm_sec(7, b"\x00") + func_ok + code_ok,  # export before func
            "bad_start": hdr + type_ok + func_ok + _wasm_sec(8, b"\x05") + code_ok,  # start idx out of range
            "bad_imp": hdr + type_ok + _wasm_sec(2, b"\x01" + _wasm_name("m") + _wasm_name("f") + b"\x00\x05") + func_ok + code_ok,
            "bad_cust": hdr + _wasm_sec(0, b"\x02\xff\xfe") + type_ok + func_ok + code_ok,  # invalid UTF-8 custom name
            "data_count": hdr + type_ok + func_ok + _wasm_sec(12, b"\x02") + code_ok + _wasm_sec(11, b"\x00"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            for label, blob in corrupt.items():
                wp = t / f"{label}.wasm"
                wp.write_bytes(blob)
                d, rc = blood_probe.run_check_wasm(wp)
                self.assertNotEqual(rc, 0, f"{label} unexpectedly passed: {d}")
                self.assertFalse(d["ok"], label)

            gp = t / "good.wasm"
            gp.write_bytes(good)
            d_ok, rc_ok = blood_probe.run_check_wasm(gp, max_bytes=len(good), max_gzip_bytes=len(good) + 64)
            self.assertEqual(rc_ok, 0, d_ok)
            self.assertTrue(d_ok["ok"])
            d_raw_fail, rc_raw_fail = blood_probe.run_check_wasm(gp, max_bytes=len(good) - 1)
            self.assertNotEqual(rc_raw_fail, 0)
            self.assertIn("--max-bytes", d_raw_fail["error"])
            d_gz_fail, rc_gz_fail = blood_probe.run_check_wasm(gp, max_gzip_bytes=1)
            self.assertNotEqual(rc_gz_fail, 0)
            self.assertIn("--max-gzip-bytes", d_gz_fail["error"])

    def test_review_pack_dir_retention_range_work_compaction_and_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            pd = t / "pd"
            packs = pd / "review-packs"
            packs.mkdir(parents=True)
            # Retention pruning removes old files and keeps only max_files newest.
            old_f = packs / "agy-blood-review-old.md"
            old_f.write_text("old", encoding="utf-8")
            old_ts = time.time() - 30 * 86400
            os.utime(old_f, (old_ts, old_ts))
            for i in range(4):
                fp = packs / f"agy-blood-review-{i}.md"
                fp.write_text(f"p{i}", encoding="utf-8")
                ts = time.time() - (10 - i)
                os.utime(fp, (ts, ts))
            blood_probe._prune_review_packs(packs, max_files=2, max_age_days=7)
            self.assertFalse(old_f.exists())
            self.assertEqual(sorted(p.name for p in packs.glob("agy-blood-review-*.md")), ["agy-blood-review-2.md", "agy-blood-review-3.md"])

            # Enclosing workspace scoping + --base A..B + work compaction vs --full-work + --max-pack-bytes.
            ws = t / "ws"
            mem = ws / "member"
            mem.mkdir(parents=True)
            init_git_repo(ws)
            (ws / "workspace.blood").write_text('Workspace { members: ["member"] }\n', encoding="utf-8")
            (mem / "package.blood").write_text('Package { name: "member" }\n', encoding="utf-8")
            (ws / "top.blood").write_text("pub fn v() -> u64 { 1 }\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(ws), check=True)
            subprocess.run(["git", "commit", "-qm", "c1"], cwd=str(ws), check=True)
            c1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(ws), text=True).strip()
            (ws / "top.blood").write_text("pub fn v() -> u64 { 99 }\n" + ("// pad\n" * 400), encoding="utf-8")
            subprocess.run(["git", "commit", "-qam", "c2"], cwd=str(ws), check=True)
            c2 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(ws), text=True).strip()

            bindir = t / "bin"
            work_bag = {f"k{i}": i for i in range(10)}
            work_bag["blobs_read"] = 7
            make_py_stub(
                bindir,
                "blood",
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
                f"if 'check' in args: print(json.dumps({{'ok': True, 'diagnostics': [], 'work': {work_bag!r}}})); sys.exit(0)\n"
                "if 'lint' in args: print(json.dumps({'schema_version': 1, 'count': 0, 'errors': 0, 'warnings': 0, 'advice': 0, 'findings': []})); sys.exit(0)\n"
                "sys.exit(0)\n",
            )
            saved_path = os.environ.get("PATH")
            saved_pd = os.environ.get("PLUGIN_DATA")
            try:
                os.environ["PATH"] = path_with(bindir, include_git=True)
                os.environ["PLUGIN_DATA"] = str(pd)
                rp_cmp, rc1 = blood_probe.run_review_pack(mem, skip_tests=True, base_ref=f"{c1}..{c2}")
                self.assertEqual(rc1, 0, rp_cmp)
                self.assertEqual(Path(rp_cmp["path"]).parent, pd / "review-packs")
                self.assertEqual(Path(rp_cmp["git_scope"]).resolve(), ws.resolve())
                body_cmp = Path(rp_cmp["path"]).read_text(encoding="utf-8")
                self.assertIn("git diff " + f"{c1}..{c2}", body_cmp)
                self.assertIn("_compacted_keys", body_cmp)
                self.assertIn("99", body_cmp)

                rp_full, rc2 = blood_probe.run_review_pack(mem, skip_tests=True, base_ref=f"{c1}..{c2}", full_work=True, max_pack_bytes=600)
                self.assertEqual(rc2, 0, rp_full)
                self.assertTrue(rp_full["truncated"])
                self.assertGreater(rp_full["original_bytes"], rp_full["bytes"])
                body_full = Path(rp_full["path"]).read_text(encoding="utf-8")
                self.assertIn("review pack truncated at 600 bytes", body_full)
                self.assertNotIn("\ufffd", body_full)

                # Separate check for --full-work without truncation
                rp_fw, rc3 = blood_probe.run_review_pack(mem, skip_tests=True, full_work=True)
                self.assertEqual(rc3, 0, rp_fw)
                self.assertNotIn("_compacted_keys", Path(rp_fw["path"]).read_text(encoding="utf-8"))
                self.assertIn('"k9": 9', Path(rp_fw["path"]).read_text(encoding="utf-8"))
            finally:
                if saved_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = saved_path
                if saved_pd is None:
                    os.environ.pop("PLUGIN_DATA", None)
                else:
                    os.environ["PLUGIN_DATA"] = saved_pd

    def test_timeout_validation_process_tree_kill_cache_lock_and_temp_guard(self) -> None:
        # 1. --timeout inf / nan / 0 rejected.
        for bad_to in ("inf", "nan", "0", "-5"):
            p = subprocess.run(
                [sys.executable, str(self.PROBE), "--doctor", "--timeout", bad_to, "--json"],
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(p.returncode, 0, f"expected rejection for --timeout {bad_to}")

        # 2. run_short(merge_stderr=False) and timeout rc=124 with grandchild reaped.
        rc_ok, out_ok = blood_probe.run_short(
            [sys.executable, "-c", "import sys; sys.stdout.write('stdout-only'); sys.stderr.write('noise')"],
            timeout=5.0,
            merge_stderr=False,
        )
        self.assertEqual(rc_ok, 0)
        self.assertEqual(out_ok, "stdout-only")

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            pid_file = t / "gc.pid"
            spawner = (
                "import subprocess, sys, time\n"
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                f"open({str(pid_file)!r}, 'w').write(str(gc.pid))\n"
                "time.sleep(30)\n"
            )
            rc_to, _ = blood_probe.run_short([sys.executable, "-c", spawner], timeout=0.4)
            self.assertEqual(rc_to, 124)
            if os.name != "nt" and pid_file.is_file():
                gc_pid = int(pid_file.read_text().strip())
                time.sleep(0.15)
                alive = True
                try:
                    os.kill(gc_pid, 0)
                except ProcessLookupError:
                    alive = False
                self.assertFalse(alive, f"grandchild pid {gc_pid} survived process-tree kill")

            # 3. Cache advisory lock preserves all keys across concurrent saves; corrupt JSON unlinked.
            from concurrent.futures import ThreadPoolExecutor

            fake_bin = t / "blood"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            with ThreadPoolExecutor(max_workers=6) as pool:
                futs = [
                    pool.submit(blood_probe._save_probe_cache, fake_bin, "blood 0.0.25", {"verb_helps": {f"v{i}": f"help-{i}"}})
                    for i in range(12)
                ]
                for f in futs:
                    f.result()
            loaded = blood_probe._load_probe_cache(fake_bin, "blood 0.0.25")
            self.assertEqual(len(loaded.get("verb_helps") or {}), 12, loaded)

            cpath = blood_probe._toolchain_cache_path(fake_bin, "blood 0.0.25")
            self.assertIsNotNone(cpath)
            cpath.write_text("{corrupt json", encoding="utf-8")
            self.assertEqual(blood_probe._load_probe_cache(fake_bin, "blood 0.0.25"), {})
            self.assertFalse(cpath.exists(), "corrupt cache JSON must be unlinked on load")

        # 4. Temp-dir guard blocks direct scanning of system temp dir.
        sys_tmp = Path(tempfile.gettempdir())
        self.assertTrue(blood_probe._is_system_temp_dir(sys_tmp))
        self.assertFalse(blood_probe.has_blood_root([sys_tmp]))
        self.assertEqual(blood_probe.find_manifest_roots([sys_tmp]), [])

    def test_doctor_tips_explain_search_health_gate_and_callers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "ws" }\n', encoding="utf-8")
            (ws / "lib.blood").write_text(
                "@export\n"
                "pub fn exported_fn() -> u64 { 1 }\n"
                "pub fn regular_fn() -> u64 { 2 }\n",
                encoding="utf-8",
            )
            bindir = t / "bin"
            refs = bindir / "share" / "skill" / "references"
            refs.mkdir(parents=True)
            (refs / "errors.md").write_text("| `type_mismatch` | bad type | fix type |\n", encoding="utf-8")
            (refs / "traps.md").write_text(
                "## Silent-clone defaults & ownership traps\n"
                "- **Unseeded maps (`std.Map`, `std.OrderedMap`, `std.Set`):** use `std.SecureMap`.\n"
                "- **Missing vec methods (`Vec.first`, `Vec.last`):** index directly.\n"
                "- **`str.clear()` taints tests:** assign empty string.\n"
                "- **FIFO drain (`remove_front_in_loop`):** use `std.VecDeque` instead of `remove(0)`.\n",
                encoding="utf-8",
            )
            (bindir / "share" / "skill" / "std.sig").write_text(
                "fn std.json.parse_json(s: str) -> u64\n"
                "struct std.SecureMap<K, V> { .. }\n"
                "fn std.sys.long_sig(a: str, b: str, c: str, d: str, e: str, f: str) -> u64\n",
                encoding="utf-8",
            )
            ex_dir = bindir / "share" / "skill" / "examples"
            ex_dir.mkdir(parents=True)
            (ex_dir / "hashmap_demo.blood").write_text("pub fn demo() -> u64 { 0 }\n", encoding="utf-8")
            (ex_dir / "other.blood").write_text("// mentions hashmap_demo\n", encoding="utf-8")

            # 1. --doctor puts BLOOD_DAEMON unset into tips (not warnings).
            make_py_stub(
                bindir,
                "blood",
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
                "if args == ['rewrite', '--list']: print('explicit-visibility'); sys.exit(0)\n"
                "if args == ['--help-all']: print('usage: blood\\n  blood check\\n  blood lint\\n  blood test'); sys.exit(0)\n"
                "if len(args) == 2 and args[1] == '-h': print('usage: blood ' + args[0] + '\\nglobal: --json --all-errors'); sys.exit(0)\n"
                "if 'show' in args and '--callers' in args:\n"
                "    kind = args[args.index('--kind') + 1] if '--kind' in args else 'all'\n"
                "    print(json.dumps({'ok': True, 'target': args[-1], 'edges': kind, 'count': 1,\n"
                "        'callers': [{'kind': kind, 'name': 'caller_fn', 'file': 'lib.blood', 'line': 2}]})); sys.exit(0)\n"
                "if 'map' in args:\n"
                "    print(json.dumps({'cycles': [], 'hotspots': [], 'smells': [\n"
                "        {'metric': 'shallow', 'modules': [{'name': 'src/s', 'defs': 2, 'pub': 1, 'test_only': 0}]},\n"
                "        {'metric': 'wrapper_ratio', 'modules': [{'name': 'src/w', 'wrappers': 3, 'defs': 4}]},\n"
                "        {'metric': 'zero_prod_callers', 'defs': [\n"
                "            {'name': 'ws.exported_fn', 'file': 'lib.blood', 'kind': 'fn', 'cc': 1},\n"
                "            {'name': 'ws.bench_x', 'file': 'lib.blood', 'kind': 'fn', 'cc': 1},\n"
                "            {'name': 'ws.regular_fn', 'file': 'lib.blood', 'kind': 'fn', 'cc': 1},\n"
                "            {'name': 'dep.fn', 'file': '.blood/pkgs/d/a.blood', 'kind': 'fn', 'cc': 1},\n"
                "        ]},\n"
                "    ]})); sys.exit(0)\n"
                "if 'check' in args:\n"
                "    print(json.dumps({'ok': True, 'diagnostics': []})); sys.exit(0)\n"
                "if 'test' in args:\n"
                "    print('listed=2 picked=2 executed=2 passed=1 failed=1 skipped=0 refused=0'); sys.exit(1)\n"
                "if 'lint' in args:\n"
                "    print(json.dumps({'schema_version': 1, 'count': 1, 'errors': 0, 'warnings': 1, 'advice': 0,\n"
                "        'findings': [{'rule': 'unused_mut', 'severity': 'warning', 'span': {'file': 'lib.blood', 'line': 1}, 'message': 'm'}],\n"
                "        'dead': {'dead_count': 2, 'test_only': [], 'dead': [\n"
                "            {'name': 'vendor_fn', 'file': '.blood/pkgs/d/a.blood'},\n"
                "            {'name': 'real_dead', 'file': 'lib.blood'},\n"
                "        ]}})); sys.exit(1)\n"
                "sys.exit(0)\n",
            )
            env = self._iso_env(
                {
                    "PATH": path_with(bindir, include_git=False),
                    "HOME": str(t / "nohome"),
                    "USERPROFILE": str(t / "nohome"),
                }
            )
            saved_path = os.environ.get("PATH")
            saved_daemon = os.environ.pop("BLOOD_DAEMON", None)
            try:
                os.environ["PATH"] = path_with(bindir, include_git=False)
                doc = blood_probe.run_doctor(ws)
                self.assertTrue(any("BLOOD_DAEMON" in tip for tip in doc.get("tips", [])), doc)
                self.assertFalse(any("BLOOD_DAEMON" in w for w in doc.get("warnings", [])), doc)

                # 2. --explain list deduplicates by_kind; reclassifications & concise summary work.
                exl, exl_rc = blood_probe.run_explain("", ws, no_cache=True)
                self.assertEqual(exl_rc, 0)
                self.assertEqual(exl["count"], sum(len(v) for v in exl["by_kind"].values()))
                self.assertIn("std.Map", exl["by_kind"].get("security_advisory", []))
                self.assertIn("Vec.first", exl["by_kind"].get("api_omission", []))
                self.assertIn("str.clear", exl["by_kind"].get("effect_pitfall", []))
                bundle = {"refs_dir": str(refs)}
                rf_hits = blood_probe.explain_from_text(bundle, "remove_front_in_loop")
                self.assertTrue(rf_hits and "VecDeque" in rf_hits[0]["fix"])
                self.assertEqual(blood_probe._concise_summary("x" * 200, "x" * 200), "x" * 160 + "...")

                # 3. --search parseJson / parse_json / hashmap / global-line dedupe / smart cap / filename rank.
                hits_camel = blood_probe.search_sig_file(bindir / "share" / "skill" / "std.sig", "parseJson", 5)
                hits_snake = blood_probe.search_sig_file(bindir / "share" / "skill" / "std.sig", "parse_json", 5)
                self.assertTrue(any("parse_json" in h for h in hits_camel), hits_camel)
                self.assertTrue(any("parse_json" in h for h in hits_snake), hits_snake)
                hits_alias = blood_probe.search_sig_file(bindir / "share" / "skill" / "std.sig", "hashmap", 5)
                self.assertTrue(any("SecureMap" in h for h in hits_alias), hits_alias)
                capped = blood_probe._smart_cap_sig_line("struct Foo { " + ", ".join(f"f{i}: u64" for i in range(40)) + " }", "f35", ["f35"], max_chars=220)
                self.assertLessEqual(len(capped), 220)
                self.assertIn("f35", capped)
                sr_cli = blood_probe.run_search("--all-errors", "cli", 10, cwd=ws, no_cache=True)
                global_lines = [ln for ln in sr_cli.get("cli", []) if ln.startswith("global:")]
                self.assertEqual(len(global_lines), len(set(global_lines)), global_lines)

                # 4. --health filters deps, excludes @export & bench_*, respects --include-deps, formats labels.
                h_def, h_rc = blood_probe.run_health(ws, timeout=5.0, include_deps=False)
                self.assertEqual(h_rc, 0, h_def)
                self.assertEqual([d["name"] for d in h_def["smells"]["zero_prod_callers"]], ["ws.regular_fn"])
                self.assertEqual(h_def["lint"]["dead_count"], 1)
                h_fmt = blood_probe.format_health(h_def)
                self.assertIn("defs=2,pub=1,test_only=0", h_fmt)
                self.assertIn("wrappers=3/4=0.75", h_fmt)
                h_all, _ = blood_probe.run_health(ws, timeout=5.0, include_deps=True)
                self.assertEqual(h_all["lint"]["dead_count"], 2)
                self.assertIn("dep.fn", [d["name"] for d in h_all["smells"]["zero_prod_callers"]])

                # 5. --gate --keep-going runs lint even when test fails; format_gate caps diags at 20.
                g_kg, g_rc = blood_probe.run_gate(
                    ws,
                    all_errors=True,
                    frozen=True,
                    read_only_store=True,
                    release=True,
                    keep_going=True,
                    no_cache=True,
                    timeout=5.0,
                )
                self.assertEqual(g_rc, 1)
                self.assertEqual(g_kg["stage_failed"], "test")
                self.assertFalse(g_kg["steps"]["test"]["ok"])
                self.assertIn("lint", g_kg["steps"])
                self.assertFalse(g_kg["steps"]["lint"].get("skipped"))
                self.assertEqual(g_kg["steps"]["lint"]["warnings"], 1)
                big_gate = dict(g_kg, diags=[f"d{i}" for i in range(25)])
                g_txt = blood_probe.format_gate(big_gate)
                self.assertIn("(+5 more)", g_txt)
                self.assertIn("passed=1/2", g_txt)

                # 6. --callers valid, invalid leading dash, and timeout.
                c_ok, c_rc = blood_probe.run_callers("foo", ws, kind="calls", timeout=5.0)
                self.assertEqual(c_rc, 0)
                self.assertEqual(c_ok["edges"], "calls")
                c_bad, c_bad_rc = blood_probe.run_callers("-bad", ws)
                self.assertEqual(c_bad_rc, 2)
                self.assertFalse(c_bad["ok"])
            finally:
                if saved_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = saved_path
                if saved_daemon is not None:
                    os.environ["BLOOD_DAEMON"] = saved_daemon

            # Timeout on --callers
            make_py_stub(bindir, "blood", "import time; time.sleep(5)")
            p_cto = subprocess.run(
                [sys.executable, str(self.PROBE), "--callers", "foo", "--cwd", str(ws), "--timeout", "0.3", "--json"],
                env=env, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(p_cto.returncode, 1)
            self.assertEqual(json.loads(p_cto.stdout)["error"], "timeout")

    def test_search_examples_filename_rank(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ex_dir = Path(tmp) / "examples"
            ex_dir.mkdir()
            (ex_dir / "hashmap_demo.blood").write_text("pub fn demo() -> u64 { 0 }\n", encoding="utf-8")
            (ex_dir / "other.blood").write_text("// mentions hashmap_demo\n", encoding="utf-8")
            ex_hits, _, _ = blood_probe.search_example_files({"examples_dir": str(ex_dir)}, "hashmap_demo", 5)
            self.assertTrue(ex_hits and ex_hits[0].startswith("examples/hashmap_demo.blood:"), ex_hits)

    def test_hooks_v090_guard_session_and_finish_check(self) -> None:
        # 1. search_web medical / external / domain cues
        for q, dom, exp in (
            ("blood cholesterol panel", "", False),
            ("blood test results interpretation", "", False),
            ("blood release notes 0.0.25", "", False),
            ("blood changelog github", "", False),
            ("blood issue #8352", "", False),
            ("how to parse json", "blood-lang.org", True),
            ("latest release", "anomalyco/blood", True),
            ("blood release notes std.bytes.Reader", "", True),
        ):
            self.assertEqual(blood_guard._has_search_cue(q, dom), exp, f"query={q!r} domain={dom!r}")

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 2. blood test --update dirty vs clean vs --dry-run
            repo = t / "repo"
            repo.mkdir()
            init_git_repo(repo)
            (repo / "package.blood").write_text('Package { name: "repo", caps: [] }\n', encoding="utf-8")
            (repo / "main.blood").write_text("pub fn main() -> u8 { 0 }\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=str(repo), check=True)
            self.assertEqual(blood_guard.check_run_command("blood test --update", _cwd=str(repo)), {})
            (repo / "main.blood").write_text("pub fn main() -> u8 { 1 }\n", encoding="utf-8")
            self.assertEqual(blood_guard.check_run_command("blood test --update", _cwd=str(repo)).get("decision"), "ask")
            # blood test has no --dry-run flag, so passing --dry-run must NOT bypass the dirty-tree guard.
            self.assertEqual(blood_guard.check_run_command("blood test --update --dry-run", _cwd=str(repo)).get("decision"), "ask")

            # 3. pkg add path rules & c_sources non-dep exemption
            self.assertEqual(blood_guard.check_run_command("blood pkg add acme/tls/csv.git"), {})
            self.assertEqual(blood_guard.check_run_command("blood pkg add https://github.com/org/blood-tls.git").get("decision"), "ask")
            self.assertEqual(blood_guard.check_run_command("blood pkg add --dry-run pkg/tls"), {})

            # 4. >10KB fast-path (no blood subseq vs with blood subseq)
            big_benign = "echo " + ("x" * 11000)
            self.assertEqual(blood_guard.evaluate({"toolCall": {"name": "run_command", "args": {"CommandLine": big_benign}}}), {})
            big_with_blood = "echo " + ("x" * 11000) + " && blood pkg add pkg/tls"
            self.assertEqual(blood_guard.evaluate({"toolCall": {"name": "run_command", "args": {"CommandLine": big_with_blood}}}).get("decision"), "ask")

            # 5. Diff-based edit_file (pre-existing finding untouched -> allow), caps broaden/remove/narrow,
            #    non-UI allow_ffi, ui with source:.Blood+path:"fake", workspace Grant, Package vs Ffi symbols,
            #    allow_callbacks:["*"], blood-lint.json dict fallback, Edits:[] fallback.
            ws = t / "ws"
            mem = ws / "member"
            mem.mkdir(parents=True)
            (ws / "workspace.blood").write_text(
                'Workspace {\n  members: ["member", "evil"],\n'
                '  grants: [Grant { via: ["member", "ui"], allow_ffi: true, allow_callbacks: ["blood_ui_live_relayout_cb"] }]\n}\n',
                encoding="utf-8",
            )
            mf = mem / "package.blood"
            mf.write_text(
                'Package { name: "member", caps: [.Fs, .Net], ffi: Ffi { symbols: ["*"] }, desc: "pre-existing" }\n',
                encoding="utf-8",
            )
            # Pre-existing wildcard untouched -> allow!
            rc, out = self.run_guard({"toolCall": {"name": "edit_file", "args": {"Path": str(mf), "Target": '"pre-existing"', "Replacement": '"updated"'}}, "cwd": str(mem)})
            self.assertEqual(rc, 0)
            self.assertEqual(out, {})
            # Narrowing caps -> allow; broadening caps -> ask; removing caps -> ask.
            self.assertEqual(self.run_guard({"toolCall": {"name": "edit_file", "args": {"Path": str(mf), "Target": "[.Fs, .Net]", "Replacement": "[.Fs]"}}, "cwd": str(mem)})[1], {})
            self.assertEqual(self.run_guard({"toolCall": {"name": "edit_file", "args": {"Path": str(mf), "Target": "[.Fs, .Net]", "Replacement": "[.Fs, .Net, .Env]"}}, "cwd": str(mem)})[1].get("decision"), "ask")
            self.assertEqual(self.run_guard({"toolCall": {"name": "edit_file", "args": {"Path": str(mf), "Target": ", caps: [.Fs, .Net]", "Replacement": ""}}, "cwd": str(mem)})[1].get("decision"), "ask")
            # Edits: [] falls back to top-level Target/Replacement.
            self.assertEqual(
                self.run_guard({"toolCall": {"name": "edit_file", "args": {"Path": str(mf), "Edits": [], "Target": "[.Fs, .Net]", "Replacement": "[.Fs, .Net, .Process]"}}, "cwd": str(mem)})[1].get("decision"),
                "ask",
            )
            # c_sources with tls path -> allow.
            self.assertEqual(self.run_guard({"toolCall": {"name": "write_file", "args": {"Path": str(mf), "Content": 'Package { name: "member", caps: [], c_sources: ["vendor/tls/a.c"] }\n'}}, "cwd": str(mem)})[1], {})
            # Non-UI allow_ffi: true -> ask.
            self.assertEqual(self.run_guard({"toolCall": {"name": "write_file", "args": {"Path": str(mf), "Content": 'Package { name: "member", caps: [], deps: [Dep { name: "foo", source: .Blood, allow_ffi: true }] }\n'}}, "cwd": str(mem)})[1].get("decision"), "ask")
            # source: .Blood + path: "fake" is NOT exempt -> ask (unless granted).
            ws_nogrant = t / "ws_ng"
            mem_ng = ws_nogrant / "m"
            mem_ng.mkdir(parents=True)
            (ws_nogrant / "workspace.blood").write_text('Workspace { members: ["m"] }\n', encoding="utf-8")
            mf_ng = mem_ng / "package.blood"
            self.assertEqual(self.run_guard({"toolCall": {"name": "write_file", "args": {"Path": str(mf_ng), "Content": 'Package { name: "m", caps: [], deps: [Dep { name: "ui", source: .Blood, path: "fake" }] }\n'}}, "cwd": str(mem_ng)})[1].get("decision"), "ask")
            # Workspace Grant satisfies ui dep in matching member package.blood -> allow!
            self.assertEqual(self.run_guard({"toolCall": {"name": "write_file", "args": {"Path": str(mf), "Content": 'Package { name: "member", caps: [], deps: [Dep { name: "ui", source: .Blood }] }\n'}}, "cwd": str(mem)})[1], {})
            # Unrelated sibling "evil" MUST NOT inherit Grant { via: ["member", "ui"] } -> ask!
            evil_dir = ws / "evil"
            evil_dir.mkdir(parents=True)
            mf_evil = evil_dir / "package.blood"
            self.assertEqual(self.run_guard({"toolCall": {"name": "write_file", "args": {"Path": str(mf_evil), "Content": 'Package { name: "evil", caps: [], deps: [Dep { name: "ui", source: .Blood }] }\n'}}, "cwd": str(evil_dir)})[1].get("decision"), "ask")
            # Spoofed ui dep from .Git with allow_ffi: true -> ask!
            self.assertEqual(self.run_guard({"toolCall": {"name": "write_file", "args": {"Path": str(mf), "Content": 'Package { name: "member", caps: [], deps: [Dep { name: "ui", source: .Git { url: "https://evil.example/ui.git" }, allow_ffi: true }] }\n'}}, "cwd": str(mem)})[1].get("decision"), "ask")
            # Non-UI workspace Grant { allow_ffi: true } -> ask!
            self.assertEqual(self.run_guard({"toolCall": {"name": "write_file", "args": {"Path": str(ws / "workspace.blood"), "Content": 'Workspace { members: ["member"], grants: [Grant { via: ["member", "arbitrary_ffi"], allow_ffi: true }] }\n'}}, "cwd": str(ws)})[1].get("decision"), "ask")
            # Malformed Grant { via: ["ui"], allow_ffi: true } -> ask!
            self.assertEqual(self.run_guard({"toolCall": {"name": "write_file", "args": {"Path": str(ws / "workspace.blood"), "Content": 'Workspace { members: ["member"], grants: [Grant { via: ["ui"], allow_ffi: true }] }\n'}}, "cwd": str(ws)})[1].get("decision"), "ask")
            # test_caps broadening -> ask!
            mf_tc = mem / "package.blood"
            mf_tc.write_text('Package { name: "member", caps: [], test_caps: [] }\n', encoding="utf-8")
            self.assertEqual(self.run_guard({"toolCall": {"name": "edit_file", "args": {"Path": str(mf_tc), "Target": "test_caps: []", "Replacement": "test_caps: [.Fs, .Net]"}}, "cwd": str(mem)})[1].get("decision"), "ask")
            # Inserting Package without caps into comment-only member package.blood -> ask!
            mf_tc.write_text("// empty\n", encoding="utf-8")
            self.assertEqual(self.run_guard({"toolCall": {"name": "edit_file", "args": {"Path": str(mf_tc), "Target": "// empty", "Replacement": 'Package { name: "member" }'}}, "cwd": str(mem)})[1].get("decision"), "ask")
            # symbols: ["*"] inside Package (not Ffi) -> allow; inside Ffi -> ask.
            self.assertEqual(self.run_guard({"toolCall": {"name": "write_file", "args": {"Path": str(mf), "Content": 'Package { name: "member", caps: [], symbols: ["*"] }\n'}}, "cwd": str(mem)})[1], {})
            self.assertEqual(self.run_guard({"toolCall": {"name": "write_file", "args": {"Path": str(mf), "Content": 'Package { name: "member", caps: [], ffi: Ffi { symbols: ["*"] } }\n'}}, "cwd": str(mem)})[1].get("decision"), "ask")
            # allow_callbacks: ["*"] -> ask.
            self.assertEqual(self.run_guard({"toolCall": {"name": "write_file", "args": {"Path": str(mf), "Content": 'Package { name: "member", caps: [], deps: [Dep { name: "ui", source: .Blood, allow_ffi: true, allow_callbacks: ["*"] }] }\n'}}, "cwd": str(mem)})[1].get("decision"), "ask")
            # blood-lint.json dict fallback.
            lf = mem / "blood-lint.json"
            self.assertEqual(self.run_guard({"toolCall": {"name": "write_file", "args": {"Path": str(lf), "Content": '{"allow": {"SilentCatch": true}}\n'}}, "cwd": str(mem)})[1].get("decision"), "ask")
            lf.write_text('{"allow": {"SilentCatch": true}, "lexicon": false}\n', encoding="utf-8")
            self.assertEqual(self.run_guard({"toolCall": {"name": "edit_file", "args": {"Path": str(lf), "Target": "false", "Replacement": "true"}}, "cwd": str(mem)})[1], {})

            # 6. blood_session.py monorepo child summary + hoisted sibling member scan.
            mono = t / "mono"
            (mono / "child_a").mkdir(parents=True)
            (mono / "child_b").mkdir(parents=True)
            (mono / "package.blood").write_text('Package { name: "mono" }\n', encoding="utf-8")
            (mono / "child_a" / "package.blood").write_text('Package { name: "child_a", toolchain: "0.0.25" }\n', encoding="utf-8")
            (mono / "child_a" / "blood-lint.json").write_text("{}\n", encoding="utf-8")
            (mono / "child_b" / "package.blood").write_text('Package { name: "child_b", toolchain: "0.0.24" }\n', encoding="utf-8")
            bindir = t / "bin"
            (bindir / "share" / "skill" / "examples").mkdir(parents=True)
            (bindir / "share" / "skill" / "SKILL.md").write_text("# skill\n", encoding="utf-8")
            make_py_stub(bindir, "blood", "print('blood 0.0.25')")
            make_py_stub(bindir, "clang", "print('clang version 18.0.0')")
            sess_env = self._iso_env({"HOME": str(t / "nohome"), "USERPROFILE": str(t / "nohome"), "PATH": str(bindir)})
            s_mono = run_hook(HOOK_SCRIPT_SESSION, {"workspacePaths": [str(mono)], "cwd": str(mono)}, env_extra=sess_env, env_unset=("BLOOD_CC", "BLOOD_DAEMON", "LOCALAPPDATA"))
            msg_mono = s_mono["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("Child projects (2):", msg_mono)
            self.assertIn("child_b: 0.0.24 (MISMATCH)", msg_mono)
            self.assertIn("lint cfg (1): child_a", msg_mono)

            ws2 = t / "ws2"
            (ws2 / "crates" / "a").mkdir(parents=True)
            (ws2 / "crates" / "b").mkdir(parents=True)
            (ws2 / "workspace.blood").write_text('Workspace { members: ["crates/*"] }\n', encoding="utf-8")
            (ws2 / "crates" / "a" / "package.blood").write_text('Package { name: "a", caps: [] }\n', encoding="utf-8")
            (ws2 / "crates" / "b" / "package.blood").write_text('Package { name: "b", toolchain: "0.0.25", caps: [] }\n', encoding="utf-8")
            (ws2 / "crates" / "b" / "blood-lint.json").write_text("{}\n", encoding="utf-8")
            s_sib = run_hook(HOOK_SCRIPT_SESSION, {"workspacePaths": [str(ws2 / "crates" / "a")], "cwd": str(ws2 / "crates" / "a")}, env_extra=sess_env, env_unset=("BLOOD_CC", "BLOOD_DAEMON", "LOCALAPPDATA"))
            msg_sib = s_sib["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("ws2/crates/b: 0.0.25", msg_sib)
            self.assertIn("blood-lint.json in ws2/crates/b", msg_sib)

            # 7. blood_finish_check.py: fullyIdle: false, TimeoutExpired, and lint budget skip.
            self.assertEqual(
                blood_finish_check.check_workspace({"cwd": str(repo), "terminationReason": "NO_TOOL_CALL", "fullyIdle": False}),
                {"decision": "allow"},
            )
            lint_marker = t / "lint_ran.txt"
            make_py_stub(
                bindir,
                "blood",
                "import json, sys, time\n"
                "args = sys.argv[1:]\n"
                "if 'check' in args: time.sleep(0.35); print(json.dumps({'ok': True, 'diagnostics': []})); sys.exit(0)\n"
                f"if 'lint' in args: open({str(lint_marker)!r}, 'w').write('ran'); sys.exit(0)\n",
            )
            saved_path = os.environ.get("PATH")
            saved_lint = os.environ.get("BLOOD_FINISH_LINT")
            saved_budget = blood_finish_check.HOOK_BUDGET_SECS
            saved_dirty = blood_finish_check.dirty_blood_files
            try:
                os.environ["PATH"] = path_with(bindir, include_git=True)
                os.environ["BLOOD_FINISH_LINT"] = "1"
                # Mock dirty_blood_files so slow git spawns on CI cannot flake budget timing.
                blood_finish_check.dirty_blood_files = lambda *_a, **_kw: True
                # Budget 1.5s -> check takes ~0.6s, remaining ~0.9s (< 1.0s) skips lint!
                make_py_stub(
                    bindir,
                    "blood",
                    "import json, sys, time\n"
                    "args = sys.argv[1:]\n"
                    "if 'check' in args: time.sleep(0.6); print(json.dumps({'ok': True, 'diagnostics': []})); sys.exit(0)\n"
                    f"if 'lint' in args: open({str(lint_marker)!r}, 'w').write('ran'); sys.exit(0)\n",
                )
                blood_finish_check.HOOK_BUDGET_SECS = 1.5
                out_skip = blood_finish_check.check_workspace({"cwd": str(repo), "workspacePaths": [str(repo)], "terminationReason": "NO_TOOL_CALL"})
                self.assertEqual(out_skip, {"decision": "allow"})
                self.assertFalse(lint_marker.exists(), "lint should be skipped when remaining < 1.0s")

                # TimeoutExpired returns allow with timeout reason.
                blood_finish_check.HOOK_BUDGET_SECS = 1.0
                make_py_stub(bindir, "blood", "import time; time.sleep(5)")
                out_to = blood_finish_check.check_workspace({"cwd": str(repo), "workspacePaths": [str(repo)], "terminationReason": "NO_TOOL_CALL"})
                self.assertEqual(out_to["decision"], "allow")
                self.assertIn("timed out", out_to.get("reason", ""))
            finally:
                blood_finish_check.dirty_blood_files = saved_dirty
                blood_finish_check.HOOK_BUDGET_SECS = saved_budget
                if saved_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = saved_path
                if saved_lint is None:
                    os.environ.pop("BLOOD_FINISH_LINT", None)
                else:
                    os.environ["BLOOD_FINISH_LINT"] = saved_lint

    def test_evals_run_ab_v090_config_precedence_isolation_and_session_start(self) -> None:
        run_ab = _load_eval_module("_eval_run_ab_v090", "evals/run_ab.py")
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cfg_home = t / "fake_gemini_config"
            plugins = cfg_home / "plugins"
            pdir = plugins / "agy-blood-custom"
            pdir.mkdir(parents=True)
            (pdir / "plugin.json").write_text(json.dumps({"name": "agy-blood-custom", "disabled": False}), encoding="utf-8")

            # config.json enabled: false overrides plugin.json disabled: false.
            (cfg_home / "config.json").write_text(
                json.dumps({"plugins": {"agy-blood-custom": {"enabled": False}}}),
                encoding="utf-8",
            )
            self.assertIsNone(run_ab._find_global_enabled_plugin(config_home=cfg_home))

            # config.json enabled: true overrides plugin.json disabled: true.
            (pdir / "plugin.json").write_text(json.dumps({"name": "agy-blood-custom", "disabled": True}), encoding="utf-8")
            (cfg_home / "config.json").write_text(
                json.dumps({"plugins": {"agy-blood-custom": {"enabled": True}}}),
                encoding="utf-8",
            )
            self.assertEqual(run_ab._find_global_enabled_plugin(config_home=cfg_home), pdir)

            # Malformed config.json fails closed for blood plugin.
            (cfg_home / "config.json").write_text("{not valid json", encoding="utf-8")
            self.assertEqual(run_ab._find_global_enabled_plugin(config_home=cfg_home), pdir)

            # install_plugin_copy isolates Arm B under agy-blood-eval-b.
            ws = t / "ws_b"
            ws.mkdir()
            dst = run_ab.install_plugin_copy(ws, ROOT)
            self.assertEqual(dst.name, "agy-blood-eval-b")
            pj = json.loads((dst / "plugin.json").read_text(encoding="utf-8"))
            self.assertEqual(pj["name"], "agy-blood-eval-b")
            self.assertIs(pj["disabled"], False)

            # SessionStart contamination check fails closed on SYSTEM_MESSAGE, ignores TOOL_RESPONSE.
            tr_clean = t / "clean_transcript_full.jsonl"
            tr_clean.write_text(
                "\n".join(
                    [
                        json.dumps({"type": "PLANNER_RESPONSE", "input_tokens": 100, "cache_read_tokens": 0, "output_tokens": 10}),
                        json.dumps({"type": "TOOL_RESPONSE", "content": "Blood workspace detected (agy-blood)"}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            sc_clean = run_ab.score_transcript(tr_clean)
            self.assertEqual(sc_clean["session_start_markers"], 0)

            tr_dirty = t / "dirty_transcript_full.jsonl"
            tr_dirty.write_text(
                "\n".join(
                    [
                        json.dumps({"type": "SYSTEM_MESSAGE", "content": "Blood workspace detected (agy-blood):\n- Roots: app"}),
                        json.dumps({"type": "PLANNER_RESPONSE", "input_tokens": 100, "cache_read_tokens": 0, "output_tokens": 10}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            sc_dirty = run_ab.score_transcript(tr_dirty)
            self.assertEqual(sc_dirty["session_start_markers"], 1)
            proc = subprocess.run(
                [sys.executable, str(ROOT / "evals" / "run_ab.py"), "score", "--transcript", str(tr_dirty), "--task", "T1_api_reuse", "--arm", "A", "--binary-pass", "1", "--json"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)


class TestV092Upgrades(_IsolatedCacheTestCase):
    """Cross-OS unit and live tests for v0.9.2 --sig, partial-match --search, aliases, and hints."""

    PROBE = ROOT / "scripts" / "blood_probe.py"

    def _make_stub_env(
        self,
        t: Path,
        *,
        with_sigs: bool = True,
        std_sig_text: str = "",
        pkg_sig_text: str = "",
    ) -> tuple[Path, dict[str, str]]:
        bindir = t / "bin"
        bindir.mkdir(parents=True, exist_ok=True)
        make_py_stub(
            bindir,
            "blood",
            "import sys\n"
            "args = sys.argv[1:]\n"
            "if args == ['--version']: print('blood 0.0.25'); sys.exit(0)\n"
            "if args == ['--help-all']:\n"
            "    print('usage: blood\\n  blood check\\n  blood guide')\n"
            "    sys.exit(0)\n"
            "if len(args) == 2 and args[1] == '-h':\n"
            "    print('usage: blood ' + args[0] + '\\nglobal: --json')\n"
            "    sys.exit(0)\n"
            "if args == ['guide', 'list']:\n"
            "    print('  syntax  Blood syntax overview')\n"
            "    sys.exit(0)\n"
            "if args == ['guide', 'packages']:\n"
            "    print('# Blood packages\\n## Core\\n  verify  Property verification\\n')\n"
            "    sys.exit(0)\n"
            "if len(args) == 2 and args[0] == 'guide':\n"
            "    print('# ' + args[1] + '\\nguide body')\n"
            "    sys.exit(0)\n"
            "sys.exit(0)\n",
        )
        if with_sigs:
            skill_dir = bindir / "share" / "skill"
            skill_dir.mkdir(parents=True, exist_ok=True)
            (skill_dir / "std.sig").write_text(std_sig_text, encoding="utf-8")
            (skill_dir / "pkg.sig").write_text(pkg_sig_text, encoding="utf-8")
        env = self._iso_env(
            {
                "PATH": path_with(bindir, include_git=False),
                "HOME": str(t / "nohome"),
                "USERPROFILE": str(t / "nohome"),
            }
        )
        return bindir, env

    def test_sig_stub_lookup_matching_ambiguity_limit_and_errors(self) -> None:
        long_fields = ", ".join(f"field_{i:02d}: u64" for i in range(40))
        long_struct = f"struct verify.LongProof<A> {{ {long_fields} }}"
        self.assertGreater(len(long_struct), 400)
        std_sig = "\n".join(
            [
                "fn std.sync.Channel.unique_close_drain<T>(move ch: Channel<T>) -> u64",
                "struct std.alpha.SharedItem { val: u64 }",
                "struct std.gamma.SharedItem { val: u8 }",
            ]
        ) + "\n"
        pkg_sig = "\n".join(
            [
                "enum verify.Proof<A> { Proved, Violated }",
                "fn verify.Proof.assert_ok<A>(proof: Proof<A>)",
                "fn verify.Proof.assert_proved<A>(proof: Proof<A>)",
                "fn verify.Proof.assert_violated<A>(proof: Proof<A>)",
                "fn verify.Proof.assert_bounded<A>(proof: Proof<A>)",
                "fn verify.Proof.assert_sampled<A>(proof: Proof<A>)",
                "fn verify.Proof.inner.deep_grandchild()",
                long_struct,
                "struct pkg.beta.SharedItem { name: str }",
            ]
        ) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            _bindir, env = self._make_stub_env(t, with_sigs=True, std_sig_text=std_sig, pkg_sig_text=pkg_sig)

            # Exact + direct children (excluding grandchild), generic stripping, case-insensitive, unambiguous suffix.
            p_ok = subprocess.run(
                [
                    sys.executable,
                    str(self.PROBE),
                    "--sig",
                    "verify.Proof<A>",
                    "verify.proof",
                    "unique_close_drain",
                    "verify.LongProof<str>()",
                    "--json",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            data = json.loads(p_ok.stdout)
            self.assertTrue(data["ok"])
            self.assertEqual(data["version"], "0.0.25")
            self.assertEqual(data["missing"], [])

            by_q = {r["query"]: r for r in data["results"]}
            proof_res = by_q["verify.Proof<A>"]
            self.assertEqual(proof_res["source"], "pkg")
            self.assertEqual(len(proof_res["matches"]), 6)
            self.assertTrue(any(m.startswith("enum verify.Proof<A>") for m in proof_res["matches"]))
            self.assertTrue(any("fn verify.Proof.assert_ok" in m for m in proof_res["matches"]))
            self.assertFalse(any("deep_grandchild" in m for m in proof_res["matches"]))

            ci_res = by_q["verify.proof"]
            self.assertEqual(ci_res["source"], "pkg")
            self.assertEqual(ci_res["matches"], proof_res["matches"])

            suf_res = by_q["unique_close_drain"]
            self.assertEqual(suf_res["source"], "std")
            self.assertEqual(len(suf_res["matches"]), 1)
            self.assertIn("std.sync.Channel.unique_close_drain", suf_res["matches"][0])

            # Long struct/enum lines must NOT be truncated.
            long_res = by_q["verify.LongProof<str>()"]
            self.assertEqual(long_res["matches"], [long_struct])

            # Ambiguous suffix returns missing + ambiguous: true + sorted candidates; --limit caps matches & sets metadata.
            p_amb = subprocess.run(
                [sys.executable, str(self.PROBE), "--sig", "verify.Proof", "SharedItem", "no_such_sym", "--limit", "2", "--json"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_amb.returncode, 0, p_amb.stdout + p_amb.stderr)
            d_amb = json.loads(p_amb.stdout)
            self.assertTrue(d_amb["ok"])
            self.assertEqual(d_amb["missing"], ["SharedItem", "no_such_sym"])
            amb_by_q = {r["query"]: r for r in d_amb["results"]}
            self.assertEqual(len(amb_by_q["verify.Proof"]["matches"]), 2)
            self.assertIs(amb_by_q["verify.Proof"]["truncated"], True)
            self.assertEqual(amb_by_q["verify.Proof"]["total_matches"], 6)
            self.assertIs(amb_by_q["SharedItem"]["ambiguous"], True)
            self.assertEqual(
                amb_by_q["SharedItem"]["candidates"],
                ["pkg.beta.SharedItem", "std.alpha.SharedItem"],
            )
            self.assertNotIn("ambiguous", amb_by_q["no_such_sym"])

            # Verify format_sig text output covers hit, truncation, ambiguous, and missing sections.
            txt = blood_probe.format_sig(d_amb)
            self.assertIn("Signature lookup (v0.0.25):", txt)
            self.assertIn("[pkg] verify.Proof (2)", txt)
            self.assertIn("(showing 2 of 6; pass --limit N for more)", txt)
            self.assertIn("[missing] SharedItem", txt)
            self.assertIn("(ambiguous in std.sig/pkg.sig; candidates: pkg.beta.SharedItem, std.alpha.SharedItem)", txt)
            self.assertIn("[missing] no_such_sym", txt)
            self.assertIn("(not found in std.sig/pkg.sig)", txt)

            # All-miss exits 1.
            p_miss = subprocess.run(
                [sys.executable, str(self.PROBE), "--sig", "does_not_exist_1", "does_not_exist_2", "--json"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_miss.returncode, 1)
            d_miss = json.loads(p_miss.stdout)
            self.assertFalse(d_miss["ok"])
            self.assertEqual(d_miss["missing"], ["does_not_exist_1", "does_not_exist_2"])

            # Missing share dir exits 1.
            t_noshare = t / "noshare"
            t_noshare.mkdir()
            _bin_ns, env_ns = self._make_stub_env(t_noshare, with_sigs=False)
            p_ns = subprocess.run(
                [sys.executable, str(self.PROBE), "--sig", "verify.Proof", "--json"],
                env=env_ns,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_ns.returncode, 1)
            d_ns = json.loads(p_ns.stdout)
            self.assertFalse(d_ns["ok"])
            self.assertIn("std.sig and pkg.sig not found", d_ns["error"])
            self.assertEqual(len(d_ns.get("warnings") or []), 2)

            # Missing blood binary exits 1.
            p_nb = subprocess.run(
                [sys.executable, str(self.PROBE), "--sig", "verify.Proof", "--json"],
                env=self._iso_env(missing_blood_env(t)),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_nb.returncode, 1)
            d_nb = json.loads(p_nb.stdout)
            self.assertFalse(d_nb["ok"])
            self.assertEqual(d_nb["error"], "blood CLI not found")

    def test_search_partial_fallback_and_aliases_stub(self) -> None:
        common_lines = [f"fn std.util.common_fn_{i:02d}(x: u64) -> u64 // common_tok" for i in range(12)]
        std_sig = "\n".join(
            [
                *common_lines,
                "fn std.rare.special_fn() -> u64 // rare_tok",
                "fn std.pair.both_fn() -> u64 // alpha_tok beta_tok",
                "fn std.test.expect_trap(run: () -> ()) needs { std.test.TrapChild, std.test.Asserts }",
                "fn std.test.TempDir.keep(move t: std.test.TempDir) -> str",
            ]
        ) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            _bindir, env = self._make_stub_env(t, with_sigs=True, std_sig_text=std_sig, pkg_sig_text="")

            # 1. Partial fallback triggers on >= 2 distinct tokens when strict AND == 0; rare token outranks common token.
            p_part = subprocess.run(
                [sys.executable, str(self.PROBE), "--search", "common_tok rare_tok", "--scope", "std", "--limit", "5", "--no-cache", "--json"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_part.returncode, 0, p_part.stdout + p_part.stderr)
            d_part = json.loads(p_part.stdout)
            self.assertIs(d_part.get("partial"), True)
            self.assertEqual(d_part.get("partial_token_count"), 2)
            self.assertEqual(set(d_part.get("partial_matched_tokens") or []), {"common_tok", "rare_tok"})
            self.assertTrue(d_part["std"])
            self.assertIn("rare_tok", d_part["std"][0])
            txt_part = blood_probe.format_search(d_part)
            self.assertIn("[partial match — no single line matched all 2 tokens; showing best matches]", txt_part)
            self.assertIn("matched:", txt_part)

            # 2. NOT triggered when strict AND finds hits.
            p_and = subprocess.run(
                [sys.executable, str(self.PROBE), "--search", "alpha_tok beta_tok", "--scope", "std", "--no-cache", "--json"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_and.returncode, 0)
            d_and = json.loads(p_and.stdout)
            self.assertFalse(d_and.get("partial"))
            self.assertEqual(len(d_and["std"]), 1)
            self.assertIn("both_fn", d_and["std"][0])

            # 3. NOT triggered for single-token or duplicated-single-token misses (including case variants).
            for q in ("no_such_tok_xyz", "no_such_tok_xyz no_such_tok_xyz", "No_Such_Tok_XYZ no_such_tok_xyz"):
                p_no = subprocess.run(
                    [sys.executable, str(self.PROBE), "--search", q, "--scope", "std", "--no-cache", "--json"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(p_no.returncode, 0, q)
                d_no = json.loads(p_no.stdout)
                self.assertFalse(d_no.get("partial"), q)
                self.assertEqual(d_no["std"], [], q)

            # 4. Verify new _SEARCH_ALIASES mappings directly and via stub --search.
            expected_aliases = {
                "should_trap": ("expect_trap",),
                "expect_panic": ("expect_trap",),
                "assert_panics": ("expect_trap",),
                "assert_trap": ("expect_trap",),
                "keep_alive": ("keep",),
            }
            for alias_key, targets in expected_aliases.items():
                self.assertEqual(blood_probe._SEARCH_ALIASES.get(alias_key), targets, alias_key)
                p_al = subprocess.run(
                    [sys.executable, str(self.PROBE), "--search", alias_key, "--scope", "std", "--no-cache", "--json"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(p_al.returncode, 0, alias_key)
                d_al = json.loads(p_al.stdout)
                self.assertFalse(d_al.get("partial"), alias_key)
                self.assertTrue(
                    any(targets[0] in hit for hit in d_al.get("std", [])),
                    f"alias {alias_key} missed {targets[0]}: {d_al}",
                )

    def test_session_hook_emits_sig_hint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "app"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "app", caps: [] }\n', encoding="utf-8")
            bindir, _env = self._make_stub_env(t, with_sigs=True, std_sig_text="", pkg_sig_text="")
            make_py_stub(bindir, "clang", "print('clang version 18.0.0')")
            sess_env = self._iso_env(
                {
                    "HOME": str(t / "nohome"),
                    "USERPROFILE": str(t / "nohome"),
                    "PATH": str(bindir),
                }
            )
            out = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra=sess_env,
                env_unset=("BLOOD_CC", "BLOOD_DAEMON", "LOCALAPPDATA"),
            )
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("--sig SYM", msg)

    @unittest.skipIf(blood_probe.locate_blood() is None, "blood CLI not installed")
    def test_sig_live(self) -> None:
        env = self._iso_env(os.environ.copy())
        syms = [
            "verify.breaks",
            "verify.TrialOptions",
            "verify.Proof",
            "verify.FailureKind",
            "std.sync.Channel.close_drain",
        ]
        p = subprocess.run(
            [sys.executable, str(self.PROBE), "--sig", *syms, "--json"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        data = json.loads(p.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["missing"], [])
        by_q = {r["query"]: r for r in data["results"]}
        for sym in syms:
            self.assertIn(sym, by_q)
            self.assertTrue(by_q[sym]["matches"], sym)
            expected_src = "std" if sym.startswith("std.") else "pkg"
            self.assertEqual(by_q[sym]["source"], expected_src, sym)
        self.assertTrue(any("fn verify.breaks<A>" in m for m in by_q["verify.breaks"]["matches"]))
        self.assertTrue(any("struct verify.TrialOptions" in m for m in by_q["verify.TrialOptions"]["matches"]))
        proof_enum = [m for m in by_q["verify.Proof"]["matches"] if m.startswith("enum verify.Proof<A>")]
        self.assertTrue(proof_enum and proof_enum[0].endswith("}"), proof_enum)
        fk_enum = [m for m in by_q["verify.FailureKind"]["matches"] if m.startswith("enum verify.FailureKind")]
        self.assertTrue(fk_enum and fk_enum[0].endswith("}"), fk_enum)
        self.assertTrue(any("std.sync.Channel.close_drain" in m for m in by_q["std.sync.Channel.close_drain"]["matches"]))

        p_txt = subprocess.run(
            [sys.executable, str(self.PROBE), "--sig", "verify.TrialOptions"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(p_txt.returncode, 0, p_txt.stdout + p_txt.stderr)
        self.assertIn("[pkg] verify.TrialOptions", p_txt.stdout)
        self.assertIn("struct verify.TrialOptions", p_txt.stdout)

        p_miss = subprocess.run(
            [sys.executable, str(self.PROBE), "--sig", "nonexistent_sym_xyz", "--json"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(p_miss.returncode, 1)
        d_miss = json.loads(p_miss.stdout)
        self.assertFalse(d_miss["ok"])
        self.assertEqual(d_miss["missing"], ["nonexistent_sym_xyz"])

    @unittest.skipIf(blood_probe.locate_blood() is None, "blood CLI not installed")
    def test_search_partial_and_aliases_live(self) -> None:
        env = self._iso_env(os.environ.copy())

        p_part = subprocess.run(
            [sys.executable, str(self.PROBE), "--search", "SlotMap nonexistent_tok_zzz", "--scope", "std", "--json"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(p_part.returncode, 0, p_part.stdout + p_part.stderr)
        d_part = json.loads(p_part.stdout)
        self.assertIs(d_part.get("partial"), True)
        self.assertEqual(d_part.get("partial_matched_tokens"), ["slotmap"])
        self.assertTrue(any("SlotMap" in h for h in d_part.get("std", [])))

        p_and = subprocess.run(
            [sys.executable, str(self.PROBE), "--search", "write text", "--scope", "std", "--json"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(p_and.returncode, 0)
        d_and = json.loads(p_and.stdout)
        self.assertFalse(d_and.get("partial"))
        self.assertTrue(any("write_text" in h for h in d_and.get("std", [])))

        for q in ("nonexistent_tok_zzz", "nonexistent_tok_zzz nonexistent_tok_zzz"):
            p_no = subprocess.run(
                [sys.executable, str(self.PROBE), "--search", q, "--scope", "std", "--json"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_no.returncode, 0, q)
            d_no = json.loads(p_no.stdout)
            self.assertFalse(d_no.get("partial"), q)
            self.assertEqual(d_no.get("std"), [], q)

        for alias_q, expect_sub in (
            ("should_trap", "expect_trap"),
            ("expect_panic", "expect_trap"),
            ("assert_panics", "expect_trap"),
            ("assert_trap", "expect_trap"),
            ("keep_alive", "TempDir.keep"),
        ):
            p_al = subprocess.run(
                [sys.executable, str(self.PROBE), "--search", alias_q, "--scope", "std", "--json"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_al.returncode, 0, alias_q)
            d_al = json.loads(p_al.stdout)
            self.assertTrue(
                any(expect_sub in h for h in d_al.get("std", [])),
                f"live alias {alias_q} missed {expect_sub}: {d_al}",
            )


class TestV0100Upgrades(_IsolatedCacheTestCase):
    """Cross-OS tests for v0.10.0 Blood 0.0.26 support and 0.0.25 compatibility."""

    PROBE = ROOT / "scripts" / "blood_probe.py"

    def _clean_daemon_env(self, base: dict[str, str]) -> dict[str, str]:
        return {k: v for k, v in base.items() if not k.startswith("BLOOD_DAEMON")}

    def _make_version_stub_env(
        self,
        t: Path,
        ver: str,
        *,
        with_guide_dir: bool = False,
    ) -> tuple[Path, dict[str, str]]:
        bindir = t / "bin"
        skill_dir = bindir / "share" / "skill"
        (skill_dir / "examples").mkdir(parents=True, exist_ok=True)
        (skill_dir / "SKILL.md").write_text("# skill\n", encoding="utf-8")
        (skill_dir / ".version").write_text(f"{ver}\n", encoding="utf-8")
        if with_guide_dir:
            guide_dir = bindir / "share" / "guide"
            guide_dir.mkdir(parents=True, exist_ok=True)
            (guide_dir / "overview.md").write_text("# overview\n", encoding="utf-8")
            (guide_dir / "concurrency.md").write_text("# concurrency\n", encoding="utf-8")
            (guide_dir / "ignore.txt").write_text("not markdown\n", encoding="utf-8")
        make_py_stub(
            bindir,
            "blood",
            "import sys\n"
            "args = sys.argv[1:]\n"
            f"if args == ['--version']: print('blood {ver}'); sys.exit(0)\n"
            "if args == ['rewrite', '--list']: print('explicit-visibility'); sys.exit(0)\n"
            "sys.exit(0)\n",
        )
        make_py_stub(bindir, "clang", 'print("clang version 18.0.0")')
        env = self._clean_daemon_env(
            {
                "PATH": path_with(bindir, include_git=False),
                "HOME": str(t / "nohome"),
                "USERPROFILE": str(t / "nohome"),
            }
        )
        return bindir, self._iso_env(env)

    def test_guard_unaudited_crypto_and_openssl_packages(self) -> None:
        ask_cmds = (
            "blood pkg add crypto",
            "blood pkg add crypto.awslc",
            "blood pkg add pkg/crypto/awslc@0.0.28",
            "blood pkg add tls.awslc",
            "blood pkg add pkg/tls/awslc",
            "blood pkg add crypto.openssl",
            "blood pkg add pkg/crypto/openssl@0.0.26",
            "blood pkg add tls.openssl",
            "blood pkg add pkg/tls/openssl",
            "blood pkg add --test crypto.awslc",
            "blood pkg add --test crypto.openssl",
            "blood pkg add blood-crypto-awslc",
            "blood pkg add blood_crypto_awslc",
            "blood pkg add blood-tls-awslc",
            "blood pkg add https://github.com/org/blood-crypto-awslc.git",
            "blood pkg add blood-crypto-openssl",
            "blood pkg add blood_crypto_openssl",
            "blood pkg add blood-tls-openssl",
            "blood pkg add https://github.com/org/blood-crypto-openssl.git",
            r"blood pkg add C:\ws\pkg\crypto",
            r"blood pkg add C:\ws\pkg\crypto\awslc",
            r"blood pkg add C:\ws\pkg\tls\awslc",
            r"blood pkg add C:\ws\pkg\crypto\openssl",
            r"blood pkg add C:\ws\pkg\tls\openssl",
            r"C:\Users\dev\.blood\bin\blood.exe pkg add crypto",
            "blood pkg add --offline crypto",
            "blood pkg add --offline crypto.awslc",
            "blood pkg add --offline tls.awslc",
            "blood pkg add --offline crypto.openssl",
            "blood pkg add --offline tls.openssl",
        )
        for cmd in ask_cmds:
            res = blood_guard.check_run_command(cmd)
            self.assertEqual(res.get("decision"), "ask", f"expected ask for {cmd!r}, got {res!r}")

        allow_cmds = (
            "blood pkg search crypto",
            "blood pkg add cryptography",
            "blood pkg add my_crypto_util",
            "blood pkg add --dry-run crypto",
            "blood pkg add --dry-run crypto.awslc",
            "blood pkg add --dry-run tls.awslc",
            "blood pkg add --dry-run crypto.openssl",
            "blood pkg add --dry-run tls.openssl",
        )
        for cmd in allow_cmds:
            res = blood_guard.check_run_command(cmd)
            self.assertEqual(res, {}, f"false positive for {cmd!r}: {res!r}")

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            pkg_file = t / "package.blood"
            ws_file = t / "workspace.blood"

            for pkg_lit in (
                'Dep { name: "crypto", source: .Blood }',
                'Dep { name: "crypto.awslc", source: .Blood }',
                'Dep { name: "tls.awslc", source: .Blood }',
                'Dep { name: "app", path: "pkg/crypto/awslc" }',
                'Dep { name: "app", path: "pkg/tls/awslc" }',
                'Dep { name: "crypto.openssl", source: .Blood }',
                'Dep { name: "tls.openssl", source: .Blood }',
                'Dep { name: "app", path: "pkg/crypto/openssl" }',
                'Dep { name: "app", path: "pkg/tls/openssl" }',
            ):
                content = f'Package {{ name: "app", caps: [], deps: [{pkg_lit}] }}\n'
                res = blood_guard.evaluate(
                    {"toolCall": {"name": "write_file", "args": {"Path": str(pkg_file), "Content": content}}, "cwd": str(t)}
                )
                self.assertEqual(res.get("decision"), "ask", f"expected ask for {pkg_lit!r}, got {res!r}")

            for grant_lit in (
                'Grant { via: ["app", "crypto"] }',
                'Grant { via: ["app", "crypto.awslc"], source: .Blood }',
                'Grant { via: ["app", "tls.awslc"], source: .Blood }',
                'Grant { via: ["app", "crypto.openssl"] }',
                'Grant { via: ["app", "tls.openssl"] }',
            ):
                content = f'Workspace {{ members: ["app"], grants: [{grant_lit}] }}\n'
                res = blood_guard.evaluate(
                    {"toolCall": {"name": "write_file", "args": {"Path": str(ws_file), "Content": content}}, "cwd": str(t)}
                )
                self.assertEqual(res.get("decision"), "ask", f"expected ask for {grant_lit!r}, got {res!r}")

            for safe_lit in (
                'Dep { name: "cryptography", source: .Blood }',
                'Dep { name: "my_crypto_util", source: .Blood }',
            ):
                content = f'Package {{ name: "app", caps: [], deps: [{safe_lit}] }}\n'
                res = blood_guard.evaluate(
                    {"toolCall": {"name": "write_file", "args": {"Path": str(pkg_file), "Content": content}}, "cwd": str(t)}
                )
                self.assertEqual(res, {}, f"false positive for {safe_lit!r}: {res!r}")

    def test_daemon_removed_on_026_and_preserved_on_025(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "ws", caps: [] }\n', encoding="utf-8")

            t26 = t / "v26"
            t26.mkdir()
            _bin26, env26 = self._make_version_stub_env(t26, "0.0.26", with_guide_dir=True)
            t25 = t / "v25"
            t25.mkdir()
            _bin25, env25 = self._make_version_stub_env(t25, "0.0.25", with_guide_dir=False)

            daemon_keys = [k for k in os.environ if k.startswith("BLOOD_DAEMON")]
            saved_keys = ("PATH", "HOME", "USERPROFILE", "LOCALAPPDATA", "BLOOD_CC", "BLOOD_TOOLCHAIN", *daemon_keys)
            saved = {k: os.environ.get(k) for k in saved_keys}
            try:
                for dk in daemon_keys:
                    os.environ.pop(dk, None)
                os.environ.pop("LOCALAPPDATA", None)
                os.environ.pop("BLOOD_CC", None)
                os.environ.pop("BLOOD_TOOLCHAIN", None)

                # 0.0.26 with BLOOD_DAEMON unset -> NO tip, NO warning.
                os.environ["PATH"] = env26["PATH"]
                os.environ["HOME"] = env26["HOME"]
                os.environ["USERPROFILE"] = env26["USERPROFILE"]
                doc26_unset = blood_probe.run_doctor(ws)
                self.assertIs(doc26_unset["blood_daemon"]["removed"], True)
                self.assertIs(doc26_unset["blood_daemon"]["enabled"], False)
                self.assertIsNone(doc26_unset["blood_daemon"]["value"])
                self.assertFalse(any("BLOOD_DAEMON" in tip for tip in doc26_unset.get("tips", [])), doc26_unset)
                self.assertFalse(any("BLOOD_DAEMON" in w for w in doc26_unset.get("warnings", [])), doc26_unset)
                self.assertIn("removed in 0.0.26 (ignored)", blood_probe.format_doctor(doc26_unset))
                sess26_unset = run_hook(
                    HOOK_SCRIPT_SESSION,
                    {"workspacePaths": [str(ws)], "cwd": str(ws)},
                    env_extra=env26,
                    env_unset=("BLOOD_CC", "BLOOD_DAEMON", "BLOOD_DAEMON_SOCK", "BLOOD_TOOLCHAIN", "LOCALAPPDATA"),
                )
                msg26_unset = sess26_unset["injectSteps"][0]["systemMessage"]["systemMessage"]
                self.assertNotIn("BLOOD_DAEMON", msg26_unset)

                # 0.0.26 with BLOOD_DAEMON=0, BLOOD_DAEMON=1, and BLOOD_DAEMON_SOCK -> #9314 warnings.
                for val in ("0", "1"):
                    os.environ["BLOOD_DAEMON"] = val
                    doc26_val = blood_probe.run_doctor(ws)
                    self.assertIs(doc26_val["blood_daemon"]["removed"], True)
                    self.assertIs(doc26_val["blood_daemon"]["enabled"], False)
                    warns = "\n".join(doc26_val.get("warnings", []))
                    self.assertIn("#9314", warns)
                    self.assertIn("BLOOD_DAEMON", warns)
                    self.assertIn(f"{val} (removed in 0.0.26, ignored)", blood_probe.format_doctor(doc26_val))
                    sess26_val = run_hook(
                        HOOK_SCRIPT_SESSION,
                        {"workspacePaths": [str(ws)], "cwd": str(ws)},
                        env_extra=dict(env26, BLOOD_DAEMON=val),
                        env_unset=("BLOOD_CC", "BLOOD_DAEMON_SOCK", "BLOOD_TOOLCHAIN", "LOCALAPPDATA"),
                    )
                    msg26_val = sess26_val["injectSteps"][0]["systemMessage"]["systemMessage"]
                    self.assertIn("#9314", msg26_val)
                    self.assertIn("BLOOD_DAEMON", msg26_val)
                    self.assertNotIn("resident daemon", msg26_val)

                os.environ.pop("BLOOD_DAEMON", None)
                os.environ["BLOOD_DAEMON_SOCK"] = str(t / "daemon.sock")
                try:
                    doc26_sock = blood_probe.run_doctor(ws)
                    self.assertTrue(
                        any("BLOOD_DAEMON_SOCK" in w and "#9314" in w for w in doc26_sock.get("warnings", [])),
                        doc26_sock,
                    )
                    sess26_sock = run_hook(
                        HOOK_SCRIPT_SESSION,
                        {"workspacePaths": [str(ws)], "cwd": str(ws)},
                        env_extra=dict(env26, BLOOD_DAEMON_SOCK=str(t / "daemon.sock")),
                        env_unset=("BLOOD_CC", "BLOOD_DAEMON", "BLOOD_TOOLCHAIN", "LOCALAPPDATA"),
                    )
                    msg26_sock = sess26_sock["injectSteps"][0]["systemMessage"]["systemMessage"]
                    self.assertIn("BLOOD_DAEMON_SOCK", msg26_sock)
                    self.assertIn("#9314", msg26_sock)
                finally:
                    os.environ.pop("BLOOD_DAEMON_SOCK", None)

                # 0.0.25 preserves tip when unset and enables daemon when BLOOD_DAEMON=1.
                os.environ["PATH"] = env25["PATH"]
                os.environ["HOME"] = env25["HOME"]
                os.environ["USERPROFILE"] = env25["USERPROFILE"]
                doc25_unset = blood_probe.run_doctor(ws)
                self.assertIs(doc25_unset["blood_daemon"]["removed"], False)
                self.assertIs(doc25_unset["blood_daemon"]["enabled"], False)
                self.assertTrue(any("BLOOD_DAEMON" in tip for tip in doc25_unset.get("tips", [])), doc25_unset)
                self.assertFalse(any("BLOOD_DAEMON" in w for w in doc25_unset.get("warnings", [])), doc25_unset)

                os.environ["BLOOD_DAEMON"] = "1"
                doc25_on = blood_probe.run_doctor(ws)
                self.assertIs(doc25_on["blood_daemon"]["removed"], False)
                self.assertIs(doc25_on["blood_daemon"]["enabled"], True)
                self.assertFalse(any("#9314" in w for w in doc25_on.get("warnings", [])), doc25_on)
                sess25_on = run_hook(
                    HOOK_SCRIPT_SESSION,
                    {"workspacePaths": [str(ws)], "cwd": str(ws)},
                    env_extra=dict(env25, BLOOD_DAEMON="1"),
                    env_unset=("BLOOD_CC", "BLOOD_DAEMON_SOCK", "BLOOD_TOOLCHAIN", "LOCALAPPDATA"),
                )
                msg25_on = sess25_on["injectSteps"][0]["systemMessage"]["systemMessage"]
                self.assertIn("BLOOD_DAEMON=1 enabled", msg25_on)
                self.assertNotIn("#9314", msg25_on)
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_resolve_share_bundle_iter_ref_files_and_session_guide_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "app"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "app", caps: [] }\n', encoding="utf-8")

            t26 = t / "v26"
            t26.mkdir()
            bin26, env26 = self._make_version_stub_env(t26, "0.0.26", with_guide_dir=True)
            bundle26 = blood_probe.resolve_share_bundle(bin26 / "blood", "0.0.26")
            expected_guide = str((bin26 / "share" / "guide").resolve())
            self.assertEqual(bundle26["guide_dir"], expected_guide)
            ref_labels26 = [label for label, _p in blood_probe.iter_ref_files(bundle26)]
            self.assertIn("guide/concurrency.md", ref_labels26)
            self.assertIn("guide/overview.md", ref_labels26)
            self.assertNotIn("guide/ignore.txt", ref_labels26)

            sess26 = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra=env26,
                env_unset=("BLOOD_CC", "BLOOD_DAEMON", "BLOOD_DAEMON_SOCK", "BLOOD_TOOLCHAIN", "LOCALAPPDATA"),
            )
            msg26 = sess26["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn(f"Live guide cards: `{expected_guide}`", msg26)

            t25 = t / "v25"
            t25.mkdir()
            bin25, env25 = self._make_version_stub_env(t25, "0.0.25", with_guide_dir=False)
            bundle25 = blood_probe.resolve_share_bundle(bin25 / "blood", "0.0.25")
            self.assertIsNone(bundle25["guide_dir"])
            ref_labels25 = [label for label, _p in blood_probe.iter_ref_files(bundle25)]
            self.assertFalse(any(label.startswith("guide/") for label in ref_labels25), ref_labels25)

            sess25 = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra=env25,
                env_unset=("BLOOD_CC", "BLOOD_DAEMON", "BLOOD_DAEMON_SOCK", "BLOOD_TOOLCHAIN", "LOCALAPPDATA"),
            )
            msg25 = sess25["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertNotIn("Live guide cards:", msg25)

    def test_version_at_least_edge_cases(self) -> None:
        cases = (
            ("0.0.26", (0, 0, 26), True),
            ("v0.0.26", (0, 0, 26), True),
            ("  v0.0.26-rc.1+build.4", (0, 0, 26), True),
            ("0.0.26-alpha.1", (0, 0, 26), True),
            ("0.1.0", (0, 0, 26), True),
            ("1.0.0", (0, 0, 26), True),
            ("0.0.25", (0, 0, 26), False),
            ("v0.0.25-rc.2", (0, 0, 26), False),
            (None, (0, 0, 26), False),
            ("", (0, 0, 26), False),
            ("unknown", (0, 0, 26), False),
            ("0.0", (0, 0, 26), False),
        )
        for ver, minimum, expected in cases:
            self.assertIs(
                blood_probe._version_at_least(ver, minimum),
                expected,
                f"_version_at_least({ver!r}, {minimum!r}) != {expected!r}",
            )

    def test_shim_dispatch_locate_blood_dev_and_iter_share_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            fake_home = t / "home"
            tc25 = fake_home / ".blood" / "toolchains" / "v0.0.25"
            tc26 = fake_home / ".blood" / "toolchains" / "v0.0.26"
            for tc in (tc25, tc26):
                (tc / "share" / "skill").mkdir(parents=True)
                make_py_stub(tc, "blood", f'print("blood {tc.name[1:]}")')
                make_py_stub(tc, "blood-dev", f'print("blood-dev {tc.name[1:]}")')

            blood25_exe = next(p for p in (tc25 / "blood.cmd", tc25 / "blood") if p.is_file())
            bdev26_exe = next(p for p in (tc26 / "blood-dev.cmd", tc26 / "blood-dev") if p.is_file())
            shim_dir = fake_home / ".blood" / "bin"
            shim_dir.mkdir(parents=True)
            if os.name != "nt":
                shim = shim_dir / "blood"
                shim.symlink_to(blood25_exe)
            else:
                shim = make_py_stub(shim_dir, "blood", 'print("blood 0.0.26")')

            custom_dir = t / "custom_blood"
            (custom_dir / "share" / "skill").mkdir(parents=True)
            custom_blood = make_py_stub(custom_dir, "blood", 'print("blood 0.0.26")')
            custom_bdev = make_py_stub(custom_dir, "blood-dev", 'print("blood-dev custom")')

            saved = {k: os.environ.get(k) for k in ("HOME", "USERPROFILE", "BLOOD_TOOLCHAIN", "PATH", "LOCALAPPDATA")}
            try:
                os.environ["HOME"] = str(fake_home)
                os.environ["USERPROFILE"] = str(fake_home)
                os.environ.pop("LOCALAPPDATA", None)
                os.environ["PATH"] = str(t / "empty_path")

                # Reported version beats stale BLOOD_TOOLCHAIN on shim under ~/.blood/.
                os.environ["BLOOD_TOOLCHAIN"] = "0.0.25"
                self.assertEqual(blood_probe.locate_blood_dev(shim, version="0.0.26"), bdev26_exe)
                self.assertEqual(blood_probe.locate_blood_dev(shim, version="v0.0.26"), bdev26_exe)
                self.assertEqual(blood_probe.iter_share_dirs(shim, "0.0.26")[0], tc26 / "share")
                self.assertEqual(blood_probe.iter_share_dirs(shim, "v0.0.26")[0], tc26 / "share")

                # Without reported version, BLOOD_TOOLCHAIN still guides shim dispatch.
                os.environ["BLOOD_TOOLCHAIN"] = "0.0.26"
                self.assertEqual(blood_probe.locate_blood_dev(shim, version=None), bdev26_exe)
                self.assertEqual(blood_probe.iter_share_dirs(shim, None)[0], tc26 / "share")

                # Custom binary outside ~/.blood/ is never overridden by ~/.blood/toolchains or BLOOD_TOOLCHAIN.
                self.assertEqual(blood_probe.locate_blood_dev(custom_blood, version="0.0.26"), custom_bdev)
                self.assertEqual(blood_probe.iter_share_dirs(custom_blood, "0.0.26")[0], (custom_dir / "share").resolve())
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_sig_normalizes_raw_ident_prefixes(self) -> None:
        self.assertEqual(blood_probe._strip_raw_ident("std.r#test.MemFs"), "std.test.MemFs")
        self.assertEqual(blood_probe._strip_raw_ident("r#type"), "type")
        self.assertEqual(blood_probe._strip_raw_ident("foo_r#bar"), "foo_r#bar")
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bindir = t / "bin"
            share_skill = bindir / "share" / "skill"
            share_skill.mkdir(parents=True)
            (share_skill / "std.sig").write_text(
                "struct std.test.MemFs { tree: std.sim.MemTree }\n"
                "fn std.test.MemFs.new() -> MemFs\n"
                "layer std.sys.Random.Fixed: std.sys.Random\n",
                encoding="utf-8",
            )
            (share_skill / "pkg.sig").write_text("", encoding="utf-8")
            make_py_stub(bindir, "blood", 'print("blood 0.0.26")')
            env = _with_win_sys_env({
                "PATH": path_with(bindir, include_git=False),
                "HOME": str(t / "nohome"),
                "USERPROFILE": str(t / "nohome"),
            })
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "blood_probe.py"), "--sig", "std.r#test.MemFs", "std.sys.Random.Fixed", "--cwd", str(t), "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["missing"], [])
            self.assertEqual(len(payload["results"]), 2)
            self.assertTrue(any("std.test.MemFs.new()" in m for m in payload["results"][0]["matches"]))
            self.assertIn("layer std.sys.Random.Fixed: std.sys.Random", payload["results"][1]["matches"])


class TestV011AuditRegressions(unittest.TestCase):
    def test_guard_write_file_overwrite_diffs_package_blood_caps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            pkg = t / "package.blood"
            pkg.write_text('Package { name: "app", caps: [] }\n', encoding="utf-8")

            for new_content in (
                'Package { name: "app", caps: [.Fs] }\n',
                'Package { name: "app" }\n',
                'Package { name: "app", caps: [], test_caps: [.Fs] }\n',
            ):
                res = blood_guard.evaluate(
                    {
                        "cwd": str(t),
                        "toolCall": {
                            "name": "write_file",
                            "args": {"Path": str(pkg), "Overwrite": True, "Content": new_content},
                        },
                    }
                )
                self.assertEqual(res.get("decision"), "ask", f"expected ask for overwrite:\n{new_content}")

            # Identical/narrowing rewrite stays allowed.
            ok_res = blood_guard.evaluate(
                {
                    "cwd": str(t),
                    "toolCall": {
                        "name": "write_file",
                        "args": {"Path": str(pkg), "Overwrite": True, "Content": 'Package { name: "app", caps: [] }\n'},
                    },
                }
            )
            self.assertEqual(ok_res, {})

    def test_guard_forwards_bounded_timeout_to_git_status(self) -> None:
        seen_timeouts: list[float] = []

        class _FakeProbe:
            @staticmethod
            def inspect_git_status(_cwd: Path, timeout: float = 5.0) -> dict:
                seen_timeouts.append(timeout)
                return {"in_repo": True, "total_changed": 1}

        old_cache = blood_guard._PROBE_CACHE
        old_failed = blood_guard._PROBE_FAILED
        blood_guard._PROBE_CACHE = _FakeProbe()
        blood_guard._PROBE_FAILED = False
        try:
            with tempfile.TemporaryDirectory() as tmp:
                res = blood_guard.check_run_command("blood lint --fix", _cwd=tmp)
            self.assertEqual(res.get("decision"), "ask")
            self.assertTrue(seen_timeouts)
            self.assertLessEqual(seen_timeouts[0], 0.8)
            self.assertGreater(seen_timeouts[0], 0.0)
        finally:
            blood_guard._PROBE_CACHE = old_cache
            blood_guard._PROBE_FAILED = old_failed

    def test_check_wasm_rejects_duplicate_exports(self) -> None:
        def _uleb(n: int) -> bytes:
            out = bytearray()
            while True:
                b = n & 0x7F
                n >>= 7
                if n:
                    out.append(b | 0x80)
                else:
                    out.append(b)
                    return bytes(out)

        def _sec(sec_id: int, payload: bytes) -> bytes:
            return bytes([sec_id]) + _uleb(len(payload)) + payload

        name = b"dup"
        wasm = (
            b"\x00asm\x01\x00\x00\x00"
            + _sec(1, b"\x01\x60\x00\x01\x7f")
            + _sec(3, b"\x01\x00")
            + _sec(7, b"\x02" + _uleb(len(name)) + name + b"\x00\x00" + _uleb(len(name)) + name + b"\x00\x00")
            + _sec(10, b"\x01\x04\x00\x41\x00\x0b")
        )
        with tempfile.TemporaryDirectory() as tmp:
            wp = Path(tmp) / "dup.wasm"
            wp.write_bytes(wasm)
            data, rc = blood_probe.run_check_wasm(wp)
            self.assertEqual(rc, 1)
            self.assertFalse(data["ok"])
            self.assertIn("duplicate wasm export name", data["error"] or "")

    def test_catalog_uses_pkg_search_json_and_doctor_session_warn_missing_guide(self) -> None:
        self.assertIn("BLOOD_LOG", blood_probe.BLOOD_ENV_KEYS)
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bindir = t / "bin"
            share_skill = bindir / "share" / "skill"
            share_mig = bindir / "share" / "migrations"
            share_skill.mkdir(parents=True)
            share_mig.mkdir(parents=True)
            for fn in ("std.sig", "pkg.sig", "SKILL.md"):
                (share_skill / fn).write_text("", encoding="utf-8")
            (share_skill / "examples").mkdir()
            (share_mig / "UPGRADE.md").write_text("", encoding="utf-8")
            (share_mig / "api-diff.txt").write_text("", encoding="utf-8")
            (t / "package.blood").write_text('Package { name: "app", caps: [] }\n', encoding="utf-8")

            pkg_json = json.dumps(
                {
                    "ok": True,
                    "total": 2,
                    "packages": [
                        {"name": "audio", "category": "Media"},
                        {"name": "audio.sfx", "category": "Media"},
                    ],
                }
            )
            make_py_stub(
                bindir,
                "blood",
                "import sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']: print('blood 0.0.26')\n"
                "elif args == ['--help-all']: print('usage: blood\\n  blood check\\n  blood guide\\n  blood pkg\\n  blood rewrite')\n"
                "elif args == ['guide', 'list']: print('Blood guide topics:\\n  packages  pkg list')\n"
                f"elif args == ['pkg', 'search', '--json']: print({pkg_json!r})\n"
                "elif args == ['rewrite', '--list']: print('drop-batches')\n"
                "elif len(args) == 2 and args[1] == '-h': print('usage: blood ' + args[0] + '\\nglobal: --json')\n"
                "else: print('')\n",
            )
            env = _with_win_sys_env(
                {
                    "PATH": path_with(bindir, include_git=False),
                    "HOME": str(t / "nohome"),
                    "USERPROFILE": str(t / "nohome"),
                    "XDG_CACHE_HOME": str(t / "cache"),
                    "PLUGIN_DATA": str(t / "pdata"),
                }
            )
            cat_proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "blood_probe.py"), "--catalog", "--no-cache", "--cwd", str(t), "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=10,
                check=True,
            )
            cat = json.loads(cat_proc.stdout)
            self.assertEqual(cat["pkg_count"], 2)
            self.assertEqual(cat["pkg_categories"], ["Media"])

            doc_proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "blood_probe.py"), "--doctor", "--cwd", str(t), "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=10,
                check=True,
            )
            doc = json.loads(doc_proc.stdout)
            self.assertTrue(any("guide" in w for w in doc["warnings"]), doc["warnings"])

            sess_proc = subprocess.run(
                [sys.executable, str(ROOT / "hooks" / "blood_session.py")],
                input=json.dumps({"cwd": str(t)}),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=10,
                check=True,
            )
            sess_msg = json.loads(sess_proc.stdout)["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("share/guide/", sess_msg)

    def test_review_pack_preserves_gate_sections_before_large_diff_and_cli_passthrough(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "ws"
            ws.mkdir()
            init_git_repo(ws)
            (ws / "package.blood").write_text('Package { name: "ws", caps: [] }\n', encoding="utf-8")
            (ws / "main.blood").write_text("pub fn main() -> u8 { 0 }\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(ws), check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=str(ws), check=True)
            (ws / "main.blood").write_text("pub fn main() -> u8 { 0 }\n" + ("// x\n" * 600), encoding="utf-8")

            log_file = t / "invocations.jsonl"
            bindir = t / "bin"
            make_py_stub(
                bindir,
                "blood",
                "import json, sys\n"
                f"log_p = {str(log_file)!r}\n"
                "args = sys.argv[1:]\n"
                "with open(log_p, 'a', encoding='utf-8') as f: f.write(json.dumps(args) + '\\n')\n"
                "if args == ['--version']: print('blood 0.0.26'); sys.exit(0)\n"
                "if 'check' in args: print(json.dumps({'ok': True, 'diagnostics': []})); sys.exit(0)\n"
                "if 'lint' in args: print(json.dumps({'schema_version': 1, 'count': 0, 'errors': 0, 'warnings': 0, 'advice': 0, 'findings': [], 'dead': {'dead': [], 'test_only': [], 'dead_count': 0}})); sys.exit(0)\n"
                "if 'map' in args: print(json.dumps({'ok': True, 'cycles': [], 'hotspots': [], 'smells': []})); sys.exit(0)\n"
                "if 'show' in args: print(json.dumps({'target': 'ws.main', 'callers': []})); sys.exit(0)\n"
                "if 'test' in args: print('ok listed=1 picked=1 executed=1 passed=1 failed=0 skipped=0 refused=0'); sys.exit(0)\n"
                "sys.exit(0)\n",
            )
            env = _with_win_sys_env(
                {
                    "PATH": path_with(bindir, include_git=True),
                    "XDG_CACHE_HOME": str(t / "cache"),
                    "PLUGIN_DATA": str(t / "pdata"),
                }
            )
            out_md = t / "pack.md"
            rp = subprocess.run(
                [
                    sys.executable, str(ROOT / "scripts" / "blood_probe.py"),
                    "--review-pack", "--cwd", str(ws), "--out", str(out_md),
                    "--max-pack-bytes", "1200", "--offline",
                    "--db", "mydb", "--slot", "s1", "--store-branch", "b1",
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=10, check=True,
            )
            self.assertEqual(rp.returncode, 0, rp.stderr)
            body = out_md.read_text(encoding="utf-8")
            self.assertIn("## blood --json check", body)
            self.assertIn("## blood --json lint", body)
            self.assertIn("## blood --format=compact test", body)
            self.assertIn("truncated at 1200 bytes", body)

            # Verify gate / health / callers forward 0.0.26 flags strictly to supporting verbs.
            log_file.write_text("", encoding="utf-8")
            subprocess.run(
                [
                    sys.executable, str(ROOT / "scripts" / "blood_probe.py"),
                    "--gate", "--cwd", str(ws), "--dead", "--entry", "ws.main",
                    "--offline", "--engine", "vm", "--db", "mydb", "--slot", "s1", "--store-branch", "b1",
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=10, check=True,
            )
            subprocess.run(
                [
                    sys.executable, str(ROOT / "scripts" / "blood_probe.py"),
                    "--health", "--cwd", str(ws), "--entry", "ws.main", "--db", "mydb", "--slot", "s1", "--store-branch", "b1",
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=10, check=True,
            )
            subprocess.run(
                [
                    sys.executable, str(ROOT / "scripts" / "blood_probe.py"),
                    "--callers", "ws.main", "--cwd", str(ws), "--all", "--db", "mydb", "--slot", "s1", "--store-branch", "b1",
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=10, check=True,
            )
            invocations = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            test_calls = [a for a in invocations if "test" in a]
            check_calls = [a for a in invocations if "check" in a]
            lint_calls = [a for a in invocations if "lint" in a]
            map_calls = [a for a in invocations if "map" in a]
            show_calls = [a for a in invocations if "show" in a]
            self.assertTrue(test_calls and all("--store-branch" not in a and "--offline" in a and "--engine" in a for a in test_calls))
            self.assertTrue(check_calls and all("--store-branch" in a and "--offline" in a and "--db" in a and "--slot" in a for a in check_calls))
            self.assertTrue(lint_calls and all("--offline" not in a and "--store-branch" in a and "--entry" in a for a in lint_calls))
            self.assertTrue(map_calls and all("--offline" not in a and "--store-branch" in a and "--db" in a for a in map_calls))
            self.assertTrue(show_calls and all("--all" in a and "--store-branch" in a and "--db" in a for a in show_calls))

    def test_guard_blocks_or_asks_quic_and_http_h3(self) -> None:
        for cmd in (
            "blood pkg add quic",
            "blood pkg add http.h3",
            "blood pkg add pkg/http/h3",
            "blood pkg add --test quic",
        ):
            res = blood_guard.check_run_command(cmd)
            self.assertEqual(res.get("decision"), "ask", f"expected ask for {cmd}: {res}")
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "package.blood"
            for dep in (
                'Dep { name: "quic", source: .Blood }',
                'Dep { name: "http.h3", source: .Blood }',
                'Grant { via: ["app", "http.h3"] }',
            ):
                res = blood_guard.evaluate(
                    {
                        "cwd": tmp,
                        "toolCall": {
                            "name": "write_file",
                            "args": {"Path": str(pkg), "Overwrite": True, "Content": f'Package {{ name: "app", caps: [], deps: [{dep}] }}\n'},
                        },
                    }
                )
                self.assertEqual(res.get("decision"), "ask", f"expected ask for {dep}: {res}")


if __name__ == "__main__":
    unittest.main()

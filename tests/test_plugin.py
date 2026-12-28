#!/usr/bin/env python3
"""Deterministic stdlib-only verifier for the agy-blood plugin."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import blood_probe  # noqa: E402
sys.path.insert(0, str(ROOT / "tests"))
import audit_coverage  # noqa: E402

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


def parse_frontmatter(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{path}: missing YAML frontmatter"
    end = text.index("\n---\n", 4)
    meta: dict[str, str] = {}
    for line in text[4:end].splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip().strip('"')
    return meta


def run_hook(
    script: Path,
    raw_input: dict | str,
    env_extra: dict[str, str] | None = None,
) -> dict:
    env = os.environ.copy()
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
        timeout=10,
        check=True,
    )
    assert proc.stderr == "", f"unexpected stderr: {proc.stderr!r}"
    data = json.loads(proc.stdout)
    assert isinstance(data, dict), f"expected JSON object, got {type(data)}"
    return data


def make_fake_bin(bindir: Path, name: str, body: str) -> Path:
    bindir.mkdir(parents=True, exist_ok=True)
    path = bindir / name
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def init_git_repo(ws: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=str(ws), check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(ws), check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(ws), check=True)


class TestManifestAndDocs(unittest.TestCase):
    def test_plugin_json_strict_keys_and_svg(self) -> None:
        manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        unknown = set(manifest) - ALLOWED_PLUGIN_KEYS
        self.assertEqual(unknown, set(), f"unknown plugin.json keys: {unknown}")
        self.assertEqual(manifest["name"], "agy-blood")
        self.assertRegex(manifest["version"], r"^\d+\.\d+\.\d+$")
        logo = ROOT / manifest["logo"]
        self.assertTrue(logo.is_file(), f"missing logo: {logo}")
        tree = ET.parse(logo)
        root_el = tree.getroot()
        self.assertTrue(root_el.tag.endswith("svg"), f"logo root tag is {root_el.tag}")
        self.assertIs(manifest.get("disabled"), True, "plugin should ship disabled by default")
        self.assertEqual(root_el.attrib.get("viewBox"), "0 0 1024 1024")
        self.assertEqual(len(manifest.get("suggestedPrompts", [])), 3)

    def test_hooks_json_shape_and_targets(self) -> None:
        hooks = json.loads((ROOT / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("blood-session", hooks)
        self.assertIn("blood-finish-check", hooks)
        self.assertIs(hooks["blood-finish-check"].get("enabled"), False)
        for name, spec in hooks.items():
            for event in ("SessionStart", "Stop"):
                if event in spec:
                    self.assertIsInstance(spec[event], list, f"{name}.{event} must be flat list")
                    for handler in spec[event]:
                        self.assertEqual(handler["type"], "command")
                        cmd = handler["command"]
                        m = re.search(r"\./(\S+)", cmd)
                        self.assertIsNotNone(m, f"{name}.{event}: missing relative script in {cmd}")
                        self.assertTrue((ROOT / m.group(1)).is_file(), f"missing hook script: {m.group(1)}")

    def test_rules_budget_lean(self) -> None:
        rules = ROOT / "rules" / "AGENTS.md"
        raw = rules.read_bytes()
        self.assertLess(len(raw), 2048, "always-on rules/AGENTS.md should stay lean (<2 KB)")
        text = raw.decode("utf-8")
        self.assertFalse(text.startswith("---"), "plugin rules/AGENTS.md must not have frontmatter")

    def test_skills_and_agent_frontmatter(self) -> None:
        skill_files = sorted((ROOT / "skills").glob("*/SKILL.md"))
        self.assertGreaterEqual(len(skill_files), 6)
        for sf in skill_files:
            meta = parse_frontmatter(sf)
            self.assertEqual(meta["name"], sf.parent.name)
            self.assertTrue(meta.get("description"))
            text = sf.read_text(encoding="utf-8")
            # Strip inline `/* */` warnings before checking for accidental block comments.
            stripped = text.replace("`/* */`", "")
            self.assertIsNone(re.search(r"/\*[\s\S]*?\*/", stripped), f"block comment in {sf}")
        reviewer = ROOT / "agents" / "blood-reviewer.md"
        rmeta = parse_frontmatter(reviewer)
        self.assertEqual(rmeta["name"], "blood-reviewer")
        self.assertEqual(rmeta["mainAgent"], "false")
        self.assertEqual(rmeta["subagent"], "true")

    def test_no_personal_paths_emails_or_tokens(self) -> None:
        home_pat = "/" + "home/" + r"[A-Za-z0-9._-]+/"
        users_pat = "/" + "Users/" + r"[A-Za-z0-9._-]+/"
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
        email_re = re.compile(email_pat)
        allowed_email_domains = ("users.noreply.github.com", "example.com")

        for path in ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
            self.assertIsNone(path_re.search(content), f"private path/token leak in {path}")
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

    @unittest.skipIf(os.name == "nt", "uses POSIX sh stub binaries")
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
            (tc / "share" / "migrations" / "UPGRADE.md").write_text("# up\n", encoding="utf-8")
            make_fake_bin(tc, "blood", 'echo "blood 0.0.25, dev (store vintage #deadbeef)"')
            make_fake_bin(t / "bin", "clang", 'echo "Ubuntu clang version 18.1.3"')
            out = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra={
                    "HOME": str(fake_home),
                    "PATH": f"{tc}:{t / 'bin'}:/usr/bin:/bin",
                    "BLOOD_DAEMON": "1",
                    "BLOOD_CC": str(t / "bin" / "clang"),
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

    @unittest.skipIf(os.name == "nt", "uses POSIX sh stub binaries")
    def test_flags_pin_mismatch_and_old_clang_not_apple_clang(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "app"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "app" toolchain: "0.0.26" }\n', encoding="utf-8")
            bindir = t / "bin"
            make_fake_bin(bindir, "blood", 'echo "blood 0.0.25"')
            make_fake_bin(bindir, "clang", 'echo "wrapper version 2.0 (clang version 14.0.0)"')
            out = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra={
                    "HOME": str(t / "empty_home"),
                    "PATH": f"{bindir}:/usr/bin:/bin",
                    "BLOOD_CC": str(bindir / "clang"),
                },
            )
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("0.0.26 (MISMATCH)", msg)
            self.assertIn("Clang: 14", msg)

            # Apple Clang 15 must NOT be misread as LLVM Clang < 16.
            make_fake_bin(bindir, "clang", 'echo "Apple clang version 15.0.0 (clang-1500.3.9.4)"')
            out_apple = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra={
                    "HOME": str(t / "empty_home"),
                    "PATH": f"{bindir}:/usr/bin:/bin",
                    "BLOOD_CC": str(bindir / "clang"),
                },
            )
            self.assertNotIn("Clang:", out_apple["injectSteps"][0]["systemMessage"]["systemMessage"])

    @unittest.skipIf(os.name == "nt", "uses POSIX sh stub binaries")
    def test_failed_version_reports_unknown_and_failed_blood_cc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "app"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "app" toolchain: "0.0.25" }\n', encoding="utf-8")
            bindir = t / "bin"
            make_fake_bin(bindir, "blood", 'echo "blood 0.0.25 crashed" >&2; exit 2')
            make_fake_bin(bindir, "clang", "exit 1")
            out = run_hook(
                HOOK_SCRIPT_SESSION,
                {"workspacePaths": [str(ws)], "cwd": str(ws)},
                env_extra={
                    "HOME": str(t / "empty_home"),
                    "PATH": f"{bindir}:/usr/bin:/bin",
                    "BLOOD_CC": str(bindir / "clang"),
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
            env_missing = {
                k: v for k, v in os.environ.items() if k != "LOCALAPPDATA"
            }
            env_missing["HOME"] = str(t / "nohome")
            env_missing["USERPROFILE"] = str(t / "nohome")
            env_missing["PATH"] = "/nonexistent"
            proc_missing = subprocess.run(
                [sys.executable, str(HOOK_SCRIPT_SESSION)],
                input=json.dumps({"workspacePaths": [str(t)], "cwd": str(t)}),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env_missing,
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
            env_miss = {k: v for k, v in os.environ.items() if k != "LOCALAPPDATA"}
            env_miss["HOME"] = str(t / "nohome")
            env_miss["USERPROFILE"] = str(t / "nohome")
            env_miss["PATH"] = "/nonexistent"
            proc_miss = subprocess.run(
                [sys.executable, str(HOOK_SCRIPT_STOP)],
                input=json.dumps({"cwd": tmp, "terminationReason": "NO_TOOL_CALL", "continuationActive": False}),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env_miss,
                timeout=10,
                check=True,
            )
            self.assertEqual(json.loads(proc_miss.stdout), {"decision": "allow"})

    @unittest.skipIf(os.name == "nt", "uses POSIX sh stub binaries")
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
            # Blood 0.0.25 real diagnostics shape: Vec<str>.
            make_fake_bin(
                bindir,
                "blood",
                'echo \'{"ok":false,"diagnostics":["src/new.blood:1:1: syntax_error: bad token"]}\'; exit 1',
            )
            env = {"PATH": f"{bindir}:/usr/bin:/bin"}
            payload = {"cwd": str(ws), "workspacePaths": [str(ws)], "terminationReason": "NO_TOOL_CALL", "continuationActive": False}

            # Clean repo -> allow.
            self.assertEqual(run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env), {"decision": "allow"})

            # Non-.blood edit only -> allow.
            (ws / "README.md").write_text("docs v2\n", encoding="utf-8")
            self.assertEqual(run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env), {"decision": "allow"})
            subprocess.run(["git", "checkout", "--", "README.md"], cwd=str(ws), check=True)

            # Untracked directory containing a .blood file -> continue!
            (ws / "src").mkdir()
            (ws / "src" / "new.blood").write_text("namespace pkg\n", encoding="utf-8")
            out_dir = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env)
            self.assertEqual(out_dir["decision"], "continue")
            self.assertIn("syntax_error", out_dir["reason"])
            (ws / "src" / "new.blood").unlink()
            (ws / "src").rmdir()

            # Rename old.blood -> new.txt -> continue!
            subprocess.run(["git", "mv", "old.blood", "new.txt"], cwd=str(ws), check=True)
            out_ren = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env)
            self.assertEqual(out_ren["decision"], "continue")
            subprocess.run(["git", "reset", "-q", "--hard", "HEAD"], cwd=str(ws), check=True)

            # Deleted .blood file -> continue!
            (ws / "old.blood").unlink()
            out_del = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env)
            self.assertEqual(out_del["decision"], "continue")

            # Rename with quoted arrow in name -> continue!
            subprocess.run(["git", "reset", "-q", "--hard", "HEAD"], cwd=str(ws), check=True)
            (ws / "a -> b.txt").write_text("x\n", encoding="utf-8")
            subprocess.run(["git", "add", "a -> b.txt"], cwd=str(ws), check=True)
            subprocess.run(["git", "commit", "-qm", "arrow"], cwd=str(ws), check=True)
            subprocess.run(["git", "mv", "a -> b.txt", "c.blood"], cwd=str(ws), check=True)
            out_arrow = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env)
            self.assertEqual(out_arrow["decision"], "continue")

            # Top-level error/message shape.
            make_fake_bin(
                bindir,
                "blood",
                'echo \'{"ok":false,"error":"no_project","message":"missing manifest"}\'; exit 2',
            )
            out_err = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env)
            self.assertEqual(out_err["decision"], "continue")
            self.assertIn("[no_project] missing manifest", out_err["reason"])

            # Non-dict valid JSON stdout must NOT fail open.
            make_fake_bin(bindir, "blood", "echo '[]'; exit 1")
            out_arr = run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env)
            self.assertEqual(out_arr["decision"], "continue")

            # Clean blood check -> allow.
            make_fake_bin(bindir, "blood", 'echo \'{"ok":true,"diagnostics":[]}\'; exit 0')
            self.assertEqual(run_hook(HOOK_SCRIPT_STOP, payload, env_extra=env), {"decision": "allow"})

    @unittest.skipUnless(blood_probe.locate_blood(), "real blood CLI not installed")
    def test_stop_hook_against_real_blood_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "realpkg"
            ws.mkdir()
            init_git_repo(ws)
            (ws / "package.blood").write_text('Package { name: "realpkg" }\n', encoding="utf-8")
            (ws / "main.blood").write_text(
                "namespace realpkg\npub fn main() -> u8 { 0 }\n", encoding="utf-8"
            )
            subprocess.run(["git", "add", "."], cwd=str(ws), check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=str(ws), check=True)
            payload = {
                "cwd": str(ws),
                "workspacePaths": [str(ws)],
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": False,
            }
            # Valid change -> allow.
            (ws / "main.blood").write_text(
                "namespace realpkg\npub fn main() -> u8 { 42 }\n", encoding="utf-8"
            )
            self.assertEqual(run_hook(HOOK_SCRIPT_STOP, payload), {"decision": "allow"})

            # Broken syntax -> continue with real Blood diagnostics.
            (ws / "main.blood").write_text(
                "namespace realpkg\npub fn main( -> u8 { 42 }\n", encoding="utf-8"
            )
            out = run_hook(HOOK_SCRIPT_STOP, payload)
            self.assertEqual(out["decision"], "continue")
            self.assertIn("syntax_error", out["reason"])
            self.assertIn("main.blood:2:14", out["reason"])


class TestBloodProbeAndCoverage(unittest.TestCase):
    PROBE = ROOT / "scripts" / "blood_probe.py"
    AUDIT = ROOT / "tests" / "audit_coverage.py"

    def test_probe_env_json_without_blood(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "package.blood").write_text('Package { name: "p", toolchain: "0.0.25" }\n', encoding="utf-8")
            (t / "blood-lint.json").write_text('{"lexicon": true}\n', encoding="utf-8")
            env = {k: v for k, v in os.environ.items() if k not in ("LOCALAPPDATA", "BLOOD_CC")}
            env["HOME"] = str(t / "nohome")
            env["USERPROFILE"] = str(t / "nohome")
            env["PATH"] = "/nonexistent"
            proc = subprocess.run(
                [sys.executable, str(self.PROBE), "--env", "--cwd", str(t), "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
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
            env = {k: v for k, v in os.environ.items() if k not in ("LOCALAPPDATA",)}
            env["HOME"] = str(t / "nohome")
            env["USERPROFILE"] = str(t / "nohome")
            env["PATH"] = "/nonexistent"
            env["BLOOD_CC"] = "/nonexistent/clang"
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

    def test_audit_coverage_fails_loudly_on_zero_items(self) -> None:
        res = audit_coverage.score_regex("cli_verbs", "anything", [])
        self.assertEqual(res["pct"], 0.0)
        self.assertTrue(res["missing"])

    def test_audit_coverage_ghost_flags_checked_per_verb(self) -> None:
        flags_by_verb = {
            "test": ["--exact", "--replay"],
            "profile": ["--mca"],
            "check": [],
            "lint": ["--fix"],
            "run": [],
        }
        global_by_verb = {
            "test": {"--db", "--json", "--frozen", "--format"},
            "profile": {"--db", "--json", "--store-branch"},
            "check": {"--json"},
            "lint": {"--json"},
            "run": {"--db"},
        }
        value_globals = {"--db", "--store-branch", "--format"}
        ok_res = audit_coverage.check_ghost_flags(
            "Run `blood test --exact --json`, `blood profile entry --mca`, "
            "`blood check && blood lint --fix`, and `blood run app -- --my-app-flag`.",
            flags_by_verb,
            global_by_verb,
            value_globals,
        )
        self.assertEqual(ok_res["missing"], [])
        bad_cases = [
            ("`blood test --mca`", ["test:--mca"]),
            ("`blood test --store-branch main`", ["test:--store-branch"]),
            ("`blood run --json main`", ["run:--json"]),
            ("`blood --db /tmp/x test --bogus`", ["test:--bogus"]),
            ("`blood --format=json test --bogus`", ["test:--bogus"]),
            ("`blood --json --frozen test --bogus`", ["test:--bogus"]),
            ("`blood --store-branch main test`", ["test:--store-branch"]),
        ]
        for snippet, expected in bad_cases:
            res = audit_coverage.check_ghost_flags(snippet, flags_by_verb, global_by_verb, value_globals)
            self.assertEqual(res["missing"], expected, f"failed on {snippet}")

    def test_decl_ns_re_and_parse_sig_namespaces(self) -> None:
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
                "\n".join([*(s for s, _ in samples), "# shareable service comment.Only", "shareable bad.Only"]),
                encoding="utf-8",
            )
            self.assertEqual(
                blood_probe.parse_sig_namespaces(sig),
                ["alpha.Log", "beta.Libc", "delta.State", "eps.Host", "gamma.Handle"],
            )

    def test_hooks_fail_open_when_blood_probe_missing(self) -> None:
        import shutil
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
        sys.path.insert(0, str(ROOT / "hooks"))
        import blood_session  # noqa: E402
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "app"
            ws.mkdir()
            (ws / "package.blood").write_text(
                'Package { q: \'"\', name: "app", toolchain: r#"0.0.25"# }\n', encoding="utf-8"
            )
            self.assertEqual(blood_session.read_toolchain_pin(ws / "package.blood"), "0.0.25")
            env = {k: v for k, v in os.environ.items() if k != "LOCALAPPDATA"}
            env["HOME"] = str(t / "nohome")
            env["USERPROFILE"] = str(t / "nohome")
            env["PATH"] = "/nonexistent"
            proc = subprocess.run(
                [sys.executable, str(HOOK_SCRIPT_SESSION)],
                input=json.dumps({"workspacePaths": [str(ws)], "cwd": str(ws)}),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=10,
                check=True,
            )
            msg = json.loads(proc.stdout)["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("not found", msg)

    @unittest.skipIf(os.name == "nt", "uses POSIX sh stub binaries")
    def test_probe_cwd_version_and_nonzero_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "pinned"
            ws.mkdir()
            bindir = t / "bin"
            make_fake_bin(bindir, "blood", 'if [ "$PWD" = "' + str(ws.resolve()) + '" ]; then echo "blood 0.0.25"; else echo "blood 0.0.24"; fi')
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:/usr/bin:/bin"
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
            self.assertEqual(json.loads(proc.stdout)["blood"]["version"], "0.0.25")

            # Failing blood CLI must cause --catalog and --search to exit non-zero.
            make_fake_bin(bindir, "blood", "exit 2")
            for args in (["--catalog", "--json"], ["--search", "foo", "--json"]):
                fail_proc = subprocess.run(
                    [sys.executable, str(self.PROBE), *args],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=env,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(fail_proc.returncode, 1)

    @unittest.skipUnless(blood_probe.locate_blood(), "real blood CLI not installed")
    def test_probe_live_catalog_search_and_coverage_oracle(self) -> None:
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
        self.assertGreaterEqual(len(cat["verbs"]), 19)
        self.assertGreaterEqual(len(cat["flags_by_verb"].get("test", [])), 15)
        self.assertGreaterEqual(len(cat["topics"]), 16)
        self.assertEqual(len(cat["pkg_categories"]), 10)
        self.assertGreaterEqual(len(cat["pkg_namespaces"]), 50)

        # Regex metacharacters must be treated as literal substrings.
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

        # Leading-dash flag search via --search=--flag.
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

        audit_proc = subprocess.run(
            [sys.executable, str(self.AUDIT), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
            check=False,
        )
        report = json.loads(audit_proc.stdout)
        self.assertEqual(audit_proc.returncode, 0, f"coverage audit failed: {report}")
        self.assertTrue(report["ok"])
        self.assertEqual(report["macro_pct"], 100.0)


class TestBloodGuardAndV04(unittest.TestCase):
    PROBE = ROOT / "scripts" / "blood_probe.py"

    def run_guard(self, payload: dict | str) -> tuple[int, dict]:
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        proc = subprocess.run(
            [sys.executable, str(HOOK_SCRIPT_GUARD)],
            input=raw,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        return proc.returncode, json.loads(proc.stdout) if proc.stdout.strip() else {}

    def test_guard_run_command_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cases = [
                ("blood rewrite --to 0.0.25", None),
                ("blood rewrite --pass flip-visibility --apply", "deny"),
                ("blood rewrite --pass=flip-visibility", "deny"),
                ("(cd app && blood rewrite --pass flip-visibility)", "deny"),
                ("blood rewrite --to 0.0.25 --apply --allow-dirty", "ask"),
                ("blood rewrite --pass flip-visibility --apply --allow-dirty", "deny"),
                ("blood pkg add tls", "ask"),
                ("blood pkg add pkg/http/tls@0.0.25", "ask"),
                ("blood pkg add --test jwt", "ask"),
                ("blood pkg add csv", None),
                ("blood pkg add --name tls csv", None),
                ('echo "blood rewrite --pass flip-visibility"', None),
                ("rg 'blood pkg add tls' README.md", None),
                # Round 1 adversarial review regressions:
                ('echo "$(blood rewrite --pass flip-visibility)"', "deny"),
                ('echo "$(blood rewrite --pass flip-visibility)" && echo ok', "deny"),
                ('echo "$(echo safe)" && blood rewrite --pass flip-visibility', "deny"),
                ("env -u FOO blood rewrite --pass flip-visibility", "deny"),
                ("env -C app blood rewrite --pass flip-visibility", "deny"),
                ("sudo -u root blood rewrite --pass flip-visibility", "deny"),
                ("nice -n 5 blood rewrite --pass flip-visibility", "deny"),
                ("timeout 10 blood rewrite --pass flip-visibility", "deny"),
                ('sh -c "blood rewrite --pass flip-visibility"', "deny"),
                ('bash -c "blood rewrite --pass flip-visibility"', "deny"),
                ("if true; then blood rewrite --pass flip-visibility; fi", "deny"),
                ("{ blood rewrite --pass flip-visibility; }", "deny"),
                ("BLOOD.EXE rewrite --pass flip-visibility", "deny"),
                ("blood pkg add ./pkg/tls", "ask"),
                ("blood pkg add repo --path pkg/tls", "ask"),
                ("blood pkg add repo --path=pkg/tls", "ask"),
                ("blood pkg add -- tls", "ask"),
                ("blood pkg add ../pkg/tls", "ask"),
                ("blood pkg add ../tls", "ask"),
                ("blood pkg add /abs/path/pkg/tls", "ask"),
                ("blood pkg add ../pkg/http/tls", "ask"),
                ("blood pkg add ../pkg/tls@0.0.25", "ask"),
                ("blood pkg add ../my-tls-lib", None),
                # False-positive allow cases:
                ("blood rewrite --to 0.0.25 --in flip-visibility", None),
                ("command -v blood rewrite --pass flip-visibility", None),
                ("cat <<EOF\nblood rewrite --pass flip-visibility\nEOF", None),
            ]
            for cmd, expected in cases:
                rc, out = self.run_guard(
                    {
                        "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                        "workspacePaths": [tmp],
                        "cwd": tmp,
                    }
                )
                self.assertEqual(rc, 0, f"guard failed on {cmd}")
                self.assertEqual(out.get("decision"), expected, f"cmd={cmd!r} got={out!r}")

    def test_guard_search_web_and_malformed(self) -> None:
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

            for ws, query, expected in (
                (empty_ws, "blood live_view error", None),
                (blood_ws, "blood pressure normal range", None),
                (blood_ws, "blood moved_read_param error", "ask"),
                (blood_ws, "blood std.bytes.Reader", "ask"),
                (blood_ws, "blood needs { std.sys.Fs }", "ask"),
            ):
                rc, out = self.run_guard(
                    {
                        "toolCall": {"name": "search_web", "args": {"query": query}},
                        "workspacePaths": [str(ws)],
                        "cwd": str(ws),
                    }
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out.get("decision"), expected, f"ws={ws.name} query={query!r} got={out!r}")

    @unittest.skipUnless(blood_probe.locate_blood(), "real blood CLI not installed")
    def test_probe_v04_modes_against_real_blood(self) -> None:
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
            self.assertTrue(pack_out.is_file())
            pack_text = pack_out.read_text(encoding="utf-8")
            self.assertIn("## blood --json check (rc=0)", pack_text)
            self.assertIn("## blood --json lint (rc=0)", pack_text)
            self.assertIn("new_untracked.blood", pack_text)
            self.assertIn(untracked_marker, pack_text)

            # Real nested span.{file,line} warning formatting in --gate lint output.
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

    @unittest.skipIf(os.name == "nt", "uses POSIX sh stub binaries")
    def test_finish_check_optional_lint_and_session_hints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ws = t / "app"
            ws.mkdir()
            (ws / "package.blood").write_text('Package { name: "app" }\n', encoding="utf-8")
            (ws / "main.blood").write_text("pub fn f() -> u64 { 1 }\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=ws, check=True)
            bin_dir = t / "bin"
            bin_dir.mkdir()
            blood_stub = bin_dir / "blood"
            blood_stub.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "--version" ]; then echo "blood 0.0.25"; exit 0; fi\n'
                'if [ "$2" = "check" ]; then echo \'{"ok":true,"diagnostics":[]}\'; exit 0; fi\n'
                'if [ "$2" = "lint" ]; then echo \'{"schema_version":1,"count":1,"errors":0,"warnings":1,"advice":0,"findings":[{"rule":"unused_mut","severity":"warning","span":{"file":"main.blood","line":1,"col":1},"message":"remove mut"}]}\'; exit 1; fi\n'
                "exit 0\n",
                encoding="utf-8",
            )
            blood_stub.chmod(blood_stub.stat().st_mode | stat.S_IXUSR)

            base_env = {k: v for k, v in os.environ.items() if k not in ("BLOOD_FINISH_LINT", "BLOOD_DAEMON")}
            base_env["PATH"] = f"{bin_dir}:{os.environ.get('PATH', '')}"
            payload = json.dumps({"workspacePaths": [str(ws)], "cwd": str(ws), "terminationReason": "NO_TOOL_CALL"})

            p_off = subprocess.run([sys.executable, str(HOOK_SCRIPT_STOP)], input=payload, capture_output=True, text=True, env=base_env, timeout=10, check=True)
            self.assertEqual(json.loads(p_off.stdout), {"decision": "allow"})

            env_on = dict(base_env, BLOOD_FINISH_LINT="1")
            p_on = subprocess.run([sys.executable, str(HOOK_SCRIPT_STOP)], input=payload, capture_output=True, text=True, env=env_on, timeout=10, check=True)
            out_on = json.loads(p_on.stdout)
            self.assertEqual(out_on["decision"], "continue")
            self.assertIn("unused_mut", out_on["reason"])
            self.assertIn("main.blood:1", out_on["reason"])
            self.assertIn("`blood --json lint` failed", out_on["reason"])
            self.assertNotIn("`blood --json check`", out_on["reason"])

            # Quiet SessionStart when BLOOD_DAEMON is unset and blood-lint.json is absent.
            sess_quiet = subprocess.run(
                [sys.executable, str(HOOK_SCRIPT_SESSION)],
                input=json.dumps({"workspacePaths": [str(ws)], "cwd": str(ws)}),
                capture_output=True,
                text=True,
                env=base_env,
                timeout=10,
                check=True,
            )
            msg_quiet = json.loads(sess_quiet.stdout)["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertNotIn("blood-lint.json", msg_quiet)
            self.assertNotIn("BLOOD_DAEMON", msg_quiet)

            # Emit both lines when BLOOD_DAEMON=1 and blood-lint.json is present.
            (ws / "blood-lint.json").write_text('{"lexicon": true}\n', encoding="utf-8")
            sess_on = subprocess.run(
                [sys.executable, str(HOOK_SCRIPT_SESSION)],
                input=json.dumps({"workspacePaths": [str(ws)], "cwd": str(ws)}),
                capture_output=True,
                text=True,
                env=dict(base_env, BLOOD_DAEMON="1"),
                timeout=10,
                check=True,
            )
            msg_on = json.loads(sess_on.stdout)["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("blood-lint.json", msg_on)
            self.assertIn("BLOOD_DAEMON=1", msg_on)

            # Overlapping workspace + member roots deduplicate to the workspace root.
            sys.path.insert(0, str(ROOT / "hooks"))
            import blood_finish_check  # noqa: E402
            (ws / "workspace.blood").write_text('Workspace { members: ["sub"] }\n', encoding="utf-8")
            member = ws / "sub"
            member.mkdir()
            (member / "package.blood").write_text('Package { name: "sub" }\n', encoding="utf-8")
            deduped = blood_finish_check.find_manifest_roots([member, ws], blood_probe)
            self.assertEqual(deduped, [ws.resolve()])


if __name__ == "__main__":
    unittest.main()

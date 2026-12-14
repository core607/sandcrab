"""Subprocess and unit tests for the standalone Sandcrab `sb.py` toolbox entry point."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sb

TOOLBOX_DIR = Path(__file__).resolve().parent
SB_SCRIPT = TOOLBOX_DIR / "sb.py"


def _can_create_symlinks(base_dir: Path) -> bool:
    target = base_dir / "_symlink_probe_target"
    link = base_dir / "_symlink_probe_link"
    target.write_text("ok", encoding="utf-8")
    try:
        os.symlink(target, link)
        return True
    except OSError:
        return False
    finally:
        if link.exists() or link.is_symlink():
            link.unlink()
        if target.exists():
            target.unlink()


class SbSubprocessTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name).resolve()
        self.sb_path = self.workspace / "sb.py"
        shutil.copyfile(SB_SCRIPT, self.sb_path)
        self.tools_dir = self.workspace / "tools"
        self.tools_dir.mkdir()

    def write_tool(self, rel_path: str, content: str) -> Path:
        path = self.tools_dir.joinpath(*rel_path.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        return path

    def run_sb(
        self,
        *args: str,
        guest: bool = False,
        guest_value: str | None = None,
        sb_path: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env.pop(sb.GUEST_ENV_VAR, None)
        if guest_value is not None:
            env[sb.GUEST_ENV_VAR] = guest_value
        elif guest:
            env[sb.GUEST_ENV_VAR] = sb.GUEST_ENV_VALUE
        target = self.sb_path if sb_path is None else sb_path
        return subprocess.run(
            [sys.executable, "-X", "utf8", str(target), *args],
            cwd=self.workspace,
            env=env,
            text=True,
            encoding="utf-8",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )


class TestSbDiscoveryAndNonExecution(SbSubprocessTestBase):
    def test_discovery_and_host_refusal_never_execute_tool_modules(self) -> None:
        marker = self.workspace / "executed_marker.txt"
        self.write_tool(
            "danger/trap.py",
            (
                "from pathlib import Path\n"
                f"Path({str(marker)!r}).write_text('IMPORTED', encoding='utf-8')\n"
                "raise RuntimeError('module must never be imported during discovery')\n"
                "\n"
                "def detonate(label: str, count: int = 1) -> str:\n"
                "    '''Trigger a guarded tool.\n"
                "\n"
                "    Second line must stay hidden from help.\n"
                "    '''\n"
                "    return f'{label}:{count}'\n"
            ),
        )

        root_help = self.run_sb("--help")
        self.assertEqual(0, root_help.returncode, root_help.stderr)
        self.assertIn("danger", root_help.stdout)
        self.assertNotIn("detonate", root_help.stdout)
        self.assertFalse(marker.exists())

        ns_help = self.run_sb("danger", "--help")
        self.assertEqual(0, ns_help.returncode, ns_help.stderr)
        self.assertIn("detonate", ns_help.stdout)
        self.assertIn("Trigger a guarded tool.", ns_help.stdout)
        self.assertNotIn("Second line", ns_help.stdout)
        self.assertFalse(marker.exists())

        cmd_help = self.run_sb("danger", "detonate", "--help")
        self.assertEqual(0, cmd_help.returncode, cmd_help.stderr)
        self.assertIn("usage: sb danger detonate <label> [--count INT]", cmd_help.stdout)
        self.assertIn("Trigger a guarded tool.", cmd_help.stdout)
        self.assertNotIn("Second line", cmd_help.stdout)
        self.assertFalse(marker.exists())

        for bad_guest in (None, "", "0", "true", "yes"):
            res = self.run_sb("danger", "detonate", "abc", guest_value=bad_guest)
            self.assertEqual(2, res.returncode)
            self.assertIn("refusing to execute tool outside a guest sandbox", res.stderr)
            self.assertFalse(marker.exists())

        unknown = self.run_sb("nonexistent")
        self.assertEqual(2, unknown.returncode)
        self.assertFalse(marker.exists())

    def test_guest_invocation_loads_only_selected_module(self) -> None:
        marker = self.workspace / "sibling_imported.txt"
        self.write_tool(
            "safe/echo.py",
            (
                "def ping(word: str = 'pong') -> str:\n"
                "    '''Return a word.'''\n"
                "    return word\n"
            ),
        )
        self.write_tool(
            "other/trap.py",
            (
                "from pathlib import Path\n"
                f"Path({str(marker)!r}).write_text('BAD', encoding='utf-8')\n"
                "\n"
                "def touch() -> str:\n"
                "    '''Should never be imported when running safe ping.'''\n"
                "    return 'nope'\n"
            ),
        )

        res = self.run_sb("safe", "ping", "--word", "hello", guest=True)
        self.assertEqual(0, res.returncode, res.stderr)
        self.assertEqual("hello\n", res.stdout)
        self.assertFalse(marker.exists())

    def test_nested_namespaces_private_filtering_and_empty_tools(self) -> None:
        empty_res = self.run_sb("--help")
        self.assertEqual(0, empty_res.returncode, empty_res.stderr)
        self.assertIn("(no commands available)", empty_res.stdout)

        self.write_tool(
            "top.py",
            (
                "def _private_helper(x):\n"
                "    return x\n"
                "\n"
                "def status() -> str:\n"
                "    '''Show status.'''\n"
                "    return 'ok'\n"
            ),
        )
        self.write_tool("_ignored_module.py", "def should_not_appear(x):\n    return x\n")
        self.write_tool(
            "a/b/c/deep.py",
            "def leaf() -> str:\n    '''Deep leaf command.'''\n    return 'deep'\n",
        )
        (self.tools_dir / "__pycache__").mkdir()
        (self.tools_dir / "__pycache__" / "junk.py").write_text("def bad(x): pass\n", encoding="utf-8")

        root_help = self.run_sb("--help")
        self.assertEqual(0, root_help.returncode, root_help.stderr)
        self.assertIn("a", root_help.stdout)
        self.assertIn("status", root_help.stdout)
        self.assertNotIn("_private_helper", root_help.stdout)
        self.assertNotIn("should_not_appear", root_help.stdout)
        self.assertNotIn("leaf", root_help.stdout)

        deep_help = self.run_sb("a", "b", "c", "--help")
        self.assertEqual(0, deep_help.returncode, deep_help.stderr)
        self.assertIn("leaf", deep_help.stdout)

        res = self.run_sb("a", "b", "c", "leaf", guest=True)
        self.assertEqual(0, res.returncode, res.stderr)
        self.assertEqual("deep\n", res.stdout)


class TestSbArgumentsAndOutputBounds(SbSubprocessTestBase):
    def test_positional_flags_defaults_types_and_end_of_options(self) -> None:
        self.write_tool(
            "ops/demo.py",
            (
                "import json\n"
                "\n"
                "def combine(\n"
                "    head: str,\n"
                "    /,\n"
                "    target: str,\n"
                "    offset: int = -2,\n"
                "    loud_mode: bool = False,\n"
                "    *,\n"
                "    limit: int,\n"
                "    tag: str = 'v1',\n"
                ") -> str:\n"
                "    '''Combine typed arguments.'''\n"
                "    return json.dumps({\n"
                "        'head': head,\n"
                "        'target': target,\n"
                "        'offset': offset,\n"
                "        'loud_mode': loud_mode,\n"
                "        'limit': limit,\n"
                "        'tag': tag,\n"
                "    }, sort_keys=True)\n"
                "\n"
                "def add(a: int, b: int) -> int:\n"
                "    '''Add two ints.'''\n"
                "    return a + b\n"
                "\n"
                "def toggle(flag: bool, /) -> bool:\n"
                "    '''Echo a positional bool.'''\n"
                "    return flag\n"
            ),
        )

        res = self.run_sb(
            "ops",
            "combine",
            "first",
            "second",
            "--limit",
            "5",
            "--loud-mode",
            "--offset",
            "-10",
            "--tag=custom",
            guest=True,
        )
        self.assertEqual(0, res.returncode, res.stderr)
        self.assertEqual(
            {
                "head": "first",
                "limit": 5,
                "loud_mode": True,
                "offset": -10,
                "tag": "custom",
                "target": "second",
            },
            json.loads(res.stdout),
        )

        # Required regular argument via flag, underscore alias, and --no- flag
        res2 = self.run_sb(
            "ops",
            "combine",
            "first",
            "--target",
            "via_flag",
            "--limit=3",
            "--no-loud-mode",
            guest=True,
        )
        self.assertEqual(0, res2.returncode, res2.stderr)
        self.assertEqual(
            {
                "head": "first",
                "limit": 3,
                "loud_mode": False,
                "offset": -2,
                "tag": "v1",
                "target": "via_flag",
            },
            json.loads(res2.stdout),
        )

        # Negative positional integers
        add_res = self.run_sb("ops", "add", "-7", "12", guest=True)
        self.assertEqual(0, add_res.returncode, add_res.stderr)
        self.assertEqual("5\n", add_res.stdout)

        # Positional bool
        bool_res = self.run_sb("ops", "toggle", "true", guest=True)
        self.assertEqual(0, bool_res.returncode, bool_res.stderr)
        self.assertEqual("true\n", bool_res.stdout)

        # End-of-options allows dash-prefixed positional values including --help
        dash_res = self.run_sb(
            "ops", "combine", "--limit", "1", "--", "--help", "--not-a-flag", guest=True
        )
        self.assertEqual(0, dash_res.returncode, dash_res.stderr)
        data = json.loads(dash_res.stdout)
        self.assertEqual("--help", data["head"])
        self.assertEqual("--not-a-flag", data["target"])

    def test_unknown_argument_diagnostics_are_bounded(self) -> None:
        for prefix in ("--", ""):
            with self.subTest(prefix=prefix):
                _, error, status = sb.run([prefix + "界" * sb.MAX_ERROR_BYTES])
                self.assertEqual(status, 2)
                self.assertIn("truncated", error)
                self.assertLessEqual(len(error.encode("utf-8")), sb.MAX_ERROR_BYTES)

    def test_cli_usage_errors(self) -> None:
        self.write_tool(
            "ops/math.py",
            (
                "def calc(a: int, /, b: int, *, scale: int, dry_run: bool = False) -> int:\n"
                "    '''Calculate.'''\n"
                "    return (a + b) * scale\n"
            ),
        )

        cases = [
            ([], "missing command"),
            (["ops"], "missing subcommand"),
            (["ops", "missing"], "unknown command"),
            (["ops", "calc", "1", "2"], "missing required argument: --scale"),
            (["ops", "calc", "1", "2", "--scale", "abc"], "invalid int value"),
            (["ops", "calc", "1", "2", "--scale", "1_000"], "invalid int value"),
            (["ops", "calc", "1", "2", "--scale"], "requires a int value"),
            (["ops", "calc", "1", "2", "--scale", "2", "--bogus"], "unknown option"),
            (["ops", "calc", "1", "2", "--scale", "2", "--a", "1"], "unknown option"),
            (["ops", "calc", "1", "2", "--scale", "2", "--b", "3"], "duplicate argument"),
            (["ops", "calc", "1", "2", "--scale", "2", "--dry-run", "--no-dry-run"], "duplicate argument"),
            (["ops", "calc", "1", "2", "3", "--scale", "2"], "unexpected positional"),
        ]
        for argv, expected in cases:
            with self.subTest(argv=argv):
                res = self.run_sb(*argv, guest=True)
                self.assertEqual(2, res.returncode, res.stdout)
                self.assertIn(expected, res.stderr)

    def test_bounded_help_output_and_error_messages(self) -> None:
        # Short docstrings exceeding MAX_HELP_ENTRIES hit the entry cap cleanly
        short_lines = [
            f"def cmd_{i:03d}(x: str = 'v') -> str:\n    '''Short doc.'''\n    return x\n"
            for i in range(sb.MAX_HELP_ENTRIES + 12)
        ]
        self.write_tool("bulk_entries/many.py", "\n".join(short_lines))

        entries_help = self.run_sb("bulk_entries", "--help")
        self.assertEqual(0, entries_help.returncode, entries_help.stderr)
        self.assertLessEqual(len(entries_help.stdout.encode("utf-8")), sb.MAX_HELP_BYTES)
        self.assertIn("12 more entries omitted", entries_help.stdout)

        # Long docstrings exceeding MAX_HELP_BYTES hit the UTF-8 byte cap cleanly
        long_lines = [
            f"def cmd_{i:03d}(x: str = 'v') -> str:\n    '''{'A' * 200}'''\n    return x\n"
            for i in range(sb.MAX_HELP_ENTRIES)
        ]
        self.write_tool("bulk_bytes/many.py", "\n".join(long_lines))

        bytes_help = self.run_sb("bulk_bytes", "--help")
        self.assertEqual(0, bytes_help.returncode, bytes_help.stderr)
        self.assertLessEqual(len(bytes_help.stdout.encode("utf-8")), sb.MAX_HELP_BYTES)
        self.assertIn("help truncated", bytes_help.stdout)

        # Oversized stdout + multibyte UTF-8 + oversized exception message
        self.write_tool(
            "loud/noisy.py",
            (
                "def flood() -> str:\n"
                "    '''Emit oversized output.'''\n"
                "    print('λ' * 20000)\n"
                "    return 'tail' * 5000\n"
                "\n"
                "def fail_big() -> str:\n"
                "    '''Raise a huge exception.'''\n"
                "    raise RuntimeError('E' * 20000)\n"
            ),
        )

        out_res = self.run_sb("loud", "flood", guest=True)
        self.assertEqual(0, out_res.returncode, out_res.stderr)
        self.assertLessEqual(len(out_res.stdout.encode("utf-8")), sb.MAX_OUTPUT_BYTES)
        self.assertIn("output truncated", out_res.stdout)

        err_res = self.run_sb("loud", "fail_big", guest=True)
        self.assertEqual(1, err_res.returncode)
        self.assertEqual("", err_res.stdout)
        self.assertLessEqual(len(err_res.stderr.encode("utf-8")), sb.MAX_ERROR_BYTES)
        self.assertIn("error truncated", err_res.stderr)


class TestSbFailClosedValidation(SbSubprocessTestBase):
    def test_invalid_signatures_fail_closed(self) -> None:
        invalid_sources = [
            ("untyped", "def bad(x) -> str:\n    return str(x)\n"),
            ("unsupported_type", "def bad(x: float) -> str:\n    return str(x)\n"),
            ("varargs", "def bad(*args: str) -> str:\n    return ''\n"),
            ("kwargs", "def bad(**kwargs: str) -> str:\n    return ''\n"),
            ("async_fn", "async def bad(x: str) -> str:\n    return x\n"),
            ("decorated", "def dec(f):\n    return f\n@dec\ndef bad(x: str) -> str:\n    return x\n"),
            ("expr_default", "def bad(x: int = 1 + 2) -> int:\n    return x\n"),
            ("none_default", "def bad(x: str = None) -> str:\n    return ''\n"),
            ("bool_for_int", "def bad(x: int = True) -> int:\n    return x\n"),
            ("int_for_bool", "def bad(x: bool = 1) -> bool:\n    return x\n"),
            ("help_param", "def bad(help: bool = False) -> bool:\n    return help\n"),
            (
                "no_prefix_collision",
                "def bad(flag: bool = False, no_flag: bool = False) -> bool:\n    return flag\n",
            ),
            ("syntax_error", "def broken(:\n    pass\n"),
        ]
        for name, source in invalid_sources:
            with self.subTest(case=name):
                case_dir = self.workspace / f"case_{name}"
                case_dir.mkdir()
                case_sb = case_dir / "sb.py"
                shutil.copyfile(SB_SCRIPT, case_sb)
                (case_dir / "tools").mkdir()
                (case_dir / "tools" / "bad.py").write_text(source, encoding="utf-8")

                res = self.run_sb("--help", sb_path=case_sb)
                self.assertEqual(2, res.returncode, f"expected failure for {name}: {res.stdout}")
                self.assertIn("error:", res.stderr)

    def test_ambiguous_commands_fail_closed(self) -> None:
        # Duplicate across files
        self.write_tool("dup/a.py", "def run() -> str:\n    return 'a'\n")
        self.write_tool("dup/b.py", "def run() -> str:\n    return 'b'\n")
        res = self.run_sb("--help")
        self.assertEqual(2, res.returncode)
        self.assertIn("ambiguous command 'dup run'", res.stderr)

        # Duplicate within one file
        shutil.rmtree(self.tools_dir / "dup")
        self.write_tool(
            "same/one.py",
            "def run() -> str:\n    return '1'\n\ndef run() -> str:\n    return '2'\n",
        )
        res2 = self.run_sb("--help")
        self.assertEqual(2, res2.returncode)
        self.assertIn("ambiguous command 'same run'", res2.stderr)

        # Function name colliding with namespace directory
        shutil.rmtree(self.tools_dir / "same")
        self.write_tool("mix/root.py", "def sub() -> str:\n    return 'cmd'\n")
        self.write_tool("mix/sub/inner.py", "def go() -> str:\n    return 'ns'\n")
        res3 = self.run_sb("--help")
        self.assertEqual(2, res3.returncode)
        self.assertIn("ambiguous command 'mix sub'", res3.stderr)

    def test_symlink_and_junction_traversal_rejected(self) -> None:
        outside = self.workspace / "outside.py"
        outside.write_text("def leak() -> str:\n    return 'leaked'\n", encoding="utf-8")
        outside_dir = self.workspace / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "leak.py").write_text(
            "def leak() -> str:\n    return 'leaked'\n", encoding="utf-8"
        )

        # Unit checks guaranteeing symlink/escape rejection paths run on every OS
        tool_file = self.write_tool("ok/hello.py", "def hi() -> str:\n    return 'hi'\n")
        with mock.patch.object(sb, "_is_link_or_junction", return_value=True):
            with self.assertRaisesRegex(sb.ToolboxError, "symlink traversal"):
                sb.discover_commands(self.tools_dir)

        with mock.patch.object(
            sb, "_verify_direct_child", side_effect=sb.ToolboxError("symlink traversal not allowed: ok")
        ):
            with self.assertRaisesRegex(sb.ToolboxError, "symlink traversal"):
                sb.discover_commands(self.tools_dir)

        # Escape via resolved path outside tools_dir is rejected
        with mock.patch.object(Path, "resolve", return_value=outside):
            with self.assertRaisesRegex(sb.ToolboxError, "symlink traversal"):
                sb._verify_direct_child(tool_file, self.tools_dir / "ok", self.tools_dir, "ok/hello.py")

        # Real NTFS junction check on Windows when host policy permits reparse points
        if os.name == "nt":
            import _winapi

            junction = self.tools_dir / "escaped"
            created = False
            try:
                _winapi.CreateJunction(str(outside_dir), str(junction))
                created = True
            except OSError:
                created = False
            if created:
                try:
                    res = self.run_sb("--help")
                    self.assertEqual(2, res.returncode)
                    self.assertIn("symlink traversal", res.stderr)
                finally:
                    os.rmdir(junction)

        # Real POSIX/elevated symlink checks
        if _can_create_symlinks(self.workspace):
            file_link = self.tools_dir / "link.py"
            os.symlink(outside, file_link)
            try:
                res = self.run_sb("--help")
                self.assertEqual(2, res.returncode)
                self.assertIn("symlink traversal", res.stderr)
            finally:
                file_link.unlink()

            dir_link = self.tools_dir / "linked_ns"
            os.symlink(outside_dir, dir_link)
            try:
                res = self.run_sb("--help")
                self.assertEqual(2, res.returncode)
                self.assertIn("symlink traversal", res.stderr)
            finally:
                dir_link.unlink()


class TestShippedDiceExample(unittest.TestCase):
    def run_shipped(self, *args: str, guest: bool = False) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env.pop(sb.GUEST_ENV_VAR, None)
        if guest:
            env[sb.GUEST_ENV_VAR] = sb.GUEST_ENV_VALUE
        return subprocess.run(
            [sys.executable, "-X", "utf8", str(SB_SCRIPT), *args],
            cwd=TOOLBOX_DIR,
            env=env,
            text=True,
            encoding="utf-8",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def test_dice_example_discovery_guard_and_invocation(self) -> None:
        self.assertEqual(0, self.run_shipped("--help").returncode)
        ns_help = self.run_shipped("dice", "--help")
        self.assertEqual(0, ns_help.returncode, ns_help.stderr)
        self.assertIn("roll", ns_help.stdout)

        cmd_help = self.run_shipped("dice", "roll", "--help")
        self.assertEqual(0, cmd_help.returncode, cmd_help.stderr)
        self.assertIn("--sides INT", cmd_help.stdout)
        self.assertIn("--total-only", cmd_help.stdout)

        blocked = self.run_shipped("dice", "roll", "--sides", "6", "--seed", "7", guest=False)
        self.assertEqual(2, blocked.returncode)
        self.assertIn("refusing to execute tool outside a guest sandbox", blocked.stderr)

        rolled = self.run_shipped(
            "dice", "roll", "--sides", "20", "--count", "3", "--seed", "7", guest=True
        )
        self.assertEqual(0, rolled.returncode, rolled.stderr)
        payload = json.loads(rolled.stdout)
        self.assertEqual(20, payload["sides"])
        self.assertEqual(3, payload["count"])
        self.assertEqual(sum(payload["rolls"]), payload["total"])

        total_only = self.run_shipped(
            "dice", "roll", "--sides", "20", "--count", "3", "--seed", "7", "--total-only", guest=True
        )
        self.assertEqual(0, total_only.returncode, total_only.stderr)
        self.assertEqual(str(payload["total"]), total_only.stdout.strip())

        bad_sides = self.run_shipped("dice", "roll", "--sides", "1", guest=True)
        self.assertEqual(1, bad_sides.returncode)
        self.assertIn("sides must be between 2 and 1000", bad_sides.stderr)


if __name__ == "__main__":
    unittest.main()

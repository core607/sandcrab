"""Tests for the Sandcrab toolbox snapshot packager and declarative `when` evaluator."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import package
import sb

TOOLBOX_DIR = Path(__file__).resolve().parent
SHIPPED_TOOLS_DIR = TOOLBOX_DIR / "tools"
PACKAGE_SCRIPT = TOOLBOX_DIR / "package.py"


def _can_create_symlinks(base_dir: Path) -> bool:
    target = base_dir / "_pkg_symlink_target"
    link = base_dir / "_pkg_symlink_link"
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


class TestEvaluateWhen(unittest.TestCase):
    def test_valid_boolean_expressions(self) -> None:
        state = {"a": True, "b": False, "c": True}
        self.assertTrue(package.evaluate_when(True, state))
        self.assertFalse(package.evaluate_when(False, state))
        self.assertTrue(package.evaluate_when({"flag": "a"}, state))
        self.assertFalse(package.evaluate_when({"flag": "b"}, state))
        self.assertTrue(package.evaluate_when({"not": {"flag": "b"}}, state))
        self.assertTrue(
            package.evaluate_when(
                {"all": [{"flag": "a"}, {"any": [{"flag": "b"}, {"flag": "c"}]}]},
                state,
            )
        )
        self.assertFalse(
            package.evaluate_when({"all": [{"flag": "a"}, {"flag": "b"}]}, state)
        )
        self.assertTrue(
            package.evaluate_when({"any": [{"flag": "b"}, {"flag": "a"}]}, state)
        )

    def test_fail_closed_on_unknown_state_and_invalid_conditions(self) -> None:
        state = {"a": True, "b": False}

        # Unknown state fails even in branches that would short-circuit
        with self.assertRaisesRegex(package.PackagingError, "unknown state flag"):
            package.evaluate_when({"all": [{"flag": "b"}, {"flag": "missing"}]}, state)
        with self.assertRaisesRegex(package.PackagingError, "unknown state flag"):
            package.evaluate_when({"any": [{"flag": "a"}, {"flag": "missing"}]}, state)

        # Non-boolean state values rejected
        for bad_val in (1, 0, "true", None, []):
            with self.subTest(bad_val=bad_val):
                with self.assertRaisesRegex(package.PackagingError, "must be a bool"):
                    package.evaluate_when({"flag": "a"}, {"a": bad_val})  # type: ignore[dict-item]

        # Invalid operators, shapes, and bounds
        bad_conditions: list[object] = [
            None,
            1,
            "a",
            [],
            {},
            {"flag": "a", "not": False},
            {"unknown": "a"},
            {"flag": 123},
            {"flag": "1bad"},
            {"all": []},
            {"any": []},
            {"all": {"flag": "a"}},
            {"eval": "1 + 1"},
        ]
        for cond in bad_conditions:
            with self.subTest(cond=cond):
                with self.assertRaises(package.PackagingError):
                    package.evaluate_when(cond, state)

        # Nesting depth limit
        deep: object = {"flag": "a"}
        for _ in range(package.MAX_CONDITION_DEPTH + 2):
            deep = {"not": deep}
        with self.assertRaisesRegex(package.PackagingError, "maximum nesting depth"):
            package.evaluate_when(deep, state)

        # Node count limit
        wide = {"all": [{"flag": "a"} for _ in range(package.MAX_CONDITION_NODES + 2)]}
        with self.assertRaisesRegex(package.PackagingError, "maximum node count"):
            package.evaluate_when(wide, state)


class TestPrepareSnapshot(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.source_tools = self.root / "source_tools"
        self.source_tools.mkdir()

    def write_source(self, rel_path: str, content: str) -> Path:
        path = self.source_tools.joinpath(*rel_path.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        return path

    def test_ambiguous_manifest_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            manifest = Path(temp) / "manifest.json"
            manifest.write_text('{"when":false,"when":true}', encoding="utf-8")
            with self.assertRaises(package.PackagingError):
                package.parse_manifest(manifest, manifest.name)

    def test_reject_output_inside_source_and_invalid_digest(self) -> None:
        from package import PackagingError, prepare_snapshot, verify_snapshot
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as temp:
            root = Path(temp)
            tools = root / "tools"
            tools.mkdir()
            with self.assertRaises(PackagingError):
                prepare_snapshot(tools, tools / "generated", {})
            snapshot = prepare_snapshot(tools, root / "fresh", {})
            self.assertFalse(verify_snapshot(snapshot.root, "sha256:\N{SNOWMAN}"))

    def test_selects_only_visible_bytes_and_hides_manifests_and_unselected_dirs(self) -> None:
        self.write_source(
            "public/ping.py",
            "def ping() -> str:\n    '''Ping.'''\n    return 'pong'\n",
        )
        self.write_source(
            "secret/manifest.json",
            json.dumps({"when": {"all": [{"flag": "allow_secret"}, {"not": {"flag": "locked"}}]}}),
        )
        self.write_source(
            "secret/vault.py",
            "def reveal() -> str:\n    '''Hidden tool.'''\n    return 'top-secret-bytes'\n",
        )
        self.write_source(
            "secret/nested/sub.py",
            "def deep() -> str:\n    '''Nested hidden tool.'''\n    return 'nested-secret'\n",
        )

        # Hidden state: secret directory and bytes must be completely absent
        snap_hidden = self.root / "snap_hidden"
        result_hidden = package.prepare_snapshot(
            self.source_tools,
            snap_hidden,
            {"allow_secret": False, "locked": False},
        )
        self.assertEqual(["sb.py", "tools/public/ping.py"], [f.path for f in result_hidden.files])
        self.assertFalse((snap_hidden / "tools" / "secret").exists())
        self.assertEqual([], list(snap_hidden.rglob("manifest.json")))
        self.assertTrue(package.verify_snapshot(snap_hidden, result_hidden.digest))

        # Visible state: secret files included, manifests still excluded
        snap_visible = self.root / "snap_visible"
        result_visible = package.prepare_snapshot(
            self.source_tools,
            snap_visible,
            {"allow_secret": True, "locked": False},
        )
        self.assertEqual(
            [
                "sb.py",
                "tools/public/ping.py",
                "tools/secret/nested/sub.py",
                "tools/secret/vault.py",
            ],
            [f.path for f in result_visible.files],
        )
        self.assertEqual([], list(snap_visible.rglob("manifest.json")))
        self.assertTrue(package.verify_snapshot(snap_visible, result_visible.digest))
        self.assertNotEqual(result_hidden.digest, result_visible.digest)

    def test_digest_stability_sensitivity_and_tamper_detection(self) -> None:
        self.write_source(
            "alpha/tool.py",
            "def greet(name: str = 'world') -> str:\n    '''Greet.'''\n    return name\n",
        )

        snap1 = self.root / "snap1"
        snap2 = self.root / "snap2"
        r1 = package.prepare_snapshot(self.source_tools, snap1, {})
        r2 = package.prepare_snapshot(self.source_tools, snap2, {})
        self.assertEqual(r1.digest, r2.digest)
        self.assertTrue(r1.digest.startswith("sha256:"))

        # Changing bytes changes digest
        self.write_source(
            "alpha/tool.py",
            "def greet(name: str = 'world!') -> str:\n    '''Greet.'''\n    return name\n",
        )
        snap3 = self.root / "snap3"
        r3 = package.prepare_snapshot(self.source_tools, snap3, {})
        self.assertNotEqual(r1.digest, r3.digest)

        # Renaming file with identical bytes changes digest
        moved_src = self.root / "moved_tools"
        (moved_src / "beta").mkdir(parents=True)
        (moved_src / "beta" / "tool.py").write_bytes(
            (self.source_tools / "alpha" / "tool.py").read_bytes()
        )
        snap4 = self.root / "snap4"
        r4 = package.prepare_snapshot(moved_src, snap4, {})
        self.assertNotEqual(r3.digest, r4.digest)

        # Tampering with snapshot on disk fails verification
        if os.name == "posix":
            os.chmod(snap1 / "tools" / "alpha" / "tool.py", 0o644)
        (snap1 / "tools" / "alpha" / "tool.py").write_text(
            "def greet(name: str = 'tampered') -> str:\n    return name\n",
            encoding="utf-8",
        )
        self.assertFalse(package.verify_snapshot(snap1, r1.digest))

        # Adding an extra file fails verification
        (snap2 / "tools" / "extra.py").write_text("def x() -> str:\n    return 'x'\n", encoding="utf-8")
        self.assertFalse(package.verify_snapshot(snap2, r2.digest))

    def test_fail_closed_validation_leaves_no_partial_snapshot(self) -> None:
        # 1. Invalid manifest in unselected branch still fails preparation
        self.write_source("parent/manifest.json", json.dumps({"when": {"flag": "enabled"}}))
        self.write_source("parent/child/manifest.json", json.dumps({"when": {"flag": "typo_flag"}}))
        self.write_source("parent/child/ok.py", "def ok() -> str:\n    return 'ok'\n")

        out1 = self.root / "out_hidden_bad_manifest"
        with self.assertRaisesRegex(package.PackagingError, "unknown state flag"):
            package.prepare_snapshot(self.source_tools, out1, {"enabled": False})
        self.assertFalse(out1.exists())

        # 2. Extra key in manifest rejected
        self.write_source(
            "parent/child/manifest.json",
            json.dumps({"when": True, "extra": "not-allowed"}),
        )
        out2 = self.root / "out_extra_key"
        with self.assertRaisesRegex(package.PackagingError, "exact key 'when'"):
            package.prepare_snapshot(self.source_tools, out2, {"enabled": True})
        self.assertFalse(out2.exists())

        # 3. Unexpected non-tool file rejected
        self.write_source("parent/child/manifest.json", json.dumps({"when": True}))
        self.write_source("parent/.env", "SECRET=123\n")
        out3 = self.root / "out_unexpected"
        with self.assertRaisesRegex(package.PackagingError, "unexpected non-tool file"):
            package.prepare_snapshot(self.source_tools, out3, {"enabled": True})
        self.assertFalse(out3.exists())
        (self.source_tools / "parent" / ".env").unlink()

        # 4. Selected tool with invalid signature fails without creating output
        self.write_source("parent/bad.py", "def broken(untyped):\n    return untyped\n")
        out4 = self.root / "out_bad_sig"
        with self.assertRaisesRegex(package.PackagingError, "missing type annotation"):
            package.prepare_snapshot(self.source_tools, out4, {"enabled": True})
        self.assertFalse(out4.exists())
        (self.source_tools / "parent" / "bad.py").unlink()

        # 5. Existing output directory rejected (must be fresh)
        existing = self.root / "already_exists"
        existing.mkdir()
        (existing / "keep.txt").write_text("original", encoding="utf-8")
        with self.assertRaisesRegex(package.PackagingError, "already exists"):
            package.prepare_snapshot(self.source_tools, existing, {"enabled": True})
        self.assertEqual("original", (existing / "keep.txt").read_text(encoding="utf-8"))

    def test_symlink_and_junction_rejected_during_packaging(self) -> None:
        self.write_source("ok/run.py", "def go() -> str:\n    return 'go'\n")
        with mock.patch.object(sb, "_is_link_or_junction", return_value=True):
            with self.assertRaisesRegex(package.PackagingError, "symlink"):
                package.prepare_snapshot(self.source_tools, self.root / "out_mock", {})

        outside = self.root / "outside_dir"
        outside.mkdir()
        (outside / "evil.py").write_text("def evil() -> str:\n    return 'x'\n", encoding="utf-8")

        # Escape via resolved path outside source tools root is rejected
        with mock.patch.object(Path, "resolve", return_value=outside):
            with self.assertRaisesRegex(package.PackagingError, "symlink traversal"):
                package._check_direct_child(
                    self.source_tools / "ok",
                    self.source_tools,
                    self.source_tools,
                    "ok",
                )

        if os.name == "nt":
            import _winapi

            junction = self.source_tools / "junc"
            created = False
            try:
                _winapi.CreateJunction(str(outside), str(junction))
                created = True
            except OSError:
                created = False
            if created:
                try:
                    out = self.root / "out_junc"
                    with self.assertRaisesRegex(package.PackagingError, "symlink traversal"):
                        package.prepare_snapshot(self.source_tools, out, {})
                    self.assertFalse(out.exists())
                finally:
                    os.rmdir(junction)

        if _can_create_symlinks(self.root):
            link = self.source_tools / "linked"
            os.symlink(outside, link)
            try:
                out = self.root / "out_link"
                with self.assertRaisesRegex(package.PackagingError, "symlink traversal"):
                    package.prepare_snapshot(self.source_tools, out, {})
                self.assertFalse(out.exists())
            finally:
                link.unlink()

    def test_end_to_end_shipped_dice_snapshot_and_cli(self) -> None:
        # Build snapshot with dice enabled via package.py CLI
        snap_on = self.root / "dice_on"
        cli_on = subprocess.run(
            [
                sys.executable,
                "-X",
                "utf8",
                str(PACKAGE_SCRIPT),
                "--source",
                str(SHIPPED_TOOLS_DIR),
                "--output",
                str(snap_on),
                "--state",
                json.dumps({"dice_enabled": True}),
            ],
            text=True,
            encoding="utf-8",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(0, cli_on.returncode, cli_on.stderr)
        meta_on = json.loads(cli_on.stdout)
        self.assertTrue(package.verify_snapshot(snap_on, meta_on["digest"]))
        self.assertEqual([], list(snap_on.rglob("manifest.json")))

        # Run snapshot's sb.py via subprocess
        env_guest = dict(os.environ)
        env_guest[sb.GUEST_ENV_VAR] = sb.GUEST_ENV_VALUE
        roll = subprocess.run(
            [
                sys.executable,
                "-X",
                "utf8",
                str(snap_on / "sb.py"),
                "dice",
                "roll",
                "--sides",
                "12",
                "--count",
                "2",
                "--seed",
                "42",
            ],
            cwd=snap_on,
            env=env_guest,
            text=True,
            encoding="utf-8",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(0, roll.returncode, roll.stderr)
        rolled = json.loads(roll.stdout)
        self.assertEqual(12, rolled["sides"])
        self.assertEqual(2, rolled["count"])

        # Build snapshot with dice disabled: dice directory absent and command unknown
        snap_off = self.root / "dice_off"
        result_off = package.prepare_snapshot(
            SHIPPED_TOOLS_DIR, snap_off, {"dice_enabled": False}
        )
        self.assertEqual(["sb.py"], [f.path for f in result_off.files])
        self.assertFalse((snap_off / "tools" / "dice").exists())

        help_off = subprocess.run(
            [sys.executable, "-X", "utf8", str(snap_off / "sb.py"), "--help"],
            cwd=snap_off,
            text=True,
            encoding="utf-8",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(0, help_off.returncode, help_off.stderr)
        self.assertIn("(no commands available)", help_off.stdout)

        call_off = subprocess.run(
            [sys.executable, "-X", "utf8", str(snap_off / "sb.py"), "dice", "roll"],
            cwd=snap_off,
            env=env_guest,
            text=True,
            encoding="utf-8",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(2, call_off.returncode)
        self.assertIn("unknown command 'dice'", call_off.stderr)


if __name__ == "__main__":
    unittest.main()

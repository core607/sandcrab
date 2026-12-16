import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class PullRequestSize(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "core.autocrlf", "false")
        self.commit()

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, capture_output=True, check=True)

    def commit(self):
        self.git("-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
                 "commit", "--allow-empty", "-qm", "test: prepare size fixture")

    def check_size(self, *args, status=0):
        script = Path(__file__).with_name("check_pr_size.py").resolve()
        result = subprocess.run([sys.executable, script, *args], cwd=self.root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result.stdout

    def test_whole_branch_and_index_even_after_base_advances(self):
        self.git("branch", "base")
        self.git("checkout", "-qb", "feature")
        for file in ("first.go", "second_test.go"):
            (self.root / file).write_bytes(b"line\n" * 500)
            self.git("add", file)
            self.commit()
        self.git("checkout", "base")
        (self.root / "unrelated").write_bytes(b"base\n" * 2000)
        self.git("add", "unrelated")
        self.commit()
        self.git("checkout", "feature")
        self.assertIn("::warning::1000 review lines", self.check_size("base", "HEAD"))
        (self.root / "style.css").write_bytes(b"extra\n")
        self.git("add", "style.css")
        self.assertIn("::error::1001 review lines", self.check_size("base", "--cached", status=1))
        self.commit()
        self.assertIn("::error::1001 review lines", self.check_size("base", status=1))

    def test_deletions_renames_and_generated_files(self):
        for name in ("gone", "shortened", "old"):
            (self.root / name).write_bytes((name.encode() + b"\n") * 1500)
        self.git("add", ".")
        self.commit()
        (self.root / "gone").unlink()
        (self.root / "shortened").write_bytes(b"shortened\n" * 1001)
        (self.root / "old").rename(self.root / "new name")
        (self.root / "sdk/typescript").mkdir(parents=True)
        (self.root / "sdk/typescript/package-lock.json").write_bytes(b"lock\n" * 2000)
        (self.root / "Cargo.lock").write_bytes(b"hash\n" * 2000)
        (self.root / "photo.png").write_bytes(b"\0\n" * 2000)
        self.git("add", "-A")
        self.assertEqual(self.check_size("HEAD", "--cached").strip(), "500 review lines across 6 files")
        for n in range(20):
            (self.root / str(n)).touch()
        self.git("add", ".")
        self.assertIn("::warning::500 review lines across 26 files", self.check_size("HEAD", "--cached"))

"""Measure a PR against the merge base of the specified revisions."""
import argparse
import subprocess

WARN_LINES = 500
WARN_FILES = 25
MAX_LINES = 1_000
LOCKFILES = {b"Cargo.lock", b"sdk/go/go.sum", b"sdk/typescript/package-lock.json"}


def measure(base, head):
    revisions = [base, head] if head else ["--cached", base]

    def diff(*options):
        return subprocess.check_output([
            "git", "diff", "-z", "--find-renames", "--no-ext-diff", "--no-textconv",
            *options, "--merge-base", *revisions, "--",
        ]).split(b"\0")

    deleted = set(diff("--name-only", "--diff-filter=D"))
    entries = iter(diff("--numstat"))
    files = lines = 0
    for entry in entries:
        if not entry:
            break
        added, removed, path = entry.split(b"\t", 2)
        # With -z, a rename has an empty path followed by both names.
        old, new = (path, path) if path else (next(entries), next(entries))
        files += 1
        if added == b"-" or (old in LOCKFILES and new in LOCKFILES):
            continue
        lines += 1 if new in deleted else int(added) + int(removed)
    return lines, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", help="Fetched PR base")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("head", nargs="?", default="HEAD")
    target.add_argument("--cached", action="store_true", help="Include staged changes")
    args = parser.parse_args()
    lines, files = measure(args.base, None if args.cached else args.head)
    size = f"{lines} review lines across {files} files"
    if lines > MAX_LINES:
        print(f"::error::{size} exceeds {MAX_LINES} lines. Split into independently testable PRs.")
        return 1
    if lines > WARN_LINES or files > WARN_FILES:
        print(f"::warning::{size}. Split separable work or explain why it belongs together.")
    else:
        print(size)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

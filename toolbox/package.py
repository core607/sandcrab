#!/usr/bin/env python3
"""Trusted caller helper to build fresh immutable Sandcrab toolbox snapshots.

Evaluates fail-closed declarative per-directory `manifest.json` `when` checks
over caller-owned boolean state, validates selected Python tool modules via AST
only, copies only `sb.py` and selected `tools/**/*.py` files into a fresh target
directory, and computes a stable SHA-256 digest binding relative paths and bytes.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import hmac
import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

try:
    from . import sb as sb_module
except ImportError:
    import sb as sb_module

MANIFEST_FILENAME = "manifest.json"
DIGEST_VERSION = b"sandcrab-toolbox-snapshot-v1\n"
MAX_MANIFEST_BYTES = 16_384
MAX_CONDITION_DEPTH = 16
MAX_CONDITION_NODES = 64

STATE_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")
DEFAULT_SB_PATH = Path(__file__).resolve().with_name("sb.py")


class PackagingError(Exception):
    """Fail-closed validation, manifest, state, or snapshot error."""


@dataclasses.dataclass(frozen=True)
class SnapshotFile:
    path: str
    size: int
    sha256: str


@dataclasses.dataclass(frozen=True)
class SnapshotResult:
    root: Path
    digest: str
    files: tuple[SnapshotFile, ...]


def validate_state(state: Mapping[str, bool]) -> dict[str, bool]:
    """Validate that caller state is a mapping of valid identifiers to strict bools."""
    if not isinstance(state, Mapping):
        raise PackagingError("state must be a mapping of flag names to booleans")
    validated: dict[str, bool] = {}
    for key, value in state.items():
        if not isinstance(key, str) or not STATE_KEY_RE.fullmatch(key):
            raise PackagingError(f"invalid state key: {key!r}")
        if type(value) is not bool:
            raise PackagingError(
                f"state value for '{key}' must be a bool, got {type(value).__name__}"
            )
        validated[key] = value
    return validated


def evaluate_when(condition: object, state: Mapping[str, bool]) -> bool:
    """Validate and evaluate a bounded declarative `when` condition over boolean state."""
    checked_state = validate_state(state)
    node_count = 0

    def _eval(expr: object, depth: int) -> bool:
        nonlocal node_count
        if depth > MAX_CONDITION_DEPTH:
            raise PackagingError(
                f"condition exceeds maximum nesting depth ({MAX_CONDITION_DEPTH})"
            )
        node_count += 1
        if node_count > MAX_CONDITION_NODES:
            raise PackagingError(
                f"condition exceeds maximum node count ({MAX_CONDITION_NODES})"
            )

        if type(expr) is bool:
            return expr

        if not isinstance(expr, dict) or len(expr) != 1:
            raise PackagingError(
                "condition node must be a bool or single-key object "
                "('flag', 'all', 'any', or 'not')"
            )

        ((op, operand),) = expr.items()
        if op == "flag":
            if not isinstance(operand, str) or not STATE_KEY_RE.fullmatch(operand):
                raise PackagingError(f"invalid flag reference in condition: {operand!r}")
            if operand not in checked_state:
                raise PackagingError(f"unknown state flag in condition: '{operand}'")
            return checked_state[operand]

        if op == "not":
            return not _eval(operand, depth + 1)

        if op in ("all", "any"):
            if not isinstance(operand, list) or not operand:
                raise PackagingError(f"operator '{op}' requires a non-empty list")
            # Evaluate every child so unknown flags or invalid sub-expressions never hide.
            results = [_eval(item, depth + 1) for item in operand]
            return all(results) if op == "all" else any(results)

        raise PackagingError(f"unsupported condition operator: {op!r}")

    return _eval(condition, 1)


def _strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise PackagingError("duplicate field in toolbox JSON")
    return result


def _reject_json_constant(token: str) -> object:
    raise PackagingError(f"invalid JSON constant in manifest: {token!r}")


def parse_manifest(manifest_path: Path, rel_label: str) -> object:
    """Read and strictly validate a per-directory `manifest.json` file."""
    try:
        size = manifest_path.stat(follow_symlinks=False).st_size
    except OSError as exc:
        raise PackagingError(f"cannot stat manifest '{rel_label}': {exc}") from exc
    if size > MAX_MANIFEST_BYTES:
        raise PackagingError(
            f"manifest '{rel_label}' exceeds maximum size ({MAX_MANIFEST_BYTES} bytes)"
        )
    try:
        raw = manifest_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PackagingError(f"cannot read UTF-8 manifest '{rel_label}': {exc}") from exc
    try:
        data = json.loads(raw, parse_constant=_reject_json_constant, object_pairs_hook=_strict_object)
    except json.JSONDecodeError as exc:
        raise PackagingError(f"invalid JSON in manifest '{rel_label}': {exc.msg}") from exc
    if not isinstance(data, dict) or set(data.keys()) != {"when"}:
        raise PackagingError(
            f"manifest '{rel_label}' must be a JSON object with exact key 'when'"
        )
    return data["when"]


def _validate_rel_posix_path(rel_path: str) -> None:
    if not rel_path or "\0" in rel_path or "\\" in rel_path or rel_path.startswith("/"):
        raise PackagingError(f"invalid snapshot relative path: {rel_path!r}")
    parts = rel_path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise PackagingError(f"invalid snapshot relative path: {rel_path!r}")


def compute_digest(entries: Sequence[tuple[str, bytes]]) -> str:
    """Compute a stable SHA-256 digest binding normalized POSIX names and exact bytes."""
    seen: set[str] = set()
    normalized: list[tuple[str, bytes]] = []
    for rel_path, raw_bytes in entries:
        _validate_rel_posix_path(rel_path)
        if rel_path in seen:
            raise PackagingError(f"duplicate snapshot path: '{rel_path}'")
        seen.add(rel_path)
        normalized.append((rel_path, raw_bytes))

    normalized.sort(key=lambda item: item[0])
    hasher = hashlib.sha256(DIGEST_VERSION)
    for rel_path, raw_bytes in normalized:
        path_bytes = rel_path.encode("utf-8")
        file_digest = hashlib.sha256(raw_bytes).digest()
        hasher.update(f"file {len(path_bytes)} ".encode("ascii"))
        hasher.update(path_bytes)
        hasher.update(b"\0")
        hasher.update(f"{len(raw_bytes)} ".encode("ascii"))
        hasher.update(file_digest)
        hasher.update(b"\n")
    return f"sha256:{hasher.hexdigest()}"


def _check_direct_child(
    entry_path: Path, parent_resolved: Path, root_resolved: Path, label: str
) -> Path:
    if sb_module._is_link_or_junction(entry_path):
        raise PackagingError(f"symlink traversal not allowed: {label}")
    try:
        resolved = entry_path.resolve(strict=True)
    except OSError as exc:
        raise PackagingError(f"cannot resolve path '{label}': {exc}") from exc
    if resolved != parent_resolved / entry_path.name or not resolved.is_relative_to(root_resolved):
        raise PackagingError(f"symlink traversal not allowed: {label}")
    return resolved


def _validate_selected_ast(selected_tools: Sequence[tuple[str, bytes]]) -> None:
    """Validate selected tool `.py` files via AST without writing or importing anything."""
    root = sb_module.NamespaceNode(path=())
    for rel_posix, raw_bytes in selected_tools:
        parts = tuple(rel_posix.split("/"))
        filename = parts[-1]
        namespace = parts[:-1]
        stem = filename[:-3]
        if stem.startswith("_"):
            continue

        node = root
        for part in namespace:
            node = node.namespaces.setdefault(
                part, sb_module.NamespaceNode(path=(*node.path, part))
            )

        try:
            source = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PackagingError(
                f"selected tool '{rel_posix}' is not valid UTF-8: {exc}"
            ) from exc

        try:
            commands = sb_module.parse_tool_source(
                source,
                namespace=namespace,
                file_path=Path(rel_posix),
                rel_path=rel_posix,
            )
        except sb_module.ToolboxError as exc:
            raise PackagingError(str(exc)) from exc

        for cmd in commands:
            existing = node.commands.get(cmd.name)
            if existing is not None:
                cmd_label = " ".join(cmd.command_path)
                raise PackagingError(
                    f"ambiguous command '{cmd_label}': defined in both "
                    f"'{existing.rel_path}' and '{cmd.rel_path}'"
                )
            node.commands[cmd.name] = cmd

    try:
        sb_module._validate_no_collisions_and_prune(root)
    except sb_module.ToolboxError as exc:
        raise PackagingError(str(exc)) from exc


def prepare_snapshot(
    source_tools_dir: Path,
    output_dir: Path,
    state: Mapping[str, bool],
    *,
    sb_path: Path | None = None,
) -> SnapshotResult:
    """Select visible tools into a fresh immutable snapshot directory.

    Validates caller state, every manifest in `source_tools_dir`, path safety,
    and selected tool ASTs before creating `output_dir`. Hidden directories and
    all `manifest.json` files are absent from the snapshot.
    """
    checked_state = validate_state(state)
    source_sb = DEFAULT_SB_PATH if sb_path is None else Path(sb_path)

    if sb_module._is_link_or_junction(source_sb):
        raise PackagingError(f"sb entry file must not be a symlink: {source_sb}")
    if not source_sb.is_file():
        raise PackagingError(f"sb entry file not found: {source_sb}")
    try:
        sb_bytes = source_sb.read_bytes()
    except OSError as exc:
        raise PackagingError(f"cannot read sb entry file '{source_sb}': {exc}") from exc

    source_tools = Path(source_tools_dir)
    if sb_module._is_link_or_junction(source_tools):
        raise PackagingError("symlink traversal not allowed: source tools directory")
    if not source_tools.exists():
        raise PackagingError(f"source tools directory not found: {source_tools}")
    if not source_tools.is_dir():
        raise PackagingError(f"source tools path is not a directory: {source_tools}")
    source_root_resolved = source_tools.resolve(strict=True)
    if source_root_resolved != source_tools.parent.resolve(strict=True) / source_tools.name:
        raise PackagingError("symlink traversal not allowed: source tools directory")

    target_dir = Path(output_dir)
    if target_dir.resolve().is_relative_to(source_root_resolved):
        raise PackagingError("snapshot output must be outside the source tools directory")
    if target_dir.exists() or target_dir.is_symlink():
        raise PackagingError(
            f"output directory already exists; snapshot target must be fresh: {target_dir}"
        )

    selected_tools: list[tuple[str, bytes]] = []
    file_count = 0

    def walk(
        current_dir: Path,
        current_resolved: Path,
        rel_parts: tuple[str, ...],
        parent_selected: bool,
        depth: int,
    ) -> None:
        nonlocal file_count
        try:
            entries = sorted(os.scandir(current_dir), key=lambda e: e.name)
        except OSError as exc:
            raise PackagingError(f"cannot read directory '{current_dir}': {exc}") from exc

        manifest_resolved: Path | None = None
        dirs: list[tuple[str, Path, Path, tuple[str, ...]]] = []
        py_files: list[tuple[str, Path, str]] = []

        for entry in entries:
            child_parts = (*rel_parts, entry.name)
            rel_posix = "/".join(child_parts)
            entry_path = Path(entry.path)
            if entry.is_symlink():
                raise PackagingError(f"symlink traversal not allowed: {rel_posix}")
            entry_resolved = _check_direct_child(
                entry_path, current_resolved, source_root_resolved, rel_posix
            )

            if entry.is_dir(follow_symlinks=False):
                if entry.name == "__pycache__":
                    continue
                if not sb_module.NAMESPACE_RE.match(entry.name):
                    raise PackagingError(f"invalid namespace directory name: {rel_posix}")
                if depth + 1 > sb_module.MAX_DEPTH:
                    raise PackagingError(
                        f"source tools exceed maximum depth ({sb_module.MAX_DEPTH}): {rel_posix}"
                    )
                dirs.append((entry.name, entry_path, entry_resolved, child_parts))
            elif entry.is_file(follow_symlinks=False):
                if entry.name == MANIFEST_FILENAME:
                    manifest_resolved = entry_resolved
                    continue
                if entry.name.endswith(".py"):
                    file_count += 1
                    if file_count > sb_module.MAX_TOOL_FILES:
                        raise PackagingError(
                            f"source tools exceed maximum file count ({sb_module.MAX_TOOL_FILES})"
                        )
                    try:
                        size = entry.stat(follow_symlinks=False).st_size
                    except OSError as exc:
                        raise PackagingError(f"cannot stat '{rel_posix}': {exc}") from exc
                    if size > sb_module.MAX_TOOL_FILE_BYTES:
                        raise PackagingError(
                            f"tool file exceeds maximum size ({sb_module.MAX_TOOL_FILE_BYTES} bytes): {rel_posix}"
                        )
                    py_files.append((rel_posix, entry_resolved, entry.name))
                    continue
                raise PackagingError(
                    f"unexpected non-tool file in source tools directory: {rel_posix}"
                )
            else:
                raise PackagingError(f"unsupported special file in source tools: {rel_posix}")

        own_selected = True
        if manifest_resolved is not None:
            manifest_label = "/".join((*rel_parts, MANIFEST_FILENAME))
            condition = parse_manifest(manifest_resolved, manifest_label)
            own_selected = evaluate_when(condition, checked_state)

        effective_selected = parent_selected and own_selected
        if effective_selected:
            for rel_posix, resolved_file, _ in py_files:
                try:
                    raw_bytes = resolved_file.read_bytes()
                except OSError as exc:
                    raise PackagingError(f"cannot read tool file '{rel_posix}': {exc}") from exc
                selected_tools.append((rel_posix, raw_bytes))

        for _, child_path, child_resolved, child_parts in dirs:
            walk(child_path, child_resolved, child_parts, effective_selected, depth + 1)

    walk(source_tools, source_root_resolved, (), True, 0)
    _validate_selected_ast(selected_tools)

    snapshot_entries: list[tuple[str, bytes]] = [("sb.py", sb_bytes)]
    for rel_posix, raw_bytes in sorted(selected_tools, key=lambda item: item[0]):
        snapshot_entries.append((f"tools/{rel_posix}", raw_bytes))

    digest = compute_digest(snapshot_entries)
    file_records = tuple(
        SnapshotFile(
            path=rel_path,
            size=len(raw_bytes),
            sha256=hashlib.sha256(raw_bytes).hexdigest(),
        )
        for rel_path, raw_bytes in snapshot_entries
    )

    target_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    (target_dir / "tools").mkdir(exist_ok=False)
    for rel_path, raw_bytes in snapshot_entries:
        dest = target_dir.joinpath(*rel_path.split("/"))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw_bytes)
        if os.name == "posix":
            os.chmod(dest, 0o555 if rel_path == "sb.py" else 0o444)

    return SnapshotResult(root=target_dir.resolve(), digest=digest, files=file_records)


def compute_snapshot_digest(snapshot_dir: Path) -> str:
    """Recompute the digest of a snapshot directory on disk without following symlinks."""
    root = Path(snapshot_dir)
    if sb_module._is_link_or_junction(root):
        raise PackagingError("symlink traversal not allowed: snapshot root")
    if not root.is_dir():
        raise PackagingError(f"snapshot directory not found: {root}")
    root_resolved = root.resolve(strict=True)
    if root_resolved != root.parent.resolve(strict=True) / root.name:
        raise PackagingError("symlink traversal not allowed: snapshot root")

    entries: list[tuple[str, bytes]] = []

    def walk(current_dir: Path, current_resolved: Path, rel_parts: tuple[str, ...]) -> None:
        try:
            children = sorted(os.scandir(current_dir), key=lambda e: e.name)
        except OSError as exc:
            raise PackagingError(f"cannot read snapshot directory '{current_dir}': {exc}") from exc
        for entry in children:
            child_parts = (*rel_parts, entry.name)
            rel_posix = "/".join(child_parts)
            entry_path = Path(entry.path)
            if entry.is_symlink():
                raise PackagingError(f"symlink traversal not allowed in snapshot: {rel_posix}")
            entry_resolved = _check_direct_child(
                entry_path, current_resolved, root_resolved, rel_posix
            )
            if entry.is_dir(follow_symlinks=False):
                walk(entry_path, entry_resolved, child_parts)
            elif entry.is_file(follow_symlinks=False):
                try:
                    entries.append((rel_posix, entry_resolved.read_bytes()))
                except OSError as exc:
                    raise PackagingError(f"cannot read snapshot file '{rel_posix}': {exc}") from exc
            else:
                raise PackagingError(f"unsupported special file in snapshot: {rel_posix}")

    walk(root, root_resolved, ())
    if not any(path == "sb.py" for path, _ in entries):
        raise PackagingError("snapshot missing required 'sb.py'")
    tools_dir = root / "tools"
    if not tools_dir.is_dir() or sb_module._is_link_or_junction(tools_dir):
        raise PackagingError("snapshot missing required 'tools' directory")
    return compute_digest(entries)


def verify_snapshot(snapshot_dir: Path, expected_digest: str) -> bool:
    """Return True only when `snapshot_dir` is structurally valid and matches `expected_digest`."""
    if not isinstance(expected_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_digest):
        return False
    try:
        actual = compute_snapshot_digest(snapshot_dir)
    except PackagingError:
        return False
    return hmac.compare_digest(actual, expected_digest)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="package.py",
        description="Build a fresh immutable Sandcrab toolbox snapshot from declarative manifests.",
    )
    parser.add_argument("--source", required=True, help="Source tools directory containing *.py and manifest.json")
    parser.add_argument("--output", required=True, help="Fresh target snapshot directory (must not exist)")
    parser.add_argument("--state", required=True, help="JSON object mapping flag names to booleans")
    parser.add_argument("--sb", default=None, help="Optional path to sb.py entry point")
    args = parser.parse_args(argv)

    try:
        raw_state = json.loads(args.state, parse_constant=_reject_json_constant, object_pairs_hook=_strict_object)
        if not isinstance(raw_state, dict):
            raise PackagingError("--state must be a JSON object")
        result = prepare_snapshot(
            Path(args.source),
            Path(args.output),
            raw_state,
            sb_path=Path(args.sb) if args.sb else None,
        )
    except (json.JSONDecodeError, PackagingError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    payload = {
        "digest": result.digest,
        "files": [dataclasses.asdict(item) for item in result.files],
        "root": str(result.root),
    }
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Sandcrab optional toolbox guest entry point (`sb`).

Discovers nested Python commands under `tools/**/*.py` relative to this file
using AST parsing only. Tool invocation requires explicit guest opt-in via
`SANDCRAB_TOOLBOX_GUEST=1` and loads only the selected tool module.
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import importlib.util
import inspect
import io
import json
import os
import re
import sys
from pathlib import Path
from typing import Literal

GUEST_ENV_VAR = "SANDCRAB_TOOLBOX_GUEST"
GUEST_ENV_VALUE = "1"

MAX_DEPTH = 8
MAX_TOOL_FILES = 256
MAX_TOOL_FILE_BYTES = 262_144
MAX_DOC_LINE_CHARS = 120
MAX_HELP_ENTRIES = 64
MAX_HELP_BYTES = 8_192
MAX_OUTPUT_BYTES = 16_384
MAX_ERROR_BYTES = 4_096

SUPPORTED_TYPES = frozenset({"str", "int", "bool"})
NAMESPACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
INT_RE = re.compile(r"^[+-]?[0-9]+$")
NEG_INT_RE = re.compile(r"^-[0-9]+$")

ParamType = Literal["str", "int", "bool"]
ParamKind = Literal["posonly", "positional_or_keyword", "kwonly"]


class ToolboxError(Exception):
    """Discovery, validation, or path-safety failure."""


class CliUsageError(Exception):
    """Command resolution or argument parsing error."""


class GuestGuardError(Exception):
    """Attempt to execute a tool without explicit guest opt-in."""


@dataclasses.dataclass(frozen=True)
class ParamSpec:
    name: str
    type_name: ParamType
    kind: ParamKind
    has_default: bool
    default: str | int | bool | None = None

    @property
    def is_positional(self) -> bool:
        return self.kind == "posonly" or (
            self.kind == "positional_or_keyword" and not self.has_default
        )

    @property
    def accepts_flag(self) -> bool:
        return self.kind in ("positional_or_keyword", "kwonly")

    @property
    def flag_name(self) -> str:
        return "--" + self.name.replace("_", "-")

    @property
    def alt_flag_name(self) -> str:
        return "--" + self.name

    @property
    def no_flag_name(self) -> str:
        return "--no-" + self.name.replace("_", "-")

    @property
    def alt_no_flag_name(self) -> str:
        return "--no_" + self.name


@dataclasses.dataclass(frozen=True)
class CommandSpec:
    namespace: tuple[str, ...]
    name: str
    file_path: Path
    rel_path: str
    summary: str
    params: tuple[ParamSpec, ...]

    @property
    def command_path(self) -> tuple[str, ...]:
        return (*self.namespace, self.name)


@dataclasses.dataclass
class NamespaceNode:
    path: tuple[str, ...]
    namespaces: dict[str, NamespaceNode] = dataclasses.field(default_factory=dict)
    commands: dict[str, CommandSpec] = dataclasses.field(default_factory=dict)

    def has_any_commands(self) -> bool:
        return bool(self.commands) or any(
            child.has_any_commands() for child in self.namespaces.values()
        )

    def total_commands(self) -> int:
        return len(self.commands) + sum(
            child.total_commands() for child in self.namespaces.values()
        )


class _BoundedTextWriter(io.TextIOBase):
    """Captures text up to a strict UTF-8 byte ceiling without buffering unbounded output."""

    def __init__(self, max_bytes: int) -> None:
        self._max_bytes = max_bytes
        self._chunks: list[bytes] = []
        self._size = 0
        self.truncated = False

    def writable(self) -> bool:
        return True

    def write(self, s: str) -> int:
        if not isinstance(s, str):
            raise TypeError(f"write() argument must be str, not {type(s).__name__}")
        raw = s.encode("utf-8")
        if self._size >= self._max_bytes:
            if raw:
                self.truncated = True
            return len(s)
        remaining = self._max_bytes - self._size
        if len(raw) <= remaining:
            self._chunks.append(raw)
            self._size += len(raw)
        else:
            self._chunks.append(raw[:remaining])
            self._size = self._max_bytes
            self.truncated = True
        return len(s)

    def flush(self) -> None:
        return None

    def getvalue_bytes(self) -> bytes:
        return b"".join(self._chunks)


def _truncate_utf8(text: str, max_bytes: int, notice: str) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    notice_bytes = notice.encode("utf-8")
    if len(notice_bytes) >= max_bytes:
        return notice_bytes[:max_bytes].decode("utf-8", errors="ignore")
    budget = max_bytes - len(notice_bytes)
    prefix = raw[:budget].decode("utf-8", errors="ignore")
    return prefix + notice


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction) and is_junction():
        return True
    return False


def _verify_direct_child(entry_path: Path, parent_resolved: Path, root_resolved: Path, label: str) -> Path:
    if _is_link_or_junction(entry_path):
        raise ToolboxError(f"symlink traversal not allowed: {label}")
    try:
        resolved = entry_path.resolve(strict=True)
    except OSError as exc:
        raise ToolboxError(f"cannot resolve path '{label}': {exc}") from exc
    if resolved != parent_resolved / entry_path.name or not resolved.is_relative_to(root_resolved):
        raise ToolboxError(f"symlink traversal not allowed: {label}")
    return resolved


def _format_doc_first_line(doc: str | None) -> str:
    if not doc:
        return ""
    for line in doc.splitlines():
        cleaned = " ".join(line.strip().split())
        if cleaned:
            if len(cleaned) > MAX_DOC_LINE_CHARS:
                return cleaned[: MAX_DOC_LINE_CHARS - 3].rstrip() + "..."
            return cleaned
    return ""


def _parse_type_annotation(annotation: ast.expr | None, context: str) -> ParamType:
    if annotation is None:
        raise ToolboxError(f"{context}: missing type annotation (expected str, int, or bool)")
    if isinstance(annotation, ast.Name) and annotation.id in SUPPORTED_TYPES:
        return annotation.id  # type: ignore[return-value]
    raise ToolboxError(f"{context}: unsupported type annotation (expected str, int, or bool)")


def _parse_literal_default(
    expr: ast.expr, expected_type: ParamType, context: str
) -> str | int | bool:
    if expected_type == "str":
        if isinstance(expr, ast.Constant) and type(expr.value) is str:
            return expr.value
        raise ToolboxError(f"{context}: default value must be a str literal")
    if expected_type == "bool":
        if isinstance(expr, ast.Constant) and type(expr.value) is bool:
            return expr.value
        raise ToolboxError(f"{context}: default value must be a bool literal")
    if expected_type == "int":
        if isinstance(expr, ast.Constant) and type(expr.value) is int:
            return expr.value
        if (
            isinstance(expr, ast.UnaryOp)
            and isinstance(expr.op, (ast.UAdd, ast.USub))
            and isinstance(expr.operand, ast.Constant)
            and type(expr.operand.value) is int
        ):
            value = expr.operand.value
            return value if isinstance(expr.op, ast.UAdd) else -value
        raise ToolboxError(f"{context}: default value must be an int literal")
    raise ToolboxError(f"{context}: unsupported parameter type '{expected_type}'")


def _parse_signature(node: ast.FunctionDef, rel_path: str) -> tuple[ParamSpec, ...]:
    fn_ctx = f"{rel_path}:{node.name}"
    if node.decorator_list:
        raise ToolboxError(f"{fn_ctx}: decorated functions are not supported")
    args = node.args
    if args.vararg is not None:
        raise ToolboxError(f"{fn_ctx}: *args is not supported")
    if args.kwarg is not None:
        raise ToolboxError(f"{fn_ctx}: **kwargs is not supported")

    params: list[ParamSpec] = []
    pos_and_reg = list(args.posonlyargs) + list(args.args)
    defaults = list(args.defaults)
    default_offset = len(pos_and_reg) - len(defaults)
    posonly_count = len(args.posonlyargs)

    for idx, arg in enumerate(pos_and_reg):
        p_ctx = f"{fn_ctx}({arg.arg})"
        kind: ParamKind = "posonly" if idx < posonly_count else "positional_or_keyword"
        type_name = _parse_type_annotation(arg.annotation, p_ctx)
        if idx >= default_offset:
            default_val = _parse_literal_default(
                defaults[idx - default_offset], type_name, p_ctx
            )
            params.append(
                ParamSpec(
                    name=arg.arg,
                    type_name=type_name,
                    kind=kind,
                    has_default=True,
                    default=default_val,
                )
            )
        else:
            params.append(
                ParamSpec(
                    name=arg.arg,
                    type_name=type_name,
                    kind=kind,
                    has_default=False,
                )
            )

    for arg, default_node in zip(args.kwonlyargs, args.kw_defaults):
        p_ctx = f"{fn_ctx}({arg.arg})"
        type_name = _parse_type_annotation(arg.annotation, p_ctx)
        if default_node is not None:
            default_val = _parse_literal_default(default_node, type_name, p_ctx)
            params.append(
                ParamSpec(
                    name=arg.arg,
                    type_name=type_name,
                    kind="kwonly",
                    has_default=True,
                    default=default_val,
                )
            )
        else:
            params.append(
                ParamSpec(
                    name=arg.arg,
                    type_name=type_name,
                    kind="kwonly",
                    has_default=False,
                )
            )

    seen_flags: dict[str, str] = {}
    for param in params:
        if not param.accepts_flag:
            continue
        if param.name == "help":
            raise ToolboxError(f"{fn_ctx}: parameter name 'help' conflicts with --help")
        flag_names = [param.flag_name, param.alt_flag_name]
        if param.type_name == "bool":
            flag_names.extend([param.no_flag_name, param.alt_no_flag_name])
        for flag in dict.fromkeys(flag_names):
            owner = seen_flags.get(flag)
            if owner is not None and owner != param.name:
                raise ToolboxError(
                    f"{fn_ctx}: option '{flag}' is ambiguous between '{owner}' and '{param.name}'"
                )
            seen_flags[flag] = param.name

    return tuple(params)


def parse_tool_source(
    source: str,
    *,
    namespace: tuple[str, ...],
    file_path: Path,
    rel_path: str,
) -> list[CommandSpec]:
    """Parse one tool module via AST without importing or executing it."""
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        raise ToolboxError(
            f"{rel_path}:{exc.lineno or 1}: syntax error: {exc.msg}"
        ) from exc

    commands: list[CommandSpec] = []
    seen_in_file: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.AsyncFunctionDef):
            if not node.name.startswith("_"):
                raise ToolboxError(
                    f"{rel_path}:{node.name}: async functions are not supported"
                )
            continue
        if not isinstance(node, ast.FunctionDef):
            continue
        if node.name.startswith("_"):
            continue
        if node.name in seen_in_file:
            cmd_label = " ".join((*namespace, node.name))
            raise ToolboxError(
                f"ambiguous command '{cmd_label}': redefined in '{rel_path}'"
            )
        seen_in_file.add(node.name)
        params = _parse_signature(node, rel_path)
        summary = _format_doc_first_line(ast.get_docstring(node))
        commands.append(
            CommandSpec(
                namespace=namespace,
                name=node.name,
                file_path=file_path,
                rel_path=rel_path,
                summary=summary,
                params=params,
            )
        )
    return commands


def _validate_no_collisions_and_prune(node: NamespaceNode) -> None:
    for name in sorted(node.commands):
        if name in node.namespaces:
            cmd_label = " ".join((*node.path, name))
            raise ToolboxError(
                f"ambiguous command '{cmd_label}': matches both a function and a namespace directory"
            )
    empty_children: list[str] = []
    for child_name, child in sorted(node.namespaces.items()):
        _validate_no_collisions_and_prune(child)
        if not child.has_any_commands():
            empty_children.append(child_name)
    for child_name in empty_children:
        del node.namespaces[child_name]


def discover_commands(tools_dir: Path) -> NamespaceNode:
    """Walk `tools_dir` without following symlinks and parse tool ASTs only."""
    if _is_link_or_junction(tools_dir):
        raise ToolboxError("symlink traversal not allowed: tools")
    if not tools_dir.exists():
        raise ToolboxError(f"tools directory not found: {tools_dir}")
    if not tools_dir.is_dir():
        raise ToolboxError(f"tools path is not a directory: {tools_dir}")

    parent_resolved = tools_dir.parent.resolve(strict=True)
    tools_root_resolved = tools_dir.resolve(strict=True)
    if tools_root_resolved != parent_resolved / tools_dir.name:
        raise ToolboxError("symlink traversal not allowed: tools")

    root = NamespaceNode(path=())
    file_count = 0

    def walk(current_dir: Path, current_resolved: Path, node: NamespaceNode, depth: int) -> None:
        nonlocal file_count
        try:
            entries = sorted(os.scandir(current_dir), key=lambda e: e.name)
        except OSError as exc:
            raise ToolboxError(f"cannot read directory '{current_dir}': {exc}") from exc

        for entry in entries:
            rel_parts = (*node.path, entry.name)
            rel_posix = "/".join(rel_parts)
            entry_path = Path(entry.path)
            if entry.is_symlink():
                raise ToolboxError(f"symlink traversal not allowed: {rel_posix}")
            entry_resolved = _verify_direct_child(
                entry_path, current_resolved, tools_root_resolved, rel_posix
            )

            if entry.is_dir(follow_symlinks=False):
                if entry.name == "__pycache__":
                    continue
                if not NAMESPACE_RE.match(entry.name):
                    raise ToolboxError(f"invalid namespace directory name: {rel_posix}")
                if depth + 1 > MAX_DEPTH:
                    raise ToolboxError(
                        f"tools directory exceeds maximum depth ({MAX_DEPTH}): {rel_posix}"
                    )
                child = NamespaceNode(path=rel_parts)
                node.namespaces[entry.name] = child
                walk(entry_path, entry_resolved, child, depth + 1)
            elif entry.is_file(follow_symlinks=False):
                if not entry.name.endswith(".py"):
                    continue
                stem = entry.name[:-3]
                if stem.startswith("_"):
                    continue
                file_count += 1
                if file_count > MAX_TOOL_FILES:
                    raise ToolboxError(
                        f"tools directory exceeds maximum file count ({MAX_TOOL_FILES})"
                    )
                try:
                    size = entry.stat(follow_symlinks=False).st_size
                except OSError as exc:
                    raise ToolboxError(f"cannot stat '{rel_posix}': {exc}") from exc
                if size > MAX_TOOL_FILE_BYTES:
                    raise ToolboxError(
                        f"tool file exceeds maximum size ({MAX_TOOL_FILE_BYTES} bytes): {rel_posix}"
                    )
                try:
                    source = entry_resolved.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    raise ToolboxError(f"cannot read UTF-8 tool file '{rel_posix}': {exc}") from exc
                for cmd in parse_tool_source(
                    source,
                    namespace=node.path,
                    file_path=entry_resolved,
                    rel_path=rel_posix,
                ):
                    existing = node.commands.get(cmd.name)
                    if existing is not None:
                        cmd_label = " ".join(cmd.command_path)
                        raise ToolboxError(
                            f"ambiguous command '{cmd_label}': defined in both "
                            f"'{existing.rel_path}' and '{cmd.rel_path}'"
                        )
                    node.commands[cmd.name] = cmd
            else:
                raise ToolboxError(f"unsupported special file in tools tree: {rel_posix}")

    walk(tools_dir, tools_root_resolved, root, 0)
    _validate_no_collisions_and_prune(root)
    return root


def _format_default(value: str | int | bool | None) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return json.dumps(value)
    return str(value)


def format_namespace_help(node: NamespaceNode) -> str:
    prefix = "sb" if not node.path else "sb " + " ".join(node.path)
    lines = [f"usage: {prefix} <command> [args...]"]

    entries: list[tuple[str, str, str]] = []
    for ns_name in sorted(node.namespaces):
        child = node.namespaces[ns_name]
        cmd_count = child.total_commands()
        noun = "command" if cmd_count == 1 else "commands"
        entries.append(("namespace", ns_name, f"{cmd_count} {noun}"))
    for cmd_name in sorted(node.commands):
        cmd = node.commands[cmd_name]
        entries.append(("command", cmd_name, cmd.summary))

    if not entries:
        lines.append("")
        lines.append("(no commands available)")
        lines.append("")
        lines.append("options:")
        lines.append("  -h, --help  Show this help message and exit.")
        return _truncate_utf8(
            "\n".join(lines) + "\n",
            MAX_HELP_BYTES,
            f"\n[help truncated to {MAX_HELP_BYTES} bytes]\n",
        )

    omitted = max(0, len(entries) - MAX_HELP_ENTRIES)
    shown = entries[:MAX_HELP_ENTRIES]
    ns_rows = [(name, desc) for kind, name, desc in shown if kind == "namespace"]
    cmd_rows = [(name, desc) for kind, name, desc in shown if kind == "command"]
    col_width = min(28, max((len(name) for _, name, _ in shown), default=8))

    if ns_rows:
        lines.append("")
        lines.append("namespaces:")
        for name, desc in ns_rows:
            lines.append(f"  {name:<{col_width}}  {desc}")

    if cmd_rows:
        lines.append("")
        lines.append("commands:")
        for name, desc in cmd_rows:
            if desc:
                lines.append(f"  {name:<{col_width}}  {desc}")
            else:
                lines.append(f"  {name}")

    if omitted:
        lines.append("")
        lines.append(f"... ({omitted} more entries omitted; narrow your namespace)")

    lines.append("")
    lines.append("options:")
    lines.append("  -h, --help  Show this help message and exit.")
    lines.append("")
    lines.append(f"Run '{prefix} <name> --help' for details.")

    return _truncate_utf8(
        "\n".join(lines) + "\n",
        MAX_HELP_BYTES,
        f"\n[help truncated to {MAX_HELP_BYTES} bytes]\n",
    )


def format_command_help(cmd: CommandSpec) -> str:
    prefix = "sb " + " ".join(cmd.command_path)
    usage_parts = [prefix]
    pos_params = [p for p in cmd.params if p.is_positional]
    opt_params = [p for p in cmd.params if not p.is_positional]

    for p in pos_params:
        usage_parts.append(f"[{p.name}]" if p.has_default else f"<{p.name}>")
    for p in opt_params:
        if p.type_name == "bool":
            spec = f"{p.flag_name} | {p.no_flag_name}"
        else:
            spec = f"{p.flag_name} {p.type_name.upper()}"
        usage_parts.append(f"[{spec}]" if p.has_default else spec)

    lines = [f"usage: {' '.join(usage_parts)}"]
    if cmd.summary:
        lines.append("")
        lines.append(cmd.summary)

    if pos_params:
        lines.append("")
        lines.append("arguments:")
        for p in pos_params:
            if p.has_default:
                detail = f"{p.type_name}, default: {_format_default(p.default)}"
            else:
                detail = f"{p.type_name}, required"
            if p.accepts_flag:
                detail += f"; or {p.flag_name}"
            lines.append(f"  {p.name:<20}  ({detail})")

    lines.append("")
    lines.append("options:")
    for p in opt_params:
        if p.type_name == "bool":
            flag_col = f"{p.flag_name}, {p.no_flag_name}"
        else:
            flag_col = f"{p.flag_name} {p.type_name.upper()}"
        if p.has_default:
            detail = f"{p.type_name}, default: {_format_default(p.default)}"
        else:
            detail = f"{p.type_name}, required"
        lines.append(f"  {flag_col:<28}  ({detail})")
    lines.append(f"  {'-h, --help':<28}  Show this help message and exit.")

    return _truncate_utf8(
        "\n".join(lines) + "\n",
        MAX_HELP_BYTES,
        f"\n[help truncated to {MAX_HELP_BYTES} bytes]\n",
    )


def _coerce_bool(raw: str, label: str) -> bool:
    lowered = raw.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    raise CliUsageError(f"invalid bool value for '{label}': {raw!r} (expected true or false)")


def _coerce_int(raw: str, label: str) -> int:
    if not INT_RE.match(raw):
        raise CliUsageError(f"invalid int value for '{label}': {raw!r}")
    try:
        return int(raw, 10)
    except ValueError as exc:
        raise CliUsageError(f"invalid int value for '{label}': {raw!r}") from exc


def _coerce_value(raw: str, type_name: ParamType, label: str) -> str | int | bool:
    if type_name == "str":
        return raw
    if type_name == "int":
        return _coerce_int(raw, label)
    if type_name == "bool":
        return _coerce_bool(raw, label)
    raise CliUsageError(f"unsupported parameter type '{type_name}' for '{label}'")


def parse_command_args(
    cmd: CommandSpec, tokens: list[str]
) -> tuple[list[object], dict[str, object]]:
    posonly_params = [p for p in cmd.params if p.kind == "posonly"]
    regular_params = [p for p in cmd.params if p.kind == "positional_or_keyword"]
    kwonly_params = [p for p in cmd.params if p.kind == "kwonly"]
    cli_positionals = [p for p in cmd.params if p.is_positional]

    flag_map: dict[str, tuple[ParamSpec, Literal["value", "true", "false"]]] = {}
    for param in cmd.params:
        if not param.accepts_flag:
            continue
        if param.type_name == "bool":
            flag_map[param.flag_name] = (param, "true")
            flag_map[param.alt_flag_name] = (param, "true")
            flag_map[param.no_flag_name] = (param, "false")
            flag_map[param.alt_no_flag_name] = (param, "false")
        else:
            flag_map[param.flag_name] = (param, "value")
            flag_map[param.alt_flag_name] = (param, "value")

    assigned: dict[str, object] = {}
    pos_index = 0
    end_of_options = False
    idx = 0

    while idx < len(tokens):
        token = tokens[idx]
        idx += 1

        if not end_of_options and token == "--":
            end_of_options = True
            continue

        if not end_of_options and token.startswith("--"):
            opt, has_eq, inline_val = token.partition("=")
            entry = flag_map.get(opt)
            if entry is None:
                raise CliUsageError(f"unknown option: {opt}")
            param, mode = entry
            if param.name in assigned:
                raise CliUsageError(f"duplicate argument for '{param.name}'")
            if mode == "value":
                if has_eq:
                    raw_val = inline_val
                else:
                    if idx >= len(tokens):
                        raise CliUsageError(
                            f"option '{opt}' requires a {param.type_name} value"
                        )
                    raw_val = tokens[idx]
                    idx += 1
                assigned[param.name] = _coerce_value(raw_val, param.type_name, opt)
            else:
                if has_eq:
                    if mode == "false":
                        raise CliUsageError(
                            f"option '{opt}' does not take an inline value"
                        )
                    assigned[param.name] = _coerce_bool(inline_val, opt)
                else:
                    assigned[param.name] = mode == "true"
            continue

        if (
            not end_of_options
            and token.startswith("-")
            and token != "-"
            and not (
                NEG_INT_RE.match(token)
                and pos_index < len(cli_positionals)
                and cli_positionals[pos_index].type_name == "int"
            )
        ):
            raise CliUsageError(f"unknown option: {token}")

        if pos_index >= len(cli_positionals):
            raise CliUsageError(f"unexpected positional argument: {token!r}")
        param = cli_positionals[pos_index]
        pos_index += 1
        if param.name in assigned:
            raise CliUsageError(f"duplicate argument for '{param.name}'")
        assigned[param.name] = _coerce_value(token, param.type_name, param.name)

    for param in cmd.params:
        if param.name not in assigned:
            if param.has_default:
                assigned[param.name] = param.default
            else:
                label = param.flag_name if param.kind == "kwonly" else param.name
                raise CliUsageError(f"missing required argument: {label}")

    call_args = [assigned[p.name] for p in posonly_params]
    call_kwargs = {p.name: assigned[p.name] for p in (*regular_params, *kwonly_params)}
    return call_args, call_kwargs


def _has_help_flag(tokens: list[str]) -> bool:
    for token in tokens:
        if token == "--":
            return False
        if token in ("-h", "--help"):
            return True
    return False


def _verify_runtime_signature(fn: object, cmd: CommandSpec) -> None:
    if not inspect.isfunction(fn) or inspect.iscoroutinefunction(fn):
        raise ToolboxError(f"command '{' '.join(cmd.command_path)}' is not a sync function")
    sig = inspect.signature(fn)
    runtime_params = list(sig.parameters.values())
    if len(runtime_params) != len(cmd.params):
        raise ToolboxError(
            f"runtime signature mismatch for '{' '.join(cmd.command_path)}'"
        )
    kind_map = {
        "posonly": inspect.Parameter.POSITIONAL_ONLY,
        "positional_or_keyword": inspect.Parameter.POSITIONAL_OR_KEYWORD,
        "kwonly": inspect.Parameter.KEYWORD_ONLY,
    }
    for expected, actual in zip(cmd.params, runtime_params):
        if actual.name != expected.name or actual.kind != kind_map[expected.kind]:
            raise ToolboxError(
                f"runtime signature mismatch for '{' '.join(cmd.command_path)}'"
            )


def _format_return_value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value if value.endswith("\n") else value + "\n"
    if isinstance(value, (bool, int, float, dict, list)):
        try:
            return json.dumps(value, sort_keys=True) + "\n"
        except (TypeError, ValueError):
            pass
    text = str(value)
    return text if text.endswith("\n") else text + "\n"


def _invoke_guest_command(
    cmd: CommandSpec,
    tools_dir: Path,
    call_args: list[object],
    call_kwargs: dict[str, object],
) -> tuple[str, str, int]:
    if os.environ.get(GUEST_ENV_VAR) != GUEST_ENV_VALUE:
        raise GuestGuardError(
            "refusing to execute tool outside a guest sandbox; "
            f"set {GUEST_ENV_VAR}={GUEST_ENV_VALUE} only inside an isolated sandbox "
            "(use --help for offline AST discovery)"
        )

    if _is_link_or_junction(tools_dir) or _is_link_or_junction(cmd.file_path):
        raise ToolboxError(f"symlink traversal not allowed: {cmd.rel_path}")
    tools_root_resolved = tools_dir.resolve(strict=True)
    file_resolved = cmd.file_path.resolve(strict=True)
    if not file_resolved.is_relative_to(tools_root_resolved):
        raise ToolboxError(f"symlink traversal not allowed: {cmd.rel_path}")

    module_hash = hashlib.sha256(cmd.rel_path.encode("utf-8")).hexdigest()[:16]
    module_name = f"_sandcrab_tool_{module_hash}"

    writer = _BoundedTextWriter(MAX_OUTPUT_BYTES + 1)
    prev_stdout = sys.stdout
    prev_dont_write_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        sys.stdout = writer
        spec = importlib.util.spec_from_file_location(module_name, file_resolved)
        if spec is None or spec.loader is None:
            raise ToolboxError(f"unable to load tool module: {cmd.rel_path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fn = getattr(module, cmd.name, None)
        _verify_runtime_signature(fn, cmd)
        result = fn(*call_args, **call_kwargs)  # type: ignore[misc]
        rendered = _format_return_value(result)
        if rendered:
            writer.write(rendered)
    except ToolboxError:
        raise
    except Exception as exc:
        err_msg = f"error: {type(exc).__name__}: {exc}\n"
        bounded_err = _truncate_utf8(
            err_msg,
            MAX_ERROR_BYTES,
            f"\n[error truncated to {MAX_ERROR_BYTES} bytes]\n",
        )
        return "", bounded_err, 1
    finally:
        sys.stdout = prev_stdout
        sys.dont_write_bytecode = prev_dont_write_bytecode

    raw_out = writer.getvalue_bytes()
    notice = f"\n[output truncated to {MAX_OUTPUT_BYTES} bytes]\n"
    if writer.truncated or len(raw_out) > MAX_OUTPUT_BYTES:
        notice_bytes = notice.encode("utf-8")
        budget = max(0, MAX_OUTPUT_BYTES - len(notice_bytes))
        out_text = raw_out[:budget].decode("utf-8", errors="ignore") + notice
    else:
        out_text = raw_out.decode("utf-8", errors="replace")
    return out_text, "", 0


def run(argv: list[str], *, tools_dir: Path | None = None) -> tuple[str, str, int]:
    """Return bounded text for all outcomes, including top-level usage errors."""
    out, err, code = _dispatch(argv, tools_dir=tools_dir)
    return out, _truncate_utf8(
        err, MAX_ERROR_BYTES, f"\n[error truncated to {MAX_ERROR_BYTES} bytes]\n"
    ), code


def _dispatch(argv: list[str], *, tools_dir: Path | None = None) -> tuple[str, str, int]:
    """Execute `sb` CLI arguments and return `(stdout, stderr, exit_code)`."""
    resolved_tools = (
        tools_dir if tools_dir is not None else Path(__file__).resolve().parent / "tools"
    )
    try:
        root = discover_commands(resolved_tools)
    except ToolboxError as exc:
        return "", f"error: {exc}\n", 2

    if not argv:
        return "", "error: missing command; run 'sb --help'\n", 2

    node = root
    idx = 0
    while idx < len(argv):
        token = argv[idx]
        if token in ("-h", "--help"):
            return format_namespace_help(node), "", 0
        if token.startswith("-"):
            prefix = "sb" if not node.path else "sb " + " ".join(node.path)
            return "", f"error: unknown option '{token}'; run '{prefix} --help'\n", 2
        if token in node.namespaces:
            node = node.namespaces[token]
            idx += 1
            continue
        if token in node.commands:
            cmd = node.commands[token]
            rest = argv[idx + 1 :]
            if _has_help_flag(rest):
                return format_command_help(cmd), "", 0
            try:
                call_args, call_kwargs = parse_command_args(cmd, rest)
                return _invoke_guest_command(cmd, resolved_tools, call_args, call_kwargs)
            except (CliUsageError, GuestGuardError, ToolboxError) as exc:
                return "", f"error: {exc}\n", 2
        target = " ".join((*node.path, token))
        prefix = "sb" if not node.path else "sb " + " ".join(node.path)
        return "", f"error: unknown command '{target}'; run '{prefix} --help'\n", 2

    prefix = "sb " + " ".join(node.path)
    return "", f"error: missing subcommand for namespace '{' '.join(node.path)}'; run '{prefix} --help'\n", 2


def main(argv: list[str] | None = None) -> int:
    stdout, stderr, code = run(list(sys.argv[1:] if argv is None else argv))
    if stdout:
        sys.stdout.write(stdout)
    if stderr:
        sys.stderr.write(stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())

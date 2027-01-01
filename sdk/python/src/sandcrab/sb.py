"""Register sb tools. Use only guest-safe registrations in guest executables."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
import re
from typing import Callable

from ._wire import check_digest, check_relative_path
from .calls import CALL_PAYLOAD_LIMIT

_WORD = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
Handler = Callable[[dict], bytes]


@dataclass(frozen=True)
class Tool:
    command: dict
    handler: Handler
    executable: str | None = None


def guest(command: dict, executable: str, handler: Handler) -> Tool:
    _require(executable is not None, "executable")
    return Tool(command, handler, executable)


def host(command: dict, handler: Handler) -> Tool:
    return Tool(command, handler)


def _require(valid, field: str) -> None:
    if not valid:
        raise ValueError(f"Invalid sb {field}")


def _object(obj, allowed) -> None:
    _require(isinstance(obj, dict) and obj.keys() <= set(allowed), "object or field")


def _pairs(pairs):
    obj = dict(pairs)
    _require(len(obj) == len(pairs), "duplicate field")
    return obj


def _parse(raw: bytes):
    _require(isinstance(raw, bytes) and len(raw) <= CALL_PAYLOAD_LIMIT, "payload")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)


def _values(arg, value, files=None):
    if arg.get("multiple"):
        _require(type(value) is list and (value or not arg.get("required")), "array")
        values = value
    else:
        values = [value]
    for item in values:
        kind = arg["kind"]
        if kind == "int":
            _require(type(item) is int and -(1 << 63) <= item < 1 << 63, "integer")
        elif kind == "bool":
            _require(type(item) is bool, "boolean")
        elif kind == "file" and files is not None:
            _object(item, {"path", "sha256"})
            check_relative_path(item.get("path")).encode()
            check_digest(item.get("sha256"))
            files.append(item)
        else:
            _require(isinstance(item, str), "string")
            item.encode()


def _validate(args):
    _require(type(args) is list and len(args) <= 64, "arguments")
    seen = {"help"}
    optional = variadic = False
    for arg in args:
        _object(arg, {"name", "description", "kind", "positional", "multiple", "required", "default"})
        name, kind = arg.get("name"), arg.get("kind")
        _require(isinstance(name, str) and _WORD.fullmatch(name) and "-" not in name, "argument name")
        _require(kind in ("str", "bool", "int", "file") and isinstance(arg.get("description", ""), str), "argument")
        flags = {name, "no_" + name} if kind == "bool" else {name}
        _require(not seen & flags, "flag conflict")
        seen.update(flags)
        for flag in ("multiple", "required", "positional"):
            _require(type(arg.get(flag, False)) is bool, flag)
        if arg.get("positional"):
            _require(not variadic and not (optional and arg.get("required")), "positional order")
            optional, variadic = not arg.get("required"), arg.get("multiple")
        if "default" in arg:
            _require(not arg.get("required"), "required default")
            _values(arg, arg["default"])


class Registry:
    def __init__(self, tools: list[Tool], groups: list[dict] | None = None):
        self._bindings = {}
        prefixes = set()
        commands = []
        _require(isinstance(tools, list) and len(tools) <= 256, "command count")
        for tool in tools:
            cmd = deepcopy(tool.command)
            _object(cmd, {"name", "description", "args"})
            name = cmd.get("name")
            _require(isinstance(name, str) and name not in self._bindings, "command name")
            words = name.split(" ")
            _require(len(words) <= 8 and all(map(_WORD.fullmatch, words)), "command word")
            prefixes.update(" ".join(words[:i]) for i in range(1, len(words)))
            _require(callable(tool.handler) and isinstance(cmd.get("description", ""), str), "command")
            args = cmd.setdefault("args", [])
            _validate(args)
            if tool.executable is None:
                cmd["host"] = True
            else:
                exe = tool.executable
                _require(isinstance(exe, str) and exe and "\0" not in exe, "executable")
                cmd["exec"] = [exe, name]
            self._bindings[name] = (args, tool.handler, tool.executable is None)
            commands.append(cmd)
        _require(not prefixes.intersection(self._bindings), "command/group overlap")
        doc = {"version": 1, "commands": commands}
        if groups is not None:
            _require(type(groups) is list, "groups")
            for group in groups:
                _object(group, {"name", "description"})
                desc = group.get("description")
                _require(isinstance(desc, str) and desc.strip() and group.get("name") in prefixes, "group")
                prefixes.remove(group["name"])
            if groups:
                doc["groups"] = groups
        self._manifest = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode()
        _require(len(self._manifest) <= 256 << 10, "manifest size")

    def manifest(self) -> bytes:
        return self._manifest

    def serve(self, argv: list[str], raw: bytes) -> bytes:
        _require(isinstance(argv, list) and len(argv) == 1, "guest argv")
        return self._run(argv[0], _parse(raw), False, None)

    def dispatch(self, request: bytes, read: Callable[[str], bytes] | None = None) -> bytes:
        call = _parse(request)
        _object(call, {"command", "args"})
        return self._run(call.get("command"), call.get("args"), True, read)

    def _run(self, name, args, on_host, read):
        _require(isinstance(name, str) and name in self._bindings, "command")
        specs, handler, is_host = self._bindings[name]
        _require(is_host == on_host, "target")
        _object(args, (spec["name"] for spec in specs))
        files = []
        for spec in specs:
            key = spec["name"]
            if key not in args:
                _require(not spec.get("required"), "missing argument")
                if "default" in spec:
                    _require(spec["kind"] != "file", "unresolved file")
                    args[key] = deepcopy(spec["default"])
                elif spec.get("multiple"):
                    args[key] = []
                elif spec["kind"] == "bool":
                    args[key] = False
                else:
                    continue
            _values(spec, args[key], files)
        if on_host:
            remaining = 64 << 20
            for ref in files:
                _require(read is not None, "missing reader")
                data = read(ref["path"])
                _require(type(data) is bytes and len(data) <= remaining, "file bytes")
                remaining -= len(data)
                _require(hashlib.sha256(data).hexdigest() == ref["sha256"], "digest")
                ref["bytes"] = data
        reply = handler(args)
        _require(isinstance(reply, bytes) and (not on_host or len(reply) <= CALL_PAYLOAD_LIMIT), "reply")
        return reply

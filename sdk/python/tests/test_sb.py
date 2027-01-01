import json
from pathlib import Path
import unittest

from sandcrab.sb import Registry, Tool, guest, host


class CommandTest(unittest.TestCase):
    def test_shared_contract(self):
        cases = json.loads((Path(__file__).resolve().parents[3] / "crates/sandcrab/tests/sb.json").read_bytes())
        manifest = cases["manifest"]
        local, remote = (c.copy() for c in manifest["commands"])
        exe, name = local.pop("exec")
        del remote["host"]
        captured = []

        def save(args):
            captured.append(args["input"]["path"])
            return args["input"]["bytes"]

        def show(args):
            return f'{args["limit"]} {str(args["all"]).lower()} {len(args["tags"])}'.encode()

        tools = [guest(local, exe, show), host(remote, save)]
        registry = Registry(tools, manifest["groups"])
        self.assertEqual(json.loads(registry.manifest()), manifest)
        self.assertNotIn("groups", json.loads(Registry(tools).manifest()))
        for groups in cases["badGroups"]:
            self.assertRaises(ValueError, Registry, tools, groups)
        for pair in cases["guest"]:
            self.assertEqual(registry.serve([name], pair[0].encode()), pair[1].encode())
        for raw in cases["badArgs"]:
            self.assertRaises(ValueError, registry.serve, [name], raw.encode())
        self.assertRaises(ValueError, registry.serve, [remote["name"]], b"{}")
        request = cases["request"].encode()
        for raw in cases["badCalls"]:
            self.assertRaises(ValueError, registry.dispatch, raw.encode(), lambda _: b"abc")
        self.assertRaises(ValueError, registry.dispatch, request)
        self.assertRaises(ValueError, registry.dispatch, request, lambda _: b"changed")
        self.assertRaises(ValueError, registry.dispatch, request + b" " * 65536, lambda _: b"abc")
        self.assertEqual(registry.dispatch(request, lambda _: b"abc"), b"abc")
        self.assertEqual(captured, ["x"])

    def test_registration(self):
        for exe in ("", "x\0"):
            self.assertRaises(ValueError, Registry, [Tool({"name": "x"}, bytes, exe)])
        for args in [
            [{"name": "x", "kind": "int", "default": True}],
            [{"name": "x", "kind": "bool"}, {"name": "no_x", "kind": "str"}],
            [{"name": "x", "kind": "str", "other": True}],
        ]:
            self.assertRaises(ValueError, Registry, [host({"name": "x", "args": args}, bytes)])

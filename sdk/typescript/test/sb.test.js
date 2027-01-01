import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { Registry, guest, host } from "sandcrab/sb";

test("shared command contract", async () => {
  const cases = JSON.parse(readFileSync(new URL("../../../crates/sandcrab/tests/sb.json", import.meta.url)));
  const { commands, groups } = cases.manifest;
  const { exec: [exe, name], ...local } = commands[0];
  const { host: _, ...remote } = commands[1];
  const captured = [];
  const tools = [
    guest(local, exe, ({ limit, all, tags }) => Buffer.from([limit, all, tags.length].join(" "))),
    host(remote, ({ input }) => {
      captured.push(input.path);
      return input.bytes;
    }),
  ];
  const registry = new Registry(tools, groups);
  assert.deepEqual(JSON.parse(registry.manifest()), cases.manifest);
  assert.ok(!("groups" in JSON.parse(new Registry(tools).manifest())));
  for (const invalid of cases.badGroups) assert.throws(() => new Registry(tools, invalid));
  for (const [raw, want] of cases.guest) {
    assert.equal((await registry.serve([name], Buffer.from(raw))).toString(), want);
  }
  for (const raw of [...cases.badArgs, '{"limit":9007199254740992}', '{"limit":1e-500}']) {
    await assert.rejects(registry.serve([name], Buffer.from(raw)));
  }
  await assert.rejects(registry.serve([remote.name], Buffer.from("{}")));
  const read = async () => Buffer.from("abc");
  const request = Buffer.from(cases.request);
  for (const raw of cases.badCalls) await assert.rejects(registry.dispatch(Buffer.from(raw), read));
  await assert.rejects(registry.dispatch(request));
  await assert.rejects(registry.dispatch(request, () => Buffer.from("changed")));
  await assert.rejects(registry.dispatch(Buffer.from(cases.request + " ".repeat(65536)), read));
  assert.deepEqual(await registry.dispatch(request, read), Buffer.from("abc"));
  assert.deepEqual(captured, ["x"]);
});

test("invalid registrations", () => {
  for (const executable of ["", "x\0"]) {
    assert.throws(() => new Registry([{ command: { name: "x" }, handler: Buffer.from, executable }]));
  }
  for (const args of [
    [{ name: "x", kind: "int", default: true }],
    [{ name: "x", kind: "bool" }, { name: "no_x", kind: "str" }],
    [{ name: "x", kind: "str", other: true }],
  ]) assert.throws(() => new Registry([host({ name: "x", args }, Buffer.from)]));
});

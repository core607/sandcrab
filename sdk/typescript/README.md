# Sandcrab TypeScript and Node.js SDK

The `sandcrab` package provides a zero-dependency client (`SandcrabClient`,
`SandcrabSession`, `HostCallDispatcher`) with TypeScript declarations for Sandcrab's
native Unix-socket and loopback-HTTP control API. It requires Node.js 20+ and uses only
built-in `node:*` modules.

Install the SDK version matching the service release. The client discovers
`/v1/info` before its first operation and emits `SANDCRAB_VERSION_MISMATCH` if
the service advertises a different release version. Older services may omit this field.

## Run your first session

Use Node.js 24+ to run the TypeScript example directly. On the Linux host where
Sandcrab is installed, use the application account that owns the token from the
[service setup](https://github.com/core607/sandcrab#connect-an-application). In an empty
directory, initialize a project and install the SDK from npm. To test an
unpublished revision, pass the absolute path to `sdk/typescript` in that
checkout to `npm install`.

```sh
npm init -y
npm install --save-exact sandcrab@0.7.0
```

Save this as `example.mts`.

```ts
import { SandcrabClient } from "sandcrab";

const client = new SandcrabClient({
  endpoint: "http://127.0.0.1:9011",
  tokenFile: "/etc/sandcrab-client/token",
  defaultProfile: "default",
});

try {
  await client.withSession(async (session) => {
    await session.writeFile("src/main.py", "print(6 * 7)\n", { parents: true });
    await session.exec("python3 src/main.py > answer.txt", { check: true });
    const answer: string = await session.readText("answer.txt");
    console.log(answer.trim());
  });
} finally {
  client.close();
}
```

Run the example. It prints `42` and closes and forgets the session on exit.

```sh
node example.mts
```

Projects that type-check with `tsc` also need `typescript` and `@types/node` as
development dependencies.

## Bind tools to an agent

On a service advertising `workspaces`, authorize the user and choose their
workspace key in the application. Use the same key to resume its files later.
Pass `{ templateId: base.id, freshChild: true }` to use an imported template
and a clean shell for each command. Add `rootfs: true` to run the template's
programs instead of the profile's tools. The image must supply Bash and its
libraries. Reopen with the same template and mode. File tools stay under
`/workspace`. The application can download a verified changeset for the
full image with `await tools.checkpoint()`.

```ts
import { SandcrabClient } from "sandcrab";

const client = new SandcrabClient({
  endpoint: "http://127.0.0.1:9011", tokenFile: "/etc/sandcrab-client/token",
});
try {
  const tools = await client.workspaceTools("example-project");
  await tools.handlers.write_file({ path: "hello.py", content: "print(42)\n" });
  const result = await tools.handlers.exec({ command: "python3 hello.py" });
  console.log(String(result.stdout).trim());
} finally {
  client.close();
}
```

Register each entry in `tools.schemas` with its async callable in
`tools.handlers`. The six tools cover commands, reading, writing, exact edits,
listing and search. Replace the application's host file tools along with its
shell tool. Pass the version from `read_file` to `edit_file`. On `EDIT_CONFLICT`,
read again. A missing or unverifiable write receipt returns `OUTCOME_UNKNOWN`.
Inspect the affected files before another write. `freshShell` accompanies successful
commands after reopening. Closing the client keeps the files. Call
`await tools.dispose()` for permanent deletion.

## Connection and session lifecycle

Connect over a root-owned Unix domain socket (`socketPath` or `SANDCRAB_SOCKET`) or a
literal loopback HTTP endpoint (`endpoint` or `SANDCRAB_ENDPOINT`) paired with a 64-hex
token (`token`, `tokenFile` or `SANDCRAB_TOKEN_FILE`). Setting both `SANDCRAB_SOCKET`
and `SANDCRAB_ENDPOINT` without an explicit option throws `TypeError`.

`client.withSession(...)` and `await using session = await client.openSession()`
(`Symbol.asyncDispose`) close and forget the session when leaving scope unless
`keepResult: true` or `autoClose: false` is passed.

If a mutating request returns no usable reply (`submitRun`, `openSession`,
`submitSessionCommand`, `createVolume`), the client throws `TransportUncertainError`
with `recoveryId` instead of submitting a duplicate request.

## Files, volumes and templates

- **Workspace files**: `writeFile` (`parents`, `replace`, `mode`), `readFile` /
  `readText` (verifies `ETag` on full reads; supports `byteRange` or 1-based line
  `offset`/`limit`), `mkdir`, `listFiles`, `searchFiles`, `removeFile`, `sessionDiff`
  and `sessionSnapshot`.
- **Volumes**: `createVolume`, `getVolume`, `listVolumes`, `waitVolume`, `deleteVolume`
  and `forgetVolume`.
- **Templates**: `importTemplate` streams plain `.tar` files/buffers and gunzips
  `.tar.gz` / `.tgz` archives client-side; `composeTemplate` and `recipeId(layers)`
  compute and reconcile multi-layer recipes matching the [native recipe
  contract](https://github.com/core607/sandcrab/blob/main/crates/sandcrab/README.md#composable-recipes).

## Caller-owned host calls

`HostCallDispatcher` executes handlers in the caller's Node.js process while Sandcrab
relays opaque request and reply bytes; see [host calls](https://github.com/core607/sandcrab/blob/main/crates/sandcrab/host-calls.md).

```ts
import { createHmac } from "node:crypto";
import { HostCallDispatcher, SandcrabClient } from "sandcrab";

const dispatcher = new HostCallDispatcher().onJson("sign-sha256", async (req) => {
  if (req.digest !== expectedDigest) {
    throw new Error("outside build grant");
  }
  return {
    digest: expectedDigest,
    signature: createHmac("sha256", signingKey).update(Buffer.from(expectedDigest, "hex")).digest("hex"),
  };
});

await client.run(["python3", "sign_step.py"], { profile: "python", dispatcher, check: true });
```

Dispatchers sharing a reply ledger share the result of overlapping observations
of the same `(runId, callId)` and reject changed request bytes. In-memory replies
last for the caller's lifetime. For durable external effects, record the reply in
the transaction that commits the effect. Unhandled handler errors cancel the sandbox run and leave its
record retained for inspection.

## Development

Run the SDK checks from the repository root.

```sh
npm --prefix sdk/typescript test
npm --prefix sdk/typescript run pack:check
```

## Register sb commands

Use the package from this checkout; 0.7.0 lacks this module.
Bind [v1 commands](../../crates/sandcrab/docs/sb.md) to handlers returning
`Uint8Array` or a promise of it. The guest needs Node.js and this package.

```ts
import { Registry, guest } from "sandcrab/sb";

const tools = new Registry([
  guest({ name: "games list", args: [{ name: "limit", kind: "int", default: 10 }] },
    "/tools", ({ limit }) => Buffer.from(String(limit))),
], [{ name: "games", description: "Browse games" }]);
const manifest = tools.manifest();
if ((await tools.serve(["games list"], Buffer.from("{}"))).toString() !== "10") throw Error();
```

Write the manifest bytes to `.sb/commands.json` in the workspace. Omit groups
for launchers through 0.7.0. In the executable guest script at `/tools`,
pass `process.argv.slice(2)` and bounded stdin bytes to `await tools.serve(argv, raw)`.
Write the result to stdout. Only register guest-safe code there. The registry
rejects integers outside JavaScript's safe integer range rather than rounding.

In the caller, include `host(command, handler)` from the same module for
authorized operations. Pass raw host-call bytes to `await tools.dispatch(request, read)`
after binding and authorizing the run. For file arguments, `read(path)` must
authorize and bound the read inside that workspace and return a `Uint8Array`
or a promise of it. Only host handlers receive verified `bytes` alongside
`path` and `sha256`. Use those bytes rather than reopening the file.
Requests and host replies are limited to 64 KiB; captured files total at
most 64 MiB. A handler or reply failure can follow a committed effect.
Deduplicate and reconcile in the application.

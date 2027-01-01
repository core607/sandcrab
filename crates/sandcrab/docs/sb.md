# Guest commands with `sb`

Every finite command and persistent session starts with read-only `/sandcrab/sb` on `PATH`, including template root filesystems. Run `sb` inside a sandbox. Local programs work with networking and host calls disabled. Treat the manifest as executable guest input. Running it on the host would give a selected program the host user's privileges.

Put a UTF-8 JSON manifest at `/workspace/.sb/commands.json`. For example, a guest with `/bin/cat` can echo typed arguments and request a caller-owned save operation.

```json
{
  "version": 1,
  "groups": [{"name":"games","description":"Browse available games"}],
  "commands": [
    {
      "name": "games list",
      "description": "Show the requested limit",
      "args": [{"name": "limit", "kind": "int", "default": 10}],
      "exec": ["/bin/cat"]
    },
    {
      "name": "save",
      "args": [{"name": "files", "kind": "file", "positional": true, "multiple": true, "required": true}],
      "host": true
    }
  ]
}
```

```sh
sb --help
sb games --help
sb games list --help
sb games list --limit 5
printf abc > /workspace/x
sb save x
```

`sb games list --limit 5` writes `{"limit":5}`. The last command requires [host calls](../host-calls.md) and a caller handling this request.

```json
{"command":"save","args":{"files":[{"path":"x","sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}]}}
```

## Manifest version 1

The manifest must be a regular file of at most 256 KiB without symlinks. `sb --manifest PATH ...` selects another manifest and uses the current directory as the workspace for file arguments. Help validates the whole manifest without invoking programs or reading file arguments. Unknown fields fail validation.

- Supply up to 256 commands. Each unique name has one to eight words separated by single spaces. A command cannot also be a group. Each word starts with an ASCII letter and contains at most 64 ASCII letters, digits, underscores or hyphens.
- Optional `groups` describe entries in their parent's help, in place of `...`. Each group needs a unique `name` matching a full prefix of a command (for example, `games` in `games list`) and a nonblank `description`. A group has no target or authority. Nested groups use the full path. Omit empty groups when filtering commands.
- Each command chooses one target. `exec` is a nonempty argv array of strings. Its program receives the argument object as JSON on stdin, without shell expansion. `host: true` runs `/sandcrab/sandcrab call -` once with the command name and argument object. The serialized input limit is 65536 bytes for either target. Both inherit guest stdout and stderr and the sandbox limits. `sb` returns the child's exit code, 1 on signal termination or 2 on its own errors.
- Commands and arguments may have a string `description`. The optional `args` array holds at most 64 arguments. Each needs a unique `name` following the word rules without hyphens, and a `kind` of `str`, signed 64-bit `int`, `bool` or `file`. Reserve `help` and generated boolean negations.
- Use `--max-count 5` for `max_count`. Use `--verbose` or `--no-verbose` for a boolean. Repeat the flag for multiple values. End options with `--` to pass positional values such as `--help`.
- `positional`, `multiple` and `required` default to false. Positional arguments also accept flags. Supply required positionals before optional ones, with a multiple positional last. Positional booleans take `true` or `false`. A multiple argument produces an array.
- An optional `default` must match the kind, using strings for file paths and arrays for multiple values. Required arguments cannot have defaults. Without defaults, missing optional arguments are omitted except booleans (`false`) and multiple values (`[]`).
- A file value becomes a workspace-relative path and lowercase SHA-256 digest. Use slash-separated paths without empty, `.` or `..` components. Only regular files on the workspace mount qualify. Symlinks fail at every level. Each invocation hashes at most 64 MiB in total.

The guest can alter files, replace its manifest and send host calls directly. Validate every request, recheck grants and state, and verify the digest against the bytes used for any effect. Keep credentials, durable deduplication and recovery with the caller.

## Generate a manifest

The [Go](../../../sdk/go/README.md), [Python](../../../sdk/python/README.md) and [TypeScript](../../../sdk/typescript/README.md) registries bind declarations to handlers. They generate `exec: [executable, fullName]` for guest programs or `host: true` for caller-side handlers. Keep host handlers out of guest programs. Use the registry selected for this run to generate both the manifest and the host dispatch table. Validate permissions independently of discovery.

Launchers through 0.7.0 reject the entire document if it contains `groups`. Until every node has a launcher with group support, pass no groups to the SDK. The registries then omit that field. The new launcher still accepts those manifests. Before rolling back a launcher, regenerate all affected manifests without groups, including in reused workspaces.

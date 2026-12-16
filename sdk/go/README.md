# Sandcrab Go SDK

The module uses the Go 1.27 standard library. Import
`github.com/core607/sandcrab/sdk/go/sb` for version 1 command registration.
Use the module version matching the service release. For a checkout, the
[standalone example](example/go.mod) uses a local module replacement.

## Build one guest executable

From `sdk/go/example` run the following commands.

```sh
go test ./...
go build -o /tmp/tools .
/tmp/tools --manifest
echo '{"limit":5}' | /tmp/tools games
echo '{}' | /tmp/tools 'status show'
```

The [guest program](example/main.go) registers two commands. Its manifest
uses the running executable's path. For installation, set the executable
argument of `sb.Guest` to the path visible inside the sandbox.
Place `registry.Manifest()` in the workspace at `.sb/commands.json`.
The launcher passes the entire command name as one argument and the JSON
argument object on stdin. `Serve` accepts up to 256 KiB, invokes one guest
handler and writes its bytes to stdout.

Declare a struct with one exported, JSON-tagged field per argument.
`--max-items` maps to `json:"max_items"`. Use `string`, `int64` or `int`,
`bool` and `sb.File` for `str`, `int`, `bool` and `file`. Use slices for
`Multiple`. Missing optional fields take their defaults or Go zero values
and missing repeated fields default to empty slices. File defaults are
paths in the manifest. The launcher must resolve them to file references.
Guest file arguments carry a path and digest only.

## Handle host calls

Register `sb.Host` in the calling application. Keep handlers with credentials
out of guest builds. The [host consumer](example/main_test.go) shows how
to dispatch a request. The caller must bind the request to the correct
run, authorize the operation and deduplicate effects before invoking
`Dispatch`. Treat every field as guest input, including requests that
bypass the launcher. The manifest grants no permission.

Supply a reader scoped to the calling workspace. Authorize each relative
path, refuse symlink escapes and bound reads at the source. Never resolve
paths against an unrestricted host directory. The SDK copies up to 64 MiB
in aggregate and checks each SHA-256 before calling the handler. Use
`File.Bytes` directly. Reopening the path can observe different content.

[Host calls](../../crates/sandcrab/host-calls.md) limit each request and
reply to 64 KiB. A failure after invoking a handler can leave a committed
effect. Dispatch makes no retries. Reconcile uncertain outcomes against
caller-owned durable records.

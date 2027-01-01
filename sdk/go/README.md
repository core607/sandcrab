# Sandcrab Go SDK

The module uses the Go 1.27 standard library. Import
`github.com/core607/sandcrab/sdk/go/sb` for [version 1 command registration](../../crates/sandcrab/docs/sb.md).
After publication, run `go get github.com/core607/sandcrab/sdk/go@v0.7.0` in your Go module
for the matching service release. In a source checkout, the
[standalone example](example/go.mod) uses a local module replacement.

For a dedicated remote installation, the optional Linux
[private link](cmd/sandcrab-link/README.md) presents the same Unix API on the caller's host.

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
argument object on stdin. `Serve` accepts up to 64 KiB, invokes one guest
handler and writes its bytes to stdout.

Group metadata and inferred arguments require the SDK in this checkout,
not the 0.7.0 module. Use `sb.NewWithGroups([]sb.Group{{Name: "status", Description: "Check readiness"}}, tools...)`
to describe a prefix of an active command. Use `sb.New(tools...)` to omit
group metadata when targeting launchers through 0.7.0.

Declare a struct with one exported, JSON-tagged field per argument.
When `Command.Args` is nil, the registry infers names, kinds and repetition
in field order. Add `sb:"required,positional"` (or either flag alone),
`description:"Result limit"` or `default:"10"` as needed. Defaults are JSON
literals. Use explicit `Args` instead of tags to supply a separate schema;
the registry checks it against the handler's field names and types.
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

## Use the native Unix client

Create a client with `sandcrab.NewClient(socketPath)` and supply a context
with a deadline to every operation. `Info` returns the server epoch, release
and profile host-call availability. Use fresh lowercase UUIDs for new runs
and sessions. Record each ID and server epoch before submission. Never reuse
IDs, including after expiry, restart or forgetting.

`SubmitRun` takes an argv array. `OpenSession` waits for a ready shell and
`Exec` submits a shell string to a new or existing session. For host calls,
set `KeepResult` on the command. The [independent consumer](example/native_test.go)
runs a finite command and dispatches a guest request in a session.
For an existing run, pass its retained `sandcrab.Ref{ID: runID, ServerID: serverID}` to
`NewDispatcher`. The dispatcher checks the initial identity, cursor,
request digest and reply receipt. `Drive` returns a terminal summary.
Use `GetRun` or `WaitRun` for output. Check the returned state for command
failure even when the Go error is nil.

A dispatcher retains handler results and failures for one run in memory.
After a stream failure, explicitly calling `Drive` again on that same
dispatcher can resend an identical reply without rerunning the effect.
Coordinate concurrent observers and persist business outcomes outside
the SDK. Treat `UncertainError` as a possible mutation and reconcile it
using the original identity. Context cancellation stops observation.
`CancelRun` can terminate an active command's session. Confirm termination
after cancellation or `CloseSession` before calling `ForgetRun` or
`ForgetSession`. The low-level API leaves cancellation, resubmission and forgetting to the caller.

## Execute an offline command

Use `client.Execute(ctx, Execution{Profile: profile, Command: script})` with
a deadline and an `OfflineProfile` that selects the exact `Name`, `Release`
and `HostCalls` mode. The SDK checks these requirements before opening a
fresh session. Zero-valued command and session limits inherit the profile.
Set lower limits to bound the response or shorten the operation. The service
owns capacity. Callers authorize the input paths, replacement policy,
capture limits, host call payloads and aggregate transfer budget.

The [paired consumer](example/pair_linux_test.go) shows how to retain files.
Generate a fresh `NewID()` in the trusted application server and journal
it before `CreateVolume`. Never accept guest IDs or reassign an ID. Keep
the returned `Volume` with the original installation. The daemon chooses
the limits. Use that receipt for `DeleteVolume` after quiescing users.

A matching replay or ID conflict returns `errors.Is(err, ErrVolumeExists)`.
Neither grants ownership. Never delete a volume based on a failed attempt.
After an interrupted creation, reconcile only on the original installation.
Using the journaled ID and profile without a receipt requires an exclusive
allocation namespace or separate proof of ownership. Keep the record for
inspection when ownership remains uncertain.

Use `SessionFiles` synchronously in `OnCall`. Treat all guest data as
untrusted. Stage effects until a successful result with no error. Execution
attempts teardown independently of caller cancellation for up to
`CleanupTimeout` (default 12 seconds). A failure withholds captured files.
`NotSubmitted` confirms the command did not enter the queue. Earlier file
transfers may remain. A terminal refusal with `Executed` explicitly false
also proves the command did not run. Timeouts, missing error codes and
unrecognized status and code pairs leave admission uncertain after submission.
An unknown outcome never permits automatic replay. Cancellation cannot undo
accepted writes. If teardown fails, inspect the returned `SessionRef` and
`CommandRef` on the original node. Verify ownership before any cleanup.

## Seed a selected node

Use `client.EnsureTemplate(ctx, profile, treeID, file, size)` with a trusted
[normalized tree ID](../../crates/sandcrab/docs/templates.md) and a seekable
plain tar up to 64 MiB. Only a confirmed miss uploads bytes. The native
import checks the expected ID before publication. After an ambiguous result,
query `client.HasTemplate(ctx, treeID)` on the same node. Presence neither
reserves storage nor grants permission to run code. Open the session with
that ID and the intended profile and check the result.

The normalized ID includes the execution UID and GID. For a common ID,
provision matching execution identities on all target nodes. Otherwise
record a trusted ID for each target identity. On a mismatch stop the
transfer and check the profile. Never retry without the expected ID.

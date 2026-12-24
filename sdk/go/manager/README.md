# Optional Linux node manager

Applications import `github.com/core607/sandcrab/sdk/go/manager` to select a
[Go client](../README.md#use-the-native-unix-client) endpoint. The manager
only calls `GET /v1/info`. This example selects a node with volume support.

```go
m, err := manager.New(stateDir, []manager.Node{
    {ID: "a", Socket: "/run/fleet/a.sock", Profile: "tools"},
    {ID: "b", Socket: "/run/fleet/b.sock", Profile: "tools"},
}, time.Second)
if err != nil { return err }
key := manager.Key{Tenant: tenantID, Workspace: volumeID}
need := manager.Requirements{Isolation: "native", Capabilities: []string{"volumes"}}
r, err := m.Resolve(ctx, key, need)
if err != nil { return err }
client, err := sandcrab.NewClient(r.Socket)
```

Operators assign each durable node a distinct ID and private absolute Unix
socket. Use a local daemon or an authenticated, encrypted link pinned to
that host. Never repoint a socket to another installation. The operator
controls paths, ancestors and profiles. All processes must share the same
precreated absolute state directory, owned by their effective UID with mode
0700, on local storage supporting hard links and directory sync. Trust all
writers. Preserve owned 0600 regular binding files (at most 16 KiB). Back up
and restore bindings with caller state. Stop routing on state loss.

Authorize both key parts before routing. Use nonempty, stable UTF-8 IDs.
Scope native IDs separately, since nodes see installation-wide names.
`Route.ID` hashes both parts and can serve as a native workspace key.
Keep the original UUID for a volume. Request `HostCalls` or
`ReduceHostMetadata` when required. Only explicit `native` isolation works.

`Resolve` starts at a key-dependent node and probes in circular order.
Specify `Release` to require a matching service version. Set `Offline` with
an exact `Release` to check file readiness, network isolation, profile
bounds and the exact host call mode in the same request as admission.
An incompatible node cannot receive new offline bindings. If a bound
node loses readiness, the key stays pinned and lookups fail until the
node recovers. Execution still checks the live profile before submission.

For new bindings, the lowest fraction of active sandboxes wins, then the shortest command
queue, then probe order. An idle candidate with no queue wins immediately.
Nodes without admission measurements are a fallback. If all eligible
nodes report full capacity, `ErrNoCapacity` leaves the key unbound by
this attempt. A heartbeat never reserves a slot. The selected daemon
can still reject a later command. Keep that binding for reconciliation.

`Heartbeat(ctx, nodeID)` samples live info. Each probe has its own timeout.
Set a context deadline for the whole search. Replace configuration on all
callers to drain a node. New bindings skip it. Existing keys, including
`Lookup(ctx, key, need)`, require the pinned ID, socket and profile.

`Created` marks the first successful placement. Even a failed call may
leave a binding. Record the route, profile, current `ServerID` and operation
identity before submission. A restart changes the epoch on the same node.
Compare against each saved operation, since `InitialServerID` only records
placement. Reconcile uncertain effects before any new work.

Quiesce all users and finish native cleanup before `m.Retire(key, r)`.
This permanently seals the key against reuse, including after restart.
It verifies the original binding and leaves issued clients and data intact.
An error can follow marker publication. Keep users stopped and retry the
same retirement until it succeeds. Use a fresh key for the next generation.

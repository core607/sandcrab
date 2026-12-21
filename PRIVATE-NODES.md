# Private execution nodes

Keep the [default installation](README.md#quickstart) for a single host.
It needs no relay, manager, Docker daemon, KVM or external database.
Use the [paired Linux link](sdk/go/cmd/sandcrab-link/README.md) when one
trusted application needs a dedicated remote machine. A connected caller
controls that installation. Authenticate and authorize end users in the
application before choosing any workspace, profile or command.

## Connect one node

1. Install the service on the execution host with a dedicated unprivileged
   client UID, an offline workload profile and a private Unix socket. Leave
   daemon TCP disabled. Exclude relay credentials, application storage and
   sockets from guest mounts. Review the [shared-kernel limits](THREAT-MODEL.md).
2. Pair the relay certificates over an authenticated channel. Limit ingress to
   the paired host. Bind only on a private path. Use separate keys and sockets
   for each installation. Never expose the control API to the public Internet.
3. Give the caller's local relay socket to Go's `sandcrab.NewClient`. The
   Rust CLI requires a root-owned socket and root peer, so keep using it
   directly on the execution host. Check the
   returned server ID, release and configured profile. Exercise a disposable
   command, a cancellation and a [Host Call](crates/sandcrab/host-calls.md)
   if enabled. A heartbeat proves reachability. Actual admission can still
   fail on capacity, storage or policy.

Set `reduce_host_metadata = true` for profiles that can tolerate an empty
read-only `/proc` and denied `uname` and `sysinfo`. Check every required
guest tool before enabling it. See [profile compatibility](crates/sandcrab/docs/installation.md).

## Add a second node

The [Linux manager](sdk/go/manager/README.md) is an optional Go library.
An operator assigns stable IDs to installations and keeps the mapping to
local sockets fixed. A server ID names one daemon lifetime. Only Native
is available. The manager refuses missing or different isolation requirements.
[KVM preflight](scripts/check_kvm.py) checks a host prerequisite only.

Resolve a new key after checking its tenant and workspace. Use Lookup for
an existing workspace. Concurrent application processes on one machine share
the same protected binding directory. A draining node accepts its existing
keys until the caller quiesces them. A missing bound node leaves unsaved
changes unknown. Never redirect those writes to another installation.

Before opening a template-backed session or workspace,
[seed its template](sdk/go/README.md#seed-a-selected-node)
on the chosen installation. Match execution UID and GID when sharing a
normalized tree ID. Preserve the expected ID check on every upload.

## Recover or withdraw

- Record the authorized operation, binding, epoch, generation and request ID
  before submission. For a [workspace command](crates/sandcrab/docs/workspaces.md)
  keep the exact request including `submissionWindow` in protected caller
  storage if reconciliation will require it. After a disconnect query the original node with the
  original ID. A new epoch or a missing record cannot establish that a
  side effect did not happen. Reconcile files and business receipts first.
- Keep application effects idempotent across restarts. A dispatcher can
  resend the same reply during its lifetime. A durable receipt or downstream
  idempotency key is needed across process loss. A transport timeout never
  confirms cancellation. Verify the terminal state before cleanup.
- To revoke connectivity stop the node relay and verify exit. Stop the
  caller relay before changing pins. Already admitted work can continue.
  Reconnect only after verifying both identities and the original storage.
- To roll back, stop new placement, quiesce writers and reconcile outstanding
  effects. Preserve the binding directory, application ledger, node storage,
  matching binaries and configuration together. Test restoration on disposable
  data. Return to the previous local socket only for new keys or after all
  remote work has been accounted for. Sealing a binding does not kill clients.

There is no cross-host consensus, shared queue, automatic migration or
failover. Moving a live assignment needs a way to stop the former writer,
transfer state and verify ownership before admitting the next writer.

## Two-host trial

The pre-release trial used the [native candidate](https://github.com/core607/sandcrab/actions/runs/50697818269),
the [paired link](https://github.com/core607/sandcrab/pull/77) and the
[independent consumer](https://github.com/core607/sandcrab/pull/82). A trusted
caller on one Linux x86_64 machine used its local socket and a second host's
socket over mutual TLS inside two private SSH forwards. Both nodes allowed
two active sandboxes, no guest network and reduced host metadata.

| Observation in milliseconds | Local | Remote |
| --- | ---: | ---: |
| Fresh connection to read node info, median of six | 0.6 | 249 |
| First new shell in the sample | 42 | 442 |
| New shell, median of four serial runs | 33 | 440 |
| Four concurrent requests, elapsed including cleanup | 93 | 711 |

Each run submitted a new shell to print a constant, waited 20 ms after
each pending result and checked stdout. Serial times exclude forgetting the
result. Daemons had already served requests. This measures process startup
and the forwarded path, without a cold machine boot or a direct network
baseline. Before timing, idle daemon cgroups accounted for roughly 0.6 to
1.0 MiB each and relay cgroups for 2.9 to 3.6 MiB each. A second snapshot
after the burst showed 5.9 to 6.4 MiB per relay.
These are small samples of cgroup memory and latency, unsuitable for sizing
a fleet or estimating maximum throughput.

The trial stopped one relay after a workspace write was admitted. The caller
lost access to that node and could still run locally. Reconnecting, reading
the original run and repeating its identical request yielded a single append.
Restarting the remote daemon changed its epoch and preserved the file and
workspace generation. Both temporary installations and the forwards were
removed. No data was migrated.

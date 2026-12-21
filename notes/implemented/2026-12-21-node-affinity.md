# Keep workspace placement separate from execution

A durable workspace and a running command have different lifetimes.
The [optional manager](../../sdk/go/manager/README.md) binds an authorized
tenant and workspace to one operator-defined installation. A new daemon
epoch can accept new work there. It cannot acknowledge an old command.
Applications retain original operation IDs, epochs and effect receipts.

Independent local processes publish a complete immutable binding once.
They sync the directory before exposing a route. This confines coordination
to one private filesystem and avoids a leader for single-host callers.
Heartbeats can select a different node only before publication. Once bound,
loss of contact leaves pending writes unknown. Moving writes would require
fencing the old owner and transferring its state. Retirement therefore seals
the key after callers have stopped and cannot redirect it.

The manager tests race independent processes and exercise restarts, lost
nodes, unavailable isolation levels, drain and terminal retirement.

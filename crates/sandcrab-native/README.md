# Native backend

Build the Linux plugin with `cargo build --locked --bin sandcrab-native`.
The [service](../sandcrab/docs/installation.md) resolves the protected executable
beside its own binary. It never searches PATH, loads a shared library or accepts a
plugin path from a request. The plugin starts once per run or shell. It has no
listener or persistent controller.

## launch-v1

`sandcrab-native --protocol` prints `sandcrab-native launch-v1 shell-v1` and a
newline, then exits successfully. The supervisor requires this exact reply within
five seconds at startup. The probe describes the expected agent protocol. The
actual agent must [identify itself](../sandcrab-shell/README.md) inside the
sandbox before the supervisor sends any shell source.

For each launch the daemon verifies the protected plugin path and starts
`sandcrab-native launch-v1 RECORD` directly in the workload cgroup. The daemon
owns the workspace, limits, admission, network lease and records. The
[JSON record](src/lib.rs) fixes their paths and the parent PID, the execution
identity, command or shell, rootfs, network, host-call and
[host metadata](../sandcrab/docs/installation.md) settings. The settings
file supplies the [mount policy](../sandcrab-launch/src/lib.rs). Each file must
be a root-owned regular file of at most 65,536 bytes with one link and protected
ancestors. The plugin rejects symlinks, writable grants to other accounts,
duplicate JSON keys and unknown record fields.

The plugin exports a private listener to the daemon for proxy profiles, verifies
its parent and cgroup, drops identity and installs the bootstrap filter. It
replaces itself with the pinned bubblewrap helper. The guest receives the
workload filter and either runs the finite argv or starts the read-only
`/sandcrab-driver shell-v1 /workspace`. Finite runs use ordinary stdout and
stderr. Sessions use the agent pipes. Setup errors fail the launch with a
diagnostic on stderr.

The daemon observes exit and [confirms containment](../sandcrab-core/src/process.rs)
before releasing ownership. A launch failure never triggers another backend or
an unrestricted retry. Privileged file operations keep their separate fixed
[helper path](../sandcrab/src/helper.rs).

# Installing Sandcrab

[Quickstart](../../../README.md#quickstart) installs `sandcrab`, `sandcrab-native`,
`sandcrab-agent`, [guest `sb`](../docs/sb.md), `bwrap`, notices and
source into `/var/lib/sandcrab-release`. Keep that directory installed because systemd
uses its executable. When `/usr/local/bin` is a root-owned directory not writable by
other accounts, `sandcrab install` also links `/usr/local/bin/sandcrab` to the
installed binary without altering `/usr/local/bin` ownership or permissions.
Replaying the same bundle reuses matching protected files, and the ZIP entrypoint
verifies that the bundled ELF binaries match the host architecture (`x86_64` or
`aarch64`) before modifying `/var/lib/sandcrab-release`. Pass `--upgrade` to the
release archive (`sudo python3 -I sandcrab-linux-x86_64.zip --upgrade` or
`sudo python3 -I sandcrab-linux-aarch64.zip --upgrade`). The archive checks the
candidate before stopping the service and keeps the previous release and managed
files until authenticated service discovery succeeds. If activation fails, it
restores those files and restarts a previously active service. The upgrade keeps
`/etc/sandcrab/config.toml`, `/etc/sandcrab/token` and `/var/lib/sandcrab`.
Operators managing their own release directories can run
`sudo sandcrab upgrade [--dry-run]` to apply the current binary's units and
restart the service. Review release notes for any 0.x metadata steps under
[custom installation](../docs/installation.md) before upgrading.

Source-built ZIPs also install the project's `LICENSE` and `THREAT-MODEL.md` beside
the executables. Container builds retain the same documents under `/opt/sandcrab`.

`sandcrab install --dry-run` prints directory modes, the account, configuration,
units and activation commands without changing the machine or generating a
credential. Run `sudo sandcrab install` to apply them. Installation preserves an
existing protected configuration and token and refuses to replace conflicting
units, links or accounts unless `--upgrade` is specified.
`sudo sandcrab uninstall [--dry-run]` stops and disables `sandcrab.service` and
`sandcrab.slice`, removes managed unit, AppArmor and `/usr/local/bin/sandcrab` link
files, and preserves `/etc/sandcrab`, `/var/lib/sandcrab` and `sandcrab-exec`.

The service listens on a root-only Unix client interface and on `127.0.0.1:9011`
with a private token in `/etc/sandcrab/token`. The installed service enables the
[OpenSandbox adapter](../opensandbox.md) for the same listener. The `default` profile runs as
`sandcrab-exec`, mounts the host's `/usr` and runtime libraries read-only and has
no network. The [default configuration](default.toml) and [slice](sandcrab.slice)
own the limits. Edit `/etc/sandcrab/config.toml` and restart `sandcrab.service`
to change profiles. Provision a private copy of the token for a non-root client
account with `sudo sandcrab client-token --user USER --output FILE` (see
[loopback TCP](../docs/http.md#loopback-tcp)).

`sudo sandcrab doctor [--config FILE]` checks kernel namespaces, the verified
helper, the delegated cgroup, storage and service discovery. It runs bash and
Python as the default execution user; each failed check prints a fix and the
command exits nonzero. On native hosts that restrict user namespaces through
AppArmor, the installer loads a [profile](sandcrab.apparmor) for the Sandcrab
service. It leaves the host's global restriction in place.

## Installed limits

The installer uses the lower of physical memory and the visible cgroup v2
ancestor ceilings. The standard systemd slice also caps memory at 1 GiB.
After a 128 MiB allowance for the daemon and helpers, each 64 MiB adds one
sandbox slot, with a minimum of one and a maximum of 64. A 512 MiB standalone
container gets six slots. The admission count shares the enforced memory budget
across all active workloads.

The volume pool uses one quarter of available space on the storage filesystem,
rounded down to MiB, between 1 MiB and 8 GiB. Each volume can use up to 64 MiB
or the pool size, whichever is smaller. The volume count fits that pool and is
capped at four per sandbox slot and 128 per installation. Inspect the resulting
limits with `sandcrab info`. Reinstallation and upgrade keep the saved
configuration, including operator-selected limits and profiles.

## Standalone container

Use a Linux Docker engine with cgroup v2. Set `SANDCRAB_IMAGE` to the image digest published with your release, or build the same image from the local bundle:

```sh
docker build -t sandcrab:local -f crates/sandcrab/install/Dockerfile build/bin
SANDCRAB_IMAGE=sandcrab:local
```

On a host with `kernel.apparmor_restrict_unprivileged_userns=1`, load the
[service profile](sandcrab.apparmor) with
`sudo apparmor_parser -r crates/sandcrab/install/sandcrab.apparmor`
and add `--security-opt apparmor=sandcrab-service` to the following invocation.

```sh
docker run -d --name sandcrab --privileged --cgroupns=private --network=none \
  --memory=512m --memory-swap=512m --cpus=2 --pids-limit=512 \
  --mount type=volume,source=sandcrab-data,target=/var/lib/sandcrab \
  --mount type=volume,source=sandcrab-config,target=/etc/sandcrab "$SANDCRAB_IMAGE"
docker exec sandcrab sandcrab doctor
docker exec sandcrab sandcrab run --socket /var/lib/sandcrab/runtime/control.sock --profile default -- id -u
```

The container starts `sandcrab serve --container` as PID 1 and creates a token at
first boot. Docker grants the **daemon container** administrative capabilities
to manage mounts and cgroups; run it only on a trusted host. The workloads use
the non-root profile. No host cgroup bind mount, Docker socket or systemd is
required. The isolated network keeps loopback HTTP inside the container.
The data volume supplies an overlay-capable backing filesystem; the image's
writable overlay layer is unsuitable for writable template layers. Startup tests
the selected filesystem and refuses unsupported storage. The two dedicated
volumes retain data and credentials across container replacement.

### Connect an application container

On a fresh configuration volume, set `SANDCRAB_CONTAINER_CLIENT=UID:GID` to
the numeric identity of the application. The daemon listens on
`/var/lib/sandcrab/runtime.client/control.sock`. Mount a separate volume at
that directory so the application receives only the socket. Use the same
AppArmor option as above on hosts that require it.

```sh
docker volume create sandcrab-app-socket
docker run -d --name sandcrab-app-service --privileged --cgroupns=private --network=none \
  --memory=512m --memory-swap=512m --cpus=2 --pids-limit=512 \
  -e SANDCRAB_CONTAINER_CLIENT=14001:14001 \
  --mount type=volume,source=sandcrab-app-data,target=/var/lib/sandcrab \
  --mount type=volume,source=sandcrab-app-config,target=/etc/sandcrab \
  --mount type=volume,source=sandcrab-app-socket,target=/var/lib/sandcrab/runtime.client "$SANDCRAB_IMAGE"
docker run --rm --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --user 14001:14001 -e SANDCRAB_SOCKET=/run/sandcrab/control.sock \
  --mount type=volume,source=sandcrab-app-socket,target=/run/sandcrab,readonly \
  "$SANDCRAB_IMAGE" run -- python3 -c 'print(42)'
```

For [package downloads](../docs/network.md), start the daemon with
`--network=bridge` and select `--profile packages` on the application command.
The application container can keep `--network=none`. The daemon's proxy resolves
the allowlisted package hosts. Authenticated clients control this installation,
so the application owns end-user access to its tools.

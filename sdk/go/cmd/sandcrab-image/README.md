# Prepare a Sandcrab image

`sandcrab-image` is an optional Go 1.27 operator command. Build from the
matching checkout with `go -C sdk/go build -o /tmp/sandcrab-image ./cmd/sandcrab-image`.
Put it on your PATH alongside the matching native `sandcrab` CLI, or select
the CLI with `--sandcrab PATH`. The daemon needs no Docker client, registry
credentials or access to the source directory.

## Choose one root

Pass options before the source. Select a profile that permits the archive
size. These examples use the native CLI's environment defaults.

```sh
export SANDCRAB_SOCKET=/var/lib/sandcrab/runtime/control.sock
export SANDCRAB_PROFILE=default
sandcrab-image root ./unpacked/rootfs
sandcrab-image docker my-environment:local
sandcrab-image build ./trusted-context
sandcrab-image pull debian:12-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
```

- `root` imports a stable unpacked directory through the native directory
  packer. Coordinate writers. The shell must resolve within this directory.
- `docker` inspects a local Linux image and exports a stopped container
  pinned to that image ID. `pull` first requests an explicit registry
  digest using the operator's Docker credentials. The image stays
  cached. Neither mode starts a container. Temporary containers and
  anonymous volumes are removed after export. Docker export omits volume
  contents and can include Docker-generated filesystem entries.
- `build` executes a trusted local Dockerfile with Docker Buildx's tar
  exporter. Review the Dockerfile, builder, context and ignore rules
  before use. Builds can run commands and use the network. Keep secrets
  outside both the context and the resulting tree.

Use Docker with support for `create --pull=never --platform` and, for
multi-platform indexes, `image inspect --platform`. Builds need
`docker buildx build --output type=tar,dest=-`. Image preparation
defaults to the operator CPU. Select `--platform linux/amd64` or
`--platform linux/arm64` to match the service. The helper fails on missing
tool support or an incompatible platform. Docker's own storage and pull
limits apply separately. The default command deadline is ten minutes
(`--timeout 15m` changes it). Container cleanup has a separate 30 seconds.
If creation or cleanup is interrupted, inspect Docker's retained containers.

To prepare on a different machine, `--output` writes a new plain tar
without contacting Sandcrab. Transfer it privately and verify its digest
before import. On the service host, `archive` needs only the native CLI.

```sh
sandcrab-image --platform linux/amd64 --output root.tar build ./trusted-context
sandcrab-image --endpoint http://127.0.0.1:9011 --token-file /etc/sandcrab-client/token --profile default archive root.tar
```

Use trusted local staging space for one plain tar up to 1 GiB. Archive
inputs must be merged root filesystems. Docker save bundles, OCI layouts,
compressed archives and individual layers are unsupported. Checks include
a 100,000-entry limit, path and node types and an executable `/bin/bash`.
The service enforces its own [template limits](../../../../crates/sandcrab/docs/templates.md)
including profile transfer bytes, storage and execution identity.
An import receipt identifies stored files. Opening the rootfs still
requires compatible binaries, a loader, libraries and safe runtime anchors.
Image configuration such as `USER`, `ENV`, `WORKDIR`, `CMD` and `ENTRYPOINT`
is never applied to Sandcrab sessions. Choose trusted images since guest
programs and libraries still come from the template.

## Reuse a tool tree

Use the returned JSON `id` for each step. Put files at their intended
root-relative locations, for example `./bundle/usr/local/bin/check`.
Use a matching profile for every tree.

```sh
base=$(sandcrab-image root ./unpacked/rootfs | jq -er .id)
tools=$(sandcrab-image tools ./bundle | jq -er .id)
recipe=$(sandcrab-image compose "$base" "$tools" | jq -er .id)
sandcrab session open --template "$recipe" --rootfs
```

`compose` accepts two to sixteen distinct published tree IDs, bottom first.
Reuse those IDs across recipes. Only the session's writable layer changes.
The [native template lifecycle](../../../../crates/sandcrab/docs/templates.md#composable-recipes)
governs pins, deletion and recovery. Use `--expected-id SHA256` on import
to pin the normalized tree. After an uncertain reply, inspect the catalog
or the known ID before taking further action. The command never retries
publication or reruns a build.

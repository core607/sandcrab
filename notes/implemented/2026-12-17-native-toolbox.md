# Native guest command manifest

Date: 2026-12-17

## Problem

Python signature discovery ties the guest interface to an interpreter and one language's function model. Applications need discoverable local programs and caller-mediated operations under one command grammar without loading application code on the host.

## Decision

The [native guest CLI](../../crates/sandcrab/docs/sb.md) uses a versioned data manifest for discovery and typed arguments. This supersedes Python source discovery as the shared command interface. The caller chooses which tools and data enter the guest. Local programs run there, and caller-owned effects use [opaque host calls](../../crates/sandcrab/host-calls.md). The daemon remains independent of command schemas.

## Alternatives

Keeping [Python discovery](2026-12-14-optional-python-toolbox.md) requires packaging an interpreter even for compiled tools. Loading plugins on the host would execute untrusted code during discovery. Registering each command with the daemon would make application policy part of a privileged service.

## Consequences

Callers must keep their manifests and handlers consistent. The CLI cannot attest to file contents or authorize a request. A process may bypass it, copy a visible tool or modify a file after hashing. A caller must validate the exact bytes it uses and enforce revocation independently of help and discovery.

## Verification

[Executable tests](../../crates/sandcrab/tests/sb.rs) exercise discovery, typed invocation, file handling and input rejection. They establish the CLI contract independently of containment.

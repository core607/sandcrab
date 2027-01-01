---
name: deployment
description: Use when staging a provider release, verifying a consumer or planning a rollback.
---

# Verify a release

Confirm the target, tested commit, matching packages and rollback point. Release approval covers only the assigned repositories and installations.

1. Follow [pre-push checks](../pre-push-checks/SKILL.md) and the [installation instructions](../../../crates/sandcrab/docs/installation.md). Test a clean installation from the candidate archive. Verify the checksum, reported version and enabled capabilities.
2. Before a live change, drain active writers and preserve a consistent recovery point including binaries, configuration, runtime and storage. Rehearse recovery on disposable data. Keep operator details outside the repository.
3. Confirm release assets and consumer pins on the exact tag and revision. Verify the downstream path from a fresh client. A successful build alone cannot establish a working installation.
4. For uncertain activation, reconcile traffic, active revisions, retained metadata and new writes before retry or rollback. If already live, verify it rather than undoing it. If isolation or recovery safety is unknown, preserve state and escalate.
5. On failure withhold traffic and restore the previous verified state when that is safe. Escalate any recovery that could discard accepted writes. Report the package, checks, exceptions and actual deployment status separately.

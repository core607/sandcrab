---
name: review
description: Review a reported defect, change, pull request or module boundary. Distinguish semantic findings from automated checks.
---

# Reviewing a Sandcrab Change

For a review-only request, report findings without fixing files. An explicit request for fixes authorizes correcting reviewed defects within that scope.

Verify the live base and exact head, inspect committed and uncommitted changes, and read the owning implementation and documentation on both sides of changed interfaces. Follow [AGENTS.md](../../../AGENTS.md), the [threat model](../../../THREAT-MODEL.md) and any decision the change implements or supersedes.

## Trace the affected contract

- Authority: operator profiles and authenticated peers bound access; guest fields and caller labels do not elevate privileges. Domain authorization, credentials and outside effects remain caller-owned.
- Isolation: trace the actual workload identity, mounts, namespaces, seccomp and cgroups, including helper paths. Missing capabilities fail closed without unrestricted subprocess fallback.
- Lifecycle: admission remains held through confirmed containment; follow cancellation, expiry, launcher reaping, background descendants and uncertain cleanup before resource reuse.
- Storage: immutable identities, writable layers, active pins, deletion markers and capture lifetimes agree with their owners. Recovery must not destroy state whose ownership is uncertain.
- Protocols: trace producers and consumers, retry and duplicate observation, operation identity, lost replies and restart. Acknowledgement of transport is distinct from a caller's committed effect.
- Bounds: include encoded bytes, pending work, retries, output, time and retained results; observe empty, oversized and multibyte cases.
- Evidence: exercise the real changed entry path and independently observe effects. Mocked or scripted success does not establish native isolation, model usability or deployed performance.
- Documentation: correct current contracts and related decisions in the same change; preserve proposed and historical status and follow [prose-standard](../prose-standard/SKILL.md).

## Follow ownership and evidence

For a defect establish the affected revision and reproduction path. For a structural change trace one decision from caller to owner and tests. Compare actual calls, data freshness and configuration sources with the [design](../architecture-design/SKILL.md). Vary policy at its source. Identify cycles, exposed internals or duplicated authority by consequence, not file count. For moves check loaders, test discovery, package exports, exclusions and startup from a clean artifact. Verify reuse exceptions and [retired paths](../find-simplifications/SKILL.md). Trace failures through [production readiness](../production-readiness/SKILL.md).

Reuse a trusted semantic review for the exact comparison and covered scope. Check the actual report and omitted files. Builds and [optional advisory reviews](../../../.github/workflows/deepseek-review.yml) cannot replace mandatory gates. Missing advisory output alone is not a blocker. Respect configured automation; do not independently enable or dispatch paid review without authorization. Where useful and permitted, fill a coverage gap with independent read-only review. Label self-review and remaining gaps. Reproduce material findings, resolve confirmed defects within scope and recheck after changes.

Report a concrete defect with its location, trigger, impact and evidence. Prioritize correctness, authority and lifecycle over style; separate blockers from suggestions. Do not invent findings to fill a checklist. If none remain, say so and name the relevant checks or evidence still unavailable.

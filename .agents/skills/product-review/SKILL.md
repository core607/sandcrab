---
name: product-review
description: Use to scope a behavior, trust boundary or architecture change before implementation.
---

# Review the caller journey

Read the [service decision](../../../notes/implemented/2026-11-02-sandcrab-lightweight-service.md) and [threat model](../../../THREAT-MODEL.md). Trace one real consumer through the public API. Identify the host operator, application and guest, who controls each byte, and which state survives cleanup or restart. Confirm that opting out leaves the default installation usable.

For a rewrite, compare the current owning decision and operational contract with the proposed outcome. Cite the actual trade-off and preserve every applicable isolation and recovery guarantee. For a new choice outside the approved task that expands authority or changes durability, use the [decision template](../../../.github/ISSUE_TEMPLATE/decision.md), include the strongest alternative and get an explicit owner decision before enabling it. An assigned choice needs no second approval. Record lasting rationale through [maintain-notes](../maintain-notes/SKILL.md).

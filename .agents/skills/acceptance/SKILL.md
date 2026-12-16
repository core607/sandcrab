---
name: acceptance
description: Use to plan and verify an observable provider result with an independent consumer.
---

# Verify the outcome

For each behavior state the actor, initial conditions, action and observable result. Exercise the published entry point on the exact candidate. Pair the success case with the nearest refusal and inspect files, admission and process state after cleanup. Use disposable fixtures and keep credentials and private paths out of evidence.

- For execution and isolation, use the [native checks](../../../crates/sandcrab/docs/verification.md). Include interrupt, denied operations and cleanup when those contracts change.
- For storage, reopen through a fresh client, try a stale identity or invalid input, and verify both stored bytes and refusal effects.
- For SDK changes verify the documented call from an independent program. Distinguish wire-level, scripted and model-driven evidence. An agent report alone cannot establish an external effect.

Record the command, environment, exact head, results and remaining gaps in the [PR](../../../.github/pull_request_template.md). Use [pre-push checks](../pre-push-checks/SKILL.md) to select required jobs.

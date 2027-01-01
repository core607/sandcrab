---
name: acceptance
description: Use to plan and verify an observable provider result with an independent consumer.
---

# Verify the outcome

For each behavior state the actor, initial conditions, action and observable result. Exercise the published entry point on the exact candidate. Pair the success case with the nearest refusal and inspect files, admission and process state after cleanup. Use disposable fixtures and keep credentials and private paths out of evidence.

- For execution and isolation, use the [native checks](../../../crates/sandcrab/docs/verification.md). Include interrupt, denied operations and cleanup when those contracts change.
- For storage, reopen through a fresh client, try a stale identity or invalid input, and verify both stored bytes and refusal effects.
- For SDK changes verify the documented call from an independent program. Distinguish wire-level, scripted and model-driven evidence. An agent report alone cannot establish an external effect.

## Compare the released and proposed paths

For a changed [command contract](../../../crates/sandcrab/docs/sb.md), use the same inputs across the affected SDKs. Test public constructors as well as helpers. Generate the manifest, read it through the actual launcher and invoke the guest program. Check root, group and leaf help without executing targets. Pair valid cases with invalid registrations, malformed arguments, target confusion and file substitution. Exercise direct host requests without the launcher: visibility is not permission. Test denial and revocation at the caller's authorization boundary. Verify that rejected calls start no effect and reconcile work already accepted.

Test the released and candidate readers against both writers, including persisted manifests in reused workspaces. Record versions, accepted and rejected combinations, upgrade order and the safe reverse sequence. Exercise mixed nodes where relevant. A local dependency override tests a candidate, not a published package or downstream adoption.

For a replacement, capture a distinguishing failure before the switch. Exercise success and failure through the delivered entry. Verify the active implementation, retired paths absent from artifacts and registrations, data readability and recovery. For writes, lose a response after commitment, reconcile by identity and inspect the authoritative record through a fresh reader. For intermittent failures reproduce timing or load and verify quiescence, not just a green rerun.

## Test a cost claim

Compare baseline and candidate on the same work, limits, versions and load. Include small and growing inputs. Count discovery turns, guest launches, host calls, storage reads and transferred bytes separately where affected. Measure end-to-end elapsed time across repeated trials and report spread, cold and reused state and failures. Fewer calls or a shorter help listing alone cannot establish lower latency. Respect the [density checkpoints](../../../AGENTS.md#verification-and-delivery).

Record the command, environment, exact head, results and remaining gaps in the [PR](../../../.github/pull_request_template.md). Use [pre-push checks](../pre-push-checks/SKILL.md) to select required jobs.

---
name: production-readiness
description: Trace failures and diagnostics or assess changes to runtime dependencies, resources, packaging, startup, upgrade and recovery. Does not authorize a live operation.
---

# Follow a failed operation

Use permitted disposable fixtures and only the relevant checks. Fixing a misleading diagnostic does not require rehearsing an installation.

## Can the caller and operator act?

Follow the same operation through the affected SDK, transport, service, guest and cleanup. Distinguish invalid input, denial, cancellation, unavailability and an uncertain effect where each needs different action. A disabled capability is not an empty result. Preserve the first failure separately from cleanup and show what remains usable after partial success.

Check the public response, including machine-readable status, for the affected action, what is known about the caller's work and a safe next step. Where detail would disclose protected state, keep public failures indistinguishable. After a lost reply, reconcile against the operation's authoritative identity before retrying. Transport success alone cannot establish a [host effect](../../../crates/sandcrab/host-calls.md).

Starting only from a caller observation or opaque reference, locate the operation, stage, outcome and sanitized cause in restricted diagnostics. Try two causes behind the same symptom. Inspect messages, nested failures, URLs and telemetry for credentials, raw payloads or private paths. Limit access and retention. Distinguish ordinary refusal from sustained faults without per-request metric labels.

## Can a clean installation recover?

For readiness or a changed runtime contract, start with the actual [installation materials](../../../crates/sandcrab/docs/installation.md), declared prerequisites and minimum configuration on a disposable target. Vary an essential setting at its source. Confirm its effect and safe failure when invalid or missing. Run a real operation, not just a process check.

Exercise the affected budgets, growth, dependency loss and return, bounded timeouts, retries and restart during work. Inspect retained state, containment, admission and cleanup before reuse. Include prior data, interrupted migration and viable recovery with the shipped instructions, available capacity and time. Identify who can recover and how new writes stay protected. Report artifact, environment, observed recovery and gaps through [acceptance](../acceptance/SKILL.md). Leave live changes to [deployment](../deployment/SKILL.md).

---
name: architecture-design
description: Challenge a requirement, dependency, contract or technology choice from the first discussion, again before implementation and when a premise changes.
---

# Decide what belongs in the provider

Start when a proposal changes who decides, what crosses a boundary, which state survives or what must run. A local repair within the existing contract needs no design exercise. Use the [provider review](../product-review/SKILL.md) for actors, permissions and decisions.

## While choices are open

Trace an actual operation from a public entry through the launcher or service to the caller's observation. Separate the requested outcome and explicit constraints from a suggested mechanism and unverified assumptions. State which failure needs fixing. Compare the proposal with the smallest viable change, including keeping or removing behavior, on the same inputs and failures. Give the decisive observation, cost and what would change the choice. Investigate objections before defending or revising it.

For example, if tools are hard to find, first test the existing [command manifest](../../../crates/sandcrab/docs/sb.md). A missing group description and a missing execution capability are different problems. A caller can select commands without giving the daemon a dependency on application identities. Neither listing nor hiding a command authorizes its effects.

For technology choices, compare existing facilities, platform support, maintained components and a focused implementation where plausible. Check supported versions, isolation fit, maintenance and security history, transitive dependencies, licensing, installation and upgrade costs, ownership and exit. Test decisive unknowns. Before building custom infrastructure show where reuse or adaptation falls short, what remains out of scope and who tests edge cases and maintains it. Respect a mandated choice and surface conflicting constraints.

## Before writing code

Even for a direct assignment, reassess the whole design from the original need. When permitted and available, obtain an independent read-only challenge from the same model. Supply requirements, constraints, acceptance, unranked alternatives, evidence and gaps without a preferred verdict. If unavailable or inconclusive, make a fresh self-assessment and name the missing independent evidence. A pending request is not a review. This is not another approval.

- Who owns each fact and when must it be fresh? Trace both directions of calls, including callbacks. Try dependency loss, stale state and a permission change between admission and use.
- Trace variable policy and environment settings to one authoritative source and validation. Do not hard-code policy copies as constants or fallback defaults.
- Who can diagnose, recover, upgrade and retire the path? Include the repeated work on a failing request, not just the shortest successful path.

For a major change of model or full refactor, design anew and rebuild the entire affected responsibility by default. Preserve valid contracts, data readability, safety, recovery and regression cases. Reuse old implementation only with evidence of continuing value, matching semantics and dependency direction, maintainable quality and isolated tests for the new success and failure cases. Plan [retirement](../find-simplifications/SKILL.md) with actual consumers, not a permanent second engine.

State what to keep, revise or omit, the counterexample that tests it and any unresolved choice. Resolve material objections. Give each implementation owner the invariants and failure examples. Revisit changed premises and verify the integrated result through [acceptance](../acceptance/SKILL.md).

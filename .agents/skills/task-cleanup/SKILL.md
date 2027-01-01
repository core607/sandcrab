---
name: task-cleanup
description: Inventory or account for temporary build, test and diagnostic resources at completion, failure, interruption or handoff. Not for general host maintenance or code removal.
---

# Account for scratch resources

Keep temporary inputs separate from deliverables. Track the creating task, purpose, rebuild inputs and last consumer. An inventory request is read-only. Completion grants no deletion authority.

- Match each candidate to creation records. A shared account, age, path or ignored status proves neither origin nor disuse. Check active pins, workers, open handles, locks, pending retries and downstream tests. Never stop other work to clear a resource.
- Protect user edits, shared caches, releases, rollback inputs and required evidence. Preserve enough permitted information to diagnose a failure or resume. At handoff name retained items, consumers and when to reconsider them.
- Reclaim only verified task-owned, unused, reproducible scratch within existing permission and retention rules. Do not treat service-managed state as scratch. Keep uncertain items without blocking independent work.

For authorized removal measure scoped usage and filesystem free space separately. Inspect ancestors and contents from a trusted root. Exclude links, mount crossings, ambiguous aliases and mixed trees. Recheck authority, identity, contents, containment and use immediately before acting. Use an exact operation safe against redirection. Skip changed or uncertain targets rather than sweeping the parent.

Verify removal and retained outputs. Measure again on the same basis; an unlinked file may still occupy blocks. Reconcile partial results before retrying. Report leftovers and cleanup failures separately from the original outcome.

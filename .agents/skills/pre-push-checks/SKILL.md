---
name: pre-push-checks
description: Use when preparing a push or pull request, or assessing delivery readiness.
---

# Pre-Push Checks

Confirm the repository, branch and worktree state, fetch the live base when needed, and inspect the complete outgoing diff, including untracked files. Reinspect after integrating another change.

## Split by observable outcome

Keep one owner for the integrated outcome. Identify dependencies and carry the agreed constraints and failure examples across slices. Before parallel work, name the issue, branch base, owner, changed surface and acceptance check for each PR. Keep one behavior and its tests together. Inspect the actual merge base again after rebasing or integrating a dependency. For a provider change, follow [product review](../product-review/SKILL.md) and [acceptance](../acceptance/SKILL.md).

Run `python3 scripts/check_pr_size.py origin/main --cached` before committing and `python3 scripts/check_pr_size.py origin/main HEAD` before pushing. Substitute the fetched target for stacked branches. Above 500 review lines or 25 files, split independent work or explain the shared failure mode in the PR. More than 1,000 review lines fails. Count both additions and deletions, one line for a removed file, and only the file count for binary files and the specified package locks.

## Select evidence

[Repository checks](../../../.github/workflows/repository-checks.yml) own document, skill and generation verification. Run its commands for changes to those surfaces; regenerate stubs before checking skill metadata changes.

[Rust and benchmark checks](../../../.github/workflows/ci.yml) own the pinned Docker Rust check and collector tests. Run the affected commands without replacing Linux verification with host-only compilation.

- Isolation, lifecycle and native API changes require the real Linux [conformance runner](../../../crates/sandcrab/docs/verification.md); unit tests alone do not establish containment.
- Published SDK or adapter changes use [evaluation preflight](../../../.github/workflows/evals.yml) and the [SDK contract](../../../evals/sdk/README.md).
- Installer, packaging or first-use changes use [readiness acceptance](../../../.github/workflows/sandcrab-readiness.yml); release materials and documented commands must be tested together.
- Benchmark and eval changes verify collector/grader integrity and successful work, keeping scripted and paid-model evidence distinct; [benchmark documentation](../../../benchmarks/density/README.md) owns measurement operation.
- Select downstream acceptance when a change affects a consumer contract, using the [released-archive workflow](../../../.github/workflows/downstream-release.yml).

Use the owning workflow's actual commands and path coverage; report skipped or unavailable checks honestly. Local JVM checks use the Gradle Wrapper without `--no-daemon`. Full density runs follow the limited checkpoints in [AGENTS.md](../../../AGENTS.md), not every PR.

## Check disclosure

Inspect staged bytes, paths, file types, generated files, authorship and message before committing. Before pushing, resolve every effective write destination after rewrites. Compare the host, stable repository ID, owner, visibility and exact target ref with independently authorized values. Reject redirects, unverifiable targets and extra recipients. Review each outgoing commit, including side parents, deleted files and metadata.

Check audiences for branch names, PRs, advisory review, logs, artifacts and releases separately. Verify claims and inspect private details, credentials, attachments and hidden metadata. Hold only the unverified disclosure. If material escaped, stop propagation and report a safe locator privately without reproducing the content.

## Deliver

Fix relevant failures before an ordinary push. An environment failure needs the command, observed error and missing capability; do not substitute a manual imitation for a required check or bypass hooks without authorization.

Commit on a short-lived branch, push normally, verify the remote head and open the PR. Describe the problem, resulting behavior and selected validation. Read back required author attribution on the commit and PR body.

Review the exact head and address blocking findings. Wait for every applicable CI check, including any newly required by a changed head. A skipped job provides no evidence. Merge only after those checks and review complete; read back the final commit and its attribution, and verify applicable post-merge checks. A merge alone does not prove deployment or a published release.

Read back every authorized transition. Reconcile an ambiguous result before retrying. A queued merge is not a merge. Verify dependents before removing a branch. Use non-closing references until all required work lands and the issue's outcome passes acceptance. Check the integrated parent outcome separately.

Within the assigned task, drive delivery without repeated approval requests. Stop for an actual blocker or a decision outside the authorized scope, while continuing independent work.

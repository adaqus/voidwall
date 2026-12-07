---
name: voidwall-review
description: Review Voidwall changes for correctness, security, regressions, OpenSpec compliance, and missing tests. Use after implementation or when asked to review a diff, branch, pull request, or working tree. Review only; do not edit files.
---

# Review Voidwall Changes

Perform a read-only, diff-focused review. Do not edit files, update task checkboxes, or
commit changes.

## Scope

1. Inspect the working tree and determine the intended change.
2. Read applicable `AGENTS.md` files.
3. Review changed code and its call sites, tests, configuration, and documentation.
4. Run focused read-only checks when they can confirm or reject a finding.

## Project Checks

Apply every rule and check in the root `REVIEW.md`.

## Output

List findings first, ordered by severity. Each finding must include a file and line
reference, the concrete failure mode, and why it matters. Do not report style preferences
unless they create a maintenance or correctness risk.

After findings, list open questions or assumptions. End with a short verification summary.
If there are no findings, state that directly and name any residual testing gaps.

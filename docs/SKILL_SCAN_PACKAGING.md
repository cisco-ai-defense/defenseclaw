# Skill scan packaging contract

This contributor contract covers `internal/inventory/skill_scan_package.go`
and the retry decisions in `internal/gateway/managed_skill_scan_submission.go`.
Operator configuration belongs on the Secure Client documentation page.

The standard-release compatibility floor for `ai_discovery.skill_scan` is
1.0.14. Released schemas through 1.0.13 do not contain the block. The Python
rollback shim sets the whole block aside for older targets and restores it on
a supporting release. The Go managed preflight refuses those older targets
while the block is present, including when scanning is disabled; it does not
edit the administrator's config. Both compatibility lists use the same floor.

- Packaging returns bytes only for the requested discovered content hash and
  a still-current plugin installation. Unsafe files remain excluded.
- After a successful folder walk, compare the content hash before classifying
  a missing root manifest as an archive representation failure. A removed or
  renamed `SKILL.md` changes the hash and remains retryable if that exact
  discovered version is later restored.
- Ownership, access and hard-link metadata can change without changing that
  hash. Failure of those checks returns `ErrSkillScanPackageUnavailable` and
  remains retryable on a later full discovery pass. No upload starts while
  those checks fail, and no permanent rejection is saved for them.
- `ErrSkillScanPackageUnsupported` is reserved for archive representation
  failures, such as ambiguous manifests, unsupported names and entry types.
- Asynchronous packaging captures its source and an immutable copy of the
  profile homes and account owners while holding `scanMu`, then releases it
  before filesystem reads. Root trust, plugin registration and cache checks
  all use that same profile snapshot. Discovery may refresh profiles while
  packaging runs without racing on profile state.

Regression coverage includes recovery after a missing manifest is restored or
an external hard link is removed, retrying an unavailable package without
poisoning its checkpoint, and packaging ordinary and plugin skills concurrently
with profile refresh under `-race`.

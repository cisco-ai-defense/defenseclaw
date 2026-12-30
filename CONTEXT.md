# Running change summary

## Secure Client endpoint config polling and recovery records

PR #1580 fetches tenant generation and the optional AO proxy from the CMID
config API, retaining explicit AVC precedence and serializing bootstrap cache
acceptance with config reloads. The polling interval participates in downgrade
set-aside and restoration, with snapshot digests preserving concurrent edits.
The review fix serializes both operations through the recovery-record sentinel
before acquiring the config writer lock. Record reads, writes, rollback and
cleanup stay inside that transaction, preventing a failed command from deleting
another command's recovery data. Existing digest checks remain in place.

The concurrency regression fails on the previous implementation. Four cases
cover competing downgrades and downgrade/restore overlap, with successful and
rejected config writes. The upgrade, migration and config-writer suites pass 382 tests with two skips;
Ruff, the skill freshness check and whitespace checks pass. The socket test
requires execution outside the sandbox. This review supplied no numeric PRS.

## Secure Client skill scan forward-port and review fixes

PR #1585 forward-ports `be141de` from the enterprise release branch to main.
It preserves main's agent-install collection and runtime compatibility entries.
The review fixes keep ownership and hard-link metadata failures retryable,
capture an immutable profile context for asynchronous packaging, retry a
discovered version after its missing manifest is restored, and shorten
the operator documentation paragraphs. The config catalog is regenerated for
the schema additions already in the port and main's 1.0.13 release history.
The Python rollback shim and Go managed downgrade preflight use 1.0.14 as
the first standard release supporting the skill-scan block; older targets
set it aside or refuse the downgrade, including for disabled scans.

Implementation and regression coverage are in `internal/inventory/`,
`internal/gateway/managed_skill_scan_submission_test.go`, and
`docs/SKILL_SCAN_PACKAGING.md`. Secure Client authorization, the off switch,
no-follow reads, owner checks, content-hash matching and plugin-currentness
checks remain enforced. Discovery locks are released before package I/O.

The metadata, profile-race and missing-manifest findings were reproduced before
their fixes. Focused inventory and gateway regressions pass under `-race`;
the docs Python suite passes 49
tests. Broader verification results are recorded in the PR. No numeric PRS was
provided by this review.
The downgrade-floor correction was reproduced in both implementations. The
upgrade-shim suite passes 294 tests with 2 skips, including the Go/Python floor
parity and downgrade/restore checks. Managed preflight regressions pass under
`-race`; Ruff and Go vet pass for the affected code.
The concurrent-refresh test fixture replaces cloned copies of its original
home and owner lists, preserving per-user mode for subsequent linked-plugin
discovery on Windows. A mode-invariance assertion reproduces the old fixture
failure independently of the host OS.
Packaging regressions pass five repetitions under `-race`; inventory vet and
Windows cross-vet pass. Native Windows results are tracked in the PR checks.

The additional CMID checkpoint concern is unverified: the credential provider
exposes token acquisition and invalidation, without a stable enrollment-owner
identity. This change makes no re-enrollment isolation guarantee and does not
derive checkpoint identity from a rotating token.

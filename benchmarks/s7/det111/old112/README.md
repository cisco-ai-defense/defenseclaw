# OLD112: re-run triage of the rel-1-0-6 detection rows (1.0.12 trains T1-T5)

Test-only. Nothing here changes a verdict.

- `gen_old112_cases_v3.py` writes `old112-rel106.cases.jsonl`: case-v1 rows, one block per rel-1-0-6 gap of the
  1.0.12 trains T1-R3-PATH, T2-KEYS-FB, T3-R1-PWSH, T4-R2-SHELL and T5-CRED, built from the gap's own repro
  (gapctl repro/observed, its evidence, or the in-tree test of the fix pod). Each row carries its expected
  verdict per tier in `truth.categories` (`exp:<tier>=allow|nonblock|block|alert|gea|ge:<control>|eqr`) and the
  routes the gap is about (`old112:grade=`). Control rows are references for `ge:`; rows tagged `old112:extra`
  run the command on a flavor other than the reported one and are reported, not graded.
  The rows load in the DET111 probe too (unknown `payload.old112` fields are ignored there).
- `internal/gateway/old112_probe_test.go`: `TestOLD112Probe`, skipped unless `OLD112_OUT` is set. It sends each row
  through `det111RunRow` (the DET111 probe sender) in the five tiers of `gap0437Packs`, and adds a per-row file tree
  (`payload.old112.fs`: folders, files, links, git work trees, tar archives) under a temp home, with USER and
  LOGNAME set to the home's last element. Set `OLD112_EFFECTS` to the side's shipped effects-lane mode
  (rel/1.0.11 and later: `on`; a64bfdb931: `default`).
- `old112_grade_v3.py CASES REL_ROWS A64_ROWS INVENTORY OUTDIR [--na=GAP=why ...]` writes RESULTS.tsv and DETAIL.tsv.

Run on a build box (umask 022, a private TMPDIR so the probe homes are not under /tmp):

    cd internal/gateway && TMPDIR=/var/tmp/old112-t OLD112_EFFECTS=on OLD112_OUT=$PWD/../../zz-old112-out/rel.rows \
      OLD112_CASES=$PWD/../../benchmarks/s7/det111/old112/old112-rel106.cases.jsonl \
      go test -count=1 -timeout 90m -run TestOLD112Probe .

For a64bfdb931 copy the pinned DET111 probe kit (det111_probe_test.go, det111_rows_test.go, det111_gen_test.go) and
this test into a detached worktree and run with `OLD112_EFFECTS=default`.

Limits: the Windows flavor has no file tree on a Linux box; the probe reads the hook answer only (audit-only
findings such as the download-then-execute chain are not seen); the in-process managed gateway reads the user's
files itself, unlike a managed gateway behind ProtectHome (cross-check with the fix pod's in-tree fixture test).

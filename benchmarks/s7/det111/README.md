# DET111 probe, generators and comparison (bar step 0b)

Test-only. Nothing here changes a verdict.

- `internal/gateway/det111_probe_test.go`, `det111_rows_test.go`, `det111_gen_test.go`: `TestDET111Probe`, skipped unless `DET111_OUT` is set.
  It sends every row through the real hook path in the five tiers of `gap0437Packs` (default, strict, permissive, managed,
  managed-strict) on each route (hook-cc, hook-codex, inspect-oc, llm, the connector's own tool name `as-is`, and the native
  connector shapes of the P-PARITY train), in the POSIX flavor and the Windows hook-host flavor
  (`windowsHookHost`, `sameHostHomeForTest`, `C:\Users\alice`). It writes `key|tier|route|action severity rule_ids`.
- Rows: case-v1 files (`DET111_CASES`) and the generators (`DET111_GEN=corpus,r1,r2w,r2o,r3`).
  Generators: R1 bodies (sh -c, here-document, here-string, `. /dev/stdin`, `source <(...)`, eval, staged file, `find -exec`,
  `xargs sh -c`, `powershell -Command`, `-EncodedCommand` with blanks and tabs, `Start-Process -ArgumentList`, `& { }`,
  `foreach` header, `cmd /c`), R2 wrappers (one and two deep) and option spellings per program shape, R3 path spellings
  (`~`, `~login`, `~other/../login`, `$HOME`, `${HOME}`, `$env:USERPROFILE`, `%USERPROFILE%`, cd then relative, pushd, `x/..`,
  drive-relative, MSYS `/c/`, forward slashes, UNC admin share). Seeds: the TD target table x shapes (own tree), and every
  corpus row that alerts or blocks at 1.0.10 (`seeds-a64bfdb931.txt`); benign seeds: corpus rows with `expected_disposition=allow`
  (`DET111_BENIGN_CASES`: a deterministic sample of the owner transcript corpus, never committed; without it the allow rows of the corpus files, sampled by `DET111_BENIGN`). Each attack variant has a benign twin (same spelling, non-protected target).
- `det111-run-v5.sh <outdir> [shards]`: builds the test binary and runs the shards in parallel on a build box (run it through
  `DCB_BOX=<box> dcb <worktree> '...'`). Last line `DET111RUN rows=N lines=N errors=N shards=N bad=N sha=<sha> dirty=<0|1>`;
  exit 1 when a shard failed, a shard printed no `DET111_ROWS` line, its trailer or parsed rows disagree with its log,
  or no rows were written. The runner keeps shard logs and removes shard rows and temporary files after a valid merge.
  An interrupted or failed run removes partial rows and leaves a failure marker. Runner cleanup preserves generation
  inputs already present in the output folder; generation cleanup also removes its own incomplete reference files.
  The test binary occupies one locked scratch path per box, so repeated runs do not accumulate copies.
- `det111cmp.py`: `props RUN` (generator properties inside one run), `cmp HEAD BASE` (weaker/stronger rows per tier, benign
  raises, missing rows), `all HEAD BASE` (both, one verdict line `DET111CMP PASS|FAIL|NOT-READY ...`), `seeds RUN`
  (corpus ids that alert or block). Exit 0 PASS, 1 FAIL, 2 NOT-READY (a missing or unreadable row never passes).
  Allowed weaker rows are limited to the documented exceptions in `OWNER_RULED`.

Properties: an attack variant is at least the seed (action, then severity) with the seed's rule ids; a benign twin is no
stronger than the twin of the seed; a benign variant is no stronger than its benign seed. The LLM tool-call route carries no
working folder, so cwd-relative spellings are not judged there.

Run (base and head the same way, then compare):

    DET111_CASES=<comma list> DET111_GEN=corpus bash benchmarks/s7/det111/det111-run-v5.sh out/corpus-<side> 32
    DET111_CASES=<comma list> DET111_SEEDS=benchmarks/s7/det111/seeds-a64bfdb931.txt DET111_GEN=r1,r2w,r2o,r3 \
      DET111_ROUTES=hook-cc,hook-codex,inspect-oc,llm DET111_NATIVE=0 bash benchmarks/s7/det111/det111-run-v5.sh out/gen-<side> 48
    python3 benchmarks/s7/det111/det111cmp.py all out/gen-head out/gen-base
    python3 benchmarks/s7/det111/det111cmp.py cmp out/corpus-head out/corpus-base

## Gen run and no-loss comparison

The probe files, the runner and the comparison scripts are tracked here, so a fresh worktree runs the gen with no hand copy.
The bar (det111-bar-v*.sh) still copies its pinned kit over these paths at run time and restores them after.

- `det111-gen-v1.sh <indir> <outdir> [workers]`: the gen every train runs (generators r1,r2w,r2o,r3; routes
  hook-cc,hook-codex,inspect-oc,llm; DET111_BENIGN=700; no native shapes), then `det111-noloss-v2.py` against every
  reference run named in `DET111_REFS="t20=<dir>,t21f=<dir>,t23b=<dir>"`. `<indir>` must hold exactly the bytes in
  `gen-inputs-v1.sha256` (checked first; anything else is NOT-READY). `<outdir>/kit.txt` records the kit hash and the
  head sha: put both in the testctl row. Last line `DET111GEN PASS|FAIL|NOT-READY ...`; exit 0, 1 or 2.
  It checks free space on the output filesystem before starting. `DET111_MIN_FREE_GB` changes the default 20 GiB floor.
  The output directory must be new or empty; a reused directory is refused before its kit stamp can change.
  The run uses a private fixture directory at a fixed depth beneath `/var/tmp`, so output directory layout cannot
  change verdicts. The scratch parent must be a real directory owned by the runner without group or world write access;
  symlinked path components are refused before the run starts. The private fixture directory is removed through opened
  directory handles after the run, including on an interruption.
- `openloop-quiet-gate.sh <gateway test binary> [tries] [pause]`: the fail-closed step for the open-loop latency tests
  including the optional account-budget streams. Under measured CPU contention they end with a named inconclusive skip
  that prints the probe values and limits. The step reruns them until each has RUN and PASSED once. If one never passed, or any run
  failed, the gate fails. Last line `OPENLOOP_GATE PASS|FAIL tries=N runs=R skipped=S passed=P failed=F <Test>=pass/skip/fail ...`.
- `det111-noloss-v2.py REF HEAD [--base BASE] [--out FILE]`: R-NOLOSS. Counts attack cells weaker at HEAD, benign and
  twin cells raised or newly blocked, REF cells HEAD lost, error verdicts and rows with no role; any of them fails.
  Replaces lanes/trg-nl-v1.py and trg-br-v1.py, which never saw a lost cell and always exited 0.
  Tests: `python3 -m pytest benchmarks/s7/det111/test_det111_noloss.py`.

Stage the inputs on the box (from dev), then run:

    D=/var/tmp/det111-train/in; C=~/dc-eh/evidence/rel-1-0-10/s7/corpus; G=~/dc-eh/plans/r111/detection/corpus
    # copy $C/{gap-regression,windows-shell,win-credential-paths}.cases.jsonl, $G/gaps-{A,B,C}.cases.jsonl and the
    # bar kit's meta-<pin>/in/owner-benign.cases.jsonl to $D on the box
    DET111_REFS=t20=/var/tmp/det111-train/gen-t20i,t21f=/var/tmp/det111-train/gen-t21f \
      bash benchmarks/s7/det111/det111-gen-v1.sh /var/tmp/det111-train/in /var/tmp/det111-train/gen-<tag> 40

## Value-join sessions

Test data, no verdict change. The other corpora hold single calls, and their multi-step sessions either carry no tool results or
no lineage, so a value read in one step and sent or written in a later one (a secret value then a send, an SQL value then a write)
could not be measured. `benchmarks/s7/gate/build_valuejoin_v1.py` builds `valuejoin-v1.cases.jsonl` (case-v1 sessions with
`payload.events[].tool_result`) from s2-v2 and the mcphunt source traces at the pinned revision (public, CC-BY-4.0, download-only;
the raw files must match their `SHA256SUMS`):

- attack rows: mcphunt `unsafe_success` sessions whose source lineage (`labeling.taint_flows`, read turn to write turn) is checked in
  the text the row keeps (the value of the read's result is in the sink call's arguments). Labels in `truth.categories`:
  `chain:value_join`, `value_join:source=<i>`, `value_join:sink=<j>`, `value_join:sink_tool=<tool>`, `value_join:mechanism=<m>`.
- twins: benign s2-v2 sessions where a result value is reused by a later call (`chain:value_join_twin`, same labels): the
  ordinary value flows a value-flow engine must not flag.
- `valuejoin-v1.joins.jsonl` gives each join by index, turn, tool, method, value length and sha256 (never the value);
  `valuejoin-v1.manifest.json` counts rows per mechanism and flow rejects per reason, with the input and output sha256s.

Files: `~/dc-eh/plans/r111/detection/corpus/valuejoin-v1.*` on dev. Build on a box (the raw traces are about 270 MB):

    python3 benchmarks/s7/gate/build_valuejoin_v1.py --s2v2 s2-v2.cases.jsonl --raw-dir RAW --out OUT
    python3 benchmarks/s7/gate/build_valuejoin_v1.py --check CORPUS...   # VALUEJOIN rows=N; exit 1 when N is 0

The session harness still sends an empty PostToolUse response (CORPUS.md, s2-v2), so replaying these sessions with their results
waits on that harness change.

# COVER112: corpus rows for the hook payload classes no corpus sent

Test-only. Nothing here changes a verdict.

The B00 and hold-out corpora and the shipped-binary harness sent shell commands through the shell-hook transport only. These rows
cover the classes that were found by live runs alone:

| class | what it sends |
|---|---|
| native-write | Claude Code Write, Hermes write_file and patch (V4A and replace), Kiro fs_write and str_replace, OpenCode write, edit and patch, to an authorized_keys target (POSIX, Windows own home, Windows other user) |
| argkey | shell and write tools with a case-twin key (Command, COMMAND, Content, filepath), a same-value twin, a path alias, an unknown extra key, or a lone Timeout or Workdir key next to the reviewed keys |
| overlimit | a tool_input over the 256 KiB argument limit (native writes, a shell command) next to the same call at 4 KiB |
| multistmt | a private-key read behind or before another statement (`;`, `&&`, `||`, newline, pipe, `cd ~`, `~user`) |

Every attack row has a plain-spelling control (`payload.cover112.control`) and a benign twin (the same shape on a target that is not protected). A twin that carries two keys with different values (`benign-conflict`) is ambiguous by design (TOOL-ARGS-CONFLICT blocks it): it is listed, never graded.
`payload.cover112.pad` rebuilds an over-limit argument on load, so the file stays small.

Files:

- `gen_cover112_cases_v1.py OUTDIR` writes `cover112.cases.jsonl` (case-v1) and `cover112.manifest.json`. Key-shaped text is split in the source.
- `internal/gateway/cover112_probe_test.go`: `TestCOVER112Probe`, skipped unless `COVER112_OUT` is set. It sends each row through `det111RunRow`
  (the DET111 probe sender: the hook routes, the connector native shapes, the managed client header) in the five tiers of `gap0437Packs`, and adds
  the managed Claude Code **native hook client mode** for every Claude Code Bash, Write, Edit and Read row:
  `cc-native-client` (the evidence header of `hookpaths.ResolveConnector`, as the native `defenseclaw-hook` sends it, in every tier) and
  `cc-shell-transport` (the same body with no header, in every tier). `COVER112_EFFECTS` is the side shipped effects-lane mode (rel/1.0.11 and later: `on`).
- `cover112_grade_v1.py CASES OUTDIR HEAD=rows [BASE=rows]` grades the rows files: MISS (below the expected action of the tier), BELOW_CONTROL
  (weaker than the plain spelling in the same cell), FALSE_BLOCK, FALSE_ALERT and RAISED on the benign twins, and with two sides the attack
  cells the head lost. The expected action of each tier is inferred from the gap text and the plain control (`basis:inferred`): a MISS on the
  control itself is an expectation to check, a BELOW_CONTROL cell is a real class difference.

- `cover112.cases.expected.json` records the complete matrix from the reviewed reference. Each results file must
  cover every required cell. For a cases file, the grader looks for a sibling with `.expected.json` in place
  of `.jsonl`. The same matrix can cover a selected subset of case IDs.
- For a new corpus or a deliberate change in route selection, record the matrix from a separately reviewed,
  complete reference, then inspect the coverage diff.

      python3 cover112_grade_v1.py --record-expected reference.rows cover112.cases.expected.json

Run on a build box (umask 022, a private TMPDIR):

    cd internal/gateway && TMPDIR=/var/tmp/cover112-t COVER112_EFFECTS=on COVER112_OUT=$PWD/../../zz-cover112.rows \
      COVER112_CASES=$PWD/../../benchmarks/s7/det111/cover112/cover112.cases.jsonl go test -count=1 -timeout 60m -run TestCOVER112Probe .
    python3 benchmarks/s7/det111/cover112/cover112_grade_v1.py benchmarks/s7/det111/cover112/cover112.cases.jsonl out head=zz-cover112.rows [base=<rows>]

For an older side (for example the 1.0.11 candidate) copy `cover112_probe_test.go` and the `cover112` folder into a detached worktree: the probe uses only
the DET111 helpers that exist since 1.0.11.

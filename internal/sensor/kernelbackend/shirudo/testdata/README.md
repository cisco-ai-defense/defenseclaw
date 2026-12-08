# Recorded Shirudo output

Recorded on 2026-12-02 from the upstream Shirudo quickstart test VM
(github.com/shirudo-dev/shirudo at 01707d6e74426b0e292c3bc9b6839eff07bfcab6,
BSD-2-Clause, kernel artifact run 45212180772) on a disposable test machine.
They are tool output used as test data; no Shirudo code is in this
repository. The keys behind the serials and fingerprints were throwaway
keys of that VM.

| File | Command on the target |
|---|---|
| `status-ok.json` | `shirudo status --json`, no upatch loaded |
| `status-shield.json` | `shirudo status --json`, the DefenseClaw agent shield loaded |
| `export.jsonl` | `shirudo upatch map --all --json=<file>` after the shield refused 11 writes and recorded one observe-only read |

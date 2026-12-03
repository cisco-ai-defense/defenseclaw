#!/bin/bash
# det111-run-v5.sh <outdir> [shards]   run the DET111 probe on a build box, from the worktree root.
# Env passed through: DET111_CASES (comma list of case-v1 files, repo-relative or absolute), DET111_GEN, DET111_SEEDS,
# DET111_BENIGN, DET111_BENIGN_CASES, DET111_ROUTES, DET111_NATIVE, DET111_ONLY.
# Output: <outdir>/rows.txt (key|tier|route|verdict), meta.tsv, skipped.txt, stamp.txt, and one line
#   DET111RUN rows=N lines=N errors=N shards=N bad=N sha=<sha> dirty=<0|1>
# bad > 0 (a shard failed or the merged rows differ from a shard trailer/log) makes the exit code 1.
set -uo pipefail
case ${1:-} in -h|--help) echo 'usage: det111-run-v5.sh <outdir> [shards]'; exit 0;; -*) echo 'DET111RUN FAIL unknown option' >&2; exit 2;; esac
[ $# -ge 1 ] && [ $# -le 2 ] || { echo 'usage: det111-run-v5.sh <outdir> [shards]' >&2; exit 2; }
out=$1; n=${2:-16}
[[ "$n" =~ ^[1-9][0-9]*$ ]] || { echo 'DET111RUN FAIL shards must be positive' >&2; exit 2; }
root=$(pwd); mkdir -p "$out"; out=$(cd "$out" && pwd)
if compgen -G "$out/rows-*.txt*" >/dev/null || compgen -G "$out/log-*.txt" >/dev/null || compgen -G "$out/rc-*" >/dev/null || [ -e "$out/rows.txt" ] || [ -e "$out/rows.txt.tmp" ]; then
  echo "DET111RUN FAIL output dir already has shard or merged rows: $out" >&2; exit 2
fi
export GOTOOLCHAIN=${GOTOOLCHAIN:-go1.26.4} GOFLAGS=${GOFLAGS:--p=8}
abs() { local o=""; for f in ${1//,/ }; do case $f in /*) ;; *) f="$root/$f";; esac; o="$o${o:+,}$f"; done; echo "$o"; }
[ -n "${DET111_CASES:-}" ] && export DET111_CASES=$(abs "$DET111_CASES")
[ -n "${DET111_SEEDS:-}" ] && export DET111_SEEDS=$(abs "$DET111_SEEDS")
[ -n "${DET111_BENIGN_CASES:-}" ] && export DET111_BENIGN_CASES=$(abs "$DET111_BENIGN_CASES")
# One compiled binary per box. The lock prevents another run from overwriting it while shards use it.
T=${DET111_BUILD_SCRATCH:-/var/tmp/det111-build-scratch}
mkdir -p "$T" && exec 8>"$T/lock" && flock -x 8 || { echo "DET111RUN FAIL cannot lock build scratch"; exit 2; }
sha=$(git rev-parse --short=10 HEAD 2>/dev/null); dirty=$(git status --porcelain --untracked-files=no 2>/dev/null | wc -l)  # tracked changes only; the corpus inputs are untracked by design
go test -timeout 15m -c -o "$T/gw.test.next" ./internal/gateway || { echo "DET111RUN FAIL compile"; exit 3; }
mv "$T/gw.test.next" "$T/gw.test" || { echo "DET111RUN FAIL publish test binary"; exit 3; }
cd internal/gateway
runshard() {
  local k=$1
  local test_pid rc
  DET111_OUT="$out/rows-$k.txt" DET111_SHARD="$k/$n" nice -n 10 "$T/gw.test" -test.run '^TestDET111Probe$' -test.count=1 -test.timeout 180m > "$out/raw-$k.txt" 2>&1 &
  test_pid=$!
  if ! printf '%s\n' "$test_pid" > "$out/pid-$k"; then
    kill -TERM "$test_pid" 2>/dev/null || :
    wait "$test_pid" 2>/dev/null || :
    return 1
  fi
  wait "$test_pid"; rc=$?
  # A finished test must not leave a PID that TERM could later signal after reuse.
  if ! mv "$out/pid-$k" "$out/donepid-$k"; then
    printf '1\n' > "$out/rc-$k"
    return 1
  fi
  grep -aE '^(DET111_ROWS=|--- FAIL|FAIL|PASS|ok |panic:|fatal error)|_test\.go:[0-9]+:' "$out/raw-$k.txt" | tail -n 60 > "$out/log-$k.txt"
  printf '%s\n' "$rc" > "$out/rc-$k"
}
workers=()
stop_shards() {
  trap - HUP INT TERM
  local f pid k
  for f in "$out"/pid-*; do
    [ -f "$f" ] || continue
    read -r pid < "$f"
    k=${f##*/}; k=${k#pid-}
    if [[ "$pid" =~ ^[0-9]+$ ]] && [ -r "/proc/$pid/environ" ] && \
      LC_ALL=C grep -azFqx -- "DET111_OUT=$out/rows-$k.txt" "/proc/$pid/environ"; then
      kill -TERM "$pid" 2>/dev/null || :
    fi
  done
  for pid in "${workers[@]}"; do wait "$pid" 2>/dev/null || :; done
  cd "$root"
  python3 benchmarks/s7/det111/det111-clean-v1.py --out "$out" --runner-failed >&2 || :
  exit 143
}
trap 'stop_shards' HUP INT TERM
for k in $(seq 0 $((n-1))); do runshard "$k" & workers+=("$!"); done
wait
cd "$root"
merge=$(python3 benchmarks/s7/det111/det111-merge-v1.py "$out" "$n"); merge_rc=$?; echo "$merge"
bad=0; [ "$merge_rc" = 0 ] || bad=1
rows=0; lines=0; errors=0
if [ "$bad" = 0 ]; then
  LC_ALL=C sort "$out"/rows-*.txt.meta > "$out/meta.tsv.tmp" || bad=1
  if compgen -G "$out/rows-*.txt.skipped" >/dev/null; then
    LC_ALL=C sort -u "$out"/rows-*.txt.skipped > "$out/skipped.txt.tmp" || bad=1
  else
    : > "$out/skipped.txt.tmp" || bad=1
  fi
  rows=$(wc -l < "$out/meta.tsv.tmp"); lines=$(wc -l < "$out/rows.txt.tmp")
  errors=$(grep -c '|error' "$out/rows.txt.tmp" || :)
  [[ "$merge" =~ rows=([0-9]+)\ lines=([0-9]+)\ errors=([0-9]+)\ bad=0 ]] || bad=1
  [ "$rows" = "${BASH_REMATCH[1]:-x}" ] && [ "$lines" = "${BASH_REMATCH[2]:-x}" ] && [ "$errors" = "${BASH_REMATCH[3]:-x}" ] || bad=1
  [ "$rows" -gt 0 ] || bad=1
  if [ "$bad" = 0 ]; then
    mv "$out/meta.tsv.tmp" "$out/meta.tsv" && mv "$out/skipped.txt.tmp" "$out/skipped.txt" && mv "$out/rows.txt.tmp" "$out/rows.txt" || bad=1
  fi
fi
pd=$(git diff --stat a64bfdb931 HEAD -- . ':!internal/gateway/det111_*' ':!benchmarks/s7/det111' 2>/dev/null | wc -l); [ "$pd" = 0 ] && bi=1 || bi=0
printf 'sha=%s dirty=%s base_identical=%s rows=%s lines=%s errors=%s shards=%s bad=%s date=%s\n' "$sha" "$dirty" "$bi" "$rows" "$lines" "$errors" "$n" "$bad" "$(date -u +%FT%TZ)" > "$out/stamp.txt"
echo "DET111RUN rows=$rows lines=$lines errors=$errors shards=$n bad=$bad sha=$sha dirty=$dirty"
if [ "$bad" = 0 ]; then
  python3 benchmarks/s7/det111/det111-clean-v1.py --out "$out" || exit 1
  exit 0
fi
python3 benchmarks/s7/det111/det111-clean-v1.py --out "$out" --runner-failed || exit 1
exit 1

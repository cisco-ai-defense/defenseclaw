#!/usr/bin/env bash
# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

# Exercise the installer's real refresh functions without swapping an install.
set -euo pipefail
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
export DEFENSECLAW_HOME="$root/home"
export DEFENSECLAW_CONFIG="$root/config.yaml"
export DC_TEST_DATA_DIR="$root/other-data"
export DC_TEST_REFRESH_CALLS="$root/calls"
STAGING="$root/staging"
mkdir -p "$DEFENSECLAW_HOME" "$DC_TEST_DATA_DIR/hooks" "$STAGING/bin"
printf 'data_dir: %s\n' "$DC_TEST_DATA_DIR" > "$DEFENSECLAW_CONFIG"
cat > "$STAGING/bin/defenseclaw-gateway" <<'SH'
#!/bin/sh
test "$1" = connector && test "$2" = refresh-fail-modes || exit 2
shift 2
case " $* " in *" --help "*) echo "connector refresh-fail-modes [flags] --hold-owner int"; exit 0 ;; esac
for arg do
  test "$arg" != --data-dir || exit 3
done
test -d "$DC_TEST_DATA_DIR/hooks" || exit 4
printf '%s\n' "$*" >> "$DC_TEST_REFRESH_CALLS"
case " $* " in *" --hold-until-exit "*) echo 'Holding the hook fail modes'; sleep "${DC_TEST_HOLD_SLEEP:-0.2}" ;; esac
SH
chmod 700 "$STAGING/bin/defenseclaw-gateway"

installer="$(dirname "$0")/install.sh"
source <(sed -n '/^refresh_hook_fail_modes() {/,/^}/p' "$installer")
source <(sed -n '/^hold_hook_fail_modes() {/,/^}/p' "$installer")
source <(sed -n '/^finish_hook_fail_mode_hold() {/,/^}/p' "$installer")
source <(sed -n '/^end_hook_fail_mode_hold() {/,/^}/p' "$installer")
source <(sed -n '/^leave_hook_fail_mode_hold() {/,/^}/p' "$installer")
source <(sed -n '/^hook_fail_mode_hold_owner_args() {/,/^}/p' "$installer")
hook_fail_mode_refresh_probe() { return 0; }
warn() { printf '%s\n' "$*" >&2; }
HOLD_PID=""
HOLD_LOG=""

refresh_hook_fail_modes
hold_hook_fail_modes 4242
finish_hook_fail_mode_hold
test "$(wc -l < "$DC_TEST_REFRESH_CALLS")" -eq 2
grep -q -- '--hold-until-exit 4242' "$DC_TEST_REFRESH_CALLS"

# GAP-2347: the hold names its owner (this script, for a gateway that lists the flag) ...
grep -q -- "--hold-owner $$" "$DC_TEST_REFRESH_CALLS"

# ... and an install that ends leaves no helper that holds the hooks (GAP-2347). A helper that watches its owner
# lets go by itself once the installer is gone, so the exit path only has to forget it; one that cannot is ended.
: > "$DC_TEST_REFRESH_CALLS"
DC_TEST_HOLD_SLEEP=300 hold_hook_fail_modes 4242
helper="$HOLD_PID"
test -n "$HOLD_BOUND"
kill -0 "$helper"
leave_hook_fail_mode_hold
test -z "$HOLD_PID"
kill -0 "$helper"   # still running: it ends itself when it sees the installer gone
kill "$helper"; wait "$helper" 2>/dev/null || true

# end_hook_fail_mode_hold (the hold could not be taken, the gateway did not stop) ends the helper.
DC_TEST_HOLD_SLEEP=300 hold_hook_fail_modes 4242
helper="$HOLD_PID"
end_hook_fail_mode_hold
if kill -0 "$helper" 2>/dev/null; then echo "the hold helper outlived end_hook_fail_mode_hold" >&2; exit 1; fi
test -z "$HOLD_PID"

# Every way out of install.sh runs leave_hook_fail_mode_hold: its EXIT trap does.
grep -q "trap '.*leave_hook_fail_mode_hold.*' EXIT" "$installer"
# A staged gateway that does not list the flag (an older release) is not passed it.
printf '#!/bin/sh\necho "connector refresh-fail-modes [flags]"\n' > "$STAGING/bin/old-gateway"
chmod 700 "$STAGING/bin/old-gateway"
cp "$STAGING/bin/defenseclaw-gateway" "$STAGING/bin/new-gateway"
mv "$STAGING/bin/old-gateway" "$STAGING/bin/defenseclaw-gateway"
test -z "$(hook_fail_mode_hold_owner_args)"
mv "$STAGING/bin/new-gateway" "$STAGING/bin/defenseclaw-gateway"
test "$(hook_fail_mode_hold_owner_args | tr '\n' ' ')" = "--hold-owner $$ "
# A helper that cannot watch its owner is ended on exit.
HOLD_BOUND=""
sleep 300 & HOLD_PID=$!; helper=$HOLD_PID
leave_hook_fail_mode_hold
if kill -0 "$helper" 2>/dev/null; then echo "an unbound hold helper outlived the install" >&2; exit 1; fi
echo "test-install-data-dir-refresh: ok"

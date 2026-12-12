#!/usr/bin/env bash
# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

# End-to-end install/upgrade/rollback test for scripts/install.sh.
#
#   scripts/test-install-lifecycle.sh --assets DIR [--previous-assets DIR]
#       [--lanes "fresh upgrade-previous downgrade-fresh sandbox-rollback upgrade-no-agent-runtime upgrade-0.8.10 handoff drills macos-app"] [--keep]
#
# upgrade-0.X.Y upgrades from any published 0.x release (upgrade-0.8.4 imports
# a pre-v8 configuration).
#
# Every lane runs in its own throwaway HOME with the gateway on a free port,
# so it never touches the real install. DIR holds release-shaped assets
# (scripts/build-release-assets.sh or a downloaded release).

set -euo pipefail

ASSETS=""
PREVIOUS_ASSETS=""
LANES="fresh"
KEEP=false
LEGACY_VERSION="0.8.10"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --assets) ASSETS="$(cd "$2" && pwd)"; shift ;;
        --previous-assets) PREVIOUS_ASSETS="$(cd "$2" && pwd)"; shift ;;
        --lanes) LANES="$2"; shift ;;
        --keep) KEEP=true ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done
[[ -n "${ASSETS}" ]] || { echo "--assets DIR is required" >&2; exit 2; }

# Physical path: DefenseClaw refuses a data dir reached through a symlink
# (macOS /tmp and /var/folders are symlinks).
ROOT="$(cd "$(mktemp -d "${TMPDIR:-/tmp}/dc-lifecycle.XXXXXX")" && pwd -P)"
chmod 700 "${ROOT}"
TOOLS="${ROOT}/tools"
mkdir -p "${TOOLS}"
ln -s "$(command -v uv)" "${TOOLS}/uv"
# --color never: FORCE_COLOR would otherwise wrap the paths in escape codes,
# which then read as relative paths under the installer's working directory.
REAL_UV_CACHE="$(uv --color never cache dir 2>/dev/null || true)"
REAL_UV_PYTHON="$(uv --color never python dir 2>/dev/null || true)"
# cosign stays off the lane PATH, so installers only see it through with_cosign.
COSIGN_BIN="${ROOT}/cosign-bin"
if command -v cosign >/dev/null 2>&1; then
    mkdir -p "${COSIGN_BIN}"
    ln -s "$(command -v cosign)" "${COSIGN_BIN}/cosign"
fi
LANE_HOMES=()
FAILURES=0

version_of() { grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' <<<"$1" | head -1; }
TARGET="$(ls "${ASSETS}"/defenseclaw-*-py3-none-any.whl | head -1)"
TARGET="$(version_of "$(basename "${TARGET}")")"

log() { printf '\n\033[1m[lifecycle] %s\033[0m\n' "$*"; }
fail() { printf '\033[31m[lifecycle] FAIL: %s\033[0m\n' "$*" >&2; FAILURES=$((FAILURES + 1)); return 1; }
# must CMD...: run a step; a failure is recorded and ends the lane.
must() { "$@" || { fail "step failed: $*"; return 1; }; }

# enter_lane NAME: fresh HOME and environment for one lane.
enter_lane() {
    export HOME="${ROOT}/$1"
    mkdir -p "${HOME}"
    chmod 700 "${HOME}"
    LANE_HOMES+=("${HOME}")
    export PATH="${HOME}/.local/bin:${TOOLS}:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    export DEFENSECLAW_NO_UPDATE_CHECK=1
    # Never touch a real /Applications/DefenseClawMac.app.
    export DEFENSECLAW_APP_PATH=none
    export UV_CACHE_DIR="${REAL_UV_CACHE:-${ROOT}/uv-cache}"
    [[ -n "${REAL_UV_PYTHON}" ]] && export UV_PYTHON_INSTALL_DIR="${REAL_UV_PYTHON}"
    unset DEFENSECLAW_HOME DEFENSECLAW_CONFIG DEFENSECLAW_UPGRADE_FRESH_PROCESS
    DC_HOME="${HOME}/.defenseclaw"
}

free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}

# with_cosign CMD...: run CMD with cosign on PATH, when this host has it.
with_cosign() { PATH="${COSIGN_BIN}:${PATH}" "$@"; }

install_candidate() { bash "$1/install.sh" --local "$1" --yes; }
# The documented one-liner pipes install.sh into bash; the script arrives on stdin.
install_candidate_piped() { cat "$1/install.sh" | bash -s -- --local "$1" --yes; }

# Keep the legacy install step separately testable without running a release.
source "$(dirname "${BASH_SOURCE[0]}")/lib/install-legacy-lifecycle.sh"

# init_and_start: create a config, move the gateway to a free port, start it.
# Callers run it under "must", where errexit is off, so every step returns.
init_and_start() {
    local init=(init --non-interactive --no-start-gateway --no-verify --skip-install) help
    # Releases before 0.8.5 have no "--connector none"; their init defaults to codex.
    help="$("${HOME}/.local/bin/defenseclaw" init --help 2>/dev/null || true)"
    if [[ "${help}" == *"|none]"* ]]; then
        init+=(--connector none)
    fi
    "${HOME}/.local/bin/defenseclaw" "${init[@]}" >/dev/null || return 1
    PORT="$(free_port)"
    "${DC_HOME}/.venv/bin/python" -I - "${DC_HOME}/config.yaml" "${PORT}" <<'PY' || return 1
import sys, yaml
path, port = sys.argv[1], int(sys.argv[2])
with open(path, encoding="utf-8") as stream:
    config = yaml.safe_load(stream)
config.setdefault("gateway", {})["api_port"] = port
with open(path, "w", encoding="utf-8") as stream:
    yaml.safe_dump(config, stream, sort_keys=False)
PY
    echo "lifecycle-marker" > "${DC_HOME}/lifecycle-marker.txt" || return 1
    "${HOME}/.local/bin/defenseclaw-gateway" start >/dev/null
}

# rechecksum DIR: rewrite checksums.txt after a drill edited assets; the release
# signature no longer applies.
rechecksum() {
    (cd "$1" && rm -f checksums.txt.bundle checksums.txt.sig checksums.txt.pem \
        && find . -maxdepth 1 -type f ! -name '.*' ! -name 'checksums.txt*' | sed 's#^\./##' | sort | xargs shasum -a 256 > checksums.txt)
}

# break_migration WHEEL: after the swap, migrate writes to config.yaml and then
# fails; migrate --check still passes.
break_migration() {
    python3 - "$1" <<'PY'
import base64, hashlib, os, sys, zipfile

path, target = sys.argv[1], "defenseclaw/migrations.py"
drill = b"""

_drill_real_migrate = migrate


def migrate(data_dir, **kwargs):
    if not kwargs.get("check"):
        with open(os.path.join(data_dir, "config.yaml"), "a", encoding="utf-8") as stream:
            stream.write("\\ndrill_partial_migration: true\\n")
        raise MigrationError("drill: this release's migration fails halfway")
    return _drill_real_migrate(data_dir, **kwargs)
"""
with zipfile.ZipFile(path) as wheel:
    infos = wheel.infolist()
    files = {info.filename: wheel.read(info.filename) for info in infos}
files[target] += drill
record = next(name for name in files if name.endswith(".dist-info/RECORD"))
digest = base64.urlsafe_b64encode(hashlib.sha256(files[target]).digest()).rstrip(b"=").decode()
files[record] = "".join(
    f"{target},sha256={digest},{len(files[target])}\n" if line.split(",")[0] == target else line + "\n"
    for line in files[record].decode().splitlines()
).encode()
with zipfile.ZipFile(path + ".new", "w", zipfile.ZIP_DEFLATED) as wheel:
    for info in infos:
        wheel.writestr(info, files[info.filename])
os.replace(path + ".new", path)
PY
}

# installer_copies: temporary installer copies that upgrade and rollback left in TMPDIR.
installer_copies() {
    find "${TMPDIR:-/tmp}/" -maxdepth 1 \( -name 'defenseclaw-upgrade-*' -o -name 'defenseclaw-rollback-*' \) 2>/dev/null \
        | wc -l | tr -d ' '
}

fleet_enabled_in_lane() {
    [[ -f "${DC_HOME}/config.yaml" ]] || return 1
    "${DC_HOME}/.venv/bin/python" -I - "${DC_HOME}/config.yaml" <<'PY'
import sys
import yaml
with open(sys.argv[1], encoding="utf-8") as stream:
    config = yaml.safe_load(stream)
sys.exit(0 if isinstance(config, dict) and isinstance(config.get("fleet"), dict) and config["fleet"].get("enabled") is True else 1)
PY
}

assert_versions() {
    local want="$1" cli gateway hook_post hook_post_path recovery recovery_version archive entry arch
    cli="$(version_of "$("${HOME}/.local/bin/defenseclaw" --version 2>/dev/null)")"
    gateway="$(version_of "$("${HOME}/.local/bin/defenseclaw-gateway" --version 2>/dev/null)")"
    [[ "${cli}" == "${want}" && "${gateway}" == "${want}" ]] \
        || fail "expected ${want}, got cli=${cli:-none} gateway=${gateway:-none}"
    if [[ "${want}" == "${TARGET}" ]]; then
        recovery="${DC_HOME}/installer/defenseclaw-hook-post"
        recovery_version="$(version_of "$("${recovery}" --version 2>/dev/null)")"
        [[ "${recovery_version}" == "${want}" ]] \
            || fail "expected installer recovery hook transport ${want}, got ${recovery_version:-none}"
        hook_post_path="${HOME}/.local/bin/defenseclaw-hook-post"
        [[ -x "${hook_post_path}" ]] || hook_post_path="${recovery}"
        hook_post="$(version_of "$("${hook_post_path}" --version 2>/dev/null)")"
        [[ "${hook_post}" == "${want}" ]] \
            || fail "expected hook transport ${want}, got ${hook_post:-none}"
        if fleet_enabled_in_lane; then
            [[ -f "${DC_HOME}/installer/policy_compiler.py" ]] || fail "Fleet-on upgrade did not install its compiler"
            case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; *) arch=arm64 ;; esac
            archive="${ASSETS}/defenseclaw-${TARGET}-$(uname -s | tr '[:upper:]' '[:lower:]')-${arch}.tar.gz"
            entry="$(tar -tzf "${archive}" | awk '/(^|\/)edge-connector\/tools\/policy_compiler.py$/ {print; exit}')"
            [[ -n "${entry}" ]] || fail "Fleet-on archive has no policy compiler"
            tar -xOzf "${archive}" "${entry}" | cmp - "${DC_HOME}/installer/policy_compiler.py" \
                || fail "Fleet-on compiler differs from the release archive"
        else
            [[ ! -e "${DC_HOME}/installer/policy_compiler.py" ]] || fail "Fleet-off core install unexpectedly activated the Fleet compiler"
        fi
    fi
}

assert_healthy() {
    local port
    port="$("${DC_HOME}/.venv/bin/python" -I -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["gateway"]["api_port"])' "${DC_HOME}/config.yaml")"
    curl -fsS -o /dev/null "http://127.0.0.1:${port}/health" || fail "gateway on port ${port} is not healthy"
}

assert_stopped() {
    local port
    port="$("${DC_HOME}/.venv/bin/python" -I -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["gateway"]["api_port"])' "${DC_HOME}/config.yaml")"
    ! curl -fsS -o /dev/null "http://127.0.0.1:${port}/health" 2>/dev/null || fail "gateway on port ${port} is running, want it kept stopped"
}

assert_data_kept() {
    [[ "$(cat "${DC_HOME}/lifecycle-marker.txt" 2>/dev/null)" == lifecycle-marker ]] || fail "data dir lost the marker file"
    [[ -f "${DC_HOME}/config.yaml" ]] || fail "config.yaml is missing"
}

stop_lane() {
    [[ -x "${HOME}/.local/bin/defenseclaw-gateway" ]] && "${HOME}/.local/bin/defenseclaw-gateway" stop >/dev/null 2>&1 || true
}

lane_fresh() {
    enter_lane fresh
    log "fresh install of ${TARGET} (piped, as the one-liner runs it)"
    must with_cosign install_candidate_piped "${ASSETS}" || return 1
    assert_versions "${TARGET}"
    if [[ -x "${COSIGN_BIN}/cosign" && -f "${ASSETS}/checksums.txt.bundle" ]]; then
        grep -q "Release signature verified" "$(ls -t "${DC_HOME}"/logs/install-*.log | head -1)" \
            || fail "cosign is installed but the installer did not verify the release signature"
    fi
    [[ ! -e "${DC_HOME}/previous" ]] || fail "a fresh install must not leave a rollback slot"
    [[ -f "${DC_HOME}/installer/install.sh" ]] || fail "installer copy was not saved"
    must init_and_start || return 1
    assert_healthy
    log "re-run the same version (repair)"
    local before
    before="$(shasum -a 256 "${DC_HOME}/config.yaml" | awk '{print $1}')"
    must install_candidate "${ASSETS}" || return 1
    assert_versions "${TARGET}"
    assert_healthy
    assert_data_kept
    [[ "$(shasum -a 256 "${DC_HOME}/config.yaml" | awk '{print $1}')" == "${before}" ]] || fail "re-run changed config.yaml"
    [[ ! -e "${DC_HOME}/previous" ]] || fail "a same-version re-run must not create a rollback slot"
    stop_lane
}

# plant_orphaned_claude_hooks: Claude Code hook entries of DefenseClaw for a
# connector this install does not configure, whose hook script it does not
# have, next to the user's own entry: what a rollback left (GAP-0009).
plant_orphaned_claude_hooks() {
    mkdir -p "${HOME}/.claude"
    printf '{"hooks":{"UserPromptSubmit":[{"hooks":[{"type":"command","command":"%s/hooks/claude-code-hook.sh || { rc=$?; exit 2; }"}]},{"hooks":[{"type":"command","command":"/opt/operator/prompt-check.sh"}]}]}}\n' \
        "${DC_HOME}" > "${HOME}/.claude/settings.json"
}

assert_no_orphaned_claude_hooks() {
    local settings="${HOME}/.claude/settings.json"
    grep -q "/opt/operator/prompt-check.sh" "${settings}" || fail "$1 removed the user's own Claude Code hook"
    ! grep -q "${DC_HOME}/hooks/claude-code-hook.sh" "${settings}" \
        || fail "$1 left DefenseClaw hook entries of a connector that is not configured (GAP-0009)"
}

# plant_orphaned_opencode_plugin: DefenseClaw's OpenCode plugin for this data
# directory, whose credential the install does not have, next to the user's
# own plugin: what a rollback left of 'setup opencode' (GAP-0009). OpenCode
# then refused every tool call.
plant_orphaned_opencode_plugin() {
    local plugins="${OPENCODE_CONFIG_DIR:-${HOME}/.config/opencode}/plugins"
    mkdir -p "${plugins}" && chmod 700 "${plugins}"
    printf '// defenseclaw-managed-plugin v7\nconst DC_TOKEN_FILE = "%s/hooks/.hook-opencode.token";\n' "${DC_HOME}" > "${plugins}/defenseclaw.js"
    printf 'export const Operator = async () => ({});\n' > "${plugins}/operator.js"
    chmod 600 "${plugins}/defenseclaw.js" "${plugins}/operator.js"
}

assert_no_orphaned_opencode_plugin() {
    local plugins="${OPENCODE_CONFIG_DIR:-${HOME}/.config/opencode}/plugins"
    [[ -f "${plugins}/operator.js" ]] || fail "$1 removed the user's own OpenCode plugin"
    [[ ! -e "${plugins}/defenseclaw.js" ]] \
        || fail "$1 left the DefenseClaw OpenCode plugin of a connector that is not configured (GAP-0009)"
}

lane_fleet_opt_in() {
    enter_lane fleet-opt-in
    log "fleet-opt-in: core install leaves Fleet compiler inactive"
    must install_candidate "${ASSETS}" || return 1
    assert_versions "${TARGET}"
    must init_and_start || return 1
    stop_lane
    "${DC_HOME}/.venv/bin/python" -I - "${DC_HOME}/config.yaml" <<'PY' || return 1
import sys
import yaml
path = sys.argv[1]
with open(path, encoding="utf-8") as stream:
    config = yaml.safe_load(stream)
config.setdefault("fleet", {})["enabled"] = True
with open(path, "w", encoding="utf-8") as stream:
    yaml.safe_dump(config, stream, sort_keys=False)
PY
    log "fleet-opt-in: re-install provisions the version-matched compiler"
    must install_candidate "${ASSETS}" || return 1
    assert_versions "${TARGET}"
    "${DC_HOME}/.venv/bin/python" -I - "${DC_HOME}/config.yaml" <<'PY' || return 1
import sys
import yaml
path = sys.argv[1]
with open(path, encoding="utf-8") as stream:
    config = yaml.safe_load(stream)
config["fleet"]["enabled"] = False
with open(path, "w", encoding="utf-8") as stream:
    yaml.safe_dump(config, stream, sort_keys=False)
PY
    log "fleet-opt-in: disabling Fleet removes its active compiler"
    must install_candidate "${ASSETS}" || return 1
    assert_versions "${TARGET}"
    stop_lane
}

# upgrade_lane NAME FROM_VERSION INSTALL_FN: install FROM, upgrade to the
# candidate, roll back, roll forward.
# sha256_of FILE, and wheel_pack_sha WHEEL PROFILE RELPATH: the sha256 of a file of a seeded guardrail pack, on disk
# and as the wheel ships it (python3 is on every runner; shasum and sha256sum are not on every one).
sha256_of() { python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"; }
wheel_pack_sha() {
    python3 -I - "$1" "$2" "$3" <<'PY'
import hashlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as wheel:
    print(hashlib.sha256(wheel.read(f"defenseclaw/_data/policies/guardrail/{sys.argv[2]}/{sys.argv[3]}")).hexdigest())
PY
}

upgrade_lane() {
    local name="$1" from="$2" installer="$3"
    enter_lane "${name}"
    log "${name}: install ${from}"
    must "${installer}" || return 1
    must init_and_start || return 1
    assert_versions "${from}"
    if [[ "${name}" == upgrade-previous ]]; then
        # A host a rollback by an earlier release already left broken.
        plant_orphaned_claude_hooks
        plant_orphaned_opencode_plugin
    fi
    local pack="${DC_HOME}/policies/guardrail/default" edited_sha="" up_out
    if [[ "${name}" == upgrade-previous ]]; then
        # GAP-2342: one edited file in a seeded pack used to keep the whole stale pack.
        if [[ -f "${pack}/suppressions.yaml" ]]; then
            printf '# edited by the lifecycle test\n' >> "${pack}/suppressions.yaml"
            edited_sha="$(sha256_of "${pack}/suppressions.yaml")"
        else
            fail "the ${from} install did not seed ${pack}"
        fi
    fi
    log "${name}: upgrade ${from} -> ${TARGET}"
    up_out="$(install_candidate "${ASSETS}" 2>&1)" || { printf '%s\n' "${up_out}"; fail "step failed: install_candidate"; return 1; }
    printf '%s\n' "${up_out}"
    assert_versions "${TARGET}"
    assert_healthy
    assert_data_kept
    if [[ "${name}" == upgrade-previous ]]; then
        assert_no_orphaned_claude_hooks "the upgrade"
        assert_no_orphaned_opencode_plugin "the upgrade"
        [[ "$(sha256_of "${pack}/suppressions.yaml")" == "${edited_sha}" ]] || fail "the upgrade changed the pack file the user edited"
        local file
        for file in rules/commands.yaml rules/secrets.yaml rules/sensitive-paths.yaml; do
            [[ "$(sha256_of "${pack}/${file}")" == "$(wheel_pack_sha "${ASSETS}/defenseclaw-${TARGET}-py3-none-any.whl" default "${file}")" ]] \
                || fail "the upgrade kept the old ${file} in the seeded default pack because another file of it was edited (on disk $(sha256_of "${pack}/${file}"), in the wheel $(wheel_pack_sha "${ASSETS}/defenseclaw-${TARGET}-py3-none-any.whl" default "${file}"))"
        done
        grep -q "kept your edited suppressions.yaml in guardrail rule pack default" <<<"${up_out}" \
            || fail "the installer did not name the pack file it kept"
    fi
    [[ "$(cat "${DC_HOME}/previous/VERSION" 2>/dev/null)" == "${from}" ]] || fail "previous/VERSION is not ${from}"
    if [[ "${name}" == upgrade-previous && "$(id -u)" != 0 ]]; then
        log "${name}: a rollback that cannot restore the previous install puts the current one back"
        chmod 000 "${DC_HOME}/previous/bin/defenseclaw-gateway"
        if bash "${DC_HOME}/installer/install.sh" --rollback --yes; then
            fail "a rollback whose previous gateway cannot be read succeeded"
        fi
        chmod 755 "${DC_HOME}/previous/bin/defenseclaw-gateway"
        assert_versions "${TARGET}"
        assert_healthy
        assert_data_kept
        [[ ! -e "${DC_HOME}/.rollback-hold" ]] || fail "the failed rollback left .rollback-hold behind"
        [[ "$(cat "${DC_HOME}/previous/VERSION" 2>/dev/null)" == "${from}" ]] || fail "the failed rollback changed previous/"
    fi
    log "${name}: defenseclaw rollback"
    local copies
    copies="$(installer_copies)"
    # A connector set up after the upgrade, which ${from} does not configure.
    if [[ "${name}" == upgrade-previous ]]; then
        plant_orphaned_claude_hooks
        plant_orphaned_opencode_plugin
    fi
    must "${HOME}/.local/bin/defenseclaw" rollback --yes || return 1
    [[ "$(installer_copies)" == "${copies}" ]] || fail "defenseclaw rollback left its installer copy in ${TMPDIR:-/tmp}"
    assert_versions "${from}"
    if [[ "${name}" == upgrade-previous ]]; then
        assert_no_orphaned_claude_hooks "the rollback"
        assert_no_orphaned_opencode_plugin "the rollback"
    fi
    assert_healthy
    assert_data_kept
    if [[ "${name}" == upgrade-previous ]]; then
        # As if the rollback had stopped just before renaming its hold to previous/.
        log "${name}: the next run finishes a rollback interrupted at its last step"
        mv "${DC_HOME}/previous" "${DC_HOME}/.rollback-hold"
    fi
    log "${name}: roll forward again"
    # After rolling back to 0.8.x the 1.x installer is only in previous/.
    local forward="${DC_HOME}/installer/install.sh"
    [[ -f "${forward}" ]] || forward="${DC_HOME}/previous/installer/install.sh"
    local fwd_out
    fwd_out="$(bash "${forward}" --rollback --yes 2>&1)" || { printf "%s\n" "${fwd_out}"; fail "step failed: roll forward"; return 1; }
    printf "%s\n" "${fwd_out}"
    # previous/ now holds what the older install wrote, not data a roll forward
    # brings back (checked when the installer under test ran the swap).
    if [[ "${forward}" == "${DC_HOME}/previous/installer/install.sh" ]]; then
        grep -q "comes back if you roll back again" <<<"${fwd_out}" || fail "roll forward misdescribed the data kept in previous/"
        grep -q "Rolling forward to DefenseClaw ${TARGET}" <<<"${fwd_out}" || fail "roll forward was headed as a rollback"
    fi
    assert_versions "${TARGET}"
    assert_healthy
    if [[ "${name}" == upgrade-previous ]]; then
        log "${name}: moving to another version keeps the data a rollback parked"
        local out
        out="$(install_candidate "${PREVIOUS_ASSETS}" 2>&1)" || { printf '%s\n' "${out}"; fail "step failed: install_candidate"; return 1; }
        printf '%s\n' "${out}"
        assert_versions "${from}"
        ls -d "${DC_HOME}"/backups/rolled-back-* >/dev/null 2>&1 || fail "rolled-back data was not kept in backups/"
        grep -q "remove it with: rm -rf '${DC_HOME}/backups/rolled-back-" <<<"${out}" \
            || fail "the installer did not say how to remove the kept rolled-back data"
        # GAP-2343: the installer advises moving a kept pack aside; the next upgrade puts it back.
        log "${name}: a rule pack moved aside does not stop the next upgrade"
        mkdir -p "${HOME}/pack-aside"
        mv "${pack}" "${HOME}/pack-aside/default"
        out="$(install_candidate "${ASSETS}" 2>&1)" || { printf '%s\n' "${out}"; fail "an upgrade after moving a rule pack aside failed"; return 1; }
        printf '%s\n' "${out}"
        assert_versions "${TARGET}"
        assert_healthy
        [[ -f "${pack}/defenseclaw-pack.json" ]] || fail "the upgrade did not put the moved pack back"
        grep -q "Put back the guardrail rule packs default" <<<"${out}" || fail "the installer did not say it put the pack back"
    fi
    stop_lane
}

install_previous() { install_candidate "${PREVIOUS_ASSETS}"; }

config_version_of() {
    "${DC_HOME}/.venv/bin/python" -I -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1], encoding="utf-8")).get("config_version"))' \
        "${DC_HOME}/config.yaml" 2>/dev/null
}

# rel-1-0-10:GAP-2732: init and every write keep config.yaml on config_version
# 9 (10 only after 'defenseclaw config migrate'), so the installer of an older
# release takes the data dir of a fresh install; the next upgrade comes back.
lane_downgrade_fresh() {
    local from="$1" out version
    enter_lane downgrade-fresh
    log "downgrade-fresh: fresh install of ${TARGET}, a sandbox setting, then the ${from} installer"
    must install_candidate "${ASSETS}" || return 1
    assert_versions "${TARGET}"
    must init_and_start || return 1
    must "${HOME}/.local/bin/defenseclaw" config set sandbox.pack strict >/dev/null || return 1
    version="$(config_version_of)"
    [[ "${version}" == 9 ]] || fail "a fresh ${TARGET} wrote config_version ${version:-none}, which ${from} refuses"
    out="$(install_candidate "${PREVIOUS_ASSETS}" 2>&1)" || { printf '%s\n' "${out}"; fail "step failed: install ${from} over a fresh ${TARGET}"; return 1; }
    printf '%s\n' "${out}"
    assert_versions "${from}"
    assert_healthy
    assert_data_kept
    log "downgrade-fresh: upgrade to ${TARGET} again"
    must install_candidate "${ASSETS}" || return 1
    assert_versions "${TARGET}"
    assert_healthy
    assert_data_kept
    version="$(config_version_of)"
    [[ "${version}" == 9 ]] || fail "the upgrade back to ${TARGET} wrote config_version ${version:-none}"
    stop_lane
}

# plant_sandbox_setup: what 'sandbox setup' and a running sandbox leave in the
# data dir: sandboxes on in config.yaml and the sandbox state. No OpenShell is
# needed: the gateway opens the sandbox ingress for it and reports OpenShell
# itself through its health.
plant_sandbox_setup() {
    "${DC_HOME}/.venv/bin/python" -I - "${DC_HOME}/config.yaml" <<'PY' || return 1
import sys, yaml
path = sys.argv[1]
with open(path, encoding="utf-8") as stream:
    config = yaml.safe_load(stream)
config.setdefault("openshell", {}).update({"enabled": True, "harnesses": ["codex"]})
with open(path, "w", encoding="utf-8") as stream:
    yaml.safe_dump(config, stream, sort_keys=False)
PY
    mkdir -p "${DC_HOME}/sandboxes" && echo lifecycle-sandbox > "${DC_HOME}/sandboxes/lifecycle-marker.txt"
}

assert_sandbox_setup_kept() {
    local enabled
    enabled="$("${DC_HOME}/.venv/bin/python" -I -c 'import sys, yaml; print((yaml.safe_load(open(sys.argv[1])).get("openshell") or {}).get("enabled"))' "${DC_HOME}/config.yaml")"
    [[ "${enabled}" == True ]] || fail "$1 turned sandboxes off (openshell.enabled: ${enabled:-unset}, GAP-0483)"
    [[ "$(cat "${DC_HOME}/sandboxes/lifecycle-marker.txt" 2>/dev/null)" == lifecycle-sandbox ]] \
        || fail "$1 lost the sandbox state (GAP-0483)"
}

# rel-1-0-2:GAP-0483: sandboxes set up after the upgrade keep running through
# 'defenseclaw rollback' and the next 'defenseclaw upgrade'. Both brought back
# data from before the setup: sandboxes off, every hook of a running sandbox
# blocked as "gateway unreachable". Needs a previous release of 1.0.1 or later.
lane_sandbox_rollback() {
    local from="$1"
    enter_lane sandbox-rollback
    log "sandbox-rollback: install ${from}, upgrade to ${TARGET}, set up sandboxes"
    must install_previous || return 1
    must init_and_start || return 1
    must install_candidate "${ASSETS}" || return 1
    assert_versions "${TARGET}"
    must plant_sandbox_setup || return 1
    log "sandbox-rollback: defenseclaw rollback keeps the sandbox setup"
    must "${HOME}/.local/bin/defenseclaw" rollback --yes || return 1
    assert_versions "${from}"
    assert_healthy
    assert_data_kept
    assert_sandbox_setup_kept "the rollback"
    [[ "$(cat "${DC_HOME}/previous/data/sandboxes/lifecycle-marker.txt" 2>/dev/null)" == lifecycle-sandbox ]] \
        || fail "the rollback took the sandbox state out of previous/, which a roll forward brings back"
    log "sandbox-rollback: the next upgrade keeps it too"
    must install_candidate "${ASSETS}" || return 1
    assert_versions "${TARGET}"
    assert_healthy
    assert_data_kept
    assert_sandbox_setup_kept "the upgrade after the rollback"
    stop_lane
}

lane_handoff() {
    enter_lane handoff
    log "handoff: 0.8.x 'defenseclaw upgrade' runs defenseclaw-upgrade.sh"
    must install_legacy || return 1
    must init_and_start || return 1
    must env DEFENSECLAW_UPGRADE_FRESH_PROCESS=1 DEFENSECLAW_UPGRADE_LOCAL_DIR="${ASSETS}" \
        /bin/bash "${ASSETS}/defenseclaw-upgrade.sh" --yes --version "${TARGET}" || return 1
    assert_versions "${TARGET}"
    assert_healthy
    assert_data_kept
    stop_lane
}

app_version() {
    /usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$1/Contents/Info.plist" 2>/dev/null
}

# macOS: install.sh updates the app bundle with the runtime, and rollback
# swaps it back. Needs DefenseClawMac-<v>-macos-arm64.zip in both asset dirs.
lane_macos_app() {
    enter_lane macos-app
    local prev app
    prev="$(version_of "$(basename "$(ls "${PREVIOUS_ASSETS}"/defenseclaw-*-py3-none-any.whl | head -1)")")"
    app="${HOME}/Applications/DefenseClawMac.app"
    mkdir -p "${HOME}/Applications"
    must ditto -xk "${PREVIOUS_ASSETS}/DefenseClawMac-${prev}-macos-arm64.zip" "${HOME}/Applications" || return 1
    export DEFENSECLAW_APP_PATH="${app}" DEFENSECLAW_INSTALL_CALLER=app
    log "macos-app: install ${prev} with the app at ${app}"
    must install_candidate "${PREVIOUS_ASSETS}" || return 1
    must init_and_start || return 1
    [[ "$(app_version "${app}")" == "${prev}" ]] || fail "app is not ${prev} after install"
    log "macos-app: upgrade runtime and app to ${TARGET}"
    must install_candidate "${ASSETS}" || return 1
    assert_versions "${TARGET}"
    [[ "$(app_version "${app}")" == "${TARGET}" ]] || fail "app was not upgraded to ${TARGET}"
    [[ "$(app_version "${DC_HOME}/previous/DefenseClawMac.app")" == "${prev}" ]] || fail "previous/ lacks the ${prev} app"
    codesign --verify --deep --strict "${app}" 2>/dev/null || fail "upgraded app does not verify"
    log "macos-app: rollback restores the ${prev} app"
    must "${HOME}/.local/bin/defenseclaw" rollback --yes || return 1
    assert_versions "${prev}"
    [[ "$(app_version "${app}")" == "${prev}" ]] || fail "rollback did not restore the ${prev} app"
    must bash "${DC_HOME}/installer/install.sh" --rollback --yes || return 1
    [[ "$(app_version "${app}")" == "${TARGET}" ]] || fail "roll forward did not restore the ${TARGET} app"
    stop_lane
    export DEFENSECLAW_APP_PATH=none
    unset DEFENSECLAW_INSTALL_CALLER
}

# Failure drills: each must leave a working install behind.
lane_drills() {
    enter_lane drills
    log "drills: install ${TARGET}"
    must install_candidate "${ASSETS}" || return 1
    must init_and_start || return 1

    log "drills: a release whose gateway never becomes healthy rolls back"
    local broken="${ROOT}/broken-assets" archive stage
    rm -rf "${broken}"
    cp -R "${ASSETS}" "${broken}"
    # The one this host installs: the asset dir may hold every platform's.
    local arch
    case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; *) arch=arm64 ;; esac
    archive="defenseclaw-${TARGET}-$(uname -s | tr '[:upper:]' '[:lower:]')-${arch}.tar.gz"
    [[ -f "${broken}/${archive}" ]] || { fail "no ${archive} in ${ASSETS}"; return 1; }
    stage="${ROOT}/broken-stage"
    rm -rf "${stage}"; mkdir -p "${stage}"
    tar -xzf "${broken}/${archive}" -C "${stage}"
    # Every other command goes to the real gateway, so the staged check, which
    # runs the staged gateway's config validator (GAP-0158), passes and the
    # drill reaches the swap.
    mv "${stage}/defenseclaw-gateway" "${ROOT}/real-gateway"
    printf '#!/bin/sh\ncase "$1" in --version) echo "defenseclaw-gateway version %s" ;; start) exit 1 ;; *) exec "%s" "$@" ;; esac\n' \
        "${TARGET}" "${ROOT}/real-gateway" > "${stage}/defenseclaw-gateway"
    chmod 755 "${stage}/defenseclaw-gateway"
    COPYFILE_DISABLE=1 tar -czf "${broken}/${archive}" -C "${stage}" .
    rechecksum "${broken}"
    local unhealthy_log="${ROOT}/unhealthy-install.log"
    if bash "${broken}/install.sh" --local "${broken}" --yes 2>&1 | tee "${unhealthy_log}"; then
        fail "a release whose gateway cannot start was reported as installed"
    fi
    assert_versions "${TARGET}"
    # The restored gateway stays stopped so an older setup that meets the
    # same startup error cannot remove the working hooks (GAP-0407); the
    # installer says how to start it once the cause is fixed.
    grep -q "with its gateway kept stopped to preserve its hook registration" "${unhealthy_log}" \
        || fail "the installer did not say that it kept the restored gateway stopped"
    assert_stopped
    "${HOME}/.local/bin/defenseclaw-gateway" start >/dev/null || fail "the restored gateway did not start"
    assert_healthy
    assert_data_kept
    # By content: the real gateway embeds shell snippets, so grepping it for
    # the stub's text matches the working binary too.
    cmp -s "${stage}/defenseclaw-gateway" "${HOME}/.local/bin/defenseclaw-gateway" && fail "the broken gateway was left installed"

    log "drills: a release whose migration fails halfway rolls back, data included"
    rm -rf "${broken}"
    cp -R "${ASSETS}" "${broken}"
    must break_migration "$(ls "${broken}"/defenseclaw-*-py3-none-any.whl | head -1)" || return 1
    rechecksum "${broken}"
    if bash "${broken}/install.sh" --local "${broken}" --yes; then
        fail "a release whose migration fails was reported as installed"
    fi
    assert_versions "${TARGET}"
    assert_healthy
    assert_data_kept
    grep -q drill_partial_migration "${DC_HOME}/config.yaml" && fail "the half-applied migration was left in config.yaml"
    grep -q "drill: this release" "${DC_HOME}"/.venv/lib/python*/site-packages/defenseclaw/migrations.py \
        && fail "the broken release's Python environment was left installed"

    log "drills: a configuration from a newer release is refused before any change"
    cp "${DC_HOME}/config.yaml" "${ROOT}/config.yaml.orig"
    sed -i.bak 's/^config_version: .*/config_version: 99/' "${DC_HOME}/config.yaml" && rm -f "${DC_HOME}/config.yaml.bak"
    if bash "${ASSETS}/install.sh" --local "${ASSETS}" --yes; then
        fail "an installer accepted a configuration from a newer release"
    fi
    cp "${ROOT}/config.yaml.orig" "${DC_HOME}/config.yaml"
    assert_versions "${TARGET}"

    log "drills: a CLI broken at import can still upgrade itself"
    local main_py
    main_py="$(ls "${DC_HOME}"/.venv/lib/python*/site-packages/defenseclaw/main.py | head -1)"
    printf 'raise ImportError("drill: broken release")\n' | cat - "${main_py}" > "${main_py}.new" && mv "${main_py}.new" "${main_py}"
    if "${HOME}/.local/bin/defenseclaw" status >/dev/null 2>&1; then
        fail "the drill did not break the CLI"
    fi
    local copies
    copies="$(installer_copies)"
    must env DEFENSECLAW_UPGRADE_LOCAL_DIR="${ASSETS}" "${HOME}/.local/bin/defenseclaw" upgrade --version "${TARGET}" --yes || return 1
    [[ "$(installer_copies)" == "${copies}" ]] || fail "defenseclaw upgrade left its installer copy in ${TMPDIR:-/tmp}"
    assert_versions "${TARGET}"
    assert_healthy
    "${HOME}/.local/bin/defenseclaw" status >/dev/null 2>&1 || fail "the upgrade did not repair the broken CLI"

    log "drills: an install killed mid-swap (power loss) is recovered by the next run"
    local out="${ROOT}/killed-install.log" installer tries=0 drain=0
    # Start the installer in its own process group so simulating power loss kills
    # every child and grandchild (uv/python/tee) instead of leaving orphan writers
    # racing the recovery run against ${DC_HOME}/.venv.
    if command -v setsid >/dev/null 2>&1; then
        setsid bash "${ASSETS}/install.sh" --local "${ASSETS}" --yes > "${out}" 2>&1 &
    else
        perl -MPOSIX=setsid -e 'POSIX::setsid() or die $!; exec @ARGV' --             bash "${ASSETS}/install.sh" --local "${ASSETS}" --yes > "${out}" 2>&1 &
    fi
    installer=$!
    until grep -q "Installing DefenseClaw" "${out}" 2>/dev/null || [[ ${tries} -ge 900 ]]; do
        sleep 0.2; tries=$((tries + 1))
    done
    kill -9 -- -"${installer}" 2>/dev/null || true
    pkill -9 -P "${installer}" 2>/dev/null || true
    kill -9 "${installer}" 2>/dev/null || true
    wait "${installer}" 2>/dev/null || true
    while pgrep -g "${installer}" >/dev/null 2>&1 && [[ ${drain} -lt 50 ]]; do
        kill -9 -- -"${installer}" 2>/dev/null || true
        sleep 0.1
        drain=$((drain + 1))
    done
    [[ -f "${DC_HOME}/.repair/COMPLETE" ]] || fail "the killed install left no complete snapshot"
    rm -rf "${DC_HOME}/.install.lock"
    must install_candidate "${ASSETS}" || return 1
    assert_versions "${TARGET}"
    assert_healthy
    assert_data_kept
    [[ ! -e "${DC_HOME}/.repair" ]] || fail "the recovered snapshot was left behind"

    log "drills: a stale gateway.pid naming another process is left alone"
    "${HOME}/.local/bin/defenseclaw-gateway" stop >/dev/null 2>&1 || true
    sleep 300 &
    local bystander=$!
    printf '{"pid":%s}\n' "${bystander}" > "${DC_HOME}/gateway.pid"
    must install_candidate "${ASSETS}" || return 1
    kill -0 "${bystander}" 2>/dev/null || fail "the installer killed an unrelated process"
    kill "${bystander}" 2>/dev/null || true
    stop_lane
}

# rel-1-0-10 GAP-2384: a per-user upgrade run from a shell whose PATH lacks the
# agent launcher's interpreter (node for Codex under ~/.local/bin; cron or a
# non-login sudo shell). Discovery read Codex's version as empty, the upgraded
# gateway refused Codex in action mode, and the installer restored the previous
# install with its gateway stopped and kept a 1 GB failed copy. The launcher
# here runs through an interpreter in its own folder, which the upgrade's PATH
# does not have.
lane_upgrade_no_agent_runtime() {
    local runtime launcher prev="$1" failed
    enter_lane upgrade-no-agent-runtime
    runtime="${HOME}/.agent-runtime/bin"
    launcher="${HOME}/.local/bin/claude"
    mkdir -p "${runtime}" "${HOME}/.local/bin" "${HOME}/.claude"
    printf '#!/bin/sh\nexec /bin/sh "$@"\n' > "${runtime}/dcagentrt"
    printf '#!/usr/bin/env dcagentrt\ncase "$1" in --version) echo "2.1.187 (Claude Code)" ;; esac\nexit 0\n' > "${launcher}"
    chmod 755 "${runtime}/dcagentrt" "${launcher}"
    # The interpreter's folder is on PATH for the first install and setup only.
    local base_path="${PATH}"
    export PATH="${runtime}:${base_path}"
    log "upgrade-no-agent-runtime: install ${prev} with Claude Code in action mode"
    must install_previous || return 1
    must "${HOME}/.local/bin/defenseclaw" init --non-interactive --no-start-gateway --no-verify --skip-install \
        --connector claudecode --profile action >/dev/null || return 1
    PORT="$(free_port)"
    must "${DC_HOME}/.venv/bin/python" -I -c 'import sys, yaml; p, port = sys.argv[1], int(sys.argv[2]); c = yaml.safe_load(open(p)); c.setdefault("gateway", {})["api_port"] = port; yaml.safe_dump(c, open(p, "w"), sort_keys=False)' "${DC_HOME}/config.yaml" "${PORT}" || return 1
    echo "lifecycle-marker" > "${DC_HOME}/lifecycle-marker.txt"
    must "${HOME}/.local/bin/defenseclaw-gateway" start >/dev/null || return 1
    assert_versions "${prev}"
    assert_healthy || return 1
    log "upgrade-no-agent-runtime: upgrade ${prev} -> ${TARGET} with the interpreter off PATH"
    export PATH="${base_path}"
    if ! "${launcher}" --version >/dev/null 2>&1; then :; else fail "the launcher still runs without its interpreter (bad fixture)"; return 1; fi
    must install_candidate "${ASSETS}" || return 1
    assert_versions "${TARGET}"
    assert_healthy
    assert_data_kept
    for failed in "${DC_HOME}"/.failed-*; do
        [[ -e "${failed}" ]] || continue
        fail "a successful upgrade left ${failed}"
    done
    stop_lane
}

cleanup() {
    local home
    for home in ${LANE_HOMES[@]+"${LANE_HOMES[@]}"}; do
        [[ -x "${home}/.local/bin/defenseclaw-gateway" ]] && HOME="${home}" "${home}/.local/bin/defenseclaw-gateway" stop >/dev/null 2>&1 || true
    done
    if [[ "${KEEP}" == true ]]; then
        echo "kept ${ROOT}"
    else
        rm -rf "${ROOT}"
    fi
}
trap cleanup EXIT

for lane in ${LANES}; do
    case "${lane}" in
        fresh) lane_fresh || true ;;
        fleet-opt-in) lane_fleet_opt_in || true ;;
        upgrade-previous)
            [[ -n "${PREVIOUS_ASSETS}" ]] || { echo "upgrade-previous needs --previous-assets" >&2; exit 2; }
            prev="$(version_of "$(basename "$(ls "${PREVIOUS_ASSETS}"/defenseclaw-*-py3-none-any.whl | head -1)")")"
            upgrade_lane upgrade-previous "${prev}" install_previous || true ;;
        downgrade-fresh)
            [[ -n "${PREVIOUS_ASSETS}" ]] || { echo "downgrade-fresh needs --previous-assets" >&2; exit 2; }
            prev="$(version_of "$(basename "$(ls "${PREVIOUS_ASSETS}"/defenseclaw-*-py3-none-any.whl | head -1)")")"
            lane_downgrade_fresh "${prev}" || true ;;
        sandbox-rollback)
            [[ -n "${PREVIOUS_ASSETS}" ]] || { echo "sandbox-rollback needs --previous-assets" >&2; exit 2; }
            prev="$(version_of "$(basename "$(ls "${PREVIOUS_ASSETS}"/defenseclaw-*-py3-none-any.whl | head -1)")")"
            lane_sandbox_rollback "${prev}" || true ;;
        upgrade-0.*)
            LEGACY_VERSION="${lane#upgrade-}"
            upgrade_lane "${lane}" "${LEGACY_VERSION}" install_legacy || true
            LEGACY_VERSION="0.8.10" ;;
        upgrade-no-agent-runtime)
            [[ -n "${PREVIOUS_ASSETS}" ]] || { echo "upgrade-no-agent-runtime needs --previous-assets" >&2; exit 2; }
            prev="$(version_of "$(basename "$(ls "${PREVIOUS_ASSETS}"/defenseclaw-*-py3-none-any.whl | head -1)")")"
            lane_upgrade_no_agent_runtime "${prev}" || true ;;
        handoff) lane_handoff || true ;;
        drills) lane_drills || true ;;
        macos-app)
            [[ -n "${PREVIOUS_ASSETS}" ]] || { echo "macos-app needs --previous-assets" >&2; exit 2; }
            lane_macos_app || true ;;
        *) echo "unknown lane: ${lane}" >&2; exit 2 ;;
    esac
done

if [[ ${FAILURES} -gt 0 ]]; then
    printf '\033[31m[lifecycle] %d check(s) failed\033[0m\n' "${FAILURES}"
    exit 1
fi
printf '\033[32m[lifecycle] all lanes passed (%s)\033[0m\n' "${LANES}"

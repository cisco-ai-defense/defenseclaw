#!/usr/bin/env bash
# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

# Exercise the preflight decisions without running macOS uninstall as root.
t_cowork_cleanup_requires_a_helper_until_uninstall_completes() (
  local scratch
  scratch="$(mktest_tmp)" || return 1
  sed -n '/^_cowork_policy_cleanup_needed()/,/^}/p' "${PKG_DIR}/uninstall.sh" > "${scratch}/check.sh"
  # shellcheck disable=SC1091
  . "${scratch}/check.sh" || return 1
  local DC_ROOT="" COWORK_POLICY_RECORD="${scratch}/record.json"
  local COWORK_POLICY_DROP_IN="${scratch}/drop-in.json" COWORK_INSTALLED_BIN="${scratch}/gateway"
  local GUARDIAN_PLIST_DST="${scratch}/guardian.plist" GUARDIAN_LAUNCHD_LABEL="unused"
  launchctl() { return 1; }

  printf 'administrator policy\n' > "${COWORK_POLICY_DROP_IN}"
  touch "${COWORK_INSTALLED_BIN}"
  _cowork_policy_cleanup_needed || { _fail "the first uninstall must check the drop-in"; return 1; }
  rm "${COWORK_INSTALLED_BIN}"
  ! _cowork_policy_cleanup_needed || { _fail "later purge must keep the foreign drop-in"; return 1; }
  touch "${COWORK_POLICY_RECORD}"
  _cowork_policy_cleanup_needed || _fail "the ownership record must still require cleanup"
)

t_cowork_cleanup_can_use_a_trusted_bundle_gateway() (
  local SCRIPT_DIR COWORK_INSTALLED_BIN="/installed/gateway" trust=""
  SCRIPT_DIR="$(mktest_tmp)" || return 1
  SCRIPT_DIR="$(cd -P -- "${SCRIPT_DIR}" && pwd -P)" || return 1
  sed -n '/^_cowork_policy_bin()/,/^}/p' "${PKG_DIR}/uninstall.sh" > "${SCRIPT_DIR}/resolve.sh"
  # shellcheck disable=SC1091
  . "${SCRIPT_DIR}/resolve.sh" || return 1
  _cowork_policy_bin_trusted() {
    [[ "$1" == "${trust}" ]] || return 1
    printf '%s' "$1"
  }

  ! _cowork_policy_bin || { _fail "no trusted candidate was available"; return 1; }
  trust="${SCRIPT_DIR}/defenseclaw"
  assert_eq "$(_cowork_policy_bin)" "${trust}" "trusted bundle fallback" || return 1
  trust="${COWORK_INSTALLED_BIN}"
  assert_eq "$(_cowork_policy_bin)" "${trust}" "trusted installed gateway"
)

run_case "Cowork cleanup retries ownership but permits later purge" t_cowork_cleanup_requires_a_helper_until_uninstall_completes
run_case "Cowork cleanup accepts a trusted bundle gateway" t_cowork_cleanup_can_use_a_trusted_bundle_gateway

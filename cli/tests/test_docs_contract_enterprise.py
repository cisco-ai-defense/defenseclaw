# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""Docs contract: enterprise, sandbox and lifecycle facts the rewritten docs must keep.

These checks replace the exact-phrase tests that lived in
docs-site/scripts/test_r10*_docs.py, which pinned the old page layout and no
longer matched any page. Each entry names the page that now holds the fact; a
phrase is checked after whitespace is collapsed. When a page is reworded or
split, repoint the entry. Do not drop it unless the product behavior it
protects is gone.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs-site/content/docs"


def _flat(page: str) -> str:
    return " ".join((DOCS / page).read_text(encoding="utf-8").split())


def test_managed_hook_docs_distinguish_outages_from_refusals() -> None:
    threat_model = (ROOT / "docs/ENTERPRISE-THREAT-MODEL.md").read_text(encoding="utf-8")
    rate_limit = next(line for line in threat_model.splitlines() if line.startswith("| R31 |"))
    coverage = _flat("segmentation.mdx")
    for text in (rate_limit, coverage):
        assert not re.search(r"always fails?[ -]closed", text, re.IGNORECASE)
        assert all(term in text for term in ("default", "closed", "administrator", "open", "outage"))
        assert all(term in text for term in ("runtime", "peer", "credential"))
    # Cisco Secure Client facts live on one page, so the segmentation page does not name it.
    assert "Secure Client" in rate_limit
    assert "429" in rate_limit and "block" in rate_limit
    assert "outage-only" in rate_limit
    assert "covers a gateway outage only" in coverage

    fail_modes = _flat("reference/fail-modes.mdx")
    # guard GAP-0782: the closed-posture section replaces the strict-availability one.
    strict = fail_modes.split("## Set a closed posture", 1)[1].split("## ", 1)[0]
    assert "classified outages" in strict
    assert "force the unavailable-home and transport failures closed" not in strict
    assert "force the relevant unavailable-home and transport failures closed" not in strict

    guidance = (
        _flat("enterprise/threat-model.mdx").split("#### Fail mode set by the administrator", 1)[1].split("### ", 1)[0],
        _flat("enterprise/machine-policy/index.mdx"),
        _flat("enterprise/lifecycle/index.mdx").split("## Restart the managed gateway", 1)[1].split("## ", 1)[0],
        _flat("enterprise/lifecycle/reference.mdx")
        .split("**Fail mode during an outage.**", 1)[1].split("\n\n", 1)[0],
    )
    for text in guidance:
        assert not re.search(r"always fails?[ -]closed|never allows a call because", text, re.IGNORECASE)
        assert "hook_fail_mode: open" in text and "outage" in text

    # The reason-code rows moved from the troubleshooting page to the error-code reference.
    error_codes = (DOCS / "enterprise/error-codes.mdx").read_text(encoding="utf-8")
    for reason in ("enterprise_managed_rate_limited", "enterprise_managed_overloaded"):
        row = next(line for line in error_codes.splitlines() if line.startswith(f"| `{reason}` |"))
        assert "not a classified" in row and "block" in row
        assert "always fails closed" not in row



def test_managed_hook_docs_name_the_answer_budget_and_capacity() -> None:
    """A busy managed gateway blocks a tool call only at the end of the
    answer budget. The per-vCPU burst figures were dropped from the docs on
    purpose (only constants in the code stay); the page links the sizing
    section instead."""
    timing = (
        _flat("enterprise/lifecycle/reference.mdx")
        .split("## Gateway restarts and hook timing", 1)[1].split("\n## ", 1)[0]
    )
    assert "never before it" in timing
    assert "[Many agents on one Linux host](/docs/known-limits#many-agents-on-one-linux-host)" in timing
    assert "`enterprise_managed_gateway_no_answer`" in timing
    assert "default closed fail mode" in timing
    assert "vCPU" not in timing
    # The limits moved to known-limits.mdx; the measured agents-per-vCPU figure
    # was dropped (owner rule: no measured numbers on public pages).
    linux = _flat("known-limits.mdx").split("## Many agents on one Linux host", 1)[1].split("## ", 1)[0]
    assert "on each vCPU" in linux and "#hook-capacity-on-managed-hosts" in linux
    hold = _flat("known-limits.mdx").split("## Hook capacity on managed hosts", 1)[1].split("## ", 1)[0]
    assert "the hook blocks only after that full wait" in hold


def test_managed_outage_open_docs_name_rate_limits_and_the_guard_session_check() -> None:
    """Rate limits block after the resends; with the administrator's open, a
    guarded call runs only on Linux or macOS for a session with a clean-session
    note (rel-1-0-3 GAP-0352)."""
    threat_model = (ROOT / "docs/ENTERPRISE-THREAT-MODEL.md").read_text(encoding="utf-8")
    r31 = next(line for line in threat_model.splitlines() if line.startswith("| R31 |"))
    assert "including for Claude Code, Codex and Devin" not in r31
    assert "If no verdict follows" in r31 and "every fail mode" in r31
    for name in ("Cursor", "GitHub Copilot", "Devin", "OpenCode", "Amp", "Hermes", "managed_hooks_only: preserve"):
        assert name in r31

    coverage = _flat("segmentation.mdx")
    guarded = (
        r31,
        coverage.split("Secure Client keeps its separate open default", 1)[0],
        _flat("enterprise/machine-policy/index.mdx").split("### Hook commands by route", 1)[1].split("## ", 1)[0],
        _flat("reference/fail-modes.mdx").split("## Effective behavior", 1)[0],
        _flat("enterprise/lifecycle/index.mdx").split("## Restart the managed gateway", 1)[1].split("## ", 1)[0],
        _flat("enterprise/lifecycle/reference.mdx")
        .split("**Fail mode during an outage.**", 1)[1].split("\n\n", 1)[0],
        _flat("enterprise/threat-model.mdx").split("#### Fail mode set by the administrator", 1)[1].split("### ", 1)[0],
    )
    for text in guarded:
        assert "foreign_hooks: remove" in text

    per_layer = coverage.split("## Fail-open and fail-closed, per layer", 1)[1].split("## ", 1)[0]
    assert "in observe mode | Open" not in per_layer
    assert "Managed Claude Code and Codex hooks | Always closed" not in per_layer
    assert "observe and action mode alike" in per_layer and "outage only" in per_layer
    # GAP-0352: the administrator open covers a guarded call only on Linux and macOS, for a session with a clean-session note.
    assert "covers a gateway outage only. For a connector whose foreign-hook guard checks the session with the gateway (`foreign_hooks: remove`), it covers only a Linux or macOS session with a clean-session note" in per_layer
    assert "and not for a connector whose foreign-hook guard checks the session" not in per_layer
    assert "observe mode fails open" not in coverage

    troubleshooting = (DOCS / "enterprise/error-codes.mdx").read_text(encoding="utf-8")
    for reason in ("enterprise_managed_rate_limited", "enterprise_managed_overloaded"):
        row = next(line for line in troubleshooting.splitlines() if line.startswith(f"| `{reason}` |"))
        assert "resends" in row and "if no verdict follows" in row
    no_answer = next(
        line for line in troubleshooting.splitlines() if line.startswith("| `enterprise_managed_gateway_no_answer` |")
    )
    assert "HTTP 429" in no_answer and "foreign_hooks: remove" in no_answer


# (fact, [(pages that may hold the phrase, phrase), ...])
FACTS = [
    ('scanner_tree_names_the_linux_custodian_escape_limit', [
        (('scanning/scanner-settings.mdx',),
         'On Linux, if a scanner SIGKILLs its child-subreaper custodian, a detached child can keep running even though the scan fails closed.'),
    ]),
    ('scanner_tree_names_the_macos_escape_limit', [
        (('scanning/scanner-settings.mdx',),
         "macOS has one known limit: a child that forks, starts a new session and exits between two reads of the process table (about 100 ms apart) can hand its own child to launchd before the gateway sees it. If that child keeps a descriptor it inherited, the scan fails closed; if it closes every descriptor, it is not found and keeps running."),
    ]),
    ('account_outage_refusal_matches_the_cli', [
        (('enterprise/sandboxes/troubleshooting.mdx',),
         "This isn't your organization's sandbox policy."),
        (('enterprise/sandboxes/policy.mdx',),
         'If a profile assignment needs the unanswered identity fact, the create and hooks are refused with that fact named.'),
    ]),
    ('managed_start_session_rule_row', [
        (('sandboxes/troubleshooting.mdx',),
         'approved for its last session, could not be removed from its policy'),
        (('sandboxes/troubleshooting.mdx',),
         'is still running with the network rule <rule> approved for its last session'),
    ]),
    ('troubleshooting_explains_the_api_level_mtls_check', [
        (('sandboxes/troubleshooting.mdx',),
         "DefenseClaw checks that the gateway lets a client without a certificate finish the TLS handshake but refuses that client's API calls, and that the gateway has no OIDC issuer."),
    ]),
    ('gap_0012_admission_profile_roots', [
        (('scanning/admission.mdx',),
         'assets there do not receive its install-admission scan'),
        (('scanning/admission.mdx',),
         'Explicit `gateway.watcher.skill.dirs` prevent project folders from being added on every platform'),
    ]),
    ('gap_0957_managed_windows_profile_runtime_rules', [
        (('scanning/admission.mdx',),
         'MCP runtime detection defaults to true'),
        (('scanning/admission.mdx',),
         'Set `asset_policy.enabled: true` as well'),
    ]),
    ('gap_0012_denied_config_rechecks_watched_roots_only', [
        (('scanning/admission.mdx',),
         'For watched roots (per-user installs and managed Windows roots outside profiles)'),
        (('scanning/admission.mdx',),
         'Managed Windows profile assets and managed Linux/macOS connector assets are refused only by the hooks'),
    ]),
    ('gap_0012_skill_watcher_profile_roots', [
        (('scanning/skill-scanner.mdx',),
         'skills there receive no watcher scan'),
        (('scanning/admission.mdx', 'scanning/skill-scanner.mdx'),
         'scan a copy outside profiles'),
    ]),
    ('gap_0012_mcp_watcher_profile_roots', [
        (('scanning/mcp-scanner.mdx',),
         'receive the install-watcher scan: the scanner runs in the gateway service and the hook enumerator starts each server as its user'),
    ]),
    ('gap_0554_enterprise_linux_docker_limit', [
        (('enterprise/linux/index.mdx',),
         'must not give them Docker access'),
        (('enterprise/linux/index.mdx',),
         'root-owned image and lifecycle service'),
    ]),
    ('gap_0445_cli_unreadable_sandbox_list', [
        (('reference/cli.mdx',),
         'Only `stopped`, `completed`, `deleted` and `missing` do not'),
        (('reference/cli.mdx',),
         '`error`, `stopping`, `creating` and `deleting` phases count as running'),
    ]),
    ('gap_0226_windows_install_discovery', [
        (('enterprise/enrollment.mdx',),
         'official Codex `install.ps1` layout'),
        (('enterprise/enrollment.mdx',),
         'per-user WinGet packages for signed-in users'),
    ]),
    ('gap_0255_profile_explain_account_ids', [
        (('guardrail/user-and-group-policies.mdx',),
         'Group assignments follow the OS-verified account ID'),
        (('guardrail/user-and-group-policies.mdx',),
         # rel-1-0-6:GAP-0328: a per-user install explains only its own
         # account, so the per-account check is the managed command.
         'an administrator uses each uid or SID with the managed `enterprise <os> profile-explain --user`'),
        (('guardrail/user-and-group-policies.mdx',),
         'a per-user install explains only your own account'),
    ]),
    ('gap_0528_macos_bare_group_name_selects_local_and_domain_group', [
        (('guardrail/user-and-group-policies.mdx',),
         'selects the members of that local group'),
        (('guardrail/user-and-group-policies.mdx',),
         "**Preview:** A bare name can select a directory group only in the account's verified own domain. To select a group in a trusted domain, write its full"),
        (('guardrail/user-and-group-policies.mdx',),
         r"Preview: A bare name selects the `DOMAIN\name` or `name@domain` group only in the account's verified own domain"),
        (('guardrail/user-and-group-policies.mdx',),
         "On Windows, a bare name selects only groups in the account's SID domain"),
        (('guardrail/user-and-group-policies.mdx',),
         'built-in, well-known, Entra and local machine groups require a qualified name or SID'),
    ]),
    ('opencode_v1_and_secure_client_version_copy', [
        (('enterprise/threat-model.mdx',),
         "**OpenCode V1 is unprotected.** It never runs DefenseClaw's V2 plugin."),
        (('enterprise/secure-client.mdx',),
         'an unsupported older version'),
        (('enterprise/secure-client.mdx',),
         'An incompatible prior contract also uses open delivery unless the Kiro floor check refuses the change'),
        (('enterprise/secure-client.mdx',),
         'A new Kiro CLI enrollment below its hook floor is refused'),
        (('enterprise/secure-client.mdx',),
         'A Kiro IDE below its hook floor or with an unreadable version is refused'),
        (('enterprise/secure-client.mdx',),
         'An older Kiro CLI with an existing enrollment may keep its hooks repaired, including when the enrollment recorded no prior version'),
        (('enterprise/secure-client.mdx',),
         'While below the floor, a change from a recorded agent version or contract is refused'),
        (('connectors/kiro.mdx',),
         'If that enrollment recorded no version, a later below-floor version may also keep repairs'),
    ]),
    ('gap_0595_matched_group_source_lists_every_value', [
        (('guardrail/user-and-group-policies.mdx',),
         '`matched_group_source` (`local`, `directory` or `local and directory`)'),
        (('guardrail/user-and-group-policies.mdx',),
         'If the source cannot be determined, `matched_group_source` is left out'),
    ]),
    ('no_sandbox_registry_names_both_host_run_exceptions', [
        (('reference/env-vars.mdx',),
         'host run is still refused unless the account is in `enterprise.enrollment.exempt_users`, or sandboxes are unavailable to the account and the effective `when_unavailable` setting is `alert`'),
    ]),
    ('no_sandbox_generated_env_vars_row_names_both_exceptions', [
        (('reference/env-vars.mdx',),
         'host run is still refused unless the account is in `enterprise.enrollment.exempt_users`, or sandboxes are unavailable to the account and the effective `when_unavailable` setting is `alert`'),
    ]),
    ('gap_0534_macos_users_entry_names_the_upn', [
        (('guardrail/user-and-group-policies.mdx',),
         "and by its UPN, which the hook guardian reads from the account's domain record (a mobile account's included)"),
    ]),
    ('gap_1356_windows_project_skill_roots_skipped', [
        (('enterprise/managed-scanning.mdx',),
         "The LocalSystem gateway skips enrolled users' profile roots, so assets there get no install scan and are never quarantined."),
        (('enterprise/managed-scanning.mdx',),
         '`project_skill_roots_unverified` and shown as a `project_skill_root_unverified`'),
        (('enterprise/managed-scanning.mdx',),
         'A skill under it is refused until a fresh caller inspection verifies the root.'),
    ]),
    ('gap_0289_invalid_machine_policy_is_config_invalid', [
        (('enterprise/error-codes.mdx',),
         'Invalid `enterprise.machine_policy` settings fail validation as `config_invalid`'),
    ]),
    ('gap_0292_linux_fips_support', [
        (('enterprise/linux/index.mdx',),
         '| FIPS mode | **Preview.** RHEL 9 in FIPS mode with the rpm'),
    ]),
    ('gap_0294_purge_removes_lifecycle_lock', [
        (('enterprise/secure-client.mdx',),
         '`PURGE=1` also removes managed state'),
        (('enterprise/windows/upgrade-remove.mdx',),
         'Setup uninstall removes it; a plain CLI uninstall leaves it (harmless)'),
    ]),
    ('gap_0303_jsonl_collection_requires_read_access', [
        (('enterprise/operations/index.mdx',),
         'file is `0600` inside a service-owned `0750` folder'),
        (('enterprise/operations/index.mdx',),
         'only if it runs as root or the `defenseclaw` service account'),
    ]),
    ('gap_0304_managed_audit_pipe_has_consistent_ownership', [
        (('enterprise/identity/active-directory.mdx',),
         'audit export --since 10m \\ | jq -c'),
    ]),
    ('gap_0345_projected_principal_values', [
        (('enterprise/identity/index.mdx',),
         'and `kerberos_principal` values are `null`'),
    ]),
    ('gap_0306_never_signed_in_lookup_is_host_specific', [
        (('enterprise/identity/entra-id.mdx',),
         'may resolve an Entra name or UPN to a SID before first sign-in'),
    ]),
    ('deprecated_enterprise_example_omits_omnigent_image', [
        (('enterprise/sandboxes/policy.mdx',),
         'Claude Code, Codex, Copilot and Cursor images'),
    ]),
    ('gap_0319_host_refusal_reason_is_required_for', [
        (('enterprise/sandboxes/troubleshooting.mdx',),
         '| `required_for` | Not a failure.'),
    ]),
    ('fg01_absent_connector_cleanup', [
        (('reference/setup-commands.mdx',),
         'the command removes DefenseClaw hook entries it left'),
    ]),
    ('fg05_active_metric_refresh', [
        (('observability/sandbox-telemetry.mdx',),
         'Exported every minute, including `0`'),
        (('observability/sandbox-telemetry.mdx',),
         'a running sandbox counts again within a minute'),
    ]),
    ('fg07_macos_app_stop_full_disk', [
        (('macos-app.mdx',),
         'full-disk MicroVM with work not yet pulled keeps running'),
    ]),
    ('fg11_windows_secret_remove_checks_config', [
        (('enterprise/ai-defense-key.mdx',),
         'leaves the credential in place'),
        (('enterprise/ai-defense-key.mdx',),
         'If it cannot read that config, it refuses'),
    ]),
    ('fg12_package_uninstall_refusal', [
        (('enterprise/lifecycle/index.mdx',),
         '`uninstall_incomplete` keeps the package files'),
    ]),
    ('fg12_duplicate_rpm_repair', [
        (('enterprise/lifecycle/index.mdx',),
         'does not repair the package database'),
        (('enterprise/lifecycle/index.mdx',),
         '`sudo dnf remove --duplicates defenseclaw-enterprise`'),
    ]),
    ('fg12_infopipe_upn_expiry', [
        (('enterprise/identity/sources.mdx',),
         'kept for at most 24 hours (`upn_source: infopipe_kept`)'),
    ]),
    ('fg12_local_groups_follow_nsswitch', [
        (('enterprise/identity/sources.mdx',),
         'only when `nsswitch.conf` lists `files` or `compat`'),
    ]),
    ('fg13_intune_rollback_assignment', [
        (('enterprise/lifecycle/index.mdx',),
         'remove the superseding **Required** assignment'),
    ]),
    ('lfuninst_cli_running_sandbox_option', [
        (('reference/cli.mdx',),
         '`reset` takes this option too'),
        (('reference/cli.mdx',),
         '| `defenseclaw uninstall --stop-sandboxes` |'),
    ]),
    ('pr886_api_key_rule_list', [
        (('reference/configuration.mdx',),
         'an unset, null or empty `cisco_ai_defense.enabled_rules` sends no `config`'),
    ]),
    ('fg05_policy_explain_default_new_run', [
        (('reference/sandbox-cli.mdx',),
         'describes a new run of the default agent'),
        (('enterprise/sandboxes/what-users-see.mdx',),
         'it explains a new run of the default agent'),
    ]),
    ('fg05_approval_always_refused_under_floor', [
        (('enterprise/sandboxes/policy.mdx',),
         'With `allow_unblock: false`, the person can approve'),
        (('reference/sandbox-cli.mdx',),
         '`approve --always` is refused, even when `user_approvals` is unset'),
    ]),
    ('fg05_upstream_telemetry_profile_floor', [
        (('enterprise/sandboxes/policy.mdx',),
         "host's rendered `gateway.env`"),
        (('enterprise/sandboxes/policy.mdx',),
         "`allow_upstream_telemetry: false` has OpenShell's own telemetry off"),
    ]),
    ('fg06_image_build_reference_names_probe_directory', [
        (('reference/sandbox-cli.mdx',),
         '`sandbox image build <harness> --force` recheck command'),
        (('reference/sandbox-cli.mdx', 'sandboxes/macos.mdx'),
         '`~/Library/Caches/defenseclaw/hookfire`'),
    ]),
    ('macos_protected_folder_skip_is_partial', [
        (('enterprise/macos/index.mdx',),
         'protected folders were not scanned'),
        (('enterprise/macos/index.mdx', 'ai-discovery/index.mdx'),
         '`detector_errors.macos_privacy`'),
    ]),
    ('fg04a_windows_plugin_refusal_is_structured', [
        (('enterprise/managed-scanning.mdx',),
         'ASSET-POLICY reason_code=admin-deny'),
    ]),
    ('lfwin_guardian_first_reconcile_wait', [
        (('enterprise/troubleshooting.mdx',),
         'no longer running during its first reconcile'),
        (('enterprise/troubleshooting.mdx',),
         "Setup waits up to 10 minutes for the guardian's first reconcile"),
    ]),
    ('fg12_uninstall_incomplete_code', [
        (('enterprise/error-codes.mdx',),
         '| `uninstall_incomplete` |'),
        (('enterprise/error-codes.mdx',),
         'started the services again'),
    ]),
    ('fg12_linux_package_removal_keeps_files', [
        (('enterprise/linux/reference.mdx',),
         'apt or dnf fails and keeps the package files'),
    ]),
    ('fg12_doctor_prints_pinned_driver_digest', [
        (('enterprise/sandboxes/index.mdx',),
         'install command with the SHA-256 digest this DefenseClaw build pins'),
    ]),
    ('fg11_machine_policy_summary_missing', [
        (('enterprise/error-codes.mdx',),
         '| `machine_policy_summary_missing` | Windows |'),
    ]),
    ('fg11_stopped_service_verify_is_not_ready', [
        (('enterprise/error-codes.mdx',),
         '`verify` also reports it'),
    ]),
    ('fg11_rule_pack_preflight_grant', [
        (('enterprise/error-codes.mdx',),
         "service's derived SID"),
        (('enterprise/error-codes.mdx',),
         "Setup's config preflight"),
    ]),
    ('fg11_secret_remove_requires_readable_config', [
        (('enterprise/configuration.mdx',),
         'refuses when it cannot read the installed config'),
    ]),
    ('fg11_setup_upgrade_file_held', [
        (('enterprise/troubleshooting.mdx',),
         'Setup upgrade says another program holds a file open'),
    ]),
    ('fg08_predate_troubleshooting_excludes_self_update', [
        (('enterprise/tetragon/index.mdx',),
         'old controls policy enforcing'),
        (('enterprise/tetragon/index.mdx',),
         'enforce turned on or Tetragon restarted'),
    ]),
    ('fg08_limit_keeps_old_controls', [
        (('enterprise/tetragon/index.mdx',),
         'old controls policy enforcing'),
    ]),
    ('fg08_lifecycle_retains_old_policy', [
        (('enterprise/tetragon/index.mdx',),
         'removed when the last one exits'),
    ]),
    ('gap_0038_write_proof_names_child_program_limit_without_recipes', [
        (('guardrail/protected-files.mdx',),
         '## Protected-file write proof'),
        (('guardrail/protected-files.mdx',),
         'use a sandbox or file permissions'),
    ]),
    ('gap_0296_manifest_is_in_pinned_digest', [
        (('guardrail/rules.mdx',),
         'pinned digest also covers the'),
    ]),
    ('gap_0346_allow_rule_marks_example_values', [
        (('scanning/admission.mdx',),
         'Replace the skill name and path with your reviewed asset'),
    ]),
    ('gap_0297_managed_windows_tool_names_are_exact', [
        (('scanning/admission.mdx',),
         'Codex has no `Read` or `Skill` tool name'),
        (('scanning/admission.mdx',),
         'Write these exact names, including capitals'),
    ]),
    ('gap_0300_mcp_scan_verdict_survives_runtime_toggle', [
        (('scanning/admission.mdx',),
         'scan verdict still refuses MCP calls'),
        (('scanning/admission.mdx',),
         'runtime_detection.enabled` is `false`'),
    ]),
    ('gap_0301_claude_skill_call_checks_each_copy_path', [
        (('scanning/admission.mdx',),
         'judges each copy at its own path'),
        (('scanning/admission.mdx',),
         'a matching deny on any copy blocks the call'),
    ]),
    ('gap_0309_failed_group_lookup_can_match_verified_identity', [
        (('guardrail/user-and-group-policies.mdx',),
         'A verified UID, SID or agent'),
    ]),
    ('gap_0349_ide_inventory_counts_four_ai_plugins', [
        (('ai-discovery/ide-plugins.mdx',),
         '7 plugin(s) shown; 7 in total, 4 AI'),
    ]),
    ('gap_0350_current_kernel_feed_line_has_text_fallback', [
        (('reference/sandbox-cli.mdx',),
         'An install or update restarts the feed:'),
        (('reference/sandbox-cli.mdx',),
         'own hook calls in full until you stop and start it'),
    ]),
    ('group_test_macos_output_matches_documented_forms', [
        (('reference/cli.mdx',),
         '`error: This device is managed: change config.yaml in the admin config (MDM or management plane), not on the device` | `3`'),
        (('enterprise/identity/index.mdx',),
         'Its JSON output shows the resolved subject and groups'),
    ]),
    ('1101_windows_event_ids', [
        (('enterprise/operations/index.mdx',),
         '`/ensure` writes 111 or 112 instead'),
    ]),
    ('1101_admission_managed_alternative', [
        (('scanning/admission.mdx',),
         'A standard account is refused'),
        (('scanning/admission.mdx',),
         'The managed Windows CLI has no `config get`'),
    ]),
    ('cli_keep_state_and_purge_rows', [
        (('reference/cli.mdx',),
         'The deployment record goes either way'),
    ]),
    ('gap_0360_landlock_is_an_abi_not_a_kernel_version', [
        (('enterprise/linux/index.mdx', 'enterprise/sandboxes/index.mdx', 'sandboxes/linux.mdx', 'reference/sandbox-cli.mdx', 'sandboxes/linux.mdx'),
         'Landlock ABI 3 or newer'),
    ]),
    ('gap_0453_pin_is_not_applied_to_windows_profiles', [
        (('scanning/admission.mdx',),
         'This per-copy check is for Linux and macOS'),
    ]),
    ('gap_0377_0659_max_tokens_limits_named', [
        (('connectors/zeptoclaw.mdx',),
         '`max_completion_tokens`'),
    ]),
    ('gap_0586_group_row_precision', [
        (('guardrail/user-and-group-policies.mdx',),
         'names that contain `@` are skipped'),
        (('guardrail/user-and-group-policies.mdx',),
         'A numeric group id matches only while no name answers for that group'),
    ]),
    ('gap_0046_standalone_uninstall_removes_lock', [
        (('enterprise/secure-client.mdx',),
         '`PURGE=1` also removes managed state'),
        (('enterprise/windows/upgrade-remove.mdx',),
         'Setup uninstall removes it; a plain CLI uninstall leaves it (harmless)'),
    ]),
    ('gap_0060_0061_macos_directory_steps', [
        (('enterprise/enrollment.mdx',),
         'For Hermes, create its config file'),
        (('enterprise/configuration.mdx', 'enterprise/macos/index.mdx', 'enterprise/macos/index.mdx'),
         'sudo /opt/cisco/defenseclaw/bin/defenseclaw-gateway enterprise macos reconcile'),
    ]),
    # Facts whose old wording was reworded or moved into the reference pages.
    ("docker_group_is_root_equivalent", [
        (("enterprise/sandboxes/index.mdx",),
         "**Docker is root-equivalent.** On Linux a member of the `docker` group can do anything root can."),
        (("enterprise/linux/index.mdx",),
         "Membership in `docker` is root-equivalent: a member can read and change what root"
         " can, including `/etc/defenseclaw/config.yaml`, the protected credentials"),
        (("enterprise/sandboxes/index.mdx",),
         "Put only the accounts that run sandboxes in `docker`"),
    ]),
    ("managed_config_refuses_inline_credentials", [
        (("enterprise/sandboxes/index.mdx",),
         "A managed config refuses inline values for `llm.api_key`, `inspect_llm.api_key`, `guardrail.llm.api_key`"),
    ]),
    ("one_account_shares_a_sandbox_trust_boundary", [
        (("enterprise/sandboxes/index.mdx",),
         "A registration vouches for the account, not for a VM."),
    ]),
    ("host_run_is_refused_for_non_exempt_accounts", [
        (("enterprise/sandboxes/index.mdx",),
         "For a non-exempt account, a host run is refused even when it claims to be nested in a sandbox, "
         "unless sandboxes are unavailable to the account"),
        (("enterprise/sandboxes/index.mdx",),
         "`exempt_users` ([enrollment](/docs/enterprise/enrollment)) are not refused for a required agent"),
    ]),
    ("managed_uninstall_keeps_sandboxes_until_purge", [
        (("enterprise/sandboxes/index.mdx",),
         "Without `--purge`, uninstall stops running sandboxes through the sandbox daemon"),
        (("enterprise/sandboxes/index.mdx",),
         "Sandbox records and disks stay"),
        (("enterprise/sandboxes/index.mdx",),
         "unpulled copy-mode work remains only through the last successful disk sync if the guest sync fails"),
    ]),
    ("per_user_uninstall_stops_on_a_running_sandbox", [
        (("get-started/uninstall.mdx",),
         "A running sandbox stops the uninstall before any change"),
        (("reference/cli.mdx",),
         "if DefenseClaw cannot read the sandbox list"),
    ]),
    ("rollback_carries_the_sandbox_setup", [
        (("get-started/upgrade.mdx",),
         "Rollback also carries your sandbox setup: sandbox records, hook bindings and harness images."),
    ]),
    ("block_message_has_a_length_limit", [
        (("enterprise/configuration.mdx",),
         "`block_message` may contain at most 4096 characters."),
    ]),
    ("windows_packagers_need_a_version_9_config", [
        (("enterprise/mdm/intune-windows.mdx",),
         "The packager requires a `config_version: 9` config"),
    ]),
    ("kiro_cli_prompt_blocks_do_not_stop_the_model", [
        (("connectors/kiro.mdx",),
         "On `kiro-cli --v3`, a blocked prompt still reaches the model with DefenseClaw's reason attached"),
    ]),
    ("windows_wsl2_and_per_user_docker_are_out_of_scope", [
        (('get-started/windows/index.mdx',),
         "Windows Home, per-user Docker Desktop, WSL2 engines and Windows containers are not supported"),
    ]),
    # GAP-0650, owner decision for 1.0.9: a held requirements.toml is a
    # documented Windows platform limit.
    ("gap_0650_held_codex_requirements_is_a_platform_limit", [
        (('enterprise/windows/index.mdx',),
         "While it is held, Windows does not let DefenseClaw replace it, so Codex policy updates wait. The policy already in place stays in effect."),
        (('enterprise/windows/index.mdx',),
         "Status names the holding process (`codex_requirements_held`). - If the holder lets go within 30 seconds, the running command applies the update. Otherwise the guardian applies it at its next pass, about a minute later. - A failed Setup run needs the administrator to run it again."),
    ]),
    # g582 review 7 M1: the vendor-folder fix also removes inherited entries.
    ("g582_vendor_folder_fix_removes_inherited_entries", [
        (('enterprise/machine-policy/index.mdx',),
         '`icacls "<folder>" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX"`'),
    ]),
]


def test_runtracked_comment_names_the_linux_containment():
    # w25-misc (0b503331ab) runs a Linux scanner tree as PID 1 of a private PID
    # and user namespace, which closes the custodian SIGKILL escape the comment
    # used to name; the comment names the namespace and the refusal instead.
    source = (ROOT / "internal/processutil/command.go").read_text(encoding="utf-8")
    match = re.search(r"// RunTracked runs.*?\nfunc RunTracked\(", source, re.DOTALL)
    assert match is not None
    comment = " ".join(line.removeprefix("//").strip() for line in match.group().splitlines())
    assert "PID 1 of a new PID and user namespace" in comment
    assert "RunTracked returns ErrNotContained" in comment


@pytest.mark.parametrize("fact", [f[0] for f in FACTS])
def test_docs_keep_the_fact(fact: str) -> None:
    checks = dict(FACTS)[fact]
    for pages, phrase in checks:
        assert any(phrase in _flat(page) for page in pages), (fact, pages, phrase)


@pytest.mark.parametrize("name", ["WINDOWS-ENTERPRISE-CERTIFICATION.md", "WINDOWS-ENTERPRISE-THREAT-MODEL.md"])
def test_windows_codex_held_file_rows_say_standalone_and_when_it_changes(name: str) -> None:
    # g582 round 10: the certification and threat-model rows carry the round 9
    # wording: the retry and the per-change state file are standalone only.
    text = " ".join((ROOT / "docs" / name).read_text(encoding="utf-8").split())
    assert "in each transaction" not in text
    assert "as soon as the file is released" not in text
    assert "state file is written under a new name when it changes" in text
    assert "On a standalone deployment" in text
    assert "if the holder lets go within 30 seconds of the failed attempt" in text or "retried for up to 30 seconds from the failed attempt" in text
    assert "Secure Client" in text


def test_sandbox_docs_name_the_openshell_release_setup_installs() -> None:
    version_go = (ROOT / "internal/sandbox/openshell/version.go").read_text(encoding="utf-8")
    match = re.search(r'InstallerVersion = "(\d+\.\d+\.\d+)"', version_go)
    assert match, "internal/sandbox/openshell/version.go no longer defines InstallerVersion"
    pinned = match.group(1)
    assert f"Setup installs OpenShell {pinned}" in _flat("sandboxes/index.mdx")
    for page in (
        "sandboxes/index.mdx",
        "enterprise/sandboxes/index.mdx",
        "enterprise/sandboxes/index.mdx",
        "reference/sandbox-cli.mdx",
    ):
        text = _flat(page)
        for pattern in (
            r"[Ii]nstalls? OpenShell (\d+\.\d+\.\d+)",
            r"upgrades? (?:OpenShell |it )?(?:to )?(\d+\.\d+\.\d+) in place",
            r"\((\d+\.\d+\.\d+) available\)",
        ):
            for found in re.finditer(pattern, text):
                assert found.group(1) == pinned, (page, found.group(0))


def test_windows_docs_say_how_to_leave_bundle_mode() -> None:
    # GAP-2261: managed Windows had no documented way back to a local admin
    # config. A current signed bundle keeps bundle mode on without the anchor
    # file, so the documented way is uninstall without purge, then ensure.
    source = (ROOT / "internal/cli/windows_enterprise_bundle.go").read_text(encoding="utf-8")
    mode = source.split("func windowsBundleMode(", 1)[1].split("\n}\n", 1)[0]
    assert "state.Current != nil" in mode
    lifecycle = _flat("enterprise/lifecycle/index.mdx")
    section = lifecycle.split("**Leave bundle mode on Windows.**", 1)[1].split("A change is applied by the apply trigger", 1)[0]
    for phrase in (
        "`/repair`, a new `CONFIG=` and moving the anchor file away do not turn bundle mode off",
        "Stop delivering bundles",
        "`/uninstall JSON=1`, without `PURGE=1`",
        "removes the trust anchors, the bundle state",
        "`user_registrations_pending`",
        "A user who is signed out, or whose session is disconnected, keeps an inert registration",
        "needs no `/repair`",
        "except the Claude Code registration of the account running Setup, which is removed",
        "`/ensure CONFIG=<file> JSON=1`",
        "a signed-out user at their next sign-in",
    ):
        assert phrase in section, phrase
    windows = (DOCS / "enterprise/windows/index.mdx").read_text(encoding="utf-8")
    assert "\n## Remove\n" in windows
    reference = (DOCS / "enterprise/windows/reference.mdx").read_text(encoding="utf-8")
    assert "\n### Run Setup as LocalSystem\n" in reference


def _table_cells(line: str) -> int:
    """Count the cells GFM sees in a table row (code spans and escaped pipes do not split)."""
    seps = 0
    in_code = False
    for i, ch in enumerate(line):
        if ch == "`":
            in_code = not in_code
        elif ch == "|" and not in_code and (i == 0 or line[i - 1] != "\\"):
            seps += 1
    return seps - 1 if line.strip().endswith("|") else seps


def test_docs_table_rows_have_no_cells_beyond_the_header() -> None:
    # GFM drops every cell past the header's count, so text after an extra "|"
    # never renders (the Windows machine_policy_incomplete sentence did this).
    wide = []
    for page in sorted(DOCS.rglob("*.mdx")):
        header = None
        fenced = False
        for number, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("```"):
                fenced = not fenced
            if fenced or not line.startswith("|"):
                header = None
                continue
            if header is None:
                header = _table_cells(line)
            elif _table_cells(line) > header:
                wide.append(f"{page.relative_to(DOCS)}:{number}")
    assert wide == []


# Display names the enterprise docs use for each connector route.
_ROUTE_DOC_NAMES = {
    "amp": "Amp", "antigravity": "Antigravity", "devin": "Devin", "hermes": "Hermes", "kiro": "Kiro",
    "opencode": "OpenCode", "codex": "Codex", "claudecode": "Claude Code", "cursor": "Cursor", "copilot": "Copilot",
}


def _route_connectors(route: str) -> set[str]:
    """Connectors enterprisepolicy.RouteFor gives route, read from the Go switch."""
    source = (ROOT / "internal/enterprisepolicy/types.go").read_text(encoding="utf-8")
    body = source.split("func RouteFor(connector, goos string) string {", 1)[1].split("\n}\n", 1)[0]
    names: set[str] = set()
    for case, returned in re.findall(r"case ([^:]+):(?:\s*//[^\n]*)*\s*return (Route\w+)", body):
        if returned != route:
            continue
        for item in case.split(","):
            item = item.strip()
            if item.startswith('"'):
                names.add(item.strip('"'))
            elif item == "ConnectorCodex":
                names.add("codex")
            elif item == "ConnectorClaudeCode":
                names.add("claudecode")
            elif item == "ConnectorCursor":
                names.add("cursor")
            elif item == "ConnectorCopilot":
                names.add("copilot")
            elif item == "ConnectorDevinCascade":
                continue  # the Cascade refusal bridge enrolls nobody (devin_cascade.go)
            else:
                raise AssertionError(f"unmapped RouteFor case {item}")
    return names


def test_defenseclaw_folder_rule_names_the_accounts_it_holds_for() -> None:
    # guard p0-round GAP-1078: the guardian repairs and reports ~/.defenseclaw only
    # in an account it has a per-user target for. An account that runs only
    # machine-policy agents (Claude Code and Codex on the rc4 AD account) has
    # no target, so the folder rule must say which accounts it covers and what
    # status shows for the others.
    per_user = _route_connectors("RoutePerUser")
    machine = _route_connectors("RouteMachinePolicy")
    assert {"amp", "hermes", "kiro"} <= per_user and {"codex", "claudecode"} <= machine
    page = _flat("enterprise/operations/index.mdx")
    rule = page.split("`~/.defenseclaw` and `~/.defenseclaw/hooks` follow one rule", 1)[1].split("## ", 1)[0]
    per_user_text, machine_text = rule.split("get DefenseClaw's hooks from vendor machine policy", 1)
    for name in per_user:
        assert _ROUTE_DOC_NAMES[name] in per_user_text, name
    for name in machine - {"opencode"}:
        assert _ROUTE_DOC_NAMES[name] in per_user_text.rsplit(".", 1)[-1], name
    assert "OpenCode through its managed plugin" in per_user_text.rsplit(".", 1)[-1]
    assert "within a minute" in per_user_text and "`guardian_target_user_path`" in per_user_text
    assert "has no per-user target" in machine_text
    assert "reports no `guardian_target_user_path`" in machine_text
    assert "`agent_install_scan_incomplete`" in machine_text
    assert "`enterprise hooks status`" in machine_text


def test_sandbox_cli_backend_reference_names_every_accepted_box_option() -> None:
    """Every generated backend flag row must name the Box Preview backend."""
    from defenseclaw import sandbox_backends

    assert sandbox_backends.lookup(sandbox_backends.BOX) is not None
    page = (DOCS / "reference/sandbox-cli.mdx").read_text(encoding="utf-8")
    rows = [line for line in page.splitlines() if line.startswith("| `--backend` |")]
    assert len(rows) >= 8, "generated sandbox CLI backend options disappeared"
    for row in rows:
        assert "openshell or box" in row, row


def test_box_discard_recovery_help_matches_generated_reference() -> None:
    """The Box recovery archive path must be explained in Python, Go and docs."""
    from defenseclaw.commands import cmd_sandbox

    setup = next(cmd for cmd in cmd_sandbox.SANDBOX_COMMANDS if cmd.path == ("setup",))
    python_help = next(flag.help for flag in setup.flags if flag.name == "discard-recovery")
    assert "archive a stuck setup journal and print its path" in python_help
    reference = (DOCS / "reference/sandbox-cli.mdx").read_text(encoding="utf-8")
    row = next(line for line in reference.splitlines() if line.startswith("| `--discard-recovery` |"))
    assert python_help in row
    go_source = (ROOT / "internal/cli/sandbox.go").read_text(encoding="utf-8")
    assert python_help in go_source
    for text in (python_help, row, go_source):
        assert "config.yaml.v9.bak" in text and "may be older" in text

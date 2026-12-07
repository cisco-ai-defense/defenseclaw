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

"""Tests for miscellaneous CLI commands — status, alerts, setup, aibom."""

import json
import os
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import yaml

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from click.testing import CliRunner
from defenseclaw.models import Event

from tests.helpers import cleanup_app, make_app_context


def test_aibom_ide_scope_off_is_uncollected():
    from defenseclaw.inventory.claw_inventory import attach_ide_plugins

    inv = {"summary": {}}
    attach_ide_plugins(inv, {"enabled": True, "scope": "off", "plugins": []})
    assert inv["summary"]["ide_plugins"]["collected"] is False


# ---------------------------------------------------------------------------
# Status command
# ---------------------------------------------------------------------------

class TestStatusCommand(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        self.runner = CliRunner()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    @patch("defenseclaw.gateway.OrchestratorClient")
    def test_status_output(self, mock_client_cls):
        from defenseclaw.commands.cmd_status import status

        mock_client = MagicMock()
        mock_client.is_running.return_value = False
        mock_client_cls.return_value = mock_client

        result = self.runner.invoke(status, [], obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("DefenseClaw Status", result.output)
        self.assertIn("Environment:", result.output)
        # Section headers in `status` switched from a colon-suffix
        # ("Scanners:") to an underline-divider style ("Scanners\n  ────────")
        # to match the rest of the CLI wizard pattern. We assert on
        # the underlined heading (without colon) so this lock-in
        # survives a future ANSI-coloring tweak.
        self.assertIn("Scanners", result.output)
        self.assertIn("Sidecar:", result.output)
        self.assertIn("not running", result.output)

    @patch("defenseclaw.gateway.OrchestratorClient")
    def test_status_shows_counts(self, mock_client_cls):
        from defenseclaw.commands.cmd_status import status
        from defenseclaw.enforce.policy import PolicyEngine

        mock_client = MagicMock()
        mock_client.is_running.return_value = False
        mock_client_cls.return_value = mock_client

        pe = PolicyEngine(self.app.store, self.app.cfg)
        pe.block("skill", "bad", "test")
        pe.allow("skill", "good", "test")

        result = self.runner.invoke(status, [], obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Blocked skills:", result.output)
        self.assertIn("Allowed skills:", result.output)

    @patch("defenseclaw.gateway.OrchestratorClient")
    def test_status_sidecar_running(self, mock_client_cls):
        from defenseclaw.commands.cmd_status import status

        mock_client = MagicMock()
        mock_client.is_running.return_value = True
        mock_client_cls.return_value = mock_client

        result = self.runner.invoke(status, [], obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("running", result.output)

    @patch("defenseclaw.gateway.OrchestratorClient")
    def test_status_sandbox_not_configured_on_host_mode(self, mock_client_cls):
        from defenseclaw.commands.cmd_status import status

        mock_client = MagicMock()
        mock_client.is_running.return_value = False
        mock_client_cls.return_value = mock_client

        result = self.runner.invoke(status, ["--json"], obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        payload = json.loads(result.output)
        self.assertEqual(payload["sandbox"], {"available": False, "enabled": False})
        # Windows shows "not supported on Windows" instead.
        with patch("defenseclaw.commands.cmd_status._host_is_windows", return_value=False):
            result = self.runner.invoke(status, [], obj=self.app, catch_exceptions=False)
        self.assertIn("off (set up with: defenseclaw sandbox setup)", result.output)

    @patch("defenseclaw.gateway.OrchestratorClient")
    def test_status_sandbox_row_reflects_enabled_sandboxes(self, mock_client_cls):
        # GAP-1619: the row was hard-coded to "not configured".
        from defenseclaw.commands import cmd_status

        mock_client = MagicMock()
        mock_client.is_running.return_value = False
        mock_client_cls.return_value = mock_client
        self.app.cfg.openshell.enabled = True

        with patch.object(cmd_status, "_host_is_windows", return_value=False):
            result = self.runner.invoke(cmd_status.status, [], obj=self.app, catch_exceptions=False)
            self.assertIn("details: defenseclaw sandbox status", result.output)
            result = self.runner.invoke(cmd_status.status, ["--json"], obj=self.app, catch_exceptions=False)
        self.assertTrue(json.loads(result.output)["sandbox"]["enabled"])
        # GAP-0246: on Windows the platform wins over the config flag.
        with patch.object(cmd_status, "_host_is_windows", return_value=True):
            result = self.runner.invoke(cmd_status.status, [], obj=self.app, catch_exceptions=False)
        self.assertIn("not supported on Windows (openshell.enabled has no effect here)", result.output)
        self.assertNotIn("details: defenseclaw sandbox status", result.output)


# ---------------------------------------------------------------------------
# Alerts command
# ---------------------------------------------------------------------------

class TestAlertsCommand(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        self.runner = CliRunner()
        self._orig_columns = os.environ.get("COLUMNS")
        os.environ["COLUMNS"] = "200"

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)
        if self._orig_columns is None:
            os.environ.pop("COLUMNS", None)
        else:
            os.environ["COLUMNS"] = self._orig_columns

    def test_alerts_empty(self):
        from defenseclaw.commands.cmd_alerts import alerts
        result = self.runner.invoke(alerts, [], obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("No alerts", result.output)

    def test_alerts_with_data(self):
        from defenseclaw.commands.cmd_alerts import alerts

        self.app.store.log_event(Event(action="scan-finding", target="/skills/bad",
                                       severity="HIGH", details="found issues"))
        self.app.store.log_event(Event(action="scan-finding", target="/skills/worse",
                                       severity="CRITICAL", details="major vulnerability"))

        result = self.runner.invoke(alerts, [], obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Security Alerts", result.output)
        self.assertIn("HIGH", result.output)
        self.assertIn("CRITICAL", result.output)

    def test_alerts_limit(self):
        from defenseclaw.commands.cmd_alerts import alerts

        for i in range(5):
            self.app.store.log_event(Event(action="scan-finding", target=f"/skills/s{i}",
                                           severity="MEDIUM", details=f"issue {i}"))

        result = self.runner.invoke(alerts, ["-n", "2"], obj=self.app,
                                    catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Security Alerts", result.output)

    def test_alerts_no_store(self):
        from defenseclaw.commands.cmd_alerts import alerts
        self.app.store = None
        result = self.runner.invoke(alerts, [], obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("No audit store", result.output)

    # ------------------------------------------------------------------
    # --show N: non-interactive single-alert detail
    # ------------------------------------------------------------------

    def test_alerts_show_prints_full_detail(self):
        from defenseclaw.commands.cmd_alerts import alerts

        self.app.store.log_event(Event(action="scan-finding", target="/skills/bad",
                                       severity="HIGH",
                                       details="scanner=skill-scanner findings=2 max_severity=HIGH"))

        result = self.runner.invoke(alerts, ["--show", "1"], obj=self.app,
                                    catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Alert #1", result.output)
        self.assertIn("HIGH", result.output)
        self.assertIn("/skills/bad", result.output)

    def test_alerts_show_telemetry_destination_names_next_step(self):
        from unittest.mock import patch

        from defenseclaw.commands.cmd_alerts import alerts

        event = Event(id="a1", action="telemetry-destination", severity="HIGH",
                      details="galileo/traces failed: request_timeout")
        with patch.object(self.app.store, "list_alerts", return_value=[event]):
            result = self.runner.invoke(alerts, ["--show", "1"], obj=self.app,
                                        catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("galileo/traces failed: request_timeout", result.output)
        self.assertIn("defenseclaw setup galileo status", result.output)
        self.assertIn("defenseclaw alerts dismiss --id a1", result.output)

    def test_alerts_show_delivery_and_circuit_alerts_explain_the_cause(self):
        from unittest.mock import patch

        from defenseclaw.commands.cmd_alerts import alerts

        events = [
            Event(id="a2", action="circuit_breaker_open", severity="HIGH",
                  details="galileo degraded: otlp export paused after 1 failure "
                          "(authentication: check the API key or token)"),
            Event(id="a3", action="telemetry-destination", severity="HIGH",
                  details="galileo/traces failed: http_authentication"),
        ]
        with patch.object(self.app.store, "list_alerts", return_value=events):
            circuit = self.runner.invoke(alerts, ["--show", "1"], obj=self.app,
                                         catch_exceptions=False)
            delivery = self.runner.invoke(alerts, ["--show", "2"], obj=self.app,
                                          catch_exceptions=False)
        self.assertEqual(circuit.exit_code, 0, circuit.output)
        self.assertIn("galileo degraded: otlp export paused after 1 failure (authentication", circuit.output)
        self.assertNotIn("degraded:\n", circuit.output)
        self.assertIn("defenseclaw setup galileo status", circuit.output)
        self.assertIn("defenseclaw alerts dismiss --id a2", circuit.output)
        self.assertEqual(delivery.exit_code, 0, delivery.output)
        self.assertIn("rejected the credentials (HTTP 401/403)", delivery.output)
        self.assertIn("defenseclaw alerts dismiss --id a3", delivery.output)

    def test_alerts_show_out_of_range(self):
        from defenseclaw.commands.cmd_alerts import alerts

        self.app.store.log_event(Event(action="scan-finding", target="/skills/x",
                                       severity="LOW", details="scanner=skill-scanner findings=0"))

        result = self.runner.invoke(alerts, ["--show", "99"], obj=self.app,
                                    catch_exceptions=True)
        self.assertNotEqual(result.exit_code, 0)

    # ------------------------------------------------------------------
    # --connector N: per-connector attribution filter
    # ------------------------------------------------------------------

    def _seed_two_connectors(self):
        self.app.store.log_event(Event(action="scan-finding", target="/a",
                                       severity="HIGH",
                                       details="connector=codex marker_codexonly"))
        self.app.store.log_event(Event(action="scan-finding", target="/b",
                                       severity="HIGH",
                                       details="connector=claudecode marker_cconly"))

    def test_alerts_connector_filter_keeps_only_matching(self):
        from defenseclaw.commands.cmd_alerts import alerts
        self._seed_two_connectors()

        result = self.runner.invoke(alerts, ["--connector", "codex"],
                                    obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        # The scope is reflected in the title and only codex rows survive.
        # (Assert on the connector= value, which renders before the Details
        # column truncates, rather than the trailing free-text marker.)
        self.assertIn("connector=codex", result.output)
        self.assertNotIn("claudec", result.output)

    def test_alerts_connector_filter_is_case_insensitive_substring(self):
        from defenseclaw.commands.cmd_alerts import alerts
        self._seed_two_connectors()

        result = self.runner.invoke(alerts, ["--connector", "CODEX"],
                                    obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("connector=codex", result.output)
        self.assertNotIn("claudec", result.output)

    def test_alerts_connector_filter_no_match_message(self):
        from defenseclaw.commands.cmd_alerts import alerts
        self._seed_two_connectors()

        # A known connector without alerts; an unknown name exits 1 (GAP-2130,
        # covered in test_alerts_connector_ux_b2.py).
        result = self.runner.invoke(alerts, ["--connector", "cursor"],
                                    obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("No alerts from connector 'cursor'", result.output)

    def test_alerts_connector_filter_show_indexes_filtered_set(self):
        from defenseclaw.commands.cmd_alerts import alerts
        self._seed_two_connectors()

        # --show 1 should resolve against the filtered list, i.e. the codex row.
        result = self.runner.invoke(alerts, ["--connector", "codex", "--show", "1"],
                                    obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Alert #1", result.output)
        self.assertIn("connector=codex", result.output)

    def test_alerts_no_connector_flag_is_unchanged(self):
        from defenseclaw.commands.cmd_alerts import alerts
        self._seed_two_connectors()

        # Without --connector, both connectors' rows render (no-op parity).
        result = self.runner.invoke(alerts, [], obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("connector=codex", result.output)
        self.assertIn("claudec", result.output)

    def test_filter_by_connector_helper(self):
        from defenseclaw.commands.cmd_alerts import _event_connector, _filter_by_connector

        a = Event(action="connector-hook", target="/a", severity="HIGH",
                  details="connector=codex x=1")
        b = Event(action="connector-hook", target="/b", severity="HIGH",
                  details="connector=claudecode y=2")
        c = Event(action="sink-failure", target="/c", severity="HIGH",
                  details="sink_kind=splunk_hec")  # no connector attribution
        persisted = Event(action="connector-hook", target="/d", severity="HIGH",
                          connector="cursor", details="action=block")

        self.assertEqual(_event_connector(a), "codex")
        self.assertEqual(_event_connector(persisted), "cursor")
        self.assertEqual(_event_connector(c), "")
        # Substring + case-insensitive, and a no-op for empty needle.
        self.assertEqual(_filter_by_connector([a, b, c], "codex"), [a])
        self.assertEqual(_filter_by_connector([a, b, c], "CLAUDE"), [b])
        self.assertEqual(_filter_by_connector([a, b, c], ""), [a, b, c])

    # ------------------------------------------------------------------
    # Helper functions
    # ------------------------------------------------------------------

    def test_trunc_path_short_returns_unchanged(self):
        from defenseclaw.commands.cmd_alerts import _trunc_path
        self.assertEqual(_trunc_path("/skills/foo", 20), "/skills/foo")

    def test_trunc_path_shows_tail(self):
        from defenseclaw.commands.cmd_alerts import _trunc_path
        result = _trunc_path("/Users/nikhil/.openclaw/workspace/skills/codeguard", 20)
        self.assertIn("codeguard", result)
        self.assertTrue(result.startswith("…"))

    def test_trunc_path_two_components_when_one_fits(self):
        from defenseclaw.commands.cmd_alerts import _trunc_path
        # "…/skills/codeguard" = 19 chars; fits in 20 but full path is 34 chars
        result = _trunc_path("/home/user/workspace/skills/codeguard", 20)
        # "codeguard" (9+2=11) fits first; "skills/codeguard" (16+2=18) also fits
        # function returns smallest suffix that fits → "…/codeguard"
        self.assertTrue(result.startswith("…/"))
        self.assertIn("codeguard", result)
        self.assertLessEqual(len(result), 20)

    def test_humanize_details_port_only(self):
        from defenseclaw.commands.cmd_alerts import _humanize_details
        self.assertEqual(_humanize_details("port=4000"), ":4000")

    def test_humanize_details_host_and_port(self):
        from defenseclaw.commands.cmd_alerts import _humanize_details
        self.assertEqual(_humanize_details("host=127.0.0.1 port=18789"), "127.0.0.1:18789")

    def test_humanize_details_mode(self):
        from defenseclaw.commands.cmd_alerts import _humanize_details
        self.assertIn("observe", _humanize_details("mode=observe port=4000"))

    def test_humanize_details_keeps_a_block_reason_whole(self):
        from defenseclaw.commands.cmd_alerts import _humanize_details
        raw = (
            "result=ok action=block severity=CRITICAL mode=action "
            "reason=matched: MR1-MARKER-BLOCK:<redacted len=17 sha=b29d56f1> would_block=false elapsed_ms=11 "
            "agent_version_raw=2.1.286 (Claude Code)"
        )
        self.assertEqual(
            _humanize_details(raw),
            "action result=ok action=block severity=CRITICAL "
            "reason=matched: MR1-MARKER-BLOCK:<redacted len=17 sha=b29d56f1> elapsed_ms=11 "
            "agent_version_raw=2.1.286 (Claude Code)",
        )

    def test_humanize_details_plain_text_unchanged(self):
        from defenseclaw.commands.cmd_alerts import _humanize_details
        self.assertEqual(_humanize_details("starting all subsystems"), "starting all subsystems")

    def test_humanize_details_strips_scanner_and_severity(self):
        from defenseclaw.commands.cmd_alerts import _humanize_details
        result = _humanize_details("scanner=skill-scanner findings=19 max_severity=CRITICAL duration=0.28")
        self.assertNotIn("scanner", result)
        self.assertNotIn("max_severity", result)
        self.assertNotIn("findings", result)
        self.assertIn("duration", result)

    def test_findings_json_fits_all(self):
        from defenseclaw.commands.cmd_alerts import _findings_json
        findings = [{"severity": "HIGH", "title": "Shell exec"}]
        result = _findings_json(findings, 200)
        data = json.loads(result)
        self.assertEqual(data[0]["severity"], "HIGH")
        self.assertEqual(data[0]["title"], "Shell exec")

    def test_findings_json_truncates_with_ellipsis(self):
        from defenseclaw.commands.cmd_alerts import _findings_json
        findings = [
            {"severity": "CRITICAL", "title": "GitHub token detected"},
            {"severity": "HIGH",     "title": "Shell command execution"},
            {"severity": "MEDIUM",   "title": "Code execution"},
        ]
        result = _findings_json(findings, 50)
        self.assertTrue(result.endswith("…") or result.startswith("["))
        self.assertLessEqual(len(result), 50)

    # ------------------------------------------------------------------
    # DB: get_findings_for_target / get_severity_counts_for_target
    # ------------------------------------------------------------------

    def _insert_scan_with_findings(self, target, scanner, findings):
        """Helper: insert a scan_result and its findings into the store."""
        import uuid
        scan_id = str(uuid.uuid4())
        max_sev = findings[0]["severity"] if findings else "INFO"
        self.app.store.insert_scan_result(
            scan_id=scan_id, scanner=scanner, target=target,
            ts=datetime.now(timezone.utc), duration_ms=100,
            finding_count=len(findings), max_severity=max_sev, raw_json="{}",
        )
        for f in findings:
            self.app.store.insert_finding(
                finding_id=str(uuid.uuid4()), scan_id=scan_id,
                severity=f["severity"], title=f["title"],
                description="", location=f.get("location", ""),
                remediation="", scanner=scanner, tags="",
            )
        return scan_id

    def test_get_findings_for_target_returns_findings(self):
        self._insert_scan_with_findings(
            "/skills/test", "skill-scanner",
            [{"severity": "CRITICAL", "title": "Token leak", "location": "main.py:5"},
             {"severity": "MEDIUM",   "title": "Code exec",  "location": ""}],
        )
        results = self.app.store.get_findings_for_target("/skills/test", "skill-scanner")
        self.assertEqual(len(results), 2)
        # ordered by severity: CRITICAL first
        self.assertEqual(results[0]["severity"], "CRITICAL")
        self.assertEqual(results[0]["title"], "Token leak")

    def test_get_findings_for_target_only_latest_scan(self):
        """When two scans exist for the same target, only latest scan's findings returned."""
        self._insert_scan_with_findings("/skills/x", "skill-scanner",
                                        [{"severity": "HIGH", "title": "Old finding"}])
        self._insert_scan_with_findings("/skills/x", "skill-scanner",
                                        [{"severity": "LOW", "title": "New finding"}])
        results = self.app.store.get_findings_for_target("/skills/x", "skill-scanner")
        titles = [r["title"] for r in results]
        self.assertIn("New finding", titles)
        self.assertNotIn("Old finding", titles)

    def test_get_findings_for_target_empty(self):
        results = self.app.store.get_findings_for_target("/nonexistent", "skill-scanner")
        self.assertEqual(results, [])

    def test_get_severity_counts_for_target(self):
        self._insert_scan_with_findings(
            "/skills/count", "skill-scanner",
            [{"severity": "CRITICAL", "title": "A"},
             {"severity": "MEDIUM",   "title": "B"},
             {"severity": "MEDIUM",   "title": "C"}],
        )
        counts = self.app.store.get_severity_counts_for_target("/skills/count", "skill-scanner")
        self.assertEqual(counts["CRITICAL"], 1)
        self.assertEqual(counts["MEDIUM"], 2)
        self.assertNotIn("HIGH", counts)

    def test_get_severity_counts_empty(self):
        counts = self.app.store.get_severity_counts_for_target("/nothing", "skill-scanner")
        self.assertEqual(counts, {})


# ---------------------------------------------------------------------------
# AIBOM command
# ---------------------------------------------------------------------------

class TestAIBOMCommand(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        self.runner = CliRunner()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def _make_inventory(self, skills=None):
        return {
            "version": 3,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "openclaw_config": "~/.openclaw/openclaw.json",
            "claw_home": "/tmp/claw",
            "claw_mode": "openclaw",
            "live": True,
            "skills": skills or [],
            "plugins": [],
            "mcp": [],
            "agents": [],
            "tools": [],
            "model_providers": [],
            "memory": [],
            "errors": [],
            "summary": {"total_items": 0, "skills": {"count": 0, "eligible": 0},
                         "plugins": {"count": 0, "loaded": 0, "disabled": 0},
                         "mcp": {"count": 0}, "agents": {"count": 0},
                         "tools": {"count": 0}, "model_providers": {"count": 0},
                         "memory": {"count": 0}, "errors": 0},
        }

    @patch("defenseclaw.inventory.claw_inventory.enrich_with_policy")
    @patch("defenseclaw.inventory.claw_inventory.claw_aibom_to_scan_result")
    @patch("defenseclaw.inventory.claw_inventory.build_claw_aibom")
    def test_scan_aibom(self, mock_build, mock_to_scan, mock_enrich):
        from defenseclaw.commands.cmd_aibom import aibom
        from defenseclaw.models import Finding, ScanResult

        inv = self._make_inventory(skills=[{"id": "test-skill", "eligible": True}])
        mock_build.return_value = inv
        mock_to_scan.return_value = ScanResult(
            scanner="aibom-claw",
            target="~/.openclaw/openclaw.json",
            timestamp=datetime.now(timezone.utc),
            findings=[
                Finding(id="claw-aibom-skills", severity="INFO", title="Skills (1)",
                        description="[]", scanner="aibom-claw"),
            ],
        )

        result = self.runner.invoke(aibom, ["scan"], obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        mock_build.assert_called_once()

    @patch("defenseclaw.inventory.claw_inventory.enrich_with_policy")
    @patch("defenseclaw.inventory.claw_inventory.claw_aibom_to_scan_result")
    @patch("defenseclaw.inventory.claw_inventory.build_claw_aibom")
    def test_scan_defaults_to_all_connectors(self, mock_build, mock_to_scan, mock_enrich):
        # A bare `aibom scan` is a complete BOM: it inventories EVERY active
        # connector with no flag required (the --all-connectors flag was
        # removed as redundant).
        from defenseclaw.commands.cmd_aibom import aibom
        from defenseclaw.models import ScanResult

        mock_build.return_value = self._make_inventory()
        mock_to_scan.return_value = ScanResult(
            scanner="aibom-claw", target="x",
            timestamp=datetime.now(timezone.utc), findings=[],
        )
        self.app.cfg.active_connectors = lambda: ["claudecode", "codex"]  # type: ignore[method-assign]

        result = self.runner.invoke(
            aibom, ["scan"], obj=self.app, catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        fanned = {c.kwargs.get("connector") for c in mock_build.call_args_list}
        self.assertEqual(fanned, {"claudecode", "codex"})

    @patch("defenseclaw.inventory.claw_inventory.enrich_with_policy")
    @patch("defenseclaw.inventory.claw_inventory.claw_aibom_to_scan_result")
    @patch("defenseclaw.inventory.claw_inventory.build_claw_aibom")
    def test_scan_json_adds_gateway_ide_plugins_once_and_stamps_users(self, mock_build, mock_to_scan, mock_enrich):
        from defenseclaw.commands.cmd_aibom import aibom
        from defenseclaw.inventory.claw_inventory import _stamp_local_user, local_user_identity
        from defenseclaw.models import ScanResult

        mock_build.side_effect = lambda *a, **k: self._make_inventory()
        mock_to_scan.return_value = ScanResult(
            scanner="aibom-claw", target="x", timestamp=datetime.now(timezone.utc), findings=[],
        )
        self.app.cfg.active_connectors = lambda: ["claudecode", "codex"]  # type: ignore[method-assign]
        payload = {"enabled": True, "scope": "all", "plugins": [
            {"user": "alice", "user_id": "1001", "ide_product": "vscode", "plugin_id": "github.copilot",
             "enabled": "enabled", "is_ai": True},
            {"user": "bob", "user_id": "1002", "ide_product": "pycharm", "plugin_id": "org.rust.lang",
             "enabled": "disabled", "is_ai": False},
        ]}

        class FakeClient:
            def __init__(self, **_kwargs):
                pass

            def ai_usage_ide_plugins_all(self):
                return payload

        with patch("defenseclaw.commands.cmd_agent._resolve_gateway_target",
                   return_value=("127.0.0.1", 18970, "token")), \
                patch("defenseclaw.gateway.OrchestratorClient", FakeClient):
            result = self.runner.invoke(aibom, ["scan", "--json"], obj=self.app, catch_exceptions=False)
        self.assertEqual(result.exit_code, 0, result.output)
        first, second = json.loads(result.output[result.output.index("["):])
        self.assertEqual([p["plugin_id"] for p in first["ide_plugins"]], ["github.copilot", "org.rust.lang"])
        self.assertEqual(first["summary"]["ide_plugins"],
                         {"count": 2, "ai": 1, "disabled": 1, "users": 2, "scope": "all", "partial": False})
        self.assertNotIn("ide_plugins", second)

        # Locally scanned connector plugins and MCP servers name their account.
        name, user_id = local_user_identity()
        inv = {"plugins": [{"id": "p"}], "mcp": [{"id": "m", "user": "kept"}]}
        _stamp_local_user(inv)
        self.assertEqual(inv["plugins"][0].get("user"), name)
        self.assertEqual(inv["plugins"][0].get("user_id"), user_id)
        self.assertEqual(inv["mcp"][0]["user"], "kept")

    @patch("defenseclaw.inventory.claw_inventory.enrich_with_policy")
    @patch("defenseclaw.inventory.claw_inventory.claw_aibom_to_scan_result")
    @patch("defenseclaw.inventory.claw_inventory.build_claw_aibom")
    def test_scan_connector_flag_targets_one(self, mock_build, mock_to_scan, mock_enrich):
        from defenseclaw.commands.cmd_aibom import aibom
        from defenseclaw.models import ScanResult

        mock_build.return_value = self._make_inventory()
        mock_to_scan.return_value = ScanResult(
            scanner="aibom-claw", target="x",
            timestamp=datetime.now(timezone.utc), findings=[],
        )
        self.app.cfg.active_connectors = lambda: ["claudecode", "codex"]  # type: ignore[method-assign]

        result = self.runner.invoke(
            aibom, ["scan", "--connector", "codex"], obj=self.app, catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        mock_build.assert_called_once()
        self.assertEqual(mock_build.call_args.kwargs.get("connector"), "codex")

    @patch("defenseclaw.inventory.claw_inventory.enrich_with_policy")
    @patch("defenseclaw.inventory.claw_inventory.claw_aibom_to_scan_result")
    @patch("defenseclaw.inventory.claw_inventory.build_claw_aibom")
    def test_scan_inventory_warning_is_connector_neutral(
        self, mock_build, mock_to_scan, mock_enrich
    ):
        from defenseclaw.commands.cmd_aibom import aibom
        from defenseclaw.models import ScanResult

        inv = self._make_inventory()
        inv["claw_mode"] = "codex"
        inv["errors"] = [
            {
                "command": "codex:agents",
                "error": "agents are not a first-class concept on this connector",
            }
        ]
        mock_build.return_value = inv
        mock_to_scan.return_value = ScanResult(
            scanner="aibom-claw",
            target="x",
            timestamp=datetime.now(timezone.utc),
            findings=[],
        )
        self.app.cfg.active_connectors = lambda: ["codex"]  # type: ignore[method-assign]

        result = self.runner.invoke(
            aibom, ["scan", "--connector", "codex"], obj=self.app, catch_exceptions=False,
        )

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("connector inventory command(s) failed", result.output)
        self.assertNotIn("openclaw command(s) failed", result.output)

    def test_scan_all_connectors_flag_removed(self):
        # --all-connectors was removed (a bare scan already covers all), so
        # passing it must be rejected as an unknown option rather than
        # silently accepted.
        from defenseclaw.commands.cmd_aibom import aibom

        self.app.cfg.active_connectors = lambda: ["claudecode", "codex"]  # type: ignore[method-assign]
        result = self.runner.invoke(
            aibom, ["scan", "--all-connectors"],
            obj=self.app, catch_exceptions=False,
        )
        self.assertNotEqual(result.exit_code, 0)

    @patch("defenseclaw.inventory.claw_inventory.enrich_with_policy")
    @patch("defenseclaw.inventory.claw_inventory.claw_aibom_to_scan_result")
    @patch("defenseclaw.inventory.claw_inventory.build_claw_aibom")
    def test_scan_json_is_list_for_multiple_connectors(self, mock_build, mock_to_scan, mock_enrich):
        # JSON contract: a single connector emits a bare object (unchanged);
        # several connectors emit a list so automation can attribute each blob.
        from defenseclaw.commands.cmd_aibom import aibom
        from defenseclaw.models import ScanResult

        mock_build.return_value = self._make_inventory()
        mock_to_scan.return_value = ScanResult(
            scanner="aibom-claw", target="x",
            timestamp=datetime.now(timezone.utc), findings=[],
        )
        self.app.cfg.active_connectors = lambda: ["claudecode", "codex"]  # type: ignore[method-assign]

        result = self.runner.invoke(
            aibom, ["scan", "--json"], obj=self.app, catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        json_start = result.output.index("[")
        data = json.loads(result.output[json_start:])
        self.assertIsInstance(data, list)
        self.assertEqual(len(data), 2)

    @patch("defenseclaw.inventory.claw_inventory.enrich_with_policy")
    @patch("defenseclaw.inventory.claw_inventory.claw_aibom_to_scan_result")
    @patch("defenseclaw.inventory.claw_inventory.build_claw_aibom")
    def test_scan_json_output(self, mock_build, mock_to_scan, mock_enrich):
        from defenseclaw.commands.cmd_aibom import aibom
        from defenseclaw.models import ScanResult

        inv = self._make_inventory()
        mock_build.return_value = inv
        mock_to_scan.return_value = ScanResult(
            scanner="aibom-claw",
            target="~/.openclaw/openclaw.json",
            timestamp=datetime.now(timezone.utc),
            findings=[],
        )

        result = self.runner.invoke(
            aibom, ["scan", "--json"],
            obj=self.app, catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        json_start = result.output.index("{")
        data = json.loads(result.output[json_start:])
        self.assertIn("version", data)

    @patch("defenseclaw.inventory.claw_inventory.enrich_with_policy")
    @patch("defenseclaw.inventory.claw_inventory.claw_aibom_to_scan_result")
    @patch("defenseclaw.inventory.claw_inventory.build_claw_aibom")
    def test_scan_logs_scan(self, mock_build, mock_to_scan, mock_enrich):
        from defenseclaw.commands.cmd_aibom import aibom
        from defenseclaw.models import ScanResult

        inv = self._make_inventory()
        mock_build.return_value = inv
        mock_to_scan.return_value = ScanResult(
            scanner="aibom-claw",
            target="~/.openclaw/openclaw.json",
            timestamp=datetime.now(timezone.utc),
            findings=[],
        )

        self.runner.invoke(aibom, ["scan"], obj=self.app, catch_exceptions=False)
        counts = self.app.store.get_counts()
        self.assertEqual(counts.total_scans, 1)

    @patch("defenseclaw.inventory.claw_inventory.enrich_with_policy")
    @patch("defenseclaw.inventory.claw_inventory.claw_aibom_to_scan_result")
    @patch("defenseclaw.inventory.claw_inventory.build_claw_aibom")
    def test_scan_retries_change_when_any_telemetry_logger_call_fails(
        self, mock_build, mock_to_scan, mock_enrich
    ):
        from defenseclaw.commands.cmd_aibom import aibom
        from defenseclaw.inventory.claw_inventory import claw_aibom_digest
        from defenseclaw.models import ScanResult

        baseline = self._make_inventory(skills=[{"id": "baseline"}])
        changed = self._make_inventory(skills=[{"id": "changed"}])
        mock_to_scan.return_value = ScanResult(
            scanner="aibom-claw", target="x",
            timestamp=datetime.now(timezone.utc), findings=[],
        )
        self.app.logger = MagicMock()

        mock_build.return_value = baseline
        first = self.runner.invoke(
            aibom, ["scan", "--connector", "openclaw"],
            obj=self.app, catch_exceptions=False,
        )
        self.assertEqual(first.exit_code, 0, first.output)

        state_path = os.path.join(self.app.cfg.data_dir, "aibom_last_digest.json")
        with open(state_path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["openclaw"], claw_aibom_digest(baseline))

        mock_build.return_value = changed
        self.app.logger.log_scan.side_effect = RuntimeError("unexpected logger failure")
        failed = self.runner.invoke(
            aibom, ["scan", "--connector", "openclaw"],
            obj=self.app, catch_exceptions=False,
        )
        self.assertEqual(failed.exit_code, 0, failed.output)
        self.assertIn("Warning: AIBOM telemetry was not recorded", failed.output)

        # A failed admission must leave the acknowledged baseline checkpoint
        # in place so an unchanged retry reaches the logger again.
        with open(state_path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["openclaw"], claw_aibom_digest(baseline))

        self.app.logger.log_scan.side_effect = None
        retry = self.runner.invoke(
            aibom, ["scan", "--connector", "openclaw"],
            obj=self.app, catch_exceptions=False,
        )
        self.assertEqual(retry.exit_code, 0, retry.output)
        self.assertEqual(self.app.logger.log_scan.call_count, 3)
        with open(state_path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["openclaw"], claw_aibom_digest(changed))

    @patch("defenseclaw.inventory.claw_inventory.enrich_with_policy")
    @patch("defenseclaw.inventory.claw_inventory.claw_aibom_to_scan_result")
    @patch("defenseclaw.inventory.claw_inventory.build_claw_aibom")
    def test_scan_json_survives_observability_admission_failure(
        self, mock_build, mock_to_scan, mock_enrich
    ):
        from defenseclaw.commands.cmd_aibom import aibom
        from defenseclaw.logger import CanonicalObservabilityError
        from defenseclaw.models import ScanResult

        inventory = self._make_inventory(skills=[{"id": "still-rendered"}])
        mock_build.return_value = inventory
        mock_to_scan.return_value = ScanResult(
            scanner="aibom-claw", target="x",
            timestamp=datetime.now(timezone.utc), findings=[],
        )
        self.app.cfg.active_connectors = lambda: ["openclaw"]  # type: ignore[method-assign]
        self.app.logger = MagicMock()
        self.app.logger.log_scan.side_effect = CanonicalObservabilityError(
            "canonical admission rejected"
        )

        result = self.runner.invoke(
            aibom, ["scan", "--json"], obj=self.app, catch_exceptions=False,
        )

        self.assertEqual(result.exit_code, 0, result.output)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["skills"][0]["id"], "still-rendered")
        self.assertIn("Warning: AIBOM telemetry was not recorded", result.stderr)

    @patch("defenseclaw.inventory.claw_inventory.commit_claw_aibom_digest")
    @patch("defenseclaw.inventory.claw_inventory.enrich_with_policy")
    @patch("defenseclaw.inventory.claw_inventory.claw_aibom_to_scan_result")
    @patch("defenseclaw.inventory.claw_inventory.build_claw_aibom")
    def test_scan_json_survives_digest_checkpoint_failure(
        self, mock_build, mock_to_scan, mock_enrich, mock_commit
    ):
        from defenseclaw.commands.cmd_aibom import aibom
        from defenseclaw.models import ScanResult

        inventory = self._make_inventory(skills=[{"id": "still-rendered"}])
        mock_build.return_value = inventory
        mock_to_scan.return_value = ScanResult(
            scanner="aibom-claw", target="x",
            timestamp=datetime.now(timezone.utc), findings=[],
        )
        mock_commit.side_effect = OSError("read-only checkpoint")

        result = self.runner.invoke(
            aibom, ["scan", "--json", "--connector", "openclaw"],
            obj=self.app, catch_exceptions=False,
        )

        self.assertEqual(result.exit_code, 0, result.output)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["skills"][0]["id"], "still-rendered")
        self.assertIn("Warning: AIBOM telemetry checkpoint failed", result.stderr)
        self.assertIn("read-only checkpoint", result.stderr)
        mock_commit.assert_called_once()

    @patch("defenseclaw.inventory.claw_inventory.commit_claw_aibom_digest")
    @patch("defenseclaw.inventory.claw_inventory.enrich_with_policy")
    @patch("defenseclaw.inventory.claw_inventory.claw_aibom_to_scan_result")
    @patch("defenseclaw.inventory.claw_inventory.build_claw_aibom")
    def test_scan_warns_when_digest_checkpoint_is_not_committed(
        self, mock_build, mock_to_scan, mock_enrich, mock_commit
    ):
        from defenseclaw.commands.cmd_aibom import aibom
        from defenseclaw.models import ScanResult

        mock_build.return_value = self._make_inventory(skills=[{"id": "rendered"}])
        mock_to_scan.return_value = ScanResult(
            scanner="aibom-claw", target="x",
            timestamp=datetime.now(timezone.utc), findings=[],
        )
        mock_commit.return_value = False

        result = self.runner.invoke(
            aibom, ["scan", "--json", "--connector", "openclaw"],
            obj=self.app, catch_exceptions=False,
        )

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(json.loads(result.stdout)["skills"][0]["id"], "rendered")
        self.assertIn("Warning: AIBOM telemetry checkpoint failed", result.stderr)
        self.assertIn("telemetry will be retried", result.stderr)
        mock_commit.assert_called_once()


# ---------------------------------------------------------------------------
# Setup command (non-interactive)
# ---------------------------------------------------------------------------

class TestSetupCommand(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        self.runner = CliRunner()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def test_setup_help(self):
        from defenseclaw.commands.cmd_setup import setup
        result = self.runner.invoke(setup, ["--help"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Configure DefenseClaw components", result.output)

    def test_setup_skill_scanner_help(self):
        from defenseclaw.commands.cmd_setup import setup
        result = self.runner.invoke(setup, ["skill-scanner", "--help"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Configure skill-scanner", result.output)

    def test_setup_skill_scanner_without_a_judge_recommends_one(self):
        """No llm: block -> static rules with the quiet policy, and the wizard
        recommends a judge (never a rules-only setup)."""
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup, ["skill-scanner", "--non-interactive", "--no-verify"], obj=self.app, catch_exceptions=False
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.app.cfg.scanners.skill_scanner.policy, "quiet")
        self.assertIn("defenseclaw setup llm", result.output)

    def test_setup_non_interactive_flags(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["skill-scanner", "--non-interactive", "--use-llm", "--policy", "strict"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(self.app.cfg.scanners.skill_scanner.use_llm)
        self.assertEqual(self.app.cfg.scanners.skill_scanner.policy, "strict")

    def test_setup_non_interactive_behavioral(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["skill-scanner", "--non-interactive", "--use-behavioral"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(self.app.cfg.scanners.skill_scanner.use_behavioral)

class TestSetupGuardrailUnifiedLLMSharing(unittest.TestCase):
    """``setup guardrail --non-interactive --judge-api-key-env …`` must write
    to the v5 top-level ``llm.api_key_env`` (not the deprecated v4
    ``default_llm_api_key_env``) only when there's no existing unified
    key to clobber. These regressions have bitten us twice:

    1. Writing to ``default_llm_api_key_env`` is silently undone by
       ``setup migrate-llm`` on the next config load, so the setting
       evaporates between TUI runs.
    2. Silently overwriting a pre-existing ``llm.api_key_env`` would
       disrupt the MCP/skill/plugin scanners that were pointing at the
       previous unified key.
    """

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        self.runner = CliRunner()
        # setup guardrail asks whether the account has saved a config
        # (config_path()); without this it reads the real ~/.defenseclaw of
        # whoever runs the suite, and a box with one refused the first
        # connector choice (rel-1-0-10:GAP-0200, GAP-1120).
        config_env = patch.dict(os.environ, {"DEFENSECLAW_CONFIG": os.path.join(self.tmp_dir, "config.yaml")})
        config_env.start()
        self.addCleanup(config_env.stop)

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def _invoke_guardrail(self, *extra):
        from defenseclaw.commands.cmd_setup import setup
        # The judge key wiring is the same for every connector. Codex runs on
        # every OS; the implied OpenClaw default is refused on native Windows,
        # and Codex's own Windows executable receipt is tested elsewhere.
        with patch(
            "defenseclaw.commands.cmd_setup.execute_guardrail_setup",
            return_value=(True, []),
        ), patch("defenseclaw.commands.cmd_setup._record_windows_setup_agent_selections"):
            return self.runner.invoke(
                setup,
                [
                    "guardrail",
                    "--non-interactive",
                    "--connector", "codex",
                    "--no-restart",
                    "--mode", "observe",
                    "--scanner-mode", "local",
                    "--judge-model", "bedrock/claude-3-5-haiku-20241022",
                    *extra,
                ],
                obj=self.app,
                catch_exceptions=False,
            )

    def test_custom_judge_env_shared_into_unified_when_unset(self):
        """Operator supplies a custom judge env var on a fresh config →
        the v5 ``llm.api_key_env`` mirrors it (so all scanners resolve
        through the same key), and the deprecated v4 field stays empty."""
        self.app.cfg.llm.api_key_env = ""
        self.app.cfg.default_llm_api_key_env = ""

        result = self._invoke_guardrail("--judge-api-key-env", "CUSTOM_TEAM_KEY")
        self.assertEqual(result.exit_code, 0, result.output)

        self.assertEqual(self.app.cfg.guardrail.judge.llm.api_key_env, "CUSTOM_TEAM_KEY")
        self.assertEqual(self.app.cfg.guardrail.judge.api_key_env, "")  # GAP-2176: no v4 write
        self.assertEqual(self.app.cfg.llm.api_key_env, "CUSTOM_TEAM_KEY")
        self.assertEqual(self.app.cfg.default_llm_api_key_env, "")

    def test_default_llm_key_env_does_not_touch_unified(self):
        """Accepting the canonical ``DEFENSECLAW_LLM_KEY`` as the judge
        key must not silently overwrite the unified block — every
        scanner already resolves through ``DEFENSECLAW_LLM_KEY`` by
        fallback, so writing it into ``llm.api_key_env`` is redundant."""
        self.app.cfg.llm.api_key_env = ""
        self.app.cfg.default_llm_api_key_env = ""

        result = self._invoke_guardrail("--judge-api-key-env", "DEFENSECLAW_LLM_KEY")
        self.assertEqual(result.exit_code, 0, result.output)

        self.assertEqual(self.app.cfg.guardrail.judge.llm.api_key_env, "DEFENSECLAW_LLM_KEY")
        self.assertEqual(self.app.cfg.llm.api_key_env, "")
        self.assertEqual(self.app.cfg.default_llm_api_key_env, "")

    def test_existing_unified_llm_key_is_not_clobbered(self):
        """Non-interactive must never silently change an already-set
        ``llm.api_key_env`` — the other scanners may be pointing at it."""
        self.app.cfg.llm.api_key_env = "EXISTING_SHARED_KEY"
        self.app.cfg.default_llm_api_key_env = ""

        result = self._invoke_guardrail("--judge-api-key-env", "JUDGE_ONLY_KEY")
        self.assertEqual(result.exit_code, 0, result.output)

        self.assertEqual(self.app.cfg.guardrail.judge.llm.api_key_env, "JUDGE_ONLY_KEY")
        self.assertEqual(self.app.cfg.llm.api_key_env, "EXISTING_SHARED_KEY")
        self.assertEqual(self.app.cfg.default_llm_api_key_env, "")



class TestSetupGuardrailJudgeFlagsObserveMode(unittest.TestCase):
    """GAP-2175 / GAP-2176: ``setup guardrail`` judge flags, non-interactive."""

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        self.runner = CliRunner()
        # setup guardrail asks whether the account has saved a config
        # (config_path()); without this it reads the real ~/.defenseclaw of
        # whoever runs the suite, and a box with one refused the first
        # connector choice (rel-1-0-10:GAP-0200, GAP-1120).
        config_env = patch.dict(os.environ, {"DEFENSECLAW_CONFIG": os.path.join(self.tmp_dir, "config.yaml")})
        config_env.start()
        self.addCleanup(config_env.stop)

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def _invoke(self, mode, *extra):
        from defenseclaw.commands.cmd_setup import setup

        with patch(
            "defenseclaw.commands.cmd_setup.execute_guardrail_setup",
            return_value=(True, []),
        ) as execute, patch(
            "defenseclaw.commands.cmd_setup._check_connector_version_supported_for_setup",
            return_value=True,
        ), patch(
            # Windows verifies the agent executable first; the runner has none.
            "defenseclaw.commands.cmd_setup._record_windows_setup_agent_selections",
            return_value=None,
        ):
            result = self.runner.invoke(
                setup,
                [
                    "guardrail",
                    "--non-interactive",
                    "--no-restart",
                    "--connector", "claudecode",
                    "--mode", mode,
                    "--judge-model", "us.anthropic.claude-haiku-4-5-20251001-v1:0",
                    *extra,
                ],
                obj=self.app,
            )
        return result, execute

    def test_explicit_observe_hook_connector_is_refused_before_save(self):
        result, execute = self._invoke("observe", "--judge-hook-connectors", "claudecode")
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertIn("--judge-hook-connectors was not applied", result.output)
        self.assertIn("defenseclaw setup claude-code --mode action --enable-judge --yes", result.output)
        execute.assert_not_called()

    def test_all_gate_on_observe_connector_warns_once_without_judge_add_hint(self):
        # GAP-2297: an 'all' gate pruned to nothing gave two warnings, one with
        # a 'guardrail judge add' hint that refuses observe-mode connectors.
        self.app.cfg.guardrail.judge.hook_connectors = ["*"]
        result, _ = self._invoke("observe")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(result.output.count("The LLM judge"), 1, result.output)
        # GAP-1113: --connector claudecode puts that connector alone in place
        # of the dormant 'all' gate, so the one warning is the run's own
        # "was not enabled" (the 'all'-pruned "is off" line is interactive).
        self.assertIn("The LLM judge was not enabled", result.output)
        self.assertIn("defenseclaw setup claude-code --mode action --enable-judge --yes", result.output)
        self.assertNotIn("judge add", result.output)
        self.assertFalse(self.app.cfg.guardrail.judge.enabled)

    def test_interactive_prune_of_an_all_gate_to_nothing_says_the_judge_is_off(self):
        # GAP-1679 (GAP-2297): after GAP-1113 the non-interactive --connector
        # path replaces a dormant 'all' gate, so only the interactive prune
        # reaches the "The LLM judge is off" line. An 'all' gate whose
        # connectors are all observe-mode prunes to nothing: one warning that
        # says the judge is off and how to fix it, no 'all' talk, and no
        # 'guardrail judge add' hint (it refuses observe-mode connectors).
        from defenseclaw.commands.cmd_setup import _prune_judge_gate_to_action_scope

        gc = SimpleNamespace(
            judge=SimpleNamespace(hook_connectors=["*"], enabled=True),
            connectors={},
            connector="claudecode",
            detection_strategy="regex_judge",
            detection_strategy_completion="regex_judge",
            effective_mode=lambda name: "observe",
        )
        with patch("defenseclaw.commands.cmd_setup.ux.warn") as warn:
            gate = _prune_judge_gate_to_action_scope(gc, ["claudecode"])
        self.assertEqual(gate, [])
        warn.assert_called_once()
        text = warn.call_args.args[0]
        self.assertTrue(text.startswith("The LLM judge is off: "), text)
        self.assertIn("defenseclaw setup claude-code --mode action --enable-judge --yes", text)
        self.assertNotIn("judge add", text)
        self.assertNotIn("'all'", text)
        self.assertFalse(gc.judge.enabled)
        self.assertEqual(gc.judge.hook_connectors, [])
        self.assertEqual(gc.detection_strategy, "regex_only")
        self.assertEqual(gc.detection_strategy_completion, "regex_only")

    def test_action_connector_keeps_judge_and_writes_only_v5_fields(self):
        judge = self.app.cfg.guardrail.judge
        judge.model, judge.api_base, judge.api_key_env = "old-model", "https://old.example", "OLD_KEY"
        result, _ = self._invoke(
            "action",
            "--judge-hook-connectors", "claudecode",
            "--judge-api-base", "https://judge.example",
            "--judge-api-key-env", "DEFENSECLAW_LLM_KEY",
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertNotIn("not enabled", result.output)
        self.assertTrue(judge.enabled)
        self.assertEqual(judge.hook_connectors, ["claudecode"])
        self.assertEqual(judge.llm.model, "us.anthropic.claude-haiku-4-5-20251001-v1:0")
        self.assertEqual(judge.llm.base_url, "https://judge.example")
        self.assertEqual(judge.llm.api_key_env, "DEFENSECLAW_LLM_KEY")
        self.assertEqual((judge.model, judge.api_base, judge.api_key_env), ("", "", ""))


class TestSetupHelpers(unittest.TestCase):
    def test_mask_short_key(self):
        from defenseclaw.commands.cmd_setup import _mask
        self.assertEqual(_mask("abc"), "****")

    def test_mask_long_key(self):
        from defenseclaw.commands.cmd_setup import _mask
        # GAP-1366: the last four only, as keys set/list show.
        self.assertEqual(_mask("abcdefghijklmnop"), "...mnop")


class TestSetupSkillScannerCommonConfig(unittest.TestCase):
    """Verify setup skill-scanner --non-interactive writes to inspect_llm."""

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        self.runner = CliRunner()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def test_llm_provider_written_to_unified_llm(self):
        # v5: --llm-provider / --llm-model populate the unified top-level
        # llm: block so every scanner (skill/MCP/plugin) and guardrail
        # share the same defaults via Config.resolve_llm(...). The
        # legacy inspect_llm: block is scrubbed in the same write to
        # avoid drift between the two blocks on disk.
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["skill-scanner", "--non-interactive", "--use-llm",
             "--llm-provider", "openai", "--llm-model", "gpt-4o"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.app.cfg.llm.provider, "openai")
        self.assertEqual(self.app.cfg.llm.model, "gpt-4o")
        self.assertEqual(self.app.cfg.inspect_llm.provider, "")
        self.assertEqual(self.app.cfg.inspect_llm.model, "")
        self.assertTrue(self.app.cfg.scanners.skill_scanner.use_llm)

    def test_summary_shows_unified_llm_section(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["skill-scanner", "--non-interactive", "--use-llm",
             "--llm-provider", "anthropic"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        # v5 summaries advertise llm.* rows (the unified block). The
        # legacy "inspect_llm" label must NOT appear — otherwise
        # operators will edit the wrong block and wonder why nothing
        # changes.
        self.assertIn("llm.provider", result.output)
        self.assertNotIn("inspect_llm.provider", result.output)

    def test_aidefense_flag_still_on_scanner_config(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["skill-scanner", "--non-interactive", "--use-aidefense"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(self.app.cfg.scanners.skill_scanner.analyzers.aidefense.enabled)


class TestSetupMCPScannerCommonConfig(unittest.TestCase):
    """Verify `setup mcp-scanner --non-interactive` writes to the
    unified llm: block and leaves the legacy inspect_llm: block
    empty — the v5 shape consumed by Config.resolve_llm."""

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        self.runner = CliRunner()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def test_llm_provider_written_to_unified_llm(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["mcp-scanner", "--non-interactive",
             "--llm-provider", "openai", "--llm-model", "gpt-4o",
             "--analyzers", "yara,llm"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.app.cfg.llm.provider, "openai")
        self.assertEqual(self.app.cfg.llm.model, "gpt-4o")
        # Legacy block scrubbed so the YAML converges on v5 shape.
        self.assertEqual(self.app.cfg.inspect_llm.provider, "")
        self.assertEqual(self.app.cfg.inspect_llm.model, "")

    def test_summary_shows_unified_llm_section(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["mcp-scanner", "--non-interactive",
             "--llm-provider", "anthropic", "--llm-model", "claude-sonnet-4-20250514"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("llm.provider", result.output)
        self.assertIn("llm.model", result.output)
        self.assertNotIn("inspect_llm.provider", result.output)

    def test_auto_inside_analyzers_keeps_yara(self):
        """M29: "auto,llm" (what the old wizard saved) runs YARA and the LLM."""
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["mcp-scanner", "--non-interactive", "--no-verify", "--analyzers", "auto,llm"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.app.cfg.scanners.mcp_scanner.analyzers, "yara,llm")

    def test_openai_compatible_accepts_base_url(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["mcp-scanner", "--non-interactive", "--no-verify",
             "--llm-provider", "openai-compatible", "--llm-model", "test-model",
             "--llm-base-url", "https://llm.example/v1"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.app.cfg.llm.provider, "openai")
        self.assertEqual(self.app.cfg.llm.base_url, "https://llm.example/v1")

    def test_mcp_scanner_no_old_llm_flags(self):
        """The retired endpoint and timeout options remain absent."""
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["mcp-scanner", "--help"],
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertNotIn("--endpoint-url", result.output)
        self.assertNotIn("--llm-timeout", result.output)
        self.assertNotIn("--llm-max-retries", result.output)


# ---------------------------------------------------------------------------
# Setup Splunk command
# ---------------------------------------------------------------------------

class TestSetupSplunkCommand(unittest.TestCase):
    def setUp(self):
        self._environment = patch.dict(os.environ, {}, clear=False)
        self._environment.start()
        self.addCleanup(self._environment.stop)
        self.app, self.tmp_dir, self.db_path = make_app_context()
        self.runner = CliRunner()
        self._native_local_splunk = patch(
            "defenseclaw.commands.cmd_setup._native_windows_local_splunk",
            return_value=False,
        )
        self._native_local_splunk.start()
        self.addCleanup(self._native_local_splunk.stop)
        self._write_v8_destinations([])
        self._v8_validator = patch(
            "defenseclaw.observability.v8_writer._validate_candidate"
        )
        self._v8_validator.start()
        self.addCleanup(self._v8_validator.stop)
        self._v8_status = patch(
            "defenseclaw.commands.cmd_setup_observability._require_v8_operator_status",
            side_effect=self._operator_status,
        )
        self._v8_status.start()
        self.addCleanup(self._v8_status.stop)
        # Local setup records the container it started; no Docker here.
        self._container = patch(
            "defenseclaw.commands.cmd_setup._local_splunk_container_id",
            return_value="0123456789abcdef" * 4,
        )
        self._container.start()
        self.addCleanup(self._container.stop)

    def _operator_status(self, data_dir: str) -> SimpleNamespace:
        destinations = self._v8_destinations(data_dir)
        return SimpleNamespace(
            destinations=tuple(
                SimpleNamespace(
                    name=destination.get("name", ""),
                    kind=destination.get("kind", ""),
                    enabled=destination.get("enabled", True),
                    endpoint=destination.get("endpoint", ""),
                    selected_signals=tuple(
                        (destination.get("send") or {}).get("signals")
                        or (destination.get("signal_overrides") or {}).keys()
                    ),
                    buckets=("*",),
                    redaction_label="unredacted (none)",
                )
                for destination in destinations
            )
        )

    def _v8_destinations(self, data_dir: str | None = None) -> list[dict]:
        from defenseclaw.observability.v8_config import load_validate_v8

        path = os.path.join(data_dir or self.tmp_dir, "config.yaml")
        with open(path, "rb") as stream:
            raw = stream.read()
        load_validate_v8(raw, source_name=path)
        source = yaml.safe_load(raw)
        return source.get("observability", {}).get("destinations", [])

    def _write_v8_destinations(self, destinations: list[dict] | None = None) -> None:
        with open(os.path.join(self.tmp_dir, "config.yaml"), "w", encoding="utf-8") as stream:
            json.dump(
                {
                    "config_version": 8,
                    "observability": {"destinations": destinations or []},
                },
                stream,
            )

    def _seed_splunk_destinations(self, *, o11y: bool = False, local: bool = False) -> None:
        from defenseclaw.commands.cmd_setup_observability import (
            _build_v8_preset_destination,
        )
        from defenseclaw.observability import PRESETS

        destinations = []
        if o11y:
            destinations.append(
                _build_v8_preset_destination(
                    PRESETS["splunk-o11y"],
                    {"realm": "us1"},
                    name="splunk-o11y-test",
                    enabled=True,
                    signals=None,
                    target=None,
                )
            )
        if local:
            local_destination = _build_v8_preset_destination(
                PRESETS["splunk-hec"],
                {
                    "host": "127.0.0.1",
                    "port": "8088",
                    "index": "defenseclaw_local",
                    "source": "defenseclaw",
                    "sourcetype": "defenseclaw:json",
                },
                name="splunk-hec-local",
                enabled=True,
                signals=None,
                target=None,
            )
            # A pre-1.0.4 local setup left this sink without a local_stack record.
            local_destination["network_safety"] = {"allow_private_networks": True}
            destinations.append(local_destination)
        self._write_v8_destinations(destinations)

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def test_setup_splunk_help(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(setup, ["splunk", "--help"], obj=self.app)
        self.assertEqual(result.exit_code, 0)
        self.assertIn("dashboards", result.output)
        self.assertIn("--o11y", result.output)
        self.assertIn("--logs", result.output)
        self.assertIn("--enterprise", result.output)
        self.assertIn("--hec-endpoint", result.output)
        self.assertIn("--skip-test", result.output)
        self.assertIn("--accept-splunk-license", result.output)

    def test_setup_splunk_dashboards_help(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(setup, ["splunk", "dashboards", "apply", "--help"], obj=self.app)
        self.assertEqual(result.exit_code, 0)
        self.assertIn("--api-url", result.output)
        self.assertIn("--o11y-api-token", result.output)
        self.assertIn("--with-detectors", result.output)

    def test_setup_splunk_o11y_non_interactive(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["splunk", "--o11y", "--access-token", "test-tok", "--realm", "eu0",
             "--app-name", "myapp", "--non-interactive"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0)
        self.assertIn("Splunk O11y configured", result.output)
        self.assertIn("eu0", result.output)
        self.assertIn("Splunk Observability Cloud (OTLP)", result.output)
        self.assertIn("Signals:     traces, metrics", result.output)

        destination = next(
            value for value in self._v8_destinations()
            if value["endpoint"].endswith("observability.splunkcloud.com")
        )
        self.assertEqual(destination["endpoint"], "https://ingest.eu0.observability.splunkcloud.com")
        self.assertEqual(destination["protocol"], "http/protobuf")
        self.assertEqual(destination["signal_overrides"]["traces"]["path"], "/v2/trace/otlp")
        self.assertEqual(destination["signal_overrides"]["metrics"]["path"], "/v2/datapoint/otlp")
        self.assertEqual(destination["headers"]["X-SF-Token"], {"env": "SPLUNK_ACCESS_TOKEN"})

        dotenv_path = os.path.join(self.tmp_dir, ".env")
        self.assertTrue(os.path.exists(dotenv_path))
        with open(dotenv_path) as f:
            content = f.read()
        self.assertIn("SPLUNK_ACCESS_TOKEN=test-tok", content)
        self.assertIn("OTEL_SERVICE_NAME=myapp", content)

    @patch.dict(os.environ, {}, clear=False)
    def test_setup_splunk_o11y_requires_token(self):
        from defenseclaw.commands.cmd_setup import setup

        os.environ.pop("SPLUNK_ACCESS_TOKEN", None)
        result = self.runner.invoke(
            setup,
            ["splunk", "--o11y", "--non-interactive"],
            obj=self.app,
        )
        self.assertNotEqual(result.exit_code, 0)

    def test_setup_splunk_non_interactive_requires_flag(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["splunk", "--non-interactive"],
            obj=self.app,
        )
        self.assertNotEqual(result.exit_code, 0)

    @patch("defenseclaw.commands.cmd_setup._bootstrap_bridge")
    @patch("defenseclaw.commands.cmd_setup._preflight_docker")
    @patch("defenseclaw.commands.cmd_setup._ensure_splunk_license_acceptance")
    def test_setup_splunk_enterprise_non_interactive(
        self, mock_license, mock_preflight, mock_bootstrap,
    ):
        from defenseclaw.commands.cmd_setup import setup

        endpoint = "https://splunk.example.com:8088/services/collector/event"
        with patch(
            "defenseclaw.commands.cmd_setup_observability._probe_candidate_destination",
        ) as mock_probe:
            result = self.runner.invoke(
                setup,
                [
                    "splunk",
                    "--enterprise",
                    "--hec-endpoint", endpoint,
                    "--hec-token", "hec-token",
                    "--index", "defenseclaw",
                    "--non-interactive",
                ],
                obj=self.app,
                catch_exceptions=False,
            )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Splunk Enterprise configured (HEC)", result.output)
        self.assertIn("Live HEC probe:", result.output)
        # The probe tests the validated candidate before it is saved (GAP-1600).
        mock_probe.assert_called_once()
        _candidate, data_dir, name, timeout = mock_probe.call_args.args
        self.assertEqual((data_dir, name, timeout), (self.tmp_dir, "splunk-enterprise-splunk-example-com", 10.0))
        mock_license.assert_not_called()
        mock_preflight.assert_not_called()
        mock_bootstrap.assert_not_called()

        destination = next(
            value for value in self._v8_destinations()
            if value["name"] == "splunk-enterprise-splunk-example-com"
        )
        self.assertTrue(destination["enabled"])
        self.assertEqual(destination["endpoint"], endpoint)
        # Each remote Splunk destination keeps its credential under its own reference.
        own_reference = "DEFENSECLAW_SPLUNK_HEC_TOKEN" + "_SPLUNK_ENTERPRISE_SPLUNK_EXAMPLE_COM"
        self.assertEqual(destination["token_env"], own_reference)

        with open(os.path.join(self.tmp_dir, ".env")) as f:
            dotenv = f.read()
        self.assertIn(f"{own_reference}=hec-token", dotenv)

        with open(os.path.join(self.tmp_dir, "config.yaml")) as f:
            cfg = f.read()
        self.assertIn("name: splunk-enterprise-splunk-example-com", cfg)
        self.assertIn("kind: splunk_hec", cfg)
        self.assertIn(f"token_env: {own_reference}", cfg)
        # production preset relies on the Go sink's secure
        # default (TLS verification ON) and must not emit any
        # insecure_skip_verify opt-out. The legacy verify_tls flag is
        # likewise silent — operators with a real cert do not need
        # any per-sink override.
        self.assertNotIn("insecure_skip_verify", cfg)
        self.assertNotIn("verify_tls", cfg)

    def test_setup_splunk_enterprise_failed_probe_saves_nothing(self):
        # GAP-1600: an unreachable HEC (dns_failed, a connect error, a
        # non-200 answer) stops setup with config.yaml and .env unchanged.
        from defenseclaw.commands.cmd_setup import setup
        from defenseclaw.commands.cmd_setup_observability import DestinationProbeFailed

        config_path = os.path.join(self.tmp_dir, "config.yaml")
        with open(config_path, "rb") as f:
            config_before = f.read()
        dotenv_path = os.path.join(self.tmp_dir, ".env")
        dotenv_before = open(dotenv_path).read() if os.path.exists(dotenv_path) else None
        failure = DestinationProbeFailed(
            "destination test failed (dns_failed): the destination hostname could not be resolved"
        )
        with patch(
            "defenseclaw.commands.cmd_setup_observability._probe_candidate_destination",
            side_effect=failure,
        ):
            result = self.runner.invoke(
                setup,
                [
                    "splunk", "--enterprise",
                    "--hec-endpoint", "https://splunk.example.com:8088/services/collector/event",
                    "--hec-token", "hec-token", "--index", "defenseclaw", "--non-interactive",
                ],
                obj=self.app,
            )
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn("dns_failed", result.output)
        self.assertIn("Nothing was saved", result.output)
        self.assertNotIn("Splunk Enterprise configured", result.output)
        with open(config_path, "rb") as f:
            self.assertEqual(f.read(), config_before)
        dotenv_after = open(dotenv_path).read() if os.path.exists(dotenv_path) else ""
        self.assertNotIn("hec-token", dotenv_after)
        self.assertTrue(dotenv_before is None or dotenv_after == dotenv_before)

    def test_setup_splunk_enterprise_skip_test(self):
        from defenseclaw.commands.cmd_setup import setup

        endpoint = "https://splunk.example.com:8088/services/collector/event"
        # GAP-1749: the probe the enterprise path runs before saving.
        with patch(
            "defenseclaw.commands.cmd_setup_observability._probe_candidate_destination"
        ) as mock_probe:
            result = self.runner.invoke(
                setup,
                [
                    "splunk",
                    "--enterprise",
                    "--hec-endpoint", endpoint,
                    "--hec-token", "hec-token",
                    "--skip-test",
                    "--non-interactive",
                ],
                obj=self.app,
                catch_exceptions=False,
            )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Live HEC probe skipped.", result.output)
        mock_probe.assert_not_called()

    def test_setup_splunk_enterprise_requires_endpoint(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["splunk", "--enterprise", "--hec-token", "hec-token", "--non-interactive"],
            obj=self.app,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("--hec-endpoint is required", result.output)

    @patch.dict(os.environ, {}, clear=False)
    def test_setup_splunk_enterprise_requires_token(self):
        from defenseclaw.commands.cmd_setup import setup

        os.environ.pop("DEFENSECLAW_SPLUNK_HEC_TOKEN", None)
        result = self.runner.invoke(
            setup,
            [
                "splunk",
                "--enterprise",
                "--hec-endpoint", "https://splunk.example.com:8088/services/collector/event",
                "--non-interactive",
            ],
            obj=self.app,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("--hec-token required", result.output)

    def test_setup_splunk_logs_non_interactive_requires_license_flag(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["splunk", "--logs", "--non-interactive"],
            obj=self.app,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("--accept-splunk-license", result.output)

    @patch("defenseclaw.commands.cmd_setup._apply_logs_config")
    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(True, ""))
    def test_setup_splunk_logs_non_interactive_with_license_flag(
        self, _mock_preflight, mock_apply_logs_config,
    ):
        from defenseclaw.commands.cmd_setup import setup

        def report_free(app, **_kwargs):
            app.local_splunk_license_group = "Free"

        mock_apply_logs_config.side_effect = report_free

        result = self.runner.invoke(
            setup,
            ["splunk", "--logs", "--non-interactive", "--accept-splunk-license"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Local Splunk configured (Free mode from day 1)", result.output)
        mock_apply_logs_config.assert_called_once()

    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(True, ""))
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    @patch("defenseclaw.commands.cmd_setup.splunk_bridge_bin", return_value="/tmp/fake-splunk-claw-bridge")
    def test_setup_splunk_logs_bootstrap_bridge_free_mode(
        self, _mock_bridge_bin, mock_run, _mock_preflight,
    ):
        from defenseclaw.commands.cmd_setup import setup

        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps(
                {
                    "splunk_web_url": "http://127.0.0.1:8000",
                    "hec_url": "http://127.0.0.1:8088/services/collector/event",
                    "hec_token": "bootstrap-token",
                    "license_group": "Free",
                    "web_login_required": False,
                    "index": "defenseclaw_local",
                    "source": "defenseclaw",
                    "sourcetype": "defenseclaw:json",
                }
            ),
            stderr="",
        )

        result = self.runner.invoke(
            setup,
            ["splunk", "--logs", "--non-interactive", "--accept-splunk-license"],
            obj=self.app,
            catch_exceptions=False,
        )

        self.assertEqual(result.exit_code, 0, result.output)
        destination = next(
            value for value in self._v8_destinations()
            if value["kind"] == "splunk_hec"
        )
        self.assertTrue(destination["enabled"])
        self.assertEqual(destination["endpoint"], "http://127.0.0.1:8088/services/collector/event")
        self.assertEqual(destination["token_env"], "DEFENSECLAW_LOCAL_SPLUNK_HEC_TOKEN")
        self.assertIn("Local Splunk is ready", result.output)
        self.assertIn("License: Free", result.output)
        # GAP-1398: the Free-mode UI has no login; setup must not tell the
        # user to log in with a password.
        self.assertIn("Splunk Web: no login in Free mode", result.output)
        self.assertIn("Local Splunk configured (Free mode from day 1)", result.output)
        self.assertIn("Web authentication is disabled in Splunk Free mode", result.output)
        self.assertNotIn("Log in with admin", result.output)
        self.assertNotIn("use these credentials", result.output)

    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(True, ""))
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    @patch("defenseclaw.commands.cmd_setup.splunk_bridge_bin", return_value="/tmp/fake-splunk-claw-bridge")
    def test_setup_splunk_logs_ready_block_names_the_login_for_a_non_free_license(
        self, _mock_bridge_bin, mock_run, _mock_preflight,
    ):
        # GAP-1750: "no login in Free mode" only when the bridge reports Free.
        from defenseclaw.commands.cmd_setup import setup

        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps(
                {
                    "splunk_web_url": "http://127.0.0.1:8000",
                    "hec_url": "http://127.0.0.1:8088/services/collector/event",
                    "hec_token": "bootstrap-token",
                    "license_group": "Enterprise",
                    "web_login_required": True,
                    "index": "defenseclaw_local",
                    "source": "defenseclaw",
                    "sourcetype": "defenseclaw:json",
                }
            ),
            stderr="",
        )
        result = self.runner.invoke(
            setup,
            ["splunk", "--logs", "--non-interactive", "--accept-splunk-license"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertNotIn("Splunk Web: no login in Free mode", result.output)
        self.assertNotIn("License: Free", result.output)
        self.assertIn("Splunk Web: log in as admin", result.output)
        self.assertIn("defenseclaw setup splunk --show-credentials", result.output)

    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(True, ""))
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    @patch("defenseclaw.commands.cmd_setup.splunk_bridge_bin", return_value="/tmp/fake-splunk-claw-bridge")
    def test_setup_splunk_logs_summary_and_next_steps_follow_a_non_free_license(
        self, _mock_bridge_bin, mock_run, _mock_preflight,
    ):
        # GAP-2422: the summary and next steps follow the bridge licence like
        # the ready block does; a Trial bridge never reads "Free mode".
        from defenseclaw.commands.cmd_setup import setup

        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps(
                {
                    "splunk_web_url": "http://127.0.0.1:8000",
                    "hec_url": "http://127.0.0.1:8088/services/collector/event",
                    "hec_token": "bootstrap-token",
                    "license_group": "Trial",
                    "web_login_required": True,
                    "index": "defenseclaw_local",
                    "source": "defenseclaw",
                    "sourcetype": "defenseclaw:json",
                }
            ),
            stderr="",
        )
        result = self.runner.invoke(
            setup,
            ["splunk", "--logs", "--non-interactive", "--accept-splunk-license"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertNotIn("Free mode", result.output)
        self.assertIn("Local Splunk configured (license: Trial)", result.output)
        next_steps = result.output.split("Next steps:", 1)[1]
        self.assertIn("Log in as admin; show the password with: defenseclaw setup splunk --show-credentials", next_steps)

    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(True, ""))
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    @patch("defenseclaw.commands.cmd_setup.splunk_bridge_bin", return_value="/tmp/fake-splunk-claw-bridge")
    def test_setup_splunk_logs_bootstrap_bridge_s3_export_env(
        self, _mock_bridge_bin, mock_run, _mock_preflight,
    ):
        from defenseclaw.commands.cmd_setup import setup

        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps(
                {
                    "splunk_web_url": "http://127.0.0.1:8000",
                    "hec_url": "http://127.0.0.1:8088/services/collector/event",
                    "hec_token": "bootstrap-token",
                    "license_group": "Free",
                    "web_login_required": False,
                    "index": "defenseclaw_local",
                    "source": "defenseclaw",
                    "sourcetype": "defenseclaw:json",
                }
            ),
            stderr="",
        )

        result = self.runner.invoke(
            setup,
            [
                "splunk",
                "--logs",
                "--s3-export",
                "--s3-bucket",
                "agentwatch-demo",
                "--s3-prefix",
                "agentwatch/defenseclaw",
                "--aws-region",
                "us-west-2",
                "--non-interactive",
                "--accept-splunk-license",
            ],
            obj=self.app,
            catch_exceptions=False,
        )

        self.assertEqual(result.exit_code, 0, result.output)
        env = next(
            call.kwargs["env"]
            for call in mock_run.call_args_list
            if call.kwargs.get("env", {}).get("S3_EXPORT_ENABLED") == "true"
        )
        self.assertEqual(env["S3_EXPORT_ENABLED"], "true")
        self.assertEqual(env["S3_BUCKET"], "agentwatch-demo")
        self.assertEqual(env["S3_PREFIX"], "agentwatch/defenseclaw")
        self.assertEqual(env["AWS_REGION"], "us-west-2")

    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(True, ""))
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    @patch("defenseclaw.commands.cmd_setup.splunk_bridge_bin", return_value="/tmp/fake-splunk-claw-bridge")
    def test_setup_splunk_s3_export_implies_logs(
        self, _mock_bridge_bin, mock_run, _mock_preflight,
    ):
        from defenseclaw.commands.cmd_setup import setup

        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps(
                {
                    "splunk_web_url": "http://127.0.0.1:8000",
                    "hec_url": "http://127.0.0.1:8088/services/collector/event",
                    "hec_token": "bootstrap-token",
                    "license_group": "Free",
                    "web_login_required": False,
                    "index": "defenseclaw_local",
                    "source": "defenseclaw",
                    "sourcetype": "defenseclaw:json",
                }
            ),
            stderr="",
        )

        result = self.runner.invoke(
            setup,
            [
                "splunk",
                "--s3-export",
                "--s3-bucket",
                "agentwatch-demo",
                "--non-interactive",
                "--accept-splunk-license",
            ],
            obj=self.app,
            catch_exceptions=False,
        )

        self.assertEqual(result.exit_code, 0, result.output)
        env = next(
            call.kwargs["env"]
            for call in mock_run.call_args_list
            if call.kwargs.get("env", {}).get("S3_EXPORT_ENABLED") == "true"
        )
        self.assertEqual(env["S3_EXPORT_ENABLED"], "true")
        self.assertEqual(env["S3_BUCKET"], "agentwatch-demo")

    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    @patch("defenseclaw.commands.cmd_setup.splunk_bridge_bin", return_value="/tmp/fake-splunk-claw-bridge")
    def test_bootstrap_bridge_s3_export_uses_single_run_kwargs(
        self, _mock_bridge_bin, mock_run,
    ):
        from defenseclaw.commands.cmd_setup import _bootstrap_bridge

        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps(
                {
                    "splunk_web_url": "http://127.0.0.1:8000",
                    "hec_url": "http://127.0.0.1:8088/services/collector/event",
                    "hec_token": "bootstrap-token",
                    "license_group": "Free",
                    "web_login_required": False,
                    "index": "defenseclaw_local",
                    "source": "defenseclaw",
                    "sourcetype": "defenseclaw:json",
                }
            ),
            stderr="",
        )

        # refresh_bundle=False so the test isolates the env-var
        # passthrough on the `up` invocation. The refresh + restart
        # cycle is exercised separately in
        # ``test_setup_refresh_bundle_wiring.py``.
        with patch.dict(
            os.environ,
            {
                "DEFENSECLAW_GATEWAY_TOKEN": "gateway-sentinel",
                "OPENCLAW_GATEWAY_TOKEN": "legacy-sentinel",
            },
        ):
            contract = _bootstrap_bridge(
                self.tmp_dir,
                s3_export=True,
                s3_bucket="agentwatch-demo",
                s3_prefix="agentwatch/defenseclaw",
                aws_region="us-west-2",
                refresh_bundle=False,
            )

        self.assertEqual(contract["hec_token"], "bootstrap-token")
        bridge_calls = [
            call
            for call in mock_run.call_args_list
            if call.args
            and call.args[0]
            and call.args[0][0] == "/tmp/fake-splunk-claw-bridge"
        ]
        self.assertEqual(len(bridge_calls), 1)
        bridge_call = bridge_calls[0]
        env_file = os.path.join(self.tmp_dir, "splunk-bridge", "env", ".env")
        self.assertEqual(
            bridge_call.args[0],
            ["/tmp/fake-splunk-claw-bridge", "up", "--env-file", env_file, "--output", "json"],
        )
        kwargs = bridge_call.kwargs
        self.assertEqual(kwargs["capture_output"], True)
        self.assertEqual(kwargs["text"], True)
        self.assertGreaterEqual(kwargs["timeout"], 7200)
        self.assertEqual(kwargs["env"]["S3_EXPORT_ENABLED"], "true")
        self.assertEqual(kwargs["env"]["S3_BUCKET"], "agentwatch-demo")
        self.assertEqual(kwargs["env"]["S3_PREFIX"], "agentwatch/defenseclaw")
        self.assertEqual(kwargs["env"]["AWS_REGION"], "us-west-2")
        self.assertNotIn("DEFENSECLAW_GATEWAY_TOKEN", kwargs["env"])
        self.assertNotIn("OPENCLAW_GATEWAY_TOKEN", kwargs["env"])

    @patch("defenseclaw.commands.cmd_setup.subprocess", wraps=subprocess)
    @patch("defenseclaw.commands.cmd_setup.splunk_bridge_bin", return_value="/tmp/fake-splunk-claw-bridge")
    def test_bootstrap_bridge_streams_pull_progress_in_terminal(self, _mock_bridge_bin, mock_subprocess):
        from defenseclaw.commands.cmd_setup import _bootstrap_bridge

        mock_subprocess.PIPE = subprocess.PIPE
        mock_run = mock_subprocess.run
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr=None)
        with patch(
            "defenseclaw.commands.cmd_setup.click.get_text_stream",
            return_value=SimpleNamespace(isatty=lambda: True),
        ):
            assert _bootstrap_bridge(self.tmp_dir, refresh_bundle=False) is None

        kwargs = mock_run.call_args.kwargs
        self.assertNotIn("capture_output", kwargs)
        self.assertEqual(kwargs["stdout"], subprocess.PIPE)
        self.assertIsNone(kwargs["stderr"])
        self.assertGreaterEqual(kwargs["timeout"], 7200)

    @patch("defenseclaw.commands.cmd_setup._bootstrap_bridge", return_value=None)
    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(True, ""))
    def test_setup_splunk_logs_non_interactive_fails_when_bridge_bootstrap_fails(
        self, _mock_preflight, _mock_bootstrap_bridge,
    ):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["splunk", "--logs", "--non-interactive", "--accept-splunk-license"],
            obj=self.app,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertNotIn("Local Splunk configured (Free mode from day 1)", result.output)

    @patch(
        "defenseclaw.commands.cmd_setup._preflight_docker",
        return_value=(False, "port_8000_in_use"),
    )
    def test_setup_splunk_logs_non_interactive_port_conflict_message(
        self, _mock_preflight,
    ):
        """Regression: when pre-flight fails on a busy port the
        non-interactive error must name the port, not lie about Docker.
        """
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["splunk", "--logs", "--non-interactive", "--accept-splunk-license"],
            obj=self.app,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertNotIn("Docker is required for --logs", result.output)
        self.assertIn("port 8000 is already in use", result.output)

    @patch(
        "defenseclaw.commands.cmd_setup._preflight_docker",
        return_value=(False, "docker_daemon_not_running"),
    )
    def test_setup_splunk_logs_non_interactive_docker_daemon_message(
        self, _mock_preflight,
    ):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["splunk", "--logs", "--non-interactive", "--accept-splunk-license"],
            obj=self.app,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Docker daemon is not running", result.output)

    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(True, ""))
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    @patch(
        "defenseclaw.commands.cmd_setup.splunk_bridge_bin",
        return_value="/tmp/fake-splunk-claw-bridge",
    )
    def test_bootstrap_bridge_empty_stdout_emits_diagnostic(
        self, _mock_bridge_bin, mock_run, _mock_preflight,
    ):
        """Regression: when the bridge exits 0 but writes nothing to
        stdout (or writes non-JSON), the operator must see a
        self-explanatory error plus a tail of the bridge's stderr
        rather than the raw ``json`` module exception.
        """
        from defenseclaw.commands.cmd_setup import _bootstrap_bridge

        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="",
            stderr="docker compose: failed to package app\nsee log above\n",
        )

        contract = _bootstrap_bridge(self.tmp_dir, refresh_bundle=False)

        self.assertIsNone(contract)

    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(True, ""))
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    @patch(
        "defenseclaw.commands.cmd_setup.splunk_bridge_bin",
        return_value="/tmp/fake-splunk-claw-bridge",
    )
    def test_bootstrap_bridge_malformed_json_surfaces_stderr_tail(
        self, _mock_bridge_bin, mock_run, _mock_preflight,
    ):
        from click.testing import CliRunner
        from defenseclaw.commands.cmd_setup import setup

        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="not-json-at-all",
            stderr="line1\nline2\nfatal: ansible bootstrap failed\n",
        )

        result = CliRunner().invoke(
            setup,
            ["splunk", "--logs", "--non-interactive", "--accept-splunk-license"],
            obj=self.app,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("malformed JSON contract", result.output)
        self.assertIn("Last bridge stderr:", result.output)
        self.assertIn("fatal: ansible bootstrap failed", result.output)

    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(True, ""))
    @patch("defenseclaw.commands.cmd_setup.subprocess.run")
    @patch(
        "defenseclaw.commands.cmd_setup.splunk_bridge_bin",
        return_value="/tmp/fake-splunk-claw-bridge",
    )
    def test_setup_splunk_s3_export_emits_implies_logs_notice(
        self, _mock_bridge_bin, mock_run, _mock_preflight,
    ):
        from defenseclaw.commands.cmd_setup import setup

        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps(
                {
                    "splunk_web_url": "http://127.0.0.1:8000",
                    "hec_url": "http://127.0.0.1:8088/services/collector/event",
                    "hec_token": "bootstrap-token",
                    "license_group": "Free",
                    "web_login_required": False,
                    "index": "defenseclaw_local",
                    "source": "defenseclaw",
                    "sourcetype": "defenseclaw:json",
                }
            ),
            stderr="",
        )

        result = self.runner.invoke(
            setup,
            [
                "splunk",
                "--s3-export",
                "--s3-bucket",
                "agentwatch-demo",
                "--non-interactive",
                "--accept-splunk-license",
            ],
            obj=self.app,
            catch_exceptions=False,
        )

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("--s3-export implies --logs", result.output)

    @patch("defenseclaw.commands.cmd_setup._preflight_docker")
    def test_setup_splunk_logs_interactive_decline_license(self, mock_preflight):
        from defenseclaw.commands.cmd_setup import setup

        user_input = "\n".join([
            "n",           # Enable O11y?
            "y",           # Enable local logs?
            "n",           # Accept Splunk license?
            "n",           # Enable Enterprise?
        ]) + "\n"

        result = self.runner.invoke(
            setup, ["splunk"], obj=self.app,
            input=user_input, catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Local Splunk enablement cancelled.", result.output)
        mock_preflight.assert_not_called()

    @patch("defenseclaw.commands.cmd_setup._preflight_docker", return_value=(False, "docker_not_installed"))
    def test_setup_splunk_logs_interactive_preflight_failure_stops_logs(self, mock_preflight):
        from defenseclaw.commands.cmd_setup import setup

        user_input = "\n".join([
            "n",           # Enable O11y?
            "y",           # Enable local logs?
            "y",           # Accept Splunk license?
            "n",           # Enable Enterprise?
        ]) + "\n"

        result = self.runner.invoke(
            setup, ["splunk"], obj=self.app,
            input=user_input, catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn("Docker is not installed", result.output)
        self.assertNotIn("Local Splunk configured", result.output)
        mock_preflight.assert_called_once()

    @patch("defenseclaw.commands.cmd_setup._preflight_docker")
    def test_setup_splunk_o11y_and_logs_interactive_decline_logs_preserves_o11y(
        self, mock_preflight,
    ):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["splunk", "--o11y", "--logs", "--access-token", "test-tok", "--realm", "us1"],
            obj=self.app,
            input="n\n",
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Splunk O11y configured", result.output)
        self.assertIn("Local Splunk enablement cancelled.", result.output)
        from defenseclaw.config import config_path_for_data_dir

        self.assertIn(f"Config saved to {config_path_for_data_dir(self.app.cfg.data_dir)}", result.output)
        destinations = self._v8_destinations()
        self.assertTrue(any(value["kind"] == "otlp" for value in destinations))
        self.assertFalse(any(value["kind"] == "splunk_hec" for value in destinations))
        mock_preflight.assert_not_called()

        config_path = os.path.join(self.tmp_dir, "config.yaml")
        self.assertTrue(os.path.exists(config_path))
        with open(config_path) as f:
            content = f.read()
        self.assertIn('"observability"', content)
        self.assertNotIn("\notel:", content)

    def test_setup_splunk_disable_o11y(self):
        from defenseclaw.commands.cmd_setup import setup

        self._seed_splunk_destinations(o11y=True)
        result = self.runner.invoke(
            setup,
            ["splunk", "--disable", "--o11y"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0)
        self.assertIn("O11y (OTLP): disabled", result.output)

    def test_setup_splunk_disable_logs(self):
        from defenseclaw.commands.cmd_setup import setup

        self._seed_splunk_destinations(local=True)
        result = self.runner.invoke(
            setup,
            ["splunk", "--disable", "--logs"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0)
        self.assertIn("Local Splunk (HEC): no active recorded sink found", result.output)
        self.assertIn("Local Splunk was not stopped", result.output)
        self.assertTrue(self._v8_destinations()[0]["enabled"])

    def test_setup_splunk_disable_logs_without_docker_on_windows(self):
        from defenseclaw.commands.cmd_setup import setup
        from defenseclaw.observability.local_stack import LocalStackError

        self._seed_splunk_destinations(local=True)
        destinations = self._v8_destinations()
        destinations[0]["name"] = "local-splunk"
        self._write_v8_destinations(destinations)
        with (
            # The train records the local sink; this one was recorded by local setup.
            patch("defenseclaw.commands.cmd_setup._recorded_local_splunk_names", return_value={"local-splunk"}),
            patch("defenseclaw.commands.cmd_setup._native_windows_local_splunk", return_value=True),
            patch("defenseclaw.commands.cmd_setup.platform_support.host_os", return_value="windows"),
            patch(
                "defenseclaw.observability.local_splunk.prepare_native_local_splunk_stop",
                side_effect=LocalStackError("Docker CLI was not found on PATH"),
            ),
            patch("defenseclaw.observability.local_stack.resolve_native_docker_executable", return_value=""),
            patch("defenseclaw.commands.cmd_setup._port_in_use", return_value=False),
        ):
            result = self.runner.invoke(
                setup, ["splunk", "--disable", "--logs"], obj=self.app, catch_exceptions=False,
            )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Local Splunk stack was not running", result.output)
        self.assertFalse(self._v8_destinations()[0]["enabled"])

    def test_setup_splunk_disable_both(self):
        from defenseclaw.commands.cmd_setup import setup

        self._seed_splunk_destinations(o11y=True, local=True)
        result = self.runner.invoke(
            setup,
            ["splunk", "--disable"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0)

    @patch("defenseclaw.commands.cmd_setup.apply_dashboards")
    def test_setup_splunk_interactive_o11y(self, mock_apply_dashboards):
        from defenseclaw.commands.cmd_setup import setup

        user_input = "\n".join([
            "y",           # Enable O11y?
            "us1",         # Realm
            "my-secret",   # Access token
            "test-svc",    # Service name
            "y",           # Traces?
            "y",           # Metrics?
            "n",           # Logs?
            "n",           # Install dashboards?
            "n",           # Enable local?
            "n",           # Enable Enterprise?
        ]) + "\n"

        result = self.runner.invoke(
            setup, ["splunk"], obj=self.app,
            input=user_input, catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0)
        destination = next(
            value for value in self._v8_destinations()
            if value["endpoint"].endswith("observability.splunkcloud.com")
        )
        self.assertEqual(destination["endpoint"], "https://ingest.us1.observability.splunkcloud.com")
        self.assertEqual(destination["send"]["signals"], ["traces", "metrics"])
        self.assertNotIn("logs", destination["signal_overrides"])
        mock_apply_dashboards.assert_not_called()

    @patch("defenseclaw.commands.cmd_setup.apply_dashboards")
    def test_setup_splunk_interactive_o11y_installs_dashboards(self, mock_apply_dashboards):
        from defenseclaw.commands.cmd_setup import setup

        user_input = "\n".join([
            "y",           # Enable O11y?
            "us1",         # Realm
            "my-secret",   # Access token
            "test-svc",    # Service name
            "y",           # Traces?
            "y",           # Metrics?
            "n",           # Logs?
            "y",           # Install dashboards?
            "o11y-api-token",  # O11y API token
            "n",           # Enable local?
            "n",           # Enable Enterprise?
        ]) + "\n"

        result = self.runner.invoke(
            setup, ["splunk"], obj=self.app,
            input=user_input, catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        mock_apply_dashboards.assert_called_once()
        call_args = mock_apply_dashboards.call_args.args
        call_kwargs = mock_apply_dashboards.call_args.kwargs
        self.assertIs(call_args[0], self.app)
        self.assertEqual(call_kwargs["o11y_api_token"], "o11y-api-token")
        self.assertTrue(call_kwargs["yes"])

    def test_setup_splunk_show_credentials_no_env_file(self):
        from defenseclaw.commands.cmd_setup import setup

        result = self.runner.invoke(
            setup,
            ["splunk", "--show-credentials"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Splunk credentials not found", result.output)

    def test_setup_splunk_show_credentials_with_env_file(self):
        from defenseclaw.commands.cmd_setup import setup

        env_dir = os.path.join(self.tmp_dir, "splunk-bridge", "env")
        os.makedirs(env_dir)
        with open(os.path.join(env_dir, ".env"), "w") as f:
            f.write("SPLUNK_PASSWORD=test-splunk-pass\n")

        result = self.runner.invoke(
            setup,
            ["splunk", "--show-credentials"],
            obj=self.app,
            catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Splunk Web Credentials", result.output)
        self.assertIn("Username:  admin", result.output)
        self.assertIn("Password:  test-splunk-pass", result.output)

    def test_setup_splunk_show_credentials_follows_the_bridge_license(self):
        """GAP-2423: only a Free bridge env says Web auth is disabled; any other licence says log in."""
        from defenseclaw.commands.cmd_setup import setup

        env_dir = os.path.join(self.tmp_dir, "splunk-bridge", "env")
        os.makedirs(env_dir)
        env_file = os.path.join(env_dir, ".env")
        for license_uri, free in (("Free", True), ("", False), ("/opt/splunk/etc/licenses/trial.lic", False)):
            with open(env_file, "w") as f:
                f.write(f"SPLUNK_LICENSE_URI={license_uri}\nSPLUNK_PASSWORD=test-splunk-pass\n")
            result = self.runner.invoke(
                setup, ["splunk", "--show-credentials"], obj=self.app, catch_exceptions=False,
            )
            self.assertEqual(result.exit_code, 0, result.output)
            self.assertIn("Username:  admin", result.output)
            if free:
                self.assertIn("Web auth:  disabled in Splunk Free mode", result.output)
            else:
                self.assertNotIn("Free mode", result.output, license_uri)
                self.assertIn("Web auth:  required", result.output)


# ---------------------------------------------------------------------------
# Setup migrate-llm — v4→v5 config rewrite
# ---------------------------------------------------------------------------

class TestSetupMigrateLLM(unittest.TestCase):
    """``defenseclaw setup migrate-llm`` rewrites the on-disk YAML
    from the v4 shape (``inspect_llm:`` + ``default_llm_*`` +
    legacy ``guardrail.model``) to the unified v5 ``llm:`` block.

    The command must be:

    1. Idempotent — a second run on a v5 config is a no-op.
    2. Safe — a ``.bak`` snapshot is written unless ``--no-backup``.
    3. Honest — ``--dry-run`` exits 0 without touching disk.
    """

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        self.runner = CliRunner()
        # Simulate an in-memory config loaded from a v4 YAML: both
        # the legacy fields AND the unified block are populated
        # (_migrate_llm_fields is additive and runs on every load).
        cfg = self.app.cfg
        cfg.inspect_llm.provider = "anthropic"
        cfg.inspect_llm.model = "claude-3-5-sonnet-20241022"
        cfg.default_llm_api_key_env = "ANTHROPIC_API_KEY"
        cfg.guardrail.model = "anthropic/claude-3-5-sonnet-20241022"
        cfg.guardrail.api_key_env = "ANTHROPIC_API_KEY"
        cfg.llm.provider = "anthropic"
        cfg.llm.model = "claude-3-5-sonnet-20241022"
        cfg.llm.api_key_env = "ANTHROPIC_API_KEY"
        cfg.save()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def test_dry_run_leaves_fields_populated(self):
        from defenseclaw.commands.cmd_setup import setup
        result = self.runner.invoke(
            setup, ["migrate-llm", "--dry-run"],
            obj=self.app, catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Legacy v4 LLM fields detected", result.output)
        self.assertIn("--dry-run", result.output)
        # Legacy fields must still be present in memory.
        self.assertEqual(self.app.cfg.inspect_llm.model, "claude-3-5-sonnet-20241022")
        self.assertEqual(self.app.cfg.guardrail.model, "anthropic/claude-3-5-sonnet-20241022")

    def test_migrate_clears_legacy_and_writes_backup(self):
        from defenseclaw.commands.cmd_setup import setup
        cfg_path = os.path.join(self.app.cfg.data_dir, "config.yaml")
        self.assertTrue(os.path.exists(cfg_path))

        result = self.runner.invoke(
            setup, ["migrate-llm"],
            obj=self.app, catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(os.path.exists(cfg_path + ".bak"), "backup not written")
        # Legacy fields scrubbed; unified block preserved.
        self.assertEqual(self.app.cfg.inspect_llm.model, "")
        self.assertEqual(self.app.cfg.default_llm_api_key_env, "")
        self.assertEqual(self.app.cfg.guardrail.model, "")
        self.assertEqual(self.app.cfg.guardrail.api_key_env, "")
        self.assertEqual(self.app.cfg.llm.model, "claude-3-5-sonnet-20241022")
        self.assertEqual(self.app.cfg.llm.api_key_env, "ANTHROPIC_API_KEY")

    def test_migrate_is_idempotent(self):
        from defenseclaw.commands.cmd_setup import setup
        # First migration.
        r1 = self.runner.invoke(
            setup, ["migrate-llm"], obj=self.app, catch_exceptions=False,
        )
        self.assertEqual(r1.exit_code, 0)
        # Second migration must be a no-op and say so explicitly so
        # operators (and CI pipelines) can detect the converged state
        # without parsing YAML.
        r2 = self.runner.invoke(
            setup, ["migrate-llm"], obj=self.app, catch_exceptions=False,
        )
        self.assertEqual(r2.exit_code, 0)
        self.assertIn("already in v5 shape", r2.output)

    def test_no_backup_skips_bak_file(self):
        from defenseclaw.commands.cmd_setup import setup
        cfg_path = os.path.join(self.app.cfg.data_dir, "config.yaml")
        # Ensure a stale .bak from a previous test doesn't confuse us.
        bak = cfg_path + ".bak"
        if os.path.exists(bak):
            os.remove(bak)

        result = self.runner.invoke(
            setup, ["migrate-llm", "--no-backup"],
            obj=self.app, catch_exceptions=False,
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertFalse(os.path.exists(bak), "--no-backup must not write a .bak")


if __name__ == "__main__":
    unittest.main()

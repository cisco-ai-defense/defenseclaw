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

"""S6.4 — UX contract tests for ``defenseclaw mcp scan``.

The existing ``test_cmd_mcp.py`` covers the install / set / unset
flows plus the basic scan happy path. This file pins the *shared*
``_scan_ui`` preamble + per-target glyph + summary that S6.4 wired
into both the single-target and ``--all`` paths.

Coverage:

* Single-target preamble: count, label ("MCP server"), connector,
  default categories
* Single-target verdict: ``[ok]`` / ``[WARN]`` / ``[BLOCKED]`` glyph + finding
  count + max severity detail
* Single-target summary: clean / blocked counts + duration
* ``--all`` preamble: target count and source URLs
* ``--all`` summary: aggregated clean / blocked / errored counts
* ``--all`` no-servers path
* ``--json`` mode silences all human helpers and preserves the
  legacy ``ScanResult.to_json()`` contract
* Error path: ``_run_scan`` returning None bumps the ``errored``
  count visible in the summary
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from click.testing import CliRunner
from defenseclaw.commands.cmd_mcp import mcp
from defenseclaw.config import MCPServerEntry
from defenseclaw.models import Finding, ScanResult

from tests.helpers import cleanup_app, make_app_context


class _MCPScanUXBase(unittest.TestCase):
    def setUp(self) -> None:
        self.app, self.tmp_dir, self.db_path = make_app_context()
        self._orig_columns = os.environ.get("COLUMNS")
        os.environ["COLUMNS"] = "200"
        self.runner = CliRunner()

    def tearDown(self) -> None:
        cleanup_app(self.app, self.db_path, self.tmp_dir)
        if self._orig_columns is None:
            os.environ.pop("COLUMNS", None)
        else:
            os.environ["COLUMNS"] = self._orig_columns

    def invoke(self, args: list[str]):
        return self.runner.invoke(mcp, args, obj=self.app, catch_exceptions=False)

    @staticmethod
    def _clean_result(target: str) -> ScanResult:
        return ScanResult(
            scanner="mcp-scanner",
            target=target,
            timestamp=datetime.now(timezone.utc),
            findings=[],
        )

    @staticmethod
    def _blocked_result(target: str) -> ScanResult:
        return ScanResult(
            scanner="mcp-scanner",
            target=target,
            timestamp=datetime.now(timezone.utc),
            findings=[
                Finding(id="f1", severity="HIGH", title="No auth", scanner="mcp-scanner"),
            ],
        )

    @staticmethod
    def _critical_result(target: str) -> ScanResult:
        return ScanResult(
            scanner="mcp-scanner",
            target=target,
            timestamp=datetime.now(timezone.utc),
            findings=[
                Finding(id="f2", severity="CRITICAL", title="Shell exec", scanner="mcp-scanner"),
            ],
        )


class TestSingleTargetUX(_MCPScanUXBase):
    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_preamble_singular_label_and_categories(self, mock_scan) -> None:
        mock_scan.return_value = self._clean_result("http://localhost:3000")
        result = self.invoke(["scan", "http://localhost:3000"])
        self.assertEqual(result.exit_code, 0, result.output)
        # Singular label.
        self.assertIn("Scanning 1 MCP server at a direct URL", result.output)
        # Default MCP categories from _scan_ui._DEFAULT_CATEGORIES.
        self.assertIn("untrusted command paths", result.output)
        self.assertIn("outbound URL allow-listing", result.output)
        self.assertIn("tool-name spoofing", result.output)
        self.assertIn("auth-token handling", result.output)

    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_clean_target_uses_ok_glyph(self, mock_scan) -> None:
        mock_scan.return_value = self._clean_result("http://localhost:3000")
        result = self.invoke(["scan", "http://localhost:3000"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("[ok] http://localhost:3000", result.output)
        self.assertIn("Summary: 1 MCP server scanned", result.output)
        self.assertIn("clean=1", result.output)
        self.assertIn("blocked=0", result.output)

    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_clean_target_terminal_hint_is_mcp_specific(self, mock_scan) -> None:
        mock_scan.return_value = self._clean_result("http://localhost:3000")

        with patch("defenseclaw.commands.hint") as mock_hint:
            result = self.invoke(["scan", "http://localhost:3000"])

        self.assertEqual(result.exit_code, 0, result.output)
        mock_hint.assert_called_once_with("Scan MCP servers:  defenseclaw mcp scan --all")

    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_blocked_target_shows_severity(self, mock_scan) -> None:
        # GAP-2616: balanced MCP admission warns on HIGH, so the scan line
        # reads WARN and the summary counts it under warning=, not blocked=.
        mock_scan.return_value = self._blocked_result("http://localhost:3000")
        result = self.invoke(["scan", "http://localhost:3000"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("[WARN] http://localhost:3000", result.output)
        self.assertNotIn("[BLOCKED]", result.output)
        self.assertIn("max severity: HIGH", result.output)
        self.assertIn("(1 finding)", result.output)
        # Detailed finding still appears.
        self.assertIn("[HIGH]", result.output)
        self.assertIn("No auth", result.output)
        # Summary.
        self.assertIn("Summary: 1 MCP server scanned", result.output)
        self.assertIn("clean=0", result.output)
        self.assertIn("warning=1", result.output)
        self.assertIn("blocked=0", result.output)

    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_target_the_policy_refuses_reads_blocked(self, mock_scan) -> None:
        # GAP-2616: CRITICAL is quarantined by the default MCP admission.
        mock_scan.return_value = self._critical_result("http://localhost:3000")
        result = self.invoke(["scan", "http://localhost:3000"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("[BLOCKED] http://localhost:3000", result.output)
        self.assertIn("max severity: CRITICAL", result.output)
        self.assertIn("warning=0", result.output)
        self.assertIn("blocked=1", result.output)

    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_high_reads_blocked_when_the_admin_blocks_high(self, mock_scan) -> None:
        # GAP-2616: the label follows the configured action, not the severity.
        from defenseclaw.enforce.admission import SeverityAction

        mock_scan.return_value = self._blocked_result("http://localhost:3000")
        quarantine = (SeverityAction(file="quarantine", runtime="disable", install="block"), False)
        real = __import__("defenseclaw.enforce.admission", fromlist=["compile_admission"]).compile_admission

        def strict(cfg, target_type):
            out = real(cfg, target_type)
            out.actions["HIGH"] = quarantine
            return out

        with patch("defenseclaw.enforce.admission.compile_admission", side_effect=strict):
            result = self.invoke(["scan", "http://localhost:3000"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("[BLOCKED] http://localhost:3000", result.output)
        self.assertIn("blocked=1", result.output)


class TestSingleTargetJsonMode(_MCPScanUXBase):
    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_json_mode_silences_human_output(self, mock_scan) -> None:
        mock_scan.return_value = self._clean_result("http://localhost:3000")
        result = self.invoke(["scan", "http://localhost:3000", "--json"])
        self.assertEqual(result.exit_code, 0, result.output)
        # Human banner suppressed.
        self.assertNotIn("Scanning ", result.output)
        self.assertNotIn("Summary:", result.output)
        self.assertNotIn("[ok]", result.output)
        # Legacy contract: JSON object with the canonical keys.
        json_start = result.output.index("{")
        import json as _json
        payload = _json.loads(result.output[json_start:])
        self.assertEqual(payload["scanner"], "mcp-scanner")


class TestScanAllUX(_MCPScanUXBase):
    """``--all`` builds the target list up front and aggregates results."""

    def _patch_servers(self, names_urls: list[tuple[str, str]]) -> None:
        servers = [
            MCPServerEntry(name=n, url=u) for n, u in names_urls
        ]
        self.app.cfg.mcp_servers = lambda connector=None, **_: servers

    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_scan_all_renders_preamble_and_summary(self, mock_scan) -> None:
        self._patch_servers([
            ("alpha", "http://a.example/mcp"),
            ("beta", "http://b.example/mcp"),
            ("gamma", "http://c.example/mcp"),
            ("delta", "http://d.example/mcp"),
        ])
        responses = {
            "http://a.example/mcp": self._clean_result("http://a.example/mcp"),
            "http://b.example/mcp": self._blocked_result("http://b.example/mcp"),
            "http://c.example/mcp": self._clean_result("http://c.example/mcp"),
            "http://d.example/mcp": self._critical_result("http://d.example/mcp"),
        }
        mock_scan.side_effect = lambda target, server_entry=None, **kwargs: responses[target]

        result = self.invoke(["scan", "--all"])
        self.assertEqual(result.exit_code, 0, result.output)
        # Plural preamble.
        self.assertIn("Scanning 4 MCP servers on ", result.output)
        # Per-target glyphs: HIGH warns under balanced admission, CRITICAL
        # is refused (GAP-2616).
        self.assertIn("[ok] alpha", result.output)
        self.assertIn("[WARN] beta", result.output)
        self.assertIn("[ok] gamma", result.output)
        self.assertIn("[BLOCKED] delta", result.output)
        # Summary.
        self.assertIn("Summary: 4 MCP servers scanned", result.output)
        self.assertIn("clean=2", result.output)
        self.assertIn("warning=1", result.output)
        self.assertIn("blocked=1", result.output)
        self.assertNotIn("Scan skills:", result.output)

    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_clean_scan_all_omits_cross_domain_skill_hint(self, mock_scan) -> None:
        self._patch_servers([
            ("alpha", "http://a.example/mcp"),
            ("beta", "http://b.example/mcp"),
        ])
        mock_scan.side_effect = lambda target, server_entry=None, **kwargs: self._clean_result(target)

        with patch("defenseclaw.commands.hint") as mock_hint:
            result = self.invoke(["scan", "--all"])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Summary: 2 MCP servers scanned", result.output)
        self.assertIn("clean=2", result.output)
        self.assertNotIn("Scan skills:", result.output)
        self.assertNotIn("defenseclaw skill scan all", result.output)
        self.assertNotIn("Scan MCP servers:", result.output)
        mock_hint.assert_not_called()

    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_scan_all_json_is_one_array_document(self, mock_scan) -> None:
        self._patch_servers([
            ("alpha", "http://a.example/mcp"),
            ("beta", "http://b.example/mcp"),
        ])
        mock_scan.side_effect = lambda target, server_entry=None, **kwargs: self._clean_result(target)

        result = self.invoke(["scan", "--all", "--json"])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertNotIn("Scanning ", result.output)
        self.assertNotIn("Summary:", result.output)
        import json as _json
        payload = _json.loads(result.output)
        self.assertEqual(len(payload), 2)
        self.assertEqual({row["connector"] for row in payload}, {"openclaw"})
        self.assertEqual({row["target"] for row in payload}, {"http://a.example/mcp", "http://b.example/mcp"})

    @patch("defenseclaw.commands.cmd_mcp._run_scan", return_value=None)
    def test_scan_all_counts_run_scan_failures_as_errored(self, _mock_run) -> None:
        """``_run_scan`` returning None means a fatal error during the scan."""
        self._patch_servers([
            ("only", "http://only.example/mcp"),
        ])
        result = self.invoke(["scan", "--all"])
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn("[ERROR] only", result.output)
        # errored=N appears only when there's at least one error.
        self.assertIn("errored=1", result.output)
        self.assertIn("Summary: 1 MCP server scanned", result.output)

    def test_scan_all_no_servers_message(self) -> None:
        self.app.cfg.mcp_servers = lambda connector=None, **_: []
        result = self.invoke(["scan", "--all"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("No MCP servers configured", result.output)
        # Preamble must not be rendered for an empty target list.
        self.assertNotIn("Scanning 0", result.output)


class TestEntryStdin(_MCPScanUXBase):
    """``--entry-stdin``: the gateway hands a plugin stdio server's definition
    on stdin because no connector config lists plugin servers."""

    NAME = "plugin:kit@market:time"

    def _entry(self, **overrides) -> str:
        import json as _json
        entry = {
            "name": self.NAME,
            "command": "npx",
            "args": ["-y", "@example/time"],
            "env": {"API_TOKEN": "entry-secret-value"},
            "cwd": "",
        }
        entry.update(overrides)
        return _json.dumps(entry)

    def invoke_stdin(self, args: list[str], stdin: str | bytes):
        return self.runner.invoke(mcp, args, obj=self.app, input=stdin, catch_exceptions=False)

    @patch("defenseclaw.commands.cmd_mcp._collect_mcps_for_connector")
    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_scans_the_stdin_entry_without_a_connector_lookup(self, mock_scan, mock_collect) -> None:
        mock_scan.return_value = self._clean_result(self.NAME)
        result = self.invoke_stdin(["scan", "--json", "--entry-stdin", self.NAME], self._entry())
        self.assertEqual(result.exit_code, 0, result.output)
        mock_collect.assert_not_called()
        mock_scan.assert_called_once()
        self.assertEqual(mock_scan.call_args.args[0], self.NAME)
        entry = mock_scan.call_args.kwargs["server_entry"]
        self.assertEqual(entry.name, self.NAME)
        self.assertEqual(entry.command, "npx")
        self.assertEqual(entry.args, ["-y", "@example/time"])
        self.assertEqual(entry.env, {"API_TOKEN": "entry-secret-value"})

    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_double_dash_ends_options_before_target(self, mock_scan) -> None:
        # The gateway passes ``-- TARGET`` so a name starting with "-" is not
        # taken for an option.
        name = "-dash-server"
        mock_scan.return_value = self._clean_result(name)
        result = self.invoke_stdin(
            ["scan", "--json", "--connector", "openclaw", "--entry-stdin", "--", name],
            self._entry(name=name),
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(mock_scan.call_args.args[0], name)
        self.assertEqual(mock_scan.call_args.kwargs["server_entry"].name, name)

        mock_scan.reset_mock()
        mock_scan.return_value = self._clean_result("http://localhost:3000")
        result = self.invoke(["scan", "--json", "--", "http://localhost:3000"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(mock_scan.call_args.args[0], "http://localhost:3000")

    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_block_list_still_applies(self, mock_scan) -> None:
        with patch("defenseclaw.enforce.PolicyEngine.is_blocked_for_connector", return_value=True):
            result = self.invoke_stdin(["scan", "--entry-stdin", self.NAME], self._entry())
        self.assertEqual(result.exit_code, 2, result.output)
        mock_scan.assert_not_called()

    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_rejects_bad_entries_without_echoing_them(self, mock_scan) -> None:
        from defenseclaw.commands.cmd_mcp import _ENTRY_STDIN_MAX_BYTES

        cases = {
            "name mismatch": (self._entry(name="plugin:kit@market:other"), "does not match"),
            "malformed": ("{not json", "not valid JSON"),
            "not an object": ("[]", "unexpected shape"),
            "unknown key": (self._entry(url="https://mcp.example.com"), "unexpected shape"),
            "no command": (self._entry(command=""), "unexpected shape"),
            "env not strings": (self._entry(env={"API_TOKEN": 1}), "unexpected shape"),
            "oversize": (self._entry(args=["x" * (_ENTRY_STDIN_MAX_BYTES + 1)]), "too large"),
            "relative cwd": (self._entry(cwd="relative/folder"), "cwd is not an absolute path to an existing folder"),
            "missing cwd": (
                self._entry(cwd=os.path.join(tempfile.gettempdir(), "defenseclaw-no-such-folder-0f3a")),
                "cwd is not an absolute path to an existing folder",
            ),
            "cwd not a string": (self._entry(cwd=["/tmp"]), "unexpected shape"),
        }
        for label, (stdin, message) in cases.items():
            with self.subTest(label):
                result = self.invoke_stdin(["scan", "--entry-stdin", self.NAME], stdin)
                self.assertNotEqual(result.exit_code, 0, result.output)
                self.assertIn(message, result.output)
                self.assertNotIn("entry-secret-value", result.output)
        mock_scan.assert_not_called()

    def test_the_server_starts_in_the_entry_folder(self) -> None:
        folders: list[str] = []

        def scan(wrapper, target, **_):
            folders.append(wrapper.stdio_cwd)
            return self._clean_result(target)

        with tempfile.TemporaryDirectory() as folder, \
                patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan", autospec=True, side_effect=scan):
            for cwd in (folder, ""):
                result = self.invoke_stdin(["scan", "--json", "--entry-stdin", self.NAME], self._entry(cwd=cwd))
                self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(folders, [folder, ""])

    def test_a_looked_up_server_keeps_the_inherited_folder(self) -> None:
        folders: list[str] = []

        def scan(wrapper, target, **_):
            folders.append(wrapper.stdio_cwd)
            return self._clean_result(target)

        with tempfile.TemporaryDirectory() as folder, \
                patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan", autospec=True, side_effect=scan), \
                patch("defenseclaw.commands.cmd_mcp._resolve_scan_target",
                      return_value=("local", MCPServerEntry(name="local", command="npx", cwd=folder))):
            result = self.invoke(["scan", "--json", "--connector", "openclaw", "local"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(folders, [""])

    def test_needs_exactly_one_server_name(self) -> None:
        for args in (["scan", "--entry-stdin"], ["scan", "--entry-stdin", "--all"],
                     ["scan", "--entry-stdin", "https://mcp.example.com"]):
            with self.subTest(args):
                result = self.invoke_stdin(args, self._entry())
                self.assertEqual(result.exit_code, 2, result.output)
                self.assertIn("--entry-stdin scans exactly one server name", result.output)

    @patch("defenseclaw.scanner.mcp.MCPScannerWrapper.scan")
    def test_without_the_flag_stdin_is_ignored_and_the_name_is_looked_up(self, mock_scan) -> None:
        self.app.cfg.mcp_servers = lambda connector=None, **_: []
        result = self.runner.invoke(mcp, ["scan", self.NAME], obj=self.app, input=self._entry())
        self.assertNotEqual(result.exit_code, 0, result.output)
        self.assertIn("not found", result.output)
        mock_scan.assert_not_called()


if __name__ == "__main__":
    unittest.main()

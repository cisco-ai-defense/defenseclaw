# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""``defenseclaw status`` multi-connector "Agents" roster.

``_print_agents`` is config-derived (``active_connectors()`` +
``GuardrailConfig.effective_mode``) so it renders whether or not the sidecar
is running. The standalone ``Connectors:`` row was folded into a single
``Agents`` section. These tests pin:

* One line per connector with its effective mode under a single ``Agents``
  header, for ANY connector count — a single-connector install renders the
  same section (one row), not a separate legacy ``Agent:`` block.
* Called with no bound health snapshot (config-only), the roster lists
  connectors + mode without live counters.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import click
import pytest
from click.testing import CliRunner
from defenseclaw.commands import cmd_status
from defenseclaw.commands.cmd_doctor import _managed_gateway_listener_evidence as _native_listener_evidence
from defenseclaw.commands.cmd_status import _print_agents
from defenseclaw.commands.cmd_status import status as status_cmd
from defenseclaw.config import AIDiscoveryConfig, ApplicationProtectionConfig, GuardrailConfig

from tests.helpers import cleanup_app, make_app_context


def _cfg(actives, *, modes=None, disabled=None):
    modes = modes or {}
    disabled = set(disabled or ())
    cfg = MagicMock()
    cfg.active_connectors.return_value = list(actives)
    cfg.guardrail.effective_mode.side_effect = lambda c: modes.get(c, "observe")
    cfg.guardrail.effective_enabled.side_effect = lambda c: c not in disabled
    cfg.application_protection = ApplicationProtectionConfig()
    cfg.ai_discovery = AIDiscoveryConfig()
    cfg.data_dir = ""
    return cfg


def test_json_roster_carries_healthy_manual_hook_state():
    cfg = _cfg(["codex", "hermes"])
    health = {"connectors": [
        {"name": "codex", "state": "running", "source": "manual"},
        {"name": "hermes", "state": "running", "source": "manual"},
    ]}
    with patch.object(cmd_status, "_agent_missing", return_value=False):
        rows = cmd_status._connector_roster(cfg, health)
    assert {row["name"]: row.get("state") for row in rows} == {
        "codex": "running", "hermes": "running"
    }


def test_json_roster_preserves_disabled_manual_state_even_with_stale_health():
    cfg = _cfg(["codex"], disabled={"codex"})
    health = {"connectors": [{"name": "codex", "state": "running", "source": "manual"}]}
    with patch.object(cmd_status, "_agent_missing", return_value=False):
        rows = cmd_status._connector_roster(cfg, health)
    assert rows[0]["enabled"] is False
    assert rows[0]["state"] == "disabled"


def test_running_cursor_json_reports_version_from_gateway_lock(tmp_path):
    cfg = _cfg(["cursor"], modes={"cursor": "action"})
    cfg.data_dir = str(tmp_path)
    (tmp_path / "hook_contract_lock.json").write_text(json.dumps({
        "connectors": {"cursor": {
            "contract_id": "cursor-hooks-v1",
            "raw_agent_version": "2026.10.01-14929f9",
        }}
    }), encoding="utf-8")
    health = {"connectors": [{"name": "cursor", "state": "running", "source": "manual"}]}
    with patch.object(cmd_status, "_agent_missing", return_value=False):
        rows = cmd_status._connector_roster(cfg, health)
    assert rows[0]["agent_version"] == "2026.10.01-14929f9"


def _render(cfg) -> str:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        # No bound health snapshot → config-only roster.
        _print_agents(cfg)
    return buf.getvalue()


class TestPrintAgentsRoster(unittest.TestCase):
    def test_guardrail_off_lists_no_connector_as_active(self):
        # GAP-1312: the default uninstall turns the guardrail off; the gateway
        # then tears every connector down, so none of them is active.
        cfg = _cfg(["claudecode", "codex"], modes={"claudecode": "action", "codex": "action"})
        cfg.guardrail.enabled = False
        out = _render(cfg)
        self.assertIn("2 configured, guardrail off", out)
        self.assertNotIn("active", out)
        self.assertEqual(out.count("DISABLED"), 2)
        self.assertIn("defenseclaw setup guardrail", out)

    def test_single_connector_uses_same_roster(self):
        # Uniform UX: a single-connector install renders the SAME "Agents"
        # section as a fan-out install (one row), not a special "Agent:" block.
        out = _render(_cfg(["codex"], modes={"codex": "action"}))
        self.assertIn("Agents", out)
        self.assertIn("1 active", out)
        self.assertIn("Codex (codex)", out)
        self.assertIn("mode=action", out)

    def test_roster_reports_effective_fail_mode_and_provenance(self):
        report = {
            "effective": "open",
            "provenance": "hook-script",
            "note": "observe mode keeps hooks fail-open; guardrail.hook_fail_mode=closed applies in action mode",
        }
        with patch.object(cmd_status, "_effective_status_fail_mode", return_value=report):
            out = _render(_cfg(["codex"], modes={"codex": "action"}))

        self.assertIn("fail-mode=open (observe mode keeps hooks fail-open; guardrail.hook_fail_mode=closed", out)
        self.assertIn("provenance=hook-script", out)

    def test_zero_connectors_shows_no_active(self):
        out = _render(_cfg([]))
        self.assertIn("Agents", out)
        self.assertIn("no active connector", out)

    def test_multi_lists_each_connector_with_mode(self):
        out = _render(_cfg(["codex", "cursor"], modes={"codex": "observe", "cursor": "action"}))
        # The section is now labeled "Agents", not "Connectors".
        self.assertIn("Agents", out)
        self.assertNotIn("Connectors", out)
        self.assertIn("2 active", out)
        self.assertIn("Codex (codex)", out)
        self.assertIn("mode=observe", out)
        self.assertIn("Cursor (cursor)", out)
        self.assertIn("mode=action", out)

    def test_blank_connector_names_filtered(self):
        out = _render(_cfg(["codex", "", "cursor"]))
        # The empty entry is dropped, leaving two real connectors.
        self.assertIn("2 active", out)

    def test_effective_mode_exception_falls_back_to_placeholder(self):
        cfg = _cfg(["codex", "cursor"])
        cfg.guardrail.effective_mode.side_effect = RuntimeError("boom")
        out = _render(cfg)
        # The helper must not raise; it renders a placeholder mode.
        self.assertIn("mode=?", out)

    def test_disabled_connector_marked_and_excluded_from_active_count(self):
        # ``guardrail disable --connector codex`` sets enabled=false; the roster
        # must (a) count only the still-enforcing connector as active and report
        # the disabled one separately, and (b) mark it DISABLED rather than
        # letting it read like a connector the sidecar merely hasn't surfaced.
        out = _render(
            _cfg(
                ["codex", "cursor"],
                modes={"codex": "action", "cursor": "action"},
                disabled={"codex"},
            )
        )
        self.assertIn("1 active", out)
        self.assertIn("1 disabled", out)
        self.assertIn("DISABLED", out)
        self.assertIn("Codex (codex)", out)


def _render_live(cfg, health: dict) -> str:
    """Render the real connector parsing path against bound health."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        cmd_status._print_agents(cfg, health=health)
    return buf.getvalue()


def test_refused_scoped_hook_credential_degrades_only_its_connector(tmp_path):
    # GAP-0821: the gateway rejects a well-formed Claude token at POSIX 0640
    # (or untrusted Windows custody), even while /status says running.
    from defenseclaw import hook_integrity
    from defenseclaw.commands import cmd_doctor

    hooks = tmp_path / "hooks"
    hooks.mkdir()
    token = hooks / ".hook-claudecode.token"
    token.write_text("a" * 64 + "\n", encoding="ascii")
    cfg = _cfg(["claudecode", "codex"], modes={"claudecode": "action", "codex": "action"})
    cfg.data_dir = str(tmp_path)
    health = {"connectors": [
        {"name": "claudecode", "state": "running", "source": "manual"},
        {"name": "codex", "state": "running", "source": "manual"},
    ]}
    trust = type("Trust", (), {"trusted": True})()
    fault = True

    def gateway_verdict(*_args, **_kwargs):
        if os.name != "nt":
            assert token.stat().st_mode & 0o777 == (0o640 if fault else 0o600)
        return (401 if fault else 405, "")

    with (
        patch.object(cmd_doctor, "_trusted_gateway_listener", return_value=trust),
        patch.object(cmd_doctor, "_http_probe", side_effect=gateway_verdict) as probe,
        # The hook credential is under test. On Windows status also asks Doctor's
        # native registration check (rel-1-0-2 GAP-0645), which has its own tests;
        # this fixture has no ~/.claude/settings.json, so it reads healthy here.
        patch.object(hook_integrity, "_windows_native_problem", return_value=None),
    ):
        if os.name != "nt":
            token.chmod(0o640)
        out = _render_live(cfg, health)
        rows = {row["name"]: row for row in cmd_status._connector_roster(cfg, health)}
        claude = out.split("Claude Code (claudecode)", 1)[1].split("Codex (codex)", 1)[0]
        assert "DEGRADED" in claude and "hook credential" in claude
        assert "DEGRADED" not in out.split("Codex (codex)", 1)[1]
        assert rows["claudecode"]["state"] == "degraded"
        assert "hook credential" in rows["claudecode"]["runtime_detail"]
        assert rows["codex"]["state"] == "running"
        assert probe.call_count == 2

        fault = False
        if os.name != "nt":
            token.chmod(0o600)
        out = _render_live(cfg, health)
        rows = {row["name"]: row for row in cmd_status._connector_roster(cfg, health)}
        assert "DEGRADED" not in out
        assert rows["claudecode"]["state"] == "running"


@contextlib.contextmanager
def _owned_status_endpoint(
    runtime_data_dir: str,
    health: dict,
    expected_token: str,
    *,
    runtime_pid: object = 4242,
):
    """Serve a disposable loopback status/health endpoint owned by this test."""
    seen_paths: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - stdlib handler contract
            seen_paths.append(self.path)
            if self.path == "/status":
                if self.headers.get("Authorization") == f"Bearer {expected_token}":
                    payload = {
                        "runtime": {"pid": runtime_pid, "data_dir": runtime_data_dir},
                        "health": health,
                    }
                    status = 200
                else:
                    payload = {"error": "unauthorized"}
                    status = 401
            elif self.path == "/health":
                payload = health
                status = 200
            else:
                payload = {"error": "not found"}
                status = 404
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port, seen_paths
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class TestPrintAgentsLiveCounters(unittest.TestCase):
    """With bound ``connectors[]`` health present, every active agent renders its
    own live counters — there is no privileged "primary" tally."""

    def test_cursor_disclosure_has_enabled_disabled_and_config_live_parity(self):
        disclosure = "(overrides by Enterprise, Team or Project hooks can't be detected)"
        live_health = {
            "connectors": [
                {"name": "codex", "state": "running"},
                {"name": "cursor", "state": "running"},
            ]
        }

        for enabled in (True, False):
            for health in (None, live_health):
                with self.subTest(enabled=enabled, live=health is not None):
                    disabled = set() if enabled else {"cursor"}
                    cfg = _cfg(["codex", "cursor"], disabled=disabled)
                    out = _render(cfg) if health is None else _render_live(cfg, health)
                    cursor_row = next(line for line in out.splitlines() if "Cursor (cursor)" in line)
                    codex_row = next(line for line in out.splitlines() if "Codex (codex)" in line)

                    self.assertIn(disclosure, cursor_row)
                    self.assertNotIn("Project hooks", codex_row)
                    if enabled:
                        self.assertNotIn("DISABLED", cursor_row)
                        if health is not None:
                            self.assertIn("RUNNING", cursor_row)
                    else:
                        self.assertIn("DISABLED", cursor_row)
                        self.assertNotIn("RUNNING", cursor_row)

    def test_each_connector_renders_its_own_counters(self):
        health = {
            "connectors": [
                {"name": "codex", "state": "running", "requests": 5, "tool_blocks": 2},
                {"name": "cursor", "state": "running", "requests": 9, "tool_blocks": 1},
            ]
        }
        cfg = _cfg(["codex", "cursor"], modes={"codex": "observe", "cursor": "action"})
        out = _render_live(cfg, health)
        # Distinct per-connector tallies (not a single shared/global number).
        self.assertIn("requests: 5", out)
        self.assertIn("requests: 9", out)
        self.assertIn("tool blocks: 2", out)
        self.assertIn("tool blocks: 1", out)

    def test_connector_without_health_entry_falls_back_to_config_line(self):
        # Only codex has a live entry; cursor must still appear (config-only).
        health = {"connectors": [{"name": "codex", "state": "running", "requests": 3}]}
        cfg = _cfg(["codex", "cursor"])
        out = _render_live(cfg, health)
        self.assertIn("requests: 3", out)
        self.assertIn("Cursor (cursor)", out)

    def test_old_gateway_singular_connector_is_folded_in(self):
        # Pre-multi gateway reports only the singular `connector`; it still gets
        # counters via the fallback in _fetch_health_connectors.
        health = {"connector": {"name": "codex", "state": "running", "requests": 7}}
        cfg = _cfg(["codex", "cursor"])
        out = _render_live(cfg, health)
        self.assertIn("requests: 7", out)

    def test_automatic_connector_from_health_is_listed_with_source(self):
        health = {
            "connectors": [
                {"name": "codex", "state": "running", "source": "automatic", "requests": 2},
            ]
        }
        cfg = _cfg([])
        out = _render_live(cfg, health)
        self.assertIn("Agents", out)
        self.assertIn("Codex (codex)", out)
        self.assertIn("source=automatic", out)
        self.assertIn("requests: 2", out)



    def test_opencode_running_requires_fresh_current_generation_heartbeat(self):
        now = datetime.now(timezone.utc)
        health = {
            "started_at": (now - timedelta(hours=1)).isoformat(),
            "connectors": [
                {
                    "name": "opencode",
                    "state": "running",
                    "source": "manual",
                    "load_heartbeat_at": (now - timedelta(minutes=1)).isoformat(),
                }
            ],
        }
        out = _render_live(_cfg(["opencode"]), health)

        self.assertIn("RUNNING", out)
        self.assertIn("authenticated load heartbeat is fresh", out)

    def test_opencode_stale_heartbeat_is_degraded_without_guessing_pure(self):
        now = datetime.now(timezone.utc)
        health = {
            "started_at": (now - timedelta(hours=1)).isoformat(),
            "connectors": [
                {
                    "name": "opencode",
                    "state": "running",
                    "source": "manual",
                    "load_heartbeat_at": (now - timedelta(minutes=16)).isoformat(),
                }
            ],
        }
        out = _render_live(_cfg(["opencode"]), health)

        self.assertIn("DEGRADED", out)
        self.assertNotIn("RUNNING", out)
        self.assertIn("stale", out)
        self.assertNotIn("--pure", out)

    def test_opencode_noncanonical_registration_sources_are_degraded(self):
        now = datetime.now(timezone.utc)
        for source in ("MANUAL", "Automatic", " manual", "automatic ", 7):
            health = {
                "started_at": (now - timedelta(hours=1)).isoformat(),
                "connectors": [
                    {
                        "name": "opencode",
                        "state": "running",
                        "source": source,
                        "load_heartbeat_at": (now - timedelta(minutes=1)).isoformat(),
                    }
                ],
            }
            with self.subTest(source=source):
                out = _render_live(_cfg(["opencode"]), health)
                self.assertIn("DEGRADED", out)
                self.assertNotIn("RUNNING", out)
                self.assertIn("manual or automatic OpenCode registration", out)

    def test_opencode_gateway_unavailable_is_explicitly_degraded(self):
        out = _render(_cfg(["opencode"]))

        self.assertIn("DEGRADED", out)
        self.assertIn("authenticated gateway status is unavailable", out)
        self.assertNotIn("--pure", out)


class TestOpenCodeRuntimeTruth(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 8, 4, 12, 0, tzinfo=timezone.utc)
        self.started = self.now - timedelta(hours=1)

    def _state(
        self,
        heartbeat: object,
        *,
        state: str = "running",
        source: object = "manual",
    ) -> tuple[str, str]:
        return cmd_status._opencode_runtime_truth(
            {
                "name": "opencode",
                "state": state,
                "source": source,
                "load_heartbeat_at": heartbeat,
            },
            gateway_started_at=self.started.isoformat(),
            now=self.now,
        )

    def test_manual_and_automatic_registration_with_fresh_heartbeat_are_healthy(self):
        for source in ("manual", "automatic"):
            with self.subTest(source=source):
                state, detail = self._state(self.now.isoformat(), source=source)
                self.assertEqual(state, "running")
                self.assertIn("authenticated load heartbeat is fresh", detail)

    def test_source_must_be_an_exact_gateway_registration_literal(self):
        for source in (
            "",
            "discovered",
            "operator",
            "MANUAL",
            "Automatic",
            " manual",
            "manual ",
            "\tautomatic",
            "automatic\n",
            7,
            None,
        ):
            with self.subTest(source=source):
                state, detail = self._state(self.now.isoformat(), source=source)
                self.assertEqual(state, "degraded")
                self.assertIn("manual or automatic OpenCode registration", detail)

    def test_missing_heartbeat_is_idle_not_degraded(self):
        state, detail = self._state("")
        self.assertEqual(state, "idle")
        self.assertIn("no authenticated load heartbeat", detail)
        self.assertIn("normal while OpenCode is closed", detail)

    def test_malformed_and_stale_are_unverified(self):
        for heartbeat, reason in (
            ("not-a-timestamp", "malformed"),
            ((self.now - timedelta(minutes=16)).isoformat(), "stale"),
        ):
            with self.subTest(heartbeat=heartbeat):
                state, detail = self._state(heartbeat)
                self.assertEqual(state, "degraded")
                self.assertIn(reason, detail)
                self.assertNotIn("pure", detail.lower())

    def test_heartbeat_must_belong_to_current_gateway_generation(self):
        state, detail = self._state((self.started - timedelta(seconds=1)).isoformat())

        self.assertEqual(state, "degraded")
        self.assertIn("predates the current gateway generation", detail)

    def test_heartbeat_freshness_and_clock_skew_boundaries_are_inclusive(self):
        # The plugin has no periodic timer: after exactly fifteen idle minutes
        # the last authenticated load remains within the operator-evidence
        # window, then becomes unverified immediately beyond that boundary.
        state, _detail = self._state((self.now - timedelta(minutes=15)).isoformat())
        self.assertEqual(state, "running")
        state, detail = self._state((self.now - timedelta(minutes=15, microseconds=1)).isoformat())
        self.assertEqual(state, "degraded")
        self.assertIn("stale", detail)

        state, _detail = self._state((self.now + timedelta(minutes=5)).isoformat())
        self.assertEqual(state, "running")
        state, detail = self._state((self.now + timedelta(minutes=5, microseconds=1)).isoformat())
        self.assertEqual(state, "degraded")
        self.assertIn("ahead of the local clock", detail)

    def test_terminal_client_states_remain_terminal_not_pure_or_drifted(self):
        for terminal in ("stopped", "offline", "down", "disabled"):
            with self.subTest(state=terminal):
                state, detail = self._state("", state=terminal, source="")
                self.assertEqual(state, terminal)
                self.assertIn(f"reports {terminal}", detail)
                self.assertNotIn("pure", detail.lower())
                self.assertNotIn("drift", detail.lower())

    def test_gateway_unavailable_overrides_cached_running_state(self):
        state, detail = cmd_status._opencode_runtime_truth(
            {
                "name": "opencode",
                "state": "running",
                "source": "manual",
                "load_heartbeat_at": self.now.isoformat(),
            },
            gateway_started_at=self.started.isoformat(),
            gateway_available=False,
            now=self.now,
        )

        self.assertEqual(state, "degraded")
        self.assertIn("gateway status is unavailable", detail)




class TestStatusRuntimeProcessIdentity(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = MagicMock()
        self.cfg.data_dir = os.path.abspath("D:/status-runtime-fixture")

    def _fetch(self, runtime_pid: object, *, trusted_pid: int = 4242) -> dict | None:
        health = {"started_at": "2026-08-04T11:00:00Z", "connectors": []}
        client = MagicMock()
        client.status.return_value = {
            "runtime": {"pid": runtime_pid, "data_dir": self.cfg.data_dir},
            "health": health,
        }
        with patch(
            "defenseclaw.commands.cmd_doctor._trusted_gateway_listener",
            return_value=MagicMock(trusted=True, pid=trusted_pid, detail=""),
        ):
            return cmd_status._fetch_runtime_bound_health(client, self.cfg)

    def test_correct_verified_listener_pid_accepts_authenticated_health(self):
        self.assertIsNotNone(self._fetch(4242))

    def test_noncanonical_wrong_and_foreign_same_home_pid_are_unavailable(self):
        for runtime_pid in (
            4242.9,
            4242.0,
            True,
            None,
            {},
            [],
            "not-a-pid",
            0,
            -1,
            "4242",
            "004242",
            "+4242",
            " 4242 ",
            4241,
            9999,
        ):
            with self.subTest(runtime_pid=runtime_pid):
                self.assertIsNone(self._fetch(runtime_pid))

    def test_unverified_listener_is_rejected_before_authenticated_request(self):
        client = MagicMock()
        with patch(
            "defenseclaw.commands.cmd_doctor._trusted_gateway_listener",
            return_value=MagicMock(trusted=False, pid=0, detail="foreign listener"),
        ):
            self.assertIsNone(cmd_status._fetch_runtime_bound_health(client, self.cfg))
        client.status.assert_not_called()


class TestApplicationProtectionStatus(unittest.TestCase):
    def test_loads_persisted_state_when_sidecar_down(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            state_path = os.path.join(td, "application_protection_state.json")
            with open(state_path, "w") as f:
                json.dump(
                    {
                        "enabled": True,
                        "discovered": [{"connector": "codex", "confidence": 0.93}],
                        "active": [{"connector": "codex", "source": "automatic"}],
                        "skipped": [{"connector": "openclaw", "reason": "proxy_connector_setup_only"}],
                        "last_activation_errors": {"cursor": "setup failed"},
                    },
                    f,
                )
            cfg = _cfg([])
            cfg.data_dir = td
            cfg.guardrail = GuardrailConfig()
            cfg.application_protection = ApplicationProtectionConfig()

            state = cmd_status._application_protection_status(cfg)
            self.assertTrue(state["enabled"])
            self.assertEqual(state["active"][0]["connector"], "codex")
            self.assertEqual(state["skipped"][0]["reason"], "proxy_connector_setup_only")
            self.assertEqual(state["last_activation_errors"]["cursor"], "setup failed")
            self.assertEqual(state["guardrail_mode"], "observe")
            self.assertEqual(state["asset_policy_mode"], "observe")
            self.assertFalse(state["require_trusted_binary_paths"])

    def test_live_health_details_override_persisted_state(self):
        cfg = _cfg([])
        cfg.guardrail = GuardrailConfig()
        cfg.application_protection = ApplicationProtectionConfig()
        health = {
            "application_protection": {
                "state": "running",
                "details": {
                    "enabled": True,
                    "active": [{"connector": "cursor", "source": "automatic"}],
                    "skipped": [{"connector": "openclaw", "reason": "proxy_connector_setup_only"}],
                    "last_errors": {"codex": "activation failed"},
                    "guardrail_mode": "action",
                    "asset_policy_mode": "action",
                    "require_trusted_binary_paths": True,
                    "trusted_binary_prefixes": ["/opt/tools"],
                },
            }
        }
        state = cmd_status._application_protection_status(cfg, health=health)
        self.assertEqual(state["health_state"], "running")
        self.assertEqual(state["active"][0]["connector"], "cursor")
        self.assertEqual(state["last_activation_errors"]["codex"], "activation failed")
        self.assertEqual(state["guardrail_mode"], "action")
        self.assertEqual(state["asset_policy_mode"], "action")
        self.assertTrue(state["require_trusted_binary_paths"])
        self.assertEqual(state["trusted_binary_prefixes"], ["/opt/tools"])


class TestHookGuardianStatus(unittest.TestCase):
    def test_loads_persisted_guardian_state(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            state_path = os.path.join(td, "hook_guardian_state.json")
            with open(state_path, "w") as f:
                json.dump(
                    {
                        "version": 1,
                        "updated_at": "2026-06-23T12:00:00Z",
                        "manifest": "/etc/defenseclaw/hook-guardian/targets.yaml",
                        "ok": False,
                        "target_count": 2,
                        "success_count": 1,
                        "failure_count": 1,
                        "results": [
                            {"user": "alice", "connector": "codex", "ok": True},
                            {
                                "user": "bob",
                                "connector": "claudecode",
                                "ok": False,
                                "error": "hook config file missing",
                            },
                        ],
                    },
                    f,
                )
            cfg = _cfg([])
            cfg.data_dir = td

            state = cmd_status._hook_guardian_status(cfg)
            self.assertTrue(state["configured"])
            self.assertFalse(state["ok"])
            self.assertEqual(state["success_count"], 1)
            self.assertEqual(state["failure_count"], 1)
            self.assertEqual(state["results"][1]["connector"], "claudecode")

    def test_unconfigured_guardian_state_is_explicit(self):
        import shutil
        import tempfile

        cfg = _cfg([])
        cfg.data_dir = tempfile.mkdtemp()
        try:
            state = cmd_status._hook_guardian_status(cfg)
            self.assertFalse(state["configured"])
            self.assertTrue(state["state_file"].endswith("hook_guardian_state.json"))
        finally:
            shutil.rmtree(cfg.data_dir, ignore_errors=True)


class TestStatusDbErrorSurfacing(unittest.TestCase):
    """SU-05: an audit-DB read error must surface in the Enforcement + Activity
    sections, never silently drop them."""

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def _invoke(self):
        runner = CliRunner()
        with patch.object(cmd_status, "_fetch_runtime_bound_health", return_value=None):
            return runner.invoke(status_cmd, [], obj=self.app, catch_exceptions=False)

    def test_db_error_surfaces_and_stays_exit_zero(self):
        self.app.store.get_counts = MagicMock(side_effect=RuntimeError("disk I/O error"))
        result = self._invoke()
        self.assertEqual(result.exit_code, 0, msg=result.output)
        # Section headers still render, with a visible error instead of nothing.
        self.assertIn("Enforcement", result.output)
        self.assertIn("Activity", result.output)
        self.assertIn("unavailable", result.output)
        self.assertIn("disk I/O error", result.output)

    def test_alerts_too_slow_to_count_say_so(self):
        # GAP-1149: a 2 GB audit database kept status silent for minutes.
        from defenseclaw.models import Counts

        self.app.store.get_counts = MagicMock(return_value=Counts(alerts=None))
        result = self._invoke()
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("not counted", result.output)
        self.assertIn("defenseclaw alerts", result.output)
        self.assertEqual(
            self.app.store.get_counts.call_args.kwargs,
            {"alert_count_seconds": cmd_status._ALERT_COUNT_SECONDS, "cfg": self.app.cfg},
        )

    def test_healthy_db_shows_counts(self):
        result = self._invoke()
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("Enforcement", result.output)
        self.assertIn("Blocked skills", result.output)
        self.assertNotIn("disk I/O error", result.output)


class TestStatusMovedAuditStore(unittest.TestCase):
    """rel-1-0-3:GAP-0105 and GAP-0106: status said nothing about a corrupt
    store the gateway moved aside, and a file that only had an archive's name
    must not take the archive's place."""

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def _invoke(self):
        with patch.object(cmd_status, "_fetch_runtime_bound_health", return_value=None):
            return CliRunner().invoke(status_cmd, [], obj=self.app, catch_exceptions=False)

    def test_status_names_the_archive_with_the_copy_first_hint(self):
        from defenseclaw.commands import cmd_doctor

        db = str(self.app.cfg.audit_db)
        archive = Path(db + ".corrupt-20261018T021344Z-4bfc16b6-f3ca-490f-98a0-71b4f32de5ce")
        others = [Path(db + ".corrupt-20261018T021344Z"), Path(db + ".corrupt-20261018T021513Z")]
        for path in (archive, Path(str(archive) + "-wal"), Path(str(archive) + "-shm"), *others):
            path.write_bytes(b"x")
        Path(str(archive) + ".carryover.json").write_text(
            '{"carried_over": 0, "error": "file is not a database"}', encoding="utf-8"
        )

        result = self._invoke()

        self.assertEqual(result.exit_code, 0, msg=result.output)
        output = " ".join(click.unstyle(result.output).split())
        self.assertIn(f"moved to {archive} together with its -wal and -shm files on ", output)
        self.assertIn("0 entries were carried over and earlier blocks no longer apply", output)
        self.assertIn(cmd_doctor._archive_recovery_hint(archive), output)
        self.assertIn("write the SQLite header back on the copy, never on the archive", output)
        self.assertNotIn(f"sqlite3 {archive} .recover", output)
        for other in others:
            self.assertNotIn(f"{other} ", output)

    def test_status_is_quiet_without_a_moved_store(self):
        result = self._invoke()
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertNotIn("moved to", result.output)


class TestStatusHeaderAndConfigProblems(unittest.TestCase):
    """GAP-1789 (version, sidecar PID/uptime/API, footer) and GAP-1788."""

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def _invoke(self, args=()):
        with patch.object(cmd_status, "_fetch_runtime_bound_health", return_value=None):
            return CliRunner().invoke(status_cmd, list(args), obj=self.app, catch_exceptions=False)

    def test_sidecar_running_detail(self):
        detail = cmd_status._sidecar_running_detail({"pid": 4242, "uptime_ms": 3_725_000}, "127.0.0.1", 19030)
        self.assertEqual(detail, " (PID 4242, up 1h 2m, API http://127.0.0.1:19030)")
        self.assertEqual(cmd_status._sidecar_running_detail({}, "", 0), "")

    def test_gap0613_status_names_unavailable_admission_connector(self):
        with patch.object(cmd_status, "_status_row") as row:
            cmd_status._print_watch_root_coverage({"watcher": {"details": {
                "watch_roots_unavailable": 1, "admission_scanning_off": ["claudecode"]
            }}})
        self.assertEqual(row.call_args.args[0], "Admission scan")
        self.assertIn("off for claudecode", row.call_args.args[1])

    def test_gap0905_status_names_the_writable_folder_and_the_chmod(self):
        details = {
            "watch_roots_unavailable": 1,
            "admission_scanning_off": ["claudecode"],
            "admission_root_writable_folders": ["/home/u/my dotfiles", "/home/u/shared"],
        }
        with patch.object(cmd_status, "_status_row") as row:
            cmd_status._print_watch_root_coverage({"watcher": {"details": details}})
        text = row.call_args.args[1]
        self.assertIn("off for claudecode", text)
        self.assertIn("'/home/u/my dotfiles', /home/u/shared can be written by another account", text)
        self.assertIn("chmod go-w '/home/u/my dotfiles' /home/u/shared", text)

    def test_gap0905_status_warns_about_a_root_watched_closely(self):
        details = {"admission_root_rescan_folders": ["/home/u/dotfiles"]}
        with patch.object(cmd_status, "_status_row") as row:
            cmd_status._print_watch_root_coverage({"watcher": {"details": details}})
        self.assertEqual(row.call_args.args[0], "Admission scan")
        text = row.call_args.args[1]
        self.assertIn("on, watched closely", text)
        self.assertIn("/home/u/dotfiles is group-writable and pam_group is loaded", text)
        self.assertIn("chmod g-w /home/u/dotfiles", text)
        self.assertNotIn("off", text)

    def test_gap0905_status_names_both_folders_when_one_root_is_off_and_another_is_watched_closely(self):
        details = {
            "watch_roots_unavailable": 1,
            "admission_scanning_off": ["claudecode"],
            "admission_root_writable_folders": ["/home/u/shared-dotfiles"],
            "admission_root_rescan_folders": ["/home/u/dotfiles"],
        }
        with patch.object(cmd_status, "_status_row") as row:
            cmd_status._print_watch_root_coverage({"watcher": {"details": details}})
        text = " ".join(call.args[1] for call in row.call_args_list)
        self.assertIn("chmod go-w /home/u/shared-dotfiles", text)
        self.assertIn("chmod g-w /home/u/dotfiles", text)

    def test_gap0905_status_prints_nothing_for_a_root_without_the_warning(self):
        with patch.object(cmd_status, "_status_row") as row:
            cmd_status._print_watch_root_coverage({"watcher": {"details": {"skill_dirs": 2}}})
        row.assert_not_called()

    def test_gap0905_rescan_hint_ignores_malformed_folder_lists(self):
        for value in (None, "/home/u/x", 7, [], [None, 3, "", "/home/u/x\x1b[31m"]):
            with self.subTest(value=value):
                self.assertEqual(cmd_status._watch_root_rescan_hint({"admission_root_rescan_folders": value}), "")

    def test_gap0905_hint_ignores_malformed_folder_lists(self):
        for value in (None, "/home/u/x", 7, [], [None, 3, "", "/home/u/x\x1b[31m"]):
            with self.subTest(value=value):
                self.assertEqual(cmd_status._watch_root_fix_hint({"admission_root_writable_folders": value}), "")

    def test_header_names_version_and_footer_skips_status_itself(self):
        from defenseclaw import __version__

        result = self._invoke()
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn(f"Version:      {__version__}", result.output)
        self.assertNotIn("Operator overview: defenseclaw status", result.output)

    def test_config_problem_still_renders_and_exits_one(self):
        self.app.config_problems = ["galileo needs GALILEO_API_KEY"]
        result = self._invoke()
        self.assertEqual(result.exit_code, 1, msg=result.output)
        self.assertIn("1 problem(s)", result.output)
        self.assertIn("Sidecar", result.output)
        self.assertIn("not checked while config.yaml is invalid", result.output)
        self.assertNotIn("not running; start it", result.output)
        self.assertNotIn("not enforced while the sidecar is stopped", result.output)
        self.assertIn("Enforcement", result.output)
        as_json = self._invoke(["--json"])
        self.assertEqual(as_json.exit_code, 1, msg=as_json.output)
        self.assertEqual(json.loads(as_json.output)["config_errors"], ["galileo needs GALILEO_API_KEY"])

    def test_config_problem_is_not_repeated_by_the_observability_section(self):
        # GAP-1995: the loader's raw diagnostic repeated the config check's
        # remedy under Observability.
        self.app.config_problems = ["line 25: galileo needs GALILEO_API_KEY"]
        raw = RuntimeError("config.yaml:25:11: [config_semantic_invalid] $.observability.destinations[0]")
        with patch("defenseclaw.observability.v8_status.inspect_v8_operator_status", side_effect=raw):
            result = self._invoke()
        self.assertEqual(result.exit_code, 1, msg=result.output)
        self.assertIn("destination plan unavailable: the config has a problem, listed above", result.output)
        self.assertNotIn("config_semantic_invalid", result.output)
        self.assertNotIn("canonical v8", result.output)


class TestStatusJson(unittest.TestCase):
    """SU-13: ``status --json`` emits a machine-readable document."""

    def setUp(self):
        self.app, self.tmp_dir, self.db_path = make_app_context()
        # Keep unit status tests config-only; runtime provenance has a dedicated
        # disposable-state test in test_fail_mode_runtime.py.
        self.app.cfg.data_dir = ""
        from defenseclaw.config import PerConnectorGuardrailConfig

        gc = self.app.cfg.guardrail
        gc.enabled = True
        gc.connector = "codex"
        gc.connectors = {
            "codex": PerConnectorGuardrailConfig(mode="action"),
            "hermes": PerConnectorGuardrailConfig(mode="observe"),
        }

    def tearDown(self):
        cleanup_app(self.app, self.db_path, self.tmp_dir)

    def _invoke_json(self):
        runner = CliRunner()
        with patch.object(cmd_status, "_fetch_runtime_bound_health", return_value=None):
            return runner.invoke(status_cmd, ["--json"], obj=self.app, catch_exceptions=False)

    def test_json_is_valid_and_has_core_keys(self):
        managed_config = os.path.join(self.tmp_dir, "managed-config.yaml")
        self.app.cfg.deployment_mode = "managed_enterprise"
        with patch.dict(os.environ, {"DEFENSECLAW_CONFIG": managed_config}):
            result = self._invoke_json()
        self.assertEqual(result.exit_code, 0, msg=result.output)
        doc = json.loads(result.output)
        for key in (
            "environment",
            "scanners",
            "enforcement",
            "activity",
            "connectors",
            "sidecar",
            "native_otlp_delivery",
        ):
            self.assertIn(key, doc)
        self.assertFalse(doc["sidecar"]["running"])
        self.assertIs(doc["sidecar"]["running"], False)
        self.assertIn("no gateway process or API listener", doc["sidecar"]["reason"])
        self.assertEqual(doc["application_protection"]["guardrail_mode"], "observe")
        self.assertFalse(doc["application_protection"]["require_trusted_binary_paths"])
        self.assertEqual(doc["deployment_mode"], "managed_enterprise")
        self.assertEqual(doc["config"], managed_config)
        delivery = json.dumps(doc["native_otlp_delivery"], sort_keys=True)
        self.assertNotIn(self.tmp_dir, delivery)
        self.assertNotIn("token", delivery.lower())

    def test_json_names_a_peer_holding_the_gateway_port(self):
        self.app.cfg.gateway.api_port = 19081
        with patch("defenseclaw.commands.cmd_doctor._foreign_gateway_port_holder", return_value="a process of another account"):
            result = self._invoke_json()
        self.assertEqual(result.exit_code, 0, msg=result.output)
        sidecar = json.loads(result.output)["sidecar"]
        self.assertIsNone(sidecar["running"])
        self.assertIn("port 19081 is held by a process of another account", sidecar["reason"])

    def test_text_and_json_name_this_homes_root_gateway(self):
        from defenseclaw.commands.cmd_doctor import ROOT_GATEWAY_REASON

        with (
            patch.object(cmd_status, "_fetch_runtime_bound_health", return_value=None),
            patch("defenseclaw.commands.cmd_doctor._foreign_gateway_port_holder", return_value=ROOT_GATEWAY_REASON),
        ):
            as_json = CliRunner().invoke(status_cmd, ["--json"], obj=self.app, catch_exceptions=False)
            as_text = CliRunner().invoke(status_cmd, [], obj=self.app, catch_exceptions=False)
        self.assertEqual(as_json.exit_code, 0, as_json.output)
        self.assertEqual(as_text.exit_code, 0, as_text.output)
        reason = json.loads(as_json.output)["sidecar"]["reason"]
        for shown in (reason, as_text.output):
            self.assertIn(ROOT_GATEWAY_REASON, shown)
            if sys.platform.startswith("win"):
                # GAP-0747: the Windows remedy is an elevated PowerShell prompt, never sudo.
                self.assertIn("elevated PowerShell prompt", shown)
                self.assertNotIn("sudo", shown)
            else:
                self.assertIn("sudo env DEFENSECLAW_HOME=", shown)
            self.assertNotIn("--api-port", shown)

    def test_json_roster_has_per_connector_mode(self):
        result = self._invoke_json()
        doc = json.loads(result.output)
        by_name = {c["name"]: c for c in doc["connectors"]}
        self.assertEqual(by_name["codex"]["mode"], "action")
        self.assertEqual(by_name["hermes"]["mode"], "observe")
        self.assertTrue(by_name["codex"]["enabled"])

    def test_json_cursor_disclosure_has_enabled_disabled_parity(self):
        from defenseclaw.config import PerConnectorGuardrailConfig

        expected = {
            "status": "unavailable",
            "conflict_inferred": False,
        }
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self.app.cfg.guardrail.connectors["cursor"] = PerConnectorGuardrailConfig(
                    mode="action",
                    enabled=enabled,
                )
                result = self._invoke_json()
                self.assertEqual(result.exit_code, 0, msg=result.output)
                by_name = {row["name"]: row for row in json.loads(result.output)["connectors"]}

                self.assertEqual(by_name["cursor"]["enabled"], enabled)
                self.assertEqual(by_name["cursor"]["priority_conflict_detection"], expected)
                self.assertNotIn("priority_conflict_detection", by_name["codex"])
                self.assertNotIn("priority_conflict_detection", by_name["hermes"])

    def test_json_roster_reports_canonical_fail_mode_projection(self):
        report = {
            "effective": "closed",
            "provenance": "windows-sidecar",
            "configured": "open",
            "desired": "open",
            "runtime": "closed",
            "current": False,
            "drift": ["windows-sidecar-closed"],
            "sources": [],
        }
        with patch.object(cmd_status, "_effective_status_fail_mode", return_value=report):
            result = self._invoke_json()

        doc = json.loads(result.output)
        by_name = {c["name"]: c for c in doc["connectors"]}
        self.assertEqual(by_name["codex"]["fail_mode"], report)

    def test_json_invalid_config_does_not_query_runtime(self):
        self.app.config_problems = ["invalid config.yaml"]
        health = {"policy": {"effective_digest": "runtime-only-digest"}}
        with patch.object(cmd_status, "_fetch_runtime_bound_health", return_value=health) as fetch:
            result = CliRunner().invoke(status_cmd, ["--json"], obj=self.app, catch_exceptions=False)

        self.assertEqual(result.exit_code, 1, msg=result.output)
        fetch.assert_not_called()
        doc = json.loads(result.output)
        self.assertIsNone(doc["sidecar"]["running"])
        self.assertNotIn("policy", doc)

    def test_json_does_not_report_a_live_gateway_stopped_when_status_is_unreadable(self):
        with (
            patch.object(cmd_status, "_fetch_runtime_bound_health", return_value=None),
            patch.object(cmd_status, "_live_gateway_pid", return_value=4242),
            patch.object(cmd_status, "_status_refused_detail", return_value="the gateway token was rejected"),
            patch("defenseclaw.commands.cmd_doctor._foreign_gateway_port_holder", return_value=""),
        ):
            result = CliRunner().invoke(status_cmd, ["--json"], obj=self.app, catch_exceptions=False)

        self.assertEqual(result.exit_code, 0, msg=result.output)
        sidecar = json.loads(result.output)["sidecar"]
        self.assertIsNone(sidecar["running"])
        self.assertIn("token was rejected", sidecar["reason"])

    def test_json_sidecar_names_foreign_port_holder_without_claiming_gateway_stopped(self):
        with (
            patch.object(cmd_status, "_fetch_runtime_bound_health", return_value=None),
            patch.object(cmd_status, "_live_gateway_pid", return_value=0),
            patch("defenseclaw.commands.cmd_doctor._foreign_gateway_port_holder", return_value="PID 4343 (python3)"),
        ):
            result = CliRunner().invoke(status_cmd, ["--json"], obj=self.app, catch_exceptions=False)

        self.assertEqual(result.exit_code, 0, msg=result.output)
        sidecar = json.loads(result.output)["sidecar"]
        self.assertIsNone(sidecar["running"])
        self.assertIn("port", sidecar["reason"])
        self.assertIn("PID 4343 (python3)", sidecar["reason"])

    def test_json_does_not_report_stopped_when_listener_probe_fails(self):
        with (
            patch.object(cmd_status, "_fetch_runtime_bound_health", return_value=None),
            patch.object(cmd_status, "_live_gateway_pid", return_value=0),
            patch("defenseclaw.commands.cmd_doctor._foreign_gateway_port_holder", return_value=""),
            patch(
                "defenseclaw.commands.cmd_doctor._managed_gateway_listener_evidence",
                return_value=MagicMock(status="unavailable", pid=0, reason="listener probe failed"),
            ),
        ):
            result = CliRunner().invoke(status_cmd, ["--json"], obj=self.app, catch_exceptions=False)
            human = CliRunner().invoke(status_cmd, [], obj=self.app, catch_exceptions=False)

        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertEqual(human.exit_code, 0, msg=human.output)
        sidecar = json.loads(result.output)["sidecar"]
        self.assertIsNone(sidecar["running"])
        self.assertIn("listener probe failed", sidecar["reason"])
        self.assertIn("listener probe failed", human.output)
        self.assertNotIn("not running; start it", human.output)

        from defenseclaw.commands import cmd_doctor

        native = MagicMock(status="unavailable", reason="Linux listener table unreadable")
        with (
            patch.object(cmd_doctor, "_linux_gateway_listener_evidence", return_value=native),
            patch.object(cmd_doctor, "_lsof_gateway_listener_evidence", return_value=MagicMock(status="missing")),
        ):
            self.assertIs(
                _native_listener_evidence(self.app.cfg.gateway.api_port, platform_name="linux"),
                native,
            )

    def test_status_does_not_call_a_hidden_macos_listener_stopped(self):
        with (
            patch.object(cmd_status, "sys", SimpleNamespace(platform="darwin"), create=True),
            patch.object(cmd_status, "_fetch_runtime_bound_health", return_value=None),
            patch.object(cmd_status, "_live_gateway_pid", return_value=0),
            patch("defenseclaw.commands.cmd_doctor._foreign_gateway_port_holder", return_value=""),
            patch(
                "defenseclaw.commands.cmd_doctor._managed_gateway_listener_evidence",
                return_value=MagicMock(status="missing", pid=0, reason="no visible listener"),
            ),
            patch.object(cmd_status, "socket", create=True) as status_socket,
        ):
            connect = status_socket.create_connection
            runner = CliRunner()
            as_json = runner.invoke(status_cmd, ["--json"], obj=self.app, catch_exceptions=False)
            as_text = runner.invoke(status_cmd, [], obj=self.app, catch_exceptions=False)

            self.assertEqual(as_json.exit_code, 0, msg=as_json.output)
            self.assertIsNone(json.loads(as_json.output)["sidecar"]["running"])
            self.assertIn("API port answers", json.loads(as_json.output)["sidecar"]["reason"])
            self.assertIn("held by another account", json.loads(as_json.output)["sidecar"]["reason"])
            self.assertIn("API port answers", as_text.output)
            self.assertNotIn("not running; start it", as_text.output)
            self.assertNotIn("not enforced while the sidecar is stopped", as_text.output)
            self.assertEqual(connect.call_count, 2)

            connect.reset_mock(side_effect=True)
            connect.side_effect = ConnectionRefusedError("connection refused")
            stopped_json = runner.invoke(status_cmd, ["--json"], obj=self.app, catch_exceptions=False)
            stopped_text = runner.invoke(status_cmd, [], obj=self.app, catch_exceptions=False)

            self.assertEqual(stopped_json.exit_code, 0, msg=stopped_json.output)
            self.assertIs(json.loads(stopped_json.output)["sidecar"]["running"], False)
            self.assertIn("not running; start it", stopped_text.output)

            connect.side_effect = TimeoutError("loopback probe timed out")
            uncertain_json = runner.invoke(status_cmd, ["--json"], obj=self.app, catch_exceptions=False)
            uncertain_text = runner.invoke(status_cmd, [], obj=self.app, catch_exceptions=False)

            self.assertIsNone(json.loads(uncertain_json.output)["sidecar"]["running"])
            self.assertIn("state is unconfirmed", uncertain_text.output)
            self.assertNotIn("not running; start it", uncertain_text.output)

    def test_status_inside_a_sandbox_does_not_call_the_hidden_gateway_stopped(self):
        # GAP-2206: Codex's workspace sandbox (another user namespace) hides the
        # host's gateway process and listener; status said "not running".
        from defenseclaw import file_permissions

        for sandboxed in (True, False):
            with (
                patch.object(cmd_status, "sys", SimpleNamespace(platform="linux"), create=True),
                patch.object(file_permissions, "in_child_user_namespace", return_value=sandboxed, create=True),
                patch.object(cmd_status, "_fetch_runtime_bound_health", return_value=None),
                patch.object(cmd_status, "_live_gateway_pid", return_value=0),
                patch("defenseclaw.commands.cmd_doctor._foreign_gateway_port_holder", return_value=""),
                patch(
                    "defenseclaw.commands.cmd_doctor._managed_gateway_listener_evidence",
                    return_value=MagicMock(status="missing", pid=0, reason=""),
                ),
            ):
                runner = CliRunner()
                as_json = runner.invoke(status_cmd, ["--json"], obj=self.app, catch_exceptions=False)
                as_text = runner.invoke(status_cmd, [], obj=self.app, catch_exceptions=False)

            self.assertEqual(as_json.exit_code, 0, msg=as_json.output)
            sidecar = json.loads(as_json.output)["sidecar"]
            if sandboxed:
                self.assertIsNone(sidecar["running"])
                self.assertIn("not visible from this sandbox", sidecar["reason"])
                self.assertIn("not visible from this sandbox", as_text.output)
                self.assertIn("outside the sandbox", as_text.output)
                self.assertNotIn("not running; start it", as_text.output)
                self.assertNotIn("not enforced while the sidecar is stopped", as_text.output)
            else:
                self.assertIs(sidecar["running"], False)
                self.assertIn("not running; start it", as_text.output)

    def test_json_db_error_is_explicit_null_not_dropped(self):
        self.app.store.get_counts = MagicMock(side_effect=RuntimeError("locked"))
        result = self._invoke_json()
        self.assertEqual(result.exit_code, 0, msg=result.output)
        doc = json.loads(result.output)
        self.assertIsNone(doc["enforcement"])
        self.assertIsNone(doc["activity"])
        self.assertEqual(doc["audit_db_error"], "locked")


class TestStatusProfileIdentity(unittest.TestCase):
    def test_status_ignores_foreign_loopback_health_and_accepts_matching_profile(self):
        with tempfile.TemporaryDirectory(prefix="win-aud-078-") as root:
            isolated_home = Path(root) / "isolated-home"
            ambient_home = Path(root) / "ambient-home"
            isolated_home.mkdir()
            ambient_home.mkdir()
            app, app_tmp, db_path = make_app_context(str(isolated_home))
            runner = CliRunner()
            isolated_config = isolated_home / "config.yaml"
            owned_token = f"owned-endpoint-{os.getpid()}-{id(app)}"
            env = {
                "DEFENSECLAW_HOME": str(isolated_home),
                "DEFENSECLAW_CONFIG": str(isolated_config),
                "DEFENSECLAW_GATEWAY_TOKEN": owned_token,
                "OPENCLAW_GATEWAY_TOKEN": "",
            }
            foreign_marker = "foreign-profile-only"
            foreign_state_file = ambient_home / "application_protection_state.json"
            foreign_health = {
                "connectors": [{"name": foreign_marker, "state": "running", "requests": 99}],
                "application_protection": {
                    "state": "running",
                    "details": {
                        "active": [{"connector": foreign_marker, "source": "automatic"}],
                        "state_file": str(foreign_state_file),
                    },
                },
            }

            listener_patch = patch(
                "defenseclaw.commands.cmd_doctor._trusted_gateway_listener",
                return_value=MagicMock(trusted=True, pid=4242, detail=""),
            )
            # The test varies the configured port in memory for each fake
            # endpoint; the client now reloads that configuration to prove it.
            config_patch = patch("defenseclaw.config.load", return_value=app.cfg)
            # This fixture serves both endpoints in the test account. Socket
            # ownership is covered separately; this case exercises profile
            # binding after that connected-peer check succeeds.
            socket_patch = patch("defenseclaw.gateway._verify_connected_gateway_socket", return_value=None)
            listener_patch.start()
            config_patch.start()
            socket_patch.start()
            try:
                with _owned_status_endpoint(str(ambient_home), foreign_health, owned_token) as (port, seen):
                    app.cfg.gateway.api_port = port
                    with patch.dict(os.environ, env, clear=False):
                        human = runner.invoke(status_cmd, [], obj=app, catch_exceptions=False)
                        result = runner.invoke(status_cmd, ["--json"], obj=app, catch_exceptions=False)
                self.assertEqual(human.exit_code, 0, msg=human.output)
                self.assertEqual(result.exit_code, 0, msg=result.output)
                self.assertEqual(
                    [p for p in seen if not p.startswith("/api/v1/fleet/")],
                    ["/status", "/status"],
                )
                self.assertIn("not running", human.output)
                self.assertNotIn(foreign_marker, human.output)
                self.assertNotIn(str(ambient_home), human.output)
                doc = json.loads(result.output)
                rendered = json.dumps(doc)
                self.assertFalse(doc["sidecar"]["running"])
                self.assertIs(doc["sidecar"]["running"], False)
                self.assertNotIn(foreign_marker, rendered)
                self.assertNotIn(str(ambient_home), rendered)
                self.assertEqual(
                    os.path.normcase(doc["application_protection"]["state_file"]),
                    os.path.normcase(str(isolated_home / "application_protection_state.json")),
                )

                matching_marker = "matching-profile-only"
                matching_health = {
                    "connectors": [{"name": matching_marker, "state": "running", "requests": 7}],
                    "application_protection": {
                        "state": "running",
                        "details": {
                            "active": [{"connector": matching_marker, "source": "automatic"}],
                            "state_file": str(isolated_home / "application_protection_state.json"),
                        },
                    },
                }
                with _owned_status_endpoint(str(isolated_home), matching_health, owned_token) as (port, seen):
                    app.cfg.gateway.api_port = port
                    with patch.dict(os.environ, env, clear=False):
                        result = runner.invoke(status_cmd, ["--json"], obj=app, catch_exceptions=False)
                self.assertEqual(result.exit_code, 0, msg=result.output)
                self.assertEqual(
                    [p for p in seen if not p.startswith("/api/v1/fleet/")],
                    ["/status"],
                )
                doc = json.loads(result.output)
                self.assertTrue(doc["sidecar"]["running"])
                self.assertIn(matching_marker, json.dumps(doc))
            finally:
                socket_patch.stop()
                config_patch.stop()
                listener_patch.stop()
                cleanup_app(app, db_path, app_tmp)


if __name__ == "__main__":
    unittest.main()


def test_status_shows_failing_llm_judge(capsys):
    # GAP-1120: a judge whose calls all fail is named on the status page.
    from defenseclaw.commands.cmd_status import _print_llm_judge

    _print_llm_judge({"guardrail": {"details": {"mode": "action"}}})
    assert "LLM judge" not in capsys.readouterr().out
    _print_llm_judge({"guardrail": {"details": {
        "judge_state": "failing", "judge_recent_calls": 10, "judge_failed_calls": 10,
        "judge_last_error": "400 The provided model identifier is invalid.",
    }}})
    out = capsys.readouterr().out
    assert "LLM judge" in out and "all of its last 10 call(s) failed" in out
    assert "model identifier is invalid" in out and "defenseclaw doctor" in out


def test_status_names_a_connector_whose_setup_failed_at_gateway_start():
    # GAP-1714: Hermes failed setup at start; status said mode=action with no
    # runtime state, as if it were enforced.
    cfg = _cfg(["codex", "hermes"], modes={"hermes": "action"})
    health = {
        "connectors": [{"name": "codex", "state": "running"}],
        "guardrail": {"state": "running", "details": {"connectors_not_started": ["hermes"]}},
    }
    out = _render_live(cfg, health)
    hermes_row = next(line for line in out.splitlines() if "Hermes (hermes)" in line)
    codex_row = next(line for line in out.splitlines() if "Codex (codex)" in line)
    assert "NOT RUNNING" in hermes_row and "not enforced" in hermes_row
    assert "defenseclaw setup hermes" in hermes_row
    assert "NOT RUNNING" not in codex_row
    # GAP-1937: the Agents count matches `defenseclaw-gateway status`.
    agents_row = next(line for line in out.splitlines() if "Agents" in line)
    assert "1 active, 1 not running" in agents_row
    roster = {row["name"]: row for row in cmd_status._connector_roster(cfg, health)}
    assert roster["hermes"]["state"] == "not running"
    assert "not enforced" in roster["hermes"]["runtime_detail"]
    assert roster["codex"]["state"] == "running"


def test_status_keeps_live_claude_code_health_without_claude_on_path(monkeypatch):
    # GAP-1331/GAP-1333: Claude Code runs from an absolute path or an IDE and
    # reports running; the status shell has no claude on PATH. Status keeps
    # the gateway's live state and count instead of the caller's PATH.
    monkeypatch.setattr(cmd_status.shutil, "which", lambda name: None if name == "claude" else "/bin/true")
    monkeypatch.setattr("defenseclaw.doctor_health._last_scan_found_no_agent", lambda data_dir, connector: False)
    cfg = _cfg(["claudecode"])
    out = _render_live(cfg, {"connectors": [{"name": "claudecode", "state": "running"}]})
    claude_row = next(line for line in out.splitlines() if "Claude Code (claudecode)" in line)
    assert "RUNNING" in claude_row and "not detected" not in claude_row.lower()
    agents_row = next(line for line in out.splitlines() if "Agents" in line)
    assert "1 active" in agents_row and "not running" not in agents_row


def test_status_marks_claude_code_off_when_discovery_found_no_agent(monkeypatch):
    # The gateway's discovery scan found no Claude Code installation and none
    # is on PATH: the staged connector is shown off, as for other connectors.
    monkeypatch.setattr(cmd_status.shutil, "which", lambda name: None if name == "claude" else "/bin/true")
    monkeypatch.setattr("defenseclaw.doctor_health._last_scan_found_no_agent", lambda data_dir, connector: True)
    monkeypatch.setattr("defenseclaw.inventory.agent_discovery.binary_on_path", lambda connector: False)
    monkeypatch.setattr("defenseclaw.sandbox_images.verified_harness_contract", lambda data_dir, connector: None)
    cfg = _cfg(["claudecode"])
    out = _render_live(cfg, {"connectors": [{"name": "claudecode", "state": "running"}]})
    claude_row = next(line for line in out.splitlines() if "Claude Code (claudecode)" in line)
    assert "is not installed" in claude_row and "RUNNING" not in claude_row


def _write_negative_scan(data_dir, connector, scanned_at):
    import json as _json

    from defenseclaw.inventory.agent_discovery import _cache_path

    path = _cache_path(data_dir=str(data_dir))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_json.dumps({"scanned_at": scanned_at, "agents": {connector: {"installed": False, "binary_path": ""}}}))


@pytest.mark.parametrize(
    "scanned_at,activity,missing",
    [
        # A hook call after the negative scan: the agent runs (absolute path,
        # IDE), so status keeps the live row and count (1.0.4 review).
        ("2026-10-20T09:00:00Z", "2026-10-21T08:27:20.123456789Z", False),
        # A scan time that cannot be read cannot outrank a live call.
        ("", "2026-10-21T08:27:20Z", False),
        # The scan came after the last call (the agent was removed since).
        ("2026-10-21T09:00:00Z", "2026-10-21T08:27:20Z", True),
        # No call recorded: the scan stands.
        ("2026-10-20T09:00:00Z", None, True),
        # An unreadable activity time is no evidence.
        ("2026-10-20T09:00:00Z", "yesterday", True),
    ],
)
def test_status_hook_activity_after_a_negative_scan_outranks_it(monkeypatch, tmp_path, scanned_at, activity, missing):
    monkeypatch.setattr(cmd_status.shutil, "which", lambda name: None if name == "claude" else "/bin/true")
    monkeypatch.setattr("defenseclaw.inventory.agent_discovery.binary_on_path", lambda connector: False)
    monkeypatch.setattr("defenseclaw.sandbox_images.verified_harness_contract", lambda data_dir, connector: None)
    cfg = _cfg(["claudecode"])
    cfg.data_dir = str(tmp_path)
    _write_negative_scan(tmp_path, "claudecode", scanned_at)
    row = {"name": "claudecode", "state": "running", "requests": 3}
    if activity is not None:
        row["last_activity_at"] = activity
    out = _render_live(cfg, {"connectors": [row]})
    claude_row = next(line for line in out.splitlines() if "Claude Code (claudecode)" in line)
    agents_row = next(line for line in out.splitlines() if "Agents" in line)
    if missing:
        assert "is not installed" in claude_row and "RUNNING" not in claude_row, out
        assert "1 not running" in agents_row, out
    else:
        assert "RUNNING" in claude_row and "is not installed" not in claude_row, out
        assert "1 active" in agents_row and "not running" not in agents_row, out


def test_status_names_the_agent_settings_fix_for_a_connector_the_gateway_refused():
    # GAP-0578: `codex features disable hooks`, then a restart. Rerunning
    # setup cannot help, so status names the fix the gateway gave.
    cfg = _cfg(["codex", "hermes"], modes={"codex": "action"})
    reason = (
        "Codex hooks are turned off in /home/u/.codex/config.toml ([features] hooks = false), "
        "so Codex runs no DefenseClaw hook; turn them back on with: codex features enable hooks"
    )
    health = {
        "connectors": [{"name": "hermes", "state": "running"}],
        "guardrail": {"state": "running", "details": {
            "connectors_not_started": ["codex"],
            "connectors_refused_by_agent_settings": {"codex": reason},
        }},
    }
    out = " ".join(_render_live(cfg, health).split())
    codex_block = out[out.index("Codex (codex)"):out.index("Hermes (hermes)")]
    assert "NOT RUNNING" in codex_block
    assert "codex features enable hooks" in codex_block
    assert "defenseclaw setup codex" not in codex_block
    assert "1 active, 1 not running" in out


def test_status_uses_gateway_removed_agent_reason_in_text_and_json():
    # A stale local missing-agent cache cannot hide the gateway's named fix.
    cfg = _cfg(["amp", "codex"], modes={"amp": "action", "codex": "action"})
    reason = (
        "the agent is not installed for this account (its executable C:\\amp\\amp.exe is gone); "
        "reinstall it and run: defenseclaw-gateway restart, or remove the connector: defenseclaw setup remove amp"
    )
    health = {
        "connectors": [{"name": "codex", "state": "running"}],
        "guardrail": {"state": "running", "details": {
            "connectors_not_started": ["amp"],
            "connectors_refused_by_agent_settings": {"amp": reason},
        }},
    }
    with patch.object(cmd_status, "_agent_missing", side_effect=lambda cfg, name, live: name == "amp"):
        text = " ".join(_render_live(cfg, health).split())
        rows = {row["name"]: row for row in cmd_status._connector_roster(cfg, health)}
    amp_text = text[text.index("Amp (amp)"):text.index("Codex (codex)")]
    assert "NOT RUNNING" in amp_text and "defenseclaw-gateway restart" in amp_text
    assert "defenseclaw setup amp" not in amp_text
    assert rows["amp"]["state"] == "not running"
    assert rows["amp"]["runtime_detail"] == reason
    assert rows["codex"]["state"] == "running"


_CUSTODY_FOLDER = "/home/lane/.config/opencode"
_CUSTODY_REASON = f"validate plugin directory custody: {_CUSTODY_FOLDER} is group/other writable"


def _refused_health(name: str, reason: str, repair: dict | None) -> dict:
    details: dict = {"connectors_not_started": [name], "connectors_not_started_reasons": {name: reason}}
    if repair is not None:
        details["connectors_not_started_repairs"] = {name: repair}
    return {
        "connectors": [{"name": "codex", "state": "running"}],
        "guardrail": {"state": "running", "details": details},
    }


def test_status_names_the_folder_and_fix_for_an_opencode_the_gateway_refused():
    # A custody-refused OpenCode has no connector row; status called it
    # "DEGRADED runtime load unverified" and hid the folder and the fix.
    cfg = _cfg(["codex", "opencode"], modes={"codex": "action", "opencode": "action"})
    fix = f"chmod go-w {_CUSTODY_FOLDER}"
    health = _refused_health("opencode", _CUSTODY_REASON, {"fix": fix})
    out = " ".join(_render_live(cfg, health).split())
    block = out[out.index("OpenCode (opencode)"):]
    assert "NOT RUNNING" in block and "DEGRADED" not in block
    assert "runtime load unverified" not in block
    assert _CUSTODY_FOLDER in block and fix in block and "defenseclaw setup opencode" in block
    rows = {row["name"]: row for row in cmd_status._connector_roster(cfg, health)}
    assert rows["opencode"]["state"] == "not running"
    assert _CUSTODY_FOLDER in rows["opencode"]["runtime_detail"] and fix in rows["opencode"]["runtime_detail"]
    assert "runtime load unverified" not in rows["opencode"]["runtime_detail"]


def test_status_gives_every_refused_connector_its_recorded_reason_and_fix():
    # The same renderer serves every connector, not only OpenCode.
    cfg = _cfg(["codex", "hermes"], modes={"codex": "action", "hermes": "action"})
    health = _refused_health("hermes", "hermes config is busy", {"fix": "close Hermes", "by_hand": "then restart it"})
    out = " ".join(_render_live(cfg, health).split())
    block = out[out.index("Hermes (hermes)"):]
    assert "hermes config is busy; fix: close Hermes; then by hand: then restart it" in block
    detail = cmd_status._connector_roster(cfg, health)
    hermes = next(row for row in detail if row["name"] == "hermes")["runtime_detail"]
    assert "hermes config is busy; fix: close Hermes" in hermes


def test_status_without_a_recorded_reason_still_points_to_the_gateway_log():
    # Benign twin: an older gateway that records no reason keeps the generic line.
    cfg = _cfg(["codex", "opencode"], modes={"codex": "action", "opencode": "action"})
    health = {
        "connectors": [{"name": "codex", "state": "running"}],
        "guardrail": {"state": "running", "details": {"connectors_not_started": ["opencode"]}},
    }
    out = " ".join(_render_live(cfg, health).split())
    block = out[out.index("OpenCode (opencode)"):]
    assert "NOT RUNNING" in block and "see gateway.log, then run: defenseclaw setup opencode" in block


def test_status_still_calls_an_opencode_with_no_row_and_no_refusal_unverified():
    # Benign twin: with no refusal recorded, the runtime truth is unchanged.
    cfg = _cfg(["codex", "opencode"], modes={"codex": "action", "opencode": "action"})
    health = {"connectors": [{"name": "codex", "state": "running"}], "guardrail": {"state": "running", "details": {}}}
    out = " ".join(_render_live(cfg, health).split())
    block = out[out.index("OpenCode (opencode)"):]
    assert "runtime load unverified: authenticated status has no OpenCode connector row" in block


def test_policy_row_names_the_config_generation_that_survives_a_restart(capsys) -> None:
    # GAP-0642: the row named policy.generation, which counts the rebuilds of
    # the running gateway and starts again at 1 after a restart, while
    # config.generation.json kept counting.
    from defenseclaw.commands import cmd_status

    digest = "sha256:" + "c" * 64
    cmd_status._print_policy({"policy": {"effective_digest": digest, "generation": 1, "config_generation": 18}})
    cmd_status._print_policy({"policy": {"effective_digest": digest, "generation": 3}})
    rows = [line for line in capsys.readouterr().out.splitlines() if "Policy" in line]
    assert len(rows) == 2, rows
    assert rows[0].rstrip().endswith("config generation 18, sha256:cccccccccccc"), rows
    assert rows[1].rstrip().endswith("sha256:cccccccccccc") and "generation" not in rows[1], rows


def test_status_agent_line_shows_the_state_before_the_fail_mode_sentence(monkeypatch):
    # GAP-2370: RUNNING and DEGRADED sat after a 550-character fail-mode
    # sentence, so at 80 columns the state was buried six lines down.
    monkeypatch.setattr(cmd_status.shutil, "which", lambda name: "/bin/true")
    monkeypatch.setattr("defenseclaw.doctor_health._last_scan_found_no_agent", lambda data_dir, connector: False)
    cfg = _cfg(["claudecode"])
    out = _render_live(cfg, {"connectors": [{"name": "claudecode", "state": "running"}]})
    row = next(line for line in out.splitlines() if "Claude Code (claudecode)" in line)
    assert row.index("RUNNING") < row.index("fail-mode=") < row.index("source=")

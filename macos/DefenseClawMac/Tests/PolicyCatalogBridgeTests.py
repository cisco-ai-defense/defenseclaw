#!/usr/bin/env python3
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

"""Read-only contract tests against the selected runtime; no live config or daemon."""
import importlib.util
import sys
import json
import tempfile
import subprocess
import os
import unittest
from pathlib import Path
from unittest.mock import patch
from defenseclaw.config import Config, PerConnectorGuardrailConfig
from defenseclaw.config_inspect import ConfigInspectError, decode_steering
from defenseclaw.tui.policy_panel import read_policy_catalog
from defenseclaw.tui.services import policy_state

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("bridge", ROOT / "DefenseClawMac/Resources/policy_catalog_bridge.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
# The gateway's own answer for codex: STEER-SUDO on, STEER-ENV-FILE off for every connector, two IDs to check.
STEERING = json.loads((ROOT.parents[1] / "cli/tests/testdata/steering_wire.json").read_text(encoding="utf-8"))


class PolicyCatalogBridgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.cfg = Config(data_dir=self.temp.name, policy_dir=self.temp.name + "/policies")
        self.cfg.guardrail.mode = "action"
        self.cfg.guardrail.block_at = "MEDIUM"
        self.cfg.guardrail.connectors = {"codex": PerConnectorGuardrailConfig(mode="action", block_at="HIGH")}
        self.steer()

    def steer(self, failed=(), **changes):
        """Answer every steering read from ``STEERING`` with *changes*; the *failed* connectors can't be read."""
        def report(*, config_path, connector):
            if connector in failed:
                raise ConfigInspectError("the gateway is too old; run defenseclaw upgrade")
            return decode_steering({**STEERING, "scope": {"connector": connector, "profile": ""}, **changes})
        patcher = patch("defenseclaw.config_inspect.steering_report", side_effect=report)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def catalog(self):
        return bridge.snapshot(self.cfg, '{"packs":[{"name":"open","builtin":true,"profile":"open"}]}')

    def steering(self, scope, data=None):
        return next(v for v in (data or self.catalog())["views"] if v["id"] == "steering" and v["scope"] == scope)

    def test_every_view_scope_and_read_only_details(self):
        before = list(Path(self.temp.name).rglob("*"))
        data = self.catalog()
        self.assertEqual(set(v["id"] for v in data["views"]),
                         {"posture", "optin", "steering", "chains", "families", "policies", "packs", "sandbox_packs"})
        self.assertIn("codex", data["scopes"])
        for view in data["views"]:
            self.assertFalse(view["error"], view["error"])
            for row in view["rows"]:
                self.assertEqual(len(row["cells"]), len(view["columns"]))
                self.assertTrue(row["detail"])
                if view["id"] in ("chains", "families", "sandbox_packs"):
                    self.assertFalse(row["actions"])
        self.assertEqual(before, list(Path(self.temp.name).rglob("*")), "catalog reads must not write")

    def test_steering_shows_a_scopes_texts_and_offers_its_changes(self):
        self.steer(session_note="Ask before you publish.")
        view = self.steering("codex")
        self.assertEqual(view["status"], "Steering on  ·  1 of 2 entries on  ·  2 to check")
        rows = {row["id"]: row for row in view["rows"]}
        note, sudo, env = rows["Session note"], rows["STEER-SUDO"], rows["STEER-ENV-FILE"]
        self.assertEqual(sudo["cells"], ["STEER-SUDO", "● on", STEERING["entries"][0]["instead"], "codex"])
        self.assertIn(STEERING["entries"][0]["block_text"], sudo["detail"])
        self.assertIn("Ask before you publish.", note["detail"])
        self.assertEqual(note["actions"], [])
        # Turned off for every connector: this scope can't turn it back on, and the row says where to.
        self.assertEqual((env["cells"][1], env["actions"]), ("○ off", []))
        self.assertIn("Off in global: turn it on there.", env["detail"])
        self.assertIn("matches no rule", rows["OPS-TYPO"]["detail"])
        off, = view["actions"]
        entry, = sudo["actions"]
        self.assertEqual(off["arguments"], ["guardrail", "steer", "disable", "--connector", "codex"])
        self.assertEqual(entry["arguments"], ["guardrail", "steer", "disable", "STEER-SUDO", "--connector", "codex"])
        for change in (off, entry):
            self.assertTrue(change["mutation"])
            self.assertFalse(change["weaker"], "steering never changes what is blocked")
            self.assertIn("Blocks stay the same.", change["consequence"])

    def test_steering_cuts_no_id_or_text(self):
        entry = {**STEERING["entries"][0], "id": "OPS-" + "X" * 60, "instead": "Ask first. " * 18}
        self.steer(entries=[entry])
        row = self.steering("codex")["rows"][0]
        self.assertEqual((row["id"], row["cells"][0], row["cells"][2]), (entry["id"], entry["id"], entry["instead"]))

    def test_posture_shows_and_switches_steering(self):
        posture = next(v for v in self.catalog()["views"] if v["id"] == "posture")
        self.assertEqual([row["cells"][-1] for row in posture["rows"]], ["on", "on"])
        changes = [a["arguments"] for row in posture["rows"] for a in row["actions"] if a["group"] == "Steering"]
        self.assertEqual(changes, [["guardrail", "steer", "disable"],
                                   ["guardrail", "steer", "disable", "--connector", "codex"]])

    def test_a_scope_whose_steering_cannot_be_read_offers_no_change(self):
        self.steer(failed=("codex",))
        data = self.catalog()
        view = self.steering("codex", data)
        self.assertIn("run defenseclaw upgrade", view["error"])
        self.assertEqual((view["status"], view["rows"], view["actions"]), ("", [], []))
        self.assertTrue(self.steering("global", data)["rows"])
        posture = next(v for v in data["views"] if v["id"] == "posture")
        self.assertFalse(posture["error"], "the levels can still be changed")
        self.assertFalse([a for a in posture["rows"][1]["actions"] if a["group"] == "Steering"])

    def test_a_scope_that_is_not_steered_says_so(self):
        self.cfg.guardrail.connectors["zeptoclaw"] = PerConnectorGuardrailConfig(mode="action")
        view = self.steering("zeptoclaw")
        self.assertEqual((view["empty"], view["rows"], view["actions"]), ("DefenseClaw doesn't steer zeptoclaw.", [], []))
        self.steer(steered_connectors=[])
        managed = self.steering("global")
        self.assertEqual((managed["empty"], managed["actions"]), ("Not available on a managed device.", []))

    def test_an_empty_steering_list_keeps_the_scopes_switch(self):
        self.steer(entries=[], invalid=[], warnings=[])
        view = self.steering("global")
        self.assertEqual((view["rows"], len(view["actions"])), ([], 1))
        self.assertIn("guardrail steer add", view["empty"])

    def test_a_runtime_without_steering_keeps_the_other_views(self):
        read = self.steer()
        older = tuple(view for view in policy_state.POLICY_VIEWS if view != "steering")
        with patch.object(policy_state, "POLICY_VIEWS", older):
            data = self.catalog()
        view = self.steering("", data)
        self.assertIn("Update it", view["empty"])
        self.assertEqual((view["rows"], view["actions"], view["error"]), ([], [], ""))
        self.assertTrue(next(v for v in data["views"] if v["id"] == "posture")["rows"])
        read.assert_not_called()

    def test_threshold_scope_weakening_and_command_separation(self):
        views = self.catalog()["views"]
        posture = next(v for v in views if v["id"] == "posture")
        codex = next(r for r in posture["rows"] if r["cells"][0] == "codex")
        weaker = next(a for a in codex["actions"] if a["arguments"] == ["guardrail", "block-at", "CRITICAL", "--connector", "codex"])
        self.assertTrue(weaker["weaker"])
        self.assertIn("HIGH+ → CRITICAL", weaker["consequence"])
        approval = next(a for a in codex["actions"] if a["arguments"][:3] == ["guardrail", "hilt", "off"])
        self.assertEqual(approval["arguments"][-3:], ["--connector", "codex", "--yes"])
        policy = next(v for v in views if v["id"] == "policies")
        edits = [a for r in policy["rows"] for a in r["actions"] if a["group"].startswith("Policy")]
        self.assertTrue(edits)
        for action in edits:
            self.assertEqual(action["arguments"][:3], ["policy", "edit", "guardrail"])
            self.assertIn("inactive policy", action["consequence"])

    def test_unscoped_approval_preview_checks_every_affected_connector(self):
        from dataclasses import replace
        read = read_policy_catalog(self.cfg)
        global_row = next(row for row in read.postures if row.scope == "global")
        connector = next(row for row in read.postures if row.scope == "codex")
        read.postures = [replace(global_row, hilt="off"),
                         replace(connector, scope="codex", hilt="MEDIUM+"),
                         replace(connector, scope="claudecode", hilt="off")]
        with patch("defenseclaw.tui.policy_panel.read_policy_catalog", return_value=read):
            data = self.catalog()
        rows = next(view for view in data["views"] if view["id"] == "posture")["rows"]
        global_actions = next(row for row in rows if row["cells"][0] == "global")["actions"]
        off = next(action for action in global_actions if action["arguments"][:3] == ["guardrail", "hilt", "off"])
        self.assertTrue(off["weaker"], "global off must not hide weakening a connector override")
        self.assertIn("codex", off["consequence"])
        self.assertIn("every active connector", off["consequence"])
        self.assertIn("global default stays", off["consequence"])
        own = next(row for row in rows if row["cells"][0] == "claudecode")
        own_off = next(action for action in own["actions"] if action["arguments"][:3] == ["guardrail", "hilt", "off"])
        self.assertFalse(own_off["weaker"], "a scoped command must not inherit another connector's weakening")

    def test_active_policy_changes_live_unified_thresholds(self):
        from dataclasses import replace
        catalog = read_policy_catalog(self.cfg)
        catalog.policies = [replace(row, active=True) for row in catalog.policies]
        with patch("defenseclaw.tui.policy_panel.read_policy_catalog", return_value=catalog):
            data = self.catalog()
        edits = [a for v in data["views"] if v["id"] == "policies" for r in v["rows"] for a in r["actions"] if a["group"].startswith("Policy")]
        self.assertTrue(edits)
        for action in edits:
            self.assertNotIn("-p", action["arguments"])
            self.assertIn("tool calls", action["consequence"])
            self.assertIn("prompts", action["consequence"])

    def test_partial_errors_are_visible_and_sandbox_failure_is_not_empty_success(self):
        read = read_policy_catalog(self.cfg)
        read.posture_error = "Synthetic unreadable rule file"
        with patch("defenseclaw.tui.policy_panel.read_policy_catalog", return_value=read):
            data = bridge.snapshot(self.cfg, sandbox_error="Synthetic sandbox unavailable")
        self.assertIn("Synthetic unreadable", next(v for v in data["views"] if v["id"] == "posture")["error"])
        self.assertIn("Synthetic sandbox unavailable", next(v for v in data["views"] if v["id"] == "sandbox_packs")["error"])
        self.assertTrue(next(v for v in data["views"] if v["id"] == "policies")["rows"])

    def test_old_runtime_reports_actionable_error_without_traceback(self):
        root = Path(self.temp.name)
        package = root / "defenseclaw"
        (package / "tui").mkdir(parents=True)
        (package / "__init__.py").write_text("")
        (package / "tui/__init__.py").write_text("")
        (package / "config.py").write_text("def load():\n    return None\n")
        env = dict(os.environ, PYTHONPATH=str(root), PYTHONDONTWRITEBYTECODE="1")
        result = subprocess.run([sys.executable, str(ROOT / "DefenseClawMac/Resources/policy_catalog_bridge.py")],
                                input="{}", text=True, capture_output=True, env=env, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Settings > Connection", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(result.stdout)


if __name__ == "__main__":
    unittest.main()

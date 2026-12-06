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

"""Tests for defenseclaw.config — environment detection, load, save, claw-mode paths."""

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import defenseclaw.config as config_mod
from defenseclaw.config import (
    AIDiscoveryConfig,
    AssetPolicyConfig,
    AssetPolicyRule,
    CiscoAIDefenseConfig,
    ClawConfig,
    Config,
    ConfigVersionError,
    GatewayConfig,
    GatewayConfigReloadConfig,
    GatewayWatchdogConfig,
    GatewayWatcherPluginConfig,
    GuardrailConfig,
    InspectLLMConfig,
    MCPScannerConfig,
    PerConnectorAssetPolicy,
    PerConnectorAssetTypePolicy,
    PerConnectorGuardrailConfig,
    SandboxConfig,
    SeverityAction,
    SkillScannerConfig,
    WatchConfig,
    WebhookConfig,
    _dedup,
    _expand,
    _merge_acp,
    _merge_cisco_ai_defense,
    _merge_gateway_watchdog,
    _merge_gateway_watcher,
    _merge_guardrail,
    _merge_inspect_llm,
    _merge_mcp_scanner,
    _merge_sandbox,
    _merge_webhooks,
    config_path,
    default_config,
    default_data_path,
    detect_environment,
    load,
)
from defenseclaw.observability.v8_config import V8ConfigError


class TestHelpers(unittest.TestCase):
    def test_expand_tilde(self):
        result = _expand("~/foo/bar")
        # On Windows os.path.expanduser uses backslashes
        self.assertTrue(result.endswith(os.path.join("foo", "bar")))
        self.assertFalse(result.startswith("~"))

    def test_expand_non_tilde(self):
        self.assertEqual(_expand("/abs/path"), "/abs/path")
        self.assertEqual(_expand("relative"), "relative")

    def test_merge_acp_rejects_non_mapping_profiles(self):
        with self.assertRaisesRegex(ConfigVersionError, "acp.profiles must be a mapping"):
            _merge_acp({"profiles": ["not-a-profile"]})

    def test_dedup_preserves_order(self):
        self.assertEqual(_dedup(["a", "b", "a", "c", "b"]), ["a", "b", "c"])

    def test_dedup_empty(self):
        self.assertEqual(_dedup([]), [])

    def test_validate_deployment_mode_empty_allowed(self):
        self.assertEqual(config_mod._validate_deployment_mode(""), "")

    def test_validate_deployment_mode_valid(self):
        self.assertEqual(config_mod._validate_deployment_mode("managed_enterprise"), "managed_enterprise")
        self.assertEqual(config_mod._validate_deployment_mode("managed"), "managed_enterprise")
        self.assertEqual(config_mod._validate_deployment_mode("standalone"), "unmanaged_byod")
        self.assertEqual(config_mod._validate_deployment_mode("ci"), "ci_cd")
        self.assertEqual(config_mod._validate_deployment_mode("edge"), "server")

    def test_validate_deployment_mode_invalid(self):
        with self.assertRaises(ValueError):
            config_mod._validate_deployment_mode("freeform")


class TestPaths(unittest.TestCase):
    def test_default_data_path(self):
        dp = default_data_path()
        self.assertIsInstance(dp, Path)
        self.assertTrue(str(dp).endswith(".defenseclaw"))

    def test_config_path(self):
        cp = config_path()
        self.assertTrue(str(cp).endswith("config.yaml"))

    def test_config_path_explicit_env_override(self):
        override = Path(tempfile.mkdtemp()) / "managed-config.yaml"
        with patch.dict(os.environ, {"DEFENSECLAW_CONFIG": str(override)}):
            self.assertEqual(config_path(), override)

    def test_load_uses_explicit_config_path_override(self):
        data_dir = Path(tempfile.mkdtemp())
        override_dir = Path(tempfile.mkdtemp())
        default_cfg = data_dir / "config.yaml"
        override_cfg = override_dir / "system-config.yaml"
        default_cfg.write_text(
            f"data_dir: {data_dir}\ndeployment_mode: unmanaged_byod\n",
            encoding="utf-8",
        )
        override_cfg.write_text(
            f"data_dir: {override_dir}\ndeployment_mode: managed_enterprise\n",
            encoding="utf-8",
        )
        with patch.dict(
            os.environ,
            {
                "DEFENSECLAW_HOME": str(data_dir),
                "DEFENSECLAW_CONFIG": str(override_cfg),
            },
        ):
            cfg = load()
        self.assertEqual(cfg.data_dir, str(override_dir))
        self.assertEqual(cfg.deployment_mode, "managed_enterprise")

    @unittest.skipIf(os.name == "nt", "Unix ownership diagnostic")
    def test_managed_config_trust_problem_reports_untrusted_owner(self):
        cfg_path = os.path.abspath("/managed/config.yaml")

        def fake_lstat(path):
            if os.path.abspath(path) == cfg_path:
                return SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o644,
                    st_uid=501,
                )
            return SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o755,
                st_uid=0,
            )

        with (
            patch.object(config_mod.os, "lstat", side_effect=fake_lstat),
            patch.object(config_mod, "_macos_write_acl_problem", return_value=None),
        ):
            problem = config_mod._managed_config_trust_problem(cfg_path)

        self.assertIn("owner uid 501", problem)
        self.assertIn("expected root/admin uid 0", problem)

    def test_load_warns_when_managed_config_is_not_gateway_trusted(self):
        data_dir = Path(tempfile.mkdtemp())
        cfg_path = data_dir / "config.yaml"
        cfg_path.write_text(
            f"data_dir: {data_dir}\ndeployment_mode: managed_enterprise\n",
            encoding="utf-8",
        )
        stderr = io.StringIO()
        config_mod._untrusted_managed_config_warned_paths.discard(str(cfg_path))

        with (
            patch.dict(
                os.environ,
                {
                    "DEFENSECLAW_HOME": str(data_dir),
                    "DEFENSECLAW_CONFIG": str(cfg_path),
                },
            ),
            patch(
                "defenseclaw.config._managed_config_trust_problem",
                return_value=f"{cfg_path}: owner uid 501 is not trusted",
            ),
            contextlib.redirect_stderr(stderr),
        ):
            cfg = load()

        self.assertEqual(cfg.deployment_mode, "managed_enterprise")
        warning = stderr.getvalue()
        self.assertIn("managed_enterprise config trust check failed", warning)
        self.assertIn("gateway will reject this config", warning)
        self.assertIn("CLI-reported state is not authoritative", warning)

    def test_macos_write_acl_problem_rejects_effective_write_entry(self):
        completed = SimpleNamespace(
            returncode=0,
            stdout=(
                "-rw-r-----+ 1 root defenseclaw 1 Jan 1 00:00 config.yaml\n"
                " 0: group:everyone allow write,append,writeattr,writesecurity,chown\n"
            ),
            stderr="",
        )
        with (
            patch.object(config_mod.platform, "system", return_value="Darwin"),
            patch.object(config_mod.subprocess, "run", return_value=completed),
        ):
            problem = config_mod._macos_write_acl_problem("/managed/config.yaml")

        self.assertIn("write-capable macOS ACL", problem)

    def test_macos_write_acl_problem_accepts_acl_free_path(self):
        completed = SimpleNamespace(
            returncode=0,
            stdout="-rw-r----- 1 root defenseclaw 1 Jan 1 00:00 config.yaml\n",
            stderr="",
        )
        with (
            patch.object(config_mod.platform, "system", return_value="Darwin"),
            patch.object(config_mod.subprocess, "run", return_value=completed),
        ):
            problem = config_mod._macos_write_acl_problem("/managed/config.yaml")

        self.assertIsNone(problem)

    def test_managed_enterprise_save_requires_admin(self):
        cfg = default_config()
        cfg.data_dir = tempfile.mkdtemp()
        cfg.deployment_mode = "managed_enterprise"
        with patch("defenseclaw.config._is_admin_process", return_value=False):
            with self.assertRaises(PermissionError):
                cfg.save()

    def test_secure_write_rejects_managed_enterprise_for_non_admin(self):
        path = Path(tempfile.mkdtemp()) / "config.yaml"
        path.write_text(
            "config_version: 6\ndeployment_mode: managed_enterprise\n",
            encoding="utf-8",
        )
        with patch("defenseclaw.config._is_admin_process", return_value=False):
            with self.assertRaises(PermissionError):
                config_mod.write_config_yaml_secure(str(path), {"config_version": 6})

    def test_secure_write_honors_managed_enterprise_env_pin(self):
        path = Path(tempfile.mkdtemp()) / "config.yaml"
        path.write_text("config_version: 6\n", encoding="utf-8")
        with (
            patch.dict(os.environ, {"DEFENSECLAW_DEPLOYMENT_MODE": "managed_enterprise"}),
            patch("defenseclaw.config._is_admin_process", return_value=False),
        ):
            with self.assertRaises(PermissionError):
                config_mod.write_config_yaml_secure(str(path), {"config_version": 6})

    @unittest.skipIf(os.name == "nt", "POSIX group-read mode has no Windows DACL equivalent")
    def test_secure_write_preserves_group_read_without_write(self):
        path = Path(tempfile.mkdtemp()) / "config.yaml"
        path.write_text("config_version: 9\nobservability: {}\n")
        os.chmod(path, 0o640)
        config_mod.write_config_yaml_secure(
            str(path), {"config_version": 9, "observability": {}, "gateway": {"api_port": 18971}}
        )
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)

    @unittest.skipIf(os.name == "nt", "fallback covers POSIX platforms without fchmod")
    def test_secure_write_uses_path_chmod_without_fchmod(self):
        path = Path(tempfile.mkdtemp()) / "config.yaml"
        document = {"config_version": 9, "observability": {}}
        with patch.object(config_mod.os, "fchmod", None):
            config_mod.write_config_yaml_secure(str(path), document)
        self.assertEqual(config_mod.yaml.safe_load(path.read_text()), document)

    def test_load_dotenv_ignores_unreadable_file(self):
        with patch("builtins.open", side_effect=PermissionError("denied")):
            config_mod._load_dotenv_into_os(tempfile.mkdtemp())


class TestDetectEnvironment(unittest.TestCase):
    @patch("defenseclaw.config.platform.system", return_value="Windows")
    def test_windows(self, _mock):
        self.assertEqual(detect_environment(), "windows")

    @patch("defenseclaw.config.platform.system", return_value="Darwin")
    def test_macos(self, _mock):
        self.assertEqual(detect_environment(), "macos")

    @patch("defenseclaw.config.platform.system", return_value="Linux")
    @patch("defenseclaw.config.Path.exists", return_value=True)
    def test_dgx_release_file(self, _mock_path, _mock_sys):
        self.assertEqual(detect_environment(), "dgx-spark")

    @patch("defenseclaw.config.platform.system", return_value="Linux")
    @patch("defenseclaw.config.Path.exists", return_value=False)
    @patch("defenseclaw.config.subprocess.check_output", side_effect=FileNotFoundError)
    def test_linux_fallback(self, _m1, _m2, _m3):
        self.assertEqual(detect_environment(), "linux")


class TestSeverityAction(unittest.TestCase):
    def test_defaults(self):
        sa = SeverityAction()
        self.assertEqual(sa.file, "none")
        self.assertEqual(sa.runtime, "enable")
        self.assertEqual(sa.install, "none")


class TestAIDiscoveryConfig(unittest.TestCase):
    def test_default_config_enables_ai_discovery_for_new_installs(self):
        cfg = default_config()
        self.assertTrue(cfg.ai_discovery.enabled)
        self.assertEqual(cfg.ai_discovery.mode, "enhanced")
        self.assertTrue(cfg.ai_discovery.include_shell_history)
        self.assertTrue(cfg.ai_discovery.include_skill_content_hashes)
        self.assertIs(
            config_mod._config_to_dict(cfg)["ai_discovery"]["include_skill_content_hashes"],
            True,
        )
        self.assertFalse(cfg.ai_discovery.lookup_model_provenance_online)
        self.assertEqual(
            cfg.ai_discovery.confidence_policy_path,
            os.path.join(cfg.data_dir, "confidence.yaml"),
        )
        self.assertFalse(cfg.ai_discovery.require_trusted_binary_paths)
        self.assertEqual(cfg.ai_discovery.trusted_binary_prefixes, [])

    def test_disabled_default_is_omitted_on_save_round_trip(self):
        cfg = Config(data_dir=tempfile.mkdtemp(), ai_discovery=AIDiscoveryConfig(enabled=False))
        data = config_mod._config_to_dict(cfg)
        self.assertNotIn("ai_discovery", data)

    def test_merge_preserves_confidence_policy_path(self):
        cfg = config_mod._merge_ai_discovery(
            {"enabled": True, "confidence_policy_path": "/tmp/custom-confidence.yaml"}
        )
        self.assertEqual(cfg.confidence_policy_path, "/tmp/custom-confidence.yaml")

    def test_merge_skill_content_hashes_defaults_to_enabled(self):
        for raw in (None, {}, {"enabled": True}):
            with self.subTest(raw=raw):
                self.assertTrue(
                    config_mod._merge_ai_discovery(raw).include_skill_content_hashes
                )

    def test_merge_skill_content_hashes_preserves_explicit_values(self):
        for value in (True, False):
            with self.subTest(value=value):
                cfg = config_mod._merge_ai_discovery(
                    {"include_skill_content_hashes": value}
                )
                self.assertIs(cfg.include_skill_content_hashes, value)

    def test_merge_online_model_provenance_is_explicit_opt_in(self):
        disabled = config_mod._merge_ai_discovery({"enabled": True})
        enabled = config_mod._merge_ai_discovery(
            {"enabled": True, "lookup_model_provenance_online": True}
        )
        self.assertFalse(disabled.lookup_model_provenance_online)
        self.assertTrue(enabled.lookup_model_provenance_online)

    def test_merge_online_model_provenance_uses_fail_closed_bool_parsing(self):
        for raw_value in ("false", "no", "invalid", [], None):
            with self.subTest(raw_value=raw_value):
                cfg = config_mod._merge_ai_discovery(
                    {"lookup_model_provenance_online": raw_value}
                )
                self.assertFalse(cfg.lookup_model_provenance_online)

        cfg = config_mod._merge_ai_discovery(
            {"lookup_model_provenance_online": "true"}
        )
        self.assertTrue(cfg.lookup_model_provenance_online)

    def test_online_model_provenance_opt_in_is_serialized(self):
        cfg = default_config()
        cfg.ai_discovery.lookup_model_provenance_online = True
        data = config_mod._config_to_dict(cfg)
        self.assertTrue(
            data["ai_discovery"]["lookup_model_provenance_online"]
        )

    def test_online_model_provenance_default_is_explicitly_serialized_false(self):
        cfg = default_config()
        data = config_mod._config_to_dict(cfg)
        self.assertIn("ai_discovery", data)
        self.assertIn("lookup_model_provenance_online", data["ai_discovery"])
        self.assertIs(
            data["ai_discovery"]["lookup_model_provenance_online"],
            False,
        )

    def test_merge_trusted_binary_policy(self):
        cfg = config_mod._merge_ai_discovery(
            {
                "enabled": True,
                "require_trusted_binary_paths": True,
                "trusted_binary_prefixes": ["/opt/tools"],
            }
        )
        self.assertTrue(cfg.require_trusted_binary_paths)
        self.assertEqual(cfg.trusted_binary_prefixes, ["/opt/tools"])


class TestApplicationProtectionConfig(unittest.TestCase):
    def test_default_auto_modes_are_observe(self):
        cfg = config_mod.ApplicationProtectionConfig()
        self.assertFalse(cfg.enabled)
        self.assertEqual(cfg.effective_guardrail_mode("codex"), "observe")
        self.assertEqual(cfg.effective_asset_policy_mode("codex"), "observe")

    def test_top_level_action_opt_in(self):
        cfg = config_mod._merge_application_protection(
            {
                "guardrail": {"mode": "action"},
                "asset_policy": {"mode": "action"},
            }
        )
        self.assertEqual(cfg.effective_guardrail_mode("codex"), "action")
        self.assertEqual(cfg.effective_asset_policy_mode("codex"), "action")


class TestHookJudgeGateRoundTrip(unittest.TestCase):
    """Opt-out persistence for the hook-lane judge keys.

    The omitempty strip pops empty ``hook_connectors`` / zero
    ``hook_timeout`` from the serialized dict, and the nested merge in
    ``save()`` used to preserve any on-disk key the new dict omitted —
    so an operator could opt IN but never opt OUT: clearing the gate
    reported success while ``['*']`` was resurrected from the file on
    every save. ``_OWNED_NESTED_KEYS`` closes that; these tests pin the
    full file round trip both ways.
    """

    def _fresh_config(self):
        cfg = default_config()
        cfg.data_dir = tempfile.mkdtemp()
        return cfg

    def _save_and_reload(self, cfg):
        cfg.save()
        with patch.dict(os.environ, {"DEFENSECLAW_HOME": cfg.data_dir}):
            return config_mod.load()

    def test_opt_in_then_opt_out_persists(self):
        cfg = self._fresh_config()
        cfg.guardrail.judge.hook_connectors = ["*"]
        cfg.guardrail.judge.hook_timeout = 9.0
        loaded = self._save_and_reload(cfg)
        self.assertEqual(loaded.guardrail.judge.hook_connectors, ["*"])
        self.assertEqual(loaded.guardrail.judge.hook_timeout, 9.0)

        # Opt out: the cleared values must survive the save/merge.
        loaded.guardrail.judge.hook_connectors = []
        loaded.guardrail.judge.hook_timeout = 0.0
        reloaded = self._save_and_reload(loaded)
        self.assertEqual(reloaded.guardrail.judge.hook_connectors, [])
        self.assertEqual(reloaded.guardrail.judge.hook_timeout, 0.0)

        # And the keys are gone from the file (omitempty parity), not
        # merely zeroed.
        with open(os.path.join(loaded.data_dir, "config.yaml")) as f:
            text = f.read()
        self.assertNotIn("hook_connectors", text)
        self.assertNotIn("hook_timeout", text)

    def test_explicit_list_replaces_star_on_disk(self):
        cfg = self._fresh_config()
        cfg.guardrail.judge.hook_connectors = ["*"]
        loaded = self._save_and_reload(cfg)
        loaded.guardrail.judge.hook_connectors = ["hermes"]
        reloaded = self._save_and_reload(loaded)
        self.assertEqual(reloaded.guardrail.judge.hook_connectors, ["hermes"])

    def test_never_opted_in_stays_clean(self):
        cfg = self._fresh_config()
        cfg.save()
        with open(os.path.join(cfg.data_dir, "config.yaml")) as f:
            text = f.read()
        self.assertNotIn("hook_connectors", text)
        self.assertNotIn("hook_timeout", text)

    def test_stale_writer_does_not_delete_concurrent_gate(self):
        # A long-lived process (TUI, open wizard) that loaded the config
        # BEFORE another terminal ran `guardrail judge add hermes` holds
        # an empty in-memory gate. Its later save of an unrelated change
        # must NOT delete the gate the other process wrote — only a
        # process that actually loaded a value and cleared it may drop
        # the key (parity with the authoritative_base rescue for dict
        # paths).
        fresh = self._fresh_config()
        data_dir = fresh.data_dir
        fresh.save()
        with patch.dict(os.environ, {"DEFENSECLAW_HOME": data_dir}):
            stale = config_mod.load()  # gate absent at load

            # Concurrent writer adds the gate on disk.
            other = config_mod.load()
            other.guardrail.judge.hook_connectors = ["hermes"]
            other.guardrail.judge.hook_timeout = 7.0
            other.save()

            # Stale process saves an unrelated change.
            stale.gateway.port = 19999
            stale.save()

            reloaded = config_mod.load()
        self.assertEqual(reloaded.guardrail.judge.hook_connectors, ["hermes"])
        self.assertEqual(reloaded.guardrail.judge.hook_timeout, 7.0)
        self.assertEqual(reloaded.gateway.port, 19999)

    def test_agent_gateway_and_root_scope_survive_a_cli_save(self):
        # connectors.agent_gateway and guardrail.chains (1.0.6) are gateway
        # settings the CLI does not model: an unrelated CLI save keeps them.
        fresh = self._fresh_config()
        data_dir = fresh.data_dir
        fresh.save()
        cfg_path = os.path.join(data_dir, "config.yaml")
        import yaml as _yaml

        with open(cfg_path) as f:
            raw = _yaml.safe_load(f)
        raw["connectors"] = {"agent_gateway": {"enabled": True, "instance_name": "gas"}}
        raw.setdefault("guardrail", {})["chains"] = {"root_scope": True}
        with open(cfg_path, "w") as f:
            _yaml.safe_dump(raw, f, sort_keys=False)

        with patch.dict(os.environ, {"DEFENSECLAW_HOME": data_dir}):
            cfg = config_mod.load()
            cfg.gateway.port = 19998
            cfg.save()
        with open(cfg_path) as f:
            saved = _yaml.safe_load(f)
        self.assertEqual(saved["connectors"], {"agent_gateway": {"enabled": True, "instance_name": "gas"}})
        self.assertEqual(saved["guardrail"]["chains"], {"root_scope": True})
        self.assertEqual(saved["gateway"]["port"], 19998)

    def test_dotted_literal_unknown_key_is_rejected_by_v8_schema(self):
        # v8 is closed-world: a dotted literal is not an extension escape
        # hatch and must not be confused with the modeled nested path.
        fresh = self._fresh_config()
        data_dir = fresh.data_dir
        fresh.save()
        cfg_path = os.path.join(data_dir, "config.yaml")
        import yaml as _yaml

        with open(cfg_path) as f:
            raw = _yaml.safe_load(f)
        raw.setdefault("guardrail", {})["judge.hook_connectors"] = ["custom-ext"]
        with open(cfg_path, "w") as f:
            _yaml.safe_dump(raw, f, sort_keys=False)

        with patch.dict(os.environ, {"DEFENSECLAW_HOME": data_dir}):
            cfg = config_mod.load()
            # Any write validates the whole candidate, so the unknown key
            # blocks it (an unchanged save writes nothing).
            cfg.gateway.port = 19998
            with self.assertRaises(V8ConfigError):
                cfg.save()


class TestMergeFunctions(unittest.TestCase):
    def test_merge_gateway_watcher_none(self):
        gw = _merge_gateway_watcher(None)
        self.assertTrue(gw.enabled)
        self.assertTrue(gw.skill.enabled)
        # GAP-2357: same default as the gateway (viper gateway.watcher.*.take_action).
        self.assertTrue(gw.skill.take_action)
        self.assertTrue(gw.plugin.take_action)
        # GAP-2382: the mcp watcher block is modeled with the gateway default too.
        self.assertTrue(gw.mcp.take_action)
        self.assertFalse(_merge_gateway_watcher({"mcp": {"take_action": False}}).mcp.take_action)

    def test_merge_gateway_watcher_with_data(self):
        gw = _merge_gateway_watcher({"enabled": True, "skill": {"enabled": False, "dirs": ["/tmp"]}})
        self.assertTrue(gw.enabled)
        self.assertFalse(gw.skill.enabled)
        self.assertEqual(gw.skill.dirs, ["/tmp"])

    def test_merge_gateway_watcher_with_plugin(self):
        gw = _merge_gateway_watcher(
            {
                "enabled": True,
                "plugin": {
                    "enabled": False,
                    "take_action": True,
                    "dirs": ["/opt/plugins"],
                },
            }
        )
        self.assertTrue(gw.enabled)
        self.assertFalse(gw.plugin.enabled)
        self.assertTrue(gw.plugin.take_action)
        self.assertEqual(gw.plugin.dirs, ["/opt/plugins"])

        gw_no_plugin = _merge_gateway_watcher({"enabled": True})
        self.assertEqual(gw_no_plugin.plugin, GatewayWatcherPluginConfig())

    def test_merge_gateway_watchdog_defaults_and_explicit_disable(self):
        self.assertEqual(_merge_gateway_watchdog(None).enabled, True)
        watchdog = _merge_gateway_watchdog({"enabled": False, "interval": 17, "debounce": 4})
        self.assertFalse(watchdog.enabled)
        self.assertEqual(watchdog.interval, 17)
        self.assertEqual(watchdog.debounce, 4)


class TestDefaultConfig(unittest.TestCase):
    def test_default_config_structure(self):
        cfg = default_config()
        self.assertIsInstance(cfg, Config)
        self.assertTrue(cfg.data_dir.endswith(".defenseclaw"))
        self.assertTrue(cfg.audit_db.endswith("audit.db"))
        self.assertEqual(cfg.claw.mode, "openclaw")
        self.assertEqual(cfg.gateway.port, 18789)
        self.assertEqual(cfg.gateway.api_bind, "")
        self.assertEqual(cfg.gateway.api_port, 18970)
        self.assertTrue(cfg.gateway.watcher.enabled)
        self.assertTrue(cfg.gateway.watcher.skill.enabled)
        self.assertTrue(cfg.gateway.watcher.skill.take_action)
        self.assertTrue(cfg.gateway.watchdog.enabled)
        self.assertEqual(cfg.gateway.watchdog.interval, 30)
        self.assertEqual(cfg.gateway.watchdog.debounce, 2)

    def test_default_skill_scanner_config(self):
        cfg = default_config()
        sc = cfg.scanners.skill_scanner
        # The recommended default: the quiet policy with the LLM judge.
        self.assertTrue(sc.use_llm)
        self.assertEqual(sc.policy, "quiet")
        self.assertFalse(sc.use_behavioral)
        self.assertFalse(sc.enable_meta)
        self.assertFalse(sc.use_trigger)
        self.assertFalse(sc.analyzers.virustotal.enabled)
        self.assertFalse(sc.analyzers.aidefense.enabled)
        self.assertEqual(sc.llm_consensus_runs, 0)
        self.assertTrue(sc.lenient)

    def test_default_mcp_scanner_config(self):
        cfg = default_config()
        mc = cfg.scanners.mcp_scanner
        self.assertEqual(mc.analyzers, "auto")
        self.assertFalse(mc.scan_prompts)
        self.assertFalse(mc.scan_resources)
        self.assertFalse(mc.scan_instructions)

    def test_default_asset_policy_runtime_detection_scope(self):
        cfg = default_config()
        self.assertFalse(cfg.asset_policy.enabled)
        self.assertTrue(cfg.asset_policy.mcp.runtime_detection.enabled)
        self.assertTrue(cfg.asset_policy.mcp.runtime_detection.terminal_commands)
        self.assertFalse(cfg.asset_policy.skill.runtime_detection.enabled)
        self.assertFalse(cfg.asset_policy.plugin.runtime_detection.enabled)

    def test_claude_alias_roster_dedupes_and_validation_rejects_duplicates(self):
        cfg = default_config()
        cfg.guardrail.connectors = {
            "claudecode": PerConnectorGuardrailConfig(),
            "claude-code": PerConnectorGuardrailConfig(),
        }
        self.assertEqual(cfg.active_connectors(), ["claudecode"])
        with self.assertRaisesRegex(ValueError, "refer to the same connector"):
            cfg.guardrail.validate()


class TestConfigLoadSave(unittest.TestCase):
    def test_clearing_v4_judge_fields_keeps_migrated_v5_values_on_disk(self):
        # GAP-2176: load copies v4 judge.{model,api_key_env,api_base} into
        # judge.llm; clearing the v4 fields and saving must not lose them.
        with tempfile.TemporaryDirectory() as tmpdir:
            data_dir = os.path.realpath(tmpdir)
            Path(data_dir, "config.yaml").write_text(
                "config_version: 8\n"
                f"data_dir: {data_dir}\n"
                "guardrail:\n"
                "  judge:\n"
                "    model: judge-v4-model\n"
                "    api_key_env: DC_V4_JUDGE_KEY\n"
                "    api_base: https://judge-v4.example\n",
                encoding="utf-8",
            )
            cfg = load(data_dir=data_dir)
            judge = cfg.guardrail.judge
            judge.model = judge.api_key_env = judge.api_base = ""
            cfg.save()

            judge = load(data_dir=data_dir).guardrail.judge

        self.assertEqual((judge.model, judge.api_key_env, judge.api_base), ("", "", ""))
        self.assertEqual(judge.llm.model, "judge-v4-model")
        self.assertEqual(judge.llm.api_key_env, "DC_V4_JUDGE_KEY")
        self.assertEqual(judge.llm.base_url, "https://judge-v4.example")

    def test_load_records_the_generation_of_the_bytes_it_read(self):
        # r103 GAP-0021: an install decision names the config generation it
        # used; unknown (-1) when config.generation.json does not record the
        # bytes load() read.
        with tempfile.TemporaryDirectory() as tmpdir:
            data_dir = os.path.realpath(tmpdir)
            path = Path(data_dir, "config.yaml")
            path.write_text(f"config_version: 8\ndata_dir: {data_dir}\n", encoding="utf-8")
            cfg = load(data_dir=data_dir)
            self.assertEqual(cfg._loaded_generation, -1)
            cfg.save()
            saved = load(data_dir=data_dir)
            self.assertGreaterEqual(saved._loaded_generation, 1)
            self.assertNotIn("_loaded_generation", path.read_text(encoding="utf-8"))
            path.write_text(path.read_text(encoding="utf-8") + "# hand edit\n", encoding="utf-8")
            self.assertEqual(load(data_dir=data_dir)._loaded_generation, -1)

    def test_load_survives_a_malformed_generation_record(self):
        # A malformed config.generation.json is ancillary: config.yaml still
        # loads, with the generation unknown.
        from defenseclaw import config_writer

        with tempfile.TemporaryDirectory() as tmpdir:
            data_dir = os.path.realpath(tmpdir)
            config_path = Path(data_dir, "config.yaml")
            config_path.write_text(f"config_version: 8\ndata_dir: {data_dir}\n", encoding="utf-8")
            record = Path(config_writer.generation_path(str(config_path)))
            for body in ('{"generation": null}', '{"generation": [1]}', '{"generation": Infinity}'):
                record.write_text(body, encoding="utf-8")
                self.assertEqual(load(data_dir=data_dir)._loaded_generation, -1, body)

    def test_load_missing_config_returns_defaults(self):
        with patch("defenseclaw.config.default_data_path") as mock_dp:
            mock_dp.return_value = Path(tempfile.mkdtemp()) / ".defenseclaw"
            cfg = load()
            self.assertIsInstance(cfg, Config)
            self.assertEqual(cfg.claw.mode, "openclaw")

    def test_load_missing_guardrail_connector_falls_back_to_claw_mode(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            data_dir = Path(tmpdir) / ".defenseclaw"
            data_dir.mkdir()
            (data_dir / "config.yaml").write_text(
                "claw:\n  mode: codex\n"
                "guardrail:\n  enabled: true\n  port: 4000\n",
                encoding="utf-8",
            )
            with patch("defenseclaw.config.default_data_path", return_value=data_dir):
                cfg = load()
        self.assertEqual(cfg.guardrail.connector, "")
        self.assertEqual(cfg.active_connector(), "codex")

    def test_load_resolves_relative_device_key_beneath_configured_data_dir(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            data_dir = os.path.realpath(tmpdir)
            Path(data_dir, "config.yaml").write_text(
                "config_version: 8\n"
                f"data_dir: {data_dir}\n"
                "gateway:\n"
                "  device_key_file: identity/device.key\n",
                encoding="utf-8",
            )

            cfg = load(data_dir=data_dir)

        self.assertEqual(
            cfg.gateway.device_key_file,
            os.path.join(data_dir, "identity", "device.key"),
        )

    def test_relative_device_key_resolver_rejects_nonlocal_spellings(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            data_dir = os.path.realpath(tmpdir)
            self.assertEqual(
                config_mod._resolve_relative_gateway_device_key_file(
                    os.path.join("~", "device.key"),
                    data_dir,
                ),
                os.path.join(data_dir, "~", "device.key"),
            )
            for key_file in (
                "../outside/device.key",
                r"C:device.key",
                r"\device.key",
                "device.key:stream",
            ):
                with self.subTest(key_file=key_file):
                    self.assertIsNone(
                        config_mod._resolve_relative_gateway_device_key_file(
                            key_file,
                            data_dir,
                        )
                    )

    def test_save_and_reload(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Config(
                data_dir=tmpdir,
                audit_db=os.path.join(tmpdir, "audit.db"),
                quarantine_dir=os.path.join(tmpdir, "quarantine"),
                plugin_dir=os.path.join(tmpdir, "plugins"),
                policy_dir=os.path.join(tmpdir, "policies"),
                environment="macos",
                gateway=GatewayConfig(api_bind="10.0.0.8"),
            )
            cfg.save()

            import yaml
            config_file = os.path.join(tmpdir, "config.yaml")
            self.assertTrue(os.path.exists(config_file))

            with open(config_file) as f:
                raw = yaml.safe_load(f)
            self.assertEqual(raw.get("environment", detect_environment()), "macos")
            self.assertEqual(raw["data_dir"], tmpdir)
            self.assertEqual(raw["gateway"]["api_bind"], "10.0.0.8")
            self.assertNotIn("config_reload", raw["gateway"])

    def test_gateway_config_reload_restart_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Config(
                data_dir=tmpdir,
                audit_db=os.path.join(tmpdir, "audit.db"),
                quarantine_dir=os.path.join(tmpdir, "quarantine"),
                plugin_dir=os.path.join(tmpdir, "plugins"),
                policy_dir=os.path.join(tmpdir, "policies"),
                gateway=GatewayConfig(
                    config_reload=GatewayConfigReloadConfig(mode="restart"),
                ),
            )
            cfg.save()

            import yaml
            config_file = os.path.join(tmpdir, "config.yaml")
            with open(config_file) as f:
                raw = yaml.safe_load(f)
            self.assertEqual(raw["gateway"]["config_reload"]["mode"], "restart")

            with patch("defenseclaw.config.default_data_path", return_value=Path(tmpdir)):
                reloaded = load()
            self.assertEqual(reloaded.gateway.config_reload.mode, "restart")

    def test_gateway_watchdog_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Config(
                data_dir=tmpdir,
                audit_db=os.path.join(tmpdir, "audit.db"),
                quarantine_dir=os.path.join(tmpdir, "quarantine"),
                plugin_dir=os.path.join(tmpdir, "plugins"),
                policy_dir=os.path.join(tmpdir, "policies"),
                gateway=GatewayConfig(
                    watchdog=GatewayWatchdogConfig(enabled=False, interval=17, debounce=4),
                ),
            )
            cfg.save()
            with patch("defenseclaw.config.default_data_path", return_value=Path(tmpdir)):
                reloaded = load()
            self.assertFalse(reloaded.gateway.watchdog.enabled)
            self.assertEqual(reloaded.gateway.watchdog.interval, 17)
            self.assertEqual(reloaded.gateway.watchdog.debounce, 4)

    def test_gateway_config_reload_mode_is_normalized(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Config(
                data_dir=tmpdir,
                audit_db=os.path.join(tmpdir, "audit.db"),
                quarantine_dir=os.path.join(tmpdir, "quarantine"),
                plugin_dir=os.path.join(tmpdir, "plugins"),
                policy_dir=os.path.join(tmpdir, "policies"),
                gateway=GatewayConfig(
                    config_reload=GatewayConfigReloadConfig(mode=" Restart "),
                ),
            )
            cfg.save()

            import yaml

            with open(os.path.join(tmpdir, "config.yaml")) as handle:
                raw = yaml.safe_load(handle)
            self.assertEqual(raw["gateway"]["config_reload"]["mode"], "restart")

            with patch("defenseclaw.config.default_data_path", return_value=Path(tmpdir)):
                reloaded = load()
            self.assertEqual(reloaded.gateway.config_reload.mode, "restart")

    def test_gateway_config_reload_mode_rejects_unknown_value(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_file = Path(tmpdir) / "config.yaml"
            config_file.write_text(
                "gateway:\n  config_reload:\n    mode: reload\n",
                encoding="utf-8",
            )
            with patch("defenseclaw.config.default_data_path", return_value=Path(tmpdir)):
                with self.assertRaisesRegex(ValueError, "config_reload.mode"):
                    load()

    def test_save_and_reload_preserves_watch_rescan_fields(self):
        import yaml
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Config(
                data_dir=tmpdir,
                audit_db=os.path.join(tmpdir, "audit.db"),
                quarantine_dir=os.path.join(tmpdir, "quarantine"),
                plugin_dir=os.path.join(tmpdir, "plugins"),
                policy_dir=os.path.join(tmpdir, "policies"),
                environment="linux",
                watch=WatchConfig(
                    debounce_ms=750,
                    auto_block=False,
                    rescan_enabled=False,
                    rescan_interval_min=15,
                ),
            )
            cfg.save()

            config_file = os.path.join(tmpdir, "config.yaml")
            with open(config_file) as f:
                raw = yaml.safe_load(f)

            self.assertFalse(raw["watch"]["rescan_enabled"])
            self.assertEqual(raw["watch"]["rescan_interval_min"], 15)

            with patch("defenseclaw.config.default_data_path") as mock_dp:
                mock_dp.return_value = Path(tmpdir)
                loaded = load()

            self.assertFalse(loaded.watch.rescan_enabled)
            self.assertEqual(loaded.watch.rescan_interval_min, 15)

    def test_asset_policy_roundtrip(self):
        import yaml
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Config(
                data_dir=tmpdir,
                audit_db=os.path.join(tmpdir, "audit.db"),
                quarantine_dir=os.path.join(tmpdir, "quarantine"),
                plugin_dir=os.path.join(tmpdir, "plugins"),
                policy_dir=os.path.join(tmpdir, "policies"),
                environment="linux",
                asset_policy=AssetPolicyConfig(enabled=True, mode="action"),
            )
            cfg.asset_policy.mcp.registry_required = True
            cfg.asset_policy.mcp.registry = [AssetPolicyRule(name="github", connector="codex")]
            cfg.asset_policy.skill.default = "deny"
            cfg.save()

            config_file = os.path.join(tmpdir, "config.yaml")
            with open(config_file) as f:
                raw = yaml.safe_load(f)

            self.assertTrue(raw["asset_policy"]["enabled"])
            self.assertEqual(raw["asset_policy"]["mode"], "action")
            self.assertTrue(raw["asset_policy"]["mcp"]["registry_required"])
            self.assertEqual(raw["asset_policy"]["mcp"]["registry"][0]["name"], "github")
            # GAP-0060: only what differs from the defaults is written.
            self.assertEqual(raw["asset_policy"]["skill"], {"default": "deny"})

            with patch("defenseclaw.config.default_data_path") as mock_dp:
                mock_dp.return_value = Path(tmpdir)
                loaded = load()

            self.assertTrue(loaded.asset_policy.enabled)
            self.assertEqual(loaded.asset_policy.mode, "action")
            self.assertTrue(loaded.asset_policy.mcp.registry_required)
            self.assertEqual(loaded.asset_policy.mcp.registry[0].connector, "codex")
            self.assertEqual(loaded.asset_policy.skill.default, "deny")

    def test_asset_policy_connectors_roundtrip(self):
        # OTHER-7: per-connector overrides survive a save/load cycle, and the
        # serialized YAML drops None per-type blocks + inherited scalars.
        import yaml
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Config(
                data_dir=tmpdir,
                audit_db=os.path.join(tmpdir, "audit.db"),
                quarantine_dir=os.path.join(tmpdir, "quarantine"),
                plugin_dir=os.path.join(tmpdir, "plugins"),
                policy_dir=os.path.join(tmpdir, "policies"),
                environment="linux",
                asset_policy=AssetPolicyConfig(enabled=True, mode="observe"),
            )
            cfg.asset_policy.connectors = {
                "codex": PerConnectorAssetPolicy(
                    mode="action",
                    mcp=PerConnectorAssetTypePolicy(
                        registry_required=True, registry_empty_action="deny",
                    ),
                ),
                "hermes": PerConnectorAssetPolicy(mode="observe"),
            }
            cfg.save()

            config_file = os.path.join(tmpdir, "config.yaml")
            with open(config_file) as f:
                raw = yaml.safe_load(f)

            conns = raw["asset_policy"]["connectors"]
            self.assertEqual(conns["codex"]["mode"], "action")
            self.assertTrue(conns["codex"]["mcp"]["registry_required"])
            self.assertEqual(conns["codex"]["mcp"]["registry_empty_action"], "deny")
            # None per-type blocks + inherited scalars are not serialized.
            self.assertNotIn("skill", conns["codex"])
            self.assertNotIn("plugin", conns["codex"])
            self.assertNotIn("default", conns["codex"]["mcp"])
            self.assertEqual(conns["hermes"], {"mode": "observe"})

            with patch("defenseclaw.config.default_data_path") as mock_dp:
                mock_dp.return_value = Path(tmpdir)
                loaded = load()

            pc = loaded.asset_policy.connectors["codex"]
            self.assertEqual(pc.mode, "action")
            self.assertTrue(pc.mcp.registry_required)
            self.assertEqual(pc.mcp.registry_empty_action, "deny")
            self.assertIsNone(pc.skill)
            self.assertEqual(loaded.asset_policy.effective_mode("codex"), "action")
            self.assertEqual(loaded.asset_policy.effective_mode("hermes"), "observe")

    def test_empty_profile_hilt_inherits_global_hilt(self):
        guardrail = _merge_guardrail(
            {
                "hilt": {"enabled": True},
                "connectors": {"cursor": {"hilt": {}}},
                "profiles": {
                    "baseline": {"hilt": {}, "connectors": {"codex": {"hilt": {}}}},
                },
            },
            "/tmp",
        )
        profile = guardrail.profiles["baseline"]
        self.assertIsNone(profile.hilt)
        self.assertIsNone(profile.connectors["codex"].hilt)
        self.assertFalse(guardrail.connectors["cursor"].hilt.enabled)

    def test_guardrail_profiles_and_ide_inventory_roundtrip(self):
        # Parity with internal/config: profiles, ordered assignments, the
        # default profile and the two ai_discovery identity keys survive a
        # save/load cycle, and unset fields stay omitted (Go omitempty).
        import yaml
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Config(
                data_dir=tmpdir,
                audit_db=os.path.join(tmpdir, "audit.db"),
                quarantine_dir=os.path.join(tmpdir, "quarantine"),
                plugin_dir=os.path.join(tmpdir, "plugins"),
                policy_dir=os.path.join(tmpdir, "policies"),
                environment="linux",
                guardrail=_merge_guardrail(
                    {
                        "profiles": {
                            "contractors": {
                                "mode": "action",
                                "block_at": "medium",
                                "connectors": {"codex": {"mode": "observe"}},
                            }
                        },
                        "profile_assignments": [
                            {"profile": "contractors", "match": {"groups": ["CORP\\Contractors"]}},
                        ],
                        "default_profile": "contractors",
                    },
                    tmpdir,
                ),
                ai_discovery=config_mod._merge_ai_discovery(
                    {
                        "enabled": True,
                        "ide_inventory": "ai_only",
                        "include_user_principal": True,
                        "trusted_ad_child_domains": ["emea.corp.example.com"],
                    }
                ),
            )
            cfg.save()

            with open(os.path.join(tmpdir, "config.yaml")) as f:
                raw = yaml.safe_load(f)
            self.assertEqual(
                raw["guardrail"]["profiles"],
                {"contractors": {"mode": "action", "block_at": "MEDIUM", "connectors": {"codex": {"mode": "observe"}}}},
            )
            self.assertEqual(
                raw["guardrail"]["profile_assignments"],
                [{"profile": "contractors", "match": {"groups": ["CORP\\Contractors"]}}],
            )
            self.assertEqual(raw["guardrail"]["default_profile"], "contractors")
            self.assertEqual(raw["ai_discovery"]["ide_inventory"], "ai_only")
            self.assertTrue(raw["ai_discovery"]["include_user_principal"])
            self.assertEqual(raw["ai_discovery"]["trusted_ad_child_domains"], ["emea.corp.example.com"])

            with patch("defenseclaw.config.default_data_path") as mock_dp:
                mock_dp.return_value = Path(tmpdir)
                loaded = load()
            self.assertEqual(loaded.guardrail.profiles["contractors"].connectors["codex"].mode, "observe")
            self.assertEqual(loaded.guardrail.profile_assignments[0].match.groups, ["CORP\\Contractors"])
            self.assertEqual(loaded.ai_discovery.ide_inventory, "ai_only")
            self.assertEqual(loaded.ai_discovery.trusted_ad_child_domains, ["emea.corp.example.com"])

            loaded.guardrail.profiles = {}
            loaded.guardrail.profile_assignments = []
            loaded.guardrail.default_profile = ""
            loaded.ai_discovery.ide_inventory = "all"
            loaded.ai_discovery.include_user_principal = False
            loaded.ai_discovery.trusted_ad_child_domains = []
            loaded.save()
            with open(os.path.join(tmpdir, "config.yaml")) as f:
                raw = yaml.safe_load(f)
            for key in ("profiles", "profile_assignments", "default_profile"):
                self.assertFalse(raw.get("guardrail", {}).get(key))
            self.assertNotIn("ide_inventory", raw.get("ai_discovery", {}))
            self.assertNotIn("include_user_principal", raw.get("ai_discovery", {}))
            self.assertNotIn("trusted_ad_child_domains", raw.get("ai_discovery", {}))

            # A hand-written unquoted off is the string off to the gateway
            # (YAML 1.2); YAML 1.1 made it False, read as all, and a save then
            # failed v8 validation.
            config_file = os.path.join(tmpdir, "config.yaml")
            with open(config_file, "a") as f:
                f.write("ai_discovery:\n  enabled: true\n  ide_inventory: off\n")
            with patch("defenseclaw.config.default_data_path") as mock_dp:
                mock_dp.return_value = Path(tmpdir)
                loaded = load()
            self.assertEqual(loaded.ai_discovery.ide_inventory, "off")
            loaded.ai_discovery.enabled = False
            loaded.save()
            with open(config_file) as f:
                self.assertEqual(config_mod.parse_config_yaml(f.read())["ai_discovery"]["ide_inventory"], "off")

    def test_skill_manifest_opt_in_roundtrip_keeps_collection_disabled(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "config.yaml"
            cfg = Config(
                data_dir=tmpdir,
                audit_db=str(root / "audit.db"),
                quarantine_dir=str(root / "quarantine"),
                plugin_dir=str(root / "plugins"),
                policy_dir=str(root / "policies"),
                environment="linux",
            )
            cfg.ai_discovery.enabled = True
            cfg.ai_discovery.ide_inventory = "ai_only"
            cfg.save()
            raw = config_mod.parse_config_yaml(config_path.read_text())
            self.assertNotIn("include_skill_manifests", raw["ai_discovery"])

            cfg.ai_discovery.include_skill_manifests = True
            cfg.save()
            raw = config_mod.parse_config_yaml(config_path.read_text())
            self.assertTrue(raw["ai_discovery"]["include_skill_manifests"])
            with patch("defenseclaw.config.default_data_path", return_value=root):
                loaded = load()
                self.assertTrue(loaded.ai_discovery.include_skill_manifests)
                enabled_before = loaded.ai_discovery.enabled
                scope_before = loaded.ai_discovery.ide_inventory
                loaded.ai_discovery.include_skill_manifests = False
                loaded.save()
                saved = load()
            raw = config_mod.parse_config_yaml(config_path.read_text())
            self.assertNotIn("include_skill_manifests", raw["ai_discovery"])
            self.assertFalse(saved.ai_discovery.include_skill_manifests)
            self.assertEqual(saved.ai_discovery.enabled, enabled_before)
            self.assertEqual(saved.ai_discovery.ide_inventory, scope_before)

    def test_global_only_asset_policy_omits_connectors_key(self):
        # An enabled-but-global-only config must NOT emit `connectors:` so it
        # stays byte-identical to a pre-OTHER-7 config (omitempty mirror).
        import yaml
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Config(
                data_dir=tmpdir,
                audit_db=os.path.join(tmpdir, "audit.db"),
                quarantine_dir=os.path.join(tmpdir, "quarantine"),
                plugin_dir=os.path.join(tmpdir, "plugins"),
                policy_dir=os.path.join(tmpdir, "policies"),
                environment="linux",
                asset_policy=AssetPolicyConfig(enabled=True, mode="action"),
            )
            cfg.save()
            with open(os.path.join(tmpdir, "config.yaml")) as f:
                raw = yaml.safe_load(f)
            self.assertIn("asset_policy", raw)
            self.assertNotIn("connectors", raw["asset_policy"])

    def test_asset_policy_validate_rejects_duplicate_connector_alias(self):
        cfg = AssetPolicyConfig(
            enabled=True,
            connectors={
                "claude-code": PerConnectorAssetPolicy(mode="action"),
                "claude_code": PerConnectorAssetPolicy(mode="observe"),
            },
        )
        with self.assertRaises(ValueError):
            cfg.validate()

    def test_asset_policy_validate_rejects_bad_mode(self):
        cfg = AssetPolicyConfig(
            enabled=True,
            connectors={"codex": PerConnectorAssetPolicy(mode="enforce")},
        )
        with self.assertRaises(ValueError):
            cfg.validate()

    def test_asset_policy_validate_rejects_bad_empty_action(self):
        cfg = AssetPolicyConfig(
            enabled=True,
            connectors={
                "codex": PerConnectorAssetPolicy(
                    mcp=PerConnectorAssetTypePolicy(registry_empty_action="nope"),
                ),
            },
        )
        with self.assertRaises(ValueError):
            cfg.validate()


class TestClawPaths(unittest.TestCase):
    def test_claw_home_dir_expands_tilde(self):
        cfg = Config(claw=ClawConfig(home_dir="~/.openclaw"))
        home = cfg.claw_home_dir()
        self.assertFalse(home.startswith("~"))
        self.assertTrue(home.endswith(".openclaw"))

    def test_mcp_servers_from_file(self):
        from defenseclaw.config import _read_mcp_servers_from_file
        with tempfile.TemporaryDirectory() as tmpdir:
            oc_data = {
                "mcp": {
                    "servers": {
                        "test-server": {"command": "npx", "args": ["-y", "test-srv"]},
                        "remote": {"url": "https://example.com/mcp"},
                    }
                }
            }
            oc_json = os.path.join(tmpdir, "openclaw.json")
            with open(oc_json, "w") as f:
                json.dump(oc_data, f)

            servers = _read_mcp_servers_from_file(oc_json)
            self.assertEqual(len(servers), 2)
            by_name = {s.name: s for s in servers}
            self.assertIn("test-server", by_name)
            self.assertEqual(by_name["test-server"].command, "npx")
            self.assertEqual(by_name["remote"].url, "https://example.com/mcp")

    def test_mcp_servers_no_mcp_block(self):
        from defenseclaw.config import _read_mcp_servers_from_file
        with tempfile.TemporaryDirectory() as tmpdir:
            oc_data = {"agents": {"defaults": {}}}
            oc_json = os.path.join(tmpdir, "openclaw.json")
            with open(oc_json, "w") as f:
                json.dump(oc_data, f)

            servers = _read_mcp_servers_from_file(oc_json)
            self.assertEqual(servers, [])

    def test_mcp_servers_missing_file(self):
        from defenseclaw.config import _read_mcp_servers_from_file
        servers = _read_mcp_servers_from_file("/tmp/nonexistent/openclaw.json")
        self.assertEqual(servers, [])

    def test_parse_mcp_servers_dict(self):
        from defenseclaw.config import _parse_mcp_servers_dict
        servers = _parse_mcp_servers_dict({
            "srv-a": {"command": "npx", "args": ["-y", "srv"]},
            "srv-b": {"url": "https://example.com", "transport": "sse"},
        })
        self.assertEqual(len(servers), 2)
        by_name = {s.name: s for s in servers}
        self.assertEqual(by_name["srv-b"].transport, "sse")

    def test_skill_dirs_no_openclaw_json(self):
        cfg = Config(claw=ClawConfig(
            home_dir="/tmp/nonexistent-oc",
            config_file="/tmp/nonexistent-oc/openclaw.json",
        ))
        dirs = cfg.skill_dirs()
        workspace = os.path.join("/tmp/nonexistent-oc", "workspace", "skills")
        expected = os.path.join("/tmp/nonexistent-oc", "skills")
        self.assertIn(workspace, dirs)
        self.assertIn(expected, dirs)

    def test_skill_dirs_with_openclaw_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            workspace = os.path.join(tmpdir, "project-workspace")
            oc_data = {
                "agents": {"defaults": {"workspace": workspace}},
                "skills": {"load": {"extraDirs": ["/tmp/extra-skills"]}},
            }
            oc_json = os.path.join(tmpdir, "openclaw.json")
            with open(oc_json, "w") as f:
                json.dump(oc_data, f)

            cfg = Config(claw=ClawConfig(
                home_dir=tmpdir,
                config_file=oc_json,
            ))
            dirs = cfg.skill_dirs()
            self.assertIn(os.path.join(workspace, "skills"), dirs)
            self.assertIn(os.path.join(tmpdir, "skills"), dirs)
            self.assertIn("/tmp/extra-skills", dirs)

    def test_plugin_dirs(self):
        cfg = Config(claw=ClawConfig(home_dir="/tmp/test-oc"))
        dirs = cfg.plugin_dirs()
        self.assertEqual(len(dirs), 1)
        self.assertEqual(dirs[0], os.path.join("/tmp/test-oc", "extensions"))

    def test_installed_skill_candidates(self):
        cfg = Config(claw=ClawConfig(
            home_dir="/tmp/test-oc",
            config_file="/tmp/nonexistent/openclaw.json",
        ))
        candidates = cfg.installed_skill_candidates("my-skill")
        self.assertTrue(all(c.endswith("my-skill") for c in candidates))

    def test_installed_skill_candidates_strips_prefix(self):
        cfg = Config(claw=ClawConfig(
            home_dir="/tmp/test-oc",
            config_file="/tmp/nonexistent/openclaw.json",
        ))
        candidates = cfg.installed_skill_candidates("@org/my-skill")
        self.assertTrue(all(c.endswith("my-skill") for c in candidates))


class TestInspectLLMConfig(unittest.TestCase):
    def test_defaults(self):
        llm = InspectLLMConfig()
        self.assertEqual(llm.provider, "")
        self.assertEqual(llm.model, "")
        self.assertEqual(llm.api_key, "")
        self.assertEqual(llm.api_key_env, "")
        self.assertEqual(llm.timeout, 30)
        self.assertEqual(llm.max_retries, 3)

    def test_resolved_api_key_direct(self):
        llm = InspectLLMConfig(api_key="direct-key")
        self.assertEqual(llm.resolved_api_key(), "direct-key")

    def test_resolved_api_key_from_env(self):
        llm = InspectLLMConfig(api_key="fallback", api_key_env="TEST_LLM_KEY_XYZ")
        os.environ["TEST_LLM_KEY_XYZ"] = "env-key"
        try:
            self.assertEqual(llm.resolved_api_key(), "env-key")
        finally:
            del os.environ["TEST_LLM_KEY_XYZ"]

    def test_resolved_api_key_env_takes_precedence(self):
        """When both api_key and api_key_env are set and the env var exists, env wins."""
        llm = InspectLLMConfig(api_key="direct", api_key_env="TEST_LLM_KEY_PREC")
        os.environ["TEST_LLM_KEY_PREC"] = "from-env"
        try:
            self.assertEqual(llm.resolved_api_key(), "from-env")
        finally:
            del os.environ["TEST_LLM_KEY_PREC"]

    def test_resolved_api_key_env_unset_falls_back(self):
        """When api_key_env is set but the env var doesn't exist, fall back to api_key."""
        llm = InspectLLMConfig(api_key="fallback", api_key_env="TEST_LLM_NONEXISTENT_XYZ")
        os.environ.pop("TEST_LLM_NONEXISTENT_XYZ", None)
        self.assertEqual(llm.resolved_api_key(), "fallback")

    def test_resolved_api_key_empty(self):
        llm = InspectLLMConfig()
        self.assertEqual(llm.resolved_api_key(), "")


class TestConfigResolveLLM(unittest.TestCase):
    """``Config.resolve_llm`` merges top-level ``llm:`` with a per-component
    override block. This test class pins the precedence so the wrong scanner
    doesn't silently pick up the wrong key when operators layer overrides.

    Precedence (high -> low):
      1. ``<path>.llm`` override block
      2. top-level ``cfg.llm``
      3. ``DEFENSECLAW_LLM_MODEL`` env (model only)
      4. legacy ``default_llm_model`` / ``default_llm_api_key_env``
    """

    def setUp(self):
        from defenseclaw.config import LLMConfig
        self.LLMConfig = LLMConfig

    def _make_cfg(self):
        """Build a minimal Config without touching disk."""
        from defenseclaw.config import Config
        return Config(data_dir=tempfile.mkdtemp())

    def tearDown(self):
        os.environ.pop("DEFENSECLAW_LLM_MODEL", None)

    def test_empty_path_returns_top_level(self):
        cfg = self._make_cfg()
        cfg.llm = self.LLMConfig(provider="openai", model="gpt-4o")
        got = cfg.resolve_llm()
        self.assertEqual(got.model, "gpt-4o")
        self.assertEqual(got.provider, "openai")

    def test_mcp_override_beats_top_level(self):
        cfg = self._make_cfg()
        cfg.llm = self.LLMConfig(provider="openai", model="gpt-4o", api_key_env="DEFENSECLAW_LLM_KEY")
        cfg.scanners.mcp_scanner.llm = self.LLMConfig(model="gpt-4o-mini", api_key_env="MCP_KEY")
        got = cfg.resolve_llm("scanners.mcp")
        self.assertEqual(got.model, "gpt-4o-mini")
        self.assertEqual(got.provider, "openai", "provider should inherit when override is empty")
        self.assertEqual(got.api_key_env, "MCP_KEY")

    def test_skill_override_partial_inherits(self):
        cfg = self._make_cfg()
        cfg.llm = self.LLMConfig(provider="anthropic", model="claude-3-5-sonnet", base_url="https://top")
        cfg.scanners.skill_scanner.llm = self.LLMConfig(model="claude-3-5-haiku")
        got = cfg.resolve_llm("scanners.skill")
        self.assertEqual(got.model, "claude-3-5-haiku")
        self.assertEqual(got.provider, "anthropic")
        self.assertEqual(got.base_url, "https://top")

    def test_plugin_override_resolves(self):
        cfg = self._make_cfg()
        cfg.llm = self.LLMConfig(model="top")
        cfg.scanners.plugin_llm = self.LLMConfig(model="plugin-override")
        got = cfg.resolve_llm("scanners.plugin")
        self.assertEqual(got.model, "plugin-override")

    def test_guardrail_override_resolves(self):
        cfg = self._make_cfg()
        cfg.llm = self.LLMConfig(provider="openai", model="gpt-4o")
        cfg.guardrail.llm = self.LLMConfig(model="gpt-4o-mini")
        got = cfg.resolve_llm("guardrail")
        self.assertEqual(got.model, "gpt-4o-mini")
        self.assertEqual(got.provider, "openai")

    def test_guardrail_judge_override_resolves(self):
        cfg = self._make_cfg()
        cfg.llm = self.LLMConfig(model="top")
        cfg.guardrail.judge.llm = self.LLMConfig(model="judge-override")
        got = cfg.resolve_llm("guardrail.judge")
        self.assertEqual(got.model, "judge-override")

    def test_unknown_path_returns_top_level(self):
        cfg = self._make_cfg()
        cfg.llm = self.LLMConfig(model="top")
        got = cfg.resolve_llm("scanners.does_not_exist")
        # Unknown paths warn but degrade gracefully rather than crashing —
        # operators relying on DEFENSECLAW_LLM_KEY shouldn't see an outage
        # over a typo'd override path.
        self.assertEqual(got.model, "top")

    def test_env_fallback_fills_empty_model(self):
        os.environ["DEFENSECLAW_LLM_MODEL"] = "openai/gpt-4o-from-env"
        cfg = self._make_cfg()
        got = cfg.resolve_llm()
        self.assertEqual(got.model, "openai/gpt-4o-from-env")

    def test_legacy_default_llm_model_back_compat(self):
        cfg = self._make_cfg()
        cfg.default_llm_model = "openai/gpt-4o-legacy"
        got = cfg.resolve_llm()
        self.assertEqual(got.model, "openai/gpt-4o-legacy")

    def test_legacy_default_llm_api_key_env_back_compat(self):
        cfg = self._make_cfg()
        cfg.default_llm_api_key_env = "LEGACY_KEY_ENV"
        got = cfg.resolve_llm()
        self.assertEqual(got.api_key_env, "LEGACY_KEY_ENV")

    def test_env_beats_legacy_default_llm_model(self):
        os.environ["DEFENSECLAW_LLM_MODEL"] = "env-wins"
        cfg = self._make_cfg()
        cfg.default_llm_model = "legacy-loses"
        got = cfg.resolve_llm()
        self.assertEqual(got.model, "env-wins")


class TestCiscoAIDefenseConfig(unittest.TestCase):
    def test_defaults(self):
        aid = CiscoAIDefenseConfig()
        self.assertEqual(aid.endpoint, "https://us.api.inspect.aidefense.security.cisco.com")
        self.assertEqual(aid.api_key, "")
        self.assertEqual(aid.api_key_env, "")
        self.assertEqual(aid.timeout_ms, 3000)
        self.assertEqual(aid.enabled_rules, [])

    def test_resolved_api_key_direct(self):
        aid = CiscoAIDefenseConfig(api_key="cisco-key", api_key_env="")
        self.assertEqual(aid.resolved_api_key(), "cisco-key")

    def test_resolved_api_key_from_env(self):
        aid = CiscoAIDefenseConfig(api_key="fallback", api_key_env="TEST_CISCO_KEY_XYZ")
        os.environ["TEST_CISCO_KEY_XYZ"] = "env-cisco-key"
        try:
            self.assertEqual(aid.resolved_api_key(), "env-cisco-key")
        finally:
            del os.environ["TEST_CISCO_KEY_XYZ"]

    def test_resolved_api_key_no_env_no_direct(self):
        aid = CiscoAIDefenseConfig(api_key_env="")
        self.assertEqual(aid.resolved_api_key(), "")


class TestMergeInspectLLM(unittest.TestCase):
    def test_none_returns_defaults(self):
        llm = _merge_inspect_llm(None)
        self.assertEqual(llm.provider, "")
        self.assertEqual(llm.timeout, 30)

    def test_partial_override(self):
        llm = _merge_inspect_llm({"provider": "openai", "model": "gpt-4o"})
        self.assertEqual(llm.provider, "openai")
        self.assertEqual(llm.model, "gpt-4o")
        self.assertEqual(llm.api_key, "")
        self.assertEqual(llm.timeout, 30)

    def test_full_override(self):
        llm = _merge_inspect_llm({
            "provider": "anthropic",
            "model": "claude-sonnet-4-20250514",
            "api_key": "sk-123",
            "api_key_env": "MY_KEY",
            "base_url": "https://custom.api",
            "timeout": 60,
            "max_retries": 5,
        })
        self.assertEqual(llm.provider, "anthropic")
        self.assertEqual(llm.api_key, "sk-123")
        self.assertEqual(llm.timeout, 60)
        self.assertEqual(llm.max_retries, 5)


class TestMergeCiscoAIDefense(unittest.TestCase):
    def test_none_returns_defaults(self):
        aid = _merge_cisco_ai_defense(None)
        self.assertIn("aidefense.security.cisco.com", aid.endpoint)
        self.assertEqual(aid.api_key_env, "")
        self.assertEqual(aid.timeout_ms, 3000)

    def test_override(self):
        aid = _merge_cisco_ai_defense({
            "endpoint": "https://eu.api.example.com",
            "api_key": "aid-key-123",
            "timeout_ms": 5000,
            "enabled_rules": ["rule1", "rule2"],
        })
        self.assertEqual(aid.endpoint, "https://eu.api.example.com")
        self.assertEqual(aid.api_key, "aid-key-123")
        self.assertEqual(aid.timeout_ms, 5000)
        self.assertEqual(aid.enabled_rules, ["rule1", "rule2"])


class TestMergeMCPScannerClean(unittest.TestCase):
    """Verify MCPScannerConfig no longer has LLM or AI Defense fields."""

    def test_no_llm_fields(self):
        cfg = MCPScannerConfig()
        self.assertFalse(hasattr(cfg, "llm_provider"))
        self.assertFalse(hasattr(cfg, "llm_api_key"))
        self.assertFalse(hasattr(cfg, "llm_model"))
        self.assertFalse(hasattr(cfg, "api_key"))
        self.assertFalse(hasattr(cfg, "endpoint_url"))

    def test_merge_mcp_scanner_ignores_old_fields(self):
        cfg = _merge_mcp_scanner({
            "binary": "mcp-scanner",
            "analyzers": "yara",
            "llm_provider": "openai",
            "api_key": "stale-key",
        })
        self.assertFalse(hasattr(cfg, "binary"))
        self.assertEqual(cfg.analyzers, "yara")
        self.assertFalse(hasattr(cfg, "llm_provider"))
        self.assertFalse(hasattr(cfg, "api_key"))


class TestSkillScannerConfigClean(unittest.TestCase):
    """Verify SkillScannerConfig no longer has LLM or AI Defense fields."""

    def test_no_llm_fields(self):
        cfg = SkillScannerConfig()
        self.assertFalse(hasattr(cfg, "llm_provider"))
        self.assertFalse(hasattr(cfg, "llm_model"))
        self.assertFalse(hasattr(cfg, "llm_api_key"))
        self.assertFalse(hasattr(cfg, "aidefense_api_key"))

    def test_scanner_specific_fields_remain(self):
        cfg = SkillScannerConfig(
            use_llm=True, use_behavioral=True,
            llm_consensus_runs=3, policy="strict",
        )
        self.assertTrue(cfg.use_llm)
        self.assertTrue(cfg.use_behavioral)
        self.assertEqual(cfg.llm_consensus_runs, 3)
        self.assertEqual(cfg.policy, "strict")

    def test_a_v8_source_folds_its_retired_scanner_keys_into_analyzers(self):
        # GAP-0157: the models carry no v8-only fields; a version 8 source (a
        # Secure Client document is never migrated) is read through analyzers.
        from defenseclaw.config import _merge_skill_scanner_analyzers

        folded = _merge_skill_scanner_analyzers(
            {"use_virustotal": True, "use_aidefense": True, "virustotal_api_key_env": "VT_KEY"}
        )
        self.assertTrue(folded.virustotal.enabled and folded.aidefense.enabled)
        self.assertEqual(folded.virustotal.api_key_env, "VT_KEY")
        written = _merge_skill_scanner_analyzers(
            {"use_virustotal": True, "analyzers": {"virustotal": {"enabled": False}}}
        )
        self.assertFalse(written.virustotal.enabled)
        self.assertFalse(hasattr(SkillScannerConfig(), "use_virustotal"))


class TestConfigTopLevelSections(unittest.TestCase):
    def test_default_config_has_inspect_llm(self):
        cfg = default_config()
        self.assertIsInstance(cfg.inspect_llm, InspectLLMConfig)
        self.assertEqual(cfg.inspect_llm.timeout, 30)

    def test_default_config_has_cisco_ai_defense(self):
        cfg = default_config()
        self.assertIsInstance(cfg.cisco_ai_defense, CiscoAIDefenseConfig)
        self.assertIn("aidefense.security.cisco.com", cfg.cisco_ai_defense.endpoint)

    def test_save_and_reload_preserves_new_sections(self):
        import yaml
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Config(
                data_dir=tmpdir,
                audit_db=os.path.join(tmpdir, "audit.db"),
                quarantine_dir=os.path.join(tmpdir, "quarantine"),
                plugin_dir=os.path.join(tmpdir, "plugins"),
                policy_dir=os.path.join(tmpdir, "policies"),
                environment="macos",
                inspect_llm=InspectLLMConfig(
                    provider="anthropic",
                    model="claude-sonnet-4-20250514",
                    api_key="sk-test-123",
                    timeout=45,
                ),
                cisco_ai_defense=CiscoAIDefenseConfig(
                    endpoint="https://eu.api.example.com",
                    api_key="aid-456",
                    timeout_ms=5000,
                ),
            )
            cfg.save()

            with open(os.path.join(tmpdir, "config.yaml")) as f:
                raw = yaml.safe_load(f)

            self.assertEqual(raw["inspect_llm"]["provider"], "anthropic")
            self.assertEqual(raw["inspect_llm"]["model"], "claude-sonnet-4-20250514")
            self.assertEqual(raw["inspect_llm"]["api_key"], "sk-test-123")
            self.assertEqual(raw["inspect_llm"]["timeout"], 45)

            self.assertEqual(raw["cisco_ai_defense"]["endpoint"], "https://eu.api.example.com")
            self.assertEqual(raw["cisco_ai_defense"]["api_key"], "aid-456")
            self.assertEqual(raw["cisco_ai_defense"]["timeout_ms"], 5000)

    def test_save_and_reload_guardrail_openshell(self):
        import yaml
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Config(
                data_dir=tmpdir,
                audit_db=os.path.join(tmpdir, "audit.db"),
                quarantine_dir=os.path.join(tmpdir, "quarantine"),
                plugin_dir=os.path.join(tmpdir, "plugins"),
                policy_dir=os.path.join(tmpdir, "policies"),
                environment="linux",
                guardrail=GuardrailConfig(host="10.200.0.1"),
                sandbox=SandboxConfig(enabled=True),
            )
            cfg.save()

            config_file = os.path.join(tmpdir, "config.yaml")
            with open(config_file) as f:
                raw = yaml.safe_load(f)
            self.assertEqual(raw["guardrail"]["host"], "10.200.0.1")
            self.assertIs(raw["openshell"]["enabled"], True)
            self.assertNotIn("mode", raw["openshell"])
            self.assertNotIn("sandbox", raw)

    def test_load_reads_new_sections(self):
        import yaml
        with tempfile.TemporaryDirectory() as tmpdir:
            config_data = {
                "data_dir": tmpdir,
                "inspect_llm": {
                    "provider": "openai",
                    "model": "gpt-4o",
                    "api_key": "sk-openai-key",
                    "timeout": 60,
                },
                "cisco_ai_defense": {
                    "endpoint": "https://custom.endpoint.com",
                    "api_key": "custom-cisco-key",
                    "timeout_ms": 10000,
                    "enabled_rules": ["rule-a"],
                },
            }
            with open(os.path.join(tmpdir, "config.yaml"), "w") as f:
                yaml.dump(config_data, f)

            with patch("defenseclaw.config.default_data_path") as mock_dp:
                mock_dp.return_value = Path(tmpdir)
                cfg = load()

            self.assertEqual(cfg.inspect_llm.provider, "openai")
            self.assertEqual(cfg.inspect_llm.model, "gpt-4o")
            self.assertEqual(cfg.inspect_llm.api_key, "sk-openai-key")
            self.assertEqual(cfg.inspect_llm.timeout, 60)

            self.assertEqual(cfg.cisco_ai_defense.endpoint, "https://custom.endpoint.com")
            self.assertEqual(cfg.cisco_ai_defense.api_key, "custom-cisco-key")
            self.assertEqual(cfg.cisco_ai_defense.timeout_ms, 10000)
            self.assertEqual(cfg.cisco_ai_defense.enabled_rules, ["rule-a"])

    def test_load_without_new_sections_uses_defaults(self):
        import yaml
        with tempfile.TemporaryDirectory() as tmpdir:
            config_data = {"data_dir": tmpdir, "environment": "linux"}
            with open(os.path.join(tmpdir, "config.yaml"), "w") as f:
                yaml.dump(config_data, f)

            with patch("defenseclaw.config.default_data_path") as mock_dp:
                mock_dp.return_value = Path(tmpdir)
                cfg = load()

            self.assertEqual(cfg.inspect_llm.provider, "")
            self.assertEqual(cfg.inspect_llm.timeout, 30)
            self.assertIn("aidefense.security.cisco.com", cfg.cisco_ai_defense.endpoint)

    def test_load_warns_once_for_same_legacy_llm_fields(self):
        import yaml

        with tempfile.TemporaryDirectory() as tmpdir:
            config_data = {
                "data_dir": tmpdir,
                "guardrail": {
                    "judge": {
                        "model": "gpt-4o-mini",
                        "api_key_env": "OPENAI_API_KEY",
                        "api_base": "https://api.example.test/v1",
                    }
                },
            }
            with open(os.path.join(tmpdir, "config.yaml"), "w") as f:
                yaml.dump(config_data, f)

            with (
                patch("defenseclaw.config.default_data_path") as mock_dp,
                patch.object(config_mod, "_llm_migration_warned_keys", set()),
                self.assertLogs("defenseclaw.config", level="WARNING") as logs,
            ):
                mock_dp.return_value = Path(tmpdir)
                config_mod.load()
                config_mod.load()

            output = "\n".join(logs.output)
            self.assertEqual(output.count("deprecated v4 LLM fields detected"), 1)
            self.assertIn("guardrail.judge.{model,api_key_env,api_base}", output)

    def test_guardrail_config_has_no_cisco_ai_defense(self):
        """GuardrailConfig no longer nests CiscoAIDefenseConfig."""
        from defenseclaw.config import GuardrailConfig
        gc = GuardrailConfig()
        self.assertFalse(hasattr(gc, "cisco_ai_defense"))


class TestGatewayResolvedToken(unittest.TestCase):
    # Helper to wipe both gateway env vars from the test env so each
    # case starts from a known-empty baseline. `patch.dict(..., clear=False)`
    # only ADDS keys; leaking env vars from the developer's shell would
    # silently make these tests false-positive.
    _GATEWAY_VARS = ("DEFENSECLAW_GATEWAY_TOKEN", "OPENCLAW_GATEWAY_TOKEN", "MY_TOK")

    def _clean_env(self, **overrides: str) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k not in self._GATEWAY_VARS}
        env.update(overrides)
        return env

    def test_empty_token_env_prefers_defenseclaw_over_openclaw(self):
        """DEFENSECLAW_ wins over OPENCLAW_ when both are present.

        The Go gateway writes ``DEFENSECLAW_GATEWAY_TOKEN`` on first
        boot; old installs may still have ``OPENCLAW_GATEWAY_TOKEN``
        in their dotenv. We must prefer the new name so the back-compat
        shim doesn't silently route through stale credentials.
        """
        gw = GatewayConfig(token_env="", token="")
        env = self._clean_env(
            DEFENSECLAW_GATEWAY_TOKEN="new-token",
            OPENCLAW_GATEWAY_TOKEN="legacy-token",
        )
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(gw.resolved_token(), "new-token")

    def test_openclaw_env_is_never_the_master(self):
        """R-TOK: OPENCLAW_GATEWAY_TOKEN is only the OpenClaw credential.

        With DEFENSECLAW_ unset the master is empty (the gateway and
        ``defenseclaw migrate`` mint one), whether token_env is empty or
        names the OpenClaw variable; a DEFENSECLAW_ value equal to it does
        not count either.
        """
        env = self._clean_env(OPENCLAW_GATEWAY_TOKEN="oc-token")
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(GatewayConfig(token_env="", token="").resolved_token(), "")
            self.assertEqual(GatewayConfig(token_env="OPENCLAW_GATEWAY_TOKEN").resolved_token(), "")
            os.environ["DEFENSECLAW_GATEWAY_TOKEN"] = "oc-token"
            self.assertEqual(GatewayConfig().resolved_token(), "")
            os.environ["DEFENSECLAW_GATEWAY_TOKEN"] = "dc-token"
            self.assertEqual(GatewayConfig(token_env="OPENCLAW_GATEWAY_TOKEN").resolved_token(), "dc-token")

    def test_custom_token_env_takes_precedence_over_both_defaults(self):
        """Operator-pinned env var beats both DEFENSECLAW_ and OPENCLAW_."""
        gw = GatewayConfig(token_env="MY_TOK", token="inline")
        env = self._clean_env(
            MY_TOK="from-env",
            DEFENSECLAW_GATEWAY_TOKEN="dc-tok",
            OPENCLAW_GATEWAY_TOKEN="oc-tok",
        )
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(gw.resolved_token(), "from-env")

    def test_custom_token_env_empty_falls_through_to_defenseclaw(self):
        """Stale ``token_env`` pointing at an unset var falls through.

        This is the exact case that bites operators upgrading from
        OpenClaw: ``bootstrap.py`` wrote ``token_env=OPENCLAW_GATEWAY_TOKEN``
        on first install, the operator never touched that var, and the
        Go gateway only writes ``DEFENSECLAW_GATEWAY_TOKEN``. Without
        the fall-through the CLI raises 'gateway token unavailable'
        even though the right token is sitting in os.environ.
        """
        gw = GatewayConfig(token_env="MY_TOK", token="literal-fallback")
        env = self._clean_env(DEFENSECLAW_GATEWAY_TOKEN="dc-tok")
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(gw.resolved_token(), "dc-tok")

    def test_literal_token_is_last_resort_when_no_env_set(self):
        """When neither token_env nor the auto-detect vars are set,
        fall back to the literal ``self.token`` from config.yaml.
        Plaintext-secret deprecation is handled by `_warn_plaintext_secrets`.
        """
        gw = GatewayConfig(token_env="", token="literal-from-yaml")
        env = self._clean_env()
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(gw.resolved_token(), "literal-from-yaml")

    def test_returns_empty_when_nothing_configured(self):
        """No token anywhere → empty string. Callers gate on truthiness."""
        gw = GatewayConfig(token_env="", token="")
        env = self._clean_env()
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(gw.resolved_token(), "")


class TestGuardrailIntentScope(unittest.TestCase):
    def test_alert_refusal_says_which_values_to_use(self):
        gc = GuardrailConfig()
        gc.judge.intent_scope = "alert"
        with self.assertRaises(ValueError) as refused:
            gc.validate()
        self.assertEqual(
            str(refused.exception),
            "guardrail.judge.intent_scope: 'alert' is not available: the task-scope lane "
            "is shadow-only; use shadow or off",
        )
        for value in ("shadow", "off"):
            gc.judge.intent_scope = value
            gc.validate()


class TestGuardrailHostField(unittest.TestCase):
    def test_default_guardrail_host(self):
        gc = GuardrailConfig()
        self.assertEqual(gc.host, "localhost")

    def test_merge_guardrail_host_from_yaml(self):
        gc = _merge_guardrail({"host": "10.200.0.1"}, "/tmp")
        self.assertEqual(gc.host, "10.200.0.1")

    def test_merge_guardrail_host_default(self):
        gc = _merge_guardrail({}, "/tmp")
        self.assertEqual(gc.host, "localhost")

    def test_merge_guardrail_none(self):
        gc = _merge_guardrail(None, "/tmp")
        self.assertEqual(gc.host, "localhost")

    def test_merge_guardrail_private_upstreams(self):
        gc = _merge_guardrail(
            {"allow_private_upstreams": ["10.50.2.100", " 172.16.0.5 "]},
            "/tmp",
        )
        self.assertEqual(gc.allow_private_upstreams, ["10.50.2.100", "172.16.0.5"])

    def test_merge_guardrail_internal_domains(self):
        gc = _merge_guardrail({"internal_domains": ["corp.example.com", " "]}, "/tmp")
        self.assertEqual(gc.internal_domains, ["corp.example.com"])
        self.assertEqual(_merge_guardrail({}, "/tmp").internal_domains, [])
        self.assertEqual(_merge_guardrail({"internal_domains": "corp.example.com"}, "/tmp").internal_domains, [])

    def test_merge_guardrail_hilt_defaults_and_values(self):
        default_gc = _merge_guardrail({}, "/tmp")
        self.assertFalse(default_gc.hilt.enabled)
        self.assertEqual(default_gc.hilt.min_severity, "HIGH")

        configured = _merge_guardrail({"hilt": {"enabled": True, "min_severity": "medium"}}, "/tmp")
        self.assertTrue(configured.hilt.enabled)
        self.assertEqual(configured.hilt.min_severity, "MEDIUM")


class TestOpenShellLegacyKeys(unittest.TestCase):
    """The openshell-sandbox (0.0.x) sub-keys are accepted and ignored."""

    def test_merge_openshell_ignores_legacy_keys(self):
        oc = _merge_sandbox({
            "mode": "standalone",
            "binary": "openshell",
            "policy_dir": "/etc/openshell/policies",
            "version": "0.7.0",
            "sandbox_home": "/opt/sandbox",
            "auto_pair": False,
            "host_networking": True,
        })
        self.assertEqual(oc, SandboxConfig())
        self.assertEqual(_merge_sandbox(None), SandboxConfig())

    def test_load_accepts_legacy_openshell_keys(self):
        import yaml
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_data = {
                "openshell": {
                    "mode": "standalone",
                    "version": "0.7.0",
                    "sandbox_home": "/opt/sandbox",
                    "auto_pair": False,
                    "host_networking": False,
                },
            }
            with open(os.path.join(tmpdir, "config.yaml"), "w") as f:
                yaml.dump(cfg_data, f)

            with patch("defenseclaw.config.default_data_path") as mock_dp:
                mock_dp.return_value = Path(tmpdir)
                cfg = load()
                for key in ("mode", "sandbox_home", "version"):
                    self.assertFalse(hasattr(cfg.sandbox, key), key)


class TestAPIBindHost(unittest.TestCase):
    """Python twin of internal/config APIBindHost: api_bind, else loopback."""

    def _cfg(self, guardrail_host: str) -> Config:
        cfg = Config()
        cfg.guardrail.host = guardrail_host
        return cfg

    def test_gateway_client_host_prefers_api_bind(self):
        from defenseclaw.gateway import gateway_api_client_host

        # guardrail.host never moves the API: the retired standalone sandbox
        # kept it there, and the config_version 9 migration resets it.
        cfg = self._cfg("10.200.0.1")
        self.assertEqual(gateway_api_client_host(cfg), "127.0.0.1")
        cfg.gateway.api_bind = "127.0.0.2"
        self.assertEqual(gateway_api_client_host(cfg), "127.0.0.2")

    def test_api_bind_host_matches_the_shared_go_corpus(self):
        from defenseclaw.config import api_bind_host

        corpus_path = Path(__file__).resolve().parents[2] / "testdata" / "api_bind_host" / "cases.json"
        corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
        self.assertEqual(corpus["schema_version"], 2)
        for case in corpus["cases"]:
            with self.subTest(case=case["name"]):
                cfg = self._cfg(case["guardrail_host"])
                cfg.gateway.api_bind = case["api_bind"]
                self.assertEqual(api_bind_host(cfg), case["want"])
        self.assertEqual(api_bind_host(None), "127.0.0.1")

    def test_cli_sidecar_clients_honor_an_explicit_api_bind(self):
        # plugin, skill, and status dial the API where the gateway binds it.
        # (`defenseclaw upgrade` runs the release installer and dials no
        # sidecar.)
        from defenseclaw.commands import cmd_plugin, cmd_skill

        cfg = self._cfg("10.200.0.1")
        cfg.gateway.api_bind = "127.0.0.1"
        app = SimpleNamespace(cfg=cfg)
        self.assertEqual(cmd_plugin._api_bind_host(app), "127.0.0.1")
        self.assertEqual(cmd_skill._api_bind_host(app), "127.0.0.1")
        cfg.gateway.api_bind = "0.0.0.0"
        self.assertEqual(cmd_plugin._api_bind_host(app), "127.0.0.1")
        cfg.gateway.api_bind = ""
        self.assertEqual(cmd_skill._api_bind_host(app), "127.0.0.1")
class TestWebhookConfig(unittest.TestCase):
    """Tests for WebhookConfig, _merge_webhooks, and resolved_secret."""

    def test_merge_valid_yaml(self):
        raw = [
            {
                "url": "https://hooks.slack.com/services/T/B/xxx",
                "type": "slack",
                "secret_env": "SLACK_TOKEN",
                "min_severity": "MEDIUM",
                "events": ["block", "drift"],
                "timeout_seconds": 15,
                "enabled": True,
            },
            {
                "url": "https://pd.example.com",
                "type": "pagerduty",
                "enabled": False,
            },
        ]
        result = _merge_webhooks(raw)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0].url, "https://hooks.slack.com/services/T/B/xxx")
        self.assertEqual(result[0].type, "slack")
        self.assertEqual(result[0].min_severity, "MEDIUM")
        self.assertEqual(result[0].events, ["block", "drift"])
        self.assertEqual(result[0].timeout_seconds, 15)
        self.assertTrue(result[0].enabled)
        self.assertFalse(result[1].enabled)

    def test_merge_empty_and_none(self):
        self.assertEqual(_merge_webhooks(None), [])
        self.assertEqual(_merge_webhooks([]), [])

    def test_merge_skips_non_dict(self):
        result = _merge_webhooks(["not-a-dict", 42, None])
        self.assertEqual(result, [])

    def test_merge_defaults(self):
        result = _merge_webhooks([{}])
        self.assertEqual(len(result), 1)
        wh = result[0]
        self.assertEqual(wh.url, "")
        self.assertEqual(wh.type, "generic")
        self.assertEqual(wh.min_severity, "HIGH")
        self.assertEqual(wh.timeout_seconds, 10)
        # cooldown_seconds is tri-state: absent key -> None (dispatcher
        # default). Previously this field defaulted to 300 client-side,
        # which silently re-introduced the default on every YAML round
        # trip even when the YAML explicitly said ``0`` (disabled).
        self.assertIsNone(wh.cooldown_seconds)
        self.assertFalse(wh.enabled)

    def test_merge_preserves_cooldown_tristate(self):
        """nil / 0 / >0 for cooldown_seconds must survive round-trip."""
        result = _merge_webhooks([
            {},                              # key absent -> None
            {"cooldown_seconds": 0},         # explicit zero -> 0
            {"cooldown_seconds": 45},        # explicit positive -> 45
            {"cooldown_seconds": None},      # explicit null -> None
            {"cooldown_seconds": "bad"},     # invalid -> None
            {"cooldown_seconds": -1},        # negative -> None (rejected)
        ])
        self.assertEqual(len(result), 6)
        self.assertIsNone(result[0].cooldown_seconds)
        self.assertEqual(result[1].cooldown_seconds, 0)
        self.assertEqual(result[2].cooldown_seconds, 45)
        self.assertIsNone(result[3].cooldown_seconds)
        self.assertIsNone(result[4].cooldown_seconds)
        self.assertIsNone(result[5].cooldown_seconds)

    def test_resolved_secret_from_env(self):
        wh = WebhookConfig(secret_env="TEST_WH_SECRET_42")
        with patch.dict(os.environ, {"TEST_WH_SECRET_42": "s3cret"}):
            self.assertEqual(wh.resolved_secret(), "s3cret")

    def test_resolved_secret_missing_env(self):
        wh = WebhookConfig(secret_env="NONEXISTENT_VAR_99")
        env = os.environ.copy()
        env.pop("NONEXISTENT_VAR_99", None)
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(wh.resolved_secret(), "")

    def test_resolved_secret_no_env_configured(self):
        wh = WebhookConfig()
        self.assertEqual(wh.resolved_secret(), "")

    def test_roundtrip_preservation(self):
        """Ensure load() preserves webhooks from YAML so init doesn't drop them."""
        import yaml

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_data = {
                "webhooks": [
                    {
                        "url": "https://hooks.example.com/abc",
                        "type": "generic",
                        "enabled": True,
                        "min_severity": "LOW",
                    }
                ],
            }
            with open(os.path.join(tmpdir, "config.yaml"), "w") as f:
                yaml.dump(cfg_data, f)

            with patch("defenseclaw.config.default_data_path") as mock_dp:
                mock_dp.return_value = Path(tmpdir)
                cfg = load()
                self.assertEqual(len(cfg.webhooks), 1)
                self.assertEqual(cfg.webhooks[0].url, "https://hooks.example.com/abc")
                self.assertTrue(cfg.webhooks[0].enabled)
                self.assertEqual(cfg.webhooks[0].min_severity, "LOW")


class TestPolicyDirDefault(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "the managed standalone layout is a POSIX layout")
    def test_managed_standalone_layout_defaults_to_the_vendor_policy_folder(self):
        # Go resolves an omitted policy_dir there to the root-owned vendor
        # folder the gateway loads; Python reads the same tree.
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "config.yaml")
            with open(path, "w", encoding="utf-8") as f:
                f.write("config_version: 9\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\n")
            with (
                patch.dict(os.environ, {"DEFENSECLAW_CONFIG": path}),
                patch.dict(config_mod._STANDALONE_VENDOR_POLICY_DIRS, {path: "/opt/vendor/share/policies"}),
            ):
                self.assertEqual(load(data_dir=tmpdir).policy_dir, "/opt/vendor/share/policies")


if __name__ == "__main__":
    unittest.main()


@unittest.skipIf(sys.platform == "win32" or os.geteuid() == 0, "POSIX permissions as a regular account")
class UnreadableConfigTest(unittest.TestCase):
    # GAP-0398: a root-owned (unreadable) config.yaml is not a missing one.
    def test_load_refuses_instead_of_using_defaults(self):
        with tempfile.TemporaryDirectory() as data_dir:
            cfg_file = os.path.join(data_dir, "config.yaml")
            Path(cfg_file).write_text("config_version: 9\n")
            os.chmod(cfg_file, 0)
            try:
                with patch.object(config_mod, "config_path_for_data_dir", return_value=Path(cfg_file)):
                    with self.assertRaises(config_mod.ConfigVersionError):
                        config_mod.load(data_dir=data_dir)
                with patch.object(config_mod.os, "geteuid", return_value=os.getuid() + 1):
                    message = config_mod._unreadable_config_message(cfg_file, PermissionError(13, "Permission denied"))
                self.assertIn("sudo chown", message)
                self.assertIn(cfg_file, message)
            finally:
                os.chmod(cfg_file, 0o600)

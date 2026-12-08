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

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml
from defenseclaw.file_permissions import set_file_mode
from defenseclaw.migrations import MigrationError, _atomic_write_text, _pending_migration_steps

from tests.environment import source_package_env
from tests.permissions import assert_owner_only_file


class TestMigrationImportIsolation(unittest.TestCase):
    def test_target_migrations_load_with_legacy_config_cached(self):
        """A wheel replacement must not couple new migrations to old config."""
        script = """
import sys
import types

legacy_config = types.ModuleType("defenseclaw.config")
sys.modules["defenseclaw.config"] = legacy_config

import defenseclaw.migrations
assert not hasattr(legacy_config, "locked_file_update")
"""
        subprocess.run([sys.executable, "-c", script], check=True, env=source_package_env())


class TestPre10UpgradeRefused(unittest.TestCase):
    def test_config_version_below_8_raises_migration_error(self):
        with tempfile.TemporaryDirectory(prefix="dclaw-mig-pre10-") as tmp:
            cfg = os.path.join(tmp, "config.yaml")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write("config_version: 7\n")
            with self.assertRaisesRegex(MigrationError, "pre-1.0"):
                _pending_migration_steps(7, "0.8.4", tmp, cfg, 9)


class TestGuardrailConfigHookFailModeRoundTrip(unittest.TestCase):
    """The Python config dataclass MUST round-trip
    ``guardrail.hook_fail_mode`` through load/save without dropping
    or mutating it.
    """

    def test_loader_normalizes_typos_to_closed(self):
        from defenseclaw.config import _merge_guardrail

        gc = _merge_guardrail({"hook_fail_mode": "OpEn"}, "/tmp")
        self.assertEqual(gc.hook_fail_mode, "open")

        gc = _merge_guardrail({"hook_fail_mode": "klosed"}, "/tmp")
        self.assertEqual(gc.hook_fail_mode, "closed")

    def test_loader_accepts_explicit_closed(self):
        from defenseclaw.config import _merge_guardrail

        gc = _merge_guardrail({"hook_fail_mode": "closed"}, "/tmp")
        self.assertEqual(gc.hook_fail_mode, "closed")

    def test_default_is_closed_when_missing(self):
        from defenseclaw.config import _merge_guardrail

        gc = _merge_guardrail({"enabled": True}, "/tmp")
        self.assertEqual(gc.hook_fail_mode, "closed")


class TestAtomicWriteTextModePreservation(unittest.TestCase):
    """``_atomic_write_text`` must preserve an existing file's perms
    across a rewrite while still honouring the explicit ``mode`` for a
    freshly-created file."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="dclaw-mig-atomic-")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_preserves_existing_file_mode_on_rewrite(self):
        path = os.path.join(self.tmp, "config.yaml")
        with open(path, "w") as f:
            f.write("old\n")
        if os.name == "nt":
            with open(path, "r+") as f:
                set_file_mode(f.fileno(), path, 0o600)
        else:
            os.chmod(path, 0o600)

        self.assertTrue(_atomic_write_text(path, "new\n"))

        assert_owner_only_file(path)
        with open(path) as f:
            self.assertEqual(f.read(), "new\n")

    def test_uses_mode_param_for_new_file(self):
        path = os.path.join(self.tmp, "fresh.json")
        self.assertTrue(_atomic_write_text(path, "{}", mode=0o600))
        assert_owner_only_file(path)


class TestRefreshGuardrailProfilesNamesTheRebasedCopy(unittest.TestCase):
    """GAP-1480: an edited default pack that the v9 migration gave a 1.0 copy
    was reported as kept without this release's rules."""

    def test_names_the_copy_the_config_selects(self):
        from defenseclaw.guardrail_profiles import ProfileRefreshResult
        from defenseclaw.migrations import _refresh_guardrail_profiles

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        guardrail_dir = os.path.join(tmp, "policies", "guardrail")
        copy = os.path.join(guardrail_dir, "default-1.0")
        config_path = os.path.join(tmp, "config.yaml")
        with open(config_path, "w") as f:
            yaml.safe_dump({"config_version": 9, "guardrail": {"rule_pack": "custom-default", "custom_packs": {
                "custom-default": {"path": copy, "digest": "sha256:" + "b" * 64}}}}, f)
        kept = ProfileRefreshResult(
            kept_modified=["default", "strict"], kept_whole={"strict": "the rule C-1 is in a.yaml and in b.yaml"}
        )
        with patch("defenseclaw.guardrail_profiles.refresh_stock_profiles", return_value=kept), \
                patch("defenseclaw.migrations.ux.warn") as warn:
            _refresh_guardrail_profiles(tmp, config_path)
        lines = [call.args[0] for call in warn.call_args_list]
        self.assertEqual(len(lines), 2, lines)
        self.assertIn(f"its 1.0 copy {copy} (guardrail.custom_packs.custom-default)", lines[0])
        self.assertTrue(lines[1].startswith("kept guardrail rule pack strict in"), lines[1])
        self.assertIn("the rule C-1 is in a.yaml and in b.yaml", lines[1])


if __name__ == "__main__":
    unittest.main()

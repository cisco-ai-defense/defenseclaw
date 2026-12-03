# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""Tests for ``defenseclaw config``.

``validate`` is the most important surface — ``main.py`` runs it as a
pre-flight hook, so any regression here cascades into every command.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import click
import pytest
from click.testing import CliRunner

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from defenseclaw.commands import cmd_config
from defenseclaw.config import default_config
from defenseclaw.config_inspect import ConfigInspectError


def test_config_set_hilt_false_names_connector_override(monkeypatch) -> None:
    guardrail = SimpleNamespace(
        _connector_override=lambda _name: SimpleNamespace(hilt=SimpleNamespace(enabled=True))
    )
    cfg = SimpleNamespace(active_connectors=lambda: ["codex"], guardrail=guardrail)
    monkeypatch.setattr(cmd_config.config_module, "load", lambda: cfg)
    notes = cmd_config._shadowed_hilt_notes(  # noqa: SLF001 - config message regression.
        [SimpleNamespace(path="guardrail.hilt.enabled", value=False)]
    )
    assert "HILT remains on for codex" in notes[0]
    assert "guardrail hilt off" in notes[0]


def _pack_cfg(path: str, digest: str):
    pin = SimpleNamespace(path=path, digest=digest)
    return SimpleNamespace(guardrail=SimpleNamespace(custom_packs={"w5team": pin}))


def _valid_pack(files_digest: str):
    return SimpleNamespace(valid=True, error=None, summary={"files_digest": files_digest})


def test_config_set_custom_pack_names_a_pin_that_does_not_match(monkeypatch, tmp_path) -> None:
    # GAP-1076: the writer stored a stale pin and printed nothing; only use-pack refused it later.
    pack = tmp_path / "w5pack"
    pack.mkdir()
    lf, crlf = "a" * 64, "b" * 64
    monkeypatch.setattr(cmd_config.config_module, "load", lambda: _pack_cfg(str(pack), f"sha256:{lf}"))
    monkeypatch.setattr("defenseclaw.rulepack_validation.validate_rule_pack", lambda _path: _valid_pack(crlf))
    for change in (
        SimpleNamespace(path="guardrail.custom_packs.w5team", value={"path": str(pack), "digest": f"sha256:{lf}"}),
        SimpleNamespace(path="guardrail.custom_packs.w5team.digest", value=f"sha256:{lf}"),
    ):
        notes = cmd_config._custom_pack_registration_notes([change])  # noqa: SLF001 - message regression.
        assert len(notes) == 1
        assert "guardrail.custom_packs.w5team is registered but will not load" in notes[0]
        assert f"sha256:{lf}" in notes[0] and f"sha256:{crlf}" in notes[0]
        assert f"defenseclaw config set guardrail.custom_packs.w5team.digest sha256:{crlf}" in notes[0]


def test_config_set_custom_pack_is_quiet_for_a_matching_pin_and_other_keys(monkeypatch, tmp_path) -> None:
    pack = tmp_path / "w5pack"
    pack.mkdir()
    digest = "c" * 64
    monkeypatch.setattr(cmd_config.config_module, "load", lambda: _pack_cfg(str(pack), f"sha256:{digest}"))
    monkeypatch.setattr("defenseclaw.rulepack_validation.validate_rule_pack", lambda _path: _valid_pack(digest))
    change = SimpleNamespace(path="guardrail.custom_packs.w5team.digest", value=f"sha256:{digest}")
    assert cmd_config._custom_pack_registration_notes([change]) == []  # noqa: SLF001
    other = SimpleNamespace(path="guardrail.mode", value="observe")
    assert cmd_config._custom_pack_registration_notes([other]) == []  # noqa: SLF001
    unset = SimpleNamespace(path="guardrail.custom_packs.w5team", value=None, unset=True)
    assert cmd_config._custom_pack_registration_notes([unset]) == []  # noqa: SLF001


def test_config_set_custom_pack_names_a_missing_folder_and_an_invalid_pack(monkeypatch, tmp_path) -> None:
    change = SimpleNamespace(path="guardrail.custom_packs.w5team", value={"path": "x", "digest": "sha256:" + "d" * 64})
    gone = str(tmp_path / "missing")
    monkeypatch.setattr(cmd_config.config_module, "load", lambda: _pack_cfg(gone, "sha256:" + "d" * 64))
    notes = cmd_config._custom_pack_registration_notes([change])  # noqa: SLF001
    assert len(notes) == 1 and "is not a folder" in notes[0] and "will not load" in notes[0]

    pack = tmp_path / "bad"
    pack.mkdir()
    monkeypatch.setattr(cmd_config.config_module, "load", lambda: _pack_cfg(str(pack), "sha256:" + "d" * 64))
    issue = SimpleNamespace(code="inventory_unexpected", path="default/judge/injection.yaml", reason="unexpected YAML component")
    monkeypatch.setattr(
        "defenseclaw.rulepack_validation.validate_rule_pack",
        lambda _path: SimpleNamespace(valid=False, error=issue, summary={}),
    )
    notes = cmd_config._custom_pack_registration_notes([change])  # noqa: SLF001
    assert len(notes) == 1 and "is invalid (inventory_unexpected at default/judge/injection.yaml" in notes[0]
    assert "defenseclaw guardrail validate-pack" in notes[0]


def test_token_env_change_reports_broken_config_before_writer(monkeypatch) -> None:
    app = SimpleNamespace(cfg=None, logger=None)
    change = SimpleNamespace(path="gateway.token_env", value="NEW_TOKEN_NAME")
    monkeypatch.setattr(cmd_config.config_module, "load", lambda: (_ for _ in ()).throw(
        cmd_config.config_module.ConfigVersionError("config schema is invalid")
    ))
    with patch("defenseclaw.config_writer.apply") as writer:
        with pytest.raises(click.ClickException, match="config.yaml was not changed: config schema is invalid"):
            cmd_config._write_config_change(app, [change], None, "set")
    writer.assert_not_called()


def test_config_migrate_dry_run_ack_is_refused_before_anything_runs() -> None:
    # --dry-run writes nothing; --ack would mark migration-v9.json read (GAP-0627).
    with patch("defenseclaw.config_inspect.migrate_config_v9") as migrate:
        res = CliRunner().invoke(cmd_config.config_migrate, ["--dry-run", "--ack"])
    assert res.exit_code == 2
    assert "use one of them" in res.output
    migrate.assert_not_called()


class _IsolatedHome:
    """Context manager that redirects ``DEFENSECLAW_HOME`` to a tmpdir.

    The config module caches paths at import time, so we also patch the
    resolved ``config_path()``/``load()`` helpers to pick up the new
    home. This keeps the tests hermetic even when the developer has a
    real config on disk.
    """

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.config_path = self.home / "config.yaml"

    def __enter__(self):
        self._patches = [
            patch.dict(os.environ, {"DEFENSECLAW_HOME": str(self.home)}, clear=False),
            patch("defenseclaw.commands.cmd_config.config_module.config_path",
                  return_value=self.config_path),
        ]
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()
        return False


class ValidateConfigTests(unittest.TestCase):
    def test_missing_config_is_ok(self):
        """No config yet → soft-pass so recovery/init commands can run."""
        with _IsolatedHome() as env:
            self.assertFalse(env.config_path.exists())
            res = cmd_config.validate_config()
            self.assertTrue(res.ok)
            self.assertFalse(res.exists)

    def test_invalid_yaml_reports_parse_error(self):
        with _IsolatedHome() as env:
            # Guaranteed YAML parse error (dangling unclosed bracket).
            env.config_path.write_text(
                "config_version: 8\nguardrail:\n  port: [oops\n",
                encoding="utf-8",
            )
            with patch.object(
                cmd_config,
                "inspect_v8_config",
                side_effect=ConfigInspectError("invalid YAML source"),
            ):
                res = cmd_config.validate_config()
            self.assertFalse(res.ok)
            self.assertTrue(any("invalid YAML" in error for error in res.errors))

    def test_out_of_range_port_is_error(self):
        with _IsolatedHome() as env:
            env.config_path.write_text(
                # Minimal, but enough to parse. Everything not listed
                # takes its dataclass default via the loader.
                "config_version: 8\n"
                "observability: {}\n"
                "guardrail:\n"
                "  port: 99999\n"
                "  mode: observe\n"
                "  scanner_mode: local\n",
                encoding="utf-8",
            )
            with patch.object(
                cmd_config,
                "inspect_v8_config",
                side_effect=ConfigInspectError("guardrail.port: must be between 1 and 65535"),
            ):
                res = cmd_config.validate_config()
            self.assertFalse(res.ok)
            self.assertTrue(any("guardrail.port" in e for e in res.errors),
                            msg=f"errors were: {res.errors}")

    def test_bad_scanner_mode_is_error(self):
        with _IsolatedHome() as env:
            env.config_path.write_text(
                "config_version: 8\n"
                "observability: {}\n"
                "guardrail:\n"
                "  mode: observe\n"
                "  port: 4000\n"
                "  scanner_mode: bogus\n",
                encoding="utf-8",
            )
            with patch.object(
                cmd_config,
                "inspect_v8_config",
                side_effect=ConfigInspectError("guardrail.scanner_mode: unsupported value"),
            ):
                res = cmd_config.validate_config()
            self.assertFalse(res.ok)
            self.assertTrue(any("scanner_mode" in e for e in res.errors))

    def test_unplaced_go_refusal_names_the_field(self):
        """Go's runtime-loader refusals reach the wire only at "$".

        The Go decision stands; the Python mirror of the openshell checks
        names the field and what it takes (the #1019 retest).
        """
        generic = ConfigInspectError(
            "candidate field=$; reason=configuration could not be compiled safely",
            field_path="$",
            reason="configuration could not be compiled safely",
        )
        with _IsolatedHome() as env:
            env.config_path.write_text("config_version: 8\nopenshell:\n  binary: bin/openshell\n", encoding="utf-8")
            with patch.object(cmd_config, "inspect_v8_config", side_effect=generic):
                res = cmd_config.validate_config()
            self.assertFalse(res.ok)
            self.assertEqual(
                res.errors,
                ["line 3: openshell.binary: use a command name on PATH or an absolute path."],
            )

            # Nothing the mirror finds: Go's own words.
            env.config_path.write_text("config_version: 8\n", encoding="utf-8")
            with patch.object(cmd_config, "inspect_v8_config", side_effect=generic):
                res = cmd_config.validate_config()
            self.assertEqual(res.errors, [str(generic)])

            # A refusal Go placed keeps its field and reason, in plain words.
            placed = ConfigInspectError(
                "candidate field=$.openshell.llm; reason=[config_schema_invalid] …",
                field_path="$.openshell.llm",
                reason="[config_schema_invalid] unknown field",
            )
            env.config_path.write_text("config_version: 8\nopenshell:\n  binary: bin/openshell\n", encoding="utf-8")
            with patch.object(cmd_config, "inspect_v8_config", side_effect=placed):
                res = cmd_config.validate_config()
            self.assertEqual(res.errors, ["openshell.llm: unknown field. All fields: defenseclaw config reference --format json-schema"])

    def test_enum_refusal_names_line_value_and_allowed_values(self):
        # GAP-1499: no "candidate field=$...; reason=[config_schema_invalid]" record.
        refusal = ConfigInspectError(
            "candidate field=$.guardrail.mode; reason=...",
            field_path="$.guardrail.mode",
            reason='[config_schema_invalid] configuration violates the enum constraint; expected one of '
            '["observe","action"]; inspect the canonical v8 schema or generated reference and correct this field',
        )
        with _IsolatedHome() as env:
            env.config_path.write_text(
                "config_version: 8\nguardrail:\n  mode: enforce-everything\n", encoding="utf-8"
            )
            with patch.object(cmd_config, "inspect_v8_config", side_effect=refusal):
                res = cmd_config.validate_config()
        self.assertEqual(
            res.errors,
            [
                'line 3: guardrail.mode is "enforce-everything"; allowed values: observe, action.'
            ],
        )

    def test_enum_refusal_leaves_out_the_empty_unset_value(self):
        # GAP-0199: no "allowed values: , open, balanced, strict."
        refusal = ConfigInspectError(
            "candidate field=$.guardrail.profiles.p.sandbox.min_profile; reason=...",
            field_path="$.guardrail.profiles.p.sandbox.min_profile",
            reason='[config_schema_invalid] configuration violates the enum constraint; expected one of '
            '["","open","balanced","strict"]; inspect the config_version 9 settings reference and correct this field',
        )
        with _IsolatedHome() as env:
            env.config_path.write_text(
                "config_version: 9\nguardrail:\n  profiles:\n    p:\n      sandbox:\n        min_profile: none\n",
                encoding="utf-8",
            )
            with patch.object(cmd_config, "inspect_v8_config", side_effect=refusal):
                res = cmd_config.validate_config()
        self.assertEqual(
            res.errors,
            ['line 6: guardrail.profiles.p.sandbox.min_profile is "none"; allowed values: open, balanced, strict.'],
        )

    def test_length_refusal_names_the_fields_own_limit(self):
        # GAP-0181: the gateway's 512, not a fixed 4096.
        refusal = ConfigInspectError(
            "candidate field=$.openshell.admin.request_access; reason=...",
            field_path="$.openshell.admin.request_access",
            reason="[config_schema_invalid] configuration violates the maxLength constraint; expected a string of "
            "at most 512 characters (it has 513); inspect the config_version 9 settings reference and correct this field",
        )
        with _IsolatedHome() as env:
            env.config_path.write_text(
                "config_version: 9\nopenshell:\n  admin:\n    request_access: " + "a" * 513 + "\n",
                encoding="utf-8",
            )
            with patch.object(cmd_config, "inspect_v8_config", side_effect=refusal):
                res = cmd_config.validate_config()
        self.assertEqual(len(res.errors), 1, res.errors)
        self.assertIn("openshell.admin.request_access has 513 characters; the limit is 512.", res.errors[0])
        self.assertNotIn("4096", res.errors[0])

    def test_unknown_profile_refusal_names_the_assignment_and_its_line(self):
        # GAP-0288: no "candidate field=$; reason=configuration could not be compiled safely".
        refusal = ConfigInspectError(
            "candidate field=$.guardrail.profile_assignments[0].profile; reason=...",
            field_path="$.guardrail.profile_assignments[0].profile",
            reason='[config_semantic_invalid] unknown profile "ihs-nope"; '
            "guardrail.profiles defines ihs-a: use one of them, or define this one there",
        )
        with _IsolatedHome() as env:
            env.config_path.write_text(
                "config_version: 8\nguardrail:\n  profiles:\n    ihs-a: {mode: observe}\n"
                "  profile_assignments:\n    - profile: ihs-nope\n      match: {groups: [g]}\n",
                encoding="utf-8",
            )
            with patch.object(cmd_config, "inspect_v8_config", side_effect=refusal):
                res = cmd_config.validate_config()
        self.assertEqual(
            res.errors,
            [
                'line 6: guardrail.profile_assignments[0].profile: unknown profile "ihs-nope"; '
                "guardrail.profiles defines ihs-a: use one of them, or define this one there."
            ],
        )
        self.assertNotIn("defenseclaw init", " ".join(res.errors))

    def test_reference_yaml_drops_generator_header_and_help_names_json_schema(self):
        # GAP-1661: the YAML reference covers only observability; the help says
        # where every field is, and the output carries no repository paths.
        generated = (
            "# DEFENSECLAW CONFIGURATION v8 \u2014 OBSERVABILITY REFERENCE\n#\n"
            "# GENERATED FILE. DO NOT EDIT.\n"
            "# Canonical schema: schemas/config/v8/defenseclaw-config.schema.json\n"
            "# Generator: scripts/generate_observability_v8_reference.py\n#\n"
            "# This is the complete source-config surface.\nconfig_version: 8\n"
        )
        runner = CliRunner()
        with patch.object(cmd_config, "config_v8_reference", return_value=generated):
            res = runner.invoke(cmd_config.config_reference, [])
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertNotIn("DO NOT EDIT", res.output)
        self.assertNotIn("schemas/config", res.output)
        self.assertNotIn("#\n#\n", res.output)
        self.assertIn("config_version: 8", res.output)
        help_text = " ".join(runner.invoke(cmd_config.config_reference, ["--help"]).output.split())
        self.assertIn("json-schema prints the schema of every", help_text)

    def test_yaml_syntax_refusal_names_the_bad_line_and_parser_reason(self):
        # GAP-1430: validate named line 119 and a generic list for a bad line 118.
        generic = ConfigInspectError(
            "candidate field=$; reason=[yaml_syntax_invalid] configuration source is not valid YAML",
            field_path="$",
            reason="[yaml_syntax_invalid] configuration source is not valid YAML",
        )
        with _IsolatedHome() as env:
            env.config_path.write_text("config_version: 8\na: 1\nguardrail: [unclosed\n", encoding="utf-8")
            with patch.object(cmd_config, "inspect_v8_config", side_effect=generic):
                res = cmd_config.validate_config()
        self.assertEqual(len(res.errors), 1)
        self.assertTrue(res.errors[0].startswith("line 3, column 12: invalid YAML (expected ',' or ']'"), res.errors)
        self.assertNotIn("candidate field", res.errors[0])

    def test_unparsable_file_without_a_version_names_the_line_not_migrate(self):
        # GAP-0240: `openshell: [x` read as an older schema ("run migrate").
        with _IsolatedHome() as env:
            env.config_path.write_text("openshell: [dccert-block-marker\n", encoding="utf-8")
            res = cmd_config.validate_config()
        self.assertEqual(len(res.errors), 1, res.errors)
        self.assertTrue(res.errors[0].startswith("line 1, column 12: invalid YAML (expected ',' or ']'"), res.errors)
        self.assertNotIn("migrate", res.errors[0])

    def test_missing_secret_refusal_names_the_variable_and_keys_set(self):
        # GAP-1442: name the way out instead of "doctor --fix".
        refusal = ConfigInspectError(
            "candidate field=...",
            field_path='$.observability.destinations[0].headers["Galileo-API-Key"]',
            reason="[secret_reference_unresolved] required environment-backed secret is unavailable",
        )
        # setup galileo writes the {env: NAME} mapping form.
        for reference in ("${GALILEO_API_KEY}", "{env: GALILEO_API_KEY}"):
            with self.subTest(reference=reference), _IsolatedHome() as env:
                env.config_path.write_text(
                    "config_version: 8\nobservability:\n  destinations:\n    - name: galileo\n"
                    f"      headers:\n        Galileo-API-Key: {reference}\n",
                    encoding="utf-8",
                )
                with patch.object(cmd_config, "inspect_v8_config", side_effect=refusal):
                    res = cmd_config.validate_config()
                self.assertEqual(len(res.errors), 1)
                self.assertTrue(res.errors[0].startswith("line 6: "), res.errors)
                self.assertIn("needs GALILEO_API_KEY", res.errors[0])
                self.assertIn("defenseclaw keys set GALILEO_API_KEY", res.errors[0])
                self.assertNotIn("<NAME>", res.errors[0])

    def test_gateway_port_clash_is_warning_not_error(self):
        with _IsolatedHome() as env:
            env.config_path.write_text(
                "config_version: 8\n"
                "observability: {}\n"
                "guardrail:\n"
                "  mode: observe\n"
                "  port: 4000\n"
                "  scanner_mode: local\n"
                "gateway:\n"
                "  port: 7070\n"
                "  api_port: 7070\n",
                encoding="utf-8",
            )
            with patch.object(
                cmd_config,
                "inspect_v8_config",
                return_value=SimpleNamespace(valid=True, warnings=()),
            ):
                res = cmd_config.validate_config()
            # The canonical Go validator owns any advisory diagnostics. The
            # Python command must accept its valid decision without trying to
            # reimplement config semantics.
            self.assertTrue(res.ok, msg=f"errors: {res.errors}")


class ConfigShowTests(unittest.TestCase):
    def test_masked_dict_hides_internal_loader_snapshots(self):
        cfg = default_config()
        cfg._loaded_authoritative_dicts = {
            "guardrail.connectors": {
                "codex": {"mode": "observe", "rule_pack": ""}
            }
        }
        cfg._loaded_owned_nested_values = {
            "guardrail.connectors": {"codex": {"hilt": {"enabled": True}}}
        }

        rendered = cmd_config._config_to_masked_dict(cfg)
        blob = json.dumps(rendered)

        self.assertNotIn("_loaded_authoritative_dicts", rendered)
        self.assertNotIn("_loaded_owned_nested_values", rendered)
        self.assertNotIn("_loaded_authoritative_dicts", blob)
        self.assertNotIn("_loaded_owned_nested_values", blob)


class UndeclaredKeyWordingTests(unittest.TestCase):
    # GAP-2235: the gateway's words for an undeclared key, at the key's line.
    REASON = (
        "[config_schema_invalid] configuration violates the additionalProperties constraint; "
        "expected a declared field name; suggested field mode; "
        "inspect the canonical v8 schema or generated reference and correct this field"
    )

    def test_retired_registry_auto_sync_is_named_by_config_set(self):
        from defenseclaw.context import AppContext

        result = CliRunner().invoke(
            cmd_config.config_cmd,
            ["set", "registries.sources[0].auto_sync", "true"],
            obj=AppContext(),
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("auto_sync was retired in config_version 9", result.output)

    def test_config_set_refuses_retired_openshell_middleware(self):
        for key, value in (("openshell.middleware.enabled", "true"), ("openshell.middleware", "{}")):
            result = CliRunner().invoke(cmd_config.config_set, [key, value], obj=SimpleNamespace())
            self.assertNotEqual(result.exit_code, 0)
            self.assertIn("openshell.middleware was retired", result.output)
            self.assertIn("config.yaml was not changed", result.output)

    def test_config_set_refuses_retired_openshell_middleware_in_parent_object(self):
        values = (
            ('{"middleware":{"enabled":true},"token_delivery":"env"}', ["--json"]),
            ("{middleware: {enabled: true}, token_delivery: env}", []),
        )
        for value, options in values:
            with self.subTest(value=value), patch.object(cmd_config, "_write_config_change") as writer:
                result = CliRunner().invoke(
                    cmd_config.config_set, ["openshell", value, *options], obj=SimpleNamespace()
                )
                self.assertNotEqual(result.exit_code, 0)
                self.assertIn("openshell.middleware was retired", result.output)
                self.assertIn("config.yaml was not changed", result.output)
                writer.assert_not_called()

    def test_config_set_allows_openshell_parent_object_without_retired_field(self):
        # An account that has a data folder (GAP-2380 refuses one that has none).
        with patch.object(cmd_config, "_write_config_change") as writer, patch.object(
            cmd_config.config_module, "default_data_path", return_value=os.path.dirname(__file__)
        ):
            result = CliRunner().invoke(
                cmd_config.config_set,
                ["openshell", '{"token_delivery":"env"}', "--json"],
                obj=SimpleNamespace(),
            )
        self.assertEqual(result.exit_code, 0, result.output)
        writer.assert_called_once()
        self.assertEqual(writer.call_args.args[1][0].path, "openshell")
        self.assertEqual(writer.call_args.args[1][0].value, {"token_delivery": "env"})

    def test_config_set_control_character_is_plain(self):
        from defenseclaw.context import AppContext

        result = CliRunner().invoke(
            cmd_config.config_cmd, ["set", "guardrail.block_message", "a\x01b"], obj=AppContext()
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("guardrail.block_message contains a control character", result.output)
        self.assertNotIn("unacceptable character", result.output)

    def test_reference_block_message_names_its_bound(self):
        schema = '{"$defs":{"guardrail":{"properties":{"block_message":{"$ref":"#/$defs/boundedString"}}}}}'
        with patch.object(cmd_config, "config_v8_schema", return_value=schema):
            result = CliRunner().invoke(cmd_config.config_cmd, ["reference", "--format", "json-schema"])
        self.assertEqual(result.exit_code, 0, result.output)
        field = json.loads(result.output)["$defs"]["guardrail"]["properties"]["block_message"]
        self.assertIn("4096", field["description"])

    def test_typo_reads_unknown_field_with_suggestion(self):
        raw = b"config_version: 8\nguardrail:\n  mdoe: observe\n"
        self.assertEqual(
            cmd_config._plain_v8_issue(raw, "$.guardrail.mdoe", self.REASON),
            'line 3: guardrail.mdoe: unknown field (did you mean "mode"?). '
            "All fields: defenseclaw config reference --format json-schema",
        )

    def test_unknown_section_names_its_own_line(self):
        raw = b"config_version: 8\ngateway2:\n  a: 1\n"
        reason = self.REASON.replace("suggested field mode; ", "")
        self.assertEqual(
            cmd_config._plain_v8_issue(raw, "$.gateway2", reason),
            "line 2: gateway2: unknown field. All fields: defenseclaw config reference --format json-schema",
        )

    def test_retired_v7_key_uses_gateway_retirement_message(self):
        raw = b"config_version: 9\naudit_sinks: []\n"
        reason = (
            "[config_schema_invalid] audit_sinks was retired in config_version 8; "
            "use observability.destinations"
        )
        self.assertEqual(
            cmd_config._plain_v8_issue(raw, "$.audit_sinks", reason),
            "line 2: audit_sinks was retired in config_version 8; use observability.destinations",
        )

    def test_retired_key_names_its_replacement(self):
        v8 = b"config_version: 8\nskill_actions:\n  medium: {install: block}\n"
        self.assertEqual(
            cmd_config._plain_v8_issue(v8, "$.skill_actions", self.REASON),
            "line 2: skill_actions was replaced by admission.skill.actions in config_version 9; "
            "run: defenseclaw migrate",
        )
        v9 = v8.replace(b"8", b"9", 1)
        self.assertIn("move it to admission.skill.actions", cmd_config._plain_v8_issue(v9, "$.skill_actions", self.REASON))

    def test_v9_otel_names_its_destination_without_a_suggestion(self):
        raw = b"config_version: 9\notel:\n  endpoint: https://example.invalid\n"
        message = cmd_config._plain_v8_issue(raw, "$.otel", self.REASON)
        self.assertIn("observability.destinations", message)
        self.assertIn("config_version 9", message)
        self.assertNotIn("did you mean", message)

    def test_maximum_length_names_value_and_bound(self):
        raw = b"config_version: 9\nguardrail:\n  block_message: " + b"B" * 4097 + b"\n"
        # The bound is the gateway's own for this field (GAP-0181).
        message = cmd_config._plain_v8_issue(
            raw,
            "$.guardrail.block_message",
            "[maxLength] configuration violates the maxLength constraint; expected a string of at most 4096 "
            "characters (it has 4097)",
        )
        self.assertIn("4097 characters; the limit is 4096.", message)
        # Without the gateway's bound no number is made up.
        message = cmd_config._plain_v8_issue(
            raw, "$.guardrail.block_message", "[maxLength] configuration violates the maxLength constraint"
        )
        self.assertIn("4097 characters; that is longer than the field allows.", message)
        self.assertNotIn("the limit is", message)

    def test_empty_config_set_points_to_unset(self):
        result = CliRunner().invoke(cmd_config.config_set, ["guardrail.block_at", ""], obj=SimpleNamespace())
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("defenseclaw config unset guardrail.block_at", result.output)

    def test_hook_self_heal_get_reports_builtin_default(self):
        with _IsolatedHome() as env:
            env.config_path.write_text("config_version: 9\n", encoding="utf-8")
            result = CliRunner().invoke(
                cmd_config.config_get,
                ["guardrail.hook_self_heal"],
                obj=SimpleNamespace(cfg=default_config()),
            )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("true", result.output)
        self.assertIn("config.yaml does not set guardrail.hook_self_heal", result.output)

    def test_effective_get_explains_invalid_source(self):
        with _IsolatedHome() as env:
            env.config_path.write_text("config_version: 9\nguardrail:\n  block_at: BOGUS\n", encoding="utf-8")
            with patch.object(cmd_config.config_module, "load", side_effect=ValueError("guardrail.block_at is invalid")):
                result = CliRunner().invoke(
                    cmd_config.config_get,
                    ["guardrail.block_at", "--effective"],
                    obj=SimpleNamespace(cfg=None),
                )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("guardrail.block_at is invalid", result.output)
        self.assertIn("last good configuration", result.output)
        self.assertNotIn("Traceback", result.output)

    def test_get_show_and_set_refuse_a_sandbox_block_the_version_does_not_read(self):
        # Both loaders refuse the file, so no read prints a value from it and
        # config set leaves it as it is.
        from defenseclaw.sandbox_keys import (
            V10_RETIRED_KEY_SUMMARY,
            sandbox_block_before_v10_message,
            sandbox_block_in_v10_action,
        )

        for source, want in (
            ("config_version: 9\nobservability: {}\nsandbox:\n  enabled: true\n", sandbox_block_before_v10_message(9)),
            (
                "config_version: 10\nobservability: {}\nopenshell:\n  enabled: true\n",
                f"{V10_RETIRED_KEY_SUMMARY}; {sandbox_block_in_v10_action()}",
            ),
        ):
            with _IsolatedHome() as env:
                env.config_path.write_text(source, encoding="utf-8")
                for command, args in (
                    (cmd_config.config_get, ["sandbox.enabled"]),
                    (cmd_config.config_get, ["openshell.enabled"]),
                    (cmd_config.config_get, ["sandbox.enabled", "--effective"]),
                    (cmd_config.config_show, ["--source"]),
                    (cmd_config.config_show, ["--section", "sandbox"]),
                    (cmd_config.config_set, ["sandbox.enabled", "false"]),
                    (cmd_config.config_set, ["guardrail.enabled", "true"]),
                ):
                    result = CliRunner().invoke(command, args, obj=SimpleNamespace(cfg=None))
                    self.assertNotEqual(result.exit_code, 0, (source, args, result.output))
                    self.assertIn(want, " ".join(result.output.split()), (source, args))
                    self.assertNotIn("true", " ".join(result.output.split()).replace(want, ""), (source, args))
                    self.assertNotIn("Traceback", result.output)
                    self.assertEqual(env.config_path.read_text(encoding="utf-8"), source, args)

    def test_set_and_unset_invalid_yaml_report_the_line(self):
        with _IsolatedHome() as env:
            env.config_path.write_text("config_version: 9\nguardrail: [oops\n", encoding="utf-8")
            for command, args in (
                (cmd_config.config_set, ["guardrail.alert_at", "LOW"]),
                (cmd_config.config_unset, ["guardrail.alert_at"]),
            ):
                result = CliRunner().invoke(command, args, obj=SimpleNamespace(cfg=None))
                self.assertNotEqual(result.exit_code, 0)
                self.assertIn("invalid YAML", result.output)
                self.assertIn("line 2", result.output)
                self.assertNotIn("Traceback", result.output)

    def test_config_get_and_set_send_a_retired_key_to_migrate(self):
        # A v8 file is migrated, not hand-edited: deleting the key loses its value.
        from defenseclaw import config_writer
        from defenseclaw.observability.v8_config import V8ConfigError, load_validate_v8

        # update_check is a key the config_version 8 schema still rejects; skill_actions and its
        # siblings are accepted there so the upgrade check can read a 1.0.0 file before it migrates.
        raw = b"config_version: 8\nupdate_check: true\n"
        with self.assertRaises(V8ConfigError) as caught:
            load_validate_v8(raw, source_name="config.yaml")
        self.assertIn("run: defenseclaw migrate", str(caught.exception))
        self.assertEqual(
            config_writer.plain_error(_chained(caught.exception)),
            "update_check was replaced by update.check in config_version 9; run: defenseclaw migrate",
        )

    def test_changelog_does_not_tell_users_to_set_a_retired_key(self):
        from defenseclaw.observability.v8_config import _V9_REMOVED_KEYS

        changelog = (Path(__file__).resolve().parents[2] / "CHANGELOG.md").read_text(encoding="utf-8")
        release = changelog.split("\n## [1.0.0]", 1)[1].split("\n## [", 1)[0]
        for parts, replacement in _V9_REMOVED_KEYS:
            key = ".".join(parts)
            self.assertFalse(f"`{key}: " in release, f"the 1.0.0 notes tell users to set {key}; use {replacement}")

    def test_changelog_names_what_a_0_8_operator_loses(self):
        from defenseclaw.observability.v8_config import _V9_REMOVED_KEYS

        changelog = (Path(__file__).resolve().parents[2] / "CHANGELOG.md").read_text(encoding="utf-8")
        release = changelog.split("\n## [1.0.0]", 1)[1].split("\n## [", 1)[0]
        keys = [".".join(parts) for parts, _ in _V9_REMOVED_KEYS] + ["guardrail.rule_pack_dir"]
        # Removals with no key table behind them: CLI options, environment variables and routes of 0.8.10,
        # and the threshold change that has no removed name.
        others = (
            "--add-pattern",
            "DEFENSECLAW_JUDGE_TRACE",
            "DEFENSECLAW_JUDGE_PERSIST_QUEUE_SIZE",
            "/config/patch",
            "/v1/guardrail/config",
            "/policy/evaluate/skill-actions",
            "/health/liveliness",
            "data.json.migrated-v9",
            "asset_policy",
            "block_at",
        )
        self.assertEqual([name for name in keys + list(others) if name not in release], [])

    def test_a_newer_config_version_is_not_sent_to_migrate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "config.yaml")
            with open(path, "w", encoding="utf-8") as stream:
                stream.write("config_version: 11\n")
            self.assertIn("newer DefenseClaw (config_version 11)", cmd_config._not_current_message(path))
            with open(path, "w", encoding="utf-8") as stream:
                stream.write("config_version: 7\n")
            self.assertIn("run 'defenseclaw migrate'", cmd_config._not_current_message(path))


def _chained(cause: BaseException) -> BaseException:
    error = ValueError("refused")
    error.__cause__ = cause
    return error


if __name__ == "__main__":
    unittest.main()

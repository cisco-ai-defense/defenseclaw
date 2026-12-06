# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""The per-user CLI never names Secure Client in its fail-mode text."""

from __future__ import annotations

from click.testing import CliRunner
from defenseclaw.commands import cmd_guardrail

from tests.test_cmd_guardrail import make_ctx


def test_per_user_fail_mode_text_does_not_name_secure_client() -> None:
    app = make_ctx(enabled=True, hook_fail_mode="closed")
    result = CliRunner().invoke(cmd_guardrail.fail_mode_cmd, [], obj=app)
    assert result.exit_code == 0, result.output
    assert "gateway outage: saved choice or policy tier" in result.output
    assert "Secure Client" not in result.output
    # The rule still says who wins on a managed computer.
    assert "a managed computer uses the administrator mode" in " ".join(result.output.split())


def test_per_user_hilt_restart_help_does_not_name_secure_client() -> None:
    result = CliRunner().invoke(cmd_guardrail.hilt_cmd, ["--help"])
    assert result.exit_code == 0, result.output
    assert "Secure Client" not in result.output
    help_text = " ".join(result.output.split())
    assert "Restart a gateway that reads HILT settings at startup (default: on)." in help_text
    assert "Other running gateways apply changes without a restart." in help_text


def test_per_user_no_restart_note_does_not_name_secure_client() -> None:
    app = make_ctx(enabled=True, hook_fail_mode="closed")
    note = cmd_guardrail._no_restart_note(app, "teardown")
    assert "Secure Client" not in note
    assert note.startswith("--no-restart specified: a running gateway runs the connector teardown")


def test_a_secure_client_install_keeps_its_restart_note() -> None:
    app = make_ctx(enabled=True, hook_fail_mode="closed")
    app.cfg.guardrail._secure_client = True
    note = cmd_guardrail._no_restart_note(app, "teardown")
    assert "Secure Client: at the next restart" in note

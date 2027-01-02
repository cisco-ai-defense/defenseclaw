# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""The code syntax-tree lane's keys in the CLI: guardrail.code_ast and
enterprise.inspection.code_ast survive a load and save, and a config that never
set them stays without them."""

from __future__ import annotations

from pathlib import Path

import pytest
from defenseclaw import config as config_module
from defenseclaw.config import parse_config_yaml

_LANGUAGES = ("python", "javascript", "perl", "ruby", "powershell")


def _round_trip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> tuple[config_module.Config, dict]:
    path = tmp_path / "config.yaml"
    path.write_text(
        f"config_version: 9\ndata_dir: {tmp_path}\nenvironment: linux\n{body}observability: {{}}\n", encoding="utf-8"
    )
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    monkeypatch.delenv("DEFENSECLAW_DEPLOYMENT_MODE", raising=False)
    cfg = config_module.load()
    cfg.guardrail.block_message = "changed"  # an unrelated edit forces a write
    cfg.save()
    return cfg, parse_config_yaml(path.read_text(encoding="utf-8"))


def test_unset_keys_stay_unset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg, saved = _round_trip(tmp_path, monkeypatch, "guardrail:\n  mode: observe\n")
    assert all(getattr(cfg.guardrail.code_ast.languages, name) is None for name in _LANGUAGES)
    assert "code_ast" not in saved["guardrail"]
    assert "enterprise" not in saved


@pytest.mark.parametrize("language", _LANGUAGES)
@pytest.mark.parametrize("value", [True, False])
def test_a_language_value_round_trips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, language: str, value: bool
) -> None:
    body = f"guardrail:\n  mode: observe\n  code_ast:\n    languages:\n      {language}: {str(value).lower()}\n"
    cfg, saved = _round_trip(tmp_path, monkeypatch, body)
    assert getattr(cfg.guardrail.code_ast.languages, language) is value
    assert saved["guardrail"]["code_ast"] == {"languages": {language: value}}


@pytest.mark.parametrize("mode", ["off", "shadow", "alert", "block"])
def test_the_lane_value_round_trips_as_a_string(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    body = (
        f"guardrail:\n  mode: observe\n  cascade:\n    lanes:\n      code_ast: {mode}\n"
        "    admin:\n      locked: [lanes.code_ast]\n"
    )
    _, saved = _round_trip(tmp_path, monkeypatch, body)
    assert saved["guardrail"]["cascade"] == {"lanes": {"code_ast": mode}, "admin": {"locked": ["lanes.code_ast"]}}

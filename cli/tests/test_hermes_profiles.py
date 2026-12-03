# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""Hermes named profiles (Preview, GitHub #1472): the CLI preflight mirrors
the gateway's validateHermesProfiles, and setup's --profile writes
connectors.hermes.profiles."""

from __future__ import annotations

import os
import sys

import click
import pytest
from defenseclaw import connector_paths
from defenseclaw.commands import cmd_setup

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Hermes named profiles are Linux and macOS")


@pytest.fixture
def hermes_root(tmp_path, monkeypatch):
    home = tmp_path / "user"
    root = home / ".hermes"
    (root / "profiles").mkdir(parents=True)
    (root / "config.yaml").write_text("model:\n  default: x\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("HERMES_HOME", raising=False)
    return root


def _profile(root, name):
    (root / "profiles" / name).mkdir()
    (root / "profiles" / name / "config.yaml").write_text("x: 1\n", encoding="utf-8")


def test_selected_profiles_pass(hermes_root):
    _profile(hermes_root, "alpha")
    _profile(hermes_root, "beta")
    config = str(hermes_root / "config.yaml")
    assert connector_paths.hermes_profile_unsupported_reason(config, ["alpha", "beta"]) == ""
    # No selection keeps the single-profile refusal.
    assert "single-HERMES_HOME" in connector_paths.hermes_profile_unsupported_reason(config)


@pytest.mark.parametrize(
    ("selected", "prepare", "needle"),
    [
        (["alpha"], lambda root: _profile(root, "beta"), "'beta' is not selected"),
        (["alpha", "beta"], lambda root: None, "'beta' is selected but"),
        (["alpha"], lambda root: (root / "active_profile").write_text("gamma\n", encoding="utf-8"), "not selected"),
        (["alpha", "beta"], lambda root: os.symlink(root / "profiles" / "alpha", root / "profiles" / "beta"), "symbolic link"),
        (["alpha", "beta"], lambda root: _profile(root, "Beta"), "ambiguous"),
        (["Alpha"], lambda root: None, "not a Hermes profile id"),
        (["default"], lambda root: None, "not a Hermes profile id"),
    ],
)
def test_unsupported_selections_are_named(hermes_root, selected, prepare, needle):
    _profile(hermes_root, "alpha")
    prepare(hermes_root)
    reason = connector_paths.hermes_profile_unsupported_reason(str(hermes_root / "config.yaml"), selected)
    assert needle in reason


def test_custom_hermes_home_is_refused_with_a_selection(tmp_path, monkeypatch):
    home = tmp_path / "user"
    custom = tmp_path / "elsewhere"
    (custom / "profiles" / "alpha").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(custom))
    reason = connector_paths.hermes_profile_unsupported_reason(str(custom / "config.yaml"), ["alpha"])
    assert "default Hermes root" in reason


def test_selected_profiles_are_read_from_the_defenseclaw_config(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(
        "connectors:\n  hermes:\n    profiles:\n      alpha: {}\n      beta:\n        mode: Action\n      Bad: {}\n",
        encoding="utf-8",
    )
    assert connector_paths.hermes_selected_profiles(str(config)) == {"alpha": "", "beta": "action"}
    assert connector_paths.hermes_selected_profiles(str(tmp_path / "missing.yaml")) == {}
    assert connector_paths.hermes_profile_config_paths("/h/.hermes/config.yaml", ["beta", "alpha"]) == [
        "/h/.hermes/profiles/alpha/config.yaml",
        "/h/.hermes/profiles/beta/config.yaml",
    ]


def test_profile_option_parsing(monkeypatch):
    monkeypatch.setattr(connector_paths, "hermes_selected_profiles", lambda *_a: {"saved": ""})
    resolve = cmd_setup._resolve_hermes_profile_selection
    assert resolve(("alpha", "beta=observe", "gamma=ACTION"), False) == {"alpha": "", "beta": "observe", "gamma": "action"}
    assert resolve((), True) == {}
    assert resolve((), False) == {"saved": ""}
    for bad in (("Alpha",), ("default",), ("alpha=enforce",), ("alpha", "alpha")):
        with pytest.raises(click.ClickException):
            resolve(bad, False)
    with pytest.raises(click.ClickException):
        resolve(("alpha",), True)


def test_only_hermes_gets_the_profile_options():
    names = {param.name for param in cmd_setup._hermes_profile_options("hermes")(click.command()(lambda **_: None)).params}
    assert {"hermes_profiles", "no_hermes_profiles"} <= names
    other = cmd_setup._hermes_profile_options("codex")(click.command()(lambda **_: None))
    assert not other.params

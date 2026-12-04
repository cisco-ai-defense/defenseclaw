# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""GAP-2384: a per-user upgrade run without the agent launcher's interpreter
on PATH (no ``node`` for a Codex launcher) read the agent version as empty,
so the upgraded gateway refused Codex in action mode and the install was
rolled back with the gateway stopped."""

import os
import time

from defenseclaw.inventory import agent_discovery as ad


def _scan(binary, version, error):
    def fake(name, **_kwargs):
        if name != "codex":
            return ad.AgentSignal(name=name, installed=False, config_path="", binary_path="", version="", error="")
        return ad.AgentSignal(
            name=name, installed=True, config_path="", binary_path=str(binary),
            version=version, error=error, identity=ad._executable_identity(str(binary)),
        )
    return fake


def test_gap2384_missing_interpreter_keeps_the_version_of_an_unchanged_launcher(monkeypatch, tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (tmp_path / "bin").mkdir()
    binary = tmp_path / "bin" / "codex"
    binary.write_text("#!/usr/bin/env node\n", encoding="utf-8")
    old = os.stat(binary).st_mtime - 600
    os.utime(binary, (old, old))
    time.sleep(0.05)
    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)

    monkeypatch.setattr(ad, "_scan_agent", _scan(binary, "codex-cli 0.169.0", ""))
    ad.discover_agents(use_cache=False, refresh=True, data_dir=data)

    no_node = f"{binary}: version probe exited 127: /usr/bin/env: 'node': No such file or directory"
    monkeypatch.setattr(ad, "_scan_agent", _scan(binary, "", no_node))
    kept = ad.discover_agents(use_cache=False, refresh=True, data_dir=data)
    assert (kept.agents["codex"].version, kept.agents["codex"].error) == ("codex-cli 0.169.0", "")
    assert ad._read_cache(data_dir=data).agents["codex"].version == "codex-cli 0.169.0"

    # A launcher replaced since the scan that read it keeps nothing.
    os.utime(binary, None)
    changed = ad.discover_agents(use_cache=False, refresh=True, data_dir=data)
    assert changed.agents["codex"].version == ""


def test_gap2384_an_agent_that_ran_and_failed_keeps_no_version(monkeypatch, tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (tmp_path / "bin").mkdir()
    binary = tmp_path / "bin" / "codex"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    old = os.stat(binary).st_mtime - 600
    os.utime(binary, (old, old))
    time.sleep(0.05)
    monkeypatch.setattr(ad, "_is_windows_host", lambda: False)
    monkeypatch.setattr(ad, "_scan_agent", _scan(binary, "codex-cli 0.169.0", ""))
    ad.discover_agents(use_cache=False, refresh=True, data_dir=data)
    monkeypatch.setattr(ad, "_scan_agent", _scan(binary, "", f"{binary}: version probe exited 1: boom"))
    assert ad.discover_agents(use_cache=False, refresh=True, data_dir=data).agents["codex"].version == ""

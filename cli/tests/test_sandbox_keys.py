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

"""The sandbox key table (sandbox_keys.py, mirror of internal/config/sandbox_keys.go)
and the config_version 10 model on a config_version 9 file: load maps it in memory,
save and the writer keep its openshell: shape."""

from __future__ import annotations

import dataclasses
import json
import os
import re
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from defenseclaw import config as cfgmod
from defenseclaw import config_writer, sandbox_keys
from defenseclaw.openshell_validation import openshell_error

_GO = Path(__file__).resolve().parents[2] / "internal" / "config" / "sandbox_keys.go"


def _go_block(source: str, start: str) -> list[str]:
    block = source.split(start, 1)[1].split("}", 1)[0]
    return re.findall(r'"([a-z_]+)"', block)


def test_the_key_table_is_the_go_table() -> None:
    source = _GO.read_text(encoding="utf-8")
    assert set(_go_block(source, "var sandboxSharedKeys = map[string]bool{")) == sandbox_keys.SANDBOX_SHARED_KEYS
    assert tuple(_go_block(source, "var SandboxOpenShellOnlyKeys = []string{")) == sandbox_keys.SANDBOX_OPENSHELL_ONLY_KEYS
    assert not sandbox_keys.SANDBOX_SHARED_KEYS & set(sandbox_keys.SANDBOX_OPENSHELL_ONLY_KEYS)


def test_every_v9_dataclass_key_has_one_home() -> None:
    # Every key the 1.0.11 openshell: block modeled is shared or OpenShell-only.
    # backend is new in config_version 10 (no v9 home: a v9 file is OpenShell).
    modeled = {f.name for f in dataclasses.fields(cfgmod.SandboxConfig)} - {"openshell", "backend"}
    modeled |= {f.name for f in dataclasses.fields(cfgmod.SandboxOpenShellConfig)}
    assert modeled == set(sandbox_keys.SANDBOX_SHARED_KEYS) | set(sandbox_keys.SANDBOX_OPENSHELL_ONLY_KEYS)
    assert {f.name for f in dataclasses.fields(cfgmod.SandboxOpenShellConfig)} == set(
        sandbox_keys.SANDBOX_OPENSHELL_ONLY_KEYS
    )


@pytest.mark.parametrize(
    ("v10", "v9", "ok"),
    [
        ("sandbox.pack", "openshell.pack", True),
        ("sandbox.ingress_port", "openshell.ingress_port", True),
        ("sandbox.admin.required_pack", "openshell.admin.required_pack", True),
        ("sandbox.egress.block", "openshell.egress.block", True),
        ("sandbox.openshell.binary", "openshell.binary", True),
        ("sandbox.openshell.gateway.name", "openshell.gateway.name", True),
        ("sandbox.openshell.upstream_telemetry", "openshell.upstream_telemetry", True),
        ("enterprise.sandbox.openshell", "enterprise.openshell", True),
        ("enterprise.sandbox.openshell.driver", "enterprise.openshell.driver", True),
        ("guardrail.mode", "guardrail.mode", True),
        ("sandbox", "", False),
        ("sandbox.openshell", "", False),
        ("sandbox.backend", "", False),
        ("sandbox.box.binary", "", False),
        ("enterprise.sandbox", "", False),
        ("enterprise.sandbox.box", "", False),
    ],
)
def test_key_paths_v10_to_v9(v10: str, v9: str, ok: bool) -> None:
    assert sandbox_keys.sandbox_key_v9(v10) == (v9, ok)
    if ok:
        assert sandbox_keys.sandbox_key_v10(v9) == (v10, True)
        assert sandbox_keys.sandbox_key_for(10, v10) == (v10, True)
        assert sandbox_keys.sandbox_key_for(9, v10) == (v9, True)
    else:
        assert sandbox_keys.sandbox_display_key(9, v10) == v10


def test_the_whole_openshell_block_has_no_v10_path() -> None:
    assert sandbox_keys.sandbox_key_v10("openshell") == ("", False)


_V9 = {
    "config_version": 9,
    "openshell": {
        "enabled": True,
        "binary": "/opt/openshell",
        "gateway": {"name": "team"},
        "ingress_port": 19001,
        "egress_port": 19002,
        "pack": "strict",
        "keep_headless": True,
        "image": {"base": "registry.example/base:1"},
        "upstream_telemetry": True,
        "token_delivery": "env",
        "trusted_ca_bundle": "/etc/ca.pem",
        "admin": {"min_profile": "balanced"},
        "egress": {"block": ["paste.example"]},
    },
    "enterprise": {"profile": "p", "openshell": {"driver": "vm"}},
}


def test_map_and_inverse_round_trip_and_leave_the_input_alone() -> None:
    before = yaml.safe_dump(_V9)
    v10 = sandbox_keys.map_legacy_sandbox_document(_V9)
    assert yaml.safe_dump(_V9) == before
    assert "openshell" not in v10
    sandbox = v10["sandbox"]
    assert set(sandbox) == {"enabled", "ingress_port", "pack", "admin", "egress", "openshell"}
    assert set(sandbox["openshell"]) == {
        "binary", "gateway", "egress_port", "keep_headless", "image", "upstream_telemetry", "token_delivery",
        "trusted_ca_bundle",
    }
    assert v10["enterprise"] == {"profile": "p", "sandbox": {"openshell": {"driver": "vm"}}}
    assert sandbox_keys.map_sandbox_document_to_v9(v10) == _V9
    # v9 order: the shared and backend keys interleave as the 1.0.11 dataclass wrote them.
    order = list(sandbox_keys.map_sandbox_document_to_v9(v10)["openshell"])
    assert order == sorted(order, key=sandbox_keys._V9_ORDER.index)


def test_the_inverse_drops_backend_openshell_and_refuses_what_v9_cannot_hold() -> None:
    assert sandbox_keys.sandbox_section_to_v9({"backend": "openshell", "pack": "open"}) == {"pack": "open"}
    with pytest.raises(sandbox_keys.V10OnlySandboxKeyError, match="sandbox.backend"):
        sandbox_keys.sandbox_section_to_v9({"backend": "box"})
    with pytest.raises(sandbox_keys.V10OnlySandboxKeyError, match="sandbox.box"):
        sandbox_keys.sandbox_section_to_v9({"box": {}})
    with pytest.raises(sandbox_keys.V10OnlySandboxKeyError, match="enterprise.sandbox.box"):
        sandbox_keys.map_sandbox_document_to_v9({"enterprise": {"sandbox": {"box": {}}}})


def test_both_blocks_are_refused_in_both_directions() -> None:
    with pytest.raises(sandbox_keys.LegacySandboxConflictError, match="keep only sandbox"):
        sandbox_keys.map_legacy_sandbox_document({"openshell": {}, "sandbox": {}})
    with pytest.raises(sandbox_keys.LegacySandboxConflictError, match="keep only enterprise.sandbox"):
        sandbox_keys.map_legacy_sandbox_document({"enterprise": {"openshell": {}, "sandbox": {}}})
    with pytest.raises(sandbox_keys.LegacySandboxConflictError):
        sandbox_keys.map_sandbox_document_to_v9({"openshell": {}, "sandbox": {}})


def test_sandbox_view_maps_only_documents_below_v10() -> None:
    assert "sandbox" in sandbox_keys.sandbox_view(_V9)
    v10 = {"config_version": 10, "sandbox": {"pack": "open"}, "openshell": {"pack": "strict"}}
    assert sandbox_keys.sandbox_view(v10) == v10
    assert sandbox_keys.sandbox_section_key(v10) == "sandbox"
    assert sandbox_keys.sandbox_section_key(_V9) == "openshell"
    assert sandbox_keys.sandbox_section_key({}) == "openshell"
    assert sandbox_keys.document_config_version({"config_version": True}) == 0
    assert sandbox_keys.document_config_version({"config_version": " 10 "}) == 10


def _write(tmpdir: str, document: dict) -> str:
    path = os.path.join(tmpdir, "config.yaml")
    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump({**document, "data_dir": tmpdir}, f, sort_keys=False)
    return path


def _load(tmpdir: str) -> cfgmod.Config:
    with patch("defenseclaw.config.default_data_path") as mock_dp:
        mock_dp.return_value = Path(tmpdir)
        return cfgmod.load()


def test_a_v9_file_loads_into_the_v10_model() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        _write(tmpdir, {k: v for k, v in _V9.items() if k != "enterprise"})
        cfg = _load(tmpdir)
        assert cfg.sandbox.enabled is True
        assert cfg.sandbox.pack == "strict"
        assert cfg.sandbox.ingress_port == 19001
        assert cfg.sandbox.admin.min_profile == "balanced"
        assert cfg.sandbox.egress.block == ["paste.example"]
        assert cfg.sandbox.openshell.binary == "/opt/openshell"
        assert cfg.sandbox.openshell.gateway.name == "team"
        assert cfg.sandbox.openshell.effective_egress_port(18970) == 19002
        assert cfg.sandbox.openshell.upstream_telemetry is True
        assert cfg.sandbox.openshell.token_delivery == "env"
        assert not hasattr(cfg, "openshell")


def test_the_enterprise_driver_is_read_from_either_shape() -> None:
    assert cfgmod._merge_enterprise_openshell({"sandbox": {"openshell": {"driver": "docker"}}}).driver == "docker"
    view = sandbox_keys.sandbox_view({"config_version": 9, "enterprise": {"openshell": {"driver": "vm"}}})
    assert cfgmod._merge_enterprise_openshell(view["enterprise"]).driver == "vm"


def test_a_v9_file_with_a_sandbox_block_too_is_refused() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        _write(tmpdir, {"config_version": 9, "openshell": {"pack": "open"}, "sandbox": {"pack": "strict"}})
        with pytest.raises(ValueError) as caught:
            _load(tmpdir)
        assert sandbox_keys.sandbox_block_before_v10_message(9) in str(caught.value)


def test_saving_a_v9_file_keeps_its_openshell_shape() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        binary = str(Path(tmpdir) / "openshell")
        path = _write(tmpdir, {"config_version": 9, "openshell": {"pack": "open", "binary": binary}})
        cfg = _load(tmpdir)
        cfg.sandbox.pack = "strict"
        cfg.sandbox.openshell.token_delivery = "env"
        cfg.sandbox.egress.block = ["paste.example"]
        cfg.save()
        saved = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        assert "sandbox" not in saved
        assert saved["config_version"] == 9
        assert saved["openshell"]["pack"] == "strict"
        assert saved["openshell"]["binary"] == binary
        assert saved["openshell"]["token_delivery"] == "env"
        assert saved["openshell"]["egress"]["block"] == ["paste.example"]
        again = _load(tmpdir)
        assert again.sandbox.pack == "strict"
        assert again.sandbox.openshell.token_delivery == "env"


def test_the_writer_spells_a_v10_path_the_way_the_document_holds_it() -> None:
    current = b"config_version: 9\nopenshell:\n  pack: open\n"
    out, changed = config_writer._patch(
        current,
        [config_writer.Change("sandbox.pack", "strict"), config_writer.Change("sandbox.openshell.binary", "/opt/os")],
        "config.yaml",
    )
    doc = yaml.safe_load(out)
    assert doc["openshell"] == {"pack": "strict", "binary": "/opt/os"}
    assert "sandbox" not in doc
    assert changed == ["openshell.pack", "openshell.binary"]
    # The 1.0.11 spelling still works on a v9 file.
    out, _ = config_writer._patch(current, [config_writer.Change("openshell.pack", "balanced")], "config.yaml")
    assert yaml.safe_load(out)["openshell"]["pack"] == "balanced"
    with pytest.raises(config_writer.ConfigWriteError, match="needs config_version 10; run `defenseclaw config migrate`"):
        config_writer._patch(current, [config_writer.Change("sandbox.backend", "openshell")], "config.yaml")


def test_a_new_config_yaml_is_config_version_9() -> None:
    """Releases before 1.0.12 read up to config_version 9, so a new file is 9
    (their installer takes it); only ``defenseclaw config migrate`` writes 10."""
    assert cfgmod.NEW_CONFIG_VERSION == 9 and cfgmod.new_config_version() == 9
    assert cfgmod.CURRENT_CONFIG_VERSION == 10
    out, changed = config_writer._patch(b"", [config_writer.Change("sandbox.pack", "strict")], "config.yaml")
    doc = yaml.safe_load(out)
    assert doc["config_version"] == 9
    assert doc["openshell"] == {"pack": "strict"} and "sandbox" not in doc
    assert changed == ["openshell.pack"]
    with pytest.raises(config_writer.ConfigWriteError, match="run `defenseclaw config migrate` first"):
        config_writer._patch(b"", [config_writer.Change("sandbox.backend", "openshell")], "config.yaml")


def test_init_writes_config_version_9(tmp_path: Path) -> None:
    """A first save of the defaults (what init does) writes config_version 9
    and the sandbox keys in their version 9 place."""
    path = tmp_path / "config.yaml"
    cfg = cfgmod.prepare_fresh_v8_config(cfgmod.default_config())
    cfg.data_dir = str(tmp_path)
    cfg.sandbox.pack = "strict"
    cfg.save()
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert doc["config_version"] == 9
    assert "sandbox" not in doc
    assert (doc.get("openshell") or {}).get("pack") == "strict"


def test_a_second_save_of_a_never_loaded_config_stays_on_version_9(tmp_path: Path) -> None:
    """A Config that was never loaded (built from the defaults) takes its
    version from its first save, so the next save keeps config_version 9 and
    the sandbox keys under openshell:."""
    path = tmp_path / "config.yaml"
    with patch.dict(os.environ, {"DEFENSECLAW_HOME": str(tmp_path)}):
        cfg = cfgmod.default_config()
        cfg.data_dir = str(tmp_path)
        cfg.save()
        assert yaml.safe_load(path.read_text(encoding="utf-8"))["config_version"] == 9
        cfg.sandbox.pack = "strict"
        cfg.save()
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert doc["config_version"] == 9
    assert "sandbox" not in doc
    assert (doc.get("openshell") or {}).get("pack") == "strict"


def test_a_never_loaded_config_saved_again_into_a_new_folder_is_version_9(tmp_path: Path) -> None:
    """After its first save a never-loaded Config is a config_version 9
    source, so a later save where no config.yaml exists yet (the data
    folder moved, or the file was removed) writes 9, not the newest
    version this build reads."""
    first, moved = tmp_path / "first", tmp_path / "moved"
    first.mkdir()
    moved.mkdir()
    with patch.dict(os.environ, {"DEFENSECLAW_HOME": str(first)}):
        cfg = cfgmod.default_config()
        cfg.data_dir = str(first)
        cfg.save()
        assert cfg._source_config_version == 9
        cfg.data_dir = str(moved)
        cfg.sandbox.pack = "strict"
        cfg.save()
    doc = yaml.safe_load((moved / "config.yaml").read_text(encoding="utf-8"))
    assert doc["config_version"] == 9
    assert "sandbox" not in doc
    assert (doc.get("openshell") or {}).get("pack") == "strict"


@pytest.mark.parametrize("existing", [None, b"", b"\n"], ids=["missing", "empty", "blank"])
def test_a_whole_document_write_that_creates_config_yaml_is_version_9(tmp_path: Path, existing: bytes | None) -> None:
    """write_config_yaml_secure on a missing or empty config.yaml (setup
    webhook, setup mqtt and setup edge-connector before init) writes
    config_version 9, which an older release's installer still takes."""
    path = tmp_path / "config.yaml"
    if existing is not None:
        path.write_bytes(existing)
    cfgmod.write_config_yaml_secure(str(path), {"gateway": {"api_port": 18971}})
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert doc["config_version"] == 9
    assert doc["gateway"]["api_port"] == 18971


_SANDBOX_BLOCK_CASES = (
    Path(__file__).resolve().parents[2] / "internal" / "config" / "testdata" / "sandbox_block_messages.json"
)


def test_the_sandbox_block_refusal_is_the_go_message() -> None:
    pinned = json.loads(_SANDBOX_BLOCK_CASES.read_text(encoding="utf-8"))
    assert pinned["cases"]
    for case in pinned["cases"]:
        got = sandbox_keys.sandbox_block_before_v10_message(case["version"], enterprise=case["enterprise"])
        assert got == case["message"]
    assert len(pinned["v10_cases"]) == 2
    for case in pinned["v10_cases"]:
        document = {"config_version": 10, "openshell": {}}
        if case["enterprise"]:
            document = {"config_version": 10, "enterprise": {"openshell": {}}}
        parts, message = sandbox_keys.sandbox_version_shape_error(document)
        assert "$." + ".".join(parts) == case["path"]
        assert message == f"{case['summary']}; {case['action']}"


def _shape_message(version: int, enterprise: bool) -> str:
    if version >= sandbox_keys.CONFIG_VERSION_V10:
        return f"{sandbox_keys.V10_RETIRED_KEY_SUMMARY}; {sandbox_keys.sandbox_block_in_v10_action(enterprise=enterprise)}"
    return sandbox_keys.sandbox_block_before_v10_message(version, enterprise=enterprise)


@pytest.mark.parametrize(
    ("source", "path", "version", "enterprise"),
    [
        ("config_version: 9\nsandbox:\n  enabled: true\n", "$.sandbox", 9, False),
        ("config_version: 9\nopenshell:\n  enabled: false\nsandbox:\n  enabled: true\n", "$.sandbox", 9, False),
        ("config_version: 9\nsandbox:\n  backend: openshell\n", "$.sandbox", 9, False),
        ("config_version: 9\nenterprise:\n  sandbox:\n    openshell:\n      driver: vm\n", "$.enterprise.sandbox", 9, True),
        ("config_version: 8\nsandbox:\n  enabled: true\n", "$.sandbox", 8, False),
        ("config_version: 8\nenterprise:\n  sandbox:\n    openshell:\n      driver: vm\n", "$.enterprise.sandbox", 8, True),
        ("config_version: 10\nopenshell:\n  enabled: true\n", "$.openshell", 10, False),
        ("config_version: 10\nsandbox:\n  enabled: false\nopenshell:\n  enabled: true\n", "$.openshell", 10, False),
        ("config_version: 10\nenterprise:\n  openshell:\n    driver: vm\n", "$.enterprise.openshell", 10, True),
    ],
    ids=["v9-sandbox", "v9-both-blocks", "v9-backend", "v9-enterprise", "v8-sandbox", "v8-enterprise",
         "v10-openshell", "v10-both-blocks", "v10-enterprise"],
)
def test_a_sandbox_block_the_version_does_not_read_is_refused_by_every_read(
    tmp_path: Path, source: str, path: str, version: int, enterprise: bool
) -> None:
    """The full load, the reads that skip the schema (config get, show) and
    the CLI's config load refuse it with the one message Go gives."""
    from defenseclaw.observability.v8_config import (
        V8ConfigError,
        load_masked_v8,
        load_masked_v8_with_source,
        load_validate_v8,
    )

    want = _shape_message(version, enterprise)
    assert "`defenseclaw config migrate`" in want or enterprise
    (tmp_path / "config.yaml").write_text(source, encoding="utf-8")
    reads = [
        lambda: load_validate_v8(source, source_name="config.yaml"),
        lambda: load_masked_v8(source, source_name="config.yaml"),
        lambda: load_masked_v8_with_source(source, source_name="config.yaml"),
        lambda: cfgmod.load(data_dir=tmp_path),
    ]
    with patch.dict(os.environ, {"DEFENSECLAW_HOME": str(tmp_path)}):
        os.environ.pop("DEFENSECLAW_CONFIG", None)
        for read in reads:
            with pytest.raises(V8ConfigError) as caught:
                read()
            assert caught.value.path == path
            assert caught.value.corrective_action == want


def test_the_sandbox_block_is_read_on_version_10_and_openshell_on_version_9(tmp_path: Path) -> None:
    from defenseclaw.observability.v8_config import load_masked_v8

    assert load_masked_v8("config_version: 10\nsandbox:\n  enabled: true\n")["sandbox"] == {"enabled": True}
    assert load_masked_v8("config_version: 9\nopenshell:\n  enabled: true\n")["openshell"] == {"enabled": True}
    assert load_masked_v8("config_version: 8\nopenshell:\n  enabled: true\n")["openshell"] == {"enabled": True}
    for source in ("config_version: 10\nsandbox:\n  enabled: true\n", "config_version: 9\nopenshell:\n  enabled: true\n"):
        (tmp_path / "config.yaml").write_text(source, encoding="utf-8")
        with patch.dict(os.environ, {"DEFENSECLAW_HOME": str(tmp_path)}):
            os.environ.pop("DEFENSECLAW_CONFIG", None)
            assert cfgmod.load(data_dir=tmp_path).sandbox.enabled is True


def test_the_writer_refuses_an_old_path_on_a_v10_document() -> None:
    current = b"config_version: 10\nsandbox:\n  pack: open\n"
    with pytest.raises(config_writer.ConfigWriteError, match="openshell.pack was renamed sandbox.pack"):
        config_writer._patch(current, [config_writer.Change("openshell.pack", "strict")], "config.yaml")
    with pytest.raises(config_writer.ConfigWriteError, match="was split into sandbox and sandbox.openshell"):
        config_writer._patch(current, [config_writer.Change("openshell", {})], "config.yaml")


def test_enterprise_sandbox_needs_a_restart() -> None:
    assert config_writer.restart_required(["enterprise.sandbox.openshell.driver"]) == [
        "enterprise.sandbox.openshell.driver"
    ]


def test_the_section_validation_names_the_path_the_document_spells() -> None:
    v9 = {"config_version": 9, "openshell": {"binary": "bin/openshell"}}
    assert openshell_error(v9)[0] == "openshell.binary"
    v10 = {"config_version": 10, "sandbox": {"openshell": {"binary": "bin/openshell"}}}
    assert openshell_error(v10)[0] == "sandbox.openshell.binary"
    v10 = {"config_version": 10, "sandbox": {"admin": {"require_copy_for": ["relative/*"]}}}
    assert openshell_error(v10)[0] == "sandbox.admin.require_copy_for[0]"
    assert openshell_error({"config_version": 9, "openshell": {}, "sandbox": {}})[0] == "sandbox"


def test_sandbox_key_text_respects_versioned_paths() -> None:
    import subprocess
    import sys

    script = Path(__file__).resolve().parents[2] / "scripts" / "check_sandbox_key_names.py"
    run = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, check=False)
    assert run.returncode == 0, run.stdout + run.stderr


def test_version_10_yaml_example_rejects_retired_blocks() -> None:
    from scripts.check_sandbox_key_names import version_10_yaml_legacy_paths

    v9 = "```yaml\nconfig_version: 9\nopenshell:\n  enabled: true\n```"
    v10_bad = (
        "```yaml\nconfig_version: 10\nopenshell:\n  enabled: true\n"
        "enterprise:\n  openshell:\n    driver: docker\n```"
    )
    v10_good = (
        "```yaml\nconfig_version: 10\nsandbox:\n  openshell:\n    binary: openshell\n"
        "enterprise:\n  sandbox:\n    openshell:\n      driver: docker\n```"
    )
    assert version_10_yaml_legacy_paths(v9) == []
    assert [path for _, path in version_10_yaml_legacy_paths(v10_bad)] == ["openshell", "enterprise.openshell"]
    assert version_10_yaml_legacy_paths(v10_good) == []

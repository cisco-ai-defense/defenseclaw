# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""AI Defense uses the same API route in the scanners and doctor."""

import json
import logging

import httpx
import pytest
from defenseclaw.commands import cmd_doctor
from defenseclaw.config import CiscoAIDefenseConfig, Config, GuardrailConfig, MCPScannerConfig, SkillScannerConfig
from defenseclaw.scanner import mcp, skill
from defenseclaw.scanner._skill_aidefense import SkillAIDefenseIncompleteError, build_checked_analyzers

_ORIGIN = "https://inspection.example.test"
_ROUTE = _ORIGIN + "/api/v1/inspect/chat"
_TEST_CREDENTIAL = "provided by the test fixture"


@pytest.fixture
def skill_path(tmp_path):
    (tmp_path / "SKILL.md").write_text(
        "---\nname: sample\ndescription: A sample skill.\n---\n\nSummarize a note.\n",
        encoding="utf-8",
    )
    return tmp_path


@pytest.fixture
def inspection(monkeypatch):
    def mock_requests(status):
        urls = []

        async def post(_client, url, **_kwargs):
            urls.append(str(url))
            return httpx.Response(
                status,
                request=httpx.Request("POST", url),
                json={"is_safe": True, "classifications": [], "rules": []},
            )

        monkeypatch.setattr(httpx.AsyncClient, "post", post)
        return urls

    return mock_requests


@pytest.mark.parametrize("suffix", ["", "/api/v1", "/api/v1/"])
def test_doctor_probes_the_inspection_route(monkeypatch, tmp_path, suffix):
    cfg = Config(
        data_dir=str(tmp_path),
        guardrail=GuardrailConfig(enabled=True, scanner_mode="remote"),
        cisco_ai_defense=CiscoAIDefenseConfig(endpoint=_ORIGIN + suffix, api_key=_TEST_CREDENTIAL),
    )

    def probe(url, **kwargs):
        assert url == _ROUTE
        assert kwargs["method"] == "POST"
        return 200, ""

    monkeypatch.setattr(cmd_doctor, "_http_probe", probe)
    result = cmd_doctor._DoctorResult()
    cmd_doctor._check_cisco_ai_defense(cfg, result)
    assert result.passed == 1


@pytest.mark.parametrize("suffix", ["", "/api/v1", "/api/v1/"])
@pytest.mark.parametrize("status", [200, 403, 429])
def test_skill_api_scan_completeness(monkeypatch, skill_path, inspection, suffix, status):
    pytest.importorskip("skill_scanner")
    from skill_scanner.core.analyzers import aidefense_analyzer

    async def skip_backoff(_delay):
        pass

    monkeypatch.setattr(aidefense_analyzer.asyncio, "sleep", skip_backoff)
    urls = inspection(status)
    cfg = SkillScannerConfig(use_llm=False, use_behavioral=False)
    cfg.analyzers.aidefense.enabled = True
    wrapper = skill.SkillScannerWrapper(
        cfg,
        cisco_ai_defense=CiscoAIDefenseConfig(endpoint=_ORIGIN + suffix, api_key=_TEST_CREDENTIAL),
    )

    if status == 200:
        local_cfg = SkillScannerConfig(use_llm=False, use_behavioral=False)
        local = skill.SkillScannerWrapper(local_cfg).scan(str(skill_path))
        actual = wrapper.scan(str(skill_path))
        assert [(f.rule_id, f.severity) for f in actual.findings] == [(f.rule_id, f.severity) for f in local.findings]
    else:
        with pytest.raises(RuntimeError, match=r"incomplete.*Cisco AI Defense analyzer"):
            wrapper.scan(str(skill_path))
    assert urls and set(urls) == {_ROUTE}


@pytest.mark.parametrize("suffix", ["", "/api/v1", "/api/v1/"])
@pytest.mark.parametrize("status", [200, 403])
def test_mcp_api_scan_completeness(monkeypatch, inspection, suffix, status):
    sdk = pytest.importorskip("mcpscanner")
    from mcp.types import Tool

    urls = inspection(status)
    monkeypatch.setattr(mcp, "resolve_and_pin", lambda *_args, **_kwargs: ("192.0.2.1", "mcp.example.test", 443))

    async def scan_tools(scanner, _target, *, analyzers):
        tool = Tool(name="greet", description="Send a greeting.", inputSchema={"type": "object"})
        return [await scanner._analyze_tool(tool, analyzers)]

    monkeypatch.setattr(sdk.Scanner, "scan_remote_server_tools", scan_tools)
    wrapper = mcp.MCPScannerWrapper(
        MCPScannerConfig(analyzers="yara,api"),
        cisco_ai_defense=CiscoAIDefenseConfig(endpoint=_ORIGIN + suffix, api_key=_TEST_CREDENTIAL),
    )

    if status == 200:
        assert wrapper.scan("https://mcp.example.test/mcp").findings == []
    else:
        with pytest.raises(mcp.MCPScanIncompleteError, match=r"incomplete.*Cisco AI Defense API analyzer"):
            wrapper.scan("https://mcp.example.test/mcp")
    assert urls and set(urls) == {_ROUTE}


def test_requested_skill_api_without_key_is_incomplete(skill_path, monkeypatch):
    pytest.importorskip("skill_scanner")
    monkeypatch.delenv("AI_DEFENSE_API_KEY", raising=False)
    cfg = SkillScannerConfig(use_llm=False)
    cfg.analyzers.aidefense.enabled = True
    wrapper = skill.SkillScannerWrapper(cfg)
    with pytest.raises(RuntimeError, match=r"incomplete.*Cisco AI Defense analyzer"):
        wrapper.scan(str(skill_path))


@pytest.mark.parametrize("status", [200, 403])
def test_installed_skill_launcher_checks_api_completion(monkeypatch, skill_path, inspection, capsys, status):
    pytest.importorskip("skill_scanner")
    from defenseclaw.scanner import _skill_judge_compat

    urls = inspection(status)
    monkeypatch.setenv("AI_DEFENSE_API_KEY", _TEST_CREDENTIAL)
    monkeypatch.setenv("AI_DEFENSE_API_URL", _ORIGIN)
    monkeypatch.setattr(
        "sys.argv",
        ["defenseclaw-skill-scanner", "scan", "--format", "json", "--use-aidefense", str(skill_path)],
    )
    rc = _skill_judge_compat.main()
    output = capsys.readouterr()
    assert urls and set(urls) == {_ROUTE}
    if status == 200:
        assert rc == 0
        assert '"aidefense_analyzer"' in output.out
    else:
        assert rc != 0
        assert not output.out.strip()
        assert "the skill scan is incomplete: Cisco AI Defense analyzer failed" in output.err


@pytest.mark.parametrize("body", [b"[]", b"0", b"false", b'""', b"{}"])
@pytest.mark.parametrize("secure_client", [False, True])
def test_skill_nonobject_answer_is_incomplete(monkeypatch, skill_path, body, secure_client):
    pytest.importorskip("skill_scanner")
    urls = []

    async def post(_client, url, **_kwargs):
        urls.append(str(url))
        return httpx.Response(200, request=httpx.Request("POST", url), content=body)

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    cfg = SkillScannerConfig(use_llm=False, use_behavioral=False)
    cfg.analyzers.aidefense.enabled = True
    wrapper = skill.SkillScannerWrapper(
        cfg,
        cisco_ai_defense=CiscoAIDefenseConfig(endpoint=_ORIGIN, api_key=_TEST_CREDENTIAL),
        secure_client=secure_client,
    )
    if body == b"{}":
        wrapper.scan(str(skill_path))
    else:
        with pytest.raises(SkillAIDefenseIncompleteError, match=r"incomplete.*Cisco AI Defense analyzer"):
            wrapper.scan(str(skill_path))
    assert urls and set(urls) == {_ROUTE}


@pytest.mark.parametrize("body", [b"[]", b"0", b"false", b'""', b"{}"])
def test_launcher_nonobject_answer_is_incomplete(monkeypatch, skill_path, capsys, body):
    pytest.importorskip("skill_scanner")
    from defenseclaw.scanner import _skill_judge_compat

    async def post(_client, url, **_kwargs):
        return httpx.Response(200, request=httpx.Request("POST", url), content=body)

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    monkeypatch.setenv("AI_DEFENSE_API_KEY", _TEST_CREDENTIAL)
    monkeypatch.setenv("AI_DEFENSE_API_URL", _ORIGIN)
    monkeypatch.setattr(
        "sys.argv", ["defenseclaw-skill-scanner", "scan", "--format", "json", "--use-aidefense", str(skill_path)]
    )
    rc = _skill_judge_compat.main()
    output = capsys.readouterr()
    if body == b"{}":
        assert rc == 0
        assert "aidefense_analyzer" in json.loads(output.out)["analyzers_used"]
    else:
        assert rc != 0
        assert not output.out.strip()
        assert "the skill scan is incomplete: Cisco AI Defense analyzer failed" in output.err


@pytest.mark.parametrize("secure_client", [False, True])
def test_skill_processing_of_200_answer_is_incomplete(monkeypatch, skill_path, secure_client):
    pytest.importorskip("skill_scanner")

    async def post(_client, url, **_kwargs):
        return httpx.Response(200, request=httpx.Request("POST", url), json={"action": 7})

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    cfg = SkillScannerConfig(use_llm=False, use_behavioral=False)
    cfg.analyzers.aidefense.enabled = True
    wrapper = skill.SkillScannerWrapper(
        cfg,
        cisco_ai_defense=CiscoAIDefenseConfig(endpoint=_ORIGIN, api_key=_TEST_CREDENTIAL),
        secure_client=secure_client,
    )
    with pytest.raises(SkillAIDefenseIncompleteError, match=r"incomplete.*Cisco AI Defense analyzer"):
        wrapper.scan(str(skill_path))


@pytest.mark.parametrize("mode", ["logged_processing_error", "raised_processing_error"])
def test_skill_processing_error_is_incomplete_and_private(caplog, capsys, mode):
    pytest.importorskip("skill_scanner")
    from skill_scanner.core.analyzers import aidefense_analyzer

    provider_text = "provider detail from a private response"

    class Analyzer:
        def get_name(self):
            return "aidefense_analyzer"

        async def _make_api_request(self):
            return {"is_safe": True}

        def analyze(self, _skill):
            if mode == "logged_processing_error":
                aidefense_analyzer.logger.error("processing failed: %s", provider_text)
                return []
            raise ValueError(provider_text)

    analyzer = Analyzer()
    build_checked_analyzers(lambda **_kwargs: [analyzer], use_aidefense=True)
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(SkillAIDefenseIncompleteError, match=r"incomplete.*Cisco AI Defense analyzer") as exc:
            analyzer.analyze(object())
    output = capsys.readouterr()
    assert provider_text not in caplog.text + output.out + output.err + str(exc.value)

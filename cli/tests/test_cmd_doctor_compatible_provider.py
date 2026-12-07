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

import json
import logging
import re
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest
from defenseclaw.commands.cmd_doctor import _check_llm_reachable, _DoctorResult
from defenseclaw.commands.cmd_setup import _run_llm_ping
from defenseclaw.config import Config, GuardrailConfig, JudgeConfig, LLMConfig
from defenseclaw.llm import _GATEWAY_MODEL_PREFIXES, ping


def test_compatible_probe_model_prefixes_match_gateway():
    source = (Path(__file__).resolve().parents[2] / "internal/gateway/provider.go").read_text(encoding="utf-8")
    _, sep, providers = source.partition("var knownProviders = map[string]bool{")
    assert sep
    table, sep, _ = providers.partition("\n}")
    assert sep
    assert _GATEWAY_MODEL_PREFIXES == set(re.findall(r'(?m)^\s*"([^"]+)":\s*true,', table))


@pytest.mark.parametrize(
    "provider,model,expected_model,base_path,expected_path,key",
    [
        ("openai-compatible", "stub-judge", "stub-judge", "", "/v1/chat/completions", ""),
        (
            "openai-compatible",
            "organization/stub-judge",
            "organization/stub-judge",
            "/custom/v1",
            "/custom/v1/chat/completions",
            "",
        ),
        ("openai-compatible", "anthropic/stub-judge", "stub-judge", "/v1", "/v1/chat/completions", ""),
        ("openai-compatible", "groq/stub-judge", "stub-judge", "/v1", "/v1/chat/completions", ""),
        ("", "openai-compatible/stub-judge", "stub-judge", "/v1", "/v1/chat/completions", ""),
        ("custom-openai", "custom-openai/stub-judge", "stub-judge", "/v1/", "/v1/chat/completions", "fixture-value"),
        # A Latin-1 key outside ASCII is a valid header value and is sent as is.
        ("openai-compatible", "stub-judge", "stub-judge", "/v1", "/v1/chat/completions", "fixture-caf\u00e9"),
    ],
)
def test_doctor_probes_openai_compatible_judge(
    provider, model, expected_model, base_path, expected_path, key, caplog, monkeypatch
):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.path, payload["model"], self.headers.get("Authorization")))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"choices":[{"message":{"role":"assistant","content":"ok"}}]}')

    monkeypatch.setenv("OPENAI_API_KEY", "unrelated-fixture-value")
    monkeypatch.delenv("DEFENSECLAW_LLM_KEY", raising=False)
    monkeypatch.setenv("NO_PROXY", "localhost")
    monkeypatch.setenv("no_proxy", "localhost")
    with ThreadingHTTPServer(("localhost", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            llm = LLMConfig(
                provider=provider,
                model=model,
                base_url=f"http://localhost:{server.server_port}{base_path}",
                api_key=key,
            )
            cfg = Config(guardrail=GuardrailConfig(enabled=True, judge=JudgeConfig(enabled=True, llm=llm)))
            result = _DoctorResult()
            with caplog.at_level(logging.WARNING):
                _check_llm_reachable(cfg, result)
        finally:
            server.shutdown()
            thread.join()

    assert result.checks[0]["status"] == "pass", result.checks[0]
    assert "unknown LLM provider prefix" not in caplog.text
    assert requests == [(expected_path, expected_model, f"Bearer {key}" if key else None)]


def test_doctor_compatible_judge_requires_configured_endpoint(monkeypatch):
    def unexpected_request(*_args, **_kwargs):
        pytest.fail("doctor attempted a request without a configured endpoint")

    monkeypatch.setattr("requests.post", unexpected_request)
    monkeypatch.setattr("litellm.completion", unexpected_request)
    llm = LLMConfig(provider="openai-compatible", model="stub-judge")
    cfg = Config(guardrail=GuardrailConfig(enabled=True, judge=JudgeConfig(enabled=True, llm=llm)))
    result = _DoctorResult()
    _check_llm_reachable(cfg, result)
    assert "requires base_url" in result.checks[0]["detail"]


@pytest.mark.parametrize("base_url", ["localhost:8000/v1", "ftp://example.invalid/v1", "http://[invalid"])
def test_ping_openai_compatible_returns_invalid_endpoint_error(base_url, capsys, monkeypatch):
    def unexpected_request(*_args, **_kwargs):
        pytest.fail("ping attempted a request with an invalid endpoint")

    monkeypatch.setattr("requests.post", unexpected_request)
    llm = LLMConfig(provider="openai-compatible", model="stub-judge", base_url=base_url)
    ok, message = ping(llm)

    assert not ok
    assert "base_url is not an HTTP(S) URL" in message

    _run_llm_ping(llm)
    output = capsys.readouterr()
    assert "llm ping failed" in output.out + output.err
    assert "base_url is not an HTTP(S) URL" in output.out + output.err

    cfg = Config(guardrail=GuardrailConfig(enabled=True, judge=JudgeConfig(enabled=True, llm=llm)))
    result = _DoctorResult()
    _check_llm_reachable(cfg, result)
    assert result.checks[0]["status"] == "fail"
    assert "base_url is malformed" in result.checks[0]["detail"]


@pytest.mark.parametrize("exception", [ValueError("bad label"), RuntimeError("adapter failed")])
def test_ping_openai_compatible_handles_request_errors(exception, capsys, monkeypatch):
    def fail_request(*_args, **_kwargs):
        raise exception

    monkeypatch.setattr("requests.post", fail_request)
    llm = LLMConfig(provider="openai-compatible", model="stub-judge", base_url="http://a..b/v1")
    ok, message = ping(llm)

    assert not ok
    assert message.startswith("OpenAI-compatible endpoint ")
    assert str(exception) not in message
    _run_llm_ping(llm)
    output = capsys.readouterr()
    assert "llm ping failed" in output.out + output.err
    assert "Traceback" not in output.out + output.err


@pytest.mark.parametrize(
    "base_url",
    ["http://a..b/v1", "http://localhost:99999/v1", "http://\u200b/v1"],
    ids=["bad-label", "bad-port", "non-latin-1-host"],
)
def test_ping_openai_compatible_reports_malformed_request_url(base_url, monkeypatch):
    monkeypatch.setenv("NO_PROXY", "*")
    llm = LLMConfig(provider="openai-compatible", model="stub-judge", base_url=base_url, api_key="fixture-value")

    ok, message = ping(llm)

    assert not ok
    assert message == "OpenAI-compatible endpoint base_url is malformed"
    assert "fixture-value" not in message


def test_ping_openai_compatible_reports_proxy_credential_encoding(monkeypatch, capsys):
    from requests.adapters import HTTPAdapter

    username = "u\u200bser"
    proxy_url = f"http://{username}:fixture@proxy.invalid"
    monkeypatch.setenv("HTTP_PROXY", proxy_url)
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)

    def prepare_proxy_headers(*_args, **_kwargs):
        HTTPAdapter().proxy_headers(proxy_url)
        pytest.fail("invalid proxy credentials passed header preparation")

    monkeypatch.setattr("requests.post", prepare_proxy_headers)
    llm = LLMConfig(provider="openai-compatible", model="stub-judge", base_url="http://example.invalid/v1")

    ok, message = ping(llm)

    assert not ok
    assert "proxy credentials" in message
    assert "HTTP_PROXY" in message
    assert "API key" not in message
    assert username not in message
    assert "fixture" not in message

    _run_llm_ping(llm)
    output = capsys.readouterr()
    assert "proxy credentials" in output.out + output.err
    assert username not in output.out + output.err
    assert "fixture" not in output.out + output.err

    cfg = Config(guardrail=GuardrailConfig(enabled=True, judge=JudgeConfig(enabled=True, llm=llm)))
    result = _DoctorResult()
    _check_llm_reachable(cfg, result)
    detail = result.checks[0]["detail"]
    assert "proxy credentials" in detail
    assert "API key" not in detail
    assert username not in detail
    assert "fixture" not in detail


def test_ping_openai_compatible_reports_other_header_encoding(monkeypatch):
    def fail_request(*_args, **_kwargs):
        "\u200b".encode("latin-1")

    monkeypatch.setattr("requests.post", fail_request)
    monkeypatch.setattr("defenseclaw.llm.env_proxy", lambda _config: None)
    llm = LLMConfig(provider="openai-compatible", model="stub-judge", base_url="http://localhost:1/v1")

    ok, message = ping(llm)

    assert not ok
    assert message == "OpenAI-compatible endpoint request could not be encoded as HTTP headers"


@pytest.mark.parametrize(
    "key",
    ["fixture-value\n", "fixture-value\r", "fixture\rvalue", "fixture-value\r\n", "fixture\u200bvalue"],
    ids=["newline", "lone-carriage-return", "embedded-carriage-return", "crlf", "outside-latin-1"],
)
def test_ping_openai_compatible_distinguishes_invalid_api_key(key, capsys, monkeypatch):
    from requests import Request

    def prepare_only(url, *, headers, **_kwargs):
        prepared = Request("POST", url, headers=headers).prepare()
        connection = HTTPConnection("localhost")
        connection.putrequest("POST", "/v1/chat/completions")
        connection.putheader("Authorization", prepared.headers["Authorization"])
        pytest.fail("invalid authorization passed header preparation")

    monkeypatch.setattr("requests.post", prepare_only)
    llm = LLMConfig(provider="openai-compatible", model="stub-judge", base_url="http://localhost:1/v1", api_key=key)
    ok, message = ping(llm)

    expected = "API key is not a valid HTTP header value"
    assert not ok
    assert expected in message
    assert "base_url is malformed" not in message
    assert "fixture" not in message
    _run_llm_ping(llm)
    output = capsys.readouterr()
    assert expected in output.out + output.err
    assert "Traceback" not in output.out + output.err
    assert "fixture" not in output.out + output.err

    cfg = Config(guardrail=GuardrailConfig(enabled=True, judge=JudgeConfig(enabled=True, llm=llm)))
    result = _DoctorResult()
    _check_llm_reachable(cfg, result)
    assert expected in result.checks[0]["detail"]
    assert "base_url is malformed" not in result.checks[0]["detail"]
    assert "fixture" not in result.checks[0]["detail"]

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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest
from defenseclaw.commands.cmd_doctor import _check_llm_reachable, _DoctorResult
from defenseclaw.config import Config, GuardrailConfig, JudgeConfig, LLMConfig


@pytest.mark.parametrize(
    "provider,model,base_path,expected_path,key",
    [
        ("openai-compatible", "stub-judge", "", "/v1/chat/completions", ""),
        ("openai-compatible", "organization/stub-judge", "/custom/v1", "/custom/v1/chat/completions", ""),
        ("", "openai-compatible/stub-judge", "/v1", "/v1/chat/completions", ""),
        ("custom-openai", "custom-openai/stub-judge", "/v1/", "/v1/chat/completions", "fixture-value"),
    ],
)
def test_doctor_probes_openai_compatible_judge(provider, model, base_path, expected_path, key, caplog, monkeypatch):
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
    expected_model = model.removeprefix("openai-compatible/").removeprefix("custom-openai/")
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

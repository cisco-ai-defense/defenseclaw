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

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "docs-site/content/docs"


def page(name: str) -> str:
    return " ".join((ROOT / name).read_text(encoding="utf-8").split())


def test_quickstart_explains_installer_choice_and_init() -> None:
    text = page("get-started/quickstart.mdx")
    assert '<InstallCommand command="curl -LsSf https://github.com/cisco-ai-defense/defenseclaw/releases/latest/download/install.sh | bash"' in text
    assert "defenseclaw setup <connector>" in text
    assert re.search(r"install.{0,90}(?:asks|pick|choose).{0,50}agent|install.{0,90}agent.{0,50}guard", text, re.I)
    assert re.search(r"defenseclaw init --connector [a-z]+", text)


def test_copilot_workspace_scope_and_guardrail_route() -> None:
    text = page("connectors/copilot.mdx")
    assert "workspace for the whole install" in text
    assert "Setup refuses it once another connector is configured" in text
    assert "defenseclaw setup guardrail --workspace /path/to/repo" in text


def test_connector_prompts_and_scripted_mode() -> None:
    for connector in ("cursor", "copilot", "hermes"):
        # Each connector page says a re-run asks on a terminal and `--yes`
        # skips the questions; the questions themselves are on one page.
        text = page("connectors/" + connector + ".mdx")
        assert "on a terminal it still asks, and `--yes` skips the questions" in text
        assert "(/docs/connectors/switching-connectors#add-or-reconfigure)" in text
    questions = page("connectors/switching-connectors.mdx")
    assert "`defenseclaw setup <agent>` asks these questions in this order" in questions
    assert "Passing `--mode observe` or `--mode action` answers this question" in questions
    assert "[a] Add" in questions and "[r] Replace" in questions
    assert "Add LLM judge on top of rule scanning?" in questions
    assert "`--yes` skips every question and takes its default" in questions


def test_domain_group_yaml_and_space_lookup() -> None:
    text = page("guardrail/user-and-group-policies.mdx")
    quote = chr(39)
    slash = chr(92)
    assert quote + "CORP" + slash + "ML-Team" + quote in text
    assert chr(34) + "CORP" + slash * 2 + "ML-Team" + chr(34) in text
    assert "dscl" in text and "Windows names containing spaces" in text


def test_macos_membership_cache_recovery() -> None:
    text = page("guardrail/user-and-group-policies.mdx")
    assert "dscacheutil -flushcache" in text
    assert "dsmemberutil flushcache" in text
    assert "Managed macOS hooks check secondary groups on each call" in text
    assert "waits up to two seconds for a current Open Directory answer" in text
    assert "A group removal takes effect on the first hook after Open Directory reports it" in text


def test_profile_enforcement_matches_install_mode() -> None:
    text = page("guardrail/user-and-group-policies.mdx")
    assert "On a standalone enterprise install" in text
    assert "or move to a weaker one" in text
    assert "On a per-user install, the user owns the configuration" in text


def test_authentication_cooldown_and_half_open_probe() -> None:
    text = page("observability/destinations.mdx")
    assert "Authentication failures open the affected route immediately for five minutes" in text
    assert "a half-open probe then retries it" in text


def test_identity_redaction_warns_about_qualified_account_name() -> None:
    text = page("observability/end-user-identity.mdx")
    assert "Every redaction profile preserves `defenseclaw.user.name`" in text
    assert "alice@corp.example.com" in text
    assert "must not receive even the bare account name" in text  # the qualified form is only the principal (GAP-1082)


def test_quickstart_contract_accepts_equivalent_wording(monkeypatch) -> None:
    equivalent = """
    <InstallCommand command="curl -LsSf https://github.com/cisco-ai-defense/defenseclaw/releases/latest/download/install.sh | bash" />
    During installation, choose the agent to guard. The installer then prints
    the next command. Add others later using defenseclaw setup <connector>.
    ```bash
    defenseclaw init --connector codex
    ```
    """
    monkeypatch.setitem(test_quickstart_explains_installer_choice_and_init.__globals__,
                        "page", lambda _name: " ".join(equivalent.split()))
    test_quickstart_explains_installer_choice_and_init()

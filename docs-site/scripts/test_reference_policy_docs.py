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

"""Regression checks for policy-related reference claims."""

import unittest
from pathlib import Path

DOCS = Path(__file__).resolve().parents[1] / "content/docs/reference"


class ReferencePolicyDocsTest(unittest.TestCase):
    def test_fail_modes_distinguish_managed_refusals_from_user_outages(self):
        text = (DOCS / "fail-modes.mdx").read_text()
        behavior = text.split("## Effective behavior", 1)[1].split("### Stop", 1)[0]
        self.assertIn("Managed standalone `open`", behavior)
        rows = [line for line in behavior.splitlines() if line.startswith("| ")]
        for label in ("Gateway 5xx", "Connector authentication missing",
                      "Gateway returns 4xx", "Hook input over"):
            row = next(line for line in rows if line.startswith("| " + label))
            # The columns are: failure, managed standalone `open`, per-user, strict.
            self.assertIn("Block", row.split("|")[2])
        # A cut-off error answer and a 429 the gateway cannot answer in time
        # are error statuses, not outages (W6 review loop 1).
        for label in ("Gateway 5xx", "Gateway returns 4xx"):
            row = next(line for line in rows if line.startswith("| " + label))
            self.assertIn("cut off", row.split("|")[1])
        row = next(line for line in rows if line.startswith("| Gateway returns 4xx"))
        self.assertIn("429", row.split("|")[1])


    def test_foreign_hook_outage_scope_names_the_shared_remove_setting(self):
        text = (DOCS / "fail-modes.mdx").read_text()
        lines = text.splitlines()
        start = next(i for i, line in enumerate(lines)
                     if "foreign-hook guard" in line and "asks the gateway for its session" in line)
        # The scope paragraph, its table by operating system and the paragraph that follows the table.
        end = next(i for i in range(start, len(lines)) if "See [Foreign hook guard]" in lines[i])
        guard = "\n".join(lines[start:end + 1])
        self.assertIn("On a managed standalone host with `foreign_hooks: remove`", guard)
        self.assertIn("GitHub Copilot CLI, Cursor, Devin, OpenCode and Amp", guard)
        self.assertIn("Hermes on Linux and macOS", guard)
        # GAP-0352: on Linux and macOS a clean-session note lets a later call follow the
        # administrator's fail mode; without a current note, and on Windows, the call blocks.
        self.assertIn("Each gateway-backed guarded call asks the gateway for its session's record", guard)
        self.assertIn("leaves a read-only note that this agent process's session was clean", guard)
        self.assertIn("when there is no current note for its agent process", guard)
        self.assertIn("`open` lets it run with the outage warning, and `closed`, strict availability and the default block it", guard)
        self.assertIn("and when the gateway is restarting or gives no answer", guard)
        self.assertIn("| Windows | Blocks in every mode | Blocks in every mode |", guard)
        # The summary near the top says the same as the detailed paragraph.
        summary = next(line for line in text.splitlines() if line.startswith("- With the foreign-hook guard, a Linux or macOS session"))
        self.assertIn("a Linux or macOS session that has a clean-session note follows the administrator's mode", summary)
        self.assertIn("every other guarded call blocks", summary)
        self.assertNotIn("A guarded connector (foreign-hook guard) blocks during an outage too", text)
        self.assertIn("Windows Amp checks its session record locally", guard)
        effective = text.split("## Effective behavior", 1)[1].split("These outcomes apply", 1)[0]
        self.assertIn("A gateway-backed guarded tool call runs during an outage under `open` only on Linux or macOS and only when its agent process has a current clean-session note", effective)
        self.assertIn("A restart or a gateway that gives no answer blocks it in every mode, and so does every guarded call on Windows", effective)
        self.assertNotIn("stays blocked if the foreign-hook session check cannot get a gateway answer", text)
        # The per-user summary above the table and the managed-mode paragraph say the same.
        self.assertNotIn("including an outage under an administrator's `open` choice", text)
        self.assertIn("With the foreign-hook guard, `open` covers an outage only for a Linux or macOS session that has a clean-session note; every other guarded call blocks.", text)
        self.assertNotIn("so an outage blocks those calls too", text)

    def test_managed_open_never_allows_an_accepted_call_without_an_answer(self):
        # oss-outage-open review (round g, loop round 2): managed open applies
        # only to a proven outage (no gateway took the call). A gateway that
        # accepted the call and gave no answer in time blocks (noAnswerFailMode
        # is closed for a managed hook); the docs said open could allow it.
        text = (DOCS / "fail-modes.mdx").read_text()
        paragraph = next(line for line in text.splitlines()
                         if line.startswith("On a managed standalone host `open` applies only to"))
        self.assertNotIn("or gives no answer in time.", paragraph)
        self.assertIn("A gateway that accepted the call and gives no answer in time blocks in `open` too", paragraph)
        behavior = text.split("## Effective behavior", 1)[1]
        row = next(line for line in behavior.splitlines() if line.startswith("| Gateway service not running"))
        managed = row.split("|")[2]
        self.assertIn("A gateway that took the call and gave no answer in time", managed)
        self.assertIn("blocks", managed)
        coverage = (DOCS.parent / "segmentation.mdx").read_text()
        self.assertNotIn("stopped, restarting or gives\nno answer in time", coverage)

    def test_no_doc_lets_managed_open_cover_a_restart_or_an_unanswered_call(self):
        # oss-outage-open round h (GAP-1434 class): managed open allows a call
        # only while the hook proves the gateway service is stopped
        # (hookexec.ManagedOutageFailsOpen). A restart it cannot prove stopped
        # and an accepted call without an answer in time block. No sentence
        # anywhere in the docs may say the administrator's open allows,
        # applies to or covers either (docs-site pages and docs/*.md).
        import re

        content = DOCS.parent
        allow = r"(?:allow|appl|cover|let)\w*"
        window = r"(?:restart\w*|no[- ]answer|no answer|in time|timeout|unanswered)"
        claim = re.compile(allow + r"\b[^.;]*?\b" + window, re.I)
        negation = re.compile(r"\b(?:block|never|not|cannot|only while|proves?)\b", re.I)
        offenders = []
        repo_docs = DOCS.parents[3] / "docs"
        for page in sorted(content.rglob("*.mdx")) + sorted(repo_docs.glob("*.md")):
            flat = re.sub(r"\s+", " ", page.read_text())
            for sentence in re.split(r"(?<=[.;])\s+", flat):
                if not re.search(r"administrator|admin\b|managed", sentence, re.I):
                    continue
                if not re.search(r"`open`|hook_fail_mode: open|outage-only", sentence):
                    continue
                for match in claim.finditer(sentence):
                    if not negation.search(match.group(0)):
                        offenders.append(f"{page.name}: {sentence[:240]}")
        self.assertEqual(offenders, [])

    def test_amp_per_user_outage_is_persisted_but_managed_and_sandbox_are_not(self):
        text = (DOCS / "fail-modes.mdx").read_text()
        reporting = text.split("## Reporting and diagnosis", 1)[1]
        self.assertIn("Amp plugin writes a record only for a call an outage let run", reporting)
        self.assertIn("managed and sandbox Amp plugins write no record", reporting)
        self.assertIn("guardrail-degraded", reporting)


    def test_zero_consensus_uses_sdk_default_without_disabling_llm(self):
        text = (DOCS / "configuration.mdx").read_text()
        row = next(line for line in text.splitlines()
                   if line.startswith("| `scanners.skill_scanner.llm_consensus_runs` |"))
        self.assertIn("`0` leaves the SDK default", row)
        self.assertIn("`use_llm: false` disables LLM analysis", row)


    def test_secure_client_status_and_digest_exceptions_are_explicit(self):
        text = (DOCS / "cli.mdx").read_text()
        status = next(line for line in text.splitlines()
                      if line.startswith("| `defenseclaw status` |"))
        digest = next(line for line in text.splitlines()
                      if line.startswith("| `defenseclaw-gateway policy digest"))
        # Cisco Secure Client facts live on one page. The reference says what
        # status and digest show; the Secure Client page says what a Secure
        # Client host lacks (the gateway does not build a policy snapshot).
        self.assertIn("Policy line", status)
        self.assertIn("`policy` object", status)
        self.assertIn("policy.effective_digest", digest)
        secure_client = (DOCS.parent / "enterprise/secure-client.mdx").read_text()
        absent = secure_client.split("Commands and routes a Secure Client host does not have", 1)[1].split("</Accordion>", 1)[0]
        self.assertIn("unknown-command error", absent)
        self.assertIn("`policy digest`", absent)
        self.assertIn("No `policy` object in `/health`, `/status` or the lifecycle result", absent)
        self.assertIn("no Policy line in `defenseclaw status`", absent)


    def test_remote_skill_scan_uses_gateway_timeout(self):
        text = (DOCS / "configuration.mdx").read_text()
        row = next(line for line in text.splitlines()
                   if line.startswith("| `scanners.skill_scanner.timeouts.scan_s` |"))
        self.assertIn("`defenseclaw skill scan --remote`", row)
        self.assertIn("`defenseclaw skill scan` without `--remote`", row)


    def test_effective_config_is_file_resolution_not_live_gateway(self):
        text = (DOCS / "cli.mdx").read_text()
        row = next(line for line in text.splitlines()
                   if line.startswith("| `defenseclaw config get KEY"))
        section = text.split("`--effective` resolves", 1)[1].split("### Managed devices", 1)[0]
        self.assertIn("current `config.yaml`", row)
        self.assertIn("does not query the running gateway", section)
        self.assertIn("rejected reload", section)
        self.assertIn("`defenseclaw status`", section)


    def test_edited_generated_hook_can_run_before_repair(self):
        text = (DOCS / "source-of-truth.mdx").read_text()
        section = text.split("## What is derived", 1)[1].split("## What is evidence", 1)[0]
        self.assertIn("next hook event", section)
        self.assertIn("before repair", section)
        self.assertNotIn("editing one changes nothing", section)


    def test_managed_guardrail_refusal_uses_exit_three(self):
        text = (DOCS / "cli.mdx").read_text()
        section = text.split("### Managed devices and exit code 3", 1)[1].split("## Registries", 1)[0]
        self.assertIn("`guardrail ...` writers", section)
        self.assertIn("exit `3`", section)
        self.assertIn("change config.yaml in the admin config", section)
        self.assertNotIn("with exit `1`", section)


if __name__ == "__main__":
    unittest.main()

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

"""Keep Secure Client route availability aligned with the gateway API reference."""

import unittest
from pathlib import Path


class SecureClientAPIDocsTest(unittest.TestCase):
    def test_identity_and_ide_routes_are_documented_as_absent(self):
        # The gateway API page documents the routes of a standard install; the
        # Secure Client page is the one place that says a Secure Client host
        # answers 404 for them (internal/gateway/api.go: managedAIDOnly).
        docs = Path(__file__).resolve().parents[1] / "content/docs"
        api = (docs / "reference/gateway-api.mdx").read_text()
        secure_client = (docs / "enterprise/secure-client.mdx").read_text()
        section = secure_client.split("Commands and routes a Secure Client host does not have", 1)[1].split("</Accordion>", 1)[0]
        self.assertIn("`404`", section)
        row = next(line for line in section.splitlines() if line.startswith("| Gateway API |"))
        for route in ("/api/v1/agents/identities", "/api/v1/ai-usage/ide-plugins"):
            self.assertTrue(
                any(line.startswith("| `GET` | `" + route + "` |") for line in api.splitlines()), route
            )
            self.assertIn("`" + route + "`", row, route)


if __name__ == "__main__":
    unittest.main()

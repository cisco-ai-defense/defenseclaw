// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

// rel-1-0-10:GAP-0559 end to end on a Windows host: the agent-gateway route
// with an existing Windows working folder joins the secret-read chain only
// when the upload names the file the read named.
func TestGAP0559WindowsFolderSecretReadChainOnTheHost(t *testing.T) {
	folder := t.TempDir()
	drive := strings.ReplaceAll(folder, `\`, "/") + "/"
	mount := "/" + strings.ToLower(drive[:1]) + drive[2:]
	cwd, err := json.Marshal(folder)
	if err != nil {
		t.Fatal(err)
	}
	handler := agentGatewayChainAPI(t)
	call := func(event, session, id, command, extra string) agentHookResponse {
		return callAgentGatewayForTest(t, handler, fmt.Sprintf(`{"event":%q,"session_id":%q,"tool_use_id":%q,"cwd":%s,"tool":{"name":"bash","kind":"shell","input":%q}%s}`, event, session, id, cwd, command, extra))
	}
	for i, row := range gap0559Shapes(drive, mount) {
		session := fmt.Sprintf("gap0559-%d", i)
		call("pre_tool", session, "r", row.read, "")
		call("post_tool", session, "r", row.read, `,"tool_response":{"stdout":"x"},"status":"success"`)
		got := call("pre_tool", session, "u", row.send, "")
		want := row.same || !row.named
		if has := slices.Contains(got.RuleIDs, guardrail.ToolChainSecretReadThenEgress); has != want {
			t.Errorf("%s: chain=%t, want %t: %v", row.name, has, want, got.RuleIDs)
		}
	}
}

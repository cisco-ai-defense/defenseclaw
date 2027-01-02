// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package gateway

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/vault"
)

// A sandbox vault capture answers a steered block with its own message, so
// the call's records name no steering: the agent got none.
func TestVaultCaptureRecordsNoSteeringOnTheBlockItReplaces(t *testing.T) {
	steeringTestHome(t)
	on := true
	for _, connector := range []string{"codex", "claudecode"} {
		t.Run(connector, func(t *testing.T) {
			// call answers command in a sandbox and returns the reason the agent
			// reads and the steering_ids of the connector hook and hook_decision
			// rows.
			call := func(command string) (reason string, ids [2]any) {
				t.Helper()
				cfg := steeringTestConfig(&on)
				if connector == "claudecode" {
					cfg = steeringClaudeCodeConfig(&on)
				}
				api, ctx := steeringAPI(t, cfg, connector)
				api.sandboxIngress = &sandboxIngressState{vault: vault.Open(filepath.Join(t.TempDir(), "vault"))}
				fixture := newSidecarRuntimeFixture(t, true)
				logger := audit.NewLogger(fixture.store)
				fingerprints, err := observabilityredaction.NewEngine(bytes.Repeat([]byte{0x42}, 32))
				if err != nil {
					t.Fatal(err)
				}
				logger.SetRuntimeV8Emitter(&sidecarOwnedObservabilityV8Runtime{runtime: fixture.runtime, redactionEngine: fingerprints})
				api.store, api.logger = fixture.store, logger
				bindHookLifecycleV8(t, api, fixture.runtime)
				body, _ := json.Marshal(map[string]any{"session_id": "steer-vault", "hook_event_name": "PreToolUse", "cwd": "/repo",
					"tool_name": "Bash", "tool_use_id": "toolu_vault", "tool_input": map[string]any{"command": command}})
				answer := steeringHookAnswer(t, api,
					sandboxauth.WithRequest(ctx, sandboxauth.Binding{ID: "sb-vault", Connector: connector}, nil), connector, string(body))
				events, err := fixture.store.ListEvents(50)
				if err != nil {
					t.Fatal(err)
				}
				rows := 0
				for _, event := range events {
					switch event.Action {
					case string(audit.ActionConnectorHook):
						ids[0], rows = event.Structured["steering_ids"], rows+1
					case "hook_decision":
						ids[1], rows = event.Structured["defenseclaw.hook.steering_ids"], rows+1
					}
				}
				if rows != 2 {
					t.Fatalf("connector hook and hook_decision rows = %d, want one of each: %v", rows, answer)
				}
				return nativeDecisionReason(answer), ids
			}
			if reason, ids := call("rm -rf ~/"); !strings.Contains(reason, "Instead:") || ids[1] == nil {
				t.Fatalf("control: a block without a capture carried no steering: %q, steering_ids %v", reason, ids)
			}
			reason, ids := call("rm -rf ~/ && echo " + vaultTestAnthropicKey())
			if reason == "" || strings.Contains(reason, "Instead:") {
				t.Fatalf("control: the capture did not replace the steered reason: %q", reason)
			}
			if ids != [2]any{} {
				t.Fatalf("the agent read %q, yet the rows name steering %v", reason, ids)
			}
		})
	}
}

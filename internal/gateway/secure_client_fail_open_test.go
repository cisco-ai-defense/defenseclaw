// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// secureClientFailOpenTestAPI is a gateway in action mode for one deployment:
// "secure-client", "standalone" (managed outside Secure Client) or
// "per-user".
func secureClientFailOpenTestAPI(t *testing.T, deployment string) *APIServer {
	t.Helper()
	store, logger := testStoreAndLogger(t)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "copilot"
	switch deployment {
	case "secure-client":
		cfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
		cfg.Enterprise.Profile = managed.ProfileSecureClient
	case "standalone":
		cfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
		cfg.Enterprise.Profile = managed.ProfileStandalone
	}
	return &APIServer{scannerCfg: cfg, health: NewSidecarHealth(), store: store, logger: logger}
}

// TestSecureClientUnreadableCopilotPermissionIsAllowedAndRecorded: a Copilot
// edit permissionRequest that arrives without its arguments and binds to no
// earlier preToolUse is a tool call DefenseClaw cannot read. Secure Client
// never fails closed, so it is allowed and recorded under
// HOOK-TOOL-CALL-UNPARSED; every other deployment still refuses it.
func TestSecureClientUnreadableCopilotPermissionIsAllowedAndRecorded(t *testing.T) {
	body := `{"hookName":"permissionRequest","sessionId":"sc-fail-open","cwd":"/tmp/project","toolName":"edit","toolInput":{}}`
	for _, tc := range []struct{ deployment, want string }{
		{"secure-client", "allow"},
		{"standalone", "block"},
		{"per-user", "block"},
	} {
		t.Run(tc.deployment, func(t *testing.T) {
			api := secureClientFailOpenTestAPI(t, tc.deployment)
			answer, raw := postCopilotHook(t, api, "permissionRequest", body)
			if answer.Action != tc.want {
				t.Fatalf("action = %q, want %q: %s", answer.Action, tc.want, raw)
			}
			if !slices.Contains(answer.Findings, hookToolCallUnparsedRuleID) && !strings.Contains(raw, hookToolCallUnparsedRuleID) {
				t.Fatalf("answer does not name %s: %s", hookToolCallUnparsedRuleID, raw)
			}
			if tc.deployment == "secure-client" {
				if answer.Reason != secureClientUnparsedToolCallReason("copilot") {
					t.Fatalf("reason = %q, want the Secure Client allow text: %s", answer.Reason, raw)
				}
				if strings.Contains(raw, "redacted len=") {
					t.Fatalf("Secure Client guidance is not readable: %s", raw)
				}
			}
		})
	}
}

// TestSecureClientHookChecksFailOpenOnlyUnderSecureClient: the fail-open
// gate (unreadable tool calls and ACP actions, a connector that did not
// start, the Codex session-start check) holds only for the Secure Client
// profile.
func TestSecureClientHookChecksFailOpenOnlyUnderSecureClient(t *testing.T) {
	for deployment, want := range map[string]bool{"secure-client": true, "standalone": false, "per-user": false} {
		api := secureClientFailOpenTestAPI(t, deployment)
		if got := api.secureClientHookChecksFailOpen(context.Background()); got != want {
			t.Fatalf("%s: secureClientHookChecksFailOpen = %v, want %v", deployment, got, want)
		}
		refused, _ := api.sessionStartCheck("codex")(context.Background())
		if deployment == "secure-client" && refused {
			t.Fatalf("Secure Client session start was refused")
		}
	}
}

// TestSecureClientUnparsedReasonIsTrusted: the Secure Client allow text is
// gateway text, shown to the agent as written; any other text is not.
func TestSecureClientUnparsedReasonIsTrusted(t *testing.T) {
	for _, reason := range []string{
		secureClientUnparsedToolCallReason("copilot"),
		secureClientUnparsedToolCallReason("claudecode"),
		secureClientUnparsedToolCallReason("Bad Name!"),
		"rule " + unparsedProtectedPatchRuleID + ": SSH authorized keys mutation; " + secureClientUnparsedToolCallReason("copilot"),
	} {
		if !trustedUnparsedToolCallReason(reason) {
			t.Fatalf("not trusted: %q", reason)
		}
	}
	for _, reason := range []string{
		secureClientUnparsedToolCallReasonPrefix + "user text hook" + secureClientUnparsedToolCallReasonSuffix,
		secureClientUnparsedToolCallReasonPrefix + "copilot hook payload",
	} {
		if trustedUnparsedToolCallReason(reason) {
			t.Fatalf("trusted: %q", reason)
		}
	}
}

// A Hermes call whose event fields disagree is no valid policy boundary.
// Outside Secure Client the gateway answers with the native block; under
// Secure Client, which never fails closed, it answers as a malformed payload,
// which the Secure Client hook lets run and records.
func TestSecureClientHermesConflictingEventIsNotBlocked(t *testing.T) {
	body := `{"hook_event_name":"post_tool_call","event":"pre_tool_call","session_id":"s","tool_name":"terminal","tool_input":{"command":"echo ok"}}`
	for _, tc := range []struct {
		deployment string
		wantCode   int
	}{
		{"secure-client", http.StatusBadRequest},
		{"standalone", http.StatusOK},
	} {
		t.Run(tc.deployment, func(t *testing.T) {
			api := secureClientFailOpenTestAPI(t, tc.deployment)
			api.scannerCfg.Guardrail.Connector = "hermes"
			req := httptest.NewRequest(http.MethodPost, "/api/v1/hermes/hook", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			api.handleAgentHook("hermes").ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.wantCode, rec.Body.String())
			}
			blocked := strings.Contains(rec.Body.String(), `"action":"block"`)
			if blocked != (tc.deployment != "secure-client") {
				t.Fatalf("blocked = %t: %s", blocked, rec.Body.String())
			}
			if tc.deployment == "secure-client" && !strings.Contains(rec.Body.String(), hookexec.MalformedHookPayloadReason) {
				t.Fatalf("answer is not the malformed-payload refusal: %s", rec.Body.String())
			}
		})
	}
}

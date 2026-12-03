//go:build linux || darwin

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterpriseunix

import (
	"context"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
)

// Status and verify read the gateway's hook events. Copilot CLI events the
// gateway refused (an agent build whose events miss the hook contract) are a
// named warning, and the Cursor prompt advisory stays only until a Cursor
// beforeSubmitPrompt hook was answered: newer Agent CLI builds send it.
func TestStatusAndVerifyReadTheGatewayHookEvents(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
			cfg := writeChangedConfig(t, h, "  mode: observe\n", "  mode: observe\n  connectors:\n    cursor: {}\n    copilot: {}\n")
			requireOK(t, h.run(Options{Action: ActionEnsure, ConfigFile: cfg}))

			h.env.HealthGet = func(context.Context) (int, []byte, error) {
				return 200, []byte(`{"api":{"state":"running"}}`), nil
			}
			for _, action := range []string{ActionStatus, ActionVerify} {
				r := h.run(Options{Action: action})
				if !hasWarning(r, enterprisestatus.CodeCursorPromptHookUnavailable) || hasWarning(r, enterprisestatus.CodeConnectorHookEventsRefused) {
					t.Fatalf("%s with no hook events: %+v", action, r.Warnings)
				}
			}

			h.env.HealthGet = func(context.Context) (int, []byte, error) {
				return 200, []byte(`{"api":{"state":"running"},"hook_events":{"since":"2026-12-02T16:40:00Z",` +
					`"answered":{"cursor":["beforeShellExecution","beforeSubmitPrompt"]},` +
					`"refused":[{"connector":"copilot","event":"PreToolUse","reason":"harness_event_mismatch","count":2,"last":"2026-12-02T16:48:57Z"}]}}`), nil
			}
			for _, action := range []string{ActionStatus, ActionVerify} {
				r := h.run(Options{Action: action})
				if hasWarning(r, enterprisestatus.CodeCursorPromptHookUnavailable) {
					t.Fatalf("%s: Cursor prompt advisory after a beforeSubmitPrompt answer: %+v", action, r.Warnings)
				}
				got := messagesOf(r.Warnings, enterprisestatus.CodeConnectorHookEventsRefused)
				if !strings.Contains(got, "PreToolUse: harness_event_mismatch x2") || !strings.Contains(got, "copilot") {
					t.Fatalf("%s: refused Copilot events not named: %+v", action, r.Warnings)
				}
			}
		})
	}
}

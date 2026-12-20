// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"runtime"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
)

var secureClientQuarantineHostOS = func() string { return runtime.GOOS }

// secureClientHookQuarantineEligible selects native calls after the envelope
// and the installed contract have been validated. Only the authenticated
// connector selects the product. Session identity and the ordinary
// guardrail mode do not scope an explicit AI Defense quarantine.
func (a *APIServer) secureClientHookQuarantineEligible(
	ctx context.Context,
	req agentHookRequest,
	rawBody []byte,
	registeredEvent string,
) bool {
	if !agentquarantine.SupportsConnectorOn(secureClientQuarantineHostOS(), req.ConnectorName) ||
		!agentquarantine.CanBlockHook(req.ConnectorName, req.HookEventName) ||
		authenticatedHookConnector(ctx) != req.ConnectorName || isSandboxHookRequest(ctx) || hookSideRefusal(ctx) {
		return false
	}
	if cfg := a.decisionConfig(ctx); cfg == nil || !cfg.SecureClientIntegration() {
		return false
	}
	if !secureClientQuarantineNativeEvent(ctx, req, registeredEvent) {
		return false
	}
	// The ingress already rejects duplicate keys in prompts, and marks
	// ambiguous tool payloads as unparsed. Check unparsed calls again to
	// allow unambiguous events with tool fields we do not understand.
	return !req.ToolCallUnparsed || hookToolCallJSONUnambiguous(req.ConnectorName, rawBody)
}

func secureClientQuarantineNativeEvent(ctx context.Context, req agentHookRequest, registeredEvent string) bool {
	if req.ConnectorName == "claudecode" {
		// Cursor stamps imported Claude hook events with its version. Leave
		// ordinary inspection in place and reserve quarantine for native hooks.
		if version, _ := req.Payload["cursor_version"].(string); version != "" {
			return false
		}
	}
	if value, present := req.Payload["event"]; present {
		alternate, ok := value.(string)
		if !ok || (strings.TrimSpace(alternate) != "" && strings.TrimSpace(alternate) != req.HookEventName) {
			return false
		}
	}
	if req.ConnectorName == "copilot" {
		// The CLI/app inherits the installer-bound event after gateway
		// validation, since its native body can omit an event name. VS Code
		// Local is a separate harness enrolled by standalone policy.
		if registeredEvent == "" || registeredEvent != req.HookEventName || copilotVSCodeLocalFromContext(ctx) {
			return false
		}
		event, reason := hookEventEnvelope(req.Payload)
		return reason == "" && (event == "" || event == registeredEvent)
	}
	// Other hooks carry their native event in hook_event_name.
	event, _ := req.Payload["hook_event_name"].(string)
	return strings.TrimSpace(event) == req.HookEventName
}

func (a *APIServer) currentSecureClientQuarantineProjection() (agentquarantine.HookProjection, bool) {
	if load := a.secureClientQuarantineProjection; load != nil {
		return load()
	}
	return installedSecureClientQuarantineProjection()
}

func secureClientQuarantineHookResponse(profile connector.HookProfile, req agentHookRequest) agentHookResponse {
	resp := agentHookResponse{
		Action: "block", RawAction: "block", Mode: "action", Severity: "HIGH",
		Reason: agentquarantine.Message, SourceReason: agentquarantine.Message,
		secureClientQuarantined: true,
	}
	resp.HookOutput = failedCheckFallbackOutput(profile, req, resp.Action, resp.RawAction, resp.Reason, "")
	agentquarantine.AddNativeTurnStop(req.ConnectorName, req.HookEventName, resp.HookOutput)
	return resp
}

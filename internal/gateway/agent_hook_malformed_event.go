// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/copilotargs"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// malformedHookPayloadReason validates the event envelope before any decoder
// can turn a malformed field into an empty or inferred event. A rejected
// request gets a connector-hook audit row, and a native managed hook answers
// the gateway's 400 with its closed failure verdict.
func malformedHookPayloadReason(connector string, raw []byte, payload map[string]interface{}, registeredEvent string) string {
	event, reason := hookEventEnvelope(payload)
	if reason != "" {
		return reason
	}
	if event == "" && strings.TrimSpace(registeredEvent) == "" {
		return "missing_event"
	}
	if event != "" && strings.TrimSpace(registeredEvent) != "" && event != strings.TrimSpace(registeredEvent) &&
		connector != "antigravity" && connector != "copilot" {
		// Antigravity and Copilot bind the event in the installed command;
		// their stdin event label is advisory. Keep the trusted bound event
		// so a body claiming a post-tool event cannot skip pre-tool review.
		// Codex checks exact agreement with its installer binding earlier.
		return "conflicting_event"
	}
	if event == "" {
		event = strings.TrimSpace(registeredEvent)
	}
	if isGenericToolInspectionEvent(event) {
		// A tool call names its tool. Hermes sends tool_name null only on
		// events that are not tool calls.
		for _, key := range []string{"tool_name", "toolName"} {
			if value, present := payload[key]; present && value == nil {
				return "invalid_field_type"
			}
		}
	}
	if !hookToolCallJSONUnambiguous(connector, raw) && !isGenericToolInspectionEvent(event) {
		// A structured pre-tool event is still accepted into the existing
		// unread-tool path, which returns a native deny and a hook_decision
		// with HOOK-TOOL-CALL-UNPARSED. Other malformed events have no
		// such safe decision path and get an audited rejection.
		return "ambiguous_json"
	}
	return ""
}

// The bound event checks run before full normalization for some connectors.
// Validate the decoded fields first so a wrong type cannot turn into an empty
// or inferred event and take an older gateway-error fail-mode path.
//
// JSON null is an absent field: Hermes sends tool_name and tool_input null
// on events that are not tool calls (malformedHookPayloadReason still
// refuses a tool call without a tool name). The generic "event" key comes
// last in every decoder's event-name order, so it names the event only when
// no other event key does. Otherwise it is payload data: Claude Code's
// FileChanged carries the change kind there ("change"), and the OpenCode
// plugin's lifecycle payload the event's properties (an object). Rejecting
// those answered ordinary native turns with HTTP 400, which a managed hook
// enforces as a block (rel-1-0-4 GAP-0924, 0925, 0931, 0944, 0945). On a
// tool call it must still agree with the named event.
func hookEventEnvelope(payload map[string]interface{}) (string, string) {
	if payload == nil {
		return "", "invalid_json_object"
	}
	for _, key := range []string{"session_id", "sessionId", "conversation_id", "conversationId", "tool_name", "toolName", "hookName", "cwd"} {
		if value, present := payload[key]; present && value != nil {
			if _, ok := value.(string); !ok {
				return "", "invalid_field_type"
			}
		}
	}
	var event string
	for _, key := range []string{"hook_event_name", "hookEventName", "event_type", "eventType", "event_name", "eventName", "agent_action_name"} {
		value, present := payload[key]
		if !present {
			continue
		}
		name, ok := value.(string)
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return "", "invalid_event_type"
		}
		if event != "" && name != event {
			return "", "conflicting_event"
		}
		event = name
	}
	value, present := payload["event"]
	if !present || event != "" && !isGenericToolInspectionEvent(event) {
		return event, ""
	}
	name, ok := value.(string)
	name = strings.TrimSpace(name)
	if !ok || name == "" {
		return "", "invalid_event_type"
	}
	if event != "" && name != event {
		return "", "conflicting_event"
	}
	return name, ""
}

func preToolFieldsValid(payload map[string]interface{}) bool {
	var toolName string
	for _, key := range []string{"tool_name", "toolName"} {
		value, present := payload[key]
		if !present {
			continue
		}
		name, ok := value.(string)
		if !ok || strings.TrimSpace(name) == "" || toolName != "" && name != toolName {
			return false
		}
		toolName = name
	}
	if toolName == "" {
		return false
	}
	inputs := 0
	for _, key := range []string{"tool_input", "toolInput"} {
		value, present := payload[key]
		if !present {
			continue
		}
		if _, ok := value.(map[string]interface{}); !ok {
			return false
		}
		inputs++
	}
	return inputs == 1
}

const unparsedProtectedPatchRuleID = "persistence.ssh_authorized_keys_command"

// copilotUnparsedPatchNamesProtectedTarget runs the protected-target check on
// a Copilot patch the gateway could not prove (GAP-1461), from the directives
// it can still read. The reported cwd only places a relative directive when
// the gateway could not validate the event cwd; it can add a finding, never
// remove one.
func copilotUnparsedPatchNamesProtectedTarget(ctx context.Context, req agentHookRequest) bool {
	if req.ConnectorName != "copilot" {
		return false
	}
	cwd := req.CWD
	if !filepath.IsAbs(cwd) {
		cwd = req.ReportedCWD
	}
	return hookpaths.ApplyPatchNamesProtectedTarget(copilotargs.LocalActionTool(strings.TrimSpace(req.ToolName)),
		req.ToolArgs, cwd, hookActiveHome(ctx), resolvedWritesFromContext(ctx))
}

// The observe answers to an unreadable Copilot call are gateway text only,
// so the agent reads them as written (trustedUnparsedToolCallReason), not as
// redacted spans (GAP-1833).
const (
	copilotObserveUnparsedReason          = "DefenseClaw could not read this Copilot tool call; it was allowed in observe mode and recorded for review."
	copilotObserveProtectedUnparsedReason = "rule " + unparsedProtectedPatchRuleID + ": SSH authorized keys mutation; " + copilotObserveUnparsedReason
)

// secureClientHookChecksFailOpen reports the Secure Client hook contract: a
// check the gateway cannot complete (a tool call or ACP action it cannot
// read, a connector that did not start, a failed evaluation) allows the call
// and records it for review, never blocks it. Only a policy verdict blocks
// under Secure Client. Every other deployment keeps its fail-closed answer.
func (a *APIServer) secureClientHookChecksFailOpen(ctx context.Context) bool {
	cfg := a.decisionConfig(ctx)
	return cfg != nil && cfg.SecureClientIntegration()
}

// secureClientUnparsedToolCallReason is the Secure Client answer to a tool
// call the connector's decoder cannot read (secureClientHookChecksFailOpen).
// It is gateway text and a registry connector name only, so the agent reads
// it as written (trustedUnparsedToolCallReason).
func secureClientUnparsedToolCallReason(connectorName string) string {
	if !unparsedToolCallReasonConnector.MatchString(connectorName) {
		return secureClientUnparsedToolCallReasonPrefix + "hook" + secureClientUnparsedToolCallReasonSuffix
	}
	return secureClientUnparsedToolCallReasonPrefix + connectorName + " hook" + secureClientUnparsedToolCallReasonSuffix
}

const (
	secureClientUnparsedToolCallReasonPrefix = "DefenseClaw could not read the tool call in this "
	secureClientUnparsedToolCallReasonSuffix = " payload; it was allowed and recorded for review."
)

// secureClientUnparsedReason reports whether reason is exactly a
// secureClientUnparsedToolCallReason.
func secureClientUnparsedReason(reason string) bool {
	name, ok := strings.CutPrefix(reason, secureClientUnparsedToolCallReasonPrefix)
	if !ok {
		return false
	}
	name, ok = strings.CutSuffix(name, secureClientUnparsedToolCallReasonSuffix)
	if !ok {
		return false
	}
	if name == "hook" {
		return true
	}
	connectorName, ok := strings.CutSuffix(name, " hook")
	return ok && unparsedToolCallReasonConnector.MatchString(connectorName)
}

func (a *APIServer) unparsedStructuredHookResponse(ctx context.Context, profile connector.HookProfile, req agentHookRequest) agentHookResponse {
	findings := []string{hookToolCallUnparsedRuleID}
	ruleIDs := []string{hookToolCallUnparsedRuleID}
	protected := copilotUnparsedPatchNamesProtectedTarget(ctx, req)
	if protected {
		findings = []string{unparsedProtectedPatchRuleID + ":SSH authorized keys mutation", hookToolCallUnparsedRuleID}
		ruleIDs = []string{unparsedProtectedPatchRuleID, hookToolCallUnparsedRuleID}
	}
	if a.secureClientHookChecksFailOpen(ctx) {
		// Secure Client never fails closed: the call it cannot read is
		// allowed and recorded under the same rule for review.
		reason, rawAction, severity := secureClientUnparsedToolCallReason(req.ConnectorName), "alert", "HIGH"
		if protected {
			reason = "rule " + unparsedProtectedPatchRuleID + ": SSH authorized keys mutation; " + reason
			rawAction, severity = "block", "CRITICAL"
		}
		resp := agentHookResponseForProfile(profile, req, "allow", rawAction, severity, reason,
			findings, "observe", true, profile.Capabilities)
		resp.RuleIDs = ruleIDs
		return resp
	}
	if req.ConnectorName == "copilot" && req.HookSurface != connector.CopilotHookSurfaceVSCodeLocal &&
		!isSandboxHookRequest(ctx) && a.agentHookMode(ctx, "copilot") == "observe" {
		cfg := a.decisionConfig(ctx)
		if cfg != nil && !cfg.SecureClientIntegration() &&
			cfg.HookPolicyTierForConnector("copilot") != config.HookPolicyTierStrict {
			reason := copilotObserveUnparsedReason
			resp := agentHookResponseForProfile(profile, req, "allow", "alert", "WARN", reason,
				findings, "observe", false, profile.Capabilities)
			if protected {
				// Observe does not block, but the protected target is the
				// finding: the critical alert and audit row name its rule.
				reason = copilotObserveProtectedUnparsedReason
				resp = agentHookResponseForProfile(profile, req, "allow", "block", "CRITICAL", reason,
					findings, "observe", true, profile.Capabilities)
			}
			resp.RuleIDs = ruleIDs
			return resp
		}
	}
	reason := unparsedToolCallReason(req.ConnectorName)
	resp := agentHookResponseForProfile(profile, req, "block", "block", "HIGH", reason,
		findings, "action", false, profile.Capabilities)
	resp.RuleIDs = ruleIDs
	return resp
}

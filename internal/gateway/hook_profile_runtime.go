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

package gateway

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
)

type hookProfileRuntime struct {
	RememberRawEvents func(a *APIServer, ctx context.Context, req agentHookRequest, rawBody []byte, payload map[string]interface{}) []string
	EmitLLMEvent      func(a *APIServer, ctx context.Context, req agentHookRequest, rawBody []byte, payload map[string]interface{}, rawEventIDs []string)
	Evaluate          func(a *APIServer, ctx context.Context, req agentHookRequest, rawBody []byte, payload map[string]interface{}) agentHookResponse
	EnrichSpan        func(ctx context.Context, rawBody []byte, payload map[string]interface{})
}

type hookProfileRuntimeFactory func(profile connector.HookProfile) hookProfileRuntime

var hookProfileRuntimes = map[string]hookProfileRuntimeFactory{
	"codex":      codexHookProfileRuntime,
	"claudecode": claudeCodeHookProfileRuntime,
}

func hookRuntimeForProfile(profile connector.HookProfile) hookProfileRuntime {
	runtime := defaultHookProfileRuntime(profile)
	if factory, ok := hookProfileRuntimes[profile.Name]; ok {
		specialized := factory(profile)
		if specialized.RememberRawEvents != nil {
			runtime.RememberRawEvents = specialized.RememberRawEvents
		}
		if specialized.EmitLLMEvent != nil {
			runtime.EmitLLMEvent = specialized.EmitLLMEvent
		}
		if specialized.Evaluate != nil {
			runtime.Evaluate = specialized.Evaluate
		}
		if specialized.EnrichSpan != nil {
			runtime.EnrichSpan = specialized.EnrichSpan
		}
	}
	return runtime
}

func defaultHookProfileRuntime(_ connector.HookProfile) hookProfileRuntime {
	return hookProfileRuntime{
		RememberRawEvents: func(a *APIServer, _ context.Context, req agentHookRequest, _ []byte, _ map[string]interface{}) []string {
			return a.rememberHookRawEvents(req)
		},
		EmitLLMEvent: func(a *APIServer, ctx context.Context, req agentHookRequest, rawBody []byte, _ map[string]interface{}, _ []string) {
			a.emitAgentHookLLMEvent(ctx, req, rawBody)
		},
		Evaluate: func(a *APIServer, ctx context.Context, req agentHookRequest, _ []byte, _ map[string]interface{}) agentHookResponse {
			return a.evaluateAgentHook(ctx, req)
		},
	}
}

func codexHookProfileRuntime(profile connector.HookProfile) hookProfileRuntime {
	aidToolCallDeclared := connector.HookProfileCarriesAIDToolCall(profile)
	aidToolResultDeclared := connector.HookProfileCarriesAIDToolResult(profile)
	return hookProfileRuntime{
		RememberRawEvents: func(a *APIServer, ctx context.Context, req agentHookRequest, rawBody []byte, payload map[string]interface{}) []string {
			return a.rememberCodexRawHookEvents(decodeCodexRequestForContext(ctx, rawBody, payload), req.SemanticEventID)
		},
		EmitLLMEvent: func(a *APIServer, ctx context.Context, req agentHookRequest, rawBody []byte, payload map[string]interface{}, _ []string) {
			a.emitCodexHookLLMEvent(ctx, decodeCodexRequestForContext(ctx, rawBody, payload), &req, rawBody)
		},
		Evaluate: func(a *APIServer, ctx context.Context, _ agentHookRequest, rawBody []byte, payload map[string]interface{}) agentHookResponse {
			cxReq := decodeCodexRequestForContext(ctx, rawBody, payload)
			cxReq.aidToolCallDeclared = aidToolCallDeclared
			cxReq.aidToolResultDeclared = aidToolResultDeclared
			enrichCodexHookSpan(ctx, cxReq)
			return codexResponseToAgentHookResponse(a.evaluateCodexHookForProfile(ctx, cxReq, profile))
		},
	}
}

func claudeCodeHookProfileRuntime(profile connector.HookProfile) hookProfileRuntime {
	aidToolCallDeclared := connector.HookProfileCarriesAIDToolCall(profile)
	aidToolResultDeclared := connector.HookProfileCarriesAIDToolResult(profile)
	return hookProfileRuntime{
		RememberRawEvents: func(a *APIServer, ctx context.Context, req agentHookRequest, rawBody []byte, payload map[string]interface{}) []string {
			return a.rememberClaudeCodeRawHookEvents(decodeClaudeCodeRequestForContext(ctx, rawBody, payload), req.SemanticEventID)
		},
		EmitLLMEvent: func(a *APIServer, ctx context.Context, req agentHookRequest, rawBody []byte, payload map[string]interface{}, _ []string) {
			a.emitClaudeCodeHookLLMEvent(ctx, decodeClaudeCodeRequestForContext(ctx, rawBody, payload), &req, rawBody)
		},
		Evaluate: func(a *APIServer, ctx context.Context, _ agentHookRequest, rawBody []byte, payload map[string]interface{}) agentHookResponse {
			ccReq := decodeClaudeCodeRequestForContext(ctx, rawBody, payload)
			ccReq.aidToolCallDeclared = aidToolCallDeclared
			ccReq.aidToolResultDeclared = aidToolResultDeclared
			return claudeCodeResponseToAgentHookResponse(a.evaluateClaudeCodeHook(ctx, ccReq))
		},
	}
}

func decodeClaudeCodeRequestFromBytes(rawBody []byte, payload map[string]interface{}) claudeCodeHookRequest {
	return decodeClaudeCodeRequestForContext(context.Background(), rawBody, payload)
}

// decodeClaudeCodeRequestForContext decodes a Claude Code hook body and
// resolves its working directories for the request: host sanitisation for
// host traffic, FSView translation for a sandbox.
func decodeClaudeCodeRequestForContext(ctx context.Context, rawBody []byte, payload map[string]interface{}) claudeCodeHookRequest {
	var req claudeCodeHookRequest
	_ = json.Unmarshal(rawBody, &req)
	req.Payload = payload
	agentID, agentName, agentType := extractAgentIdentityFromHookPayload(payload)
	req.AgentID = firstNonEmpty(req.AgentID, agentID)
	if payloadString(req.Payload, "agent_name") == "" && agentName != "" {
		req.Payload["agent_name"] = agentName
	}
	req.AgentType = firstNonEmpty(req.AgentType, agentType)
	req.guestCWD = sandboxHookGuestCWD(ctx, req.CWD, "")
	req.reportedCWD = strings.TrimSpace(req.CWD)
	req.reportedNewCWD = strings.TrimSpace(req.NewCWD)
	req.CWD = hookCWDForContext(ctx, req.CWD)
	req.NewCWD = hookCWDForContext(ctx, req.NewCWD)
	req.OldCWD = hookCWDForContext(ctx, req.OldCWD)
	req.sandboxView, _ = sandboxHookView(ctx)
	// A failed check renders its answer from this request too: a managed
	// gateway watches the verified caller's home, never its own (GAP-0472).
	return req.withWatchHome(ctx)
}

func decodeCodexRequestFromBytes(rawBody []byte, payload map[string]interface{}) codexHookRequest {
	return decodeCodexRequestForContext(context.Background(), rawBody, payload)
}

// decodeCodexRequestForContext is decodeClaudeCodeRequestForContext for
// Codex.
func decodeCodexRequestForContext(ctx context.Context, rawBody []byte, payload map[string]interface{}) codexHookRequest {
	var req codexHookRequest
	_ = json.Unmarshal(rawBody, &req)
	req.Payload = payload
	req.guestCWD = sandboxHookGuestCWD(ctx, req.CWD, "")
	reportedCWD := req.CWD
	req.CWD = hookCWDForContext(ctx, req.CWD)
	if req.CWD == "" && !ManagedEnterpriseActive() && strings.EqualFold(req.ToolName, "apply_patch") {
		// A managed service may not be able to read the caller's project.
		// Keep the patch base only inside the verified caller's home.
		req.CWD = managedPeerLexicalCWD(ctx, reportedCWD, "")
	}
	req.sandboxView, _ = sandboxHookView(ctx)
	return req
}

func claudeCodeResponseToAgentHookResponse(resp claudeCodeHookResponse) agentHookResponse {
	return agentHookResponse{
		agentInspectSSPResults:    resp.agentInspectSSPResults,
		Action:                    resp.Action,
		RawAction:                 resp.RawAction,
		Severity:                  resp.Severity,
		Reason:                    resp.Reason,
		Findings:                  resp.Findings,
		Mode:                      resp.Mode,
		WouldBlock:                resp.WouldBlock,
		AdditionalContext:         resp.AdditionalContext,
		HookOutput:                resp.ClaudeCodeOutput,
		EvaluationID:              resp.EvaluationID,
		RuleIDs:                   resp.RuleIDs,
		RuleNames:                 resp.RuleNames,
		RedactionEnabled:          resp.RedactionEnabled,
		CompanionRedactionEnabled: resp.CompanionRedactionEnabled,
		CompanionRedactionPresent: resp.CompanionRedactionPresent,
		ReasonRedactionEnabled:    resp.ReasonRedactionEnabled,
		ReasonRedactionPresent:    resp.ReasonRedactionPresent,
		InspectedContent:          resp.InspectedContent,
		InspectedContentPresent:   resp.InspectedContentPresent,
		SourceReason:              resp.SourceReason,
		SuppressNotification:      resp.SuppressNotification,
		aiDefenseEnforced:         resp.aiDefenseEnforced,
		laneVerdict:               resp.laneVerdict,
	}
}

func codexResponseToAgentHookResponse(resp codexHookResponse) agentHookResponse {
	return agentHookResponse{
		agentInspectSSPResults: resp.agentInspectSSPResults,
		Action:                 resp.Action,
		RawAction:              resp.RawAction,
		Severity:               resp.Severity,
		Reason:                 resp.Reason,
		Findings:               resp.Findings,
		Mode:                   resp.Mode,
		WouldBlock:             resp.WouldBlock,
		AdditionalContext:      resp.AdditionalContext,
		HookOutput:             resp.CodexOutput,
		EvaluationID:           resp.EvaluationID,
		RuleIDs:                resp.RuleIDs,
		RuleNames:              resp.RuleNames,
		RedactionEnabled:       resp.RedactionEnabled,
		SourceReason:           resp.SourceReason,
		SuppressNotification:   resp.SuppressNotification,
		aiDefenseEnforced:      resp.aiDefenseEnforced,
		laneVerdict:            resp.laneVerdict,
	}
}

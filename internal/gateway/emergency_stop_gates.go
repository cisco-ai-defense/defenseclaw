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
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/acp"
	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/copilotargs"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/policy"
)

// --- RequestContext extraction (verified identity, never claimed headers) ---

func buildEmergencyStopRequestContext(
	ctx context.Context,
	surface, connectorName string,
	tools, mcpServers, skills []string,
	sessionID, sandboxID string,
	toolCallUnparsed bool,
) emergencystop.RequestContext {
	req := emergencystop.RequestContext{
		Surface:          surface,
		Connector:        connectorName,
		SessionID:        sessionID,
		SandboxID:        sandboxID,
		Tools:            tools,
		MCPServers:       mcpServers,
		Skills:           skills,
		ToolCallUnparsed: toolCallUnparsed,
	}
	if ctx == nil {
		// No verified subject: user- and group-scoped stops fail closed.
		req.UnverifiedUser, req.GroupsUnresolved = true, true
		return req
	}
	if ctx.Value(unverifiedProxyCallerKey{}) == true {
		req.UnverifiedUser = true
	}
	subject, _ := profileRequestSubject(ctx)
	if subject == nil {
		// A request no verified subject vouches for (an OSS sandbox hook, a
		// caller the profile layer did not resolve) cannot prove it is not
		// the stopped user or group: user- and group-scoped stops match it
		// (fail closed), never let it through.
		req.UnverifiedUser, req.GroupsUnresolved = true, true
	} else {
		switch strings.ToLower(strings.TrimSpace(subject.IDKind)) {
		case "uid", "posix_uid":
			if parsed, err := strconv.ParseUint(strings.TrimSpace(subject.UserID), 10, 32); err == nil {
				u := uint32(parsed)
				req.UID = &u
			}
		case "sid", "windows_sid":
			req.SID = strings.TrimSpace(subject.UserID)
		}
		req.Username = strings.TrimSpace(subject.UserName)
		req.Principal = strings.TrimSpace(subject.Principal)
		req.UPN = strings.TrimSpace(subject.UPN)
		if req.Username == "" {
			if req.Principal != "" {
				req.Username = req.Principal
			} else if req.UPN != "" {
				req.Username = req.UPN
			}
		}
		req.Groups = subject.Groups
		req.GroupsUnresolved = subject.GroupsUnknown || subject.LookupFailed || len(subject.unconfirmedGroups) > 0
	}
	if resolved := resolvedGuardrailProfileFrom(ctx); resolved != nil {
		req.Profile = resolved.decision.Name
		req.ProfileUnresolved = resolved.decision.Refused != ""
	}
	return req
}

func extractHookEmergencyAssets(ctx context.Context, req agentHookRequest, nativeCalls []copilotargs.NativeCall) (tools, mcpServers, skills []string) {
	seenTools := map[string]struct{}{}
	seenMCP := map[string]struct{}{}
	addTool := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if _, dup := seenTools[name]; !dup {
			seenTools[name] = struct{}{}
			tools = append(tools, name)
		}
		if ctx != nil && ctx.Value(trustedToolResourceContextKey{}) != nil {
			if srv, _, ok := exactPrefixedMCPTool(name); ok && srv != "" {
				if _, dup := seenMCP[srv]; !dup {
					seenMCP[srv] = struct{}{}
					mcpServers = append(mcpServers, srv)
				}
			}
		}
	}
	addTool(req.ToolName)
	for _, nc := range nativeCalls {
		addTool(nc.Name)
	}
	if ctx != nil {
		facts := claimedAssetFactsFromContext(ctx)
		if facts.MCP != nil && strings.TrimSpace(facts.MCP.Name) != "" {
			srv := strings.TrimSpace(facts.MCP.Name)
			if _, dup := seenMCP[srv]; !dup {
				seenMCP[srv] = struct{}{}
				mcpServers = append(mcpServers, srv)
			}
		}
		for _, sd := range facts.SkillDirs {
			if base := filepath.Base(strings.TrimSpace(sd)); base != "" && base != "." && base != "/" {
				skills = append(skills, base)
			}
		}
	}
	return tools, mcpServers, skills
}

// --- APIServer Layer 1 Gate Methods ---

// SetEmergencyStop attaches the shared EmergencyStopRuntime to the APIServer.
func (a *APIServer) SetEmergencyStop(rt *EmergencyStopRuntime) {
	if a == nil {
		return
	}
	a.emergencyStop = rt
}

func (a *APIServer) emergencyStopEpoch() uint64 {
	if a == nil || a.emergencyStop == nil {
		return 0
	}
	return a.emergencyStop.Epoch()
}

func (a *APIServer) evaluateEmergencyStop(ctx context.Context, req emergencystop.RequestContext) emergencystop.Decision {
	if a == nil || a.emergencyStop == nil || a.managedAIDOnly() {
		return emergencystop.Decision{}
	}
	return a.emergencyStop.Evaluate(req)
}

func isEmergencyLifecycleEvent(connectorName, eventName string) bool {
	if hookexec.LifecycleEvent(connectorName, eventName) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(eventName)) {
	case "sessionend", "session_end", "agentend", "agent_end", "stop", "subagentstop", "subagent_stop":
		return true
	default:
		return false
	}
}

func emergencyStopReasonText(dec emergencystop.Decision) string {
	if dec.Invalid {
		return dec.Reason
	}
	if strings.TrimSpace(dec.Reason) == "" {
		return fmt.Sprintf("EMERGENCY_STOP (%s): blocked by local Emergency Stop directive %s", dec.Mode, dec.DirectiveID)
	}
	return fmt.Sprintf("EMERGENCY_STOP (%s): %s [%s]", dec.Mode, dec.Reason, dec.DirectiveID)
}

// emergencyStopHook evaluates the Layer 1 hook pre-gate right before refuseProfileHook.
func (a *APIServer) emergencyStopHook(
	ctx context.Context,
	profile connector.HookProfile,
	connectorName string,
	req agentHookRequest,
	rawBody []byte,
	payload map[string]interface{},
	nativeCalls []copilotargs.NativeCall,
) (agentHookResponse, bool) {
	if a == nil || a.emergencyStop == nil || hookSideRefusal(ctx) || a.managedAIDOnly() {
		return agentHookResponse{}, false
	}
	if a.emergencyStop.Snapshot() == nil {
		return agentHookResponse{}, false
	}
	tools, mcpServers, skills := extractHookEmergencyAssets(ctx, req, nativeCalls)
	esReq := buildEmergencyStopRequestContext(
		ctx, emergencystop.SurfaceHook, connectorName,
		tools, mcpServers, skills,
		req.SessionID, "", req.ToolCallUnparsed,
	)
	dec := a.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return agentHookResponse{}, false
	}

	if req.ConnectorName == "" {
		req.ConnectorName = connectorName
	}
	if req.Payload == nil {
		req.Payload = payload
	}
	reason := emergencyStopReasonText(dec)
	a.emergencyStop.emitEnforcementMetricV8(ctx, emergencystop.LayerHook, connectorName, dec.Mode, "blocked", 1)

	resp := agentHookResponse{
		Action:       "block",
		RawAction:    "block",
		Severity:     "HIGH",
		Mode:         "action",
		WouldBlock:   false,
		Reason:       reason,
		SourceReason: reason,
		Findings:     []string{emergencystop.RuleID},
		RuleIDs:      []string{emergencystop.RuleID},
	}

	lifecycle := isEmergencyLifecycleEvent(connectorName, req.HookEventName)
	if lifecycle && dec.Mode == emergencystop.ModeDeny {
		// Neutral allow on lifecycle/Stop events in deny mode prevents Stop
		// loops and sessionStartVerdictBlocks post-release poisoning.
		resp.Action = "allow"
		resp.WouldBlock = true
		resp.HookOutput = neutralLifecycleHookOutput(ctx, profile, req, rawBody, payload, resp)
		return resp, true
	}

	if emergencystop.ModeRank(dec.Mode) >= emergencystop.ModeRank(emergencystop.ModeHalt) &&
		emergencyStopSupportsHaltContinue(connectorName, req.HookEventName) {
		resp.HookOutput = map[string]interface{}{
			"continue":   false,
			"stopReason": reason,
		}
		if lifecycle {
			// On Stop/SessionEnd in halt mode, never emit decision:"block"
			// (which would force the agent to keep running and loop!).
			resp.Action = "allow"
			resp.WouldBlock = true
		}
		return resp, true
	}

	if lifecycle {
		resp.Action = "allow"
		resp.WouldBlock = true
		resp.HookOutput = neutralLifecycleHookOutput(ctx, profile, req, rawBody, payload, resp)
		return resp, true
	}

	resp.Action, resp.WouldBlock = failedCheckNativeAction(ctx, profile, connectorName, req, true)
	resp.steering = a.sourceHookSteering(ctx, connectorName, req, resp, guardrail.SourceEmergencyStop)
	resp = a.renderSandboxVerdict(ctx, profile, req, rawBody, payload, resp, applySteeringSentence(reason, "", resp.steering))
	if copilotBlockedPromptRewrite(req, "action", "block") {
		resp = withCopilotPromptSteering(resp)
	}
	return resp, true
}

func emergencyStopSupportsHaltContinue(connectorName, eventName string) bool {
	switch strings.ToLower(strings.TrimSpace(connectorName)) {
	case "claudecode", "codex", "copilot", "cursor":
		ev := strings.ToLower(strings.TrimSpace(eventName))
		// Do NOT emit continue:false on SessionStart (avoids poisoning session start gate)
		// or Stop/SubagentStop if unsupported; PreToolUse/UserPromptSubmit/PermissionRequest support it cleanly.
		return ev == "pretooluse" || ev == "userpromptsubmit" || ev == "permissionrequest" ||
			ev == "before_tool_call" || ev == "beforeshellexecution" || ev == "beforemcpexecution"
	default:
		return false
	}
}

// emergencyStopDisabledConnectorHook handles disabled-connector calls when an
// emergency stop matches (or state is invalid): returns an HTTP 200 native block
// immediately with a content-free audit row without falling through to
// codexStartRegistrationRefusal (GAP-0325 r2).
func (a *APIServer) emergencyStopDisabledConnectorHook(
	ctx context.Context,
	w http.ResponseWriter,
	profile connector.HookProfile,
	connectorName string,
	req agentHookRequest,
) bool {
	if a == nil || a.emergencyStop == nil || a.managedAIDOnly() || a.emergencyStop.Snapshot() == nil {
		return false
	}
	esReq := buildEmergencyStopRequestContext(ctx, emergencystop.SurfaceHook, connectorName, nil, nil, nil, req.SessionID, "", false)
	dec := a.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return false
	}
	reason := emergencyStopReasonText(dec)
	action := "block"
	if isEmergencyLifecycleEvent(connectorName, req.HookEventName) {
		action = "allow"
	}
	if action == "block" {
		a.emergencyStop.emitEnforcementMetricV8(ctx, emergencystop.LayerHook, connectorName, dec.Mode, "blocked", 1)
	}
	if a.logger != nil {
		if emit, suppressed := a.emergencyStop.coalescer.allow(emergencyStopCoalesceKey{
			layer: emergencystop.LayerHook, connector: connectorName, directiveID: dec.DirectiveID, subject: esReq.Username,
		}); emit {
			details := fmt.Sprintf("connector=%s event=%s action=%s mode=action rule_id=%s directive_id=%s epoch=%d disabled_connector=true suppressed=%d",
				connectorName, req.HookEventName, action, emergencystop.RuleID, dec.DirectiveID, dec.Epoch, suppressed)
			_ = a.logger.LogActionSeverityConnector(string(audit.ActionGuardrailBlock), connectorName, details, "HIGH", connectorName)
		}
	}
	resp := agentHookResponseForProfile(profile, req, action, "block", "HIGH", reason,
		[]string{emergencystop.RuleID}, "action", action == "allow", profile.Capabilities)
	resp.Reason = reason
	resp.RuleIDs = []string{emergencystop.RuleID}
	a.writeHookAnswer(w, a.hookAnswerBody(ctx, profile, connectorName, req, resp, ""))
	return true
}

// emergencyStopInspect evaluates the Layer 1 direct inspect gate (/api/v1/inspect/*).
func (a *APIServer) emergencyStopInspect(
	w http.ResponseWriter,
	r *http.Request,
	route, action, target, toolName string,
) bool {
	if a == nil || a.emergencyStop == nil || a.managedAIDOnly() || a.emergencyStop.Snapshot() == nil {
		return false
	}
	conn := authenticatedInspectConnector(r.Context())
	if conn == "" {
		conn = canonicalConnectorRulePackKey(a.connectorName())
	}
	var tools []string
	if strings.TrimSpace(toolName) != "" {
		tools = []string{toolName}
	}
	esReq := buildEmergencyStopRequestContext(r.Context(), emergencystop.SurfaceInspect, conn, tools, nil, nil, "", "", false)
	dec := a.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return false
	}
	reason := emergencyStopReasonText(dec)
	var steering steeringResult
	if conn == "openclaw" && route == "/api/v1/inspect/tool" && !wantsReveal(r) {
		// The OpenClaw plugin shows the agent this route's reason. A caller
		// that asks for raw evidence is a person.
		steering = a.sourceSteeringFor(r.Context(), conn, steerBlock, guardrail.SourceEmergencyStop, sinkPolicyFor(r.Context(), nil))
	}
	a.emergencyStop.emitEnforcementMetricV8(r.Context(), emergencystop.LayerInspect, conn, dec.Mode, "blocked", 1)
	if a.logger != nil {
		if emit, suppressed := a.emergencyStop.coalescer.allow(emergencyStopCoalesceKey{
			layer: emergencystop.LayerInspect, connector: conn, directiveID: dec.DirectiveID, subject: esReq.Username,
		}); emit {
			details := fmt.Sprintf("severity=HIGH mode=action rule_id=%s directive_id=%s epoch=%d suppressed=%d",
				emergencystop.RuleID, dec.DirectiveID, dec.Epoch, suppressed) + inspectSteeringDetail(steering)
			_ = a.logger.LogEventCtx(r.Context(), a.inspectAuditEvent(r, route, action, target, details))
		}
	}
	a.writeJSON(w, http.StatusOK, &ToolInspectVerdict{
		Action:     "block",
		RawAction:  "block",
		Severity:   "HIGH",
		Confidence: 1,
		Findings:   []string{emergencystop.RuleID},
		Reason:     applySteeringSentence(reason, "", steering),
		Mode:       "action",
	})
	return true
}

// emergencyStopGuardrailEvaluate evaluates POST /v1/guardrail/evaluate outside Secure Client,
// returning the exact 4-field policy.GuardrailOutput so facts.complete stays satisfied.
func (a *APIServer) emergencyStopGuardrailEvaluate(ctx context.Context) (*policy.GuardrailOutput, bool) {
	if a == nil || a.emergencyStop == nil || a.managedAIDOnly() || a.emergencyStop.Snapshot() == nil {
		return nil, false
	}
	conn := profileRequestConnector(ctx)
	esReq := buildEmergencyStopRequestContext(ctx, emergencystop.SurfaceEvaluate, conn, nil, nil, nil, "", "", false)
	dec := a.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return nil, false
	}
	a.emergencyStop.emitEnforcementMetricV8(ctx, emergencystop.LayerEvaluate, conn, dec.Mode, "blocked", 1)
	return &policy.GuardrailOutput{
		Action:         "block",
		Severity:       "CRITICAL",
		Reason:         emergencyStopReasonText(dec),
		ScannerSources: []string{"emergency-stop"},
	}, true
}

// --- GuardrailProxy Layer 1 Gate ---

// SetEmergencyStop attaches the shared EmergencyStopRuntime to GuardrailProxy.
func (p *GuardrailProxy) SetEmergencyStop(rt *EmergencyStopRuntime) {
	if p == nil {
		return
	}
	p.emergencyStop = rt
}

// emergencyStopProxy evaluates the LLM proxy gate (handlePassthrough + handleChatCompletion)
// and answers via native HTTP 200 block responses (never HTTP 403, which SDKs retry).
func (p *GuardrailProxy) emergencyStopProxy(
	ctx context.Context,
	w http.ResponseWriter,
	label, provider, model string,
	stream bool,
	reqPath string,
	passthrough bool,
) bool {
	if p == nil || p.emergencyStop == nil || p.secureClient.Load() || p.emergencyStop.Snapshot() == nil {
		return false
	}
	conn := profileRequestConnector(ctx)
	if conn == "" && p.connector != nil {
		conn = p.connector.Name()
	}
	esReq := buildEmergencyStopRequestContext(ctx, emergencystop.SurfaceProxy, conn, nil, nil, nil, "", "", false)
	dec := p.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return false
	}
	reason := emergencyStopReasonText(dec)
	p.emergencyStop.emitEnforcementMetricV8(ctx, emergencystop.LayerProxy, conn, dec.Mode, "blocked", 1)
	v := &ScanVerdict{
		Action:   "block",
		Severity: "HIGH",
		Reason:   reason,
		Findings: []string{emergencystop.RuleID},
		RuleIDs:  []string{emergencystop.RuleID},
	}
	p.recordTelemetry(ctx, "prompt", label, v, 0, "action", true)
	msg := blockMessage("", "prompt", reason)
	if passthrough {
		p.writeBlockedPassthrough(w, reqPath, provider, model, stream, msg)
	} else if stream {
		p.writeBlockedStream(w, model, msg)
	} else {
		p.writeBlockedResponse(w, model, msg)
	}
	return true
}

// emergencyStopReadOnlyProxy gates the GET and HEAD calls the fetch
// interceptor redirects (handleReadOnlyPassthrough: model lists, pricing,
// Ollama /api/tags). They carry no prompt and have no completion to answer
// natively, so a covered call gets an OpenAI-shaped 403 that names the
// stop, with X-DefenseClaw-Blocked, and is never forwarded upstream.
func (p *GuardrailProxy) emergencyStopReadOnlyProxy(w http.ResponseWriter, r *http.Request) bool {
	if p == nil || p.emergencyStop == nil || p.secureClient.Load() || p.emergencyStop.Snapshot() == nil {
		return false
	}
	ctx := p.withProxyAgent(r).Context()
	conn := profileRequestConnector(ctx)
	if conn == "" && p.connector != nil {
		conn = p.connector.Name()
	}
	esReq := buildEmergencyStopRequestContext(ctx, emergencystop.SurfaceProxy, conn, nil, nil, nil, "", "", false)
	dec := p.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return false
	}
	p.emergencyStop.emitEnforcementMetricV8(ctx, emergencystop.LayerProxy, conn, dec.Mode, "blocked", 1)
	w.Header().Set("X-DefenseClaw-Blocked", "true")
	writeOpenAIError(w, http.StatusForbidden, emergencyStopReasonText(dec))
	return true
}

// --- ACP Layer 1 Gate ---

func isExemptACPMethod(method string) bool {
	switch strings.TrimSpace(method) {
	case "session/cancel", "$/cancelRequest", "shutdown", "exit":
		return true
	default:
		return false
	}
}

func (a *APIServer) emergencyStopACP(
	ctx context.Context,
	w http.ResponseWriter,
	req acp.Evaluation,
	connectorID, profileName, mode string,
	profile config.ACPProfile,
	frameAction acpFrameAction,
	isAction bool,
	started time.Time,
	refuse func(message, code string, extra map[string]string),
) bool {
	if a == nil || a.emergencyStop == nil || a.managedAIDOnly() || a.emergencyStop.Snapshot() == nil {
		return false
	}
	if isExemptACPMethod(req.Method) {
		return false
	}
	var tools []string
	if isAction {
		for _, tc := range frameAction.calls {
			if strings.TrimSpace(tc.tool) != "" {
				tools = append(tools, tc.tool)
			}
		}
	}
	esReq := buildEmergencyStopRequestContext(ctx, emergencystop.SurfaceACP, connectorID, tools, nil, nil, "", "", false)
	dec := a.emergencyStop.Evaluate(esReq)
	if !dec.Matched {
		return false
	}
	reason := emergencyStopReasonText(dec)
	a.emergencyStop.emitEnforcementMetricV8(ctx, emergencystop.LayerACP, connectorID, dec.Mode, "blocked", 1)

	if emergencystop.ModeRank(dec.Mode) >= emergencystop.ModeRank(emergencystop.ModeHalt) {
		refuse(reason, acp.RefusalEmergencyStop, nil)
		return true
	}

	// deny mode: HTTP 200 Verdict with Enforced: true and ZERO new JSON fields
	// so older guards decoding with DisallowUnknownFields never break.
	verdict := acp.Verdict{
		Action:    "block",
		RawAction: "block",
		Severity:  "HIGH",
		Reason:    reason,
		FailMode:  acpProfileFailMode(profile, mode),
		Enforced:  true,
	}
	a.traceACPDecisionV8(ctx, connectorID, req, &ToolInspectVerdict{
		Action: verdict.Action, RawAction: verdict.RawAction, Severity: verdict.Severity,
		Reason: verdict.Reason, Mode: "action",
		Findings: []string{emergencystop.RuleID},
	}, started, func(traceCtx context.Context) hookEvaluationContext {
		a.recordACPEvaluationV8(traceCtx, req, verdict, nil, nil, connectorID, profileName, time.Since(started))
		return hookEvaluationContext{}
	})
	a.writeJSON(w, http.StatusOK, verdict)
	return true
}

// --- Loopback HTTP & Managed Guardian API Handlers ---

func (a *APIServer) handleEmergencyStop(w http.ResponseWriter, r *http.Request) {
	if !connector.IsLoopback(r) {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "loopback_only"})
		return
	}
	if authenticatedHookConnector(r.Context()) != "" || authenticatedInspectConnector(r.Context()) != "" {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "gateway_token_required"})
		return
	}
	if a.managedAIDOnly() {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "not_supported_secure_client"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.handleEmergencyStopGet(w, r)
	case http.MethodPost:
		a.handleEmergencyStopPost(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *APIServer) handleEmergencyStopGet(w http.ResponseWriter, _ *http.Request) {
	now := time.Now().UTC()
	resp := map[string]interface{}{
		"active":            false,
		"invalid":           false,
		"epoch":             uint64(0),
		"active_directives": []emergencystop.ActiveDirective{},
		"floors":            map[string]uint64{},
	}
	if cfg := a.runtimeConfigSnapshot(); cfg != nil {
		resp["enabled"] = cfg.EmergencyStop.IsEnabled()
		resp["signed_inbox"] = cfg.EmergencyStop.SignedInbox
		resp["layers"] = map[string]string{
			"gateway": "active",
			"latch":   "active",
			"sandbox": cfg.EmergencyStop.EffectiveSandboxLayer(),
			"process": cfg.EmergencyStop.EffectiveProcessLayer(),
			"kernel":  cfg.EmergencyStop.EffectiveKernelLayer(),
			"egress":  cfg.EmergencyStop.EffectiveEgressLayer(),
		}
	}
	if a.emergencyStop != nil {
		snap := a.emergencyStop.Snapshot()
		if snap != nil {
			resp["epoch"] = snap.Epoch
			resp["invalid"] = snap.Invalid
			if snap.Invalid {
				resp["active"] = true
				resp["invalid_reason"] = snap.InvalidReason
				resp["strictest_mode"] = string(emergencystop.ModeDeny)
			} else {
				active := snap.ActiveDirectives(now)
				resp["active"] = len(active) > 0
				resp["active_directives"] = active
				if m, ok := snap.StrictestMode(now); ok {
					resp["strictest_mode"] = string(m)
				}
				if snap.Floors != nil {
					resp["floors"] = snap.Floors
				}
			}
		} else if a.emergencyStop.Store() != nil {
			if st, ok, err := a.emergencyStop.Store().LoadState(); err == nil && ok && st != nil {
				resp["epoch"] = st.Epoch
				resp["floors"] = st.Floors
			}
		}
		if a.emergencyStop.Store() != nil {
			if rec, ok, err := a.emergencyStop.Store().ReadReceipt(); err == nil && ok {
				resp["receipt"] = rec
			}
		}
	}
	a.writeJSON(w, http.StatusOK, resp)
}

func (a *APIServer) handleEmergencyStopPost(w http.ResponseWriter, r *http.Request) {
	// On managed hosts, the gateway (Z2) is strictly read-only and can never
	// engage or release an emergency stop.
	if a.refuseManagedPolicyWrite(w, r, audit.ActionEmergencyStopRefuse) {
		return
	}
	if a.emergencyStop == nil || a.emergencyStop.Store() == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "emergency stop store unavailable"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, emergencystop.MaxDirectiveBytes+1))
	if err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
		return
	}
	dir, err := emergencystop.DecodeDirective(raw)
	if err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var enabled *bool
	if cfg := a.runtimeConfigSnapshot(); cfg != nil {
		e := cfg.EmergencyStop.IsEnabled()
		enabled = &e
	}
	res, err := emergencystop.Apply(r.Context(), dir, emergencystop.ApplyOptions{
		Store:   a.emergencyStop.Store(),
		Actor:   apiConfigActor(r.Context()),
		Enabled: enabled,
		PokeGateway: func(ctx context.Context) error {
			a.emergencyStop.Reload(ctx, "api-write")
			return nil
		},
	})
	if err != nil {
		status := http.StatusBadRequest
		switch {
		case errors.Is(err, emergencystop.ErrDisabled):
			status = http.StatusForbidden
		case errors.Is(err, emergencystop.ErrReplay), errors.Is(err, emergencystop.ErrChainGap), errors.Is(err, emergencystop.ErrDuplicateDirectiveID):
			status = http.StatusConflict
		case errors.Is(err, emergencystop.ErrStateInvalid):
			status = http.StatusInternalServerError
		}
		a.writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	a.writeJSON(w, http.StatusOK, res)
}

func (a *APIServer) handleEmergencyStopReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !connector.IsLoopback(r) {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "loopback_only"})
		return
	}
	if authenticatedHookConnector(r.Context()) != "" || authenticatedInspectConnector(r.Context()) != "" {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "gateway_token_required"})
		return
	}
	if a.managedAIDOnly() {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "not_supported_secure_client"})
		return
	}
	if a.emergencyStop == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "emergency stop runtime unavailable"})
		return
	}
	status := a.emergencyStop.Reload(r.Context(), "admin-reload")
	a.writeJSON(w, http.StatusOK, map[string]interface{}{
		"reloaded":       true,
		"epoch":          status.StateEpoch,
		"active_count":   status.ActiveCount,
		"invalid":        status.Invalid,
		"invalid_reason": status.InvalidReason,
	})
}

func (a *APIServer) handleManagedEmergencyStopEnforcement(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.managedAIDOnly() {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": "not_supported_secure_client"})
		return
	}
	// On Unix managed hook socket, enforce kernel-verified peer UID 0.
	// On Windows loopback (where there is no UDS peer cred), require loopback + gateway token.
	if peer, ok := managedHookPeerFromContext(r.Context()); ok {
		if peer.UID != 0 {
			writeManagedHookRefusal(w, http.StatusForbidden, managedHookReasonGuardianOnly)
			return
		}
	} else if !connector.IsLoopback(r) || authenticatedHookConnector(r.Context()) != "" || authenticatedInspectConnector(r.Context()) != "" {
		a.writeJSON(w, http.StatusForbidden, map[string]string{"error": managedHookReasonGuardianOnly})
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, emergencyStopEnforcementBodyMaxBytes))
	dec.DisallowUnknownFields()
	var rep EmergencyStopEnforcementReport
	if err := dec.Decode(&rep); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid enforcement report"})
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "trailing data"})
		return
	}
	if rep.Layer == "" || rep.Count < 0 {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "layer and non-negative count are required"})
		return
	}
	if rep.Outcome == "" {
		rep.Outcome = "applied"
	}
	if rep.Mode == "" {
		rep.Mode = string(emergencystop.ModeContain)
	}
	if a.emergencyStop != nil {
		a.emergencyStop.emitEnforcementSummaryV8(r.Context(), rep)
		if rep.Count > 0 {
			a.emergencyStop.emitEnforcementMetricV8(r.Context(), rep.Layer, rep.Connector, emergencystop.Mode(rep.Mode), rep.Outcome, rep.Count)
		}
	}
	a.writeJSON(w, http.StatusOK, map[string]bool{"recorded": true})
}

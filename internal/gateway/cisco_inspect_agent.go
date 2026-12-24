// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/managed/cloudreg"
	"github.com/defenseclaw/defenseclaw/internal/observability"
)

// Agent Inspect is the AI Defense 2.0 inspection API. A managed install on an
// AI Defense 2.0 tenant sends each hook step there, with the same CMID bearer
// token, and the agent's surface ID selects the policy. DefenseClaw calls it
// on its own path, which AI Defense routes to its DefenseClaw gateway; the
// Agent SDK's /api/v2/inspect/agent does not accept a CMID token.
const (
	ciscoAIDefenseAPIV2Path = "/api/v2"
	agentInspectURLPath     = ciscoAIDefenseAPIV2Path + "/defenseclaw/inspect/agent"

	agentIDHeader = "X-Cisco-DefenseClaw-Agent-Id"

	// The DefenseClaw gateway accepts this header on the DefenseClaw path only
	// with exactly this value.
	clientProfileHeader      = "X-Cisco-AI-Defense-Client-Profile"
	clientProfileDefenseClaw = "defenseclaw"

	agentIDResolved = string(avcagentid.Resolved)
)

// agentInspectRouteActive reports whether the AI Defense 2.0 contracts apply,
// which routes managed inspections to Agent Inspect. While it is off, the v1
// defense_claw endpoint is the only route. The gate is on only for a Secure
// Client endpoint whose env_config.json names "ai_defense_generation": "2"
// (config.Config.AIDefense2), and the gateway applies it with each committed
// config.
var agentInspectRouteActive = avcAgentActive

// agentInspectIdentity returns the request's surface ID and how far it was
// resolved. ok is false off the gate and when the request names no agent
// product.
var agentInspectIdentity = func(ctx context.Context) (id, resolution string, ok bool) {
	result, ok := avcAgentForRequest(ctx)
	return result.ID, string(result.Resolution), ok
}

// agentInspectProducts mirrors the AI Defense Agent Inspect product allowlist.
// Agent Inspect refuses a surface ID of any other product, so those requests
// stay on v1 until it accepts them.
var agentInspectProducts = map[string]struct{}{
	"anthropic.claude-code": {},
	"openai.codex":          {},
	"anysphere.cursor":      {},
}

// agentInspectTarget reports where this inspection goes, and with which
// identity and body. A resolved surface ID of an accepted product goes to
// Agent Inspect, or is not sent when Agent Inspect cannot receive its step;
// any other request keeps the v1 endpoint.
//
// TODO(endpoint-contracts A2): once AI Defense decides how Agent Inspect
// treats unresolved and ambiguous identities, and whether connectors with no
// catalog product (Copilot and others) move to it, revisit the v1 fallback.
func agentInspectTarget(ctx context.Context, messages []ChatMessage) (body map[string]interface{}, agentID string, route agentStepRoute) {
	id, ok := agentInspectResolvedIdentity(ctx)
	if !ok {
		return nil, "", agentStepToV1
	}
	body, route = buildAgentInspectRequest(ctx, messages)
	if route != agentStepToAgentInspect {
		return nil, "", route
	}
	if user, ok := secureClientUserFromContext(ctx); ok {
		key := user.UPN
		if key == "" {
			key = user.ID
		}
		if key != "" {
			body["user"] = key
		}
	}
	if !agentInspectBodyFits(body) {
		return nil, "", agentStepTooLarge
	}
	return body, id, agentStepToAgentInspect
}

// agentInspectResolvedIdentity is the request's surface ID when the route is
// on, the ID is resolved, and Agent Inspect accepts its product.
func agentInspectResolvedIdentity(ctx context.Context) (string, bool) {
	if !agentInspectRouteActive() {
		return "", false
	}
	id, resolution, ok := agentInspectIdentity(ctx)
	if !ok || resolution != agentIDResolved || strings.TrimSpace(id) == "" {
		return "", false
	}
	_, product, ok := avcagentid.ParseProductSurfaceID(id)
	if !ok {
		return "", false
	}
	if _, ok := agentInspectProducts[product]; !ok {
		return "", false
	}
	return id, true
}

// agentInspectToolStepRoute is the route of the tool step of stepType
// (agentStepToolCall or agentStepToolResult) recorded on ctx, so the hook
// lane's wire log names the route it takes. The body is measured without the
// user field agentInspectTarget adds.
func agentInspectToolStepRoute(ctx context.Context, stepType string) agentStepRoute {
	if _, ok := agentInspectResolvedIdentity(ctx); !ok {
		return agentStepToV1
	}
	step, ok := agentInspectStepFromContext(ctx)
	if !ok || step.stepType != stepType {
		return agentStepToV1
	}
	body, route := buildAgentInspectRequest(ctx, nil)
	if route == agentStepToAgentInspect && !agentInspectBodyFits(body) {
		return agentStepTooLarge
	}
	return route
}

type agentInspectSkipContextKey struct{}

// agentInspectSkip records that the client decided not to send a step. v1's
// hook decides sendability before it calls the client; Agent Inspect decides
// it inside the client, so this carries the decision back to the caller.
type agentInspectSkip struct{ skipped atomic.Bool }

// withAgentInspectSkip returns ctx with a recorder, reusing one ctx already
// carries so a caller that wraps another sees the same decision.
func withAgentInspectSkip(ctx context.Context) (context.Context, *agentInspectSkip) {
	if skip, ok := ctx.Value(agentInspectSkipContextKey{}).(*agentInspectSkip); ok {
		return ctx, skip
	}
	skip := &agentInspectSkip{}
	return context.WithValue(ctx, agentInspectSkipContextKey{}, skip), skip
}

func recordAgentInspectSkip(ctx context.Context) {
	if skip, ok := ctx.Value(agentInspectSkipContextKey{}).(*agentInspectSkip); ok {
		skip.skipped.Store(true)
	}
}

// inspectAndReportSent calls inspector and reports whether it sent the
// request: false only when the client decided the step is not sendable. A
// timeout or error still counts as sent, as in v1.
func inspectAndReportSent(ctx context.Context, inspector Inspector, messages []ChatMessage) (*ScanVerdict, bool) {
	ctx, skip := withAgentInspectSkip(ctx)
	verdict := inspector.Inspect(ctx, messages)
	return verdict, !skip.skipped.Load()
}

// agentStepTooLargeDetail is the diagnostic of a step past the body limit. It
// names no payload content.
const agentStepTooLargeDetail = "request exceeded the 10 MiB body limit"

// reportAgentStepTooLarge reports a step past the body limit as v1 reports
// AI Defense's 413 for it: an AI Defense failure with no verdict, counted in
// metrics and availability. The skip is not recorded, so callers see a sent
// call that returned no verdict. The request is not sent.
func (c *CiscoDefenseClawInspectClient) reportAgentStepTooLarge(ctx context.Context, runtime hookLifecycleMetricV8Runtime) {
	EmitCiscoError(ctx, gatewaylog.ErrCodeInvalidResponse, agentStepTooLargeDetail)
	recordCiscoInspectV8(ctx, runtime, -1, observability.OutcomeFailed, gatewaylog.ErrCodeInvalidResponse)
	c.notifyAvailability(errors.New(agentStepTooLargeDetail))
	logManagedAIDSkip("aid-agent-step-too-large", "the Agent Inspect "+agentStepTooLargeDetail)
}

// agentStepSkipReason names, for logs, why a step Agent Inspect takes is not
// sent.
func agentStepSkipReason(route agentStepRoute) string {
	switch route {
	case agentStepNoToolName:
		return "no_tool_name"
	case agentStepTooLarge:
		return "body_too_large"
	default:
		return "no_content"
	}
}

// inspectAgent sends one step to Agent Inspect. Timeout, token refresh on 401
// and fail-open on any non-2xx are those of the v1 call.
func (c *CiscoDefenseClawInspectClient) inspectAgent(
	ctx context.Context,
	runtime hookLifecycleMetricV8Runtime,
	token string,
	body map[string]interface{},
	agentID string,
) *ScanVerdict {
	currentToken := token
	verdict := doInspectHTTP(ctx, runtime, inspectCall{
		client:   c.client,
		endpoint: c.endpoint,
		urlPath:  agentInspectURLPath,
		payload:  body,
		setAuth: func(req *http.Request) {
			req.Header.Set("Authorization", "Bearer "+currentToken)
			req.Header.Set(agentIDHeader, agentID)
			req.Header.Set(clientProfileHeader, clientProfileDefenseClaw)
		},
		onOutcome:      c.notifyAvailability,
		onUnauthorized: c.refreshTokenOnUnauthorized(&currentToken),
		normalize:      normalizeAgentInspectResponse,
	})
	if verdict == nil {
		logManagedAIDSkip("aid-http-no-verdict", "Agent Inspect returned no verdict — see prior [cisco-ai-defense] error / structured event for cause")
	}
	return verdict
}

// agentAccessDenyFindingID is the finding of a step the access policy denied:
// AI Defense ran no guardrails, so the response names no rule.
const agentAccessDenyFindingID = "CISCO-ACCESS-POLICY-DENY"

// normalizeAgentInspectResponse maps an AgentInspectResponse to a verdict.
// Classifications, rules and is_redaction_enabled read as in v1, and an
// access-policy deny blocks with its own reason. A response whose action is
// missing, or is one this client does not handle, is malformed: it yields no
// verdict, and doInspectHTTP reports it as an invalid response, so the step
// fails open as for any other AI Defense failure. Blocking it would hold every
// step of a tenant hostage to a response shape this client does not know.
func normalizeAgentInspectResponse(data map[string]interface{}) *ScanVerdict {
	action := agentInspectAction(data["action"])
	policy, _ := data["policy"].(map[string]interface{})
	access, _ := policy["access"].(string)
	denied := strings.EqualFold(strings.TrimSpace(access), "deny")
	if !denied && action == "" {
		logAgentUnhandledAction(data["action"])
		return nil
	}
	// normalizeCiscoResponse reads only an untrimmed string action, so it
	// gets a copy carrying the canonical one.
	canonical := make(map[string]interface{}, len(data))
	for k, v := range data {
		canonical[k] = v
	}
	canonical["action"] = action
	verdict := normalizeCiscoResponse(canonical)
	verdict.agentInspectSSPResults = agentInspectSSPResults(data["profile_results"])

	if denied {
		logAgentAccessDeny(policy)
		return &ScanVerdict{
			Action:           "block",
			Severity:         "HIGH",
			Reason:           "Cisco AI Defense: access policy denied this agent step",
			Findings:         []string{agentAccessDenyFindingID},
			findingNames:     []string{"Access Policy Denied"},
			Scanner:          "ai-defense",
			RedactionEnabled: verdict.RedactionEnabled,
		}
	}

	if action == "allow" && policy != nil && len(stringList(policy["profiles_run"])) == 0 {
		logAgentAllowWithoutProfiles()
	}
	// TODO(redact-action): v1 treats Redact as an alert, and so does this
	// client. Applying redacted_content to the step is an open decision.
	return verdict
}

// agentInspectAction is the response action in lower case: "allow", "block"
// or "redact", from the enum name (with or without its ACTION_ prefix, in any
// case) or from its number when a response encodes enums as numbers. Any
// other value, a missing one included, is "".
func agentInspectAction(value interface{}) string {
	switch v := value.(type) {
	case string:
		action := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "action_")
		switch action {
		case "allow", "block", "redact":
			return action
		}
	case float64:
		switch v {
		case 1:
			return "block"
		case 2:
			return "allow"
		case 3:
			return "redact"
		}
	}
	return ""
}

// agentUnhandledActionLast throttles the diagnostic for a response action this
// client cannot read, which repeats on every step while AI Defense sends it.
// The cooldown is agentAllowWithoutProfilesCooldown's.
var agentUnhandledActionLast atomic.Int64

// logAgentUnhandledAction notes a response action this client cannot read.
// The action comes from the cloud: aidLogQuoted quotes and bounds it.
func logAgentUnhandledAction(value interface{}) {
	now := time.Now().UnixNano()
	last := agentUnhandledActionLast.Load()
	if last != 0 && time.Duration(now-last) < agentAllowWithoutProfilesCooldown {
		return
	}
	if !agentUnhandledActionLast.CompareAndSwap(last, now) {
		return
	}
	shown := "<missing>"
	switch v := value.(type) {
	case nil:
	case string:
		shown = aidLogQuoted(v)
	default:
		shown = aidLogQuoted(fmt.Sprint(v))
	}
	fmt.Fprintf(defaultLogWriter, "  [cisco-ai-defense] Agent Inspect returned an action this client does not handle (action=%s); failing open\n", shown)
}

func stringList(value interface{}) []string {
	items, _ := value.([]interface{})
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// logAgentAccessDeny records the decision behind an access-policy deny, so
// support can find it in AI Defense's decision log. The ids come from the
// cloud: aidLogQuoted quotes and bounds them.
func logAgentAccessDeny(policy map[string]interface{}) {
	decisionID, _ := policy["decision_id"].(string)
	ruleIDs := stringList(policy["matched_rule_ids"])
	if len(ruleIDs) > aidLogMaxArgKeys {
		ruleIDs = ruleIDs[:aidLogMaxArgKeys]
	}
	for i := range ruleIDs {
		ruleIDs[i] = aidLogQuoted(ruleIDs[i])
	}
	fmt.Fprintf(defaultLogWriter, "  [cisco-ai-defense] access policy denied the step: decision_id=%s matched_rule_ids=[%s]\n",
		aidLogQuoted(decisionID), strings.Join(ruleIDs, " "))
}

// agentAllowWithoutProfilesCooldown throttles the diagnostic for an allow
// that ran no guardrail profile, which repeats on every step of an agent the
// policy gives no profile.
const agentAllowWithoutProfilesCooldown = 10 * time.Minute

var agentAllowWithoutProfilesLast atomic.Int64

// logAgentAllowWithoutProfiles notes an allow that inspected nothing: the
// access policy let the agent through but selected no guardrail profile.
func logAgentAllowWithoutProfiles() {
	now := time.Now().UnixNano()
	last := agentAllowWithoutProfilesLast.Load()
	if last != 0 && time.Duration(now-last) < agentAllowWithoutProfilesCooldown {
		return
	}
	if !agentAllowWithoutProfilesLast.CompareAndSwap(last, now) {
		return
	}
	fmt.Fprintf(defaultLogWriter, "  [cisco-ai-defense] Agent Inspect allowed a step with no guardrail profile: the access policy selected none for this agent\n")
}

// refreshTokenOnUnauthorized is the 401 handler of a managed call: drop the
// cached token and retry once with a new one.
func (c *CiscoDefenseClawInspectClient) refreshTokenOnUnauthorized(currentToken *string) func(context.Context) bool {
	return func(retryCtx context.Context) bool {
		c.provider.Invalidate()
		var fresh string
		var err error
		if provider, ok := c.provider.(cloudreg.InvalidationTokenProvider); ok {
			fresh, err = provider.TokenAfterInvalidation(retryCtx, c.timeout)
		} else {
			ctx, cancel := context.WithTimeout(retryCtx, c.timeout)
			defer cancel()
			fresh, err = c.provider.Token(ctx)
		}
		if err != nil || fresh == "" || fresh == *currentToken {
			// No new credential available; don't loop.
			return false
		}
		*currentToken = fresh
		return true
	}
}

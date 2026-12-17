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
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// Agent Inspect is the AI Defense 2.0 inspection API. A managed install on an
// AI Defense 2.0 tenant sends each hook step there, with the same CMID bearer
// token, and the agent's surface ID selects the policy.
const (
	ciscoAIDefenseAPIV2Path = "/api/v2"
	agentInspectURLPath     = ciscoAIDefenseAPIV2Path + "/inspect/agent"

	agentIDHeader = "X-Cisco-DefenseClaw-Agent-Id"

	// The AI Defense load balancer sends a request to the DefenseClaw gateway
	// only when this header carries exactly this value.
	clientProfileHeader      = "X-Cisco-AI-Defense-Client-Profile"
	clientProfileDefenseClaw = "defenseclaw"

	agentIDResolved = "resolved"
)

// agentInspectRouteActive reports whether the AI Defense 2.0 contracts apply,
// which routes managed inspections to Agent Inspect. While it is off, the v1
// defense_claw endpoint is the only route.
//
// TODO(#1550): after rebasing onto #1550, make this `return avcAgentActive()`.
// That gate is on only for a Secure Client endpoint whose env_config.json
// names "ai_defense_generation": "2" (config.Config.AIDefense2), and the
// gateway applies it with each committed config. Until then it is off.
var agentInspectRouteActive = func() bool { return false }

// agentInspectIdentity returns the request's surface ID and how far it was
// resolved. ok is false when the request names no agent product.
//
// TODO(#1550): after rebasing onto #1550, make this
//
//	r, ok := avcAgentForRequest(ctx)
//	return r.ID, string(r.Resolution), ok
//
// and compare against string(avcagentid.Resolved) in place of
// agentIDResolved. Until then no request has an identity, so every
// inspection stays on v1.
var agentInspectIdentity = func(context.Context) (id, resolution string, ok bool) {
	return "", "", false
}

// agentInspectTarget reports whether this inspection goes to Agent Inspect and
// with which identity and body. Only a resolved surface ID is sent; any other
// request keeps the v1 endpoint.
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
	return body, id, agentStepToAgentInspect
}

// agentInspectResolvedIdentity is the request's surface ID when the route is on
// and the ID is resolved.
func agentInspectResolvedIdentity(ctx context.Context) (string, bool) {
	if !agentInspectRouteActive() {
		return "", false
	}
	id, resolution, ok := agentInspectIdentity(ctx)
	if !ok || resolution != agentIDResolved || strings.TrimSpace(id) == "" {
		return "", false
	}
	return id, true
}

// agentInspectRoutesToolCall reports whether the tool call recorded on ctx goes
// to Agent Inspect, so the hook lane's wire log names the route it takes.
func agentInspectRoutesToolCall(ctx context.Context) bool {
	if _, ok := agentInspectResolvedIdentity(ctx); !ok {
		return false
	}
	step, ok := agentInspectStepFromContext(ctx)
	if !ok || step.stepType != agentStepToolCall {
		return false
	}
	_, route := buildAgentInspectRequest(ctx, nil)
	return route == agentStepToAgentInspect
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
// Classifications, rules and is_redaction_enabled read as in v1. On top of
// that: an access-policy deny blocks with its own reason, and an action this
// client does not handle blocks, as the contract requires.
func normalizeAgentInspectResponse(data map[string]interface{}) *ScanVerdict {
	action := agentInspectAction(data["action"])
	// normalizeCiscoResponse reads only an untrimmed string action, so it
	// gets a copy carrying the canonical one.
	canonical := make(map[string]interface{}, len(data))
	for k, v := range data {
		canonical[k] = v
	}
	canonical["action"] = action
	verdict := normalizeCiscoResponse(canonical)
	policy, _ := data["policy"].(map[string]interface{})
	access, _ := policy["access"].(string)

	if strings.EqualFold(strings.TrimSpace(access), "deny") {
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

	switch action {
	case "allow":
		if policy != nil && len(stringList(policy["profiles_run"])) == 0 {
			logAgentAllowWithoutProfiles()
		}
		return verdict
	case "block":
		return verdict
	case "redact":
		// TODO(redact-action): v1 treats Redact as an alert, and so does this
		// client. Applying redacted_content to the step is an open decision.
		return verdict
	}
	return &ScanVerdict{
		Action:           "block",
		Severity:         "HIGH",
		Reason:           "Cisco AI Defense returned an action this client does not handle",
		Findings:         verdict.Findings,
		findingNames:     verdict.findingNames,
		Scanner:          "ai-defense",
		RedactionEnabled: verdict.RedactionEnabled,
	}
}

// agentInspectAction is the response action in lower case: the enum name, or
// its number when a response encodes enums as numbers.
func agentInspectAction(value interface{}) string {
	switch v := value.(type) {
	case string:
		return strings.ToLower(strings.TrimSpace(v))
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
		ctx, cancel := context.WithTimeout(retryCtx, c.timeout)
		defer cancel()
		fresh, err := c.provider.Token(ctx)
		if err != nil || fresh == "" || fresh == *currentToken {
			return false
		}
		*currentToken = fresh
		return true
	}
}

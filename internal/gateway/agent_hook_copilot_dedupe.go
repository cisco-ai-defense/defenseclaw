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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
)

// One Kiro tool call can also reach the gateway twice: kiro-cli 3.x loads the
// agent file's hooks and ~/.kiro/hooks together and runs both (GAP-0165),
// while kiro-cli --v2 reads the agent file alone. DefenseClaw keeps both
// registrations so every engine a 3.x CLI can run stays protected, and the
// second delivery (the other surface: v3 marker or none, same session,
// phase, tool and arguments, within the content window) takes the first
// one's verdict, so the call is evaluated and audited once. A call that only
// one surface delivers is never matched.
//
// One Copilot tool call can reach the gateway twice:
//
//   - VS Code's Local harness runs both DefenseClaw's per-user hook file and
//     its plugin (same stdin, same tool_use_id);
//   - the Copilot CLI runs its machine policy hooks (camelCase) and also the
//     per-user hook file through its command fallback (PascalCase, without a
//     tool_use_id).
//
// copilotHookDedupe answers the second delivery with the first one's
// verdict, re-rendered for the second delivery's profile, so the call is
// evaluated and audited once. It matches the exact tool_use_id, or, across
// the two CLI dialects only, the same session, phase, tool and arguments
// within a few seconds. A second delivery that finds no finished verdict in
// time is evaluated normally: deduplication never lets a call through
// unevaluated.
//
// A verdict is reused only under the policy it was decided by: the keys
// carry the decision generation and guardrail profile (copilotDedupePolicy),
// and an allow is replayed only while the live gates still pass
// (copilotDedupeReplayable). A native toolCalls delivery and any call the
// gateway could not read take no keys: each is decided on its own.

const (
	copilotDedupeExactTTL   = 30 * time.Second
	copilotDedupeContentTTL = 10 * time.Second
	copilotDedupeWait       = 5 * time.Second
	copilotDedupeMaxEntries = 4096
)

type copilotHookDedupe struct {
	mu      sync.Mutex
	entries map[string]*copilotDedupeEntry
}

type copilotDedupeEntry struct {
	done        chan struct{}
	resp        agentHookResponse
	ok          bool
	dialect     string
	request     string
	expires     time.Time
	invalidated bool
}

// copilotDedupeTicket is one delivery's claim on its keys. A zero ticket
// (no keys) is inert.
type copilotDedupeTicket struct {
	d       *copilotHookDedupe
	entries []*copilotDedupeEntry
	request string
	once    sync.Once
}

// copilotDedupeScope is the caller the verdict may be reused for: the
// verified caller on a standalone gateway, the gateway's own user on a
// per-user gateway. A service-account gateway with no verified caller
// never deduplicates.
func copilotDedupeScope(ctx context.Context) string {
	if caller, ok := verifiedAuditCaller(ctx); ok {
		return caller.IDKind + ":" + caller.ID
	}
	if serviceAccountGatewayFromContext(ctx) {
		return ""
	}
	return "self"
}

// copilotDedupeKeys includes the effective working directory and the hook's
// resolved write evidence. Identical relative arguments in another directory
// can name a different protected target and must be evaluated again.
//
// policy is copilotDedupePolicy of the delivery. A native toolCalls
// delivery (a third envelope, not one of the two paired CLI dialects) and a
// call the gateway could not read take no keys.
func copilotDedupeKeys(ctx context.Context, connectorName string, req agentHookRequest, policy string) (exact, content, dialect, request string) {
	if (connectorName != "copilot" && connectorName != "kiro") || isSandboxHookRequest(ctx) || req.ToolCallUnparsed {
		return "", "", "", ""
	}
	if _, native := req.Payload["toolCalls"]; native && connectorName == "copilot" {
		return "", "", "", ""
	}
	phase := canonicalEvent(req.HookEventName)
	if phase != "pretooluse" && phase != "posttooluse" {
		return "", "", "", ""
	}
	scope := copilotDedupeScope(ctx)
	session := strings.TrimSpace(req.SessionID)
	cwd := strings.TrimSpace(req.CWD)
	if scope == "" || session == "" || cwd == "" {
		return "", "", "", ""
	}
	dialect = "snake"
	if firstValue(req.Payload, "toolArgs", "toolName") != nil {
		dialect = "camel"
	}
	tool := strings.ToLower(strings.TrimSpace(req.ToolName))
	if connectorName == "kiro" {
		dialect, tool = kiroDedupeSurface(req.HookSurface), kiroDedupeTool(tool)
	}
	digest, ok := copilotToolArgsDigest(req.ToolArgs)
	if !ok || tool == "" {
		return "", "", "", ""
	}
	evidence, err := json.Marshal(resolvedWritesFromContext(ctx))
	if err != nil {
		return "", "", "", ""
	}
	evidenceHash := sha256.Sum256(evidence)
	// Both keys carry the call itself, so a reused or colliding id never
	// answers a different call or a different resolved write target.
	policyHash := sha256.Sum256([]byte(policy))
	call := connectorName + "\x00" + scope + "\x00" + session + "\x00" + phase + "\x00" + tool + "\x00" + digest + "\x00" + cwd + "\x00" + hex.EncodeToString(evidenceHash[:]) +
		"\x00" + hex.EncodeToString(policyHash[:])
	if phase == "posttooluse" {
		// A post verdict is a verdict on the output too: a later call with the
		// same arguments but another output, whose first surface delivery
		// went missing, must not take the earlier output's verdict (GAP-1654).
		call += "\x00" + copilotToolResultDigest(req.Payload)
	}
	if id := firstString(req.Payload, "tool_use_id", "toolUseId"); id != "" {
		request = scope + "\x00" + session + "\x00" + id
		exact = "id\x00" + request + "\x00" + call
	}
	return exact, "args\x00" + call, dialect, request
}

// kiroDedupeSurface names the hook configuration a Kiro delivery came from:
// the .kiro/hooks command carries the v3 marker, the agent file's bare
// command does not (connector.KiroHookSurfaceV2).
func kiroDedupeSurface(surface string) string {
	if strings.EqualFold(strings.TrimSpace(surface), connector.KiroHookSurfaceV3) {
		return connector.KiroHookSurfaceV3
	}
	return connector.KiroHookSurfaceV2
}

// kiroDedupeTool gives the two names of Kiro's shell tool one name, so a
// delivery that spells it differently still matches (agentHookTrustedActionTool).
func kiroDedupeTool(tool string) string {
	switch tool {
	case "execute_bash", "execute_pwsh", "shell", "bash":
		return "shell"
	}
	return tool
}

// copilotToolArgsDigest hashes the call's arguments in one form for both
// dialects: the camelCase toolArgs is a JSON string, the snake_case
// tool_input an object. Re-marshalling sorts object keys.
func copilotToolArgsDigest(raw json.RawMessage) (string, bool) {
	var value any
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	if text, ok := value.(string); ok {
		var inner any
		if json.Unmarshal([]byte(text), &inner) == nil {
			value = inner
		}
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), true
}

// copilotToolResultDigest hashes the tool's output in one form for both
// deliveries of a call: Copilot's camelCase toolResult object is reduced to
// its textResultForLlm, a string is taken as is, any other value is
// re-marshalled (sorted keys). No output hashes the empty string, so two
// deliveries that both lack it still pair.
func copilotToolResultDigest(payload map[string]interface{}) string {
	value := firstValue(payload, "tool_response", "toolResponse", "tool_result", "toolResult", "result", "error")
	if object, ok := value.(map[string]interface{}); ok {
		if text, ok := object["textResultForLlm"].(string); ok {
			value = text
		}
	}
	var canonical []byte
	switch v := value.(type) {
	case nil:
	case string:
		canonical = []byte(v)
	default:
		encoded, err := json.Marshal(v)
		if err != nil {
			encoded = []byte(stringifyHookValue(v))
		}
		canonical = append([]byte("json\x00"), encoded...)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// begin looks up this delivery's keys. On a hit it returns the earlier
// verdict; otherwise it claims the free keys and returns a ticket whose
// complete stores the verdict (release frees the claim on every path).
func (d *copilotHookDedupe) begin(ctx context.Context, connectorName string, req agentHookRequest, policy string) (agentHookResponse, bool, *copilotDedupeTicket) {
	ticket := &copilotDedupeTicket{d: d}
	exact, content, dialect, request := copilotDedupeKeys(ctx, connectorName, req, policy)
	ticket.request = request
	if exact == "" && content == "" {
		return agentHookResponse{}, false, ticket
	}
	now := time.Now()
	d.mu.Lock()
	if d.entries == nil {
		d.entries = map[string]*copilotDedupeEntry{}
	}
	for key, entry := range d.entries {
		if entry.expires.Before(now) {
			delete(d.entries, key)
		}
	}
	var earlier *copilotDedupeEntry
	if entry := d.entries[exact]; exact != "" && entry != nil {
		earlier = entry
	} else if entry := d.entries[content]; content != "" && entry != nil && entry.dialect != dialect {
		earlier = entry
	}
	if earlier != nil && connectorName == "kiro" {
		// A Kiro call is delivered once per hook surface, so the first
		// delivery's entry answers one second delivery. The next identical
		// call (same arguments within the window) is then evaluated and
		// audited on its own.
		for key, entry := range d.entries {
			if entry == earlier {
				delete(d.entries, key)
			}
		}
	}
	if earlier == nil {
		for _, claim := range []struct {
			key string
			ttl time.Duration
		}{{exact, copilotDedupeExactTTL}, {content, copilotDedupeContentTTL}} {
			if claim.key == "" || d.entries[claim.key] != nil || len(d.entries) >= copilotDedupeMaxEntries {
				continue
			}
			entry := &copilotDedupeEntry{done: make(chan struct{}), dialect: dialect, request: request, expires: now.Add(claim.ttl)}
			d.entries[claim.key] = entry
			ticket.entries = append(ticket.entries, entry)
		}
	}
	d.mu.Unlock()
	if earlier == nil {
		return agentHookResponse{}, false, ticket
	}
	timer := time.NewTimer(copilotDedupeWait)
	defer timer.Stop()
	select {
	case <-earlier.done:
	case <-timer.C:
		return agentHookResponse{}, false, ticket
	case <-ctx.Done():
		return agentHookResponse{}, false, ticket
	}
	d.mu.Lock()
	resp, ok := earlier.resp, earlier.ok
	if earlier.invalidated {
		ok = false
	}
	d.mu.Unlock()
	return resp, ok, ticket
}

// complete stores the delivery's final verdict for its claimed keys.
func (t *copilotDedupeTicket) complete(resp agentHookResponse) {
	if t == nil || t.d == nil || len(t.entries) == 0 && t.request == "" {
		return
	}
	t.once.Do(func() {
		t.d.mu.Lock()
		cache := true
		if resp.Action == "block" && t.request != "" {
			for key, entry := range t.d.entries {
				if entry.request != t.request {
					continue
				}
				mine := false
				for _, claimed := range t.entries {
					if claimed == entry {
						mine = true
						break
					}
				}
				if !mine {
					entry.invalidated = true
					delete(t.d.entries, key)
				}
			}
		}
		for _, entry := range t.entries {
			if entry.invalidated {
				cache = false
			}
			entry.resp, entry.ok = resp, cache
		}
		t.d.mu.Unlock()
		for _, entry := range t.entries {
			close(entry.done)
		}
	})
}

// release wakes waiters without a verdict when the delivery ended some
// other way (rejected, panicked); they evaluate on their own.
func (t *copilotDedupeTicket) release() {
	if t == nil || len(t.entries) == 0 {
		return
	}
	t.once.Do(func() {
		t.d.mu.Lock()
		for key, entry := range t.d.entries {
			for _, mine := range t.entries {
				if entry == mine {
					delete(t.d.entries, key)
				}
			}
		}
		t.d.mu.Unlock()
		for _, entry := range t.entries {
			close(entry.done)
		}
	})
}

// copilotDedupePolicy names the policy a delivery decides under: the
// generation it pins (counter and digest) and the guardrail profile it
// resolved. A config, bundle, asset or profile change between two
// deliveries of one call puts them under different keys.
func (a *APIServer) copilotDedupePolicy(ctx context.Context) string {
	parts := []string{"", ""}
	if g := a.decisionGeneration(ctx); g != nil {
		parts = []string{strconv.FormatUint(g.N, 10), g.Digest}
	}
	if resolved := resolvedGuardrailProfileFrom(ctx); resolved != nil {
		parts = append(parts, resolved.decision.Name, resolved.decision.Digest, resolved.decision.Refused)
	}
	if epoch := a.emergencyStopEpoch(); epoch > 0 {
		parts = append(parts, "es:"+strconv.FormatUint(epoch, 10))
	}
	return strings.Join(parts, "\x00")
}

// copilotDedupeReplayable reports whether an earlier delivery's verdict may
// answer this delivery without its own evaluation. Ordinary policy blocks
// bypass the profile and sandbox replay checks. Other verdicts require both
// live gates to pass.
// A gate that panics sends the delivery through the whole hook path. The
// caller also checks the current Secure Client quarantine projection.
func (a *APIServer) copilotDedupeReplayable(ctx context.Context, connectorName string, req agentHookRequest, surface string, earlier agentHookResponse) (ok bool) {
	if earlier.Action == "block" && !earlier.secureClientQuarantined {
		return true
	}
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if a.profileRefused(ctx) != "" {
		return false
	}
	if a.emergencyStop != nil && a.emergencyStop.Snapshot() != nil {
		return false
	}
	cwd := req.ReportedCWD
	if cwd == "" {
		cwd = req.CWD
	}
	return !a.requireSandboxDecision(ctx, connectorName, req.HookEventName, cwd, surface).refuses()
}

// copilotDedupeQuarantineReplay checks the live Secure Client projection
// before a cached verdict leaves the gateway. A projection-only denial
// stops being replayable when its product is released or cannot be verified.
func (a *APIServer) copilotDedupeQuarantineReplay(
	ctx context.Context,
	req agentHookRequest,
	rawBody []byte,
	registeredEvent string,
	earlier agentHookResponse,
) (version int, replay bool) {
	if !a.secureClientHookQuarantineEligible(ctx, req, rawBody, registeredEvent) {
		return 0, !earlier.secureClientQuarantined
	}
	projection, verified := a.currentSecureClientQuarantineProjection()
	if !verified || !projection.VerifiedFor(req.ConnectorName) {
		return 0, !earlier.secureClientQuarantined
	}
	if earlier.Action == "block" && !earlier.secureClientQuarantined {
		return projection.Version, true
	}
	return projection.Version, projection.Blocks(req.ConnectorName, req.HookEventName) == earlier.secureClientQuarantined
}

// copilotDedupedResponse re-renders an earlier delivery's verdict for this
// delivery's profile (the CLI and Local dialects answer differently).
func copilotDedupedResponse(profile connector.HookProfile, req agentHookRequest, earlier agentHookResponse) agentHookResponse {
	if earlier.secureClientQuarantined {
		response := secureClientQuarantineHookResponse(profile, req)
		response.EvaluationID = earlier.EvaluationID
		return response
	}
	next := agentHookResponseForProfile(
		profile,
		req,
		earlier.Action,
		earlier.RawAction,
		earlier.Severity,
		hookSourceReason(earlier),
		earlier.Findings,
		earlier.Mode,
		earlier.WouldBlock,
		profile.Capabilities,
	)
	next.EvaluationID = earlier.EvaluationID
	next.RuleIDs = append([]string(nil), earlier.RuleIDs...)
	next.RedactionEnabled = earlier.RedactionEnabled
	next.agentInspectSSPResults = earlier.agentInspectSSPResults
	next.laneVerdict = earlier.laneVerdict
	return next
}

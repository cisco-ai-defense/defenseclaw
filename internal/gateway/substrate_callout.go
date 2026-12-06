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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/substrate/calloutapi"
	"github.com/defenseclaw/defenseclaw/internal/substrate/identity"
	"github.com/defenseclaw/defenseclaw/internal/substrate/registry"
)

// The callout verdict route (GAP-0015): the egress callout (lane A4) sees
// an actor's MCP tools/call in body mode and asks the gateway for the
// verdict the hook path gives the same call, MCP asset policy included,
// so a call the hook would refuse is refused at egress too.
//
//	POST /api/v1/substrate/callout/verdict   (admin listener only)
//	Authorization: Bearer <callout service token>
//	{"v":"1","request_id":"...","actor":{"atespace":"...","name":"..."},
//	 "mcp":{"server":"...","url":"https://...","transport":"http",
//	        "method":"tools/call","tool":"..."},
//	 "args":{...},"session_id":"..."}
//	-> {"v":"1","verdict":"allow|deny|ask","reason":"...","severity":"...",
//	    "findings":[...],"source":"mcp_asset_policy|tool_rules|none",
//	    "actor_uid":"...","profile":"..."}
//
// The callout knows the actor by atespace and name only (upstream gives
// ext_proc no UID): the gateway finds the live UID and its registration.
// Verdicts are in action mode, as for every sandboxed hook: a rule that
// blocks denies. An unattended actor's ask is a deny (D12).
//
// The wire types are calloutapi's, shared with the callout's client
// (extproc.VerdictClient), so the two sides cannot drift (GAP-0015).
type substrateCalloutRequest = calloutapi.Request

// SubstrateCalloutVerdict is the route's answer.
type SubstrateCalloutVerdict = calloutapi.Response

func (a *APIServer) substrateCalloutVerdict(st *substrateState) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeSubstrateJSONError(w, http.StatusMethodNotAllowed, "method")
			return
		}
		if !substrateCalloutAuthorized(st, r) {
			writeSubstrateJSONError(w, http.StatusUnauthorized, "callout_unauthorized")
			return
		}
		raw, ok := readAllLimited(r.Body, apiRequestBodyMaxBytes)
		if !ok {
			writeSubstrateJSONError(w, http.StatusRequestEntityTooLarge, "body_too_large")
			return
		}
		var req substrateCalloutRequest
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || req.V != "1" || req.Actor.Atespace == "" || req.Actor.Name == "" ||
			strings.TrimSpace(req.MCP.Tool) == "" || strings.TrimSpace(req.MCP.Server) == "" {
			writeSubstrateJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		if st.cfg.Lookup == nil {
			writeSubstrateJSONError(w, http.StatusServiceUnavailable, "lookup_unavailable")
			return
		}
		live, err := st.cfg.Lookup.LookupActor(r.Context(), req.Actor.Atespace, req.Actor.Name)
		if errors.Is(err, identity.ErrActorNotFound) {
			writeSubstrateJSON(w, http.StatusOK, SubstrateCalloutVerdict{V: "1", Verdict: "deny", Reason: "the actor no longer exists", Source: "none"})
			return
		}
		if err != nil {
			writeSubstrateJSONError(w, http.StatusServiceUnavailable, "control_api_unavailable")
			return
		}
		// An actor that is not running makes no call: a request that names
		// one is stale or forged, as on the actor listener (GAP-0061).
		if live.State != identity.ActorRunning && live.State != identity.ActorResuming {
			writeSubstrateJSON(w, http.StatusOK, SubstrateCalloutVerdict{V: "1", Verdict: "deny",
				Reason: "the actor is not running", Source: "none", ActorUID: live.UID})
			return
		}
		reg, found, err := st.cfg.Registrations.Get(r.Context(), req.Actor.Atespace, live.UID)
		if err != nil {
			writeSubstrateJSONError(w, http.StatusServiceUnavailable, "registrations_unavailable")
			return
		}
		if !found || reg.Deleted {
			writeSubstrateJSON(w, http.StatusOK, SubstrateCalloutVerdict{V: "1", Verdict: "deny",
				Reason: "this actor is not registered with DefenseClaw", Source: "none", ActorUID: live.UID})
			return
		}
		v := a.substrateMCPVerdict(r.Context(), reg, req)
		v.ActorUID, v.Profile = reg.UID, reg.Profile
		writeSubstrateJSON(w, http.StatusOK, v)
	})
}

// substrateMCPVerdict runs the hook path's MCP evaluation for the call.
func (a *APIServer) substrateMCPVerdict(ctx context.Context, reg registry.Registration, req substrateCalloutRequest) SubstrateCalloutVerdict {
	ctx = a.substrateEvaluationContext(ctx, reg, sandboxauth.RouteHook)
	// substrateMCPBoundedVerdict judges the projections of over-bound
	// arguments within the bridge's budgets and floors them; the shared
	// reading does not judge them again (overBoundToolArgsFindings).
	ctx = withToolArgsProjected(ctx)
	connectorName := sandboxauth.CanonicalConnector(reg.Connector)
	server := strings.TrimSpace(req.MCP.Server)
	tool := strings.TrimSpace(req.MCP.Tool)
	hookTool := "mcp__" + mcpToolNamePart(server) + "__" + tool

	out := SubstrateCalloutVerdict{V: "1", Verdict: "allow", Source: "none"}
	probe := mcpRuntimeProbe{
		ServerName: server, ToolName: hookTool, URL: strings.TrimSpace(req.MCP.URL),
		Transport: strings.TrimSpace(req.MCP.Transport), Surface: "hook", Matched: true, SessionID: req.SessionID,
	}
	if probe.Transport == "" && probe.URL != "" {
		probe.Transport = "http"
	}
	if decision, matched := a.evaluateRuntimeMCPAssetPolicy(ctx, connectorName, "PreToolUse", probe); matched && substrateAssetDenies(decision) {
		out.Verdict, out.Source, out.Reason, out.Severity = "deny", "mcp_asset_policy", decision.Reason, "HIGH"
		return out
	}
	// rulesOnly keeps a reading off the LLM judge and AID: a projection
	// (another reading of the same call), and a bridged argument reading
	// whose call's whole params go to them (substrateMCPReading, RV-0841b F6).
	judge := func(ctx context.Context, args json.RawMessage, rulesOnly bool) SubstrateCalloutVerdict {
		return a.substrateMCPToolVerdict(ctx, reg, ToolInspectRequest{
			Tool: hookTool, Args: args, SessionID: req.SessionID, Connector: connectorName, MCPServerName: server,
			skipJudge: rulesOnly, skipAID: rulesOnly,
		})
	}
	rules := func(ctx context.Context, p json.RawMessage) SubstrateCalloutVerdict { return judge(ctx, p, true) }
	rd := substrateMCPReadingOf(ctx)
	// A bridge reading's hidden actions start beside its full reading
	// (substrateMCPHiddenReadings, GAP-1157); a deny before they are folded
	// stops them, and none outlives the call.
	hidden := startSubstrateMCPHiddenReadings(ctx, rd, rules)
	defer hidden.stop()
	full := judge(ctx, req.Args, rd.rulesOnly)
	return a.substrateMCPBoundedVerdict(ctx, reg, connectorName, req.Args, full,
		func(p json.RawMessage) SubstrateCalloutVerdict { return rules(ctx, p) }, hidden)
}

// substrateMCPToolVerdict is the tool-rule verdict of one reading of a call.
func (a *APIServer) substrateMCPToolVerdict(ctx context.Context, reg registry.Registration, in ToolInspectRequest) SubstrateCalloutVerdict {
	out := SubstrateCalloutVerdict{V: "1", Verdict: "allow", Source: "none"}
	tv := a.inspectToolPolicyCtx(ctx, &in)
	if tv == nil {
		return out
	}
	action := substrateMCPEnforcedAction(tv)
	switch action {
	case "block":
		out.Verdict = "deny"
	case "confirm", "ask":
		out.Verdict = "ask"
		if reg.Unattended {
			out.Verdict = "deny" // D12: unattended asks deny by default
		}
	default:
		return out
	}
	out.Source, out.Reason, out.Severity, out.Findings = "tool_rules", tv.Reason, tv.Severity, tv.Findings
	return out
}

func substrateMCPEnforcedAction(tv *ToolInspectVerdict) string {
	action := strings.ToLower(tv.Action)
	if action == "" || action == "allow" || action == "alert" {
		// A sandbox still enforces a block hidden by gateway observe mode.
		// An observing member of a multi-profile meet cannot make the sandbox
		// refuse a call the meet allowed.
		if strings.EqualFold(tv.RawAction, "block") &&
			!strings.EqualFold(tv.profileMeetRawAction, "block") {
			action = "block"
		}
	}
	return action
}

// substrateAssetDenies is an asset decision that holds the call in action
// mode (a block the profile would only observe still blocks a sandbox).
func substrateAssetDenies(d config.AssetPolicyDecision) bool {
	return d.Enabled && (d.Action == "block" || d.RawAction == "block")
}

// mcpToolNamePart keeps a server name to the characters a hook tool name
// carries (the callout's and the hooks' mcp__<server>__<tool> shape).
func mcpToolNamePart(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// substrateEvaluationContext is the context an actor's evaluation runs in
// outside the actor listener (the callout route): the same sandbox scope,
// verified actor, person and profile the actor listener sets.
func (a *APIServer) substrateEvaluationContext(ctx context.Context, reg registry.Registration, class sandboxauth.Route) context.Context {
	binding := sandboxauth.Binding{
		ID: reg.Key, SandboxID: reg.UID, SandboxName: reg.Atespace + "/" + reg.Name,
		Connector: sandboxauth.CanonicalConnector(reg.Connector), AgentVersion: reg.HarnessVersion,
		HookContractID: reg.HookContract, PolicyProfile: reg.Profile,
		Routes:  []sandboxauth.Route{class},
		Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirCopy}, RegistrationID: reg.Key,
	}
	// ext_proc supplies MCP arguments, not an actor filesystem view.
	// Preserve any existing kit envelope on ctx; never manufacture facts
	// by reading this gateway's same-named files for a no-copy callout.
	ctx = sandboxauth.WithRequest(ctx, binding, nil)
	ctx = withSubstrateActor(ctx, verifiedSubstrateActor(reg.Atespace, reg.Name, reg.UID,
		identity.ActorSubjectPrefix+reg.Atespace+"/"+reg.Name, reg.Key))
	ctx = context.WithValue(ctx, substrateRegistrationKey{}, reg)
	ctx = withAuthenticatedHookConnector(ctx, binding.Connector)
	ctx = withProfilePath(ctx, profilePathHook)
	ctx = contextWithSubstratePerson(ctx, reg)
	return a.withGuardrailProfileDecision(ctx, binding.Connector)
}

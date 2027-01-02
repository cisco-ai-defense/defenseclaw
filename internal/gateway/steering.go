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
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	gatewayconnector "github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
)

// Corrective steering: an answer that stops or flags an action tells the
// agent why and the approved way to finish its task (the pack's steering
// entries, guardrail.SteeringIndex). The verdict itself never changes. It is
// off until guardrail.rules.steering_enabled turns it on, and a managed
// deployment and a non-default sink keep today's answers.

// steeringNoRetry takes the place of agentBlockNoRetry in a block that
// carries steering.
const steeringNoRetry = "Do not retry or test the blocked action. Only this action was blocked. Instead:"

// steeringOutcome is what the answer that carries steering did with the
// action; it picks the wording.
type steeringOutcome uint8

const (
	// steerNone is the outcome of an event not in steeredHookBlocks; it has
	// no wording, so its answers carry no steering.
	steerNone steeringOutcome = iota
	// steerBlock stops a call before it runs.
	steerBlock
	// steerBlockAfterTool flags a call that already ran.
	steerBlockAfterTool
	// steerSandboxBlock is a sandbox verdict, whose first sentence its
	// parsers read.
	steerSandboxBlock
	// steerPromptBlock stops the person's own prompt; the person reads it.
	steerPromptBlock
)

// steeringWording is how one outcome words its steering: the reasons, then
// lead (stopLead when the block ends the task), then what to do instead,
// within steeringMaxBytes. An entry that does not fit whole is left out.
type steeringWording struct {
	lead, stopLead string
	// toPerson ends at the lead: what to do instead speaks to the agent.
	toPerson bool
}

const steeringMaxBytes = 512

const steeringStop = "Do not retry or test the blocked action. Instead:"

var steeringWordings = map[steeringOutcome]steeringWording{
	steerBlock:          {lead: steeringNoRetry, stopLead: steeringStop},
	steerBlockAfterTool: {lead: "Do not repeat the call. Instead:", stopLead: steeringStop},
	steerSandboxBlock:   {lead: steeringNoRetry, stopLead: steeringStop},
	steerPromptBlock:    {lead: "You can change your message and send it again.", toPerson: true},
}

// steeringResult is the steering one answer carries.
type steeringResult struct {
	Sentence string
	// EntryIDs are the entry IDs, or the source, the sentence came from.
	EntryIDs []string
	outcome  steeringOutcome
	// findings are what the sentence was worded from, nil for a source's
	// steering.
	findings []RuleFinding
	// instead is the approved path of the first entry the sentence carries.
	instead string
	// noteSession is the session (sessionStartGateKey) whose session note
	// the answer carries.
	noteSession string
}

// Person is the steering a person reads beside the answer, in the block's OS
// notification: one approved path, which the lint bounds at
// guardrail.MaxSteeringTextBytes, so it would fit Kiro ACP's 512 bytes too.
// It is empty when the answer carries no steering, or carries it to the
// person already (steerPromptBlock).
func (s steeringResult) Person() string {
	if s.instead == "" {
		return ""
	}
	return "The agent was told: " + s.instead
}

// steeredHookBlocks are the connectors steering is on for (steeringOn) and,
// by canonicalEvent name, the events whose blocks carry it and the outcome
// whose wording each takes: who reads a block's reason, the model or the
// person, differs by agent. An event left out keeps its answer. A block of a
// Stop-type event keeps the agent working, and a blocked Kiro prompt is read
// by the model in the CLI and the person in the IDE.
var steeredHookBlocks = map[string]map[string]steeringOutcome{
	"codex": {
		"pretooluse":        steerBlock,
		"permissionrequest": steerBlock,
		"posttooluse":       steerBlockAfterTool,
		"userpromptsubmit":  steerPromptBlock,
	},
	"claudecode": {
		"pretooluse":        steerBlock,
		"permissionrequest": steerBlock,
		"posttooluse":       steerBlockAfterTool,
		"userpromptsubmit":  steerPromptBlock,
		// Claude Code shows the person the reason of a blocked slash command.
		"userpromptexpansion": steerPromptBlock,
		// Claude Code gives the model the reason a task was not created.
		"taskcreated": steerBlock,
	},
	"cursor": {
		"pretooluse":           steerBlock,
		"beforeshellexecution": steerBlock,
		"beforemcpexecution":   steerBlock,
		"beforereadfile":       steerBlock,
		"beforesubmitprompt":   steerPromptBlock,
	},
	"copilot": {
		"pretooluse":        steerBlock,
		"permissionrequest": steerBlock,
		"userpromptsubmit":  steerPromptBlock,
		// Copilot CLI repeats the notice that replaces a blocked prompt.
		"userprompttransformed": steerPromptBlock,
	},
	"devin": {
		"pretooluse":        steerBlock,
		"permissionrequest": steerBlock,
		"userpromptsubmit":  steerPromptBlock,
	},
	"hermes":      {"pretoolcall": steerBlock},
	"antigravity": {"pretooluse": steerBlock},
	"kiro":        {"pretooluse": steerBlock},
	"amp": {
		"toolcall":   steerBlock,
		"toolresult": steerBlockAfterTool,
	},
	"opencode": {"toolexecutebefore": steerBlock},
	// OpenClaw has no hook. Its plugin asks /api/v1/inspect/tool.
	"openclaw": {},
}

// hookBlockSteeringOutcome is the outcome of a block on connector's event,
// steerNone while steering is off. A block before the tool inside a sandbox
// is a sandbox verdict, whose render puts the steering after the sentence its
// parsers read (sandboxVerdictWithReason); a sandbox's other blocks carry
// none (ruleSteeringFor).
func (a *APIServer) hookBlockSteeringOutcome(ctx context.Context, connector, event string) steeringOutcome {
	if !steeringOn(a.decisionConfig(ctx), connector) {
		return steerNone
	}
	outcome := steeredHookBlocks[connector][canonicalEvent(event)]
	if outcome == steerBlock && isSandboxHookRequest(ctx) {
		return steerSandboxBlock
	}
	return outcome
}

// steeringSourceByFinding is the source of a block a finding marks: the
// finding names what made the call a block, so its source steers the answer
// even when rule findings ride along. One added to a block that already stood
// steers nothing (ToolInspectVerdict.besideBlock).
var steeringSourceByFinding = map[string]guardrail.SteeringSource{
	"STATIC-BLOCK":                   guardrail.SourceBlockList,
	emergencystop.RuleID:             guardrail.SourceEmergencyStop,
	hookOversizeUninspectedRuleID:    guardrail.SourceOversize,
	hookPayloadTooLargeRuleID:        guardrail.SourceOversize,
	"INSPECT-INTERNAL-ERROR":         guardrail.SourceEvaluationFault,
	toolPolicyLookupErrorFinding:     guardrail.SourceEvaluationFault,
	"TRIAGE-EVALUATION-FAULT":        guardrail.SourceEvaluationFault,
	cascadePolicyErrorID:             guardrail.SourceEvaluationFault,
	judgeUnavailableFinding:          guardrail.SourceJudgeUnavailable,
	escalatedJudgeUnavailableFinding: guardrail.SourceJudgeUnavailable,
	cascadeNoVerdictID:               guardrail.SourceCascadeReview,
	cascadeUnknownFloorID:            guardrail.SourceCascadeReview,
}

// steeringIndexFor is the steering index of connector's pack when its
// answers may carry steering, else nil.
func (a *APIServer) steeringIndexFor(ctx context.Context, connector string, policy redaction.SinkPolicy) *guardrail.SteeringIndex {
	if policy != redaction.SinkPolicyDefault {
		return nil
	}
	return a.steeringIndexUnder(ctx, a.decisionConfig(ctx), connector)
}

// steeringIndexUnder is steeringIndexFor under cfg, the configuration the
// caller decides with.
func (a *APIServer) steeringIndexUnder(ctx context.Context, cfg *config.Config, connector string) *guardrail.SteeringIndex {
	if !steeringOn(cfg, connector) {
		return nil
	}
	return steeringIndexOf(a.connectorRulePack(ctx, connector))
}

// proxySteeringIndex is steeringIndexFor for a proxied request: its decision
// configuration, and the pack its profile or its generation gives the
// connector it is scanned for.
func proxySteeringIndex(ctx context.Context) *guardrail.SteeringIndex {
	connector := profileRequestConnector(ctx)
	if !steeringOn(proxyDecisionConfig(ctx), connector) {
		return nil
	}
	if pack := proxyProfileFor(ctx).rulePack(connector); pack != nil {
		return steeringIndexOf(pack)
	}
	return steeringIndexOf(rulePackOf(requestGeneration(ctx), connector))
}

// generationSteeringIndex is steeringIndexFor outside a request: the
// steering of connector's pack in g.
func generationSteeringIndex(g *Generation, connector string) *guardrail.SteeringIndex {
	if g == nil || !steeringOn(g.Config, connector) {
		return nil
	}
	return steeringIndexOf(rulePackOf(g, connector))
}

// steeringOn reports that steering is on for connector under cfg: the one
// gate of everything steering adds to its answers or strips from what they
// repeat.
func steeringOn(cfg *config.Config, connector string) bool {
	return steeredHookBlocks[connector] != nil && steeringDeployment(cfg) && cfg.SteeringEnabledForConnector(connector)
}

func passwdAccountSteeringOn(ctx context.Context, connector string) bool {
	g := pinnedGeneration(ctx)
	if g == nil || g.Config == nil || g.Config.SecureClientIntegration() {
		return false
	}
	if profile := resolvedGuardrailProfileFrom(ctx); profile != nil && profile.derived != nil {
		return steeringOn(profile.derived, connector)
	}
	return steeringOn(g.Config, connector)
}

// steeringFor is the steering of a block on connector's call: the source
// that decided it, else the entries of the rules that decided it. A sandbox
// call carries steering only as a sandbox verdict.
func (a *APIServer) steeringFor(ctx context.Context, connector string, outcome steeringOutcome, verdict *ToolInspectVerdict, policy redaction.SinkPolicy) steeringResult {
	index := a.steeringIndexFor(ctx, connector, policy)
	if index == nil {
		return steeringResult{}
	}
	if source, ok := steeringSourceOf(verdict); ok {
		return a.sourceSteeringFor(ctx, connector, outcome, source, policy)
	}
	return ruleSteeringFor(ctx, index, outcome, verdict.DetailedFindings)
}

// ruleSteeringFor is the steering of an answer that the rules of findings
// decided.
func ruleSteeringFor(ctx context.Context, index *guardrail.SteeringIndex, outcome steeringOutcome, findings []RuleFinding) steeringResult {
	if isSandboxHookRequest(ctx) != (outcome == steerSandboxBlock) {
		return steeringResult{}
	}
	result := steeringWordingFor(outcome, index.CorrectiveAt(steeringRulePlaces(index, findings)), true)
	if result.Sentence != "" {
		result.findings = findings
	}
	return result
}

// foldedHookSteering is the steering of next, an answer a fold rebuilt
// from had's answer and the added findings: a block keeps a source's
// steering as it was, and otherwise is worded from the findings it had and
// the added ones. A confirmation the agent cannot ask is steered as one.
func (a *APIServer) foldedHookSteering(ctx context.Context, req agentHookRequest, had steeringResult, added []RuleFinding, next agentHookResponse) steeringResult {
	if next.Action != "block" {
		return steeringResult{}
	}
	outcome := a.hookBlockSteeringOutcome(ctx, req.ConnectorName, req.HookEventName)
	policy := sinkPolicyFor(ctx, next.RedactionEnabled)
	switch {
	case next.RawAction == "confirm":
		return a.unaskedSteering(ctx, req.ConnectorName, outcome, policy)
	case next.RawAction != "block":
		return steeringResult{}
	case had.Sentence != "" && had.findings == nil:
		return had
	}
	index := a.steeringIndexFor(ctx, req.ConnectorName, policy)
	if index == nil {
		return steeringResult{}
	}
	return ruleSteeringFor(ctx, index, outcome, slices.Concat(had.findings, added))
}

// unaskedSteering is the steering of a confirmation that is a block only
// because the agent cannot ask the person. A sandbox call keeps its answer.
// OpenCode runs a call it cannot ask about, so its block is of a call whose
// MCP server it cannot tell (openCodeProfileMapVerdict), and no approval
// would lift that.
func (a *APIServer) unaskedSteering(ctx context.Context, connector string, outcome steeringOutcome, policy redaction.SinkPolicy) steeringResult {
	if outcome != steerBlock || connector == "opencode" {
		return steeringResult{}
	}
	return a.sourceSteeringFor(ctx, connector, outcome, guardrail.SourceApprovalUnavailable, policy)
}

// steeringOfBlock is the steering resp keeps in an answer rebuilt as a block:
// that of a confirmation the agent could not ask does not hold for one.
func steeringOfBlock(resp agentHookResponse) steeringResult {
	if resp.RawAction != "block" {
		return steeringResult{}
	}
	return resp.steering
}

// withHookSteering is resp with steering in its reason and its hook output
// rendered again for that reason.
func withHookSteering(profile gatewayconnector.HookProfile, req agentHookRequest, resp agentHookResponse, steering steeringResult) agentHookResponse {
	if steering.Sentence == "" {
		return resp
	}
	resp.Reason = applySteeringSentence(resp.Reason, resp.blockMessage, steering)
	if steering.outcome == steerBlockAfterTool {
		// Codex reads the context beside the reason, and it repeats the
		// reason from before its steering.
		resp.AdditionalContext = strings.Replace(resp.AdditionalContext, " "+agentBlockNoRetry, "", 1)
	}
	resp.steering = steering
	if copilotBlockedPromptRewrite(req, "action", "block") {
		return withCopilotPromptSteering(resp)
	}
	resp.HookOutput = agentHookOutput(profile, req, resp, profile.Capabilities)
	return resp
}

// evaluatedHookSteering is the steering of an evaluator's answer on
// connector's call: an asset decision that rewrote the verdict's reason
// (reason, not ruleReason) made the block its own, which that reason's source
// steers (assetSteeringSource); a block the verdict made before the asset
// decisions (ruleRawAction) is steered by what decided it, and one that is a
// confirmation the agent cannot ask by unaskedSteering.
func (a *APIServer) evaluatedHookSteering(ctx context.Context, connector, event, action, rawAction, ruleRawAction, reason, ruleReason string, verdict *ToolInspectVerdict, policy redaction.SinkPolicy) steeringResult {
	if action != "block" {
		return steeringResult{}
	}
	outcome := a.hookBlockSteeringOutcome(ctx, connector, event)
	switch {
	case rawAction == "confirm":
		return a.unaskedSteering(ctx, connector, outcome, policy)
	case reason != ruleReason && rawAction == "block":
		return a.sourceSteeringFor(ctx, connector, outcome, assetSteeringSource(reason), policy)
	case reason == ruleReason && ruleRawAction == "block":
		return a.steeringFor(ctx, connector, outcome, verdict, policy)
	}
	return steeringResult{}
}

// sourceHookSteering is the steering of resp, a producer's answer on
// connector's call, when it is a block from source the agent is given.
func (a *APIServer) sourceHookSteering(ctx context.Context, connector string, req agentHookRequest, resp agentHookResponse, source guardrail.SteeringSource) steeringResult {
	if resp.Action != "block" || resp.RawAction != "block" {
		return steeringResult{}
	}
	return a.sourceSteeringFor(ctx, connector, a.hookBlockSteeringOutcome(ctx, connector, req.HookEventName), source, sinkPolicyFor(ctx, resp.RedactionEnabled))
}

// sourceSteeringFor is the steering of a block from source, for a producer
// that knows where its block comes from.
func (a *APIServer) sourceSteeringFor(ctx context.Context, connector string, outcome steeringOutcome, source guardrail.SteeringSource, policy redaction.SinkPolicy) steeringResult {
	if isSandboxHookRequest(ctx) != (outcome == steerSandboxBlock) {
		return steeringResult{}
	}
	index := a.steeringIndexFor(ctx, connector, policy)
	if index == nil {
		return steeringResult{}
	}
	return sourceSteering(index, outcome, source)
}

// hookPayloadRefusal is the body of the refusal of a hook payload the
// gateway cannot read (cause), with the steering of source while steering is
// on, and that steering's IDs for the rejection's row. The hook shows the
// steering after the refusal's text. It is worded for the event the hook is
// bound to, else the one payload names; payload is nil when unreadable. The
// Amp and OpenCode plugins read only a refusal's status, so theirs has none.
func (a *APIServer) hookPayloadRefusal(r *http.Request, connector string, payload map[string]interface{}, cause string, source guardrail.SteeringSource) (map[string]string, []string) {
	ctx := r.Context()
	body := map[string]string{"error": cause, "reason": hookexec.MalformedHookPayloadReason}
	if connector == "amp" || connector == "opencode" {
		return body, nil
	}
	event := firstNonEmpty(r.Header.Get("X-DefenseClaw-Hook-Event"), payloadString(payload, "hook_event_name"))
	steering := a.sourceSteeringFor(ctx, connector, a.hookBlockSteeringOutcome(ctx, connector, event), source, sinkPolicyFor(ctx, nil))
	if steering.Sentence != "" {
		body[hookexec.RefusalSteeringField] = steering.Sentence
	}
	return body, steering.EntryIDs
}

// steeringSessionNote is the note a session of connector gets at its start,
// and the steering of the answer that carries it. It is empty when steering
// is off for connector or the session was told. The caller marks the session
// told (steeringSessions.tell) only once that answer went out.
func (a *APIServer) steeringSessionNote(ctx context.Context, connector, session string) (string, steeringResult) {
	if isSandboxHookRequest(ctx) {
		return "", steeringResult{}
	}
	index := a.steeringIndexFor(ctx, connector, redaction.SinkPolicyDefault)
	note := index.SessionNote()
	if note == "" {
		return "", steeringResult{}
	}
	key := sessionStartGateKey(ctx, connector, session)
	if a.steeringSessions.isTold(key, time.Now()) {
		return "", steeringResult{}
	}
	return note, steeringResult{EntryIDs: index.SessionNoteIDs(), noteSession: key}
}

func sourceSteering(index *guardrail.SteeringIndex, outcome steeringOutcome, source guardrail.SteeringSource) steeringResult {
	steering, ok := index.Source(source)
	if !ok {
		return steeringResult{}
	}
	entry := guardrail.SteeringEntry{ID: string(source), Why: steering.Why, Instead: steering.Instead}
	return steeringWordingFor(outcome, []guardrail.SteeringEntry{entry}, steering.Continues())
}

// steeringSourceOf is the source that decided verdict, if one did. A source
// whose answer already says what to do next is "".
func steeringSourceOf(verdict *ToolInspectVerdict) (guardrail.SteeringSource, bool) {
	if verdict.uninspectedRaised {
		return guardrail.SourceOversize, true
	}
	if slices.Contains(verdict.Findings, "MCP-BLOCK") {
		return mcpBlockSteeringSource(verdict.Reason), true
	}
	findings := slices.Clone(verdict.Findings)
	for _, finding := range verdict.DetailedFindings {
		findings = append(findings, finding.RuleID)
	}
	for _, finding := range findings {
		if source, ok := steeringSourceByFinding[steeringRuleID(finding)]; ok && !slices.Contains(verdict.besideBlock, finding) {
			return source, true
		}
	}
	return "", false
}

// mcpBlockSteeringSource is the source of an MCP-BLOCK verdict, told apart
// by its reason's fixed wording: a failed lookup, a server its install
// admission rejected (a refused launcher's answer already says how to fix
// it), or an operator's block.
func mcpBlockSteeringSource(reason string) guardrail.SteeringSource {
	switch {
	case strings.Contains(reason, mcpBlockCheckFailed):
		return guardrail.SourceEvaluationFault
	case strings.Contains(agentMCPAdmissionSubject(reason), mcpLauncherRefusalCause):
		return ""
	case agentMCPAdmissionPattern.MatchString(reason):
		return guardrail.SourceMCPAdmission
	}
	return guardrail.SourceBlockList
}

// assetSteeringSource is the source of an asset decision's block, told apart
// by the first fields of its reason (assetPolicyResponseReason): an MCP
// server the operator blocked, one whose scan failed, one not scanned yet
// (its answer says when to retry), or the rest of the asset policy.
func assetSteeringSource(reason string) guardrail.SteeringSource {
	is := func(fields string) bool { return strings.HasPrefix(reason, "ASSET-POLICY reason_code="+fields+" ") }
	switch {
	case is("admin-deny source=admin-deny asset_type=mcp"):
		return guardrail.SourceBlockList
	case is("mcp-admission-failed"):
		return guardrail.SourceMCPAdmission
	case is("mcp-admission-pending"), is("mcp-admission-unavailable"):
		return ""
	}
	return guardrail.SourceAssetPolicy
}

// steeringDeployment reports a deployment whose answers may carry steering:
// a per-user one. The managed profiles keep their pinned wording.
func steeringDeployment(cfg *config.Config) bool {
	return cfg != nil && cfg.PerUserDeployment() && !cfg.ManagedAIDOnly() &&
		!managedEnterpriseActive.Load() && !standaloneEnterpriseActive.Load()
}

// steeringInvalidReport is the steering_invalid detail of /health
// (noteSteering).
var steeringInvalidReport atomic.Pointer[map[string][]string]

// noteSteering runs before a generation is published: the steering of each
// pack whose scope has steering on is checked, and what it left out is
// reported on stderr once and on /health, by pack key.
func noteSteering(g *Generation) {
	var report map[string][]string
	steeredIndexes(g, func(key string, index *guardrail.SteeringIndex) {
		for _, issue := range index.Invalid {
			if report == nil {
				report = map[string][]string{}
			}
			report[key] = append(report[key], issue.Subject()+": "+issue.Reason)
		}
	})
	steeringInvalidReport.Store(&report)
}

// steeredIndexes calls visit with the key and steering index of each of g's
// packs whose scope has steering on.
func steeredIndexes(g *Generation, visit func(key string, index *guardrail.SteeringIndex)) {
	if g == nil || !steeringDeployment(g.Config) {
		return
	}
	for key, pack := range g.RulePacks {
		cfg, connector, ok := steeringScopeOf(g, key)
		if ok && cfg.SteeringEnabledForConnector(connector) {
			visit(key, steeringIndexOf(pack))
		}
	}
}

// retiredSteeringEchoes are the echo texts of replaced generations that not
// every steered scope of the live one has (all of them when none is steered),
// newest first: an agent may still repeat text it was given before a reload, so
// cutSteeringEcho strips them too.
var retiredSteeringEchoes atomic.Pointer[[]string]

// maxRetiredSteeringEchoes bounds retiredSteeringEchoes; past it the texts
// retired longest ago are dropped.
const maxRetiredSteeringEchoes = 512

// retireSteeringEchoes updates retiredSteeringEchoes as next replaces old.
func retireSteeringEchoes(old, next *Generation) {
	var live map[string]bool
	steeredIndexes(next, func(_ string, index *guardrail.SteeringIndex) {
		shared := map[string]bool{}
		for _, text := range index.EchoTexts() {
			shared[text] = live == nil || live[text]
		}
		live = shared
	})
	var candidates []string
	steeredIndexes(old, func(_ string, index *guardrail.SteeringIndex) {
		candidates = append(candidates, index.EchoTexts()...)
	})
	if previous := retiredSteeringEchoes.Load(); previous != nil {
		candidates = append(candidates, *previous...)
	}
	var retired []string
	for _, text := range candidates {
		if len(retired) == maxRetiredSteeringEchoes {
			break
		}
		if !live[text] && !slices.Contains(retired, text) {
			retired = append(retired, text)
		}
	}
	retiredSteeringEchoes.Store(&retired)
}

// steeringScopeOf is the configuration and connector of the generation's
// pack key ("global", "conn:NAME", "prof:NAME", "prof:NAME/CONNECTOR").
func steeringScopeOf(g *Generation, key string) (*config.Config, string, bool) {
	if key == "global" {
		return g.Config, "", true
	}
	if connector, ok := strings.CutPrefix(key, "conn:"); ok {
		return g.Config, connector, true
	}
	profile, ok := strings.CutPrefix(key, "prof:")
	if !ok || g.Profiles == nil {
		return nil, "", false
	}
	name, connector, _ := strings.Cut(profile, "/")
	derived, ok := g.Profiles.profiles[name]
	if !ok || derived.Config == nil {
		return nil, "", false
	}
	return derived.Config, connector, true
}

// withSteeringHealth returns h with the steering_invalid detail merged into
// a copy of its details map when a pack left steering out.
func withSteeringHealth(h SubsystemHealth) SubsystemHealth {
	report := steeringInvalidReport.Load()
	if report == nil || len(*report) == 0 {
		return h
	}
	merged := maps.Clone(h.Details)
	if merged == nil {
		merged = map[string]interface{}{}
	}
	merged[guardrail.SteeringInvalid] = *report
	h.Details = merged
	return h
}

// steeringIndexOf is the steering index of pack, whose invalid entries are
// reported the first time the gateway uses it.
func steeringIndexOf(pack *guardrail.RulePack) *guardrail.SteeringIndex {
	if pack == nil {
		return nil
	}
	index := pack.SteeringIndex()
	index.ReportInvalid(func(issue guardrail.SteeringIssue) {
		fmt.Fprintln(os.Stderr, "[guardrail] WARNING: "+issue.String())
	})
	return index
}

// steeringRulePlaces are the entries for findings that may enforce, most severe
// first. Rules of one severity follow the order of the entries that steer
// them, whatever order they were found in: defaults/steering.yaml lists the
// strictest advice first, and an operator's own entries go ahead of a pack's.
// A scan lane's finding (the judge, judge triage, Cisco AI Defense, the
// task-scope floor) names its rule before a ":".
func steeringRulePlaces(index *guardrail.SteeringIndex, findings []RuleFinding) []int {
	severity, place := map[string]int{}, map[string]int{}
	passwdAccountWrite := false
	for _, finding := range findings {
		if id := steeringRuleID(finding.RuleID); id != "" && finding.contributesToEnforcement() {
			severity[id] = max(severity[id], guardrailSeverityRank(finding.Severity))
			place[id] = index.Place(id)
			passwdAccountWrite = passwdAccountWrite || finding.passwdAccountWrite
		}
	}
	if passwdAccountWrite {
		place["PATH-ETC-PASSWD"] = index.PasswdAccountWritePlace()
	}
	ordered := slices.SortedFunc(maps.Keys(severity), func(x, y string) int {
		return cmp.Or(severity[y]-severity[x], place[x]-place[y], strings.Compare(x, y))
	})
	places := make([]int, 0, len(ordered))
	for _, id := range ordered {
		places = append(places, place[id])
	}
	return places
}

// steeringRuleID is the rule ID of a finding, without the detail a scan lane
// adds after ":".
func steeringRuleID(finding string) string {
	id, _, _ := strings.Cut(finding, ":")
	return strings.TrimSpace(id)
}

// steeringWordingFor words entries for outcome.
func steeringWordingFor(outcome steeringOutcome, entries []guardrail.SteeringEntry, taskContinues bool) steeringResult {
	wording, ok := steeringWordings[outcome]
	if !ok {
		return steeringResult{}
	}
	lead := wording.lead
	if !taskContinues {
		lead = wording.stopLead
	}
	result := steeringResult{outcome: outcome}
	var whys, insteads []string
	var afterToolWhys, afterToolInsteads []string
	for _, entry := range entries {
		nextWhys, nextInsteads := whys, insteads
		why := steeringClause(entry.Why)
		if why != "" {
			nextWhys = append(nextWhys, why)
		}
		if !wording.toPerson {
			nextInsteads = append(nextInsteads, steeringClause(entry.Instead))
		}
		sentence := strings.TrimSpace(strings.Join(slices.Concat(nextWhys, []string{lead}, nextInsteads), " "))
		if len(sentence) > steeringMaxBytes {
			continue
		}
		whys, insteads = nextWhys, nextInsteads
		if outcome == steerBlockAfterTool {
			// Shorter wording may change the text only for entries that fit.
			instead := steeringClause(entry.InsteadAfterTool())
			if instead == "" {
				continue
			}
			if why != "" {
				afterToolWhys = append(afterToolWhys, why)
			}
			afterToolInsteads = append(afterToolInsteads, instead)
		} else {
			result.Sentence = sentence
		}
		result.EntryIDs = append(result.EntryIDs, entry.ID)
	}
	if outcome == steerBlockAfterTool && len(afterToolInsteads) > 0 {
		result.Sentence = strings.Join(slices.Concat(afterToolWhys, []string{lead}, afterToolInsteads), " ")
		insteads = afterToolInsteads
	}
	if len(result.EntryIDs) > 0 && len(insteads) > 0 {
		result.instead = insteads[0]
	}
	return result
}

// steeringClause ends text as a sentence, so entries read apart.
func steeringClause(text string) string {
	text = strings.TrimSpace(text)
	if text == "" || strings.HasSuffix(text, ".") || strings.HasSuffix(text, "!") || strings.HasSuffix(text, "?") {
		return text
	}
	return text + "."
}

// applySteeringSentence is where an answer takes its steering, after its
// text is shaped for the reader: the sentence takes the place of
// DefenseClaw's agentBlockNoRetry, which it would contradict, and follows a
// text without one, which is first ended as a sentence. A sandbox verdict
// keeps both. blockMessage is the operator's configured block message (""
// when none): it keeps its bytes even where it repeats agentBlockNoRetry or
// has no full stop, so only DefenseClaw's text before it takes the sentence
// in place.
func applySteeringSentence(display, blockMessage string, steering steeringResult) string {
	if steering.Sentence == "" {
		return display
	}
	own := display
	if blockMessage != "" {
		own, _, _ = strings.Cut(display, blockMessage)
	}
	if steering.outcome != steerSandboxBlock {
		if before, after, ok := strings.Cut(own, agentBlockNoRetry); ok {
			return before + steering.Sentence + after + display[len(own):]
		}
	}
	if own == display {
		display = steeringClause(display)
	}
	return strings.TrimSpace(display + " " + steering.Sentence)
}

// blockMessageFor is connector's configured block message, "" when none.
func (a *APIServer) blockMessageFor(ctx context.Context, connector string) string {
	cfg := a.decisionConfig(ctx)
	if cfg == nil {
		return ""
	}
	return strings.TrimSpace(cfg.EffectiveBlockMessageForConnector(connector))
}

// withoutSteeringEcho is content as the LLM judges other than PII's, Cisco AI
// Defense and the alignment lane read it: a prompt or tool result that repeats
// an answer or the session note must not make them flag DefenseClaw's own
// text. Each text, as written or inside a JSON string (guardrail.EchoForms),
// is replaced by a space. The rules read content as sent: the load-time lint
// keeps steering text from matching one, and text cut out beside an injection
// can hide it from a rule that needs the punctuation before it. So does the
// PII judge: with that text cut out first, a pack's pre-judge strip can take
// a password beside it too.
func (a *APIServer) withoutSteeringEcho(ctx context.Context, connector, content string) string {
	if content == "" {
		return content
	}
	return withoutSteeringEchoOf(a.steeringIndexFor(ctx, connector, redaction.SinkPolicyDefault), content)
}

// taskWithoutSteeringEcho is prompt without its steering text, however little
// that leaves, and "" when only bullets or quotes around that text are left.
func (a *APIServer) taskWithoutSteeringEcho(ctx context.Context, connector, prompt string) string {
	task := cutSteeringEcho(a.steeringIndexFor(ctx, connector, redaction.SinkPolicyDefault), prompt)
	if task != prompt && !strings.ContainsFunc(task, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
		return ""
	}
	return task
}

// withoutSteeringEchoEvidence is signals with index's steering text left out
// of each one's evidence; a nil index leaves them as they are.
func withoutSteeringEchoEvidence(index *guardrail.SteeringIndex, signals []TriageSignal) []TriageSignal {
	if index == nil {
		return signals
	}
	out := slices.Clone(signals)
	for i := range out {
		out[i].Evidence = withoutSteeringEchoOf(index, out[i].Evidence)
	}
	return out
}

// withoutSteeringEchoOf is content without index's steering text
// (withoutSteeringEcho), or as sent when that leaves less than a judge reads:
// a judge allows such text unread, but could block the text as sent.
func withoutSteeringEchoOf(index *guardrail.SteeringIndex, content string) string {
	if cut := cutSteeringEcho(index, content); len(strings.TrimSpace(cut)) >= minJudgeContentLen {
		return cut
	}
	return content
}

// cutSteeringEcho is content without index's steering text and the retired
// text of earlier generations.
func cutSteeringEcho(index *guardrail.SteeringIndex, content string) string {
	if index == nil || content == "" {
		return content
	}
	texts := index.EchoTexts()
	if retired := retiredSteeringEchoes.Load(); retired != nil && len(*retired) != 0 {
		// Longest first across both, so no text is cut out of a longer one.
		texts = slices.Concat(texts, *retired)
		slices.SortStableFunc(texts, func(a, b string) int { return len(b) - len(a) })
	}
	for _, text := range texts {
		content = strings.ReplaceAll(content, text, " ")
	}
	for _, text := range steeringLeadEchoes() {
		content = strings.ReplaceAll(content, text, " ")
	}
	return content
}

// withoutSteeringEchoInCall is withoutSteeringEchoOf for a tool call's
// arguments, kept only when the parser reads the stripped call as it reads
// the call (sameCallStructure). Text removed from inside a shell word can
// move where a quote closes and hide a command the call runs, so such a call
// is read as sent, as it is with steering off.
func withoutSteeringEchoInCall(ctx context.Context, index *guardrail.SteeringIndex, toolName, args string) string {
	stripped := withoutSteeringEchoOf(index, args)
	if stripped == args || !sameCallStructure(
		actionfacts.Analyze(judgeCallInput(ctx, toolName, args)),
		actionfacts.Analyze(judgeCallInput(ctx, toolName, stripped))) {
		return args
	}
	return stripped
}

// sameCallStructure reports whether two readings of a call run the same
// commands with the same effects, touch paths the same ways and reach the
// same network. Only the values of path operands may differ.
func sameCallStructure(x, y actionfacts.Facts) bool {
	sameCommand := func(a, b actionfacts.CommandFact) bool {
		return a.Kind == b.Kind && a.Program == b.Program && a.Effect == b.Effect &&
			a.ControlFlowUncertain == b.ControlFlowUncertain &&
			a.ParentCommandID == b.ParentCommandID && a.PipelineID == b.PipelineID
	}
	samePath := func(a, b actionfacts.PathFact) bool {
		return a.CommandID == b.CommandID && a.Access == b.Access
	}
	return x.Parse.Status == y.Parse.Status && x.Authoritative() == y.Authoritative() &&
		len(x.DataFlows) == len(y.DataFlows) && slices.Equal(x.Network, y.Network) &&
		slices.EqualFunc(x.Commands, y.Commands, sameCommand) && slices.EqualFunc(x.Paths, y.Paths, samePath)
}

// steeringLeadEchoes are the fixed sentences of the wordings in their echo
// forms, longest first.
var steeringLeadEchoes = sync.OnceValue(func() []string {
	var leads []string
	for _, wording := range steeringWordings {
		leads = append(leads, wording.lead, wording.stopLead)
	}
	return guardrail.EchoForms(slices.DeleteFunc(leads, func(text string) bool { return len(text) < guardrail.MinSteeringTextBytes }))
})

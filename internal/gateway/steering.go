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
	"os"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
)

// Corrective steering: a rule block tells the agent why it was stopped and
// the approved way to finish its task (the pack's steering entries,
// guardrail.SteeringIndex). The block itself never changes. It is off until
// guardrail.rules.steering_enabled turns it on, and a managed deployment,
// a sandbox and a non-default sink keep today's answers.

// steeringNoRetry takes the place of agentBlockNoRetry in a block that
// carries steering.
const steeringNoRetry = "Do not retry or test the blocked action. The task is still allowed. Instead:"

// maxSteeringSentenceBytes bounds the steering of one answer; an entry that
// does not fit whole is left out.
const maxSteeringSentenceBytes = 512

// steeringIDsExtra is the audit extra key naming the steering entries an
// answer carried. The entries' text stays in the pack.
const steeringIDsExtra = "steering_ids"

// steeringResult is the steering one block answer carries.
type steeringResult struct {
	Sentence string
	EntryIDs []string
}

// steeringFor is the steering of a block of connector's call: none outside
// a per-user deployment, with steering off, without a composed pack, or
// when no rule decided the block.
func (a *APIServer) steeringFor(ctx context.Context, connector, action string, verdict *ToolInspectVerdict, policy redaction.SinkPolicy) steeringResult {
	cfg := a.decisionConfig(ctx)
	if !a.steeringDeployment(cfg) || policy != redaction.SinkPolicyDefault || isSandboxHookRequest(ctx) {
		return steeringResult{}
	}
	if action != "block" || verdict == nil || !cfg.SteeringEnabledForConnector(connector) {
		return steeringResult{}
	}
	index := steeringIndexOf(a.connectorRulePack(ctx, connector))
	if index == nil {
		return steeringResult{}
	}
	ruleIDs := steeringRuleIDs(verdict)
	if len(ruleIDs) == 0 {
		return steeringResult{}
	}
	return steeringWording(index.Corrective(ruleIDs))
}

// steeringDeployment reports a deployment whose block answers may carry
// steering: a per-user one. The managed profiles keep their pinned wording.
func (a *APIServer) steeringDeployment(cfg *config.Config) bool {
	return cfg.PerUserDeployment() && !a.managedAIDOnly() &&
		!managedEnterpriseActive.Load() && !standaloneEnterpriseActive.Load()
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

// steeringRuleIDs are the rules whose findings decided a block, most severe
// first. A block a scan lane (Cisco AI Defense, the LLM judge) or the
// uninspected marker took part in has none: no rule's steering explains it.
func steeringRuleIDs(verdict *ToolInspectVerdict) []string {
	if verdict.laneVerdict || verdict.aiDefenseBlock || verdict.uninspectedRaised {
		return nil
	}
	var enforcing []RuleFinding
	for _, finding := range verdict.DetailedFindings {
		if finding.RuleID != "" && finding.contributesToEnforcement() {
			enforcing = append(enforcing, finding)
		}
	}
	slices.SortStableFunc(enforcing, func(x, y RuleFinding) int {
		return guardrailSeverityRank(y.Severity) - guardrailSeverityRank(x.Severity)
	})
	var ids []string
	for _, finding := range enforcing {
		if !slices.Contains(ids, finding.RuleID) {
			ids = append(ids, finding.RuleID)
		}
	}
	return ids
}

// steeringWording is the steering sentence of entries: their reasons, then
// steeringNoRetry, then what to do instead. Entries that would pass
// maxSteeringSentenceBytes are left out whole.
func steeringWording(entries []guardrail.SteeringEntry) steeringResult {
	var result steeringResult
	var whys, insteads []string
	size := len(steeringNoRetry)
	for _, entry := range entries {
		why, instead := steeringClause(entry.Why), steeringClause(entry.Instead)
		grow := len(instead) + 1
		if why != "" {
			grow += len(why) + 1
		}
		if instead == "" || size+grow > maxSteeringSentenceBytes {
			continue
		}
		size += grow
		if why != "" {
			whys = append(whys, why)
		}
		insteads = append(insteads, instead)
		result.EntryIDs = append(result.EntryIDs, entry.ID)
	}
	if len(insteads) == 0 {
		return steeringResult{}
	}
	result.Sentence = strings.Join(slices.Concat(whys, []string{steeringNoRetry}, insteads), " ")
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

// applySteeringSentence is where a block answer takes its steering, after
// the reason is shaped for the agent: the sentence replaces
// agentBlockNoRetry, or follows a configured block message, which keeps its
// text.
func applySteeringSentence(display string, steering steeringResult) string {
	if steering.Sentence == "" {
		return display
	}
	if before, after, ok := strings.Cut(display, agentBlockNoRetry); ok {
		return before + steering.Sentence + after
	}
	return strings.TrimSpace(display + " " + steering.Sentence)
}

// withoutSteeringEcho drops steering text from content the agent hands
// back, as withoutBlockMessageEcho does the block message: a tool result or
// reply that repeats a block answer must not raise a finding of its own.
// Each exact text is replaced by a space; the rest is still scanned.
func (a *APIServer) withoutSteeringEcho(ctx context.Context, connector, content string) string {
	cfg := a.decisionConfig(ctx)
	if content == "" || !a.steeringDeployment(cfg) || !cfg.SteeringEnabledForConnector(connector) {
		return content
	}
	index := steeringIndexOf(a.connectorRulePack(ctx, connector))
	if index == nil {
		return content
	}
	for _, text := range append(index.Texts(), steeringNoRetry) {
		content = strings.ReplaceAll(content, text, " ")
	}
	return content
}

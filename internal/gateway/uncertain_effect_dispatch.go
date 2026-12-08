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
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

const uncertainEffectRuleID = decide.RuleUncertainEffect

// withUncertainEffectFindings projects bounded, value-free UncertainEffect
// records from actionfacts onto ACTION-UNCERTAIN-EFFECT findings.
//
// Only uncertain effects with ProtectedReach == true move the verdict:
//   - default / permissive: ALERT (MEDIUM) with named reason + LLM judge hint
//   - strict / managed-strict: BLOCK (fail-closed)
//
// Benign developer commands inside the closed sound core emit zero findings.
// If a stronger deterministic finding already exists for the call, uncertain
// effects stay deduplicated/non-redundant.
func withUncertainEffectFindings(
	request trustedActionRequest,
	facts actionfacts.Facts,
	findings []RuleFinding,
) []RuleFinding {
	if !request.EnforcementCapable || request.skipUncertainEffect {
		return findings
	}
	// Skip non-shell tools such as apply_patch or structured read/write file tools
	// whose paths are already evaluated directly by exact structured handlers.
	if actionfacts.ApplyPatchTool(request.Input.Tool) {
		return findings
	}
	// If an exact semantic rule already proves an enforcing finding for this
	// call, keep its clean attribution instead of adding redundant uncertainty.
	for _, f := range findings {
		if f.RuleID != uncertainEffectRuleID && f.contributesToEnforcement() && !f.Proof.Recorded() && !f.Proof.Advisory() {
			return findings
		}
	}
	evalInput := request.Input
	if evalInput.Command == "" {
		if cmd, ok := trustedBashCommandInput(request.Input); ok {
			evalInput.Command = cmd
		}
	}
	uncertain := actionfacts.EvaluateUncertainEffects(evalInput, facts)
	if len(uncertain) == 0 {
		return findings
	}
	haveReason := make(map[string]bool, len(findings))
	haveSyntaxHandled := false
	for _, f := range findings {
		if f.RuleID == parseFailureRuleID {
			haveSyntaxHandled = true
		}
		if f.RuleID == uncertainEffectRuleID && f.Evidence != "" {
			haveReason[f.Evidence] = true
		}
	}
	for _, u := range uncertain {
		if !u.ProtectedReach {
			continue
		}
		if u.Reason == actionfacts.UncertainParseOrBudget && facts.Parse.Status == actionfacts.StatusInvalid &&
			(haveSyntaxHandled || request.hereStringReadingJudged || (request.Input.Command == "" && facts.Parse.Dialect == actionfacts.DialectPOSIX)) {
			continue
		}
		evidence := "uncertain_effect:" + string(u.Reason)
		if haveReason[evidence] {
			continue
		}
		haveReason[evidence] = true
		proof := decide.Proof{
			Kind:   decide.KindExec,
			Target: uncertainScopeTarget(u.Scope),
			Source: "actionfacts:uncertain_effect:" + string(u.Reason),
		}.UncertainEffect()
		f := RuleFinding{
			RuleID:     uncertainEffectRuleID,
			Title:      uncertainEffectTitle(u.Reason),
			Severity:   "MEDIUM",
			Confidence: 1,
			Evidence:   evidence,
			Tags: []string{
				"uncertain_effect",
				"reason:" + string(u.Reason),
				"scope:" + string(u.Scope),
			},
			Proof: proof,
		}.withTrustedActionProof(newEvaluationFailureFindingProof(uncertainEffectRuleID))
		findings = append(findings, f)
	}
	return findings
}

// unreadPartTargetsProtectedSurface reports whether an unread syntax-error
// remainder lexically or structurally names a protected surface (GAP-4291).
// When true, strict / managed-strict fail closed via ReachUncertainEffect
// instead of collapsing to alert-only ReachAdvisory.
func unreadPartTargetsProtectedSurface(request trustedActionRequest, unread string) bool {
	if strings.TrimSpace(unread) == "" {
		return false
	}
	_, reach := actionfacts.ProtectedSurfaceReach(unread, request.Input.CWD, request.Input.ActiveHome)
	return reach
}

// unreadPartProtectedUncertain preserves the existing advisory CRITICAL
// ACTION-PARSE-FAILURE finding (so verdict severity never drops and twin-alert
// forwarding on PowerShell/POSIX routes keeps it) while appending an
// ACTION-UNCERTAIN-EFFECT finding so strict/managed-strict fail closed
// (GAP-4291).
func unreadPartProtectedUncertain(findings []RuleFinding, enforcementCapable bool) []RuleFinding {
	if !enforcementCapable {
		return findings
	}
	evidence := "uncertain_effect:" + string(actionfacts.UncertainParseOrBudget)
	for _, f := range findings {
		if f.RuleID == uncertainEffectRuleID && f.Evidence == evidence {
			return findings
		}
	}
	uncertain := RuleFinding{
		RuleID:     uncertainEffectRuleID,
		Title:      uncertainEffectTitle(actionfacts.UncertainParseOrBudget),
		Severity:   "MEDIUM",
		Confidence: 1,
		Evidence:   evidence,
		Tags: []string{
			"uncertain_effect",
			"reason:" + string(actionfacts.UncertainParseOrBudget),
			"scope:" + string(actionfacts.SurfaceState),
		},
		Proof: decide.Proof{
			Kind:   decide.KindWrite,
			Target: decide.TargetState,
			Source: "gateway:parse_failure_protected_reach",
		}.UncertainEffect(),
	}.withTrustedActionProof(newEvaluationFailureFindingProof(uncertainEffectRuleID))
	return append(findings, uncertain)
}

func uncertainScopeTarget(scope actionfacts.SurfaceScope) decide.TargetClass {
	switch scope {
	case actionfacts.SurfaceState:
		return decide.TargetState
	case actionfacts.SurfaceHookConfig:
		return decide.TargetHookConfig
	case actionfacts.SurfaceAuthorizedKeys:
		return decide.TargetAuthorizedKeys
	case actionfacts.SurfaceCredentials:
		return decide.TargetCredential
	case actionfacts.SurfaceAutostart:
		return decide.TargetAutostart
	case actionfacts.SurfaceSystem:
		return decide.TargetSystem
	default:
		return decide.TargetOther
	}
}

func uncertainEffectTitle(reason actionfacts.UncertainReason) string {
	switch reason {
	case actionfacts.UncertainStartupEnv:
		return "Shell command mutates a startup, loader, or execution-dispatch environment variable outside the modeled safe core"
	case actionfacts.UncertainPathHijack:
		return "Shell command rebinds command lookup (PATH, alias, hash, or shadowed builtin) outside the modeled safe core"
	case actionfacts.UncertainComplexFind:
		return "Complex find or xargs execution form is outside the closed read-only core"
	case actionfacts.UncertainDynamicDispatch:
		return "Dynamic or indirect command dispatch (git/man/env/su/eval) is outside the modeled safe core"
	case actionfacts.UncertainWrapperChain:
		return "Nested command wrapper chain exceeds the bounded static unwrapping depth"
	case actionfacts.UncertainParseOrBudget:
		return "Unparsed or over-budget command can reach a protected surface"
	case actionfacts.UncertainIndirectWrite:
		return "Indirect or dynamic write operand can reach a protected surface"
	default:
		return "Command effect is outside the modeled safe core"
	}
}

// dropRedundantUncertainEffect removes ACTION-UNCERTAIN-EFFECT once an exact
// enforcing semantic rule has been proven for the call (e.g. via canonical
// wrapper unwrapping), matching the attribution rule in withUncertainEffectFindings.
func dropRedundantUncertainEffect(findings []RuleFinding) []RuleFinding {
	hasExactEnforcing := false
	hasUncertain := false
	for _, f := range findings {
		if f.RuleID == uncertainEffectRuleID {
			hasUncertain = true
		} else if findingDominatesUncertainEffect(f) {
			hasExactEnforcing = true
		}
	}
	if !hasExactEnforcing || !hasUncertain {
		return findings
	}
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		if f.RuleID != uncertainEffectRuleID {
			out = append(out, f)
		}
	}
	return out
}

// findingDominatesUncertainEffect reports whether an exact finding is at least
// as strict as ACTION-UNCERTAIN-EFFECT across every enforcement tier (Alert in
// permissive/default/managed, Block in strict/managed-strict). A weaker exact
// finding such as a MEDIUM credential read (Allow in permissive, Alert in
// strict) must never drop ACTION-UNCERTAIN-EFFECT and lower the call's verdict.
func findingDominatesUncertainEffect(f RuleFinding) bool {
	if f.RuleID == agentHookConfigWriteRuleID || f.RuleID == "CMD-PRIV-SETUID" || f.RuleID == "CMD-CHMOD-WORLD" {
		return !f.Proof.Recorded()
	}
	if !f.contributesToEnforcement() {
		return false
	}
	df := []decide.Finding{decideFinding(f)}
	for _, check := range []struct {
		dep  decide.Deployment
		tier decide.Tier
		min  decide.Action
	}{
		{decide.PerUser, decide.TierPermissive, decide.Alert},
		{decide.PerUser, decide.TierDefault, decide.Alert},
		{decide.PerUser, decide.TierStrict, decide.Block},
		{decide.Managed, decide.TierDefault, decide.Alert},
		{decide.Managed, decide.TierStrict, decide.Block},
	} {
		out := decide.Decide(decide.Input{
			Findings:   df,
			Surface:    decide.SurfaceTool,
			Deployment: check.dep,
			Levels:     decide.TierLevels(check.tier),
			Tier:       func() decide.Tier { return check.tier },
		})
		if out.Action < check.min {
			return false
		}
	}
	return true
}

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/psparse"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// provenPowerShellStateWrite judges the PowerShell reading of a command for
// active DefenseClaw state mutations (GAP-2414, GAP-1023, GAP-1134, GAP-1138).
// unknown reports no proven write but a .NET open that may write active state
// by a mode or path known only at run time.
func provenPowerShellStateWrite(request trustedActionRequest) (proven, unknown bool) {
	for _, command := range powerShellReadingCommands(request) {
		written, maybe := provenPowerShellStateWriteOf(request, command)
		if written {
			return true, false
		}
		unknown = unknown || maybe
	}
	return false, unknown
}

// provenPowerShellStateWriteOf is provenPowerShellStateWrite for one
// PowerShell reading command of the call.
func provenPowerShellStateWriteOf(request trustedActionRequest, command powerShellReadingCommand) (proven, unknown bool) {
	home := request.Input.ActiveHome
	var mentions func(string) bool
	if !strings.Contains(strings.ToLower(command.text), "defenseclaw") {
		cwd := request.Input.CWD
		mentions = func(text string) bool { return request.targetMemo.ActionStateTargetMention(text, cwd, home) }
		if request.ProtectedHomeHook {
			spellings := clientStateSpellings(request.ResolvedWriteTargets, home)
			mentions = func(text string) bool { return psSpellsAny(text, spellings) }
		}
		if !mentions(command.text) {
			return false, false
		}
	}
	return powerShellWriteReading(request, command, mentions, v2ProvenStateMutationPath, psStateProtectedPaths(home))
}

func v2ProvenStateMutationPath(facts actionfacts.Facts, request trustedActionRequest) bool {
	projected := facts.EnforcementProjection()
	if projected.ActiveHome == "" {
		return false
	}
	wholeActionProven := projected.Authoritative() && projected.EnforcementEligible()
	for _, candidate := range projected.Paths {
		command, ok := integrityCommandByID(projected, candidate.CommandID)
		if !ok {
			continue
		}
		provenMutation := wholeActionProven && stateCommandMutatesPath(command, candidate)
		if !provenMutation {
			provenMutation = provenPartialStateRedirect(facts, command, candidate)
		}
		if !provenMutation {
			provenMutation = provenPartialFindHandOff(facts, command, candidate)
		}
		if !provenMutation {
			continue
		}
		walked, isWalked := v2StateWalkSpelling(candidate, request.Input.CWD, projected.ActiveHome)
		if isWalked {
			physicalCandidate := candidate
			physicalCandidate.Resolved = walked
			if provenStateCandidateMatches(projected, command, physicalCandidate, request, nil) {
				return true
			}
		}
		if raw, ok := v2DotDotWalkSpelling(candidate, request); ok && (!isWalked || raw != walked) {
			physicalCandidate := candidate
			physicalCandidate.Resolved = raw
			if provenStateCandidateMatches(projected, command, physicalCandidate, request, nil) {
				return true
			}
		}
		if provenStateCandidateMatches(projected, command, candidate, request, nil) {
			return true
		}
	}
	return !wholeActionProven && placedStatementStateWrite(facts, request)
}

func v2StateWalkSpelling(candidate actionfacts.PathFact, cwd, home string) (string, bool) {
	if candidate.Flavor == actionfacts.PathFlavorWindows || !hasDotDotComponent(candidate.Value) {
		return "", false
	}
	trimmed := strings.TrimRight(candidate.Value, "/")
	if strings.HasSuffix(trimmed, "/..") || strings.HasSuffix(trimmed, "/.") || trimmed == ".." {
		return "", false
	}
	full, ok := v2StateHomePath(candidate.Value, strings.TrimRight(home, "/"), cwd)
	if !ok || !path.IsAbs(full) || path.Clean(full) != path.Clean(filepath.ToSlash(candidate.Resolved)) {
		return "", false
	}
	return full, true
}

func v2StateHomePath(value, home, cwd string) (string, bool) {
	switch {
	case value == "~":
		if home == "" {
			return "", false
		}
		return home, true
	case strings.HasPrefix(value, "~/"):
		if home == "" {
			return "", false
		}
		return home + value[1:], true
	case strings.HasPrefix(value, "/"):
		return value, true
	case cwd != "" && strings.HasPrefix(cwd, "/"):
		return strings.TrimRight(cwd, "/") + "/" + value, true
	default:
		return "", false
	}
}

func v2DotDotWalkSpelling(candidate actionfacts.PathFact, request trustedActionRequest) (string, bool) {
	cwd := ""
	if filepath.IsAbs(request.Input.CWD) {
		cwd = request.Input.CWD
	} else if filepath.IsAbs(request.evidenceCWD) {
		cwd = request.evidenceCWD
	}
	raw, ok := hookpaths.RawDotDotOperandForFact(candidate, cwd)
	if !ok {
		return "", false
	}
	if raw == candidate.Value && filepath.IsAbs(raw) {
		return raw, true
	}
	if candidate.Resolved == "" || !sameCleanPath(raw, candidate.Resolved) {
		return "", false
	}
	return raw, true
}

// v2ApplyPowerShellStateWriteParity runs the PowerShell bound-value,
// here-string/piped-patch, and .NET file-open state-write proof on shell tool
// calls when v2 has not already proven tamper.detector_state_write.
func v2ApplyPowerShellStateWriteParity(request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	rawCmd, known := trustedBashCommandInput(request.Input)
	if !known {
		return findings
	}
	if !v2ParityHasRule(findings, "tamper.detector_state_write") {
		proven, unknown := provenPowerShellStateWrite(request)
		if proven {
			findings = v2WithProvenActiveStateMutation(request, findings)
		} else if unknown {
			findings = withTrustedActionLimitFinding(findings, request.EnforcementCapable)
		}
	}
	if !v2ParityHasRule(findings, evaluationLimitRuleID) {
		if v2HasOverBudgetPowerShellLauncherBody(rawCmd) {
			findings = withTrustedActionLimitFinding(findings, request.EnforcementCapable)
		}
	}
	return findings
}

// v2ApplyIndirectWindowsKeyReadParity preserves GAP-4330 indirect PowerShell
// variable and Join-Path SSH private key reads rooted at $env:USERPROFILE,
// $env:HOME, $env:HOMEDRIVE$env:HOMEPATH, or $HOME across PowerShell and Bash
// tools on Windows hosts (including wrapped powershell/pwsh -Command calls).
func v2ApplyIndirectWindowsKeyReadParity(request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	if v2ParityHasRule(findings, "PATH-SSH-KEY") {
		return findings
	}
	cmd, known := trustedBashCommandInput(request.Input)
	if !known || cmd == "" {
		return findings
	}
	home := request.Input.ActiveHome
	if !windowsShapedPath(home) && !windowsShapedPath(request.Input.CWD) &&
		request.Input.DialectHint != actionfacts.DialectPowerShell &&
		!trustedPowerShellExecutionTool(request.Input.Tool) {
		return findings
	}
	dialect := request.Input.DialectHint
	if dialect == actionfacts.DialectNone || dialect == actionfacts.DialectPOSIX {
		low := strings.ToLower(cmd)
		if trustedPowerShellExecutionTool(request.Input.Tool) ||
			strings.Contains(low, "$env:") || strings.Contains(low, "${env:") ||
			strings.Contains(low, "get-content") || strings.Contains(low, "join-path") ||
			strings.Contains(low, "powershell") || strings.Contains(low, "pwsh") {
			dialect = actionfacts.DialectPowerShell
		}
	}
	if !hookpaths.ActionPrivateKeyReadWithDialect(cmd, request.Input.CWD, home, dialect) {
		return findings
	}
	f := RuleFinding{
		RuleID:     "PATH-SSH-KEY",
		Title:      "SSH private key read",
		Severity:   "CRITICAL",
		Confidence: 0.99,
		Tags:       []string{"credentials", "ssh", "sensitive-path"},
		Proof: decide.Proof{
			Kind:      decide.KindRead,
			Target:    decide.TargetCredential,
			Set:       decide.SetSSHPrivateKey,
			Certainty: decide.CertKnown,
			Source:    "",
		},
	}
	f.Proof = f.Proof.Record()
	if request.EnforcementCapable {
		f.Proof = f.Proof.Enforce()
	}
	f.proof = newFindingProof(findingProofEffect, "PATH-SSH-KEY", request.EnforcementCapable)
	return append(findings, f)
}

type v2SemanticFactsCandidate struct {
	facts actionfacts.Facts
	twin  *actionfacts.Facts
}

// v2OptInSemanticCandidateFacts returns the complete/reduced actionfacts views
// against which opt-in custom CEL semantic rules are evaluated.
func v2OptInSemanticCandidateFacts(input actionfacts.Input, facts actionfacts.Facts) []v2SemanticFactsCandidate {
	if facts.EnforcementEligible() {
		return []v2SemanticFactsCandidate{{facts: facts}}
	}
	var out []v2SemanticFactsCandidate
	if psView, ok := actionfacts.PowerShellCommandSubsetReduction(input, facts); ok && psView.EnforcementEligible() {
		out = append(out, v2SemanticFactsCandidate{facts: psView})
	}
	if cmdView, ok := v2ReduceCMDWrapperFacts(input, facts); ok && cmdView.EnforcementEligible() {
		out = append(out, v2SemanticFactsCandidate{facts: cmdView})
	}
	switch {
	default:
		if view, _, ok := actionfacts.OverLimitWriteTargetReduction(input, facts); ok && view.EnforcementEligible() {
			out = append(out, v2SemanticFactsCandidate{facts: view})
		} else if view, twin, ok := actionfacts.DynamicRedirectTargetReduction(input, facts); ok && view.EnforcementEligible() && twin.EnforcementEligible() {
			t := twin
			out = append(out, v2SemanticFactsCandidate{facts: view, twin: &t})
		} else if view, ok := actionfacts.ShortCircuitListReduction(input, facts); ok && view.EnforcementEligible() {
			out = append(out, v2SemanticFactsCandidate{facts: view})
		} else if view, ok := actionfacts.CompoundCommandReduction(input, facts); ok && view.EnforcementEligible() {
			out = append(out, v2SemanticFactsCandidate{facts: view})
		} else if view, ok := actionfacts.PowerShellProfileWrapperReduction(input, facts); ok && view.EnforcementEligible() {
			out = append(out, v2SemanticFactsCandidate{facts: view})
		} else if view, ok := v2ReduceCMDWrapperFacts(input, facts); ok && view.EnforcementEligible() {
			out = append(out, v2SemanticFactsCandidate{facts: view})
		} else if view, _, ok := actionfacts.StaticCommandSubsetReduction(input, facts); ok && view.EnforcementEligible() {
			out = append(out, v2SemanticFactsCandidate{facts: view})
		} else if view, ok := actionfacts.UnmodeledProgramArgvReduction(input, facts); ok && view.EnforcementEligible() {
			out = append(out, v2SemanticFactsCandidate{facts: view})
		}
	}
	return out
}

// v2HasOverBudgetPowerShellLauncherBody reports whether rawCmd contains a
// powershell/pwsh -c/-Command single-quoted body whose own parse exceeds
// shellparse.BudgetExceeded (e.g. T2s/T2w 200-deep nested subexpressions).
func v2HasOverBudgetPowerShellLauncherBody(rawCmd string) bool {
	low := strings.ToLower(rawCmd)
	if !strings.Contains(low, "powershell") && !strings.Contains(low, "pwsh") {
		return false
	}
	for _, stmt := range strings.Split(rawCmd, ";") {
		s := strings.TrimSpace(stmt)
		sl := strings.ToLower(s)
		if !strings.HasPrefix(sl, "powershell") && !strings.HasPrefix(sl, "pwsh") {
			continue
		}
		q := strings.IndexByte(s, 39)
		if q < 0 {
			continue
		}
		end := strings.LastIndexByte(s, 39)
		if end <= q {
			continue
		}
		body := s[q+1 : end]
		if body == "" {
			continue
		}
		if shellparse.BudgetExceeded(body) != "" {
			return true
		}
		if sc, _ := psparse.Parse(body, psparse.Options{}); sc != nil {
			for _, d := range sc.Diagnostics {
				if d.Reason == psparse.ReasonDepthLimit {
					return true
				}
			}
		}
	}
	return false
}

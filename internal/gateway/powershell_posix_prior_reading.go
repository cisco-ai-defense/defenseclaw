// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// powerShellPOSIXPriorReading retains the earlier shell reading of a Windows
// PowerShell call that launches bash/sh. A literal stdin source, a script
// written in the call, or a bounded local script file is read as POSIX text.
// Its findings raise the call; an unread file keeps the original call's tier.
func powerShellPOSIXPriorReading(parent context.Context, request trustedActionRequest, facts actionfacts.Facts) func([]RuleFinding) []RuleFinding {
	if !request.Input.WindowsHookHost || !request.windowsDialectReadings || request.readingTwin ||
		request.Input.DialectHint != actionfacts.DialectPowerShell ||
		!actionfacts.HasPowerShellPOSIXLauncher(facts) {
		return nil
	}
	twin := windowsReadingTwin(request)
	command, known := trustedBashCommandInput(request.Input)
	if !known {
		return nil
	}
	var readings []trustedActionRequest
	resolvedSource := false
	if rewritten, ok, caps, unread, _, _ := actionfacts.RunTimeShellTwinReading(command); ok && rewritten != command && !caps.Any() && !unread {
		source := bashReadingRequest(twin, command, rewritten)
		for _, body := range actionfacts.PowerShellPOSIXChildCommands(actionfacts.Analyze(source.Input)) {
			resolvedSource = true
			bodies := []string{body}
			if mapped, ok := actionfacts.MSYSDrivePathTwin(body, facts.ActiveHome); ok {
				bodies = append(bodies, mapped)
			}
			for _, sourceBody := range bodies {
				child := twin
				child.readingTwin = false
				child.Input.Tool, child.Input.Command = "Bash", sourceBody
				child.Input.Args, child.Input.Argv = nil, nil
				child.Input.DialectHint = actionfacts.DialectPOSIX
				child.LegacyText = sourceBody
				readings = append(readings, child)
			}
		}
	}
	if len(readings) == 0 {
		twin.Input.Tool = "Bash"
		twin.Input.DialectHint = actionfacts.DialectPOSIX
		readings = append(readings, twin)
	}
	// A local script file is opened by the shared bounded artifact reader.
	// A source written in this same call already has its current body in the
	// run-time shell reading above.
	var scripts []string
	if !resolvedSource {
		for _, operand := range actionfacts.PowerShellPOSIXScriptFiles(facts) {
			if path := powerShellPOSIXScriptPath(operand, facts.CWD); path != "" {
				scripts = append(scripts, path)
			}
		}
	}
	return func(findings []RuleFinding) []RuleFinding {
		positive := false
		for _, reading := range readings {
			reading.windowsShellDialect, reading.windowsPowerShellReading, reading.posixReadingTwin = false, nil, false
			var proofs []RuleFinding
			if resolvedSource {
				// The whole shell reader supplies its known file-read proof as
				// well as its rule-pack finding. The raw dispatch alone records
				// the path name but has no decided read effect.
				proofs = trustedToolCallLaneFindings(parent, reading, dispatchTrustedAction(parent, reading), "", false)
			} else {
				proofs = dispatchTrustedAction(parent, reading)
			}
			kept := make([]RuleFinding, 0, len(proofs))
			for _, proof := range proofs {
				if proof.proof.kind != findingProofEvaluationFailure {
					kept = append(kept, proof)
					positive = positive || proof.RuleID != "" && proof.RuleID != parseFailureRuleID
				}
			}
			if resolvedSource {
				findings = withRaiseOnlyTwinFindings(findings, kept)
			} else {
				findings = withHostTwinFindings(findings, kept)
			}
		}
		if len(scripts) > 0 {
			if parent == nil {
				parent = context.Background()
			}
			artifactCtx, cancel := context.WithTimeout(parent, promotedArtifactHookBudget)
			defer cancel()
			for _, script := range scripts {
				body, dialect, ok, _ := readPromotedArtifactBounded(artifactCtx, script, actionfacts.DialectPOSIX)
				if !ok {
					continue
				}
				resolvedSource = true
				reading := twin
				reading.readingTwin = false
				reading.Input.Tool, reading.Input.Command = "Bash", string(promotedArtifactAnalysisBody(body))
				reading.Input.Args, reading.Input.Argv = nil, nil
				reading.Input.DialectHint = dialect
				reading.LegacyText = string(body)
				reading.ArtifactBody = true
				for _, proof := range trustedToolCallLaneFindings(parent, reading, dispatchTrustedAction(parent, reading), "", false) {
					if proof.proof.kind != findingProofEvaluationFailure {
						findings = withRaiseOnlyTwinFindings(findings, []RuleFinding{proof})
						positive = positive || proof.RuleID != "" && proof.RuleID != parseFailureRuleID
					}
				}
			}
		}
		if resolvedSource && positive {
			findings = withUnknownFinding(findings, unknownReasonFinding(
				"POSIX shell source has a rule finding, with further child effects unknown",
				"posix_shell_source_rule", request.EnforcementCapable))
		}
		return findings
	}
}

// powerShellPOSIXScriptPath places only a literal script name that the
// gateway can open on its host. Git Bash drive mounts have the same host
// spelling as their Windows drive; other mount layouts remain unresolved.
func powerShellPOSIXScriptPath(operand, cwd string) string {
	if operand == "" || operand == "-" || strings.HasPrefix(operand, "~") ||
		strings.ContainsAny(operand, "$*?[]`") {
		return ""
	}
	operand = actionfacts.MSYSDrivePath(operand)
	if !filepath.IsAbs(operand) {
		if !filepath.IsAbs(cwd) {
			return ""
		}
		operand = filepath.Join(cwd, operand)
	}
	path := filepath.Clean(operand)
	if !promotedArtifactPathIsLocal(path) {
		return ""
	}
	return path
}

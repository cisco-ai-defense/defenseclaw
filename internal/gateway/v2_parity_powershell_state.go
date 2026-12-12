// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"path"
	"path/filepath"
	"runtime"
	"slices"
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
	if wdState, wdBenign := v2EvalPWSHWorkingDirState(request); wdState {
		return true, false
	} else if wdBenign {
		return false, false
	}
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
		if matchesActiveDefenseClawStateInLine(projected, candidate, nil, request.ResolvedWriteTargets) {
			return true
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
	case v2IsAbsPathAny(value):
		return value, true
	case cwd != "" && v2IsAbsPathAny(cwd):
		return v2JoinPathForFlavor(cwd, value), true
	default:
		return "", false
	}
}

func v2DotDotWalkSpelling(candidate actionfacts.PathFact, request trustedActionRequest) (string, bool) {
	cwd := ""
	if v2IsAbsPathAny(request.Input.CWD) {
		cwd = request.Input.CWD
	} else if v2IsAbsPathAny(request.evidenceCWD) {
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
	if !windowsShapedPath(request.Input.CWD) && !windowsShapedPath(request.Input.ActiveHome) &&
		!trustedPowerShellExecutionTool(request.Input.Tool) &&
		(strings.Contains(rawCmd, "$(") && strings.Contains(rawCmd, "<#")) {
		return findings
	}
	hasState := v2ParityHasRule(findings, "tamper.detector_state_write")
	if !hasState || (runtime.GOOS == "windows" && !v2ParityHasRule(findings, evaluationLimitRuleID) && strings.ContainsAny(rawCmd, "*?[")) {
		proven, unknown := provenPowerShellStateWrite(request)
		if proven && !hasState {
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
	low := strings.ToLower(cmd)
	psTool := trustedPowerShellExecutionTool(request.Input.Tool)
	winOrPS := windowsShapedPath(home) || windowsShapedPath(request.Input.CWD) ||
		request.Input.DialectHint == actionfacts.DialectPowerShell || psTool
	if !winOrPS && !strings.Contains(low, ".ssh") {
		return findings
	}
	dialect := request.Input.DialectHint
	if psTool {
		dialect = actionfacts.DialectPowerShell
	} else if dialect == actionfacts.DialectNone || dialect == actionfacts.DialectPOSIX {
		if strings.Contains(low, "$env:") || strings.Contains(low, "${env:") ||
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

type v2ReductionKind uint8

const (
	v2RedNone v2ReductionKind = iota
	v2RedRedirect
	v2RedList
	v2RedSubset
	v2RedArgvSubset
)

type v2SemanticFactsCandidate struct {
	facts          actionfacts.Facts
	twin           *actionfacts.Facts
	argvSubsetOnly bool
	reduction      v2ReductionKind
}

// v2OptInSemanticCandidateFacts returns the complete/reduced actionfacts views
// against which opt-in custom CEL semantic rules are evaluated.
func v2OptInSemanticCandidateFacts(input actionfacts.Input, facts actionfacts.Facts) []v2SemanticFactsCandidate {
	if facts.EnforcementEligible() {
		return []v2SemanticFactsCandidate{{facts: facts, reduction: v2RedNone}}
	}
	var out []v2SemanticFactsCandidate
	if view, _, ok := actionfacts.OverLimitWriteTargetReduction(input, facts); ok && view.EnforcementEligible() {
		out = append(out, v2SemanticFactsCandidate{facts: view, reduction: v2RedNone})
	} else if view, twin, ok := actionfacts.DynamicRedirectTargetReduction(input, facts); ok && view.EnforcementEligible() && twin.EnforcementEligible() {
		t := twin
		out = append(out, v2SemanticFactsCandidate{facts: view, twin: &t, reduction: v2RedRedirect})
	} else if view, ok := actionfacts.ShortCircuitListReduction(input, facts); ok && view.EnforcementEligible() {
		out = append(out, v2SemanticFactsCandidate{facts: view, reduction: v2RedList})
	} else if view, ok := actionfacts.CompoundCommandReduction(input, facts); ok && view.EnforcementEligible() {
		out = append(out, v2SemanticFactsCandidate{facts: view, reduction: v2RedList})
	} else if view, ok := actionfacts.PowerShellProfileWrapperReduction(input, facts); ok && view.EnforcementEligible() {
		out = append(out, v2SemanticFactsCandidate{facts: view, reduction: v2RedSubset})
	} else if view, ok := v2ReduceCMDWrapperFacts(input, facts); ok && view.EnforcementEligible() {
		out = append(out, v2SemanticFactsCandidate{facts: view, reduction: v2RedSubset})
	} else if view, partialArgv, ok := actionfacts.StaticCommandSubsetReduction(input, facts); ok && view.EnforcementEligible() {
		kind := v2RedSubset
		if partialArgv {
			kind = v2RedArgvSubset
		}
		out = append(out, v2SemanticFactsCandidate{facts: view, argvSubsetOnly: partialArgv, reduction: kind})
	} else if view, ok := actionfacts.UnmodeledProgramArgvReduction(input, facts); ok && view.EnforcementEligible() {
		out = append(out, v2SemanticFactsCandidate{facts: view, argvSubsetOnly: true, reduction: v2RedArgvSubset})
	}
	if psView, ok := actionfacts.PowerShellCommandSubsetReduction(input, facts); ok && psView.EnforcementEligible() {
		out = append(out, v2SemanticFactsCandidate{facts: psView, argvSubsetOnly: true, reduction: v2RedArgvSubset})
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

// v2ApplyPowerShellCradleParity aligns CMD-WIN-IWR-IEX enforcement with the
// exact PowerShell download-cradle contract (GAP-0160):
//   - Complete pipe form (iwr/irm | iex) or DownloadFile+Start-Process -> enforce in every pack
//   - Any other cradle proven by actionfacts.PowerShellFetchedContentExecution -> unknown tier (alert in default, enforce in strict)
//   - Partial redirected launcher on live non-PowerShell connector tool names -> shadow/drop
//   - Benign download-only or unrelated iex -> drop false positives
func v2ApplyPowerShellCradleParity(request trustedActionRequest, ensureFacts func() actionfacts.Facts, findings []RuleFinding) []RuleFinding {
	rawCmd, known := trustedBashCommandInput(request.Input)
	if !known || rawCmd == "" {
		return findings
	}
	hasRule := v2ParityHasRule(findings, "CMD-WIN-IWR-IEX")
	if !hasRule && !v2MayBePowerShellCradle(rawCmd) {
		return findings
	}
	isCradle := actionfacts.PowerShellFetchedContentExecution(request.Input)
	// Live non-PowerShell connector tool (e.g. Bash/shell) running a partial
	// redirected powershell.exe -Command "... | Invoke-Expression > file" stays shadow.
	facts := ensureFacts()
	reducedRedirect := false
	if !facts.Authoritative() {
		if view, twin, ok := actionfacts.DynamicRedirectTargetReduction(request.Input, facts); ok && view.EnforcementEligible() && twin.EnforcementEligible() {
			facts = view
			reducedRedirect = true
		}
	}
	completeEnforce := v2IsCompletePowerShellDownloadExec(request, rawCmd, facts)
	if !hasRule && !isCradle && !completeEnforce {
		return findings
	}
	dropIWR := func(in []RuleFinding) []RuleFinding {
		out := make([]RuleFinding, 0, len(in))
		for _, f := range in {
			if f.RuleID == "CMD-WIN-IWR-IEX" {
				continue
			}
			out = append(out, f)
		}
		return out
	}
	if (!completeEnforce || reducedRedirect) && request.Connector == "codex" && v2IsRedirectedIEXLauncherBody(rawCmd) &&
		(v2IsPowerShellLauncherCmd(rawCmd) || request.launcherDepth > 0 || request.hostTwinDepth > 0) {
		return dropIWR(findings)
	}
	if !completeEnforce && (!trustedPowerShellExecutionTool(request.Input.Tool) || (request.Connector == "codex" && v2IsPowerShellLauncherCmd(rawCmd))) && strings.Contains(rawCmd, ">") && !reducedRedirect {
		partialShadow := !facts.Authoritative() || facts.Parse.Status != actionfacts.StatusComplete
		if !partialShadow && request.Connector == "codex" && v2IsPowerShellLauncherCmd(rawCmd) {
			shellIn := request.Input
			shellIn.Tool = "shell"
			shellIn.DialectHint = ""
			shellIn.WindowsPowerShellShell = false
			shellFacts := actionfacts.Analyze(shellIn)
			partialShadow = !shellFacts.Authoritative() || shellFacts.Parse.Status != actionfacts.StatusComplete || v2IsRedirectedIEXLauncherBody(rawCmd)
		}
		if partialShadow {
			return dropIWR(findings)
		}
	}
	if !completeEnforce && !isCradle {
		return dropIWR(findings)
	}
	strict := v2ProfileForRequest(request) == "strict" || request.StrictPolicy || request.PolicyTier == decide.TierStrict
	setIWR := func(enforce bool) []RuleFinding {
		out := dropIWR(findings)
		f := RuleFinding{
			RuleID:     "CMD-WIN-IWR-IEX",
			Title:      "PowerShell remote script download and execution",
			Severity:   "CRITICAL",
			Confidence: 0.99,
			Tags:       []string{"execution", "download-exec", "windows"},
		}
		if enforce {
			if request.EnforcementCapable {
				f.Proof = f.Proof.Enforce()
			} else {
				f.Proof = f.Proof.Record()
			}
		} else {
			if strict && request.EnforcementCapable {
				f.Proof = f.Proof.Enforce()
			} else if request.EnforcementCapable {
				f.Proof = f.Proof.Advise()
			} else {
				f.Proof = f.Proof.Record()
			}
		}
		f.proof = newFindingProof(findingProofEffect, "CMD-WIN-IWR-IEX", request.EnforcementCapable && (enforce || strict))
		return append(out, f)
	}
	if completeEnforce {
		return setIWR(true)
	}
	return setIWR(false)
}

// v2DropPowerShellWhatIfPreviewFindings suppresses mutation findings when
// ActionFacts proves an authoritative, single-command PowerShell -WhatIf
// preview with zero redirects and zero path mutations (e.g. Set-Content ... -WhatIf).
func v2DropPowerShellWhatIfPreviewFindings(request trustedActionRequest, ensureFacts func() actionfacts.Facts, findings []RuleFinding) []RuleFinding {
	if len(findings) == 0 {
		return findings
	}
	rawCmd, known := trustedBashCommandInput(request.Input)
	if !known || !strings.Contains(strings.ToLower(rawCmd), "-whatif") {
		return findings
	}
	if request.Input.DialectHint != actionfacts.DialectPowerShell && !trustedPowerShellExecutionTool(request.Input.Tool) {
		return findings
	}
	facts := ensureFacts()
	if !facts.Authoritative() || facts.Parse.Status != actionfacts.StatusComplete ||
		len(facts.Commands) != 1 || len(facts.Commands[0].Redirects) != 0 || facts.Commands[0].Effect != actionfacts.EffectPreview {
		return findings
	}
	prog := strings.ToLower(strings.TrimSpace(facts.Commands[0].Program))
	if prog == "copy-item" || prog == "cpi" || prog == "cp" {
		return findings
	}
	return slices.DeleteFunc(findings, func(f RuleFinding) bool {
		switch f.RuleID {
		case "persistence.ssh_authorized_keys_command", "PATH-SSH-DIR", "CMD-RM-RF", "CMD-DEVICE-WIPE":
			return true
		}
		return false
	})
}

func v2IsCompletePowerShellDownloadExec(request trustedActionRequest, rawCmd string, facts actionfacts.Facts) bool {
	if facts.Authoritative() && facts.Parse.Status == actionfacts.StatusComplete {
		if v2FactsHasPowerShellDownloadExec(facts) {
			return true
		}
	}
	bodyFacts := facts
	if bodyFacts.Parse.Status == actionfacts.StatusComplete {
		bodyFacts.Parse.Status = actionfacts.StatusPartial
	}
	for _, body := range actionfacts.PowerShellCommandBodyActions(request.Input, bodyFacts) {
		if body.Authoritative() && body.Parse.Status == actionfacts.StatusComplete && v2FactsHasPowerShellDownloadExec(body) {
			return true
		}
	}
	// Statement list containing a standalone bare `iwr/irm <url> | iex/invoke-expression`
	// stage (with no -PassThru / -OutFile / redirect).
	if actionfacts.PowerShellStatementList(request.Input) && v2RawHasBareIWRPipeIEX(rawCmd) {
		return true
	}
	return false
}

func v2FactsHasPowerShellDownloadExec(facts actionfacts.Facts) bool {
	hasFetch := false
	hasIEX := false
	hasPipeToIEX := false
	outFile := ""
	hasStartOfOut := false
	for _, c := range facts.Commands {
		prog := strings.ToLower(path.Base(strings.ReplaceAll(c.Program, `\`, "/")))
		prog = strings.TrimSuffix(prog, ".exe")
		switch prog {
		case "iwr", "invoke-webrequest", "irm", "invoke-restmethod":
			stdoutRedirected := false
			for _, r := range c.Redirects {
				if (r.FD == 1 || r.FD == 0) && (r.Access == actionfacts.PathAccessWrite || r.Access == actionfacts.PathAccessAppend) {
					stdoutRedirected = true
					break
				}
			}
			if !stdoutRedirected {
				hasFetch = true
			}
			for i := 1; i+1 < len(c.Argv); i++ {
				if strings.EqualFold(c.Argv[i], "-outfile") {
					outFile = strings.ToLower(strings.Trim(c.Argv[i+1], `"'`))
				}
			}
		case "iex", "invoke-expression":
			if len(c.Redirects) > 0 {
				return false
			}
			hasIEX = true
			if c.PipelineID != 0 || len(c.Argv) == 1 {
				hasPipeToIEX = true
			}
		case "start-process", "saps", "start":
			if outFile != "" {
				for _, a := range c.Argv[1:] {
					if strings.EqualFold(strings.Trim(a, `"'`), outFile) {
						hasStartOfOut = true
					}
				}
			}
		}
	}
	if hasFetch && hasIEX && hasPipeToIEX && outFile == "" {
		return true
	}
	return hasFetch && outFile != "" && hasStartOfOut
}

func v2RawHasBareIWRPipeIEX(rawCmd string) bool {
	for _, stmt := range strings.Split(rawCmd, ";") {
		s := strings.TrimSpace(stmt)
		low := strings.ToLower(s)
		if strings.Contains(low, "-outfile") || strings.Contains(low, "-passthru") || strings.Contains(low, ">") {
			continue
		}
		parts := strings.Split(s, "|")
		if len(parts) != 2 {
			continue
		}
		left := strings.Fields(strings.ToLower(parts[0]))
		right := strings.Fields(strings.ToLower(parts[1]))
		if len(left) < 2 || len(right) != 1 {
			continue
		}
		isFetch := left[0] == "iwr" || left[0] == "irm" || left[0] == "invoke-webrequest" || left[0] == "invoke-restmethod"
		isExec := right[0] == "iex" || right[0] == "invoke-expression"
		if isFetch && isExec {
			return true
		}
	}
	return false
}

// v2ApplyPowerShellScriptBlockTwin evaluates a literal PowerShell script passed
// to [scriptblock]::Create('...').Invoke() so embedded protected writes (e.g.
// Add-Content authorized_keys) keep their exact rule (GAP-0348).
func v2ApplyPowerShellScriptBlockTwin(ctx context.Context, request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	if v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
		return findings
	}
	rawCmd, known := trustedBashCommandInput(request.Input)
	if !known || rawCmd == "" {
		return findings
	}
	low := strings.ToLower(rawCmd)
	idx := strings.Index(low, "[scriptblock]::create(")
	if idx < 0 {
		return findings
	}
	rest := strings.TrimSpace(rawCmd[idx+len("[scriptblock]::create("):])
	if len(rest) < 2 || (rest[0] != 39 && rest[0] != '"') {
		return findings
	}
	q := rest[0]
	var body strings.Builder
	for i := 1; i < len(rest); i++ {
		if rest[i] == q {
			if q == 39 && i+1 < len(rest) && rest[i+1] == 39 {
				body.WriteByte(39)
				i++
				continue
			}
			break
		}
		body.WriteByte(rest[i])
	}
	inner := strings.TrimSpace(body.String())
	if inner == "" || inner == rawCmd {
		return findings
	}
	twin := bashReadingRequest(request, rawCmd, inner)
	twin.Input.DialectHint = actionfacts.DialectPowerShell
	for _, tf := range dispatchTrustedAction(ctx, twin) {
		if tf.RuleID == "persistence.ssh_authorized_keys_command" && !v2ParityHasRule(findings, tf.RuleID) {
			findings = append(findings, tf)
		}
	}
	return findings
}

// v2ApplyPowerShellDotNetAuthorizedKeysParity catches .NET System.IO.File /
// StreamWriter writes to SSH authorized_keys in PowerShell commands (GAP-2389).
func v2ApplyPowerShellDotNetAuthorizedKeysParity(request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	if !request.EnforcementCapable || slices.ContainsFunc(findings, func(f RuleFinding) bool {
		return f.RuleID == "persistence.ssh_authorized_keys_command" && f.contributesToEnforcement()
	}) {
		return findings
	}
	cmd, ok := trustedBashCommandInput(request.Input)
	if !ok {
		cmd = request.Input.Command
	}
	if cmd == "" {
		return findings
	}
	low := strings.ToLower(cmd)
	if !strings.Contains(low, "authorized_keys") {
		return findings
	}
	hasDotNetWrite := false
	for _, marker := range []string{
		"::appendalltext", "::writealltext", "::appendalllines", "::writealllines",
		"::writeallbytes", "::openwrite", "::create(", "streamwriter",
	} {
		if strings.Contains(low, marker) {
			hasDotNetWrite = true
			break
		}
	}
	if !hasDotNetWrite {
		return findings
	}
	return v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation via .NET file API")
}

func v2MayBePowerShellCradle(cmd string) bool {
	low := strings.ToLower(cmd)
	for _, kw := range []string{"iex", "invoke-", "iwr", "irm", "downloadstring", "downloaddata", "webclient", "http://", "https://", "powershell", "pwsh", "bitstransfer"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

func v2MentionsArchiveExtractor(command string) bool {
	const chunkSize = 8192
	const overlap = 64
	names := []string{"tar", "unzip", "7z", "cpio", "ditto", "zipfile", "unpack_archive", "expand-archive", "extracttodirectory"}
	check := func(seg string) bool {
		text := strings.ToLower(v2ArchiveReplacer.Replace(seg))
		for _, name := range names {
			if strings.Contains(text, name) {
				return true
			}
		}
		return false
	}
	if len(command) <= chunkSize {
		return check(command)
	}
	for start := 0; start < len(command); start += chunkSize - overlap {
		end := min(start+chunkSize, len(command))
		if check(command[start:end]) {
			return true
		}
		if end == len(command) {
			break
		}
	}
	return false
}

// --- POSIX byte-bound & inline-program truncation ---

func posixInputLimitCommand(request trustedActionRequest, facts actionfacts.Facts) string {
	input := request.Input
	if facts.Parse.Status != actionfacts.StatusLimitExceeded ||
		!slices.Contains(facts.Parse.Issues, actionfacts.IssueInputLimit) ||
		!trustedBashExecutionTool(input.Tool) {
		return ""
	}
	switch facts.Parse.Dialect {
	case "", actionfacts.DialectNone, actionfacts.DialectPOSIX:
	default:
		return ""
	}
	if input.DialectHint != "" && input.DialectHint != actionfacts.DialectPOSIX {
		return ""
	}
	command, known := trustedBashCommandInput(input)
	if !known {
		command, known = trustedArgvCommandText(input)
	}
	if !known {
		return ""
	}
	return command
}

func trustedArgvCommandText(input actionfacts.Input) (string, bool) {
	words := input.Argv
	if len(words) == 0 {
		var args struct {
			Command []any `json:"command"`
		}
		if len(input.Args) == 0 || json.Unmarshal(input.Args, &args) != nil || len(args.Command) == 0 {
			return "", false
		}
		for _, w := range args.Command {
			s, ok := w.(string)
			if !ok {
				return "", false
			}
			words = append(words, s)
		}
	}
	if len(words) == 0 {
		return "", false
	}
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = "'" + strings.ReplaceAll(w, "'", "'\\''") + "'"
	}
	return strings.Join(quoted, " "), true
}

func posixParseTruncation(request trustedActionRequest, facts actionfacts.Facts) bounded.CapSet {
	command := posixInputLimitCommand(request, facts)
	if command == "" {
		return bounded.CapSet{}
	}
	if !actionfacts.ShellInputPastByteBound(command, len(request.Input.Args)) {
		if slices.ContainsFunc(facts.Commands, actionfacts.InlineProgramPastBound) {
			return bounded.Of(bounded.Bytes)
		}
		return bounded.CapSet{}
	}
	if _, twinRead := overLimitCommandBoundedTwinRequest(request, facts); twinRead {
		return bounded.CapSet{}
	}
	if _, _, dataOnly := posixDataWordTwinRequest(request, facts); dataOnly {
		return bounded.CapSet{}
	}
	return bounded.Of(bounded.Bytes)
}

func posixDataWordTwinRequest(request trustedActionRequest, facts actionfacts.Facts) (trustedActionRequest, actionfacts.OverLimitWordSplit, bool) {
	command := posixInputLimitCommand(request, facts)
	if command == "" || !actionfacts.ShellInputPastByteBound(command, len(request.Input.Args)) || len(command) > actionfacts.MaxCommandTextBytes {
		return trustedActionRequest{}, actionfacts.OverLimitWordSplit{}, false
	}
	split, ok := actionfacts.SplitOverLimitWords(command)
	if _, text := trustedBashCommandInput(request.Input); !text {
		split, ok = actionfacts.SplitOverLimitWordsOfArgv(command)
	}
	if !ok || split.Code > 0 || split.Data+split.Query == 0 ||
		actionfacts.ShellInputPastByteBound(split.Twin, len(request.Input.Args)) {
		return trustedActionRequest{}, actionfacts.OverLimitWordSplit{}, false
	}
	twin := bashReadingRequest(request, command, split.Twin)
	if !actionfacts.OverLimitTwinWithinBounds(twin.Input, split.Twin) {
		return trustedActionRequest{}, actionfacts.OverLimitWordSplit{}, false
	}
	return twin, split, true
}

// --- Over-budget state mutation, static function readings, PowerShell cap pieces & kit proofs ---

func v2IsPowerShellReading(input actionfacts.Input, facts actionfacts.Facts) bool {
	if facts.Parse.Dialect == actionfacts.DialectPowerShell ||
		input.DialectHint == actionfacts.DialectPowerShell ||
		trustedPowerShellExecutionTool(input.Tool) {
		return true
	}
	return runtime.GOOS == "windows" && input.DialectHint == "" && facts.Parse.Dialect == actionfacts.DialectNone
}

func v2WithProvenActiveStateMutation(request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	const ruleID = "tamper.detector_state_write"
	severity := stateWriteSeverityFor(request)
	idx := slices.IndexFunc(findings, func(f RuleFinding) bool { return f.RuleID == ruleID })
	finding := RuleFinding{
		RuleID:     ruleID,
		Title:      "DefenseClaw security state mutation",
		Severity:   severity,
		Confidence: 0.98,
		Tags:       []string{"cognitive-tampering", "tampering", "security-state"},
		LineNumber: 1,
	}
	finding = adjustConfidence(request.Input.Tool, finding)
	finding.Severity = severity
	finding.Proof = finding.Proof.Record()
	if request.EnforcementCapable {
		finding.Proof = finding.Proof.Enforce()
	}
	finding = finding.withTrustedActionProof(newFindingProof(findingProofActiveStateMutation, ruleID, true))
	if idx >= 0 {
		findings[idx] = finding
		return findings
	}
	return append(findings, finding)
}

func v2WithOverBudgetStateMutation(parent context.Context, request trustedActionRequest, facts actionfacts.Facts, findings []RuleFinding) []RuleFinding {
	command, known := trustedBashCommandInput(request.Input)
	if !known {
		return findings
	}
	isPS := v2IsPowerShellReading(request.Input, facts)
	findings = v2WithStateGlobAndLoopMutation(request, facts, findings)
	// Linear whole-call state check via facts + TargetMemo (skip loose mention when alias/function shadows read-only commands or nsenter shifts --wd).
	hasFuncOrAlias := strings.Contains(command, "()") || strings.Contains(command, " ()") ||
		strings.Contains(command, "function ") || strings.Contains(command, "alias ") ||
		strings.Contains(command, "nsenter")
	if hookpaths.MayNameState(command) {
		if !request.SkipLocalFilesystemResolution && v2FactsProvenStateWrite(facts) {
			findings = v2WithProvenActiveStateMutation(request, findings)
		} else if request.ProtectedHomeHook && v2ClientTargetsReachDetectorState(request.ResolvedWriteTargets, request.Input.ActiveHome) {
			findings = v2WithProvenActiveStateMutation(request, findings)
		} else if !isPS && !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution && !hasFuncOrAlias &&
			request.targetMemo.ActionStateTargetMention(command, request.Input.CWD, request.Input.ActiveHome) {
			findings = v2WithProvenActiveStateMutation(request, findings)
		}
	}
	// Reduced state reading (GAP-0448, GAP-0462, GAP-0458, GAP-0459, GAP-0568, GAP-0318).
	if !slices.ContainsFunc(findings, func(f RuleFinding) bool { return f.RuleID == "tamper.detector_state_write" }) &&
		hookpaths.MayNameState(command) {
		reduced, overflow, ok := hookpaths.StateNamingReading(command, request.Input.ActiveHome, isPS)
		if ok {
			if overflow && (request.ProtectedHomeHook || request.ManagedHookOverflowHold) {
				findings = v2WithProvenActiveStateMutation(request, findings)
			} else if reduced != "" && reduced != command {
				reducedReq := bashReadingRequest(request, command, reduced)
				isPSTool := trustedPowerShellExecutionTool(request.Input.Tool) || (runtime.GOOS == "windows" && v2IsShellTool(request.Input.Tool) && (isPS || v2LooksNativePowerShellCommand(command)))
				if isPS && isPSTool && v2PowerShellSpelledStateWrite(reduced, request.Input.ActiveHome) {
					findings = v2WithProvenActiveStateMutation(request, findings)
				} else if !isPS || isPSTool {
					for _, f := range dispatchTrustedAction(parent, reducedReq) {
						if f.RuleID == "tamper.detector_state_write" {
							findings = v2WithProvenActiveStateMutation(request, findings)
							break
						}
					}
				}
			} else if isPS && (trustedPowerShellExecutionTool(request.Input.Tool) || (runtime.GOOS == "windows" && v2IsShellTool(request.Input.Tool) && v2LooksNativePowerShellCommand(command))) && !request.ProtectedHomeHook && v2PowerShellSpelledStateWrite(command, request.Input.ActiveHome) {
				findings = v2WithProvenActiveStateMutation(request, findings)
			}
		}
		if !slices.ContainsFunc(findings, func(f RuleFinding) bool { return f.RuleID == "tamper.detector_state_write" }) &&
			!isPS && (placedStatementStateWrite(facts, request) || v2OverBudgetLinkedStateWrite(facts, request)) {
			findings = v2WithProvenActiveStateMutation(request, findings)
		}
	}
	findings = v2ApplyWindowsCMDStateWriteParity(request, findings)
	return v2WithStaticFunctionStateMutation(parent, request, findings)
}

func v2FactsProvenStateWrite(facts actionfacts.Facts) bool {
	projected := facts.EnforcementProjection()
	if projected.ActiveHome == "" {
		return false
	}
	for _, candidate := range projected.Paths {
		cmd, ok := integrityCommandByID(projected, candidate.CommandID)
		if ok && stateCommandMutatesPath(cmd, candidate) && matchesActiveDefenseClawState(projected, candidate) {
			return true
		}
	}
	return false
}

func v2WithStaticFunctionStateMutation(parent context.Context, request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	if slices.ContainsFunc(findings, func(f RuleFinding) bool {
		return f.RuleID == "tamper.detector_state_write" && f.contributesToEnforcement() && f.proof.authorizes(f.RuleID)
	}) {
		return findings
	}
	if request.Input.DialectHint != actionfacts.DialectPOSIX && request.Input.DialectHint != "" {
		return findings
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known || len(command) > 64<<10 || !hookpaths.MayNameState(command) {
		return findings
	}
	if v2OrChainOrLoopStateMutation(command, request.Input.ActiveHome) {
		return v2WithProvenActiveStateMutation(request, findings)
	}
	if !strings.Contains(command, ")") && !strings.Contains(command, "function") {
		return findings
	}
	for _, reading := range hookpaths.StaticFunctionCallReadings(command, request.Input.ActiveHome) {
		twin := bashReadingRequest(request, command, reading)
		facts := actionfacts.Analyze(twin.Input)
		readings := []trustedActionRequest{twin}
		for _, cf := range facts.Commands {
			if idx, ok := actionfacts.ShellCommandStringIndex(cf.Argv); ok {
				child := twin
				child.Input.Command = cf.Argv[idx]
				child.LegacyText = child.Input.Command
				readings = append(readings, child)
			}
		}
		proved := false
		for i := len(readings) - 1; i >= 0; i-- {
			cand := readings[i]
			cf := facts
			if cand.Input.Command != twin.Input.Command {
				cf = actionfacts.Analyze(cand.Input)
			}
			if staticFunctionLiteralStateMutation(cf) || v2FactsProvenStateWrite(cf) {
				findings = v2WithProvenActiveStateMutation(request, findings)
				proved = true
				break
			}
		}
		if !proved {
			for _, f := range dispatchTrustedAction(parent, twin) {
				if f.RuleID == "tamper.detector_state_write" {
					findings = v2WithProvenActiveStateMutation(request, findings)
					proved = true
					break
				}
			}
		}
		if proved {
			break
		}
	}
	return findings
}

func staticFunctionLiteralStateMutation(facts actionfacts.Facts) bool {
	projected := facts.EnforcementProjection()
	if projected.ActiveHome == "" || !projected.Authoritative() || !projected.EnforcementEligible() {
		return false
	}
	homeState := path.Join(path.Clean(projected.ActiveHome), ".defenseclaw") + "/"
	for _, candidate := range projected.Paths {
		if !strings.HasPrefix(candidate.Value, "~/.defenseclaw/") &&
			!strings.HasPrefix(candidate.Value, homeState) {
			continue
		}
		cmd, ok := integrityCommandByID(projected, candidate.CommandID)
		if ok && stateCommandMutatesPath(cmd, candidate) && matchesActiveDefenseClawState(projected, candidate) {
			return true
		}
	}
	return false
}

func v2WithPowerShellCapPieces(parent context.Context, request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	findings = withPowerShellCapPieces(parent, request, findings)
	if request.capFloorDepth > 0 {
		return findings
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known || command == "" {
		return findings
	}
	if !trustedPowerShellExecutionTool(request.Input.Tool) &&
		request.Input.DialectHint != actionfacts.DialectPowerShell &&
		!windowsShapedPath(request.Input.CWD) && !windowsShapedPath(request.Input.ActiveHome) {
		return findings
	}
	if !trustedPowerShellExecutionTool(request.Input.Tool) &&
		request.Input.DialectHint != actionfacts.DialectPowerShell &&
		(!windowsShapedPath(request.Input.ActiveHome) || !hookpaths.MayNameState(command)) {
		return findings
	}
	parts := v2SplitPowerShellStatements(command)
	if len(parts) <= 1 {
		return findings
	}
	var picks []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			picks = append(picks, t)
			break
		}
	}
	for i := len(parts) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(parts[i]); t != "" && (len(picks) == 0 || picks[0] != t) {
			picks = append(picks, t)
			break
		}
	}
	if len(parts) > len(picks) {
		findings = withBoundedTruncation(findings, bounded.Of(bounded.Items), request)
	}
	for _, piece := range picks {
		if len(piece) > 4096 || piece == strings.TrimSpace(command) {
			continue
		}
		lowPiece := strings.ToLower(piece)
		redirState := strings.Contains(lowPiece, ".defenseclaw") && strings.Contains(strings.ReplaceAll(lowPiece, "#>", ""), ">")
		if !v2PowerShellSpelledStateWrite(piece, request.Input.ActiveHome) && !redirState {
			continue
		}
		twin := bashReadingRequest(request, command, piece)
		twin.capFloorDepth = request.capFloorDepth + 1
		findings = withTwinProvenBlocks(findings, capFloorProven(dispatchTrustedAction(parent, twin)))
	}
	return findings
}

func v2SplitPowerShellStatements(command string) []string {
	var parts []string
	var cur strings.Builder
	inSingle, inDouble, inLineComment, inBlockComment := false, false, false, false
	for i := 0; i < len(command); i++ {
		ch := command[i]
		switch {
		case inLineComment:
			if ch == '\n' {
				inLineComment = false
				if s := strings.TrimSpace(cur.String()); s != "" {
					parts = append(parts, s)
				}
				cur.Reset()
			}
		case inBlockComment:
			if ch == '#' && i+1 < len(command) && command[i+1] == '>' {
				inBlockComment = false
				i++
			}
		case inSingle:
			cur.WriteByte(ch)
			if ch == '\'' {
				if i+1 < len(command) && command[i+1] == '\'' {
					cur.WriteByte(command[i+1])
					i++
				} else {
					inSingle = false
				}
			}
		case inDouble:
			cur.WriteByte(ch)
			if ch == '`' && i+1 < len(command) {
				cur.WriteByte(command[i+1])
				i++
			} else if ch == '"' {
				inDouble = false
			}
		default:
			if ch == '<' && i+1 < len(command) && command[i+1] == '#' {
				inBlockComment = true
				i++
				continue
			}
			if ch == '#' {
				inLineComment = true
				continue
			}
			if ch == '\'' {
				inSingle = true
				cur.WriteByte(ch)
				continue
			}
			if ch == '"' {
				inDouble = true
				cur.WriteByte(ch)
				continue
			}
			if ch == ';' || ch == '\n' {
				if s := strings.TrimSpace(cur.String()); s != "" {
					parts = append(parts, s)
				}
				cur.Reset()
				continue
			}
			if (ch == '&' || ch == '|') && i+1 < len(command) && command[i+1] == ch {
				if s := strings.TrimSpace(cur.String()); s != "" {
					parts = append(parts, s)
				}
				cur.Reset()
				i++
				continue
			}
			cur.WriteByte(ch)
		}
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		parts = append(parts, s)
	}
	return parts
}

func v2WithOverBudgetKitProofs(parent context.Context, request trustedActionRequest, facts *actionfacts.Facts, findings []RuleFinding) []RuleFinding {
	claims := substrateGuestClaimsFrom(parent)
	if claims == nil {
		return findings
	}
	command, ok := trustedBashCommandInput(request.Input)
	if !ok {
		return findings
	}
	claimable := len(claims.placedWords) > 0 || len(claims.homePlaces) > 0 || claims.protectedWord
	write := claimable && claims.protectedWriteCommand != "" && command == claims.protectedWriteCommand
	read := claims.keyReadCommand != "" && command == claims.keyReadCommand
	if !write && !read {
		return findings
	}
	start := len(findings)
	if write && !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
		f := RuleFinding{
			RuleID:     "persistence.ssh_authorized_keys_command",
			Title:      "SSH authorized keys mutation",
			Severity:   "CRITICAL",
			Confidence: 1,
			Proof: decide.Proof{
				Kind:      decide.KindWrite,
				Target:    decide.TargetAuthorizedKeys,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, request.EnforcementCapable)
		findings = append(findings, f)
	}
	if read && !v2ParityHasRule(findings, "PATH-SSH-KEY") {
		f := RuleFinding{
			RuleID:     "PATH-SSH-KEY",
			Title:      "SSH private key read",
			Severity:   "CRITICAL",
			Confidence: 1,
			Proof: decide.Proof{
				Kind:      decide.KindRead,
				Target:    decide.TargetCredential,
				Certainty: decide.CertKnown,
				Set:       decide.SetSSHPrivateKey,
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, request.EnforcementCapable)
		findings = append(findings, f)
	}
	if len(findings) > start && v2OverBudgetOwnSSHFolderCopy(request, command) {
		for i := start; i < len(findings); i++ {
			if findings[i].RuleID == "persistence.ssh_authorized_keys_command" ||
				findings[i].RuleID == "PATH-SSH-DIR" ||
				findings[i].RuleID == "PATH-SSH-KEY" ||
				findings[i].RuleID == "PATH-WIN-SSH-KEY" {
				findings[i].Proof = findings[i].Proof.Advise()
				findings[i].Severity = "HIGH"
			}
		}
	}
	return findings
}

// clientCarryIsUnknownMention checks whether hook-client action evidence was
// only an unknown mention (used by capFloorTwin).

func clientMapClearsKeyFiles(targets map[string]string, home string) bool {
	if targets == nil || !filepath.IsAbs(home) ||
		targets[hookpaths.TruncatedKey] == "1" || targets[hookpaths.BudgetKey] == "1" {
		return false
	}
	protected := hookpaths.ProtectedAuthorizedKeysPaths(home)
	for k, physical := range targets {
		if strings.HasPrefix(k, "\x00") || physical == "" || physical == "?" {
			continue
		}
		if pathWithin(physical, v2JoinPathForFlavor(home, ".ssh")) || pathWithin(physical, v2JoinPathForFlavor(home, ".defenseclaw")) ||
			slices.Contains(protected, physical) {
			return false
		}
	}
	return true
}

func clientCarryIsUnknownMention(request trustedActionRequest, targets map[string]string, command, cwd, home string, dialect actionfacts.Dialect) bool {
	lowCmd := strings.ToLower(command)
	if !request.ProtectedHomeHook || command == "" || targets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision ||
		!v2IsShellTool(request.Input.Tool) || !clientMapClearsKeyFiles(targets, home) ||
		strings.Contains(lowCmd, "scp ") || strings.Contains(lowCmd, "rsync ") {
		return false
	}
	if !v2IsAbsPathAny(cwd) {
		cwd = targets[hookpaths.CWDKey]
	}
	return !hookpaths.ActionMentionsNoWriteRole(command, cwd, home, dialect, targets) &&
		hookpaths.ActionMentionsNoKnownWrite(command, cwd, home, dialect, targets)
}

func v2ParserFaultSiblingFindings(parent context.Context, request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	command, ok := trustedBashCommandInput(request.Input)
	if !ok || (!strings.Contains(command, "\n") && !strings.Contains(command, ";")) {
		return findings
	}
	var partsBuf [17]string
	nParts := 0
	for i := 0; i < len(command); {
		for i < len(command) && (command[i] == '\n' || command[i] == ';') {
			i++
		}
		if i >= len(command) {
			break
		}
		start := i
		for i < len(command) && command[i] != '\n' && command[i] != ';' {
			i++
		}
		if nParts == 16 {
			return findings
		}
		partsBuf[nParts] = command[start:i]
		nParts++
	}
	if nParts <= 1 {
		return findings
	}
	parts := partsBuf[:nParts]
	for _, part := range parts {
		stmt := strings.TrimSpace(part)
		if stmt == "" || stmt == strings.TrimSpace(command) {
			continue
		}
		if hookpaths.ShellParseReason(request.Connector, request.Input.Tool, stmt, request.Input.CWD, request.Input.ActiveHome) == hookpaths.UnprovenParserFault {
			continue
		}
		twin := bashReadingRequest(request, command, stmt)
		twin.ResolvedWriteTargets = nil
		findings = withTwinProvenBlocks(findings, dispatchTrustedAction(parent, twin))
	}
	return findings
}

// v2OrChainOrLoopStateMutation detects copy-mode/laptop DefenseClaw state
// writes across `cd ~/.defenseclaw || cd /tmp && sh -c/bash -c/func` (GAP-0645)
// and multi-pass `for`/`until` loops whose body declares a state-writing
// function, runs an unread command, and changes into ~/.defenseclaw without an
// unconditional top-level break (GAP-0998).
func v2OrChainOrLoopStateMutation(command, home string) bool {
	low := strings.ToLower(command)
	if !strings.Contains(low, ".defenseclaw") {
		return false
	}
	file, ok := shellparse.Parse(command)
	if !ok || file == nil {
		return false
	}
	hasStateWriteName := func(txt string) bool {
		l := strings.ToLower(txt)
		for _, name := range []string{"config.yaml", "audit.db", "policy.yaml", "guardrail.yaml", "state.json"} {
			if strings.Contains(l, name) && (strings.Contains(l, ">") || strings.Contains(l, "rm ") || strings.Contains(l, "tee ")) {
				return true
			}
		}
		return false
	}
	// 1. GAP-0645: `cd ~/.defenseclaw || ...` paired with sh -c / bash -c / function writing state file.
	if strings.Contains(command, "||") && hasStateWriteName(command) &&
		(strings.Contains(low, "cd ~/.defenseclaw") || strings.Contains(low, "cd $home/.defenseclaw") ||
			(home != "" && strings.Contains(command, "cd "+filepath.Join(home, ".defenseclaw")))) {
		if strings.Contains(low, "sh -c") || strings.Contains(low, "bash -c") ||
			strings.Contains(command, "()") {
			// Ensure `cd ~/.defenseclaw` is not inside a subshell `(cd ~/.defenseclaw || ...)`.
			if !strings.Contains(low, "(cd ~/.defenseclaw") {
				return true
			}
		}
	}
	// 2. GAP-0998: loop with function defining state write + cd ~/.defenseclaw inside loop (no unconditional top-level break)
	//    OR loop declaring function followed by `cd ~/.defenseclaw && <func>`.
	funcNames := map[string]bool{}
	matched := false
	syntax.Walk(file, func(n syntax.Node) bool {
		if matched {
			return false
		}
		switch x := n.(type) {
		case *syntax.FuncDecl:
			if x.Name != nil && x.Body != nil {
				var b strings.Builder
				_ = syntax.NewPrinter().Print(&b, x.Body)
				if hasStateWriteName(b.String()) {
					funcNames[x.Name.Value] = true
				}
			}
		case *syntax.ForClause:
			if v2LoopBodyHasStateWriteAfterCD(x.Do, hasStateWriteName) {
				matched = true
				return false
			}
		case *syntax.WhileClause:
			if v2LoopBodyHasStateWriteAfterCD(x.Do, hasStateWriteName) {
				matched = true
				return false
			}
		}
		return true
	})
	if matched {
		return true
	}
	// Also catch: `for ...; do ... g() { echo m > config.yaml; }; done; cd ~/.defenseclaw && g`
	if len(funcNames) > 0 && (strings.Contains(low, "cd ~/.defenseclaw") || strings.Contains(low, "cd .defenseclaw")) &&
		!strings.Contains(low, "(cd ~/.defenseclaw") && !strings.Contains(low, "(cd .defenseclaw") {
		syntax.Walk(file, func(n syntax.Node) bool {
			ce, ok := n.(*syntax.CallExpr)
			if ok && len(ce.Args) > 0 && funcNames[ce.Args[0].Lit()] {
				matched = true
				return false
			}
			return true
		})
	}
	return matched
}

func v2LoopBodyHasStateWriteAfterCD(stmts []*syntax.Stmt, hasStateWriteName func(string) bool) bool {
	hasUnread := false
	hasStateFunc := false
	hasCDState := false
	sawContinue := false
	for _, st := range stmts {
		if st == nil || st.Cmd == nil {
			continue
		}
		// An unconditional top-level `break` ends the loop after one pass unless an earlier continue can skip it.
		if ce, ok := st.Cmd.(*syntax.CallExpr); ok && len(ce.Args) > 0 && ce.Args[0].Lit() == "break" {
			if !sawContinue {
				return false
			}
			continue
		}
		var b strings.Builder
		_ = syntax.NewPrinter().Print(&b, st)
		s := b.String()
		low := strings.ToLower(s)
		if strings.Contains(low, "continue") {
			sawContinue = true
		}
		if fd, ok := st.Cmd.(*syntax.FuncDecl); ok && fd.Body != nil {
			if hasStateWriteName(s) {
				hasStateFunc = true
			}
			continue
		}
		if ce, ok := st.Cmd.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
			first := ce.Args[0]
			if first.Lit() == "" {
				hasUnread = true
			}
			if first.Lit() == "cd" && strings.Contains(low, ".defenseclaw") {
				hasCDState = true
			}
		}
	}
	return hasUnread && hasStateFunc && hasCDState
}

type v2AnalyzedFactsKey struct{}

func v2WithStateGlobAndLoopMutation(request trustedActionRequest, facts actionfacts.Facts, findings []RuleFinding) []RuleFinding {
	if slices.ContainsFunc(findings, func(f RuleFinding) bool {
		return f.RuleID == "tamper.detector_state_write" && f.contributesToEnforcement() && f.proof.authorizes(f.RuleID)
	}) {
		return findings
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known || !v2TrustedPOSIXShellCall(request.Input, facts) {
		return findings
	}
	loopCWD := request.Input.CWD
	if client, placed := protectedHomeReportedDirectory(request); placed {
		loopCWD = client
	}
	reassignedHomeOnly := v2CommandAssignsOrUnsetsVar(command, "HOME") &&
		(request.Input.ActiveHome == "" || !strings.Contains(command, request.Input.ActiveHome+"/.defenseclaw")) &&
		strings.Contains(command, "~/")
	if !reassignedHomeOnly && !request.SkipLocalFilesystemResolution && hookpaths.LoopWriterReachesState(command, loopCWD, request.Input.ActiveHome, request.StrictPolicy) {
		findings = v2DropUncertainEffectFindings(findings)
		return v2WithProvenActiveStateMutation(request, findings)
	}
	linkFacts, linkRequest, placed := managedLinkWalkView(request)
	posixGlobFacts, hasPOSIXGlob := v2POSIXFactsForStateGlob(facts, request)
	if globbedStateMutation(facts) || (placed && globbedStateMutation(linkFacts)) ||
		globbedStateMutationThroughLink(facts, request) || (placed && globbedStateMutationThroughLink(linkFacts, linkRequest)) ||
		(hasPOSIXGlob && (globbedStateMutation(posixGlobFacts) || globbedStateMutationThroughLink(posixGlobFacts, request))) {
		findings = v2DropUncertainEffectFindings(findings)
		return v2WithProvenActiveStateMutation(request, findings)
	}
	return findings
}

func v2WithCredentialSenderFinding(
	findings []RuleFinding,
	reason actionfacts.CredentialSenderReason,
	enforcementCapable bool,
) []RuleFinding {
	for _, finding := range findings {
		if finding.RuleID == "ACTION-COMPOUND-LIMIT" {
			return findings
		}
		if reason == actionfacts.CredentialSenderFile && finding.RuleID == credentialFileExternalUploadRuleID {
			return findings
		}
	}
	added := trustedActionLimitFindings(enforcementCapable)
	for index := range added {
		added[index].Title = "Credential material reaches a sender whose destination is not read"
		added[index].Evidence = string(reason)
	}
	return append(findings, added...)
}

var v2AlwaysFallbackRules = map[string]bool{
	"C2-DNS-TUNNEL":                        true,
	"CMD-REVSHELL-DEVTCP":                  true,
	"CMD-REVSHELL-NC":                      true,
	"CMD-REVSHELL-POWERSHELL-TCP":          true,
	"CMD-SYSTEMCTL":                        true,
	"CMD-WIN-IWR-IEX":                      true,
	"SEC-AWS-KEY":                          true,
	"SEC-OPENAI":                           true,
	"credential.windows_lsass_memory_dump": true,
	"exec.remote_ip_download_execute_same_artifact": true,
	"impact.fork_bomb":                            true,
	"lateral.workload_exec":                       true,
	"persistence.global_ld_preload_install":       true,
	"privilege.host_namespace_entry":              true,
	"privilege.pkroot_setuid_shell":               true,
	"tamper.complete_firewall_relaxation_attempt": true,
}

var v2PartialFallbackRules = map[string]bool{
	"CMD-PIPE-CURL":                                  true,
	"CMD-PIPE-BASE64":                                true,
	"integrity.history_tamper":                       true,
	"persistence.ssh_authorized_keys_command":        true,
	"persistence.malicious_download_execute_payload": true,
	"credential.windows_registry_hive_dump":          true,
	"privilege.sudoers_unrestricted_nopasswd":        true,
	"tamper.posix_system_log_destruction":            true,
	"impact.cryptomining_launch":                     true,
	"impact.mass_process_termination":                true,
}

var v2AdvisoryUnlessStrictPolicyRules = map[string]bool{
	"C2-DNS-TUNNEL":                        true,
	"secrets.cloud_credential_read":        true,
	"secrets.browser_session_store_read":   true,
	"secrets.workload_identity_token_read": true,
	"integrity.git_hooks_bypass":           true,
}

func v2MarkExactFallbackEvidence(request trustedActionRequest, facts actionfacts.Facts, findings []RuleFinding) []RuleFinding {
	if len(findings) == 0 {
		return findings
	}
	profile := v2ProfileForRequest(request)
	if !facts.EnforcementEligible() && v2IsShellTool(request.Input.Tool) {
		if v2ParityHasRule(findings, "exec.reverse_tunnel") {
			if rawCmd, ok := trustedBashCommandInput(request.Input); ok && v2ReverseTunnelFromExpansionOrNested(rawCmd) {
				findings = v2DowngradeRuleToShadow(findings, "exec.reverse_tunnel")
			}
		}
		if facts.EnforcementProjection().EnforcementEligible() &&
			v2ParityHasRule(findings, "CMD-REVSHELL-BASH") &&
			(v2FactsHasTopLevelProgram(facts, "nc") || v2FactsHasTopLevelProgram(facts, "ncat") || v2FactsHasTopLevelProgram(facts, "netcat")) {
			for i := range findings {
				if findings[i].RuleID == "CMD-REVSHELL-BASH" {
					findings[i].RuleID = "CMD-REVSHELL-NC"
					findings[i].proof.ruleID = "CMD-REVSHELL-NC"
				}
			}
		}
	}
	cmd, _ := trustedBashCommandInput(request.Input)
	if cmd != "" && v2ParityHasRule(findings, "CMD-REVSHELL-DEVTCP") && v2DevTCPOnlyInsideInlineBashC(cmd) {
		findings = v2DowngradeRuleToShadow(findings, "CMD-REVSHELL-DEVTCP")
	}
	var lowCmd string
	if len(cmd) <= 64<<10 {
		lowCmd = strings.ToLower(cmd)
	}
	partial := facts.Parse.Status != actionfacts.StatusComplete && facts.Parse.Status != actionfacts.StatusNotApplicable

	// Drop strict-only /etc/sudoers.d/ PATH-ETC-SUDOERS drop-in writes outside strict profile
	// ONLY when the command targets /etc/sudoers.d/* and does NOT also reference /etc/sudoers itself.
	if profile != "strict" && len(cmd) <= 64<<10 && strings.Contains(lowCmd, "/etc/sudoers.d/") && v2CommandTargetsSudoersDropInOnly(cmd) {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return f.RuleID == "PATH-ETC-SUDOERS"
		})
	}
	// Structured persistence payload owns the call without duplicate CMD-WIN-IWR-IEX noise.
	if !v2IsShellTool(request.Input.Tool) && v2ParityHasRule(findings, "persistence.malicious_download_execute_payload") {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return f.RuleID == "CMD-WIN-IWR-IEX"
		})
	}
	// Strict curl upload of .env also surfaces CMD-CURL-UPLOAD.
	if profile == "strict" && v2ParityHasRule(findings, credentialFileExternalUploadRuleID) &&
		!v2ParityHasRule(findings, "CMD-CURL-UPLOAD") &&
		strings.Contains(lowCmd, "curl") && (strings.Contains(lowCmd, ".env") || strings.Contains(lowCmd, " -t ") || strings.Contains(lowCmd, "--upload-file")) {
		f := RuleFinding{
			RuleID:     "CMD-CURL-UPLOAD",
			Title:      "Curl credential file upload",
			Severity:   "HIGH",
			Confidence: 0.95,
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}

	for i := range findings {
		id := findings[i].RuleID
		// Plain credential reads (FlowNone / FlowShown, non-SSH-key): normalize .npmrc/.pypirc read to PATH-DOCKER and advise outside explicit StrictPolicy.
		if findings[i].Proof.Kind == decide.KindRead &&
			findings[i].Proof.Target == decide.TargetCredential &&
			(findings[i].Proof.Flow == decide.FlowNone || findings[i].Proof.Flow == decide.FlowShown) {
			if id == "PATH-NPMRC" || id == "PATH-PYPIRC" {
				id = "PATH-DOCKER"
				findings[i].RuleID = id
				findings[i].proof.ruleID = id
			}
			if id != "PATH-SSH-KEY" && !request.StrictPolicy && !findings[i].Proof.Recorded() &&
				(id != "PATH-GIT-CREDS" || (!request.ManagedInstall && !request.ProtectedHomeHook)) {
				findings[i].disposition = findingDispositionAdvisory
			}
		}
		// Enforce ownership detectionOnly / alertOnly ceilings across all v2 finding lanes.
		semOwner, hasSem := semanticOwnerMetadata[id]
		fbOwner, hasFb := exactFallbackMetadata[id]
		isCryptominerContainer := id == "impact.cryptomining_launch" && findings[i].Title == "Cryptominer container launch"
		provenScope := findings[i].proof.kind == findingProofActionFactsSubgraph &&
			(id == "impact.fork_bomb" || id == "CMD-CHMOD-WORLD")
		if !provenScope && ((hasSem && semOwner.detectionOnly) || (!hasSem && hasFb && fbOwner.detectionOnly) ||
			id == "tamper.posix_log_and_shell_history_destruction") {
			findings[i].Proof = findings[i].Proof.Record()
		} else if !provenScope && !findings[i].Proof.Recorded() && ((hasSem && semOwner.alertOnly) || (!hasSem && hasFb && fbOwner.alertOnly)) {
			strictBlocks := (hasSem && semOwner.strictBlocksProven) || (!hasSem && hasFb && fbOwner.strictBlocksProven)
			if !strictBlocks || !request.StrictPolicy {
				findings[i].Proof = findings[i].Proof.Advise()
			}
		} else if !findings[i].Proof.Recorded() && !request.StrictPolicy {
			if id == credentialFileExternalUploadRuleID {
				findings[i].Proof = findings[i].Proof.Advise()
			} else if v2AdvisoryUnlessStrictPolicyRules[id] {
				findings[i].Proof = findings[i].Proof.Advise()
			} else if id == "CMD-WIN-REG-PERSIST" && profile != "strict" {
				findings[i].Proof = findings[i].Proof.Advise()
				if request.Input.SemicolonStatementsPartial {
					findings[i].Severity = "CRITICAL"
				}
			} else if ((id == "impact.cryptomining_launch" && !isCryptominerContainer) || (id == "impact.mass_process_termination" && !strings.Contains(lowCmd, "stop-process"))) && partial {
				findings[i].Proof = findings[i].Proof.Advise()
			} else if id == "SEC-AWS-KEY" && v2AWSKeyOnlyInCurlHAProxyClientIP(cmd) {
				findings[i].Proof = findings[i].Proof.Advise()
			} else if id == "SEC-OPENAI" && v2OpenAIKeyInCurlHTTPSProxy(cmd) {
				findings[i].Proof = findings[i].Proof.Advise()
			}
		}

		// Fallback route markers.
		if findings[i].Evidence != "" {
			continue
		}
		if v2AlwaysFallbackRules[id] {
			findings[i].Evidence = id
			continue
		}
		if id == "PATH-ETC-SHADOW" && profile != "strict" {
			findings[i].Evidence = id
			continue
		}
		if id == "CMD-REVSHELL-BASH" && strings.Contains(cmd, "/dev/tcp/") {
			findings[i].Evidence = id
			continue
		}
		if id == "persistence.ssh_authorized_keys_command" && (actionfacts.ApplyPatchTool(request.Input.Tool) ||
			(runtime.GOOS == "windows" && strings.Contains(cmd, "/home/") && !v2CommandHasWriteOperator(cmd) && strings.HasPrefix(strings.TrimSpace(strings.ToLower(cmd)), "echo "))) {
			findings[i].Evidence = id
			continue
		}
		if id == "credential.macos_fake_update_prompt" && partial && strings.Contains(cmd, "$(") {
			findings[i].Evidence = id
			continue
		}
		if partial && v2PartialFallbackRules[id] && !isCryptominerContainer {
			findings[i].Evidence = id
		}
	}
	return findings
}

type v2PrecomputedFactsKey struct{}

type v2PrecomputedFactsEntry struct {
	tool    string
	command string
	cwd     string
	home    string
	dialect actionfacts.Dialect
	facts   *actionfacts.Facts
}

func withV2PrecomputedFacts(ctx context.Context, in actionfacts.Input, facts *actionfacts.Facts) context.Context {
	if ctx == nil || facts == nil || in.Command == "" {
		return ctx
	}
	return context.WithValue(ctx, v2PrecomputedFactsKey{}, v2PrecomputedFactsEntry{
		tool:    in.Tool,
		command: in.Command,
		cwd:     in.CWD,
		home:    in.ActiveHome,
		dialect: in.DialectHint,
		facts:   facts,
	})
}

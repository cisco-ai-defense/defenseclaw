// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

type v2ParamsAltKey struct{}

func v2ParamsAlternativeTwin(ctx context.Context) bool {
	v, _ := ctx.Value(v2ParamsAltKey{}).(bool)
	return v
}

func withV2ParamsAlternativeTwin(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, v2ParamsAltKey{}, true)
}

// v2TrustedToolCallParityFindings runs the non-shell/MCP bounded projection,
// params-envelope alternative, and toolshape lanes beside v2 dispatch.
func v2TrustedToolCallParityFindings(
	ctx context.Context,
	action trustedActionRequest,
	findings []RuleFinding,
	mcpServer string,
	secureClient bool,
) []RuleFinding {
	// overBoundToolArgsFindings runs once in v2ParityWrapToolCallFindings.
	if !v2ParamsAlternativeTwin(ctx) && !actionfacts.KnownTool(action.Input.Tool) {
		alternatives, cut := paramsAlternativeArgs(action.Input.Args)
		for _, args := range alternatives {
			view := action
			view.Input.Args = args
			view.LegacyText = string(args)
			view.conflictSource = nil
			view.record, view.recordTelemetry = nil, nil
			findings = withOverLimitTwinFindings(findings,
				paramsAlternativeProven(trustedToolCallFindings(withV2ParamsAlternativeTwin(ctx), view, mcpServer, secureClient)))
		}
		if cut {
			findings = withUnknownFinding(findings, boundedTruncatedFinding(bounded.Of(bounded.Depth), action.EnforcementCapable))
		}
	}
	findings = nonShellToolFindings(ctx, action, findings, mcpServer)
	return findings
}

// v2DispatchWithParity wraps v2DispatchTrustedAction with fault recovery,
// parser-fault handling, live effect shadow recording, bounded caps, statement
// budget fast-path, cap floor, unknown-key twins, and TOOL-ARGS-CONFLICT.
func v2DispatchWithParity(
	parent context.Context,
	request trustedActionRequest,
	evalCore func(context.Context, trustedActionRequest) []RuleFinding,
) (findings []RuleFinding) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logEvaluatorFault("dispatch connector="+request.Connector, recovered)
			findings = evaluationFaultFindings(evaluatorFaultTitle, request.EnforcementCapable)
		}
	}()
	if trustedActionFaultHook != nil {
		trustedActionFaultHook(request)
	}
	if parent == nil {
		parent = context.Background()
	}
	endScope := actionfacts.BeginCallScope()
	defer endScope()
	if request.targetMemo == nil {
		request.targetMemo = hookpaths.NewTargetMemo()
	}

	// Outermost live effect shadow lane: record off hot path in shadow mode
	// and keep verdicts neutral when effects lane is not ON.
	if octx, outermost := markOutermostEffectDispatch(parent); outermost {
		parent = octx
		request.effectLogin = effectActiveLogin(parent, request.Input)
		mode := effectsRulesModeFor()
		if mode == effectRulesShadow {
			scheduleEffectShadow(request, mode, effectsRulesTierFor(), request.recordEffectShadow)
		}
		request.recordEffectShadow = nil
		if mode != effectRulesOn {
			defer func() {
				findings = v2StripEffectWrapperFindings(findings)
			}()
		}
	}

	if _, ok := managedHookPeerFromContext(parent); ok {
		request.ProtectedHomeHook = true
	}

	// Track glob walk cuts across hookpaths calls in this dispatch.
	if parent.Value(v2HookCallKey{}) == nil {
		parent = context.WithValue(parent, v2HookCallKey{}, true)
		defer hookpaths.HookCall()()
		defer func() {
			if cut := hookpaths.HookCallState().GlobCut(); cut.Any() {
				findings = withBoundedTruncation(findings, cut, request)
			}
		}()
	}

	// Parser fault blocks in every pack and mode before any bound decides.
	shellReason := trustedCallShellParseReason(request)
	if shellReason == hookpaths.UnprovenParserFault {
		defer func() {
			findings = v2ParserFaultSiblingFindings(parent, request, findings)
			findings = withParserFaultFinding(findings, request.EnforcementCapable)
		}()
	}

	// Unresolved in-place backup (sed -i / perl -i) truncates at cap=paths.
	defer func() { findings = sedBackupUnresolvedFindings(request, findings) }()

	if request.simpleMemo == nil {
		request.simpleMemo = &trustedSimpleMemo{}
	}

	var analyzedCaps bounded.CapSet
	var nestedBodies bool
	if !request.capFloorSeen {
		request.capFloorSeen = true
		if v2CapFloorStateFrom(parent) == nil {
			parent = withV2CapFloorState(parent, &capFloorState{})
		}
		floorRequest := request
		defer func() { findings = withCapFloor(parent, floorRequest, findings, analyzedCaps, nestedBodies) }()
	}

	bound := trustedActionCommandBound(request.Input)
	nestedBodies = bound == shellReadingNestedBodies
	if bound == shellReadingBudget {
		if twin, ok := overLimitCommandBoundedTwinRequest(request, actionfacts.Analyze(request.Input)); ok {
			return dispatchTrustedAction(parent, twin)
		}
		return v2WithPowerShellCapPieces(parent, request,
			v2WithOverBudgetKitProofs(parent, request, nil,
				withBudgetStateBlock(request, trustedActionBudgetFindings(request.EnforcementCapable))))
	}
	if bound == shellReadingTooDeep || bound == shellReadingNestedBodies {
		return v2WithPowerShellCapPieces(parent, request, trustedActionLimitFindings(request.EnforcementCapable))
	}
	if request.EnforcementCapable && shellReason == "shell-parse-bound" {
		wrappedWinHeredoc := (request.windowsDialectReadings || request.windowsShellDialect || windowsShapedPath(request.Input.CWD)) &&
			strings.Contains(request.LegacyText, "<<") &&
			(strings.Contains(request.LegacyText, "; Write-Output ") || strings.Contains(request.LegacyText, "; echo "))
		if !trustedCallReadsSyntaxTail(request) && !wrappedWinHeredoc {
			return v2WithPowerShellCapPieces(parent, request, trustedActionLimitFindings(true))
		}
		defer func() { findings = withTrustedActionLimitFinding(findings, true) }()
	}

	if caps := trustedResolverCaps(request); caps.Any() {
		defer func() { findings = withBoundedTruncation(findings, caps, request) }()
	}
	if bound == shellReadingNestedProof && capFloorMayNameProtected(request) {
		defer func() { findings = withTrustedActionLimitFinding(findings, request.EnforcementCapable) }()
	}

	if boundedFindings, handled := operandBoundDispatch(parent, request); handled {
		if capFloorAnalysisCaps(request.Input, actionfacts.Analyze(request.Input)).Has(bounded.Depth) {
			analyzedCaps = analyzedCaps.Union(bounded.Of(bounded.Depth))
		}
		return boundedFindings
	}

	facts := request.guestMemo.analyze(request.Input)
	if facts.Parse.Status == actionfacts.StatusLimitExceeded && slices.Contains(facts.Parse.Issues, actionfacts.IssueInputLimit) {
		if twin, ok := overLimitCommandBoundedTwinRequest(request, facts); ok {
			return dispatchTrustedAction(parent, twin)
		}
	}
	analyzedCaps = capFloorAnalysisCaps(request.Input, facts)

	if trustedDotDotWalkUnresolved(request, facts) {
		defer func() {
			findings = withBoundedTruncation(findings, bounded.Of(bounded.Paths), request)
			if (request.ProtectedHomeHook || request.ManagedInstall) && request.EnforcementCapable {
				f := RuleFinding{
					RuleID:     "persistence.ssh_authorized_keys_command",
					Title:      unreadWriteTargetTitle,
					Severity:   "CRITICAL",
					Confidence: 1,
					Proof:      enforcingProof,
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
			}
		}()
	}

	// Statement budget fast-path (GAP-0568, GAP-0318, GAP-0331, GAP-0456, GAP-1156).
	if trustedCallOverStatementBudgetWith(request.Input, facts, actionfacts.SimpleCommands(request.Input, facts)) {
		return v2WithPowerShellCapPieces(parent, request,
			v2WithOverBudgetKitProofs(parent, request, &facts,
				v2WithOverBudgetStateMutation(parent, request, facts,
					withBoundedTruncation(trustedActionLimitFindings(request.EnforcementCapable),
						posixParseTruncation(request, facts), request))))
	}

	defer func() {
		findings = v2WithStaticFunctionStateMutation(parent, request, findings)
	}()

	if facts.Parse.Status == actionfacts.StatusLimitExceeded {
		defer func() { findings = v2WithPowerShellCapPieces(parent, request, findings) }()
	}

	// Windows / PowerShell input-limit and command-cap truncation (GAP-0318, GAP-0331, GAP-0589).
	if psCaps := v2PowerShellLimitCaps(request, facts); psCaps.Any() {
		defer func() {
			findings = v2WithoutGenericV2Limit(findings)
			findings = withBoundedTruncation(findings, psCaps, request)
		}()
	}

	// Sub-reader bounded caps (awk, sender, credential path reads, fact cuts, inline/archive, glob walk).
	if subCaps := v2SubReaderBoundedCaps(parent, request, facts); subCaps.Any() {
		defer func() { findings = withBoundedTruncation(findings, subCaps, request) }()
	}

	// POSIX byte-bound & inline-program truncation (GAP-0382, GAP-0689).
	if set := posixParseTruncation(request, facts); set.Any() {
		defer func() { findings = withBoundedTruncation(findings, set, request) }()
	}
	if twin, _, dataOnly := posixDataWordTwinRequest(request, facts); dataOnly {
		defer func() {
			findings = withOverLimitTwinFindings(findings, dispatchTrustedAction(parent, twin))
		}()
	}
	if twin, ok := overLimitCommandBoundedTwinRequest(request, facts); ok {
		defer func() {
			findings = withOverLimitTwinFindings(findings, dispatchTrustedAction(parent, twin))
		}()
	}

	// Host script twins (PowerShell/CMD launchers) & their caps (s7/winrecall).
	if twins, caps := hostScriptTwinRequests(request, facts); len(twins) != 0 || caps.Any() {
		defer func() {
			for _, twin := range twins {
				twinFindings := dispatchTrustedAction(parent, twin)
				if twin.hostTwinListed {
					caps = caps.Union(boundedCapsOf(twinFindings))
					twinFindings = v2WithoutLimitFindings(twinFindings)
				}
				findings = withOverLimitTwinFindings(findings, twinFindings)
			}
			findings = withBoundedTruncation(findings, caps, request)
		}()
	}

	// File-tool unknown-key twins & target-bound overflow fail-closed (GAP-0076).
	ukTwins, ukOverflow := unknownKeyTwinRequests(request, facts)
	for _, twin := range ukTwins {
		twin := twin
		defer func() {
			findings = withOverLimitTwinFindings(findings, twin.findings(parent))
		}()
	}
	if ukOverflow || request.UnknownKeyPossibleOverflow {
		defer func() {
			gen := request.generation
			if gen == nil {
				gen = snapshotRulePackGenerationFor(parent, request.Connector)
			}
			findings = v2AppendUnknownKeyOverflowFinding(findings, gen, request)
		}()
	}

	// Conflicting tool argument keys (TOOL-ARGS-CONFLICT, GAP-0678, GAP-1105).
	if conflict, ok := conflictingToolArgumentKeys(request, facts); ok {
		if !conflict.besideCall {
			return dispatchConflictingToolArguments(parent, request, conflict)
		}
		defer func() {
			findings = v2DeduplicateFindings(append(findings,
				dispatchConflictingToolArguments(parent, request, conflict)...))
		}()
	}

	return evalCore(context.WithValue(parent, v2AnalyzedFactsKey{}, &facts), request)
}

type v2HookCallKey struct{}

func v2StripEffectWrapperFindings(findings []RuleFinding) []RuleFinding {
	return slices.DeleteFunc(slices.Clone(findings), func(f RuleFinding) bool {
		return strings.HasPrefix(f.RuleID, "effect.")
	})
}

func v2WithoutLimitFindings(findings []RuleFinding) []RuleFinding {
	return slices.DeleteFunc(slices.Clone(findings), func(f RuleFinding) bool {
		return canonicalTrustedRuleID(f.RuleID) == evaluationLimitRuleID
	})
}

// --- Shell reading bounds & parser fault reason ---

type shellReadingBound uint8

const (
	shellReadingWithinBounds shellReadingBound = iota
	shellReadingTooDeep
	shellReadingNestedBodies
	shellReadingNestedProof
	shellReadingBudget
)

const parseBudgetExceededReason = "parse_budget_exceeded"

func trustedActionBudgetFindings(enforcementCapable bool) []RuleFinding {
	findings := trustedActionLimitFindings(enforcementCapable)
	for i := range findings {
		findings[i].Evidence = parseBudgetExceededReason
	}
	return findings
}

func withBudgetStateBlock(request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	input := request.Input
	text := input.Command + "\n" + strings.Join(input.Argv, "\n") + "\n" + string(input.Args)
	if command, present, valid := trustedTopLevelCommandField(input.Args); valid && present {
		text += "\n" + command
	}
	if hookpaths.MayNameState(text) {
		return v2WithProvenActiveStateMutation(request, findings)
	}
	return findings
}

func trustedActionCommandBound(input actionfacts.Input) shellReadingBound {
	if actionfacts.ApplyPatchTool(input.Tool) {
		return shellReadingWithinBounds
	}
	command := input.Command
	if command == "" && len(bytes.TrimSpace(input.Args)) > 0 {
		if field, present, valid := trustedTopLevelCommandField(input.Args); valid && present {
			command = field
		}
	}
	switch reason := shellparse.BudgetExceeded(command); reason {
	case "":
	case shellparse.BudgetNesting, shellparse.BudgetBraces:
		return shellReadingTooDeep
	case shellparse.BudgetNodes, shellparse.BudgetDepth:
		if shellparse.NestedBodyWeight(command) > shellparse.MaxNestedBodyBytes {
			return shellReadingNestedBodies
		}
		return shellReadingBudget
	default:
		return shellReadingBudget
	}
	switch weight := shellparse.NestedBodyWeight(command); {
	case weight > shellparse.MaxNestedBodyBytes:
		return shellReadingNestedBodies
	case weight > shellparse.MaxNestedBodyProofBytes:
		return shellReadingNestedProof
	}
	return shellReadingWithinBounds
}

func trustedCallShellParseReason(request trustedActionRequest) string {
	if reason := request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]; reason != "" || request.ProtectedHomeHook {
		if reason == "shell-parse-bound" || reason == hookpaths.UnprovenParserFault {
			return reason
		}
		if command, ok := trustedBashCommandInput(request.Input); ok &&
			!windowsShapedPath(request.Input.CWD) && !windowsShapedPath(request.Input.ActiveHome) &&
			(strings.Contains(command, "$(") && strings.Contains(command, "<#")) {
			return "shell-parse-bound"
		}
		return ""
	}
	command, ok := trustedBashCommandInput(request.Input)
	if !ok {
		return ""
	}
	if reason := hookpaths.ShellParseReason(request.Connector, request.Input.Tool, command, request.Input.CWD, request.Input.ActiveHome); reason != "" {
		return reason
	}
	if !windowsShapedPath(request.Input.CWD) && !windowsShapedPath(request.Input.ActiveHome) &&
		(strings.Contains(command, "$(") && strings.Contains(command, "<#")) {
		return "shell-parse-bound"
	}
	return ""
}

func trustedCallReadsSyntaxTail(request trustedActionRequest) bool {
	cmd, ok := trustedBashCommandInput(request.Input)
	if !ok {
		return false
	}
	if !windowsShapedPath(request.Input.CWD) && !windowsShapedPath(request.Input.ActiveHome) &&
		(strings.Contains(cmd, "$(") && strings.Contains(cmd, "<#")) {
		return false
	}
	simples := actionfacts.SimpleCommands(request.Input, actionfacts.Analyze(request.Input))
	return slices.ContainsFunc(simples, func(s actionfacts.SimpleCommand) bool {
		return s.EvaluationFailure == actionfacts.EvaluationFailureSyntax
	}) && slices.ContainsFunc(simples, func(s actionfacts.SimpleCommand) bool {
		return s.EvaluationFailure == "" && s.Text != ""
	})
}

// --- PowerShell / Windows caps & sub-reader bounded caps ---

func v2PowerShellLimitCaps(request trustedActionRequest, facts actionfacts.Facts) bounded.CapSet {
	var set bounded.CapSet
	if !actionfacts.KnownTool(request.Input.Tool) && !v2IsShellTool(request.Input.Tool) {
		return set
	}
	if facts.Parse.Status == actionfacts.StatusLimitExceeded {
		isWin := facts.Parse.Dialect == actionfacts.DialectPowerShell ||
			facts.Parse.Dialect == actionfacts.DialectCMD ||
			trustedPowerShellExecutionTool(request.Input.Tool) ||
			request.Input.DialectHint == actionfacts.DialectPowerShell ||
			request.Input.DialectHint == actionfacts.DialectCMD
		if slices.Contains(facts.Parse.Issues, actionfacts.IssueInputLimit) &&
			(isWin || actionfacts.TruncatedHostCall(request.Input)) {
			if _, twinRead := overLimitCommandBoundedTwinRequest(request, facts); !twinRead {
				set = set.Union(bounded.Of(bounded.Bytes))
			}
		}
		if isWin {
			for _, issue := range facts.Parse.Issues {
				switch issue {
				case actionfacts.IssueFactLimit:
					set = set.Union(bounded.Of(bounded.Items))
				case actionfacts.IssueDepthLimit, actionfacts.IssueWrapperLimit:
					set = set.Union(bounded.Of(bounded.Depth))
				case actionfacts.IssueNodeLimit:
					set = set.Union(bounded.Of(bounded.Nodes))
				}
			}
		}
	}
	if facts.Parse.Status == actionfacts.StatusInvalid && slices.Contains(facts.Parse.Issues, actionfacts.IssueInvalidSyntax) {
		if command, known := trustedBashCommandInput(request.Input); known &&
			actionfacts.ShellInputPastByteBound(command, len(request.Input.Args)) &&
			actionfacts.TruncatedHostCall(request.Input) {
			set = set.Union(bounded.Of(bounded.Bytes))
		}
	}
	return set
}

func v2SubReaderBoundedCaps(parent context.Context, request trustedActionRequest, facts actionfacts.Facts) bounded.CapSet {
	var set bounded.CapSet
	var senderCaps bounded.Truncated
	actionfacts.ReadSenders(facts).Bound(&senderCaps)
	set = set.Union(senderCaps.Set())
	set = set.Union(facts.CredentialPathReadCaps(parent))
	set = set.Union(semantic.FactOnlyCuts(facts))
	if kubeCut, lost := facts.KubeRequestCaps(); lost {
		set = set.Union(kubeCut)
	}
	if command, known := trustedBashCommandInput(request.Input); known {
		if strings.Contains(strings.ToLower(command), "awk") {
			awkReading := actionfacts.AwkCommandTwin(command)
			set = set.Union(awkReading.Truncated)
		}
		home := strings.TrimRight(facts.ActiveHome, "/")
		cwd := facts.CWD
		if client, ok := request.ResolvedWriteTargets[hookpaths.CWDKey]; ok && client != "" && request.ProtectedHomeHook {
			cwd = client
		}
		if v2ContainsInlineInterpreter(command) {
			_, caps := hookpaths.InlineHandedPaths(command, cwd, home)
			set = set.Union(caps)
		}
		if v2MentionsArchiveExtractor(command) {
			read := hookpaths.ReadArchiveExtractions(command, cwd, home, request.Input.WindowsHookHost)
			set = set.Union(read.Caps)
		}
		// Trigger glob-walk bound recording when a command contains glob metacharacters.
		if !request.ProtectedHomeHook && strings.ContainsAny(command, "*?[") {
			_ = request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(command, request.Input.CWD, request.Input.ActiveHome, facts.Parse.Dialect, request.ResolvedWriteTargets)
			_, globCut := hookpaths.ActionPrivateKeyReadBoundedIn(hookpaths.CurrentHookCall(), command, request.Input.CWD, request.Input.ActiveHome, facts.Parse.Dialect)
			set = set.Union(globCut)
		}
	}
	return set
}

func v2ContainsInlineInterpreter(command string) bool {
	low := strings.ToLower(command)
	for _, name := range []string{"python", "pypy", "node", "bun", "ruby", "php"} {
		if strings.Contains(low, name) {
			return true
		}
	}
	return false
}

var v2ArchiveReplacer = strings.NewReplacer("'", "", "\"", "", "\\", "", "`", "")

func v2MentionsArchiveExtractor(command string) bool {
	text := strings.ToLower(v2ArchiveReplacer.Replace(command))
	for _, name := range []string{"tar", "unzip", "7z", "cpio", "ditto", "zipfile", "unpack_archive", "expand-archive", "extracttodirectory"} {
		if strings.Contains(text, name) {
			return true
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
	// Linear whole-call state check via facts + TargetMemo (skip loose mention when alias/function shadows read-only commands).
	hasFuncOrAlias := strings.Contains(command, "()") || strings.Contains(command, " ()") ||
		strings.Contains(command, "function ") || strings.Contains(command, "alias ")
	if hookpaths.MayNameState(command) {
		if v2FactsProvenStateWrite(facts) {
			findings = v2WithProvenActiveStateMutation(request, findings)
		} else if !isPS && !request.ProtectedHomeHook && !hasFuncOrAlias &&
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
				if isPS && trustedPowerShellExecutionTool(request.Input.Tool) && v2PowerShellSpelledStateWrite(reduced, request.Input.ActiveHome) {
					findings = v2WithProvenActiveStateMutation(request, findings)
				} else {
					for _, f := range dispatchTrustedAction(parent, reducedReq) {
						if f.RuleID == "tamper.detector_state_write" {
							findings = v2WithProvenActiveStateMutation(request, findings)
							break
						}
					}
				}
			} else if isPS && trustedPowerShellExecutionTool(request.Input.Tool) && !request.ProtectedHomeHook && v2PowerShellSpelledStateWrite(command, request.Input.ActiveHome) {
				findings = v2WithProvenActiveStateMutation(request, findings)
			}
		}
	}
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
	if request.capFloorDepth > 0 {
		return findings
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known || command == "" {
		return findings
	}
	if !windowsShapedPath(request.Input.CWD) && !windowsShapedPath(request.Input.ActiveHome) &&
		(strings.Contains(command, "$(") && strings.Contains(command, "<#")) {
		return findings
	}
	if !trustedPowerShellExecutionTool(request.Input.Tool) &&
		request.Input.DialectHint != actionfacts.DialectPowerShell &&
		!(windowsShapedPath(request.Input.ActiveHome) && hookpaths.MayNameState(command)) {
		return findings
	}
	parts := strings.FieldsFunc(command, func(r rune) bool { return r == '\n' || r == ';' })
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
	for _, piece := range picks {
		if len(piece) > 4096 || piece == strings.TrimSpace(command) {
			continue
		}
		twin := bashReadingRequest(request, command, piece)
		twin.capFloorDepth = request.capFloorDepth + 1
		findings = withTwinProvenBlocks(findings, capFloorProven(dispatchTrustedAction(parent, twin)))
	}
	return findings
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
	if claimable && claims.protectedWriteCommand != "" && command == claims.protectedWriteCommand {
		findings = v2WithProvenActiveStateMutation(request, findings)
	}
	return findings
}

// clientCarryIsUnknownMention checks whether hook-client action evidence was
// only an unknown mention (used by capFloorTwin).
func overLimitCommandBoundedTwinRequest(request trustedActionRequest, facts actionfacts.Facts) (trustedActionRequest, bool) {
	input, ok := actionfacts.OverLimitCommandBoundedTwin(request.Input, facts)
	if !ok {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.Input = input
	twin.Input.DialectHint = overLimitTwinDialect(request, input)
	twin.LegacyText = string(input.Args)
	if len(input.Args) == 0 {
		twin.LegacyText = input.Command
	}
	twin.conflictSource = nil
	twin.record, twin.recordTelemetry = nil, nil
	return twin, true
}

func overLimitTwinDialect(request trustedActionRequest, input actionfacts.Input) actionfacts.Dialect {
	if input.DialectHint != "" || !request.windowsDialectReadings {
		return input.DialectHint
	}
	if request.Connector == "claudecode" {
		return claudeCodeWindowsShellDialect(input)
	}
	if len(input.Args) == 0 {
		dialect, _ := selectWindowsShellDialectReading(input.Tool, input.Command, input)
		return dialect
	}
	if cmd, ok := trustedBashCommandInput(input); ok {
		dialect, _ := selectWindowsShellDialectReading(input.Tool, cmd, input)
		return dialect
	}
	return input.DialectHint
}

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
		if pathWithin(physical, filepath.Join(home, ".ssh")) || pathWithin(physical, filepath.Join(home, ".defenseclaw")) ||
			slices.Contains(protected, physical) {
			return false
		}
	}
	return true
}

func clientCarryIsUnknownMention(request trustedActionRequest, targets map[string]string, command, cwd, home string, dialect actionfacts.Dialect) bool {
	if !request.ProtectedHomeHook || command == "" || targets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision ||
		!v2IsShellTool(request.Input.Tool) || !clientMapClearsKeyFiles(targets, home) {
		return false
	}
	if !filepath.IsAbs(cwd) {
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
	parts := strings.FieldsFunc(command, func(r rune) bool { return r == '\n' || r == ';' })
	if len(parts) <= 1 || len(parts) > 16 {
		return findings
	}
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
	if len(funcNames) > 0 && (strings.Contains(low, "cd ~/.defenseclaw") || strings.Contains(low, "cd .defenseclaw")) {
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

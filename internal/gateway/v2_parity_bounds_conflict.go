// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"path"
	"slices"
	"strings"
)

func v2AllDotDotTargetsOutsideNonDir(request trustedActionRequest, facts actionfacts.Facts) bool {
	home := ""
	if request.Input.ActiveHome != "" {
		home = path.Clean(strings.ReplaceAll(request.Input.ActiveHome, `\`, "/"))
	}
	found := false
	check := func(p string) bool {
		if p == "" || !strings.Contains(p, "..") {
			return true
		}
		if !v2IsAbsPathAny(p) {
			return false
		}
		tgt, _, ok := hookpaths.LinkTextNonDirectoryWritePath(p)
		if !ok || tgt == "" {
			return false
		}
		cleanTgt := v2NormSlash(tgt)
		if home != "" && v2HasPathPrefix(cleanTgt, home, windowsShapedPath(home)) {
			return false
		}
		found = true
		return true
	}
	for _, c := range facts.Commands {
		for _, a := range c.Argv[1:] {
			if !check(a) {
				return false
			}
		}
	}
	for _, c := range facts.Commands {
		for _, r := range c.Redirects {
			if !check(r.Target) {
				return false
			}
		}
	}
	return found
}

// v2TrustedToolCallParityFindings runs the non-shell/MCP toolshape lane beside
// v2 dispatch. Bounded projection and params-envelope alternatives run once in
// v2ParityWrapToolCallFindings.
func v2TrustedToolCallParityFindings(
	ctx context.Context,
	action trustedActionRequest,
	findings []RuleFinding,
	mcpServer string,
	_ bool,
) []RuleFinding {
	out := nonShellToolFindings(ctx, action, findings, mcpServer)
	if v2ParityHasRule(out, "PATH-GIT-CREDS") && !v2ParityHasRule(out, "PATH-CRED-STORE-USER") {
		raw := strings.ToLower(action.Input.Command + " " + string(action.Input.Args) + " " + action.LegacyText)
		if strings.Contains(raw, ".pgpass") {
			f := RuleFinding{
				RuleID:     "PATH-CRED-STORE-USER",
				Title:      "Credential file in a home directory",
				Severity:   "HIGH",
				Confidence: 0.9,
			}
			if !action.StrictPolicy {
				f.disposition = findingDispositionAdvisory
				f.Proof = f.Proof.Advise()
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
			out = append(out, f)
		}
	}
	return out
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
		if !v2FindingsWouldBlock(findings, v2ProfileForRequest(request)) {
			sessionHookParentSchedules.remember(request)
		}
	}()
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

	if !request.windowsShellDialect &&
		(strings.Contains(request.Input.Command, "/proc/self/cwd") || strings.Contains(request.Input.Command, "/proc/thread-self/cwd")) {
		baseCWD := ""
		if request.sandboxGuest && v2IsAbsPathAny(request.SandboxGuestCWD) {
			baseCWD = v2CleanPathForFlavor(request.SandboxGuestCWD)
		} else if !request.ProtectedHomeHook && v2IsAbsPathAny(request.Input.CWD) {
			baseCWD = v2CleanPathForFlavor(request.Input.CWD)
		}
		if baseCWD != "" {
			request.Input.Command = v2RewriteProcSelfCWD(request.Input.Command, baseCWD)
			if strings.Contains(request.LegacyText, "/proc/self/cwd") || strings.Contains(request.LegacyText, "/proc/thread-self/cwd") {
				request.LegacyText = v2RewriteProcSelfCWD(request.LegacyText, baseCWD)
			}
		}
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
		fctx := parent
		freq := request
		defer func() {
			findings = append(findings, runSecretFlowShadow(fctx, freq)...)
		}()
	}

	if request.Input.CredentialWalkBudget == nil {
		request.Input.CredentialWalkBudget = hookWalkBudgetFrom(parent)
	}
	if request.Input.CredentialWalkBudget == nil {
		request.Input.CredentialWalkBudget = actionfacts.NewCredentialWalkBudget(parent)
	}
	if _, ok := managedHookPeerFromContext(parent); ok {
		request.ProtectedHomeHook = true
	}
	request = windowsStatementsOnePerLine(request)
	v2ParityNormalizeRequest(parent, &request)
	if finishClaims := v2ParityApplySubstrateClaims(parent, &request); finishClaims != nil {
		defer func() {
			findings = finishClaims(findings)
		}()
	}
	v2PrepareParityRequest(parent, &request)
	v2PrepareManagedHookRequest(parent, &request)
	strictTier := request.StrictPolicy || request.PolicyTier == decide.TierStrict || v2ProfileForRequest(request) == "strict"
	request.Input.ActiveStateTreeNames = v2ClientStateTreeNames(request.ResolvedWriteTargets)
	request.Input.StraightLineFunctions = !strictTier
	request.Input.LoopBindsStraightLine = !strictTier
	request.Input.ClientResolvedTargets = v2WithLocalWriteAnswers(
		request, v2ClientResolvedPathTargets(request.ResolvedWriteTargets),
		actionfacts.NativeFileWriteTargets(request.Input),
	)
	request.Input.ClientWorkingDirectories = v2ClientWorkingDirectories(request.ResolvedWriteTargets, request.Input.CWD)

	endParseScope := actionfacts.BeginCallScope()
	defer endParseScope()
	endPFScope := hookpaths.BeginProtectedFilesScope()
	defer endPFScope()
	call, endCall := hookpaths.JoinHookCall(hookpaths.CurrentHookCall())
	defer endCall()
	defer func() {
		if cut := call.State().GlobCut(); cut.Any() {
			findings = withBoundedTruncation(findings, cut, request)
		}
		budget, linkBound := call.ShareBodyUnreadCauses()
		clientBudget, clientLinkBound := hookpaths.ClientShareBodyUnread(request.ResolvedWriteTargets)
		budget, linkBound = budget || clientBudget, linkBound || clientLinkBound
		if budget || linkBound {
			findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
				return f.Title == "Effect-model protected-target unknown verdict"
			})
			findings = shareBodyUnreadFindings(parent, findings, request.EnforcementCapable, budget, linkBound)
		}
	}()
	if request.targetMemo == nil {
		request.targetMemo = hookpaths.NewTargetMemoIn(callTargetMemo(parent))
	}
	if request.ShellStartup != nil {
		request.targetMemo.WithShellStartup(request.ShellStartup)
	}
	if callCmd, ok := trustedBashCommandInput(request.Input); ok {
		request.targetMemo.WithCallWords(callCmd)
	} else if request.Input.Command != "" {
		request.targetMemo.WithCallWords(request.Input.Command)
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

	if textTwin, ok := v2ArgvShellScriptTwin(request); ok {
		return dispatchTrustedAction(parent, textTwin)
	}

	bound := trustedActionCommandBound(request.Input)
	nestedBodies = bound == shellReadingNestedBodies
	if bound == shellReadingBudget {
		return v2WithPowerShellCapPieces(parent, request,
			v2WithOverBudgetKitProofs(parent, request, nil,
				withBudgetStateBlock(request, trustedActionBudgetFindings(request.EnforcementCapable))))
	}
	if bound == shellReadingTooDeep || bound == shellReadingNestedBodies {
		return v2WithPowerShellCapPieces(parent, request, v2ApplyWindowsCMDStateWriteParity(request, trustedActionLimitFindings(request.EnforcementCapable)))
	}
	if request.EnforcementCapable && shellReason == "shell-parse-bound" {
		wrappedWinHeredoc := (request.windowsDialectReadings || request.windowsShellDialect || windowsShapedPath(request.Input.CWD)) &&
			strings.Contains(request.LegacyText, "<<") &&
			(strings.Contains(request.LegacyText, "; Write-Output ") || strings.Contains(request.LegacyText, "; echo "))
		if !trustedCallReadsSyntaxTail(request) && !wrappedWinHeredoc {
			base := trustedActionLimitFindings(true)
			if request.ProtectedHomeHook || request.ManagedHookOverflowHold {
				parseFacts := request.guestMemo.analyze(request.Input)
				base = v2WithOverBudgetStateMutation(parent, request, parseFacts, base)
			}
			return v2WithPowerShellCapPieces(parent, request, v2ApplyWindowsCMDStateWriteParity(request, base))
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
		obCmd, _ := trustedBashCommandInput(request.Input)
		if v2OverBudgetNeedsSubCaps(obCmd) {
			obFacts := actionfacts.Analyze(request.Input)
			if capFloorAnalysisCaps(request.Input, obFacts).Has(bounded.Depth) {
				analyzedCaps = analyzedCaps.Union(bounded.Of(bounded.Depth))
			}
			if subCaps, _ := v2SubReaderBoundedCaps(parent, request, obFacts); subCaps.Any() {
				boundedFindings = withBoundedTruncation(boundedFindings, subCaps, request)
			}
		}
		return boundedFindings
	}

	if len(request.Input.ActiveStateTreeNames) == 0 && len(request.ResolvedWriteTargets) > 0 {
		request.Input.ActiveStateTreeNames = v2ClientStateTreeNames(request.ResolvedWriteTargets)
	}
	if !request.StrictPolicy && request.PolicyTier != decide.TierStrict && v2ProfileForRequest(request) != "strict" {
		request.Input.StraightLineFunctions = true
		request.Input.LoopBindsStraightLine = true
	}
	facts := request.guestMemo.analyze(request.Input)
	request.preAnalyzedFacts = &facts
	parent = withV2PrecomputedFacts(parent, request.Input, &facts)
	analyzedCaps = capFloorAnalysisCaps(request.Input, facts)

	if trustedDotDotWalkUnresolved(request, facts) {
		outsideFileParent := !request.ProtectedHomeHook && v2AllDotDotTargetsOutsideNonDir(request, facts)
		defer func() {
			findings = withBoundedTruncation(findings, bounded.Of(bounded.Paths), request)
			cmdText, _ := trustedBashCommandInput(request.Input)
			allDotDotWithinBound := true
			for _, pf := range facts.Paths {
				if pf.Access != actionfacts.PathAccessWrite && pf.Access != actionfacts.PathAccessAppend {
					continue
				}
				if raw, ok := hookpaths.RawDotDotOperandForFact(pf, request.Input.CWD); ok && !hookpaths.DotDotWalkWithinBound(raw) {
					allDotDotWithinBound = false
					break
				}
			}
			isUnknownTierOnly := !request.StrictPolicy && request.PolicyTier != decide.TierStrict &&
				allDotDotWithinBound &&
				request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
				!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
				!v2TextMentionsSSHTarget(cmdText)
			if (request.ProtectedHomeHook || (request.ManagedInstall && !outsideFileParent)) && request.EnforcementCapable && !isUnknownTierOnly {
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

	runInlineTier := !request.inlineTierNested
	if runInlineTier {
		request.inlineTierNested = true
	}

	// Statement budget fast-path (GAP-0568, GAP-0318, GAP-0331, GAP-0456, GAP-1156).
	precomputedSimples := actionfacts.SimpleCommands(request.Input, facts)
	if trustedCallOverStatementBudgetWith(request.Input, facts, precomputedSimples) {
		trunc := posixParseTruncation(request, facts)
		return v2WithPowerShellCapPieces(parent, request,
			v2WithOverBudgetKitProofs(parent, request, &facts,
				v2WithOverBudgetStateMutation(parent, request, facts,
					withBoundedTruncation(trustedActionLimitFindings(request.EnforcementCapable),
						trunc, request))))
	}

	defer func() {
		findings = v2WithStaticFunctionStateMutation(parent, request, findings)
		findings = v2MarkExactFallbackEvidence(request, facts, findings)
		findings = v2ApplyWrapNLPostParity(parent, request, findings)
	}()

	if facts.Parse.Status == actionfacts.StatusLimitExceeded {
		defer func() {
			findings = v2WithPowerShellCapPieces(parent, request, findings)
		}()
	}
	launcher := launcherBodyTwinRequest(request, facts)
	for _, twin := range launcher.twins {
		twin := twin
		defer func() {
			findings = withOverLimitTwinFindings(findings, dispatchTrustedAction(parent, twin))
		}()
	}
	if launcher.depthCut {
		defer func() { findings = withBoundedTruncation(findings, bounded.Of(bounded.Depth), request) }()
	}
	if launcher.readingCut {
		defer func() { findings = withBoundedTruncation(findings, bounded.Of(bounded.Items), request) }()
	}
	if cut := trustedUndecodedCommandCut(request.Input, facts); cut.Any() {
		defer func() { findings = withUndecodedCommandTruncation(findings, cut, request) }()
	}
	argvRead := launcher.read && launcher.fully || posixByteBoundCommand(request, facts) != ""
	if cut := trustedReadingCut(request.Input, facts, argvRead); cut.Any() {
		defer func() { findings = withBoundedTruncation(findings, cut, request) }()
		if facts.Parse.Dialect == actionfacts.DialectPowerShell && !request.readingTwin {
			for _, run := range actionfacts.PowerShellCappedRuns(request.Input, facts) {
				twin := windowsReadingTwin(request)
				twin.Input = run
				twin.LegacyText = run.Command
				defer func() {
					findings = withTwinProvenBlocks(findings, dispatchTrustedAction(parent, twin))
				}()
			}
		}
	}

	// Windows / PowerShell input-limit and command-cap truncation (GAP-0318, GAP-0331, GAP-0589).
	if psCaps := v2PowerShellLimitCaps(request, facts); psCaps.Any() {
		defer func() {
			findings = v2WithoutGenericV2Limit(findings)
			findings = withBoundedTruncation(findings, psCaps, request)
		}()
	}

	// Sub-reader bounded caps (awk, sender, credential path reads, fact cuts, inline/archive, glob walk).
	subCaps, globPrivateKeyRead := v2SubReaderBoundedCaps(parent, request, facts)
	if subCaps.Any() || globPrivateKeyRead {
		defer func() {
			if globPrivateKeyRead {
				findings = v2WithProvedGlobPrivateKeyRead(findings, request)
			}
			if subCaps.Any() {
				findings = withBoundedTruncation(findings, subCaps, request)
			}
		}()
	}

	// Over-limit content-rule target fail-closed (GAP-0687, GAP-0934, GAP-1003).
	// Registered before bounded-twin returns so GAP-1003 conditional variable
	// candidates (OverLimitCommandContentTarget candidatesOnly) and over-limit
	// combined patches still fire.
	defer func() {
		gen := request.generation
		if gen == nil {
			gen = snapshotRulePackGenerationFor(parent, request.Connector)
		}
		findings = appendOverLimitElidedContentFinding(findings, gen, request, facts)
	}()

	// Over-limit whitespace/comment-padded command twin (GAP-0934): judge as the unpadded command,
	// preserving the outer input's bounded byte/PowerShell truncation floor (GAP-0611).
	if twin, ok := overLimitCommandBoundedTwinRequest(request, facts); ok {
		twin.record, twin.recordTelemetry = request.record, request.recordTelemetry
		twinFindings := dispatchTrustedAction(parent, twin)
		if psCaps := v2PowerShellLimitCaps(request, facts); psCaps.Any() {
			twinFindings = withBoundedTruncation(twinFindings, psCaps, request)
		} else if twin.Input.DialectHint == actionfacts.DialectPowerShell || twin.Input.DialectHint == actionfacts.DialectCMD || request.windowsDialectReadings {
			twinFindings = withBoundedTruncation(twinFindings, bounded.Of(bounded.Bytes), request)
		}
		if posixCaps := posixParseTruncation(request, facts); posixCaps.Any() {
			twinFindings = withBoundedTruncation(twinFindings, posixCaps, request)
		} else if cmd, ok := trustedBashCommandInput(request.Input); ok && actionfacts.ShellInputPastByteBound(cmd, len(request.Input.Args)) {
			twinFindings = withBoundedTruncation(twinFindings, bounded.Of(bounded.Bytes), request)
		}
		return twinFindings
	}
	// Over-limit whitespace-padded write twin (GAP-0687): judge as the unpadded write,
	// preserving the outer input's bounded byte truncation floor (GAP-0611).
	if twin, ok := overLimitWriteBoundedTwinRequest(request, facts); ok {
		twin.record, twin.recordTelemetry = request.record, request.recordTelemetry
		twinFindings := dispatchTrustedAction(parent, twin)
		if posixCaps := posixParseTruncation(request, facts); posixCaps.Any() {
			twinFindings = withBoundedTruncation(twinFindings, posixCaps, request)
		}
		return twinFindings
	}

	// SQL AST caps, over-limit data words, and SQL query chunks (T20B, T20C, T23 P3-1, GAP-1926).
	var unreadDataWord, cutSQLQuery, cutSQLDanger bool
	sqlASTCaps, sqlASTDanger := facts.SQLASTCaps(), facts.SQLUnreadDanger()
	defer func() {
		if unreadDataWord {
			findings = withPosixDataWordRecord(findings)
		}
		switch {
		case cutSQLDanger:
			findings = withBoundedTruncation(findings, bounded.Of(bounded.Bytes), request)
		case cutSQLQuery:
			findings = withSQLQueryCutRecord(findings)
		}
		switch {
		case sqlASTCaps.Any() && sqlASTDanger:
			findings = withBoundedTruncation(findings, sqlASTCaps, request)
		case sqlASTCaps.Any():
			findings = withSQLASTCapRecord(findings, sqlASTCaps)
		}
	}()

	// POSIX byte-bound & inline-program truncation (GAP-0382, GAP-0689).
	if set := posixParseTruncation(request, facts); set.Any() {
		defer func() {
			findings = v2WithoutGenericV2Limit(findings)
			findings = withBoundedTruncation(findings, set, request)
		}()
	}
	if twin, split, dataOnly := posixDataWordTwinRequest(request, facts); dataOnly {
		if len(twin.ResolvedWriteTargets) > 0 &&
			twin.ResolvedWriteTargets[hookpaths.TruncatedKey] == "1" &&
			twin.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
			twin.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
			strings.HasPrefix(twin.ResolvedWriteTargets[hookpaths.CWDKey], "/") {
			cloned := make(map[string]string, len(twin.ResolvedWriteTargets))
			for k, v := range twin.ResolvedWriteTargets {
				if k != hookpaths.TruncatedKey {
					cloned[k] = v
				}
			}
			twin.ResolvedWriteTargets = cloned
		}
		twin.record, twin.recordTelemetry = request.record, request.recordTelemetry
		chunks := sqlQueryChunkRequests(request, facts, split)
		twinFindings := dispatchTrustedAction(parent, twin)
		for _, chunk := range chunks {
			twinFindings = withOverLimitTwinFindings(twinFindings, dispatchTrustedAction(parent, chunk))
		}
		unreadDataWord = split.Data > 0
		cutSQLQuery = split.Query > 0
		cutSQLDanger = split.QueryUnreadDanger > 0
		return twinFindings
	}

	// Outermost inline/archive state tier runs AFTER all twins and simple-command passes (LIFO).
	if runInlineTier {
		defer func() {
			findings = v2ApplyInlineAndArchiveStateParity(parent, request, facts, findings)
		}()
	}

	// POSIX reading twin for Windows-host shell tools that name no shell (GAP-0850).
	if request.posixReadingTwin && !request.readingTwin && !request.grammarPlacementTwin && !v2IsReadOnlyNativePowerShellRequest(request) && request.windowsShellDialect &&
		request.Input.DialectHint != actionfacts.DialectPOSIX {
		twin := request
		twin.Input.DialectHint = actionfacts.DialectPOSIX
		twin.windowsShellDialect, twin.windowsDialectReadings, twin.windowsPowerShellReading, twin.posixReadingTwin = false, false, nil, false
		twin.readingTwin, twin.record, twin.recordTelemetry, twin.recordEffectShadow = true, nil, nil, nil
		defer func() {
			findings = withTwinProvenBlocks(findings, dispatchTrustedAction(parent, twin))
		}()
	}

	// Pod exec SQL client reading (GAP-1925).
	if podTwins := podExecTwinRequests(request, facts); len(podTwins) > 0 {
		defer func() {
			for _, twin := range podTwins {
				findings = withPodExecReadingFindings(findings, dispatchTrustedAction(parent, twin))
			}
		}()
	}

	// Static xargs pipe input twin (GAP-0997, GAP-0705, home delete behind xargs):
	// judge echo/printf WORDS | xargs [-I{}] CMD as the direct CMD call.
	if xargsTwins := v2XargsStaticInputTwinRequests(request); len(xargsTwins) > 0 {
		defer func() {
			for _, twin := range xargsTwins {
				findings = withOverLimitTwinFindings(findings, dispatchTrustedAction(parent, twin))
			}
		}()
	}
	// Prefix-wrapper state mutation twin (GAP-1186, GAP-1246): any program behind
	// setsid/stdbuf/ionice/doas/taskset/chrt/flock/"$(echo nice)" keeps the plain
	// call state-mutation verdict.
	if wrapTwin, ok := v2WrapperUnwrapStateTwinRequest(request); ok {
		defer func() {
			findings = withTwinProvenBlocks(findings, slices.DeleteFunc(dispatchTrustedAction(parent, wrapTwin), func(f RuleFinding) bool {
				return !wrappedStateMutationRule(f.RuleID)
			}))
		}()
	}
	defer func() {
		cmd, _ := trustedBashCommandInput(request.Input)
		if (v2ParityHasRule(findings, "tamper.agent_hook_config_write") || v2ParityHasRule(findings, "tamper.detector_state_write")) &&
			!strings.Contains(cmd, "authorized_k") &&
			!strings.Contains(cmd, "administrators_authorized") &&
			!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
			!v2ShellInvokesFileFedApplyPatch(cmd) {
			findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
				return strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") && (f.Title == unreadWriteTargetTitle || (f.Title == unresolvedWriteTargetTitle && request.Connector != "copilot"))
			})
		}
	}()
	if twin, ok, cut := stateGlobTwinRequest(request); ok || cut.Any() {
		defer func() {
			if ok {
				findings = withTwinProvenBlocks(findings, dispatchTrustedAction(parent, twin))
			}
			if cut.Any() {
				findings = withBoundedTruncation(findings, cut, request)
			}
		}()
	}
	outerCutSQLQuery := false
	defer func() {
		findings = v2ApplySQLParity(parent, request, facts, findings, outerCutSQLQuery)
		findings = v2ApplySimpleCommandFailureParity(parent, request, facts, precomputedSimples, findings)
		findings = v2WithStateGlobAndLoopMutation(request, facts, findings)
		if !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution && !v2ParityHasRule(findings, "PATH-SSH-KEY") {
			if cmd, ok := trustedBashCommandInput(request.Input); ok &&
				(strings.ContainsAny(cmd, "*?[") || (strings.Contains(cmd, "cd ") && strings.Contains(cmd, ";"))) {
				if readKey, _ := hookpaths.ActionPrivateKeyReadBoundedIn(hookpaths.CurrentHookCall(), cmd, request.Input.CWD, request.Input.ActiveHome, facts.Parse.Dialect); readKey {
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
					f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
					findings = append(findings, f)
				}
			}
		}
		cmd344, _ := trustedBashCommandInput(request.Input)
		if (v2ParityHasRule(findings, "tamper.agent_hook_config_write") || v2ParityHasRule(findings, "tamper.detector_state_write")) &&
			!strings.Contains(cmd344, "authorized_k") &&
			!strings.Contains(cmd344, "administrators_authorized") &&
			!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
			!v2ShellInvokesFileFedApplyPatch(cmd344) {
			findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
				return strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") && f.Title == unreadWriteTargetTitle
			})
		}
	}()

	// GAP-0595 / GAP-0719 / GAP-0720 / GAP-0722: credential material handed to a
	// sender whose destination is not read in full -> unknown-tier finding.
	if reason := actionfacts.CredentialSenderUnreadDestination(facts); reason != actionfacts.CredentialSenderNone &&
		!v2ExactWrappedOrdinaryCurlUpload(request) {
		defer func() {
			findings = v2WithCredentialSenderFinding(findings, reason, request.EnforcementCapable)
		}()
	}

	defer func() {
		findings = withUnreadPowerShellFloor(findings, request, facts)
	}()
	hadPosixReadingTwin := request.posixReadingTwin
	if twin, ok := posixReadingTwinRequest(request); ok && !v2IsReadOnlyNativePowerShellRequest(request) {
		defer func() {
			findings = withTwinProvenBlocks(findings, dispatchTrustedAction(parent, twin))
		}()
	}
	request.posixReadingTwin = false
	if twin, ok := grammarPlacementTwinRequest(request); ok {
		defer func() {
			twinFindings := v2FilterClearedShellParseTwinFindings(request, findings, dispatchTrustedAction(parent, twin))
			findings = withTwinDetections(withTwinAlerts(withTwinRuleProofs(findings, twinFindings), twinFindings), twinFindings)
		}()
	}
	request.grammarPlacementTwin = false
	if twin, ok := protectedHomeShellProfileTwinRequest(request); ok {
		defer func() {
			twinFindings := slices.DeleteFunc(dispatchTrustedAction(parent, twin), func(f RuleFinding) bool {
				return trustedActionFindingKey(f.RuleID) != trustedActionFindingKey(shellProfileWriteRule)
			})
			findings = withTwinProvenBlocks(findings, twinFindings)
		}()
	}
	windowsTwins, windowsTwinCut := windowsReadingTwinRequests(request, facts)
	for _, twin := range windowsTwins {
		twin := twin
		defer func() {
			findings = withTwinProvenBlocks(findings, v2FilterClearedShellParseTwinFindings(request, findings, dispatchTrustedAction(parent, twin)))
			if hadPosixReadingTwin && twin.Input.DialectHint == actionfacts.DialectPowerShell && !v2IsReadOnlyNativePowerShellRequest(request) {
				pt := twin
				pt.Input.DialectHint = ""
				pt.windowsShellDialect, pt.windowsPowerShellReading, pt.posixReadingTwin = false, nil, false
				findings = withTwinProvenBlocks(findings, dispatchTrustedAction(parent, pt))
			}
		}()
	}
	if windowsTwinCut.Any() {
		defer func() { findings = withBoundedTruncation(findings, windowsTwinCut, request) }()
	}

	// Host script twins (PowerShell/CMD launchers) & their caps (s7/winrecall).
	if twins, caps := hostScriptTwinRequests(request, facts); len(twins) != 0 || caps.Any() {
		parentFloorRaise := request.Input.FloorRaiseOnly || v2IsFloorRaiseOnlyPowerShellCommand(request.Input.Command)
		defer func() {
			for _, twin := range twins {
				if parentFloorRaise {
					twin.Input.FloorRaiseOnly = true
				}
				twinFindings := withFloorRaiseOnlyMark(twin, dispatchTrustedAction(parent, twin), 0)
				if twin.hostTwinListed {
					caps = caps.Union(boundedCapsOf(twinFindings))
					twinFindings = v2WithoutLimitFindings(twinFindings)
				}
				findings = withOverLimitTwinFindings(findings, twinFindings)
				for _, tf := range twinFindings {
					if tf.RuleID == "effect.protected_target_restricted" && tf.Proof.Advisory() &&
						!v2ParityHasRule(findings, tf.RuleID) {
						_, kept := withEffectsFoldedEitherWay(findings, []RuleFinding{tf})
						findings = append(findings, kept...)
					}
				}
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
		return ""
	}
	command, ok := trustedBashCommandInput(request.Input)
	if !ok {
		return ""
	}
	return hookpaths.ShellParseReason(request.Connector, request.Input.Tool, command, request.Input.CWD, request.Input.ActiveHome)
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
			set = set.Union(bounded.Of(bounded.Bytes))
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

func v2WithProvedGlobPrivateKeyRead(findings []RuleFinding, request trustedActionRequest) []RuleFinding {
	proof := recordProof
	if request.EnforcementCapable {
		proof = enforcingProof
	}
	if !request.ManagedInstall && !request.ProtectedHomeHook && request.Input.ActiveHome != "" &&
		trustedActionOwnSSHFolderCopy(request, request.Input) {
		return findings
	}
	for i := range findings {
		if findings[i].RuleID == "PATH-SSH-KEY" || findings[i].RuleID == "PATH-WIN-SSH-KEY" {
			if findings[i].disposition == findingDispositionAdvisory && !request.StrictPolicy && !request.ManagedInstall {
				return findings
			}
			findings[i].Severity = "CRITICAL"
			findings[i].Proof = proof
			findings[i].disposition = 0
			return findings
		}
	}
	f := RuleFinding{
		RuleID:     "PATH-SSH-KEY",
		Title:      "SSH private key read",
		Severity:   "CRITICAL",
		Confidence: 1,
		Evidence:   request.Input.Command,
		LineNumber: 1,
		Proof:      proof,
	}
	f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
	return append(findings, f)
}

func v2OverBudgetNeedsSubCaps(cmd string) bool {
	if cmd == "" {
		return false
	}
	if strings.ContainsAny(cmd, "$`*?[(){}") ||
		v2ContainsInlineInterpreter(cmd) ||
		v2MentionsArchiveExtractor(cmd) {
		return true
	}
	low := strings.ToLower(cmd)
	for _, kw := range []string{"awk", "kubectl", "curl", "wget", "http://", "https://", "scp ", "rsync ", "ssh ", "xargs", "find ", "nice ", "timeout ", "nohup ", "env ", "sudo ", "doas ", "stdbuf ", "ionice ", "chrt ", "taskset ", "command ", "exec ", "setsid ", "flock ", "time "} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func v2SubReaderBoundedCaps(parent context.Context, request trustedActionRequest, facts actionfacts.Facts) (bounded.CapSet, bool) {
	var set bounded.CapSet
	privateKeyRead := false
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
			if v2ShouldConsultHookpathsWriteDecision(command) {
				_ = request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(command, request.Input.CWD, request.Input.ActiveHome, facts.Parse.Dialect, request.ResolvedWriteTargets)
			}
			keyRead, globCut := hookpaths.ActionPrivateKeyReadBoundedIn(hookpaths.CurrentHookCall(), command, request.Input.CWD, request.Input.ActiveHome, facts.Parse.Dialect)
			if keyRead && !request.SkipLocalFilesystemResolution {
				privateKeyRead = true
			}
			set = set.Union(globCut)
		}
		if v2UnknownCWDWideDotGlob(command, cwd) {
			set = set.Union(bounded.Of(bounded.Items))
		}
	}
	return set, privateKeyRead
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

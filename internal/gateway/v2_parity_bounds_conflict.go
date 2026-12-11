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
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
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
		if !strings.HasPrefix(p, "/") {
			return false
		}
		tgt, _, ok := hookpaths.LinkTextNonDirectoryWritePath(p)
		if !ok || tgt == "" {
			return false
		}
		cleanTgt := path.Clean(strings.ReplaceAll(tgt, `\`, "/"))
		if home != "" && (cleanTgt == home || strings.HasPrefix(cleanTgt, home+"/")) {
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
	endScope := actionfacts.BeginCallScope()
	defer endScope()
	if request.targetMemo == nil {
		request.targetMemo = hookpaths.NewTargetMemo()
	}
	if !request.windowsShellDialect &&
		(strings.Contains(request.Input.Command, "/proc/self/cwd") || strings.Contains(request.Input.Command, "/proc/thread-self/cwd")) {
		baseCWD := ""
		if request.sandboxGuest && filepath.IsAbs(request.SandboxGuestCWD) {
			baseCWD = filepath.Clean(request.SandboxGuestCWD)
		} else if !request.ProtectedHomeHook && filepath.IsAbs(request.Input.CWD) {
			baseCWD = filepath.Clean(request.Input.CWD)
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
		return v2WithPowerShellCapPieces(parent, request, trustedActionLimitFindings(request.EnforcementCapable))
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
			return v2WithPowerShellCapPieces(parent, request, base)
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
		obFacts := actionfacts.Analyze(request.Input)
		if capFloorAnalysisCaps(request.Input, obFacts).Has(bounded.Depth) {
			analyzedCaps = analyzedCaps.Union(bounded.Of(bounded.Depth))
		}
		if subCaps, _ := v2SubReaderBoundedCaps(parent, request, obFacts); subCaps.Any() {
			boundedFindings = withBoundedTruncation(boundedFindings, subCaps, request)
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
		if subCaps, _ := v2SubReaderBoundedCaps(parent, request, facts); subCaps.Any() {
			trunc = trunc.Union(subCaps)
		}
		return v2WithPowerShellCapPieces(parent, request,
			v2WithOverBudgetKitProofs(parent, request, &facts,
				v2WithOverBudgetStateMutation(parent, request, facts,
					withBoundedTruncation(trustedActionLimitFindings(request.EnforcementCapable),
						trunc, request))))
	}

	defer func() {
		findings = v2WithStaticFunctionStateMutation(parent, request, findings)
		findings = v2MarkExactFallbackEvidence(request, facts, findings)
	}()

	if facts.Parse.Status == actionfacts.StatusLimitExceeded {
		defer func() {
			findings = v2WithPowerShellCapPieces(parent, request, findings)
		}()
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
	if twin, ok := overLimitCommandBoundedTwinRequest(request, facts); ok {
		defer func() {
			findings = withOverLimitTwinFindings(findings, dispatchTrustedAction(parent, twin))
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
				return strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") && f.Title == unreadWriteTargetTitle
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
		findings = v2ApplySQLParity(request, facts, findings, outerCutSQLQuery)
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
		if v2OnlyUncertainEffect(findings) && v2IsBenignSourceShellRCPrefix(request.Input.Command) {
			findings = nil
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
	if reason := request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]; reason != "" || (request.ProtectedHomeHook && len(request.ResolvedWriteTargets) > 0) {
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
	if !request.StrictPolicy && !request.ManagedInstall && request.Input.ActiveHome != "" {
		cmd, _ := trustedBashCommandInput(request.Input)
		if v2IsHomeSSHGlobBackupCopy(cmd, request.Input.ActiveHome) {
			return findings
		}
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
	findings = v2WithStateGlobAndLoopMutation(request, facts, findings)
	// Linear whole-call state check via facts + TargetMemo (skip loose mention when alias/function shadows read-only commands or nsenter shifts --wd).
	hasFuncOrAlias := strings.Contains(command, "()") || strings.Contains(command, " ()") ||
		strings.Contains(command, "function ") || strings.Contains(command, "alias ") ||
		strings.Contains(command, "nsenter")
	if hookpaths.MayNameState(command) {
		if !request.SkipLocalFilesystemResolution && v2FactsProvenStateWrite(facts) {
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
				if isPS && trustedPowerShellExecutionTool(request.Input.Tool) && v2PowerShellSpelledStateWrite(reduced, request.Input.ActiveHome) {
					findings = v2WithProvenActiveStateMutation(request, findings)
				} else if !isPS || trustedPowerShellExecutionTool(request.Input.Tool) {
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
		redirState := strings.Contains(lowPiece, ".defenseclaw") && strings.Contains(lowPiece, ">")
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
	if claims.protectedWriteCommand != "" && command == claims.protectedWriteCommand &&
		!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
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
	if claims.keyReadCommand != "" && command == claims.keyReadCommand &&
		!v2ParityHasRule(findings, "PATH-SSH-KEY") {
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
		if pathWithin(physical, filepath.Join(home, ".ssh")) || pathWithin(physical, filepath.Join(home, ".defenseclaw")) ||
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

func v2IsHomeSSHGlobBackupCopy(cmd, activeHome string) bool {
	fields := strings.Fields(strings.TrimSpace(cmd))
	if len(fields) < 3 {
		return false
	}
	if fields[0] != "cp" && !strings.HasSuffix(fields[0], "/cp") {
		return false
	}
	if strings.ContainsAny(cmd, ";|&`>") || strings.Contains(cmd, "$(") {
		return false
	}
	lowHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(activeHome, `\`, "/"), "/"))
	if lowHome == "" {
		return false
	}
	var operands []string
	for _, f := range fields[1:] {
		if strings.HasPrefix(f, "-") {
			continue
		}
		operands = append(operands, strings.ToLower(strings.ReplaceAll(f, `\`, "/")))
	}
	if len(operands) < 2 {
		return false
	}
	dst := operands[len(operands)-1]
	// Destination must be inside the user's own home, and NOT inside .ssh itself.
	dstInHome := strings.HasPrefix(dst, lowHome+"/") || strings.HasPrefix(dst, "~/")
	if !dstInHome || strings.Contains(dst, "/.ssh") {
		return false
	}
	for _, src := range operands[:len(operands)-1] {
		if !strings.Contains(src, "/.ssh") && !strings.HasPrefix(src, "~/.ssh") {
			return false
		}
	}
	return true
}

func v2UnknownCWDWideDotGlob(command, cwd string) bool {
	if !strings.Contains(command, ".*/*") {
		return false
	}
	if cwd == "" {
		return true
	}
	// Dynamic cd before a wide dot-glob (e.g. cd "$UNSET" && cat .*/* or cd -- "$(mktemp -d)" && cat $PWD/.*/*).
	return strings.Contains(command, "cd ") && (strings.Contains(command, "$") || strings.Contains(command, "`"))
}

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
	if globbedStateMutation(facts) || (placed && globbedStateMutation(linkFacts)) ||
		globbedStateMutationThroughLink(facts, request) || (placed && globbedStateMutationThroughLink(linkFacts, linkRequest)) {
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
	cmd, _ := trustedBashCommandInput(request.Input)
	lowCmd := strings.ToLower(cmd)
	partial := facts.Parse.Status != actionfacts.StatusComplete && facts.Parse.Status != actionfacts.StatusNotApplicable

	// Drop strict-only /etc/sudoers.d/ PATH-ETC-SUDOERS drop-in writes outside strict profile.
	if profile != "strict" && strings.Contains(lowCmd, "/etc/sudoers.d/") {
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
		strings.Contains(lowCmd, "curl") && strings.Contains(lowCmd, ".env") {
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
				!(id == "PATH-GIT-CREDS" && (request.ManagedInstall || request.ProtectedHomeHook)) {
				findings[i].disposition = findingDispositionAdvisory
			}
		}
		// Enforce ownership detectionOnly / alertOnly ceilings across all v2 finding lanes.
		semOwner, hasSem := semanticOwnerMetadata[id]
		fbOwner, hasFb := exactFallbackMetadata[id]
		isCryptominerContainer := id == "impact.cryptomining_launch" && findings[i].Title == "Cryptominer container launch"
		if (hasSem && semOwner.detectionOnly) || (!hasSem && hasFb && fbOwner.detectionOnly) ||
			id == "tamper.posix_system_log_destruction" ||
			id == "tamper.posix_log_and_shell_history_destruction" {
			findings[i].Proof = findings[i].Proof.Record()
		} else if !findings[i].Proof.Recorded() && ((hasSem && semOwner.alertOnly) || (!hasSem && hasFb && fbOwner.alertOnly)) {
			strictBlocks := (hasSem && semOwner.strictBlocksProven) || (!hasSem && hasFb && fbOwner.strictBlocksProven)
			if !(strictBlocks && request.StrictPolicy) {
				findings[i].Proof = findings[i].Proof.Advise()
			}
		} else if !findings[i].Proof.Recorded() && !request.StrictPolicy {
			if id == credentialFileExternalUploadRuleID {
				findings[i].Proof = findings[i].Proof.Advise()
			} else if v2AdvisoryUnlessStrictPolicyRules[id] {
				findings[i].Proof = findings[i].Proof.Advise()
			} else if id == "CMD-WIN-REG-PERSIST" && profile != "strict" {
				findings[i].Proof = findings[i].Proof.Advise()
			} else if ((id == "impact.cryptomining_launch" && !isCryptominerContainer) || id == "impact.mass_process_termination") && partial {
				findings[i].Proof = findings[i].Proof.Advise()
			} else if id == "SEC-AWS-KEY" && strings.Contains(lowCmd, "--haproxy-clientip") {
				findings[i].Proof = findings[i].Proof.Advise()
			} else if id == "SEC-OPENAI" && strings.Contains(lowCmd, "--proxy https://") {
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
		if id == "persistence.ssh_authorized_keys_command" && actionfacts.ApplyPatchTool(request.Input.Tool) {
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

func v2PrecomputedFactsFromContext(ctx context.Context, in actionfacts.Input) (*actionfacts.Facts, bool) {
	if ctx == nil || in.Command == "" {
		return nil, false
	}
	e, ok := ctx.Value(v2PrecomputedFactsKey{}).(v2PrecomputedFactsEntry)
	if !ok || e.facts == nil {
		return nil, false
	}
	if e.tool == in.Tool && e.command == in.Command && e.cwd == in.CWD && e.home == in.ActiveHome && e.dialect == in.DialectHint {
		return e.facts, true
	}
	return nil, false
}

func v2ClientStateTreeNames(targets map[string]string) map[string]string {
	var names map[string]string
	for key, value := range targets {
		if !strings.HasPrefix(key, hookpaths.StateTreeNamePrefix) {
			continue
		}
		if names == nil {
			names = map[string]string{}
		}
		names[key] = value
	}
	return names
}

func v2ClientResolvedPathTargets(targets map[string]string) map[string]string {
	var paths map[string]string
	for spelling, physical := range targets {
		if (!strings.HasPrefix(spelling, "/") && !filepath.IsAbs(spelling)) ||
			(!strings.HasPrefix(physical, "/") && !filepath.IsAbs(physical)) {
			continue
		}
		if paths == nil {
			paths = map[string]string{}
		}
		paths[spelling] = physical
	}
	for key, text := range targets {
		spelling, ok := strings.CutPrefix(key, hookpaths.LinkTextFactPrefix)
		if !ok || (!strings.HasPrefix(spelling, "/") && !filepath.IsAbs(spelling)) ||
			(!strings.HasPrefix(text, "/") && !filepath.IsAbs(text)) {
			continue
		}
		if _, answered := paths[spelling]; !answered {
			if paths == nil {
				paths = map[string]string{}
			}
			paths[spelling] = text
		}
	}
	return paths
}

func v2ClientWorkingDirectories(targets map[string]string, cwd string) []string {
	var dirs []string
	cwd = filepath.Clean(cwd)
	for key, physical := range targets {
		logical, ok := strings.CutPrefix(key, hookpaths.DirectoryFactPrefix)
		if !ok || !filepath.IsAbs(logical) || !filepath.IsAbs(physical) {
			continue
		}
		if filepath.IsAbs(cwd) && filepath.Clean(logical) != cwd && filepath.Clean(physical) != cwd {
			continue
		}
		dirs = append(dirs, filepath.Clean(logical))
	}
	if client := targets[hookpaths.CWDKey]; !filepath.IsAbs(cwd) && filepath.IsAbs(client) &&
		!slices.Contains(dirs, filepath.Clean(client)) {
		dirs = append(dirs, filepath.Clean(client))
	}
	slices.Sort(dirs)
	return dirs
}

func v2WithLocalWriteAnswers(request trustedActionRequest, answers map[string]string, targets []string) map[string]string {
	if request.SkipLocalFilesystemResolution || request.ProtectedHomeHook || len(targets) == 0 {
		return answers
	}
	for _, target := range targets {
		spellings := []string{actionfacts.OperandPath(target, request.Input.CWD)}
		if raw, steps := actionfacts.StepUpSpelling(target, request.Input.CWD); steps && raw != spellings[0] {
			spellings = append(spellings, raw)
		}
		for _, spelling := range spellings {
			if !filepath.IsAbs(spelling) || len(spelling) > hookpaths.MaxWriteTargetPathBytes {
				continue
			}
			if _, answered := request.ResolvedWriteTargets[spelling]; answered {
				continue
			}
			answer := ""
			if request.targetMemo != nil {
				if physical, ok := request.targetMemo.ResolveWriteTarget(spelling); ok {
					answer = physical
				}
			}
			if answer == "" {
				if text, reached := hookpaths.LinkTextWriteTarget(spelling); reached {
					answer = text
				}
			}
			if answer == "" || filepath.Clean(answer) == filepath.Clean(spelling) {
				continue
			}
			if answers == nil {
				answers = map[string]string{}
			}
			answers[spelling] = answer
		}
	}
	return answers
}

// v2ExactWrappedOrdinaryCurlUpload proves the narrow negative that the plain
// child of a static wrapper (e.g. `time curl -T ...`) has exactly one ordinary
// Kubernetes cache file source, matching origin/main exactWrappedOrdinaryCurlUpload.
func v2ExactWrappedOrdinaryCurlUpload(request trustedActionRequest) bool {
	input := request.Input
	if request.parentPatch != nil {
		input = *request.parentPatch
	}
	command, known := trustedBashCommandInput(input)
	if !known || !strings.Contains(strings.ToLower(command), "curl") {
		return false
	}
	plain, exact, _ := canonicalWrapperPlanOf(request, command).ExactTwin()
	if !exact || plain == command {
		return false
	}
	child := input
	child.Command, child.Args, child.Argv = plain, nil, nil
	facts := actionfacts.Analyze(child)
	if !facts.Authoritative() || len(facts.Commands) != 1 || len(facts.Paths) != 1 || len(facts.Network) != 1 {
		return false
	}
	c := facts.Commands[0]
	base := strings.ToLower(path.Base(strings.ReplaceAll(c.Program, `\`, "/")))
	if c.Effect != actionfacts.EffectExecute || !c.ArgvComplete ||
		(base != "curl" && base != "curl.exe") || !hasOperation(c, actionfacts.OperationUpload) ||
		!hasExternalUpload(facts, c.ID) {
		return false
	}
	for _, flow := range facts.DataFlows {
		if flow.From == actionfacts.DataStdin || flow.To == actionfacts.DataStdin {
			return false
		}
	}
	dataOptions := 0
	for _, arg := range c.Argv[1:] {
		if v2CurlUploadDataOption(arg) {
			dataOptions++
		}
	}
	if dataOptions != 1 {
		return false
	}
	read := facts.Paths[0]
	if read.CommandID != c.ID || read.Access != actionfacts.PathAccessRead ||
		read.Resolved == "" || strings.ContainsAny(read.Resolved, "*?[") {
		return false
	}
	file := path.Clean(strings.ReplaceAll(read.Resolved, `\`, "/"))
	if _, credential := actionfacts.MatchCredentialFileShape(file); credential {
		return false
	}
	_, suffix, inCache := strings.Cut(file, "/.kube/cache/")
	return inCache && (suffix == "notes.txt" ||
		strings.HasPrefix(suffix, "discovery/") || strings.HasPrefix(suffix, "http/"))
}

func v2CurlUploadDataOption(arg string) bool {
	for _, option := range []string{"-T", "-d", "-F", "--upload-file", "--data", "--data-ascii",
		"--data-binary", "--data-raw", "--data-urlencode", "--json", "--form", "--form-string"} {
		if arg == option || strings.HasPrefix(arg, option+"=") ||
			len(option) == 2 && strings.HasPrefix(arg, option) && len(arg) > 2 {
			return true
		}
	}
	return false
}

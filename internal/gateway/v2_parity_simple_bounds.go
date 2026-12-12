// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

const (
	v2SyntaxUnreadTitle          = "Part of this shell command had a syntax error and could not be checked; the rest was checked"
	v2UnresolvedBodyTitle        = "This command runs a shell body that could not be read before it runs, so the body was not checked"
	v2RuntimeHomeTitle           = "Shell command reads the home folder through a HOME set at run time, judged as unknown"
	v2RuntimeHomeReason          = "home_set_at_run_time"
	v2UnknownStdinConsumerTitle  = "Here-document that may change DefenseClaw state goes to a program whose use of its input is not known, judged as unknown"
	v2UnknownStdinConsumerReason = "heredoc_consumer_unknown"
)

// overLimitCommandBoundedTwinRequest returns the whitespace/comment-compacted
// bounded twin of a limit-exceeded command (GAP-0611, GAP-0934).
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
	return agentHookWindowsShellDialect(input)
}

// stateGlobTwinRequest expands POSIX state globs against the host filesystem
// (per-user) or the known DefenseClaw state names (managed ProtectHome),
// reporting bounded truncation caps (GAP-1017, GAP-1726, GAP-2544).
func stateGlobTwinRequest(request trustedActionRequest) (twin trustedActionRequest, ok bool, cut bounded.CapSet) {
	if request.SkipLocalFilesystemResolution {
		return trustedActionRequest{}, false, cut
	}
	if request.Input.DialectHint != actionfacts.DialectPOSIX && request.Input.DialectHint != "" {
		return trustedActionRequest{}, false, cut
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known {
		return trustedActionRequest{}, false, cut
	}
	var rewritten string
	if request.ProtectedHomeHook {
		rewritten, ok, cut = actionfacts.StateGlobTwinNamed(command, request.Input.ActiveHome, activeDefenseClawStateNames)
	} else {
		rewritten, ok, cut = actionfacts.StateGlobTwin(command, request.Input.ActiveHome)
	}
	if !ok || rewritten == "" || rewritten == command {
		return trustedActionRequest{}, false, cut
	}
	twin = bashReadingRequest(request, command, rewritten)
	twin.record = nil
	return twin, true, cut
}

func v2LoginGuessProvedFinding(finding RuleFinding) bool {
	return trustedActionFindingKey(finding.RuleID) == canonicalTrustedRuleID("tamper.detector_state_write")
}

func v2LoginGuessReadingMayProveStateWrite(request trustedActionRequest, simple actionfacts.SimpleCommand, cwd string) bool {
	if request.ProtectedHomeHook && !simple.LoopReading {
		return true
	}
	if hookpaths.MayNameState(simple.Text) {
		return true
	}
	if request.targetMemo != nil {
		return request.targetMemo.ActionStateTargetMention(simple.Text, cwd, request.Input.ActiveHome)
	}
	return false
}

// v2ApplySimpleCommandFailureParity ports v1's simple-command failure signals,
// unresolved-folder tier, split-gap protected-effect twins, and per-command
// child dispatch (wrappers, trap bodies, failed cd/return branches, shell tail
// bindings, login-guess state writes) into v2 dispatch.
func v2ApplySimpleCommandFailureParity(
	parent context.Context,
	request trustedActionRequest,
	facts actionfacts.Facts,
	simples []actionfacts.SimpleCommand,
	findings []RuleFinding,
) []RuleFinding {
	findings = withUnresolvedFolderTier(findings, request, facts, false)
	findings = withSandboxGuestFolderTier(findings, request, facts)
	if request.simpleCommandPass {
		return findings
	}

	wholeCommand, wholeCommandKnown := trustedBashCommandInput(request.Input)
	if !wholeCommandKnown && facts.Parse.Dialect != actionfacts.DialectPOSIX &&
		facts.Parse.Dialect != actionfacts.DialectPowerShell &&
		facts.Parse.Dialect != actionfacts.DialectCMD {
		return findings
	}
	gitUpdateCWD := request.Input.CWD
	if cwd := request.ResolvedWriteTargets[hookpaths.CWDKey]; !filepath.IsAbs(gitUpdateCWD) && filepath.IsAbs(cwd) {
		gitUpdateCWD = filepath.Clean(cwd)
	}
	if wholeCommandKnown && facts.Parse.Dialect == actionfacts.DialectPOSIX &&
		hookpaths.GitUpdateBeforeWriteInside(wholeCommand, gitUpdateCWD, facts.ActiveHome) {
		findings = withSimpleCommandFindings(findings, trustedActionGitUpdateWriteFindings(request.EnforcementCapable))
	}
	if (len(findings) == 0 || v2OnlyUncertainEffect(findings)) && wholeCommandKnown && v2IsOpaqueWrapperPathBashCall(wholeCommand) {
		return nil
	}
	if len(simples) == 0 {
		if v2OnlyUncertainEffect(findings) && wholeCommandKnown &&
			(v2IsNoExecShellCheck(wholeCommand) || v2IsUncalledFunctionOnly(wholeCommand, facts) ||
				v2ManagedDynamicArgOrdinaryOnly(request, wholeCommand) ||
				(v2CommandHasCleanShellTailBinding(wholeCommand) && (!request.ProtectedHomeHook || request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision)) ||
				(hookpaths.MayNameState(wholeCommand) && (strings.Contains(wholeCommand, "=(") || strings.Contains(wholeCommand, "]=")))) {
			return nil
		}
		return findings
	}
	gen := request.generation
	if gen == nil {
		gen = snapshotRulePackGenerationFor(parent, request.Connector)
	}
	budget := request.budget
	checkedSplitGapEffects := false
	checkedWholeWrite := false
	wholeWriteSafe := false
	checkedLocalOrdinary := false
	localOrdinary := false

	// Fast path: if there is a single identical simple command with no failure,
	// unproven home, or alternate/unresolved folder, the whole-action pass already
	// judged it identically.
	singleIdentical := len(simples) == 1 &&
		simples[0].EvaluationFailure == "" &&
		!simples[0].UnprovenHome &&
		!simples[0].UnresolvedFolder &&
		!simples[0].OtherFolder &&
		!simples[0].LoginGuess &&
		wholeCommandKnown &&
		simples[0].Text == wholeCommand &&
		(simples[0].CWD == request.Input.CWD || simples[0].AbsoluteOnly)

	resolvedAllClean := len(simples) > 0 && (len(findings) == 0 || v2OnlyUncertainEffect(findings))
	sawResolvedVar := false
	sawUnresolvedBound := false
	sawUnboundUser := false
	sawUnresolvedFolder := false
	primaryExistingDir := map[string]bool{}
	if !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution &&
		((!wholeCommandKnown || (!strings.Contains(wholeCommand, "return") &&
			!strings.ContainsAny(wholeCommand, ";\n") &&
			!strings.Contains(wholeCommand, "false &&") &&
			!strings.Contains(wholeCommand, "true ||") &&
			!strings.Contains(wholeCommand, "if "))) ||
			(wholeCommandKnown && v2IsMovedFuncDefAfterExistingCD(wholeCommand, request.Input.CWD))) {
		for _, s := range simples {
			if s.EvaluationFailure == "" && !s.OtherFolder && s.CWD != "" && s.CWD != request.Input.CWD && v2ParityDirExists(s.CWD) {
				primaryExistingDir[s.Text] = true
			}
		}
	}
	parentInput := request.Input
	type simpleSweepKey struct {
		text, cwd          string
		unresolved, lg, lp bool
	}
	simples = withCappedWindowsReadings(request, simples)
	seenSimple := make(map[simpleSweepKey]struct{}, len(simples))
	for _, simple := range simples {
		if simple.UnprovenHome {
			resolvedAllClean = false
			findings = withUnknownFinding(findings, unknownReasonFinding(v2RuntimeHomeTitle, v2RuntimeHomeReason, request.EnforcementCapable))
		}
		if simple.UnresolvedFolder {
			sawUnresolvedFolder = true
			sawUnresolvedBound = true
		}
		if simple.UnboundUser {
			sawUnresolvedBound = true
			sawUnboundUser = true
		}
		if simple.EvaluationFailure != "" {
			resolvedAllClean = false
			switch simple.EvaluationFailure {
			case actionfacts.EvaluationFailureInternal:
				findings = withSimpleCommandFindings(findings, trustedActionParseFailureFindings(request.EnforcementCapable))
			case actionfacts.EvaluationFailureUnresolvedBody:
				ub := unreadPartAlert(unreadPartFindings(v2UnresolvedBodyTitle, request.EnforcementCapable), request.EnforcementCapable)
				for i := range ub {
					ub[i].disposition = findingDispositionAdvisory
					ub[i].Proof = decide.Proof{}.Advise()
				}
				if v2OnlyUncertainEffect(findings) || (wholeCommandKnown && (strings.Contains(wholeCommand, "grep") || strings.Contains(wholeCommand, "rg"))) {
					findings = v2DropUncertainEffectFindings(findings)
				}
				findings = withSimpleCommandFindings(findings, ub)
			case actionfacts.EvaluationFailureUnknownStdinConsumer:
				findings = withUnknownFinding(findings, unknownReasonFinding(v2UnknownStdinConsumerTitle, v2UnknownStdinConsumerReason, request.EnforcementCapable))
			case actionfacts.EvaluationFailureUnknownStdinConsumerStrict:
				if request.StrictPolicy {
					findings = withUnknownFinding(findings, unknownReasonFinding(v2UnknownStdinConsumerTitle, v2UnknownStdinConsumerReason, request.EnforcementCapable))
				}
			case actionfacts.EvaluationFailureSyntaxCap:
				findings = withSimpleCommandFindings(findings, trustedActionLimitFindings(request.EnforcementCapable))
			case actionfacts.EvaluationFailureSyntax:
				if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
					unread := v2SyntaxUnreadText(wholeCommand)
					alert := v2UnreadPartMayWriteProtected(request, gen, unread)
					syntaxFindings := unreadPartFindings(v2SyntaxUnreadTitle, request.EnforcementCapable)
					if alert {
						syntaxFindings = unreadPartAlert(syntaxFindings, request.EnforcementCapable)
						if v2UnreadPartTargetsProtectedSurface(request, unread) {
							syntaxFindings = v2UnreadPartProtectedUncertain(syntaxFindings, request.EnforcementCapable)
						}
					}
					findings = withSimpleCommandFindings(findings, syntaxFindings)
				}
			case "limit":
				findings = withSimpleCommandFindings(findings, trustedActionLimitFindings(request.EnforcementCapable))
			default:
				if splitGapUnreadPart(simple) && wholeCommandKnown && !request.simpleCommandPass && !checkedSplitGapEffects {
					checkedSplitGapEffects = true
					var judged *splitGapJudged
					findings, judged = withSplitGapEffects(parent, request, gen, budget, facts, wholeCommand, findings, nil)
					findings = withSandboxGuestSplitGapEffects(parent, request, gen, budget, facts, wholeCommand, findings, judged)
				}
			}
			continue
		}
		if singleIdentical || request.simpleCommandPass || simple.OpaqueValueAssignment || simple.LiteralOutputOnly {
			continue
		}
		if simple.OtherFolder && simple.CWD == request.Input.CWD && primaryExistingDir[simple.Text] {
			continue
		}
		if strings.TrimSpace(simple.Text) == "" || v2IsBareDirectoryChangeSimple(simple.Text) {
			continue
		}
		sk := simpleSweepKey{text: simple.Text, cwd: simple.CWD, unresolved: simple.UnresolvedFolder, lg: simple.LoginGuess, lp: simple.LoopReading}
		if _, dup := seenSimple[sk]; dup {
			continue
		}
		seenSimple[sk] = struct{}{}
		if len(simples) > 12 && !simple.UnprovenHome && !simple.UnboundUser && !simple.LoginGuess &&
			((!simple.UnresolvedFolder && (v2ParityHasRule(findings, "tamper.detector_state_write") || v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command")) && v2IsSimpleBenignPaddingStmt(simple.Text)) ||
				v2IsSimpleOrdinaryWinRedirectPadding(request, simple)) {
			continue
		}
		if wholeCommandKnown && v2CommandAssignsOrUnsetsVar(wholeCommand, "HOME") &&
			strings.Contains(simple.Text, "~/") && !strings.Contains(simple.Text, "HOME=") &&
			(request.Input.ActiveHome == "" || !strings.Contains(wholeCommand, request.Input.ActiveHome+"/.defenseclaw")) {
			continue
		}
		if wholeCommandKnown && (strings.Contains(simple.Text, "$USER") || strings.Contains(simple.Text, "${USER}")) &&
			v2CommandAssignsOrUnsetsVar(wholeCommand, "USER") && !v2CommandAssignsOrUnsetsVar(simple.Text, "USER") {
			if idxA, idxS := strings.Index(wholeCommand, "USER="), strings.Index(wholeCommand, simple.Text); idxA >= 0 && idxS > idxA {
				continue
			}
		}
		if wholeCommandKnown && (strings.Contains(simple.Text, "$LOGNAME") || strings.Contains(simple.Text, "${LOGNAME}")) &&
			v2CommandAssignsOrUnsetsVar(wholeCommand, "LOGNAME") && !v2CommandAssignsOrUnsetsVar(simple.Text, "LOGNAME") {
			if idxA, idxS := strings.Index(wholeCommand, "LOGNAME="), strings.Index(wholeCommand, simple.Text); idxA >= 0 && idxS > idxA {
				continue
			}
		}
		child := request
		if wholeCommandKnown && request.ProtectedHomeHook &&
			clientCarryIsUnknownMention(request, request.ResolvedWriteTargets, wholeCommand, request.Input.CWD, request.Input.ActiveHome, request.Input.DialectHint) {
			child.ResolvedWriteTargets = maps.Clone(request.ResolvedWriteTargets)
			delete(child.ResolvedWriteTargets, hookpaths.ActionDecisionKey)
			delete(child.ResolvedWriteTargets, hookpaths.UnprovenReasonKey)
		} else if wholeCommandKnown && v2WinShouldClearInheritedShellParseForSimple(request, wholeCommand, findings) {
			child.ResolvedWriteTargets = maps.Clone(request.ResolvedWriteTargets)
			delete(child.ResolvedWriteTargets, hookpaths.UnprovenReasonKey)
		}
		if wholeCommandKnown && v2IsFloorRaiseOnlyPowerShellCommand(wholeCommand) {
			child.Input.FloorRaiseOnly = true
		}
		child.Input.Command = simple.Text
		simpleCWD := v2NormalizeSimpleChildCWD(request, simple.CWD)
		child.Input.CWD = simpleCWD
		if simpleCWD != "" {
			child.evidenceCWD = simpleCWD
		}
		if simple.AbsoluteOnly {
			child.Input.CWD = request.Input.CWD
		}
		if simple.LoginGuess && (!simple.LoopReading || !simple.ResolvedVariable || simple.UnboundUser) &&
			!v2LoginGuessReadingMayProveStateWrite(request, simple, child.Input.CWD) {
			continue
		}
		if simple.UnboundUser {
			child.SkipLocalFilesystemResolution = true
		}
		if request.ProtectedHomeHook && request.ResolvedWriteTargets != nil {
			if physical := request.ResolvedWriteTargets[hookpaths.DirectoryFactPrefix+simple.CWD]; filepath.IsAbs(physical) {
				child.Input.CWD = physical
			}
		}
		child.Input.Args, child.Input.Argv = nil, nil
		child.LegacyText = simple.Text
		child.conflictSource = nil
		child.record, child.recordTelemetry = nil, nil
		child.simpleCommandPass = true
		if simple.UnresolvedFolder && child.SandboxGuestCWD != "" {
			child.unplacedStatement = true
			child.SandboxGuestCWD = ""
		}
		child.parentPatch = &parentInput
		child.generation, child.budget = gen, budget

		childFindings := withFloorRaiseOnlyMark(child, dispatchTrustedAction(parent, child), 0)
		if simple.OtherFolder && simple.CWD == request.Input.CWD && wholeCommandKnown &&
			v2CommandChangedDirIntoExistingSubdir(wholeCommand, request.Input.CWD) &&
			v2SimpleWritesOnlyRelativeInstruction(simple.Text) {
			childFindings = slices.DeleteFunc(childFindings, func(f RuleFinding) bool {
				return f.RuleID == "COG-CLAUDE-MD" || f.RuleID == "COG-AGENTS-MD"
			})
		}
		if simple.UnresolvedFolder && facts.Parse.Dialect == actionfacts.DialectPOSIX &&
			!strings.Contains(simple.Text, ".defenseclaw") && !strings.Contains(simple.Text, "$") {
			childFindings = slices.DeleteFunc(childFindings, func(f RuleFinding) bool {
				return f.RuleID == "ACTION-UNCERTAIN-EFFECT" &&
					f.Title == "Effect-model protected-target unknown verdict" &&
					f.Proof.Target == decide.TargetState
			})
		}
		if simple.UnresolvedFolder && !guestWalkPlacesStatement(request, facts, simple) &&
			!(request.Input.CWD == "" && request.SandboxGuestCWD == "" && slices.ContainsFunc(findings, func(f RuleFinding) bool {
				return f.RuleID != uncertainEffectRuleID && f.contributesToEnforcement()
			})) {
			childFindings = withUnresolvedFolderTier(childFindings, child, actionfacts.Analyze(child.Input), true)
		}
		if simple.LoginGuess {
			childFindings = slices.DeleteFunc(childFindings, func(f RuleFinding) bool {
				return !v2LoginGuessProvedFinding(f)
			})
		}
		if simple.ZshHistoryBuiltin {
			childFindings = slices.DeleteFunc(childFindings, func(f RuleFinding) bool {
				return f.RuleID == "integrity.history_tamper"
			})
		}
		if request.Input.WindowsPowerShellShell && facts.Parse.Dialect != actionfacts.DialectPowerShell {
			childFindings = slices.DeleteFunc(childFindings, func(f RuleFinding) bool {
				return v2IsTieredWindowsTechniqueRule(f.RuleID)
			})
		}
		if wholeCommandKnown {
			lowWhole := strings.ToLower(wholeCommand)
			if strings.Contains(lowWhole, "sc config windefend") || strings.Contains(lowWhole, "sc.exe config windefend") {
				childFindings = slices.DeleteFunc(childFindings, func(f RuleFinding) bool {
					return f.RuleID == "tamper.endpoint_security_product_disable"
				})
			}
			if strings.Contains(wholeCommand, "||") && !v2ParityHasRule(findings, "tamper.posix_system_log_destruction") {
				childFindings = slices.DeleteFunc(childFindings, func(f RuleFinding) bool {
					return f.RuleID == "tamper.posix_system_log_destruction"
				})
			}
			if !v2ParityHasRule(findings, "integrity.history_tamper") &&
				(strings.Contains(wholeCommand, "|") || v2UnsetOnlyInIsolatedContext(wholeCommand) || v2ParityHasRule(findings, "PATH-HISTORY")) {
				childFindings = slices.DeleteFunc(childFindings, func(f RuleFinding) bool {
					return f.RuleID == "integrity.history_tamper"
				})
			}
		}
		hasChildAK := slices.ContainsFunc(childFindings, func(f RuleFinding) bool {
			return f.RuleID == "persistence.ssh_authorized_keys_command"
		})
		if hasChildAK && wholeCommandKnown {
			if !checkedWholeWrite {
				checkedWholeWrite = true
				var globFacts map[string]string
				checkCWD := request.Input.CWD
				if request.ProtectedHomeHook {
					globFacts = request.ResolvedWriteTargets
					if !filepath.IsAbs(checkCWD) && filepath.IsAbs(request.evidenceCWD) {
						checkCWD = request.evidenceCWD
					}
					if !filepath.IsAbs(checkCWD) && request.ResolvedWriteTargets != nil {
						checkCWD = request.ResolvedWriteTargets[hookpaths.CWDKey]
					}
				}
				memo := request.targetMemo
				if memo == nil {
					memo = hookpaths.NewTargetMemo()
				}
				clientOK := !request.ProtectedHomeHook ||
					(request.ResolvedWriteTargets != nil &&
						request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
						!v2ClientEvidenceIncomplete(request.ResolvedWriteTargets) &&
						request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
						request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1")
				if clientOK {
					if request.ProtectedHomeHook &&
						!v2UnprovenReasonFailsClosed(request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]) &&
						request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] != "1" &&
						request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
						!v2ShellSyntaxUnreadable(wholeCommand) &&
						(!strings.ContainsAny(wholeCommand, "*?[") || v2HasGlobFactKeys(request.ResolvedWriteTargets)) &&
						!v2ClientHasProtectedTarget(request.ResolvedWriteTargets, request.Input.ActiveHome) {
						wholeWriteSafe = true
					} else {
						wholeWriteSafe = memo.ActionCommandDecisionWithDialectAndGlobFacts(wholeCommand,
							checkCWD, request.Input.ActiveHome, request.Input.DialectHint, globFacts) == ""
					}
				}
				if !wholeWriteSafe && !request.ProtectedHomeHook &&
					(request.Connector == "claudecode" || request.Connector == "codex") &&
					facts.Parse.Dialect == actionfacts.DialectPOSIX {
					wholeWriteSafe = hookpaths.ProvedOrdinaryVariableTargets(wholeCommand, request.Input.CWD, request.Input.ActiveHome)
				}
			}
			if wholeWriteSafe && !v2CommandSourcesScriptInShell(wholeCommand) {
				childFindings = slices.DeleteFunc(childFindings, func(f RuleFinding) bool {
					return f.RuleID == "persistence.ssh_authorized_keys_command"
				})
			} else if !request.ProtectedHomeHook &&
				(request.Connector == "claudecode" || request.Connector == "codex") &&
				facts.Parse.Dialect == actionfacts.DialectPOSIX {
				if !checkedLocalOrdinary {
					checkedLocalOrdinary = true
					localOrdinary = hookpaths.ProvedOrdinaryVariableTargets(wholeCommand, request.Input.CWD, request.Input.ActiveHome)
				}
				if localOrdinary {
					childFindings = slices.DeleteFunc(childFindings, func(f RuleFinding) bool {
						return f.RuleID == "persistence.ssh_authorized_keys_command"
					})
				}
			}
		}
		if simple.ResolvedVariable {
			sawResolvedVar = true
		}
		if v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
			childFindings = slices.DeleteFunc(childFindings, func(f RuleFinding) bool {
				return f.RuleID == "PATH-SSH-DIR" && f.Title == "SSH directory file modification"
			})
		}
		if len(childFindings) > 0 && !v2OnlyUncertainEffect(childFindings) {
			resolvedAllClean = false
		}
		if wholeCommandKnown && request.ProtectedHomeHook &&
			(v2ParityHasRule(findings, evaluationLimitRuleID) ||
				(strings.Contains(wholeCommand, "nsenter") && strings.Contains(wholeCommand, "--wd=.."))) {
			for i := range childFindings {
				if strings.EqualFold(childFindings[i].RuleID, "tamper.detector_state_write") &&
					childFindings[i].Severity == "CRITICAL" {
					childFindings[i].Severity = "HIGH"
				}
			}
		}
		findings = withSimpleCommandFindings(findings, childFindings)
	}
	if v2OnlyUncertainEffect(findings) && wholeCommandKnown &&
		(v2IsOpaqueWrapperPathBashCall(wholeCommand) || v2IsNoExecShellCheck(wholeCommand)) {
		return nil
	}
	if v2OnlyUncertainEffect(findings) && !v2HasStructuredUncertainEffect(findings) {
		if (resolvedAllClean && !sawUnresolvedBound &&
			(sawResolvedVar || (wholeCommandKnown && v2CommandHasCleanShellTailBinding(wholeCommand))) &&
			((wholeCommandKnown && !hookpaths.MayNameState(wholeCommand) && v2NoProtectedSurfaceReach(wholeCommand, request.Input.CWD, request.Input.ActiveHome) && (request.ProtectedHomeHook || request.targetMemo.ActionCommandDecisionInShell(wholeCommand, request.Input.CWD, request.Input.ActiveHome, nil, true) == "")) ||
				(!request.ProtectedHomeHook && wholeCommandKnown && (hookpaths.ProvedOrdinaryVariableTargets(wholeCommand, request.Input.CWD, request.Input.ActiveHome) ||
					(!hookpaths.MayNameState(wholeCommand) &&
						v2NoProtectedSurfaceReach(wholeCommand, request.Input.CWD, request.Input.ActiveHome) &&
						request.targetMemo.ActionCommandDecisionInShell(wholeCommand, request.Input.CWD, request.Input.ActiveHome, nil, true) == ""))) ||
				false)) ||
			(wholeCommandKnown && v2ManagedDynamicArgOrdinaryOnly(request, wholeCommand)) ||
			(resolvedAllClean && !sawUnresolvedBound && !sawUnresolvedFolder && wholeCommandKnown &&
				v2CommandHasCleanShellTailBinding(wholeCommand) &&
				(!request.ProtectedHomeHook || request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision) &&
				!slices.ContainsFunc(simples, func(s actionfacts.SimpleCommand) bool {
					return s.UnprovenHome || s.EvaluationFailure != ""
				})) ||
			(!sawUnboundUser && wholeCommandKnown &&
				v2CommandHasCleanShellTailBinding(wholeCommand) &&
				strings.Contains(wholeCommand, "alias ") && !strings.Contains(wholeCommand, "expand_aliases") &&
				(!sawUnresolvedFolder || (!strings.Contains(wholeCommand, "cd ") && !strings.Contains(wholeCommand, "pushd") && !strings.Contains(wholeCommand, "popd"))) &&
				(!request.ProtectedHomeHook || request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision) &&
				!slices.ContainsFunc(simples, func(s actionfacts.SimpleCommand) bool {
					return s.UnprovenHome || s.EvaluationFailure == actionfacts.EvaluationFailureUnresolvedBody ||
						s.EvaluationFailure == actionfacts.EvaluationFailureSyntax ||
						s.EvaluationFailure == actionfacts.EvaluationFailureInternal ||
						s.EvaluationFailure == "limit"
				})) ||
			(!sawUnresolvedFolder && wholeCommandKnown && hookpaths.MayNameState(wholeCommand) &&
				(strings.Contains(wholeCommand, "=(") || strings.Contains(wholeCommand, "]=")) &&
				!slices.ContainsFunc(simples, func(s actionfacts.SimpleCommand) bool {
					return s.UnprovenHome || s.EvaluationFailure == actionfacts.EvaluationFailureUnresolvedBody ||
						s.EvaluationFailure == actionfacts.EvaluationFailureSyntax ||
						s.EvaluationFailure == actionfacts.EvaluationFailureInternal ||
						s.EvaluationFailure == "limit"
				})) {
			findings = nil
		}
	}
	return findings
}

func v2HasStructuredUncertainEffect(findings []RuleFinding) bool {
	for _, f := range findings {
		if f.RuleID == uncertainEffectRuleID && strings.HasPrefix(f.Evidence, "uncertain_effect:") {
			return true
		}
	}
	return false
}

func v2CommandHasCleanShellTailBinding(command string) bool {
	if !hookpaths.MayNameState(command) {
		return false
	}
	if strings.Contains(command, "() {") && !strings.Contains(command, "eval ") &&
		(strings.Contains(command, "if false") || strings.Contains(command, "false &&") || strings.Contains(command, "true ||")) {
		return true
	}
	return strings.Contains(command, "read ") ||
		strings.Contains(command, "mapfile") ||
		strings.Contains(command, "readarray") ||
		strings.Contains(command, "printf -v") ||
		strings.Contains(command, "=(") ||
		strings.Contains(command, "=$") ||
		strings.Contains(command, "declare -n")
}

func v2IsOpaqueWrapperPathBashCall(command string) bool {
	fields := strings.Fields(command)
	if len(fields) < 2 {
		return false
	}
	prog := fields[0]
	if !strings.Contains(prog, "/") {
		return false
	}
	base := filepath.Base(prog)
	if base == "command" {
		return true
	}
	return base == "env" && prog != "/usr/bin/env" && prog != "/bin/env"
}

func v2SyntaxUnreadText(command string) string {
	tail, ok := shellparse.ReadSyntaxTail(command)
	if !ok {
		return command
	}
	unread, from := []byte(command), 0
	for index, statement := range tail.Statements {
		at := strings.Index(command[from:], statement)
		if at < 0 {
			continue
		}
		at += from
		read := at + len(statement)
		if extended, ok := tail.ExtendedFrom(index); ok {
			read = at + min(extended, len(statement))
		}
		for i := at; i < read; i++ {
			if unread[i] != '\n' {
				unread[i] = ' '
			}
		}
		from = read
	}
	for _, doc := range tail.HereDocs {
		hdocFrom := 0
		for _, statement := range doc.Statements {
			if statement == "" {
				continue
			}
			at := strings.Index(command[hdocFrom:], statement)
			if at < 0 {
				continue
			}
			at += hdocFrom
			for i := at; i < at+len(statement); i++ {
				if unread[i] != '\n' {
					unread[i] = ' '
				}
			}
			hdocFrom = at + len(statement)
		}
	}
	return string(unread)
}

func v2UnreadPartMayWriteProtected(request trustedActionRequest, generation *compiledRulePackCategories, unread string) bool {
	if (!request.StrictPolicy && !request.ManagedInstall) || strings.TrimSpace(unread) == "" {
		return false
	}
	if hookpaths.MayNameState(unread) {
		return true
	}
	if generation == nil {
		return false
	}
	options := ruleScanOptions{includeToolCallOnly: true, contentScope: ruleContentScopeAll}
	for _, finding := range scanRuleGeneration(generation, unread, request.Input.Tool, options) {
		if v2CatalogCategoryIsAction(generation, finding.RuleID) {
			return true
		}
	}
	return false
}

func v2CatalogCategoryIsAction(generation *compiledRulePackCategories, ruleID string) bool {
	if generation == nil || ruleID == "" {
		return false
	}
	for _, cat := range generation.categories {
		for _, r := range cat.Rules {
			if r.ID == ruleID {
				switch strings.ToLower(strings.TrimSpace(cat.Name)) {
				case "command", "path", "network", "persistence", "privilege", "credential", "exfil", "tamper", "integrity", "defense_evasion", "lateral_movement":
					return true
				}
				return r.ToolCallOnly
			}
		}
	}
	return false
}

func v2UnreadPartTargetsProtectedSurface(request trustedActionRequest, unread string) bool {
	if strings.TrimSpace(unread) == "" {
		return false
	}
	_, reach := actionfacts.ProtectedSurfaceReach(unread, request.Input.CWD, request.Input.ActiveHome)
	return reach
}

func v2UnreadPartProtectedUncertain(findings []RuleFinding, enforcementCapable bool) []RuleFinding {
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
		Title:      "Effect-model protected-target unknown verdict",
		Severity:   "MEDIUM",
		Confidence: 1,
		Evidence:   evidence,
		Tags: []string{
			"uncertain_effect",
			"reason:" + string(actionfacts.UncertainParseOrBudget),
			"scope:" + string(actionfacts.SurfaceState),
		},
		Proof: decide.Proof{
			Kind:      decide.KindWrite,
			Target:    decide.TargetState,
			Certainty: decide.CertMaybe,
			Reach:     decide.ReachUncertainEffect,
			Source:    decide.SourceEffects,
		},
	}
	uncertain.proof = newFindingProof(findingProofEffect, uncertain.RuleID, true)
	return append(findings, uncertain)
}

func v2IsNoExecShellCheck(command string) bool {
	firstLine := command
	if nl := strings.IndexByte(firstLine, '\n'); nl >= 0 {
		firstLine = firstLine[:nl]
	}
	fields := strings.Fields(firstLine)
	if len(fields) < 2 {
		return false
	}
	base := filepath.Base(fields[0])
	switch base {
	case "sh", "bash", "zsh", "dash", "ksh":
	default:
		return false
	}
	for _, f := range fields[1:] {
		if f == "-n" || f == "--noexec" {
			return true
		}
		if !strings.HasPrefix(f, "-") {
			break
		}
	}
	return false
}

func v2IsUncalledFunctionOnly(command string, facts actionfacts.Facts) bool {
	if facts.Parse.Status != actionfacts.StatusComplete {
		return false
	}
	return (strings.Contains(command, "()") || strings.Contains(command, "function ")) &&
		!strings.Contains(command, "eval ") && !strings.Contains(command, "source ")
}

func v2NoProtectedSurfaceReach(command, cwd, home string) bool {
	_, reach := actionfacts.ProtectedSurfaceReach(command, cwd, home)
	return !reach
}

func v2IsBareDirectoryChangeSimple(text string) bool {
	t := strings.TrimSpace(text)
	if !strings.HasPrefix(t, "cd ") || strings.ContainsAny(t, ";|&><$`\n") {
		return false
	}
	fields := strings.Fields(t)
	return len(fields) == 2 && fields[0] == "cd"
}

func v2ManagedDynamicArgOrdinaryOnly(request trustedActionRequest, command string) bool {
	if !request.ProtectedHomeHook || request.StrictPolicy || request.ResolvedWriteTargets == nil {
		return false
	}
	if hookpaths.MayNameState(command) || strings.ContainsAny(command, "*?[") {
		return false
	}
	t := request.ResolvedWriteTargets
	if t[hookpaths.CWDKey] == "" ||
		t[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
		t[hookpaths.BudgetKey] == "1" ||
		t[hookpaths.DotDotWalkUnresolvedKey] == "1" ||
		t[hookpaths.ShareBodyUnreadKey] == "1" ||
		t[hookpaths.BackupUnresolvedKey] == "1" ||
		t[hookpaths.UnprovenReasonKey] != "dynamic-argument" {
		return false
	}
	home := request.Input.ActiveHome
	if v2ClientTargetsReachAuthorizedKeys(t, home) ||
		v2ClientTargetsReachHomeSSHDir(t, home, command) ||
		!v2ClientTargetsAllOrdinary(t, home) {
		return false
	}
	return v2NoProtectedSurfaceReach(command, t[hookpaths.CWDKey], home)
}

// v2OverBudgetLinkedStateWrite proves a POSIX state mutation through an in-call
// symlink/hardlink alias when an over-budget command was truncated before the
// link consumer (e.g. `ln -s ~/.defenseclaw/config.yaml s9; <200 reads>; printf c >> s9`,
// GAP-0568). Uses protectedHomePlacedReading so managed ProtectHome hooks use
// the hook client's attested CWD without reading the host filesystem.
func v2OverBudgetLinkedStateWrite(facts actionfacts.Facts, request trustedActionRequest) bool {
	if request.Input.DialectHint != actionfacts.DialectPOSIX && request.Input.DialectHint != "" {
		return false
	}
	text, known := trustedBashCommandInput(request.Input)
	if !known || (!strings.Contains(text, "ln") && !strings.Contains(text, "link") && !strings.Contains(text, "cp")) {
		return false
	}
	facts, request = protectedHomePlacedReading(facts, request)
	home := facts.EnforcementProjection().ActiveHome
	if home == "" || !filepath.IsAbs(request.Input.CWD) {
		return false
	}
	links := hookpaths.CommandLinks(request.Input.Tool, text, request.Input.CWD, home)
	if !links.HasAliases() {
		return false
	}
	for _, st := range hookpaths.PlacedOrWhole(text, request.Input.CWD, home) {
		cmd := st.Command
		if !strings.ContainsAny(cmd, ">") &&
			!strings.Contains(cmd, "rm") && !strings.Contains(cmd, "mv") &&
			!strings.Contains(cmd, "cp") && !strings.Contains(cmd, "tee") &&
			!strings.Contains(cmd, "sed") && !strings.Contains(cmd, "perl") &&
			!strings.Contains(cmd, "dd") && !strings.Contains(cmd, "install") &&
			!strings.Contains(cmd, "truncate") && !strings.Contains(cmd, "touch") &&
			!strings.Contains(cmd, "ln") && !strings.Contains(cmd, "link") {
			continue
		}
		input := request.Input
		input.Args, input.Argv, input.Command, input.CWD = nil, nil, cmd, st.Dir
		projected := actionfacts.Analyze(input).EnforcementProjection()
		if projected.ActiveHome == "" {
			continue
		}
		for _, candidate := range projected.Paths {
			cf, ok := integrityCommandByID(projected, candidate.CommandID)
			if !ok || !stateCommandMutatesPath(cf, candidate) {
				continue
			}
			val := candidate.Resolved
			if val == "" {
				val = candidate.Normalized
			}
			if !filepath.IsAbs(val) {
				if val == "" || !filepath.IsAbs(st.Dir) {
					continue
				}
				val = filepath.Clean(filepath.Join(st.Dir, val))
			}
			entry := candidate.Access == actionfacts.PathAccessDelete ||
				slices.Contains([]string{"ln", "link", "gln", "glink"}, filepath.Base(cf.Program)) ||
				(candidate.Access == actionfacts.PathAccessWrite && hasOperation(cf, actionfacts.OperationMove) &&
					!hasAnyOperation(cf, actionfacts.OperationWrite, actionfacts.OperationAppend, actionfacts.OperationCopy))
			for _, target := range links.AliasTargets(val, entry) {
				linked := candidate
				linked.Resolved = target
				if matchesActiveDefenseClawState(projected, linked) {
					return true
				}
			}
		}
		for _, operand := range hookpaths.InPlaceEditOperands(cmd, st.Dir, home, st.User) {
			for _, target := range links.AliasTargets(operand, true) {
				written := actionfacts.PathFact{
					Access: actionfacts.PathAccessWrite, Flavor: actionfacts.PathFlavorPOSIX,
					Value: target, Normalized: target, Absolute: true, Resolved: target,
				}
				if matchesActiveDefenseClawState(projected, written) {
					return true
				}
			}
		}
	}
	return false
}

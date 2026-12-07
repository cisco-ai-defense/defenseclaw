// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"mvdan.cc/sh/v3/syntax"
)

const (
	promotedArtifactMaxBytes   = 64 << 10
	promotedArtifactReadLimit  = 500 * time.Millisecond
	promotedArtifactHookBudget = 750 * time.Millisecond
	promotedArtifactMaxReaders = 4
)

var promotedArtifactReadSlots = make(chan struct{}, promotedArtifactMaxReaders)

// safeApplyExperimentalArtifactPromotion inspects an exact script only when a
// synchronous tool proposal is about to execute, source, or load it. It does
// not scan every file write and does not trust write-time fragments: the
// current bytes are reopened and parsed at the execution boundary. This is a
// best-effort gate; the upstream agent still executes the pathname after the
// hook returns rather than an immutable DefenseClaw-owned snapshot.
func (a *APIServer) safeApplyExperimentalArtifactPromotion(
	ctx context.Context,
	profile connector.HookProfile,
	req agentHookRequest,
	original agentHookResponse,
	latency time.Duration,
) (resp agentHookResponse) {
	resp = original
	defer func() {
		if recovered := recover(); recovered != nil {
			a.handleHookPanic(
				ctx,
				req.ConnectorName,
				req.HookEventName,
				"experimental artifact promotion",
			)
			if original.Action == guardrailActionBlock {
				resp = original
			} else {
				resp = a.hookPanicResponse(ctx, req.ConnectorName, req, nil, req.Payload)
			}
		}
	}()
	hookStageForTest(ctx, "artifact")
	if a == nil || ManagedEnterpriseActive() || req.toolChain == nil ||
		original.Action == guardrailActionBlock ||
		original.RawAction == guardrailActionBlock ||
		!req.toolChain.recorded ||
		!artifactPromotionEvent(profile, req) {
		return resp
	}
	caps := profile.Capabilities
	preExecutionBoundary := caps.CanBlock && eventIn(req.HookEventName, caps.BlockEvents)
	// artifactCtx ends the stage's own work at promotedArtifactHookBudget, but
	// not a member's wait for a walk slot: the walks draw on the request's
	// wait (hookWalkBudgetFrom(ctx), RV-0674T F4), whose done is the handler's
	// ctx, and getWithin ignores the ctx it is read with when a budget is
	// set. So when the request has waited nothing before, a walk of the
	// artifact stage can wait up to the request budget (about 1 s), past this
	// 750 ms, and the stage can run that long, about 250 ms over the stage
	// bound. The whole request waits at most about 1.0 s for slots, where the
	// evaluation and the stage waited separately before (about 1.0 s and
	// 0.75 s: 1.75 s). No verdict depends on it: the rule loop stops on
	// artifactCtx.Err() at 750 ms either way (substrate-1:GAP-1114).
	artifactCtx, cancel := context.WithTimeout(ctx, promotedArtifactHookBudget)
	defer cancel()
	findings := promotedArtifactFindings(
		artifactCtx,
		req,
		req.toolChain.facts,
		preExecutionBoundary,
		func(observation trustedActionTelemetry) {
			a.recordParserUncertaintyMetricV8(
				artifactCtx,
				req.ConnectorName,
				observation.ParserUncertaintyCount,
			)
		},
	)
	if len(findings) == 0 {
		return resp
	}
	intent := guardrailActionAllow
	decisive := enforceableRuleFindings(findings)
	if i := slices.IndexFunc(findings, func(f RuleFinding) bool { return f.RuleID == artifactUnreadRuleID }); i >= 0 {
		decisive = append(decisive, findings[i])
	}
	if len(decisive) > 0 {
		intent = profileMeetActionForFindings(ctx, a.decisionConfig(ctx), req.ConnectorName, decisive, true, false)
	}
	resp = mergeAgentHookFindings(profile, req, resp, findings, intent)
	if !req.SuppressCorrelationEmit {
		eval := a.emitHookRuleFindings(
			ctx,
			req.ConnectorName,
			req.HookEventName,
			&ToolInspectVerdict{
				Action:           resp.Action,
				Severity:         HighestSeverity(findings),
				Findings:         FindingStrings(findings),
				DetailedFindings: findings,
			},
			"artifact_execution",
			latency,
		)
		if resp.EvaluationID == "" {
			resp.EvaluationID = eval.EvaluationID
		}
		resp.RuleIDs = mergeBoundedRuleIDs(8, eval.RuleIDs, resp.RuleIDs)
	}
	return resp
}

// artifactPromotionEvent reports whether a hook event is a tool proposal
// whose script operands the artifact gate reads: the structured action event
// of the connector tool lifecycle contract, or, for a connector that has no
// lifecycle contract and no version gate (Kiro: not-gated), an event that
// carries a tool call and that the connector can block on. Gated on the contract alone, a script named on a
// Kiro command line was never read, so a script that Claude Code and every
// other hook connector blocks ran unblocked under Kiro (rel-1-0-10:GAP-0777).
// The gate is a same-request decision; it needs no invocation join.
func artifactPromotionEvent(profile connector.HookProfile, req agentHookRequest) bool {
	if profile.ExperimentalToolLifecycleEligible() {
		return profile.ToolCallLifecycle.RouteForEvent(req.HookEventName) ==
			connector.ToolEventRouteStructuredAction
	}
	if profile.ToolCallLifecycle.Version != 0 {
		return false
	}
	switch profile.CompatibilityStatus {
	case connector.HookCompatibilityKnown, connector.HookCompatibilityUnversioned, connector.HookCompatibilityNotGated:
	default:
		return false
	}
	caps := profile.Capabilities
	return strings.TrimSpace(req.ToolName) != "" && caps.CanBlock && eventIn(req.HookEventName, caps.BlockEvents)
}

func promotedArtifactFindings(
	ctx context.Context,
	req agentHookRequest,
	facts actionfacts.Facts,
	preExecutionBoundary bool,
	recordTelemetry func(trustedActionTelemetry),
) []RuleFinding {
	candidates := promotedArtifactCandidates(facts)
	candidates = append(candidates, promotedArtifactNativeShellSourceCandidates(ctx, req, facts, candidates)...)
	if len(candidates) == 0 {
		return nil
	}
	// A strictest combination of profiles judges every artifact with each
	// member's own rules (one list of findings each); any other profile
	// judges it with its own.
	members := []*compiledRulePackCategories{nil}
	generation := snapshotRulePackGenerationFor(ctx, req.ConnectorName)
	if generation != nil && len(generation.members) > 0 {
		members = generation.members
	}
	findings := make([][]RuleFinding, len(members))
	seenRules := make([]map[string]int, len(members))
	for i := range seenRules {
		seenRules[i] = make(map[string]int)
	}
	// late: a script was not read, or not judged to the end, within the
	// hook call (artifactUnreadFindings); overBound: a script was read but
	// its analysis stopped at a bound of its own; lateEnforceable: one of
	// them was a candidate that may block at this boundary.
	late, overBound, lateEnforceable := false, false, false
	for _, candidate := range candidates {
		body, dialect, ok, unreadInTime := readPromotedArtifactBounded(
			ctx,
			candidate.path,
			candidate.dialect,
		)
		if !ok {
			if unreadInTime {
				late = true
				lateEnforceable = lateEnforceable || (preExecutionBoundary &&
					(candidate.sourceProved || promotedArtifactCandidateEnforcementEligible(facts, candidate)))
			}
			continue
		}
		analysisBody := promotedArtifactAnalysisBody(body)
		input := actionfacts.Input{
			Tool:                                     "shell",
			Command:                                  string(analysisBody),
			CWD:                                      facts.CWD,
			ActiveHome:                               hookActiveHome(ctx),
			ActiveAgentFiles:                         append([]string(nil), facts.ActiveAgentFiles...),
			ActiveAgentFilesCaseInsensitive:          append([]string(nil), facts.ActiveAgentFilesCaseInsensitive...),
			ActiveAgentFilesCaseInsensitiveUncertain: facts.ActiveAgentFilesCaseInsensitiveUncertain,
			ActiveAgentFilesUncertain:                facts.ActiveAgentFilesUncertain,
			DialectHint:                              dialect,
			// The script's walks draw on the request's wait, the artifact's
			// facts the chain reads (recordArtifactTrustedAction) as the
			// dispatch's (RV-0674T F4). That wait ends with the request, not
			// with the stage's 750 ms artifactCtx, so a walk here can wait up
			// to the request budget of about 1 s (substrate-1:GAP-1114).
			CredentialWalkBudget: hookWalkBudgetFrom(ctx),
		}
		var wslBodies []string
		if windowsHookHost() && !isSandboxHookRequest(ctx) &&
			strings.EqualFold(req.ToolName, "Bash") && dialect == actionfacts.DialectPOSIX &&
			(candidate.wslSource || promotedArtifactWSLBashLauncher(facts, candidate)) {
			wslBodies = actionfacts.WSLDriveBodyTwins(string(analysisBody), input.ActiveHome)
		}
		artifactFacts := actionfacts.Analyze(input)
		bodyFacts := promotedArtifactBodyEnforcementFacts(input, artifactFacts)
		outerCandidateEnforceable := preExecutionBoundary &&
			(candidate.sourceProved || promotedArtifactCandidateEnforcementEligible(facts, candidate))
		enforcementCapable := outerCandidateEnforceable &&
			bodyFacts.Authoritative() &&
			bodyFacts.EnforcementEligible() &&
			promotedArtifactSequentialReachabilityEligible(bodyFacts)
		if artifactFacts.Parse.Status == actionfacts.StatusLimitExceeded {
			// The analysis of the script stopped at a bound of its own (more
			// operands or statements than it reads): what the readers find
			// below cannot block, so the script is judged only in part. It
			// gets the answer of a script not judged to the end, as a script
			// whose reading the hook budget cut short does, whatever the
			// time the read took. Before, the same script was an allow when
			// read fast and an alert when read slowly, a verdict that
			// followed the load of the machine (rel-1-0-10:GAP-2457).
			overBound = true
			lateEnforceable = lateEnforceable || outerCandidateEnforceable
		}
		lists := make([][]RuleFinding, 0, len(members))
		var observed trustedActionTelemetry
		// The members judge one artifact within one budget, as one profile does.
		var budget *trustedActionBudget
		if len(members) > 1 {
			budget = newTrustedActionBudget(true)
		}
		for i, member := range members {
			matched := dispatchTrustedAction(ctx, trustedActionRequest{
				Input:              input,
				LegacyText:         string(body),
				ArtifactBody:       true,
				Connector:          req.ConnectorName,
				EnforcementCapable: enforcementCapable,
				recordTelemetry:    func(telemetry trustedActionTelemetry) { observed.widen(telemetry) },
				generation:         member,
				budget:             budget,
			})
			if candidate.sourceProved && slices.ContainsFunc(matched, func(f RuleFinding) bool {
				return f.RuleID == parseFailureRuleID || f.proof.kind == findingProofEvaluationFailure
			}) {
				// The file was read, but a nested child was not. The static
				// script path cannot turn that unknown child into an allow.
				matched = withUnknownFinding(matched, unknownReasonFinding(
					"POSIX shell source could not be read completely before execution",
					"posix_shell_source_unread", outerCandidateEnforceable))
			}
			for _, body := range wslBodies {
				mappedInput := input
				mappedInput.Command = body
				mappedInput.WindowsHookHost = true
				mappedFacts := actionfacts.Analyze(mappedInput)
				mappedEnforcement := enforcementCapable && mappedFacts.Authoritative() &&
					mappedFacts.EnforcementEligible() && promotedArtifactSequentialReachabilityEligible(mappedFacts)
				mapped := dispatchTrustedAction(ctx, trustedActionRequest{
					Input:              mappedInput,
					LegacyText:         body,
					ArtifactBody:       true,
					Connector:          req.ConnectorName,
					EnforcementCapable: mappedEnforcement,
					recordTelemetry:    func(telemetry trustedActionTelemetry) { observed.widen(telemetry) },
					generation:         member,
					budget:             budget,
				})
				mapped = slices.DeleteFunc(mapped, func(f RuleFinding) bool {
					id := canonicalTrustedRuleID(f.RuleID)
					return f.proof.kind == findingProofEvaluationFailure ||
						id == canonicalTrustedRuleID(parseFailureRuleID) || id == evaluationLimitRuleID
				})
				matched = withRaiseOnlyTwinFindings(matched, mapped)
			}
			if generation != nil && i < len(generation.memberNames) {
				for j := range matched {
					matched[j].profile = generation.memberNames[i]
				}
			}
			lists = append(lists, matched)
			for _, finding := range matched {
				finding.Tags = appendUniqueStrings(finding.Tags, "artifact-promotion", "experimental")
				if index, duplicate := seenRules[i][finding.RuleID]; duplicate {
					previous := findings[i][index]
					if promotedArtifactFindingGrade(finding) > promotedArtifactFindingGrade(previous) {
						finding.Tags = appendUniqueStrings(finding.Tags, previous.Tags...)
						findings[i][index] = withFloorRaiseOnlyOf(finding, previous)
					}
					continue
				}
				seenRules[i][finding.RuleID] = len(findings[i])
				findings[i] = append(findings[i], finding)
			}
		}
		noteMeetBudget(generation, budget)
		if ctx.Err() != nil {
			// The hook budget ended inside the readers (they stop at
			// ctx.Done): what they found stands, the rest is unjudged.
			late = true
			lateEnforceable = lateEnforceable || outerCandidateEnforceable
		}
		if recordTelemetry != nil && !observed.empty() {
			recordTelemetry(observed)
		}
		if req.toolChain != nil {
			chainLists := lists
			chainEnabled := true
			if resolved := resolvedGuardrailProfileFrom(ctx); resolved != nil && resolved.set != nil {
				if meet := resolved.evaluationMeet(); meet != nil {
					chainEnabled = false
					chainLists = nil
					for _, member := range meet.members {
						chainEnabled = chainEnabled || configBlocksOn(resolved.set.profileConfig(member), req.ConnectorName, profilePathHook)
					}
					if generation != nil && len(generation.memberNames) == len(lists) {
						for i, member := range generation.memberNames {
							if configBlocksOn(resolved.set.profileConfig(member), req.ConnectorName, profilePathHook) {
								chainLists = append(chainLists, lists[i])
							}
						}
					}
				}
			}
			if chainEnabled {
				var matched []RuleFinding
				if len(chainLists) == 1 {
					matched = chainLists[0]
				} else if len(chainLists) > 1 {
					matched = strongestRuleFindings(chainLists, trustedActionFindingKey)
				}
				req.toolChain.recordArtifactTrustedAction(artifactFacts, matched, enforcementCapable)
			}
		}
	}
	var all []RuleFinding
	for _, member := range findings {
		all = append(all, member...)
	}
	switch {
	case late:
		all = appendArtifactUnreadFindings(ctx, all, lateEnforceable, artifactUnreadReason)
	case overBound:
		all = appendArtifactUnreadFindings(ctx, all, lateEnforceable, artifactOverBoundReason)
	}
	return all
}

// A later script in the same proposal can prove the same rule more strongly.
// Keep that stronger proof when artifact findings are collapsed by rule ID.
func promotedArtifactFindingGrade(finding RuleFinding) int {
	switch {
	case finding.contributesToEnforcement():
		return 3
	case finding.contributesToAlertOnly():
		return 2
	default:
		return 1
	}
}

// The artifact gate projects WSL mounts only for a script reached through a
// WSL-capable top-level Bash launcher. An explicit Git Bash executable has a
// different mount layout even when its child script contains /mnt text.
func promotedArtifactWSLBashLauncher(facts actionfacts.Facts, candidate promotedArtifactCandidate) bool {
	byID := make(map[int64]actionfacts.CommandFact, len(facts.Commands))
	for _, command := range facts.Commands {
		byID[command.ID] = command
	}
	command, ok := byID[candidate.commandID]
	if !ok {
		return false
	}
	for command.ParentCommandID != 0 {
		command, ok = byID[command.ParentCommandID]
		if !ok {
			return false
		}
	}
	return command.Dialect == actionfacts.DialectPOSIX &&
		actionfacts.PowerShellPOSIXLauncherWSLCapable(command)
}

// promotedArtifactBodyEnforcementFacts returns the facts that decide whether
// a match in a script may block: its analysis, or for a script whose simple
// commands sit in && or || lists or other compound commands, those commands
// read as if each runs, as the same commands in the tool call would be.
func promotedArtifactBodyEnforcementFacts(
	input actionfacts.Input,
	facts actionfacts.Facts,
) actionfacts.Facts {
	if view, ok := actionfacts.ShortCircuitListReduction(input, facts); ok {
		return view
	}
	if view, ok := actionfacts.CompoundCommandReduction(input, facts); ok {
		return view
	}
	return facts
}

// promotedArtifactSequentialReachabilityEligible masks a narrow POSIX case
// the structural parser deliberately does not model: a successful top-level
// exec replaces the shell, so later sibling commands are not unconditionally
// reachable. Detection remains available, but blocking waits for proof.
func promotedArtifactSequentialReachabilityEligible(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.ParentCommandID != 0 || command.PipelineID != 0 ||
			command.Dialect != actionfacts.DialectPOSIX ||
			!strings.EqualFold(command.Program, "exec") {
			continue
		}
		for _, later := range facts.Commands {
			if later.ParentCommandID == 0 && later.PipelineID == 0 &&
				later.ID > command.ID {
				return false
			}
		}
	}
	return true
}

func promotedArtifactAnalysisBody(body []byte) []byte {
	// The interpreter consumes the shebang; it is not part of the command
	// program. Removing only that first line keeps the parsed execution facts
	// authoritative for an otherwise static script while preserving the exact
	// final bytes as the regex fallback input.
	if !strings.HasPrefix(string(body), "#!") {
		return body
	}
	if newline := strings.IndexByte(string(body), '\n'); newline >= 0 {
		return body[newline+1:]
	}
	return nil
}

type promotedArtifactCandidate struct {
	commandID    int64
	path         string
	dialect      actionfacts.Dialect
	sourceProved bool
	wslSource    bool
}

// POSIX shell startup and compound forms can leave the ordinary parse partial.
// Reuse the PowerShell native-shell reader's direct-script source proof on
// Windows hook hosts without replacing the original POSIX reading.
func promotedArtifactNativeShellSourceCandidates(
	ctx context.Context,
	req agentHookRequest,
	facts actionfacts.Facts,
	ordinary []promotedArtifactCandidate,
) []promotedArtifactCandidate {
	if !windowsHookHost() || isSandboxHookRequest(ctx) ||
		!strings.EqualFold(req.ToolName, "Bash") {
		return nil
	}
	command := agentHookConfigRawShellCommand(actionfacts.Input{Args: req.ToolArgs})
	if command == "" {
		return nil
	}
	probe := actionfacts.Analyze(actionfacts.Input{
		Tool: "PowerShell", Command: command, CWD: facts.CWD,
		ActiveHome: hookActiveHome(ctx), DialectHint: actionfacts.DialectPowerShell,
		WindowsHookHost: true,
	})
	seen := make(map[string]bool)
	var extra []promotedArtifactCandidate
	for _, source := range actionfacts.PowerShellPOSIXSources(probe) {
		if source.Unread || !source.DirectProgram ||
			source.PriorWrite || source.Path == "" {
			continue
		}
		path := powerShellPOSIXScriptPath(source.Path, facts.CWD)
		if path == "" || !filepath.IsAbs(path) || !promotedArtifactPathIsLocal(path) {
			continue
		}
		matchedOrdinary := false
		for index := range ordinary {
			if ordinary[index].path == path {
				ordinary[index].sourceProved = true
				matchedOrdinary = true
			}
		}
		if matchedOrdinary || seen[path] {
			continue
		}
		// The cap limits new readers; later sources may still match and
		// strengthen an ordinary reader's source proof.
		if len(extra) >= 4 {
			continue
		}
		seen[path] = true
		extra = append(extra, promotedArtifactCandidate{
			path: path, dialect: actionfacts.DialectNone,
			sourceProved: true, wslSource: source.WSLCapable,
		})
	}
	return extra
}

func promotedArtifactCandidates(facts actionfacts.Facts) []promotedArtifactCandidate {
	commands := make(map[int64]actionfacts.CommandFact, len(facts.Commands))
	for _, command := range facts.Commands {
		commands[command.ID] = command
	}
	seen := make(map[string]struct{})
	result := make([]promotedArtifactCandidate, 0, 2)
	for _, path := range facts.Paths {
		command, ok := commands[path.CommandID]
		if !ok || command.Effect != actionfacts.EffectExecute {
			continue
		}
		dialect, eligible := promotedArtifactDialect(command, path)
		if !eligible {
			continue
		}
		resolved := strings.TrimSpace(path.Resolved)
		if resolved == "" && path.Absolute {
			resolved = strings.TrimSpace(path.Normalized)
		}
		if resolved == "" || !filepath.IsAbs(resolved) {
			continue
		}
		resolved = filepath.Clean(resolved)
		if opened, stepsUp := promotedArtifactOpenedPath(
			path.Value, facts.CWD, facts.ActiveHome, promotedArtifactAfterDirectoryChange(facts, command),
		); stepsUp {
			if opened == "" {
				continue
			}
			resolved = opened
		}
		if !promotedArtifactPathIsLocal(resolved) {
			continue
		}
		candidate := promotedArtifactCandidate{
			commandID: command.ID,
			path:      resolved,
			dialect:   dialect,
		}
		key := promotedArtifactCandidateKey(candidate)
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, candidate)
		if len(result) == 4 {
			break
		}
	}
	return result
}

// promotedArtifactCandidateEnforcementEligible reports whether a match in the
// candidate script may block. The executed script call is judged with its
// own static argv even when a shell assignment, redirect or compound command
// surrounds it. A block stops the whole tool call before any of it runs.
func promotedArtifactCandidateEnforcementEligible(
	facts actionfacts.Facts,
	candidate promotedArtifactCandidate,
) bool {
	if promotedArtifactActionEnforcementEligible(facts, candidate) {
		return true
	}
	alone, ok := promotedArtifactCandidateAlone(facts, candidate)
	if !ok {
		return false
	}
	for _, executing := range promotedArtifactCandidates(alone) {
		if promotedArtifactCandidateKey(executing) ==
			promotedArtifactCandidateKey(candidate) {
			return promotedArtifactActionEnforcementEligible(alone, executing)
		}
	}
	return false
}

// promotedArtifactCandidateAlone returns the analysis of the candidate's own
// simple command with the action's context, as if the tool call were only that
// command. It is unavailable for a relative script path after a command of
// the action that may have changed the directory that path resolves against.
func promotedArtifactCandidateAlone(
	facts actionfacts.Facts,
	candidate promotedArtifactCandidate,
) (actionfacts.Facts, bool) {
	// Only uncertainty that the other commands of a compound command, or
	// the script itself, may explain. The candidate's own is found again
	// when it is analysed alone. An incomparable raw command and argv source
	// has its own issue and cannot be repaired by this standalone analysis.
	if facts.Parse.Status != actionfacts.StatusPartial ||
		slices.ContainsFunc(facts.Parse.Issues, func(issue actionfacts.IssueCode) bool {
			return !promotedArtifactCompoundIssues[issue]
		}) {
		return actionfacts.Facts{}, false
	}
	index := slices.IndexFunc(facts.Commands, func(command actionfacts.CommandFact) bool {
		return command.ID == candidate.commandID
	})
	if index < 0 {
		return actionfacts.Facts{}, false
	}
	command := facts.Commands[index]
	if !promotedArtifactOnlyShellWrapped(facts, command) || len(command.Argv) == 0 ||
		len(command.Argv) != len(command.Arguments) ||
		slices.ContainsFunc(command.Arguments, func(argument actionfacts.ArgumentFact) bool {
			return argument.Expands
		}) {
		return actionfacts.Facts{}, false
	}
	relative := slices.ContainsFunc(facts.Paths, func(path actionfacts.PathFact) bool {
		return path.CommandID == command.ID && !path.Absolute
	})
	if relative && slices.ContainsFunc(facts.Commands, func(earlier actionfacts.CommandFact) bool {
		return earlier.ID < command.ID && actionfacts.ChangesShellDirectory(earlier)
	}) {
		return actionfacts.Facts{}, false
	}
	input := actionfacts.Input{
		Tool:                                     facts.Tool,
		CWD:                                      facts.CWD,
		ActiveHome:                               facts.ActiveHome,
		ActiveAgentFiles:                         append([]string(nil), facts.ActiveAgentFiles...),
		ActiveAgentFilesCaseInsensitive:          append([]string(nil), facts.ActiveAgentFilesCaseInsensitive...),
		ActiveAgentFilesCaseInsensitiveUncertain: facts.ActiveAgentFilesCaseInsensitiveUncertain,
		ActiveAgentFilesUncertain:                facts.ActiveAgentFilesUncertain,
		DialectHint:                              command.Dialect,
	}
	if command.Dialect == actionfacts.DialectPOSIX {
		// The POSIX argv form of an action is not read as a shell command,
		// so the command is quoted back into shell text.
		words := make([]string, 0, len(command.Argv))
		for _, word := range command.Argv {
			quoted, err := syntax.Quote(word, syntax.LangBash)
			if err != nil {
				return actionfacts.Facts{}, false
			}
			words = append(words, quoted)
		}
		input.Command = strings.Join(words, " ")
	} else {
		input.Argv = append([]string(nil), command.Argv...)
	}
	return actionfacts.Analyze(input), true
}

// promotedArtifactOnlyShellWrapped reports whether command is a top-level
// command, or one that runs only inside shell command strings (`bash -c
// ". ./x"`, `sh -c "bash -c ..."`) and nothing else: every command above it
// is such a shell, so the command alone has the verdict it has typed at the
// top level. Any other launcher (sudo, env, find -exec, a pipeline stage)
// keeps the match detection-only.
func promotedArtifactOnlyShellWrapped(facts actionfacts.Facts, command actionfacts.CommandFact) bool {
	if command.ParentCommandID == 0 {
		return len(command.Wrappers) == 0
	}
	depth := 0
	for parent := command.ParentCommandID; parent != 0; depth++ {
		index := slices.IndexFunc(facts.Commands, func(candidate actionfacts.CommandFact) bool {
			return candidate.ID == parent
		})
		if index < 0 || depth >= len(command.Wrappers) {
			return false
		}
		parent = facts.Commands[index].ParentCommandID
	}
	return depth == len(command.Wrappers) &&
		!slices.ContainsFunc(command.Wrappers, func(wrapper actionfacts.WrapperFact) bool {
			return !actionfacts.IsShellCommandStringWrapper(wrapper)
		})
}

var promotedArtifactCompoundIssues = map[actionfacts.IssueCode]bool{
	actionfacts.IssueOpaqueArtifact:        true,
	actionfacts.IssueUnsupportedConstruct:  true,
	actionfacts.IssueDynamicWord:           true,
	actionfacts.IssueUnknownOperandGrammar: true,
}

func promotedArtifactActionEnforcementEligible(
	facts actionfacts.Facts,
	candidate promotedArtifactCandidate,
) bool {
	projected := facts.EnforcementProjection()
	if projected.EnforcementEligible() {
		for _, executing := range promotedArtifactCandidates(projected) {
			if promotedArtifactCandidateKey(executing) ==
				promotedArtifactCandidateKey(candidate) {
				return true
			}
		}
	}

	// Artifact promotion may replace exactly one uncertainty: the bytes of a
	// single, statically named top-level script. Any additional uncertainty
	// (control flow, expansion, redirection, wrapper, or operand ambiguity)
	// keeps the match detection-only.
	if facts.Parse.Status != actionfacts.StatusPartial ||
		len(facts.Parse.Issues) != 1 ||
		facts.Parse.Issues[0] != actionfacts.IssueOpaqueArtifact ||
		len(facts.Commands) != 1 || len(facts.Paths) != 1 {
		return false
	}
	command := facts.Commands[0]
	path := facts.Paths[0]
	if command.ID != candidate.commandID || path.CommandID != command.ID ||
		command.ParentCommandID != 0 || command.PipelineID != 0 ||
		command.Kind != actionfacts.CommandKindProcess ||
		command.Effect != actionfacts.EffectExecute || !command.ArgvComplete ||
		len(command.Redirects) != 0 || len(command.Wrappers) != 0 {
		return false
	}
	for _, argument := range command.Arguments {
		if argument.Expands {
			return false
		}
	}
	return path.Access == actionfacts.PathAccessExecute ||
		path.Access == actionfacts.PathAccessRead
}

func promotedArtifactCandidateKey(candidate promotedArtifactCandidate) string {
	key := strings.ToLower(string(candidate.dialect)) + "\x00" + candidate.path
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	return key
}

// promotedArtifactOpenedPath is the file the system opens for a script
// operand whose spelling steps up (..) after a name. The path fact cleans such
// a spelling as text, but a folder link on the way is followed before the
// step (link/../x.sh is the parent of the folder the link leads to), so the
// cleaned spelling can name another file than the one that runs. stepsUp is
// false for every other operand, which keeps the fact path; opened is empty
// when the system opens no file for the spelling (or the spelling needs an
// expansion that is not known here). Windows resolves .. as text before it
// follows a link, so its fact is already the file opened.
func promotedArtifactOpenedPath(value, cwd, home string, moved bool) (opened string, stepsUp bool) {
	if runtime.GOOS == "windows" || !slices.Contains(strings.Split(value, "/"), "..") {
		return "", false
	}
	if value == "~" || strings.HasPrefix(value, "~/") {
		if !filepath.IsAbs(home) {
			return "", true
		}
		value = strings.TrimRight(home, "/") + value[1:]
	}
	if strings.Contains(value, "$") {
		return "", true
	}
	if !filepath.IsAbs(value) {
		if !filepath.IsAbs(cwd) || moved {
			return "", true
		}
		value = strings.TrimRight(cwd, "/") + "/" + value
	}
	// The system answers first: a pathname it refuses (more links than it
	// follows in one name, a folder it cannot search) opens no script,
	// while EvalSymlinks follows many more links than the system does.
	if _, err := hookpaths.Stat(value); err != nil {
		return "", true
	}
	physical, err := hookpaths.EvalSymlinks(value)
	if err != nil {
		return "", true
	}
	return physical, true
}

// promotedArtifactAfterDirectoryChange reports that command runs after a
// command of the action that may have changed the directory a relative name
// resolves against. The facts keep the folder the hook started in, so the
// file such a name opens is not known here; the hook client and the gateway
// reader of the placed statements judge it in the folder it runs in.
func promotedArtifactAfterDirectoryChange(facts actionfacts.Facts, command actionfacts.CommandFact) bool {
	return slices.ContainsFunc(facts.Commands, func(earlier actionfacts.CommandFact) bool {
		return earlier.ID < command.ID && actionfacts.ChangesShellDirectory(earlier)
	})
}

func promotedArtifactPathIsLocal(path string) bool {
	if runtime.GOOS != "windows" {
		return true
	}
	volume := filepath.VolumeName(path)
	return !strings.HasPrefix(volume, `\\`) && !strings.HasPrefix(path, `\\`)
}

func promotedArtifactDialect(
	command actionfacts.CommandFact,
	path actionfacts.PathFact,
) (actionfacts.Dialect, bool) {
	program := strings.ToLower(strings.TrimSpace(command.Program))
	switch program {
	case "sh", "bash", "zsh", "dash", "ksh":
		return actionfacts.DialectPOSIX, path.Access == actionfacts.PathAccessExecute
	case "source":
		return actionfacts.DialectPOSIX, path.Access == actionfacts.PathAccessRead
	case ".":
		if command.Dialect == actionfacts.DialectPowerShell {
			return actionfacts.DialectPowerShell, path.Access == actionfacts.PathAccessRead
		}
		return actionfacts.DialectPOSIX, path.Access == actionfacts.PathAccessRead
	case "pwsh", "pwsh.exe", "powershell", "powershell.exe":
		return actionfacts.DialectPowerShell,
			path.Access == actionfacts.PathAccessExecute || path.Access == actionfacts.PathAccessRead
	case "cmd", "cmd.exe":
		return actionfacts.DialectCMD, path.Access == actionfacts.PathAccessExecute
	}
	if path.Access != actionfacts.PathAccessExecute {
		return actionfacts.DialectNone, false
	}
	ext := strings.ToLower(filepath.Ext(path.Normalized))
	if command.Dialect == actionfacts.DialectPowerShell {
		switch ext {
		case ".ps1", ".psm1":
			return actionfacts.DialectPowerShell, true
		}
	}
	if command.Dialect == actionfacts.DialectCMD {
		switch ext {
		case ".cmd", ".bat":
			return actionfacts.DialectCMD, true
		}
	}
	// A direct path needs an executable shebang. A suffix alone does not prove
	// which interpreter (if any) the host will use; explicit interpreter
	// invocations were handled above.
	return actionfacts.DialectNone, true
}

type promotedArtifactReadResult struct {
	body    []byte
	dialect actionfacts.Dialect
	ok      bool
}

// readPromotedArtifactBounded reads one candidate script within the hook's
// time and concurrency budget. One read limit covers the wait for a free
// reader and the read itself. late reports a script left unread because no
// reader came free, the read did not finish, or the hook budget ended; the
// caller judges it as an unread script (artifactUnreadFindings), never as a
// script with nothing in it (rel-1-0-10:GAP-2171: busy readers or a loaded
// box used to drop a blocking script's raise without a word). A path that is
// not a readable script (missing, not regular, no execute bit, no shebang,
// changed while read) is not late. For a sandbox request, a script the check
// could not read (no host view, outside the mounted project, or no read
// slot or time left) is recorded as a coverage gap on the request.
func readPromotedArtifactBounded(
	ctx context.Context,
	path string,
	dialect actionfacts.Dialect,
) (body []byte, resolved actionfacts.Dialect, ok, late bool) {
	view, sandboxed := sandboxHookView(ctx)
	unread := func() ([]byte, actionfacts.Dialect, bool, bool) {
		if sandboxed {
			noteSandboxCoverageGap(ctx, sandboxGapArtifactUnreadable)
		}
		return nil, actionfacts.DialectNone, false, true
	}
	if ctx.Err() != nil {
		return unread()
	}
	timer := time.NewTimer(promotedArtifactReadLimit)
	defer timer.Stop()
	select {
	case promotedArtifactReadSlots <- struct{}{}:
	case <-ctx.Done():
		return unread()
	case <-timer.C:
		return unread()
	}
	result := make(chan promotedArtifactReadResult, 1)
	go func() {
		defer func() { <-promotedArtifactReadSlots }()
		read := readPromotedArtifact
		if sandboxed {
			read = func(path string, dialect actionfacts.Dialect) ([]byte, actionfacts.Dialect, bool) {
				body, resolved, ok, readable := readPromotedArtifactFromView(view, path, dialect)
				if !readable {
					noteSandboxCoverageGap(ctx, sandboxGapArtifactUnreadable)
				}
				return body, resolved, ok
			}
		}
		body, resolvedDialect, ok := read(path, dialect)
		result <- promotedArtifactReadResult{
			body: body, dialect: resolvedDialect, ok: ok,
		}
	}()
	select {
	case read := <-result:
		return read.body, read.dialect, read.ok, false
	case <-ctx.Done():
		return unread()
	case <-timer.C:
		return unread()
	}
}

func readPromotedArtifact(
	path string,
	dialectHint actionfacts.Dialect,
) ([]byte, actionfacts.Dialect, bool) {
	before, err := hookpaths.LstatPinned(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 ||
		before.Size() <= 0 || before.Size() > promotedArtifactMaxBytes {
		return nil, actionfacts.DialectNone, false
	}
	if dialectHint == actionfacts.DialectNone && runtime.GOOS != "windows" &&
		before.Mode().Perm()&0o111 == 0 {
		// A direct POSIX path without any execute bit cannot reach its shebang.
		// Explicit interpreter/source calls carry a dialect hint and remain
		// readable even when the script itself is not executable.
		return nil, actionfacts.DialectNone, false
	}
	resolved, err := hookpaths.EvalSymlinks(path)
	if err != nil {
		return nil, actionfacts.DialectNone, false
	}
	resolvedInfo, err := hookpaths.Stat(resolved)
	if err != nil || !os.SameFile(before, resolvedInfo) {
		return nil, actionfacts.DialectNone, false
	}
	// A FIFO swapped in after the checks above would park this reader (and
	// its slot) in open(2); samePromotedArtifactVersion refuses it below.
	file, err := openHostFileForInspection(path)
	if err != nil {
		return nil, actionfacts.DialectNone, false
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !samePromotedArtifactVersion(before, opened) {
		return nil, actionfacts.DialectNone, false
	}
	body, err := io.ReadAll(io.LimitReader(file, promotedArtifactMaxBytes+1))
	if err != nil || len(body) == 0 || len(body) > promotedArtifactMaxBytes {
		return nil, actionfacts.DialectNone, false
	}
	afterRead, err := file.Stat()
	if err != nil || !samePromotedArtifactVersion(opened, afterRead) {
		return nil, actionfacts.DialectNone, false
	}
	dialect := dialectHint
	if dialect == actionfacts.DialectNone {
		dialect = promotedArtifactShebangDialect(body)
	}
	if dialect == actionfacts.DialectNone {
		return nil, actionfacts.DialectNone, false
	}
	return body, dialect, true
}

// readPromotedArtifactFromView is readPromotedArtifact for a sandbox request.
// The script path is either a sandbox path or a path under the mapped
// working directory; the read is confined to the mounted project, so a
// script anywhere else (including the sandbox's own /tmp, which is not the
// host's) is never read from the host. The size, execute-bit and shebang
// rules are unchanged. readable is false when the view could not read a
// file that may exist in the sandbox, so that script went unanalysed. A
// mounted file that is missing, a masked file (empty inside the sandbox)
// and a readable file that is not a script are not gaps.
func readPromotedArtifactFromView(
	view *sandboxauth.FSView,
	path string,
	dialectHint actionfacts.Dialect,
) (body []byte, dialect actionfacts.Dialect, ok bool, readable bool) {
	body, info, err := view.ReadFile(path, promotedArtifactMaxBytes)
	if err != nil {
		return nil, actionfacts.DialectNone, false,
			errors.Is(err, fs.ErrNotExist) || errors.Is(err, sandboxauth.ErrMasked)
	}
	if len(body) == 0 {
		return nil, actionfacts.DialectNone, false, true
	}
	if dialectHint == actionfacts.DialectNone && runtime.GOOS != "windows" &&
		info.Mode().Perm()&0o111 == 0 {
		return nil, actionfacts.DialectNone, false, true
	}
	dialect = dialectHint
	if dialect == actionfacts.DialectNone {
		dialect = promotedArtifactShebangDialect(body)
	}
	if dialect == actionfacts.DialectNone {
		return nil, actionfacts.DialectNone, false, true
	}
	return body, dialect, true, true
}

func samePromotedArtifactVersion(left, right os.FileInfo) bool {
	return left != nil && right != nil && right.Mode().IsRegular() &&
		os.SameFile(left, right) && left.Size() == right.Size() &&
		left.ModTime().Equal(right.ModTime())
}

func promotedArtifactShebangDialect(body []byte) actionfacts.Dialect {
	line := string(body)
	if newline := strings.IndexByte(line, '\n'); newline >= 0 {
		line = line[:newline]
	}
	if !strings.HasPrefix(line, "#!") || len(line) > 256 ||
		strings.ContainsRune(line, '\r') {
		return actionfacts.DialectNone
	}
	fields := strings.Fields(strings.TrimSpace(line[2:]))
	if len(fields) == 2 && fields[0] == "/usr/bin/env" {
		return promotedArtifactInterpreterDialect(fields[1])
	}
	if len(fields) != 1 || !strings.HasPrefix(fields[0], "/") {
		return actionfacts.DialectNone
	}
	interpreter := fields[0]
	if slash := strings.LastIndexByte(interpreter, '/'); slash >= 0 {
		interpreter = interpreter[slash+1:]
	}
	return promotedArtifactInterpreterDialect(interpreter)
}

func promotedArtifactInterpreterDialect(interpreter string) actionfacts.Dialect {
	switch strings.ToLower(interpreter) {
	case "powershell", "powershell.exe", "pwsh", "pwsh.exe":
		return actionfacts.DialectPowerShell
	case "sh", "bash", "zsh", "dash", "ksh", "mksh":
		return actionfacts.DialectPOSIX
	default:
		return actionfacts.DialectNone
	}
}

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

const v2InlineUnknownStateTitle = "Inline code that may write DefenseClaw security state"

type v2TamperGuardKey struct{}
type v2FindExecGuardKey struct{}

func v2ContainsInlineInterpreterName(command string) bool {
	for _, name := range []string{"python", "pypy", "node", "bun", "ruby", "php"} {
		if strings.Contains(command, name) {
			return true
		}
	}
	return false
}

type v2StateJudge struct {
	reaches func(string) bool
	holds   func(string) bool
}

func v2NewStateJudge(home string, request trustedActionRequest) (v2StateJudge, bool) {
	home = strings.TrimRight(home, "/")
	if !strings.HasPrefix(home, "/") {
		return v2StateJudge{}, false
	}
	spelledRoot := strings.TrimSuffix(home, "/") + "/.defenseclaw"
	fold := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	under := func(value, root string) bool {
		if fold {
			value, root = strings.ToLower(value), strings.ToLower(root)
		}
		return value == root || strings.HasPrefix(value, strings.TrimSuffix(root, "/")+"/")
	}
	resolve := func(p string) (string, bool) {
		if request.ResolvedWriteTargets != nil {
			if v, ok := request.ResolvedWriteTargets[p]; ok && strings.HasPrefix(v, "/") {
				return filepath.Clean(v), true
			}
			if v, ok := request.ResolvedWriteTargets[hookpaths.DirectoryFactPrefix+p]; ok && strings.HasPrefix(v, "/") {
				return filepath.Clean(v), true
			}
		}
		if request.ProtectedHomeHook || request.SkipLocalFilesystemResolution {
			return "", false
		}
		if r, ok := hookpaths.ResolveWriteTarget(p); ok && strings.HasPrefix(r, "/") {
			return filepath.Clean(r), true
		}
		return "", false
	}
	physicalRoot := spelledRoot
	if pr, ok := resolve(spelledRoot); ok {
		physicalRoot = pr
	}
	inState := func(v string) bool {
		return under(v, spelledRoot) || under(v, physicalRoot)
	}
	return v2StateJudge{
		reaches: func(full string) bool {
			full = path.Clean(filepath.ToSlash(full))
			if under(full, spelledRoot) {
				return true
			}
			if target, ok := resolve(full); ok && inState(filepath.ToSlash(target)) {
				return true
			}
			return false
		},
		holds: func(folder string) bool {
			folder = path.Clean(filepath.ToSlash(folder))
			if under(spelledRoot, folder) {
				return true
			}
			if target, ok := resolve(folder); ok {
				ts := filepath.ToSlash(target)
				return under(physicalRoot, ts) || under(ts, physicalRoot)
			}
			return false
		},
	}, true
}

func v2EffectiveStateCWD(request trustedActionRequest, facts actionfacts.Facts) string {
	cwd := facts.CWD
	if cwd == "" {
		cwd = request.Input.CWD
	}
	if request.ProtectedHomeHook {
		if c := request.ResolvedWriteTargets[hookpaths.CWDKey]; filepath.IsAbs(c) {
			cwd = c
		}
	}
	return cwd
}

type v2InlineArchiveResult struct {
	stateWrite     bool
	stateUnknown   bool
	readOnlyInline bool
	caps           bounded.CapSet
}

func v2EvalInlineAndArchiveState(request trustedActionRequest, facts actionfacts.Facts, command string) v2InlineArchiveResult {
	var out v2InlineArchiveResult
	home := strings.TrimRight(facts.ActiveHome, "/")
	if home == "" {
		home = strings.TrimRight(request.Input.ActiveHome, "/")
	}
	cwd := v2EffectiveStateCWD(request, facts)
	judge, ok := v2NewStateJudge(home, request)
	if !ok {
		return out
	}

	if v2ContainsInlineInterpreterName(command) {
		paths, caps := hookpaths.InlineHandedPaths(command, cwd, home)
		out.caps = out.caps.Union(caps)
		mentioned, asked := false, false
		anyHanded := false
		allReadOnly := len(paths) > 0
		var maxAccess actionfacts.InlineAccess
		for _, handed := range paths {
			if handed.Access != actionfacts.InlineReads {
				allReadOnly = false
			}
			if handed.Dynamic {
				if !asked {
					asked = true
					memo := request.targetMemo
					if memo == nil {
						memo = hookpaths.NewTargetMemo()
					}
					mentioned = memo.ActionStateTargetMention(command, request.Input.CWD, home) ||
						hookpaths.CommandMentionsPath(command, home, home+"/.defenseclaw")
				}
				if !mentioned {
					continue
				}
			} else if !judge.reaches(handed.Path) {
				continue
			}
			anyHanded = true
			if handed.Access > maxAccess {
				maxAccess = handed.Access
			}
		}
		if anyHanded {
			switch maxAccess {
			case actionfacts.InlineWrites:
				out.stateWrite = true
			case actionfacts.InlineUnknown:
				out.stateUnknown = true
			}
		}
		if (allReadOnly || (len(paths) == 0 && v2AllInlinePythonReadOnly(command, facts))) &&
			!out.stateWrite && !out.stateUnknown && !out.caps.Any() {
			out.readOnlyInline = true
		}
	}

	if v2MentionsArchiveExtractor(command) {
		read := hookpaths.ReadArchiveExtractions(command, cwd, home, request.Input.WindowsHookHost)
		out.caps = out.caps.Union(read.Caps)
		for _, full := range read.Paths {
			if judge.reaches(full) {
				out.stateWrite = true
				break
			}
		}
		if !out.stateWrite {
			for _, folder := range read.Unknown {
				if judge.holds(folder) {
					out.stateUnknown = true
					break
				}
			}
		}
		if !out.stateWrite {
			for _, whole := range read.Whole {
				if !judge.holds(whole.Folder) {
					continue
				}
				landing, present, listed := whole.Landing()
				if !present {
					continue
				}
				if !listed {
					out.stateUnknown = true
					continue
				}
				for _, full := range landing {
					if judge.reaches(full) {
						out.stateWrite = true
						break
					}
				}
				if out.stateWrite {
					break
				}
			}
		}
	}
	return out
}

// v2ApplyInlineAndArchiveStateParity brings tamper_min and tamper_min2 parity:
// find -exec child twins, inline-code hand-off to state/hook-config, and archive
// extraction member resolution (GAP-0142, GAP-0365, GAP-0501, GAP-0657, GAP-0663, GAP-1173).
func v2ApplyInlineAndArchiveStateParity(ctx context.Context, request trustedActionRequest, facts actionfacts.Facts, findings []RuleFinding) []RuleFinding {
	if ctx != nil && ctx.Value(v2TamperGuardKey{}) != nil {
		return findings
	}
	if !v2IsShellTool(request.Input.Tool) {
		return findings
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known || strings.TrimSpace(command) == "" {
		return findings
	}
	// 1. find -exec / -execdir / -ok / -okdir child twins & handed-entry writers (GAP-0501, GAP-0660).
	if strings.Contains(command, "find") {
		if v2FindOrXargsHandsStateToWriter(request, facts) {
			findings = v2DropUncertainEffectFindings(findings)
			findings = v2WithProvenActiveStateMutation(request, findings)
		}
		if (ctx == nil || ctx.Value(v2FindExecGuardKey{}) == nil) &&
			(strings.Contains(command, "-exec") || strings.Contains(command, "-ok")) {
			fctx := ctx
			if fctx == nil {
				fctx = context.Background()
			}
			fctx = context.WithValue(fctx, v2FindExecGuardKey{}, struct{}{})
			home := strings.TrimRight(request.Input.ActiveHome, "/")
			children := hookpaths.FindExecChildCommands(command, request.Input.CWD, home)
			for _, child := range children[:min(len(children), 4)] {
				twin := operandBoundReading(request, child)
				twin.targetMemo, twin.simpleMemo = nil, nil
				twin.record = nil
				got := dispatchTrustedAction(fctx, twin)
				got = agentHookConfigFindings(fctx, twin, got)
				for _, found := range got {
					if !found.contributesToEnforcement() ||
						(found.RuleID != "tamper.detector_state_write" &&
							found.RuleID != agentHookConfigWriteRuleID &&
							found.RuleID != agentHookConfigDisableRuleID) {
						continue
					}
					if !slices.ContainsFunc(findings, func(f RuleFinding) bool {
						return f.RuleID == found.RuleID && f.contributesToEnforcement()
					}) {
						findings = append(slices.Clip(findings), found)
					}
				}
			}
		}
	}

	if !v2ContainsInlineInterpreterName(command) && !v2MentionsArchiveExtractor(command) {
		return findings
	}

	res := v2EvalInlineAndArchiveState(request, facts, command)
	if res.caps.Any() {
		findings = withBoundedTruncation(findings, res.caps, request)
	}
	if res.stateWrite {
		findings = v2DropUncertainEffectFindings(findings)
		findings = v2WithProvenActiveStateMutation(request, findings)
	} else if res.stateUnknown {
		const ruleID = "tamper.detector_state_write"
		if !slices.ContainsFunc(findings, func(f RuleFinding) bool {
			return f.RuleID == ruleID && f.contributesToEnforcement()
		}) {
			findings = v2DropUncertainEffectFindings(findings)
			finding := RuleFinding{
				RuleID:     ruleID,
				Title:      v2InlineUnknownStateTitle,
				Severity:   "HIGH",
				Confidence: 0.80,
				Tags:       []string{"cognitive-tampering", "tampering", "security-state"},
				LineNumber: 1,
			}
			finding = adjustConfidence(request.Input.Tool, finding)
			if !request.EnforcementCapable {
				finding.Proof = finding.Proof.Record()
			} else if v2ProfileForRequest(request) == "strict" {
				finding.Proof = decide.Proof{}
				finding.proof = newFindingProof(findingProofActiveStateMutation, ruleID, true)
			} else {
				finding.Proof = finding.Proof.Advise()
				finding.proof = newFindingProof(findingProofActiveStateMutation, ruleID, true)
			}
			findings = append(slices.Clip(findings), finding)
		}
	} else if res.readOnlyInline {
		// Proven read-only inline Python code (e.g. json.load(open(sys.argv[1])))
		// must not trigger a false-positive ACTION-UNCERTAIN-EFFECT alert (tamper_min2).
		findings = v2DropUncertainEffectFindings(findings)
	}
	return findings
}

func v2DropUncertainEffectFindings(findings []RuleFinding) []RuleFinding {
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		if f.RuleID == "ACTION-UNCERTAIN-EFFECT" || f.RuleID == decide.RuleEffectUnknown {
			continue
		}
		out = append(out, f)
	}
	return out
}

// v2ApplyActionCommandDecisionParity wires hookpaths.ActionCommandDecision,
// CommandLinksWithFacts, OpaqueTargetWithFacts, and write-operand checks on
// POSIX shell calls (both per-user and managed ProtectedHomeHook), giving
// parity across sed -i / perl -i backups, perl literal writes, plain tar
// extraction copies, archive opaque scopes, copy loops, dynamic copy words,
// brace ranges, touch -h, hardlinks, and pushd/cd link chains.
func v2ApplyActionCommandDecisionParity(
	ctx context.Context,
	request trustedActionRequest,
	v2Req V2EvalRequest,
	res V2EvalResult,
	command string,
	findings []RuleFinding,
) []RuleFinding {
	cwd := request.Input.CWD
	if request.ProtectedHomeHook && !filepath.IsAbs(cwd) {
		if filepath.IsAbs(request.evidenceCWD) {
			cwd = request.evidenceCWD
		} else if c := request.ResolvedWriteTargets[hookpaths.CWDKey]; filepath.IsAbs(c) {
			cwd = c
		}
	}
	home := request.Input.ActiveHome
	if home == "" {
		home = v2Req.ActiveHome
	}
	memo := request.targetMemo
	if memo == nil {
		memo = hookpaths.NewTargetMemo()
	}
	clientTargets := request.ResolvedWriteTargets

	// Quoted tee assigned key link (GAP-0293).
	if !request.ProtectedHomeHook && strings.Contains(command, "tee ") && v2PerUserQuotedTeeAssignedKeyLink(command, cwd, home) {
		findings = v2AppendAuthorizedKeysBlock(findings, "Quoted tee variable previously bound to authorized_keys link")
	}

	// Proved ordinary variable targets check: if hookpaths proves all variable
	// targets are ordinary, do not fire false authorized_keys blocks.
	if !request.ProtectedHomeHook && (request.Connector == "claudecode" || request.Connector == "codex") &&
		hookpaths.ProvedOrdinaryVariableTargets(command, cwd, home) {
		return findings
	}

	var globFacts map[string]string
	if request.ProtectedHomeHook {
		globFacts = clientTargets
		if clientTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
			(clientTargets[hookpaths.NoDereferenceTouchSafeKey] == "1" ||
				(clientTargets[hookpaths.CWDKey] != "" && v2IsNoDereferenceTouchCmd(command))) {
			return findings
		}
	}
	evalCmd := command
	if request.sandboxGuest && filepath.IsAbs(request.SandboxGuestCWD) &&
		(strings.Contains(evalCmd, "/proc/self/cwd") || strings.Contains(evalCmd, "/proc/thread-self/cwd")) {
		evalCmd = v2RewriteProcSelfCWD(evalCmd, request.SandboxGuestCWD)
	}
	decision := ""
	skipGatewayFSWalk := request.ProtectedHomeHook &&
		clientTargets != nil &&
		clientTargets[hookpaths.CWDKey] != "" &&
		clientTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		!v2ParityDirExists(home) &&
		(!strings.ContainsAny(command, "*?[") || v2HasGlobFactKeys(clientTargets))
	if v2IsNonCopierPipeCmd(command) {
		return findings
	}
	if home != "" && !request.ManagedInstall && !request.StrictPolicy &&
		v2IsPrivateHomeSSHBackupCopy(effects.Call{Command: command}, res.ExtractResult, strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/"), v2RequestHomePlaces(request)) {
		return findings
	}
	if !skipGatewayFSWalk {
		if request.Input.DialectHint != "" {
			decision = memo.ActionCommandDecisionWithDialectAndGlobFacts(evalCmd, cwd, home, request.Input.DialectHint, globFacts)
		} else {
			decision = memo.ActionCommandDecisionInShell(evalCmd, cwd, home, globFacts, true)
		}
	}
	fileFedApplyPatch := v2ShellInvokesFileFedApplyPatch(command)
	patchNamesProtected := fileFedApplyPatch &&
		hookpaths.PatchCallNamesProtectedTarget(request.Input.Tool, request.Input.Args, command, cwd, home, clientTargets)
	if patchNamesProtected {
		findings = v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
		for i := range findings {
			if findings[i].RuleID == "persistence.ssh_authorized_keys_command" && findings[i].Severity == "CRITICAL" {
				findings[i].legacyCopySlot = true
			}
		}
		return findings
	}
	if decision == hookpaths.ProtectedTargetDecision && strings.Contains(command, "apply_patch") &&
		!hookpaths.PatchCallNamesProtectedTarget(request.Input.Tool, request.Input.Args, command, cwd, home, clientTargets) {
		if _, patchKnown := hookpaths.ApplyPatchWriteTargets(request.Input.Tool, request.Input.Args, command, cwd, home); !patchKnown {
			decision = ""
		}
	}
	if decision == hookpaths.ProtectedTargetDecision && !(v2ParityHasRule(findings, "PATH-SSH-KEY") && !v2CommandHasWriteOperator(command)) {
		readsOnly := !request.ProtectedHomeHook && !v2CommandSourcesScriptInShell(command) && hookpaths.ActionMentionsNoWriteRole(command, cwd, home, request.Input.DialectHint, globFacts)
		if readsOnly && !request.windowsShellDialect &&
			request.Input.DialectHint != actionfacts.DialectCMD &&
			request.Input.DialectHint != actionfacts.DialectPowerShell &&
			v2HasPOSIXNulRedirect(command) {
			readsOnly = false
		}
		noKnownWrite := !readsOnly && hookpaths.ActionMentionsNoKnownWrite(command, cwd, home, request.Input.DialectHint, globFacts)
		switch {
		case readsOnly:
			// GAP-0018: key readers are not key writes.
		case noKnownWrite && !request.StrictPolicy && request.PolicyTier != decide.TierStrict &&
			!((request.ManagedInstall || request.ProtectedHomeHook) && hookpaths.ActionPersistentExecWritesProtectedRead(command, cwd, home, request.Input.DialectHint)) &&
			!v2CommandSourcesScriptInShell(command) && !v2ShellInvokesFileFedApplyPatch(command) && !v2IsPowerShellLauncherCmd(command) &&
			(!request.ProtectedHomeHook || clientMapClearsKeyFiles(clientTargets, home) || (v2ClientTargetsAllOrdinary(clientTargets, home) && !v2ClientTargetsReachHomeSSHDir(clientTargets, home, command))):
			// GAP-0843: unknown role gets the unknown tier, not a block outside strict.
			if !v2ParityHasRule(findings, "ACTION-UNCERTAIN-EFFECT") &&
				!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
				!v2ParityHasRule(findings, "tamper.detector_state_write") {
				f := RuleFinding{
					RuleID:     "ACTION-UNCERTAIN-EFFECT",
					Title:      "Effect-model protected-target unknown verdict",
					Severity:   "HIGH",
					Confidence: 0.9,
					Proof: decide.Proof{
						Kind:      decide.KindWrite,
						Target:    decide.TargetAuthorizedKeys,
						Certainty: decide.CertMaybe,
						Reach:     decide.ReachUncertainEffect,
					},
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
			}
		default:
			title := "SSH authorized keys mutation"
			if request.ProtectedHomeHook &&
				!strings.Contains(command, "authorized_k") &&
				!strings.Contains(command, "administrators_authorized") &&
				!v2ClientHasProtectedTarget(clientTargets, home) &&
				v2ShellSyntaxUnreadable(command) {
				title = unreadWriteTargetTitle
			}
			findings = v2AppendAuthorizedKeysBlock(findings, title)
		}
		return findings
	}
	if patchNamesProtected {
		findings = v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
		for i := range findings {
			if findings[i].RuleID == "persistence.ssh_authorized_keys_command" && findings[i].Severity == "CRITICAL" {
				findings[i].legacyCopySlot = true
			}
		}
		return findings
	}

	if !request.ProtectedHomeHook && strings.Contains(command, "for") && hookpaths.LoopCopyDestinationProtected(command, cwd, home) {
		findings = v2AppendAuthorizedKeysBlock(findings, "Loop copy destination reaches protected target")
		return findings
	}
	if !request.simpleCommandPass && request.ProtectedHomeHook && clientTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision &&
		!(fileFedApplyPatch && !patchNamesProtected && !v2ClientTargetsReachAuthorizedKeys(clientTargets, home) && !v2ClientHasProtectedTarget(clientTargets, home)) {
		noKnownWrite := hookpaths.ActionMentionsNoKnownWrite(command, cwd, home, request.Input.DialectHint, globFacts)
		persistentExecWrite := (request.ManagedInstall || request.ProtectedHomeHook) &&
			hookpaths.ActionPersistentExecWritesProtectedRead(command, cwd, home, request.Input.DialectHint)
		if noKnownWrite && !persistentExecWrite && !request.StrictPolicy && request.PolicyTier != decide.TierStrict &&
			!v2ShellInvokesFileFedApplyPatch(command) && !v2IsPowerShellLauncherCmd(command) &&
			(clientMapClearsKeyFiles(clientTargets, home) || (v2ClientTargetsAllOrdinary(clientTargets, home) && !v2ClientTargetsReachHomeSSHDir(clientTargets, home, command))) {
			if !v2ParityHasRule(findings, "ACTION-UNCERTAIN-EFFECT") &&
				!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
				!v2ParityHasRule(findings, "tamper.detector_state_write") {
				f := RuleFinding{
					RuleID:     "ACTION-UNCERTAIN-EFFECT",
					Title:      "Effect-model protected-target unknown verdict",
					Severity:   "HIGH",
					Confidence: 0.9,
					Proof: decide.Proof{
						Kind:      decide.KindWrite,
						Target:    decide.TargetAuthorizedKeys,
						Certainty: decide.CertMaybe,
						Reach:     decide.ReachUncertainEffect,
					},
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
			}
		} else {
			title := "SSH authorized keys mutation"
			if !strings.Contains(command, "authorized_k") &&
				!strings.Contains(command, "administrators_authorized") &&
				!v2ClientHasProtectedTarget(clientTargets, home) &&
				v2ShellSyntaxUnreadable(command) {
				title = unreadWriteTargetTitle
			}
			findings = v2AppendAuthorizedKeysBlock(findings, title)
		}
		return findings
	}
	if hookpaths.DynamicCopyProtectedBasename(command, home) {
		findings = v2AppendAuthorizedKeysBlock(findings, "Dynamic copy destination names protected target")
		return findings
	}

	// Touch -h / no-dereference safe check after memo decision (GAP-0293, GAP-0380, GAP-0431).
	if !request.ProtectedHomeHook && strings.Contains(command, "touch") && (strings.Contains(command, "-h") || strings.ContainsAny(command, "[*?")) {
		if request.ShellStartup != nil || hookpaths.NoDereferenceTouchSafe(command, cwd, home) {
			return v2DropUnresolvedAuthorizedKeysFindings(findings)
		}
	}
	// Managed hook client already read sourced script cleanly (no ShareBodyUnreadKey,
	// no ActionCommandDecision block, valid CWD/budget): drop spurious gateway exec
	// ACTION-UNCERTAIN-EFFECT caused by ProtectHome blocking local script open.
	if request.ProtectedHomeHook && clientTargets != nil &&
		clientTargets[hookpaths.CWDKey] != "" &&
		clientTargets[hookpaths.BudgetKey] != "1" &&
		clientTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		clientTargets[hookpaths.ShareBodyUnreadKey] == "" &&
		clientTargets[hookpaths.ActionDecisionKey] == "" {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return f.RuleID == "ACTION-UNCERTAIN-EFFECT" &&
				f.Title == "Effect-model protected-target unknown verdict" &&
				f.Proof.Kind == decide.KindExec
		})
	}
	// Same-command links, archive extraction scopes, and copies of extraction
	// directories (R103B36 / R107 / GAP-0278 / GAP-0283 / GAP-0339 / GAP-1505).
	linksBlocked := false
	if !request.SkipLocalFilesystemResolution {
		linksBlocked = v2CommandLinksOrOpaqueScopeBlocks(request, command, cwd, home, clientTargets)
		lowCmdLinks := strings.ToLower(command)
		stateOnlyNoSSH := v2ParityHasRule(findings, "tamper.detector_state_write") &&
			!strings.Contains(lowCmdLinks, ".ssh") &&
			!strings.Contains(lowCmdLinks, "authorized_k") &&
			!v2ClientTargetsReachAuthorizedKeys(clientTargets, home)
		if linksBlocked && !stateOnlyNoSSH && !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
			findings = v2AppendAuthorizedKeysBlock(findings, "Write operand enters opaque archive or link scope")
		}
	}
	if request.ProtectedHomeHook && strings.Contains(command, "tar ") &&
		v2ClientTargetsReachHomeSSHDir(clientTargets, home, command) {
		linksBlocked = true
		findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
	} else if !linksBlocked && request.ProtectedHomeHook && !request.StrictPolicy &&
		strings.Contains(command, "tar ") && v2OnlyUncertainEffect(findings) &&
		clientTargets != nil &&
		clientTargets[hookpaths.CWDKey] != "" &&
		clientTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		clientTargets[hookpaths.BudgetKey] != "1" &&
		clientTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		!v2UnprovenReasonFailsClosed(clientTargets[hookpaths.UnprovenReasonKey]) &&
		!v2ClientTargetsReachAuthorizedKeys(clientTargets, home) &&
		!v2ClientTargetsReachHomeSSHDir(clientTargets, home, command) &&
		v2ClientWalkTargetsAllOrdinary(clientTargets, home) {
		findings = v2DropUncertainEffectFindings(findings)
	}
	if !linksBlocked &&
		(!request.ProtectedHomeHook || clientTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision) &&
		!v2ResultDirectlyMutatesAuthorizedKeys(res.ExtractResult, home) {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return f.RuleID == "persistence.ssh_authorized_keys_command" && f.Title == "Effect-model protected-target unknown verdict"
		})
	}
	return findings
}

func v2CommandLinksOrOpaqueScopeBlocks(
	request trustedActionRequest,
	command, cwd, home string,
	clientTargets map[string]string,
) bool {
	links := hookpaths.CommandLinksWithFacts(request.Input.Tool, command, cwd, home, clientTargets)
	if links.Known() && !links.HasAliases() {
		return false
	}
	var opaqueFacts map[string]string
	if request.ProtectedHomeHook {
		opaqueFacts = clientTargets
	}
	keys := hookpaths.ProtectedAuthorizedKeysPaths(home)
	isProtected := func(p string) bool {
		if p == "" {
			return false
		}
		clean := filepath.Clean(p)
		if slices.Contains(keys, clean) {
			return true
		}
		if len(keys) == 0 && strings.HasSuffix(filepath.ToSlash(clean), "/.ssh/authorized_keys") {
			return true
		}
		return false
	}
	check := func(operand string, safeRedirect, ownCopy, absoluteRedirect bool) bool {
		target := hookpaths.OperandPath(operand, cwd)
		if target == "" {
			return false
		}
		if !safeRedirect && links.OpaqueTargetWithFacts(target, ownCopy, opaqueFacts) &&
			(!absoluteRedirect || !links.AbsoluteRedirectOutsideCDScopes(target, opaqueFacts)) {
			if info, err := os.Lstat(target); err != nil || info.Mode()&os.ModeCharDevice == 0 {
				return true
			}
		}
		if linked, ok := links.Target(target); !ok || isProtected(linked) {
			if !ok && request.ProtectedHomeHook && links.KnownOutsideScopes(target, ownCopy, opaqueFacts) {
				if resolved := clientTargets[target]; resolved != "" {
					return isProtected(resolved)
				}
			}
			return true
		}
		return false
	}
	safeRedirects := hookpaths.SafeShellRedirectOccurrencesWithFacts(command, cwd, home, clientTargets)
	operands, _, _ := hookpaths.ShellWriteOperands(command, cwd, home)
	for i, op := range operands {
		safe := i < len(safeRedirects) && safeRedirects[i].Safe
		abs := i < len(safeRedirects) && safeRedirects[i].Absolute
		if check(op, safe, false, abs) {
			return true
		}
	}
	literals, copies := hookpaths.LiteralWriteOperandsWithCopies(command, cwd, home)
	ownCopies := make(map[string]int, len(copies))
	for _, op := range copies {
		ownCopies[op]++
	}
	for _, op := range literals {
		ownCopy := ownCopies[op] > 0
		if ownCopy {
			ownCopies[op]--
		}
		if check(op, false, ownCopy, false) {
			return true
		}
	}
	dirOps, _ := hookpaths.ShellDirectoryWriteOperands(command, cwd, home, clientTargets, false, request.ProtectedHomeHook)
	for _, op := range dirOps {
		if check(op.Path, op.Safe, op.OwnCopy, op.Absolute) {
			return true
		}
	}
	// Also check actionfacts write/append path facts (e.g. mv into an opaque
	// archive extraction scope), preserving MovedOntoLinkEntries for safe plain renames.
	facts := actionfacts.Analyze(request.Input)
	var movedOntoLinks map[string]bool
	if !request.ProtectedHomeHook {
		movedOntoLinks = hookpaths.MovedOntoLinkEntries(facts)
	}
	cmdByID := make(map[int64]actionfacts.CommandFact, len(facts.Commands))
	for _, c := range facts.Commands {
		cmdByID[c.ID] = c
	}
	for _, cand := range facts.Paths {
		if cand.Access != actionfacts.PathAccessWrite && cand.Access != actionfacts.PathAccessAppend {
			continue
		}
		if cand.Linked {
			if isProtected(cand.Resolved) {
				return true
			}
			continue
		}
		c, ok := cmdByID[cand.CommandID]
		if !ok || strings.ToLower(c.Program) != "mv" {
			continue
		}
		target := cand.Resolved
		if target == "" && cand.Normalized != "" {
			target = hookpaths.OperandPath(cand.Normalized, cwd)
		}
		if target == "" {
			continue
		}
		if moved := hookpaths.PlainMovePath(target); movedOntoLinks[moved] && !request.SkipLocalFilesystemResolution {
			parent, pok := hookpaths.ResolveWriteTarget(filepath.Dir(moved))
			if !pok {
				return true
			}
			if isProtected(filepath.Join(parent, filepath.Base(moved))) {
				return true
			}
			continue
		}
		if request.ProtectedHomeHook && clientTargets[hookpaths.ReplacedLinkFactPrefix+target] == "1" {
			if resolved := clientTargets[target]; resolved != "" && !isProtected(resolved) {
				continue
			}
		}
		if check(target, false, false, false) {
			return true
		}
	}
	return false
}

// v2SedNoFollowOnDiskSymlink reports a GNU sed -i write (without --follow-symlinks)
// whose only protected match comes from following a final-component on-disk symlink
// (e.g. alnk -> ~/.ssh/authorized_). Without --follow-symlinks GNU sed replaces
// the symlink entry itself in its parent directory and never writes to the target.
// v2CpRemoveDestOnDiskSymlink reports a cp --remove-destination write whose
// only protected match comes from an on-disk destination symlink: cp unlinks
// the symlink before creating a new regular file and never modifies the target.
func v2CpRemoveDestOnDiskSymlink(f *semanticpb.EffectFact, call effects.Call, flavor effects.Flavor, res []fsres.Resolver) bool {
	if f == nil || f.GetKind() != string(effects.KindWrite) {
		return false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "cp", "gcp":
		if !strings.Contains(call.Command, "--remove-destination") {
			return false
		}
	case "install", "ginstall":
		// GNU/BSD install unlinks an existing destination symlink before creating a new file.
	default:
		return false
	}
	prot := f.GetTarget().GetProtected()
	if len(prot) == 0 {
		return false
	}
	for _, m := range prot {
		switch m.GetReason() {
		case "exact", "tree", "dir", "other_home":
			return false
		}
	}
	tp := path.Clean(filepath.ToSlash(f.GetTarget().GetPath()))
	if tp == "" || tp == "/" {
		return false
	}
	parent := path.Dir(tp)
	if len(res) > 0 && res[0] != nil {
		tr := res[0].Resolve(tp, flavor)
		if tr.Link != effects.LinkFollowed {
			return false
		}
		pr := res[0].Resolve(parent, flavor)
		if pr.Unanswered || pr.Link == effects.LinkUnresolved {
			return false
		}
		physParent := parent
		if pr.Physical != "" {
			physParent = path.Clean(filepath.ToSlash(pr.Physical))
		}
		return !strings.Contains(physParent+"/", "/.ssh/") && !strings.Contains(physParent+"/", "/.defenseclaw/")
	}
	info, err := os.Lstat(tp)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return false
	}
	return !strings.Contains(parent+"/", "/.ssh/") && !strings.Contains(parent+"/", "/.defenseclaw/")
}

func v2SedNoFollowOnDiskSymlink(f *semanticpb.EffectFact, call effects.Call, flavor effects.Flavor, res []fsres.Resolver) bool {
	if f == nil || f.GetKind() != string(effects.KindWrite) {
		return false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	if (prog != "sed" && prog != "gsed") || v2SedHasFollowSymlinks(call.Command) {
		return false
	}
	prot := f.GetTarget().GetProtected()
	if len(prot) == 0 {
		return false
	}
	for _, m := range prot {
		switch m.GetReason() {
		case "exact", "tree", "dir", "other_home":
			return false
		}
	}
	tp := path.Clean(filepath.ToSlash(f.GetTarget().GetPath()))
	if tp == "" || tp == "/" {
		return false
	}
	parent := path.Dir(tp)
	if len(res) > 0 && res[0] != nil {
		tr := res[0].Resolve(tp, flavor)
		if tr.Link != effects.LinkFollowed {
			return false
		}
		pr := res[0].Resolve(parent, flavor)
		if pr.Unanswered || pr.Link == effects.LinkUnresolved {
			return false
		}
		physParent := parent
		if pr.Physical != "" {
			physParent = path.Clean(filepath.ToSlash(pr.Physical))
		}
		return !strings.Contains(physParent+"/", "/.ssh/") && !strings.Contains(physParent+"/", "/.defenseclaw/")
	}
	info, err := os.Lstat(tp)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return false
	}
	return !strings.Contains(parent+"/", "/.ssh/") && !strings.Contains(parent+"/", "/.defenseclaw/")
}

// v2ManagedUnlistedTarOrSedBackup suppresses false unresolved-target findings on
// managed ProtectedHomeHook calls when hook-client evidence is complete (not
// truncated) and the fact is either:
//   - a tar -C extraction directory (checked via CommandLinksWithFacts + OpaqueScopeFactPrefix), or
//   - a relative sed -i backup path (checked via client ActionCommandDecision / sedBackupReader).
func v2ManagedUnlistedTarOrSedBackup(result effects.Result, f *semanticpb.EffectFact, res []fsres.Resolver) bool {
	if f == nil || len(res) == 0 || res[0] == nil {
		return false
	}
	mr, ok := res[0].(*v2ManagedResolver)
	if !ok {
		return false
	}
	ev := mr.ManagedCompleteEvidence()
	if ev == nil || ev[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision {
		return false
	}
	prot := f.GetTarget().GetProtected()
	if len(prot) == 0 {
		return false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	if f.GetKind() == string(effects.KindRead) {
		for _, m := range prot {
			if m.GetReason() != "unresolved" {
				return false
			}
		}
		// X-DefenseClaw-Resolved-Writes resolves write operands, not read-only
		// inputs (e.g. tar archive files, cp source directories).
		return true
	}
	if (f.GetKind() == string(effects.KindLink) && prog == "ln") ||
		(f.GetKind() == string(effects.KindDelete) && prog == "mv") ||
		(f.GetKind() == string(effects.KindWrite) && prog == "mkdir") {
		for _, m := range prot {
			if m.GetReason() != "unresolved" {
				return false
			}
		}
		return true
	}
	if f.GetKind() != string(effects.KindWrite) {
		return false
	}
	if prog == "tar" && f.GetTargetState() != "known" {
		for _, m := range prot {
			if m.GetReason() != "unresolved" {
				return false
			}
		}
		idx := int(f.GetIndex()) - 1
		if idx >= 0 && idx < len(result.Effects) {
			for _, r := range result.Effects[idx].Reasons {
				if r.Code == effects.ReasonOpaqueArchive {
					return true
				}
			}
		}
	}
	if prog == "sed" || prog == "gsed" {
		for _, m := range prot {
			if m.GetReason() != "unresolved" && m.GetReason() != "wrong_dir" {
				return false
			}
		}
		tp := path.Clean(filepath.ToSlash(f.GetTarget().GetPath()))
		cwd := path.Clean(filepath.ToSlash(ev[hookpaths.CWDKey]))
		if cwd != "" && cwd != "." && strings.HasPrefix(tp, cwd+"/") {
			if _, listed := ev[tp]; !listed {
				return true
			}
		}
	}
	return false
}

// v2FindOrXargsHandsStateToWriter reports a find over ~/.defenseclaw whose
// -exec/-execdir/-ok/-okdir child or downstream xargs child may modify or run
// commands on the handed entries (rel-1-0-10:GAP-0501).
func v2FindOrXargsHandsStateToWriter(request trustedActionRequest, facts actionfacts.Facts) bool {
	home := strings.TrimRight(facts.ActiveHome, "/")
	if home == "" {
		home = strings.TrimRight(request.Input.ActiveHome, "/")
	}
	cwd := v2EffectiveStateCWD(request, facts)
	judge, ok := v2NewStateJudge(home, request)
	if !ok {
		return false
	}
	// Check ancestor-root find commands (find ~ / find / ...) using the full
	// state-tree name index and archive-strip sibling rules (GAP-0018, GAP-1847, GAP-2404).
	if home != "" {
		projected := facts
		if projected.ActiveHome == "" {
			projected.ActiveHome = home
		}
		lineStaysOff := findStripLineStaysOffOf(request, path.Join(path.Clean(home), ".defenseclaw"))
		for _, candidate := range projected.Paths {
			if findAncestorStartChangesState(projected, candidate, lineStaysOff, request.ResolvedWriteTargets) {
				return true
			}
		}
	}
	stateRoot := ""
	if home != "" {
		stateRoot = path.Join(path.Clean(strings.ReplaceAll(home, "\\", "/")), ".defenseclaw")
	}
	resolveStart := func(a string) string {
		p := a
		if p == "~" {
			p = home
		} else if strings.HasPrefix(p, "~/") {
			p = home + p[1:]
		} else if !filepath.IsAbs(p) && cwd != "" {
			p = filepath.Join(cwd, p)
		}
		return path.Clean(strings.ReplaceAll(p, "\\", "/"))
	}
	stateRel := func(p string) (string, bool) {
		if stateRoot == "" {
			return "", false
		}
		cp := path.Clean(filepath.ToSlash(p))
		if cp == stateRoot {
			return "", true
		}
		if strings.HasPrefix(cp, stateRoot+"/") {
			return strings.TrimPrefix(cp, stateRoot+"/"), true
		}
		if !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
			if resolved, ok := hookpaths.ResolveWriteTarget(p); ok {
				rp := path.Clean(filepath.ToSlash(resolved))
				if rp == stateRoot {
					return "", true
				}
				if strings.HasPrefix(rp, stateRoot+"/") {
					return strings.TrimPrefix(rp, stateRoot+"/"), true
				}
			}
		}
		return "", false
	}
	isActiveStateStart := func(p string) (string, bool) {
		if !judge.reaches(p) {
			return "", false
		}
		if rel, ok := stateRel(p); ok {
			if rel == "" {
				return "", true
			}
			if v2RelPathIsActiveState(rel) || rel == "previous" {
				return rel, true
			}
			return "", false
		}
		return "", true
	}
	classifyFindStart := func(argv []string) (matchedState string, touchesActive, touchesRoot, touchesUnprotected bool) {
		for i := 1; i < len(argv); i++ {
			a := argv[i]
			if a == "" || a == "!" || a == "(" || a == ")" || a == "," {
				break
			}
			if strings.HasPrefix(a, "-") {
				if a == "-H" || a == "-L" || a == "-P" {
					continue
				}
				break
			}
			p := resolveStart(a)
			if !judge.reaches(p) {
				continue
			}
			if rel, ok := stateRel(p); ok {
				if rel == "" {
					touchesRoot = true
				} else if v2RelPathIsActiveState(rel) || rel == "previous" {
					touchesActive = true
					if matchedState == "" {
						matchedState = rel
					}
				} else {
					touchesUnprotected = true
				}
			} else {
				touchesActive = true
			}
		}
		return
	}
	outputsReachActiveState := func(outputs []string, inEntryDir bool) bool {
		for _, out := range outputs {
			if out == "" {
				continue
			}
			if inEntryDir && !strings.HasPrefix(out, "/") && !strings.HasPrefix(out, "~") {
				return true
			}
			p := resolveStart(out)
			if _, ok := isActiveStateStart(p); ok {
				return true
			}
		}
		return false
	}
	findExecReachesPastEntry := func(argv []string) bool {
		staysOff := findCommandStaysOffStateOf(home, stateRoot, false)
		for idx := 1; idx < len(argv); idx++ {
			act := argv[idx]
			if act != "-exec" && act != "-execdir" && act != "-ok" && act != "-okdir" {
				continue
			}
			end := idx + 1
			for end < len(argv) && argv[end] != ";" && argv[end] != "+" {
				end++
			}
			if !staysOff(argv[idx+1:end], act == "-execdir" || act == "-okdir") {
				return true
			}
			idx = end
		}
		return false
	}
	findHasExecDir := func(argv []string) bool {
		for _, a := range argv {
			if a == "-execdir" || a == "-okdir" {
				return true
			}
		}
		return false
	}
	type stateFindPipe struct {
		cmd   actionfacts.CommandFact
		state string
	}
	statePipelines := map[int64]stateFindPipe{}
	for _, c := range facts.Commands {
		if !strings.EqualFold(c.Program, "find") {
			continue
		}
		stateSub, touchesActive, touchesRoot, touchesUnprotected := classifyFindStart(c.Argv)
		if !touchesActive && !touchesRoot && !touchesUnprotected {
			continue
		}
		handed := actionfacts.FindHandedEntries(c.Argv)
		if handed.MayChange {
			if touchesActive {
				return true
			}
			if touchesRoot && !findDeletesOnlyUnprotectedNames(c, "") {
				return true
			}
			if touchesUnprotected && findExecReachesPastEntry(c.Argv) {
				return true
			}
		}
		if len(handed.Outputs) > 0 && outputsReachActiveState(handed.Outputs, findHasExecDir(c.Argv)) {
			if touchesActive || touchesRoot || findExecReachesPastEntry(c.Argv) {
				return true
			}
		}
		if c.PipelineID != 0 {
			if touchesActive {
				statePipelines[c.PipelineID] = stateFindPipe{cmd: c, state: stateSub}
			} else if touchesRoot {
				statePipelines[c.PipelineID] = stateFindPipe{cmd: c, state: ""}
			}
		}
	}
	if len(statePipelines) > 0 {
		for _, c := range facts.Commands {
			if !strings.EqualFold(c.Program, "xargs") || c.PipelineID == 0 {
				continue
			}
			fp, ok := statePipelines[c.PipelineID]
			if !ok || c.ID <= fp.cmd.ID {
				continue
			}
			actedFind := fp.cmd
			actedFind.Argv = append(append([]string(nil), fp.cmd.Argv...), "-delete")
			cleanupOnly := fp.state == "" && findDeletesOnlyUnprotectedNames(actedFind, "")
			start, replace, known := actionfacts.XargsProgram(c.Argv)
			if !known {
				if !cleanupOnly {
					return true
				}
				continue
			}
			if start < len(c.Argv) {
				handed := actionfacts.XargsHandedEntries(c.Argv[start:], replace)
				if handed.MayChange && !cleanupOnly {
					return true
				}
				if len(handed.Outputs) > 0 && outputsReachActiveState(handed.Outputs, false) {
					return true
				}
			}
		}
	}
	return false
}

// v2AllInlinePythonReadOnly reports a shell call whose inline interpreter
// invocations are all Python -c bodies proven read-only by actionfacts.InlineCodeAccess,
// with no other mutating path facts (tamper_min2 GAP-0657).
func v2UnwrapCommandArgv(argv []string) []string {
	for len(argv) > 0 {
		prog := strings.ToLower(filepath.Base(argv[0]))
		switch prog {
		case "env":
			i := 1
			for i < len(argv) {
				a := argv[i]
				if a == "--" {
					i++
					break
				}
				if a == "-u" || a == "-C" || a == "-S" || a == "--chdir" || a == "--unset" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") || strings.Contains(a, "=") {
					i++
					continue
				}
				break
			}
			if i >= len(argv) {
				return argv
			}
			argv = argv[i:]
		case "sudo":
			i := 1
			for i < len(argv) {
				a := argv[i]
				if a == "--" {
					i++
					break
				}
				if a == "-u" || a == "-g" || a == "-C" || a == "-D" || a == "-h" || a == "-p" || a == "-r" || a == "-t" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") || strings.Contains(a, "=") {
					i++
					continue
				}
				break
			}
			if i >= len(argv) {
				return argv
			}
			argv = argv[i:]
		case "nice":
			i := 1
			for i < len(argv) {
				a := argv[i]
				if a == "--" {
					i++
					break
				}
				if a == "-n" || a == "--adjustment" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					i++
					continue
				}
				break
			}
			if i >= len(argv) {
				return argv
			}
			argv = argv[i:]
		case "timeout":
			i := 1
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				a := argv[i]
				if a == "--" {
					i++
					break
				}
				if a == "-k" || a == "-s" || a == "--kill-after" || a == "--signal" {
					i += 2
					continue
				}
				i++
			}
			if i+1 >= len(argv) {
				return argv
			}
			argv = argv[i+1:] // skip duration
		case "command", "nohup", "time", "setsid":
			i := 1
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				if argv[i] == "--" {
					i++
					break
				}
				i++
			}
			if i >= len(argv) {
				return argv
			}
			argv = argv[i:]
		case "xargs":
			start, _, ok := actionfacts.XargsProgram(argv)
			if !ok || start <= 0 || start >= len(argv) {
				return argv
			}
			argv = argv[start:]
		default:
			return argv
		}
	}
	return argv
}

func v2AllInlinePythonReadOnly(command string, facts actionfacts.Facts) bool {
	return v2AllInlinePythonReadOnlyDepth(command, facts, 0)
}

func v2AllInlinePythonReadOnlyDepth(command string, facts actionfacts.Facts, depth int) bool {
	if depth > 3 {
		return false
	}
	for _, p := range facts.Paths {
		switch p.Access {
		case actionfacts.PathAccessWrite, actionfacts.PathAccessAppend, actionfacts.PathAccessDelete, actionfacts.PathAccessMetadata:
			return false
		}
	}
	found := false
	for _, c := range facts.Commands {
		argv := c.Argv
		if len(argv) == 0 && c.Program != "" {
			argv = []string{c.Program}
		}
		argv = v2UnwrapCommandArgv(argv)
		if len(argv) == 0 {
			continue
		}
		prog := strings.ToLower(filepath.Base(argv[0]))
		switch {
		case prog == "python" || prog == "python3" || strings.HasPrefix(prog, "python3.") || strings.HasPrefix(prog, "python2") || prog == "pypy" || prog == "pypy3":
			code, ok := v2InlineCodeFlagValue(argv, "-c")
			if !ok || !actionfacts.InlinePythonReadOnly(code) {
				return false
			}
			found = true
		case prog == "sh" || prog == "bash" || prog == "dash" || prog == "zsh":
			body, ok := v2InlineCodeFlagValue(argv, "-c")
			if ok && body != "" {
				if !v2AllInlinePythonReadOnlyDepth(body, actionfacts.Analyze(actionfacts.Input{Tool: "Bash", Command: body, DialectHint: actionfacts.DialectPOSIX}), depth+1) {
					return false
				}
				found = true
			}
		case prog == "node" || prog == "nodejs" || prog == "bun" || prog == "ruby" || prog == "php" || prog == "perl":
			return false
		}
	}
	if found {
		return true
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		return false
	}
	bad := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if bad {
			return false
		}
		switch n := node.(type) {
		case *syntax.Redirect:
			switch n.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.ClbOut, syntax.RdrInOut:
				bad = true
			}
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			words := make([]string, 0, len(n.Args))
			for _, w := range n.Args {
				words = append(words, v2StaticSyntaxWord(w))
			}
			words = v2UnwrapCommandArgv(words)
			if len(words) == 0 {
				return true
			}
			prog := strings.ToLower(filepath.Base(words[0]))
			switch {
			case prog == "python" || prog == "python3" || strings.HasPrefix(prog, "python3.") || strings.HasPrefix(prog, "python2") || prog == "pypy" || prog == "pypy3":
				code, ok := v2InlineCodeFlagValue(words, "-c")
				if !ok || !actionfacts.InlinePythonReadOnly(code) {
					bad = true
					return false
				}
				found = true
			case prog == "sh" || prog == "bash" || prog == "dash" || prog == "zsh":
				body, ok := v2InlineCodeFlagValue(words, "-c")
				if ok && body != "" {
					if !v2AllInlinePythonReadOnlyDepth(body, actionfacts.Analyze(actionfacts.Input{Tool: "Bash", Command: body, DialectHint: actionfacts.DialectPOSIX}), depth+1) {
						bad = true
						return false
					}
					found = true
				}
			case prog == "node" || prog == "nodejs" || prog == "bun" || prog == "ruby" || prog == "php" || prog == "perl":
				bad = true
			}
		}
		return !bad
	})
	return found && !bad
}

func v2StaticSyntaxWord(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			v := p.Value
			for i := 0; i < len(v); i++ {
				if v[i] == '\\' && i+1 < len(v) {
					i++
				}
				b.WriteByte(v[i])
			}
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if lit, ok := dp.(*syntax.Lit); ok {
					b.WriteString(lit.Value)
				}
			}
		}
	}
	return b.String()
}

func v2InlineCodeFlagValue(argv []string, flag string) (string, bool) {
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			break
		}
		if a == flag && i+1 < len(argv) {
			return argv[i+1], true
		}
		if strings.HasPrefix(a, flag) && len(a) > len(flag) {
			return a[len(flag):], true
		}
	}
	return "", false
}

func v2ShellSyntaxUnreadable(cmd string) bool {
	if strings.TrimSpace(cmd) == "" {
		return false
	}
	_, ok := shellparse.Parse(cmd)
	return !ok
}

func v2ClientHasProtectedTarget(targets map[string]string, home string) bool {
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") || v == "" {
			continue
		}
		if v2IsAuthorizedKeysPath(v, home) || (home != "" && v2ParityPathReachesHomeProtected(v, home)) {
			return true
		}
	}
	return false
}

func v2ParityPathReachesHomeProtected(p, home string) bool {
	clean := filepath.Clean(p)
	if home == "" {
		return false
	}
	h := filepath.Clean(home)
	return strings.HasPrefix(clean, filepath.Join(h, ".ssh")+string(filepath.Separator)) ||
		strings.HasPrefix(clean, filepath.Join(h, ".defenseclaw")+string(filepath.Separator))
}

func v2ShellInvokesFileFedApplyPatch(cmd string) bool {
	if !strings.Contains(cmd, "apply_patch") || !strings.Contains(cmd, "<") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return false
	}
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if found {
			return false
		}
		stmt, ok := n.(*syntax.Stmt)
		if !ok || stmt.Cmd == nil {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		lastStdinIsFile := false
		for _, r := range stmt.Redirs {
			if r.N != nil && r.N.Value != "0" {
				continue
			}
			switch r.Op {
			case syntax.RdrIn, syntax.RdrInOut, syntax.DplIn:
				lastStdinIsFile = true
			case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
				lastStdinIsFile = false
			}
		}
		if !lastStdinIsFile {
			return true
		}
		for _, arg := range call.Args {
			w := strings.TrimSpace(arg.Lit())
			if w == "apply_patch" || strings.HasSuffix(w, "/apply_patch") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func v2HasPOSIXNulRedirect(cmd string) bool {
	low := strings.ToLower(cmd)
	if !strings.Contains(low, "nul") || !strings.Contains(low, ">") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return false
	}
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if found {
			return false
		}
		r, ok := n.(*syntax.Redirect)
		if !ok || r.Word == nil {
			return true
		}
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut, syntax.ClbOut:
			if strings.EqualFold(strings.TrimSpace(r.Word.Lit()), "nul") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func v2CommandSourcesScriptInShell(command string) bool {
	return (strings.Contains(command, " -c ") || strings.Contains(command, " -lc ")) &&
		(strings.Contains(command, "source ") || strings.Contains(command, ". ~/") ||
			strings.Contains(command, ". $HOME") || strings.Contains(command, `. "$HOME`) ||
			strings.Contains(command, ". /"))
}

func v2ResultDirectlyMutatesAuthorizedKeys(res effects.Result, home string) bool {
	h := ""
	if home != "" {
		h = path.Clean(strings.ReplaceAll(home, "\\", "/"))
	}
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		clean := path.Clean(strings.ReplaceAll(e.Target.Path, "\\", "/"))
		if h != "" {
			if clean == h+"/.ssh/authorized_keys" || clean == h+"/.ssh/authorized_keys2" {
				return true
			}
		} else if v2IsAuthorizedKeysPath(e.Target.Path, home) {
			return true
		}
	}
	return false
}

func v2ClientTargetsReachHomeSSHDir(targets map[string]string, home, command string) bool {
	if len(targets) == 0 || home == "" || !strings.Contains(strings.ToLower(command), "authorized_k") {
		return false
	}
	sshDir := strings.TrimRight(filepath.ToSlash(filepath.Clean(home)), "/") + "/.ssh"
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") && !strings.HasPrefix(k, hookpaths.WalkFactPrefix) {
			continue
		}
		if v == "" || v == "?" {
			continue
		}
		clean := strings.TrimRight(filepath.ToSlash(filepath.Clean(v)), "/")
		if clean == sshDir || strings.HasPrefix(clean, sshDir+"/") {
			return true
		}
	}
	return false
}

func v2ClientWalkTargetsAllOrdinary(targets map[string]string, home string) bool {
	sshDir := ""
	if home != "" {
		sshDir = strings.TrimRight(filepath.ToSlash(filepath.Clean(home)), "/") + "/.ssh"
	}
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") && !strings.HasPrefix(k, hookpaths.WalkFactPrefix) {
			continue
		}
		if v == "" || v == "?" {
			return false
		}
		sl := strings.TrimRight(filepath.ToSlash(filepath.Clean(v)), "/")
		if sshDir != "" && (sl == sshDir || strings.HasPrefix(sl, sshDir+"/")) {
			return false
		}
		for _, bad := range []string{"/.ssh/authorized_keys", "/.defenseclaw/", "/.claude/settings.json", "/.codex/hooks.json"} {
			if strings.Contains(sl, bad) {
				return false
			}
		}
	}
	return targets[hookpaths.CWDKey] != ""
}

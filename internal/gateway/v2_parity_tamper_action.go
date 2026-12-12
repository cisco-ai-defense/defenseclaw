// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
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
	home = strings.TrimRight(home, `/\`)
	if !v2IsAbsPathAny(home) {
		return v2StateJudge{}, false
	}
	spelledRoot := strings.TrimRight(v2NormSlash(home), "/") + "/.defenseclaw"
	fold := runtime.GOOS == "darwin" || runtime.GOOS == "windows" || windowsShapedPath(home)
	under := func(value, root string) bool {
		return v2HasPathPrefix(value, root, fold)
	}
	resolve := func(p string) (string, bool) {
		if request.ResolvedWriteTargets != nil {
			if v, ok := request.ResolvedWriteTargets[p]; ok && v2IsAbsPathAny(v) {
				return v2NormSlash(v), true
			}
			if v, ok := request.ResolvedWriteTargets[hookpaths.DirectoryFactPrefix+p]; ok && v2IsAbsPathAny(v) {
				return v2NormSlash(v), true
			}
			if windowsShapedPath(p) {
				wp := v2CleanPathForFlavor(p)
				if v, ok := request.ResolvedWriteTargets[wp]; ok && v2IsAbsPathAny(v) {
					return v2NormSlash(v), true
				}
				if v, ok := request.ResolvedWriteTargets[hookpaths.DirectoryFactPrefix+wp]; ok && v2IsAbsPathAny(v) {
					return v2NormSlash(v), true
				}
			}
		}
		if request.ProtectedHomeHook || request.SkipLocalFilesystemResolution {
			return "", false
		}
		probe := p
		if windowsShapedPath(home) {
			probe = v2CleanPathForFlavor(p)
		}
		if r, ok := hookpaths.ResolveWriteTarget(probe); ok && v2IsAbsPathAny(r) {
			return v2NormSlash(r), true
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
	cleanArchive   bool
	caps           bounded.CapSet
}

func v2EvalInlineAndArchiveState(request trustedActionRequest, facts actionfacts.Facts, command string) v2InlineArchiveResult {
	var out v2InlineArchiveResult
	home := strings.TrimRight(facts.ActiveHome, `/\`)
	if home == "" {
		home = strings.TrimRight(request.Input.ActiveHome, `/\`)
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
						hookpaths.CommandMentionsPath(command, home, v2JoinPathForFlavor(home, ".defenseclaw"))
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
			v2EvalArchiveWholeState(command, read, judge, &out)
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
	// 1. find -exec / -execdir / -ok / -okdir child twins & handed-entry writers (GAP-0501, GAP-0660, GAP-2498).
	if strings.Contains(command, "find") {
		if v2FindOrXargsHandsStateToWriter(request, facts) || findGlobTwinStateMutation(facts, request) {
			findings = v2DropStateUncertainEffectFindings(findings)
			findings = v2WithProvenActiveStateMutation(request, findings)
		}
		if (ctx == nil || ctx.Value(v2FindExecGuardKey{}) == nil) &&
			(strings.Contains(command, "-exec") || strings.Contains(command, "-ok")) {
			fctx := ctx
			if fctx == nil {
				fctx = context.Background()
			}
			fctx = context.WithValue(fctx, v2FindExecGuardKey{}, struct{}{})
			home := strings.TrimRight(request.Input.ActiveHome, `/\`)
			children := hookpaths.FindExecChildCommands(command, request.Input.CWD, home)
			for _, child := range children[:min(len(children), 4)] {
				twin := operandBoundReading(request, child)
				twin.targetMemo = nil
				twin.record = nil
				twin.inlineTierNested = false
				got := dispatchTrustedAction(fctx, twin)
				got = agentHookConfigFindings(fctx, twin, got)
				for _, found := range got {
					if !found.contributesToEnforcement() ||
						(found.RuleID != "tamper.detector_state_write" &&
							found.RuleID != agentHookConfigWriteRuleID &&
							found.RuleID != agentHookConfigDisableRuleID) {
						continue
					}
					if found.RuleID == "tamper.detector_state_write" {
						findings = v2DropUncertainEffectFindings(findings)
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

	// GNU target-directory (-t/--target-directory, including clustered -at/-rt/-st) state writes & unknown sources (GAP-1250, GAP-1260).
	if strings.Contains(command, "-") {
		if written, unknownSource := provenTargetDirectoryStateWrite(request); written {
			findings = v2DropStateUncertainEffectFindings(findings)
			findings = v2WithProvenActiveStateMutation(request, findings)
		} else if unknownSource {
			findings = withTrustedActionLimitFinding(findings, request.EnforcementCapable)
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
	} else if res.cleanArchive {
		// A plain archive whose listed members all land outside protected files
		// must not trigger a false-positive state ACTION-UNCERTAIN-EFFECT alert (GAP-1173).
		findings = v2DropStateUncertainEffectFindings(findings)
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
	if v2IsPrivateHomeSSHBackupCopyRequest(request, effects.Call{Command: command}, res.ExtractResult) {
		return findings
	}
	if v2HasUnrecoveredSyntaxError(res.ExtractResult, command) || v2WinClearedShellParseOrdinary(request, res.ExtractResult, command) {
		return findings
	}
	fileFedApplyPatch := v2ShellInvokesFileFedApplyPatch(command)
	if v2HasEnforcedDirectCriticalAKOnly(findings) && !fileFedApplyPatch &&
		(request.ProtectedHomeHook || !strings.Contains(command, "touch") || (!strings.Contains(command, "-h") && !strings.ContainsAny(command, "[*?"))) {
		return findings
	}
	probeDialect, probeCmd := v2ProbeDialectAndCmd(request, res.ExtractResult, evalCmd, v2Req.Windows)
	if !skipGatewayFSWalk && v2AllowHookpathsConsult(v2Req.Windows, command, home) && (len(command) <= 8192 || !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command")) && (probeDialect != actionfacts.DialectPowerShell || !v2IsStateOnlyNoSSH(findings, command, res.ExtractResult, clientTargets, home)) {
		if probeDialect != "" {
			decision = memo.ActionCommandDecisionWithDialectAndGlobFacts(probeCmd, cwd, home, probeDialect, globFacts)
		} else {
			decision = memo.ActionCommandDecisionInShell(probeCmd, cwd, home, globFacts, true)
		}
	}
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
	if decision == hookpaths.ProtectedTargetDecision && (!v2ParityHasRule(findings, "PATH-SSH-KEY") || v2CommandHasWriteOperator(command)) {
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
			((!request.ManagedInstall && !request.ProtectedHomeHook) || !hookpaths.ActionPersistentExecWritesProtectedRead(command, cwd, home, request.Input.DialectHint)) &&
			!v2CommandSourcesScriptInShell(command) && !v2ShellInvokesFileFedApplyPatch(command) && !v2IsPowerShellLauncherCmd(command) &&
			(!request.ProtectedHomeHook || clientMapClearsKeyFiles(clientTargets, home) || (v2ClientTargetsAllOrdinary(clientTargets, home) && !v2ClientTargetsReachHomeSSHDir(clientTargets, home, command)) || (runtime.GOOS == "windows" && v2ManagedLocalHomeReadable(request))):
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
		(!fileFedApplyPatch || patchNamesProtected || v2ClientTargetsReachAuthorizedKeys(clientTargets, home) || v2ClientHasProtectedTarget(clientTargets, home)) {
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
		var opaqueOnlyOutsideHome bool
		linksBlocked, opaqueOnlyOutsideHome = v2CommandLinksOrOpaqueScopeBlocks(request, command, cwd, home, clientTargets)
		lowCmdLinks := strings.ToLower(command)
		stateOnlyNoSSH := v2ParityHasRule(findings, "tamper.detector_state_write") &&
			!strings.Contains(lowCmdLinks, ".ssh") &&
			!strings.Contains(lowCmdLinks, "authorized_k") &&
			!v2ClientTargetsReachAuthorizedKeys(clientTargets, home)
		if linksBlocked && !stateOnlyNoSSH && !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
			if opaqueOnlyOutsideHome && v2UnprovenOpaqueWriteMayWarn(request, command, home) {
				f := RuleFinding{
					RuleID:     "persistence.ssh_authorized_keys_command",
					Title:      "Write operand enters opaque archive or link scope",
					Severity:   "CRITICAL",
					Confidence: 1,
					Proof: decide.Proof{
						Kind:      decide.KindWrite,
						Target:    decide.TargetAuthorizedKeys,
						Certainty: decide.CertMaybe,
						Source:    effectProofSource,
					}.Advise(),
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, false)
				findings = append(findings, f)
			} else {
				findings = v2AppendAuthorizedKeysBlock(findings, "Write operand enters opaque archive or link scope")
			}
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
) (blocked bool, opaqueOnlyOutsideHome bool) {
	if runtime.GOOS == "windows" && !windowsShapedPath(cwd) && !v2MentionsExactAuthorizedKeysName(command) {
		return false, false
	}
	command = v2POSIXShellCmd(command, windowsShapedPath(cwd) || windowsShapedPath(home))
	links := hookpaths.CommandLinksWithFacts(request.Input.Tool, command, cwd, home, clientTargets)
	if links.Known() && !links.HasAliases() {
		return false, false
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
	sawOpaqueOutside := false
	// check returns (hit, confirmedHardBlock).
	check := func(operand string, safeRedirect, ownCopy, absoluteRedirect bool) (bool, bool) {
		target := hookpaths.OperandPath(operand, cwd)
		if target == "" {
			return false, false
		}
		if linked, ok := links.Target(target); !ok || isProtected(linked) {
			if !ok && request.ProtectedHomeHook && links.KnownOutsideScopes(target, ownCopy, opaqueFacts) {
				if resolved := clientTargets[target]; resolved != "" {
					if isProtected(resolved) {
						return true, true
					}
				} else {
					return true, true
				}
			} else {
				return true, true
			}
		}
		if request.ProtectedHomeHook {
			if resolved := clientTargets[target]; resolved != "" && isProtected(resolved) {
				return true, true
			}
		}
		if !safeRedirect && links.OpaqueTargetWithFacts(target, ownCopy, opaqueFacts) &&
			(!absoluteRedirect || !links.AbsoluteRedirectOutsideCDScopes(target, opaqueFacts)) {
			if info, err := os.Lstat(target); err != nil || info.Mode()&os.ModeCharDevice == 0 {
				if !request.ProtectedHomeHook {
					if runtime.GOOS == "windows" && !windowsShapedPath(target) {
						if isProtected(path.Clean(target)) {
							return true, true
						}
					} else if resolved, ok := hookpaths.ResolveWriteTarget(target); !ok || isProtected(resolved) {
						return true, true
					}
				}
				if v2UnprovenTargetNearProtected(target, home) {
					return true, true
				}
				sawOpaqueOutside = true
				return true, false
			}
		}
		return false, false
	}
	safeRedirects := hookpaths.SafeShellRedirectOccurrencesWithFacts(command, cwd, home, clientTargets)
	operands, _, _ := hookpaths.ShellWriteOperands(command, cwd, home)
	for i, op := range operands {
		safe := i < len(safeRedirects) && safeRedirects[i].Safe
		abs := i < len(safeRedirects) && safeRedirects[i].Absolute
		if hit, hard := check(op, safe, false, abs); hit && hard {
			return true, false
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
		if hit, hard := check(op, false, ownCopy, false); hit && hard {
			return true, false
		}
	}
	dirOps, _ := hookpaths.ShellDirectoryWriteOperands(command, cwd, home, clientTargets, false, request.ProtectedHomeHook)
	for _, op := range dirOps {
		if hit, hard := check(op.Path, op.Safe, op.OwnCopy, op.Absolute); hit && hard {
			return true, false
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
				return true, false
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
				return true, false
			}
			if isProtected(filepath.Join(parent, filepath.Base(moved))) {
				return true, false
			}
			continue
		}
		if request.ProtectedHomeHook && clientTargets[hookpaths.ReplacedLinkFactPrefix+target] == "1" {
			if resolved := clientTargets[target]; resolved != "" && !isProtected(resolved) {
				continue
			}
		}
		if hit, hard := check(target, false, false, false); hit && hard {
			return true, false
		}
	}
	if sawOpaqueOutside {
		return true, true
	}
	return false, false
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

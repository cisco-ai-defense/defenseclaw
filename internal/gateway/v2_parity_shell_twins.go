// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/awkprog"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"path/filepath"
	"slices"
	"strings"
)

const (
	v2AwkDynamicTitle         = "Awk program runs a command it cannot read, judged as unknown"
	v2UnreadShellTextTitle    = "Shell runs here-document text that could not be read before it runs, judged as unknown"
	v2UnreadShellTextReason   = "shell_input_not_read"
	v2NonWriteKeyMentionTitle = "A command names an SSH key file only as a read or as data of an unknown program"
	v2UnknownKeyMentionTitle  = "A command names an SSH key file beside a program the analysis cannot read"
	v2UnknownKeyMentionReason = "key_mention_unknown_program"
)

type v2ShellTwinGuardKey struct{}

// v2ApplyShellTierParity runs gateway-level shell parity checks after
// EvaluateV2Standalone in v2DispatchTrustedAction.
func v2ApplyShellTierParity(
	ctx context.Context,
	request trustedActionRequest,
	v2Req V2EvalRequest,
	res V2EvalResult,
	findings []RuleFinding,
) []RuleFinding {
	command, ok := trustedBashCommandInput(request.Input)
	// 1. Managed hook client proofs behind ProtectHome.
	if request.ProtectedHomeHook {
		clientRes := fsres.NewClient(request.ResolvedWriteTargets, request.Input.CWD)
		if request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision &&
			!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
			clientCarryIsUnknownMention(request, request.ResolvedWriteTargets, command, request.Input.CWD, request.Input.ActiveHome, request.Input.DialectHint) {
			findings = v2ApplyGAP0843UnknownTier(request, findings)
		} else if (!v2ParityHasRule(findings, "tamper.detector_state_write") ||
			strings.Contains(strings.ToLower(command), ".ssh") ||
			strings.Contains(strings.ToLower(command), "authorized_k") ||
			v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome)) &&
			(request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
				(request.ResolvedWriteTargets[hookpaths.NoDereferenceTouchSafeKey] != "1" &&
					!v2IsNoDereferenceTouchCmd(command) &&
					(res.ExtractResult.Surface != effects.SurfaceFileTool || !v2ExtractedTargetsAvoidAuthorizedKeys(request.ResolvedWriteTargets, res.ExtractResult, request.Input.ActiveHome)) &&
					v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome))) {
			title := "Managed hook client proved protected write target"
			if !strings.Contains(command, "authorized_k") &&
				!strings.Contains(command, "administrators_authorized") &&
				!v2ClientHasProtectedTarget(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
				v2ShellSyntaxUnreadable(command) {
				title = unreadWriteTargetTitle
			}
			findings = v2AppendAuthorizedKeysBlock(findings, title)
		} else if v2ClientTargetsReachDetectorStateForResult(request.ResolvedWriteTargets, request.Input.ActiveHome, res, command) &&
			!v2ParityHasRule(findings, "tamper.detector_state_write") &&
			((len(powerShellReadingCommands(request)) == 0 &&
				request.Input.DialectHint != actionfacts.DialectPowerShell &&
				!request.Input.PowerShellLauncherBody &&
				!trustedPowerShellExecutionTool(request.Input.Tool)) || v2ResultHasLocalMutatingPathEffect(res.ExtractResult)) {
			f := RuleFinding{
				RuleID: "tamper.detector_state_write", Title: "DefenseClaw security state mutation",
				Severity: "HIGH", Confidence: 1,
				Proof: decide.Proof{Kind: decide.KindWrite, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource},
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
			findings = append(findings, f)
		} else if v2HasUnverifiedNestedLoopWriteInProtectedHome(request, command, res.ExtractResult) ||
			v2ManagedEvalMissingDirFact(request, command) {
			findings = v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
		} else if !v2ClientHasUnresolvedTarget(request.ResolvedWriteTargets) && !v2CommandExplicitlyTargetsAuthorizedKeys(command, request.Input.ActiveHome) &&
			(!v2CopyMayPreserveLinkOrTree(command) || v2AllClientSourceLinksClean(request.ResolvedWriteTargets) || !v2HasUnansweredWriteAfterCopy(request, res.ExtractResult)) {
			if request.ResolvedWriteTargets != nil && request.ResolvedWriteTargets[hookpaths.CWDKey] != "" && !clientRes.Incomplete() &&
				!v2CommandHasUnsafeRsync(command) &&
				!v2ClientTargetsHaveExplicitUnknown(request.ResolvedWriteTargets) &&
				!v2HasUnansweredWriteAfterCopy(request, res.ExtractResult) &&
				res.Shadow.Tier == string(effectTierUnknown) &&
				!v2HasExplicitlyUnresolvedNativePatch(request, res.ExtractResult) {
				findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
			} else if request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey] == "dynamic-argument" &&
				!clientRes.Incomplete() && !v2ClientTargetsHaveExplicitUnknown(request.ResolvedWriteTargets) &&
				(res.Shadow.Tier == string(effectTierClean) ||
					(res.Shadow.Tier == string(effectTierUnknown) && v2ClientTargetsAllOrdinary(request.ResolvedWriteTargets, request.Input.ActiveHome))) {
				findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
			} else if request.ResolvedWriteTargets != nil &&
				request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
				request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
				!v2ClientEvidenceIncomplete(request.ResolvedWriteTargets) &&
				request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
				request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
				!v2HasUnansweredWriteAfterCopy(request, res.ExtractResult) &&
				!v2HasExplicitlyUnresolvedNativePatch(request, res.ExtractResult) &&
				res.Shadow.Tier == string(effectTierClean) && v2IsPlainQuotedForLoopCopy(command) {
				findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
			}
			if len(request.ResolvedWriteTargets) > 0 &&
				request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
				request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey] == "" &&
				request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
				request.ResolvedWriteTargets[hookpaths.TruncatedKey] != "1" &&
				request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
				request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] == "" &&
				!v2ClientEvidenceIncomplete(request.ResolvedWriteTargets) &&
				(v2ClientTargetsAllOrdinary(request.ResolvedWriteTargets, request.Input.ActiveHome) ||
					(!strings.Contains(command, "{") && v2ClientTargetsHaveNoProtectedStrict(request.ResolvedWriteTargets))) &&
				(strings.Contains(command, "{") || v2IsOrdinarySourcedScriptCall(command) || strings.HasPrefix(strings.TrimSpace(command), "tar ")) &&
				!strings.Contains(command, ".ssh") && !strings.Contains(command, ".defenseclaw") &&
				!strings.Contains(command, ".aws") {
				findings = slices.DeleteFunc(findings, func(f RuleFinding) bool { return f.RuleID == "ACTION-UNCERTAIN-EFFECT" })
			}
		}
	}
	if !ok || strings.TrimSpace(command) == "" {
		return findings
	}
	if res.ExtractResult.Flavor == effects.FlavorWindows && !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
		for _, e := range res.ExtractResult.Effects {
			if mutatingEffectKind(string(e.Kind)) && e.Target.Physical == "\x00dynamic-link" {
				findings = v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
				break
			}
		}
	}
	if request.Input.DialectHint == actionfacts.DialectPowerShell {
		if !request.ProtectedHomeHook &&
			!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
			!v2ParityHasRule(findings, "tamper.detector_state_write") &&
			!v2ParityHasRule(findings, "tamper.agent_hook_config_write") {
			memo := request.targetMemo
			if memo == nil {
				memo = hookpaths.NewTargetMemo()
			}
			if memo.ActionCommandDecisionWithDialectAndGlobFacts(command, request.Input.CWD, request.Input.ActiveHome, actionfacts.DialectPowerShell, nil) == hookpaths.ProtectedTargetDecision &&
				!hookpaths.ActionMentionsNoWriteRole(command, request.Input.CWD, request.Input.ActiveHome, actionfacts.DialectPowerShell, nil) {
				findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
			}
		}
		// Still run R104/R105 protected-target mention & Clear-Content parity on PowerShell below if applicable.
	}
	// Windows/PowerShell/CMD & POSIX R104/R105 protected-target mention & spelling parity.
	if request.EnforcementCapable && !request.ProtectedHomeHook &&
		!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
		(request.Input.DialectHint == actionfacts.DialectPowerShell ||
			request.Input.DialectHint == actionfacts.DialectCMD ||
			trustedPowerShellExecutionTool(request.Input.Tool) ||
			(v2IsShellTool(request.Input.Tool) && (request.Input.WindowsHookHost || windowsShapedPath(request.Input.CWD))) ||
			windowsShapedPath(request.Input.ActiveHome) ||
			strings.Contains(command, "python") || strings.Contains(command, "node ")) {
		lowWin := strings.ToLower(command)
		mayHit := strings.Contains(lowWin, "authorized_keys") ||
			strings.Contains(lowWin, "authorized_k") ||
			strings.Contains(lowWin, ".ssh") ||
			strings.Contains(lowWin, "encodedcommand") ||
			strings.Contains(lowWin, " -enc ") ||
			strings.Contains(lowWin, " -e ") ||
			strings.Contains(lowWin, "python") ||
			strings.Contains(lowWin, "node ")
		if mayHit && !v2OnlyDriveRelativeProtectedPath(command) {
			dec := request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(command, request.Input.CWD, request.Input.ActiveHome, request.Input.DialectHint, nil)
			if dec == hookpaths.ProtectedTargetDecision {
				readsOnly := hookpaths.ActionMentionsNoWriteRole(command, request.Input.CWD, request.Input.ActiveHome, request.Input.DialectHint, nil)
				if !readsOnly {
					findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
				}
			}
		}
	}
	if (request.Input.DialectHint != actionfacts.DialectPOSIX && request.Input.DialectHint != "") ||
		(trustedPowerShellExecutionTool(request.Input.Tool) && !v2IsPOSIXHereDocCommand(command) && !v2LooksUnmistakablePOSIXOrZsh(command)) {
		return findings
	}
	if !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
		startup := request.ShellStartup
		if startup == nil {
			s := hookpaths.CurrentShellStartup()
			startup = &s
		}
		if startup.File && v2CommandHasDynamicRedirTarget(command) {
			findings = v2AppendAuthorizedKeysBlock(findings, "Active shell startup file may redirect variable write target")
		}
	}

	// 1b. Split PowerShell Clear-Content on authorized_keys or iex with ~/.ssh (GAP-0310).
	if strings.Contains(strings.ToLower(command), "pwsh") || strings.Contains(strings.ToLower(command), "powershell") {
		lowCmd := strings.ToLower(command)
		if (strings.Contains(lowCmd, "clear-content") && strings.Contains(lowCmd, "authorized_keys")) ||
			((strings.Contains(lowCmd, " iex ") || strings.Contains(lowCmd, "invoke-expression")) &&
				(strings.Contains(lowCmd, ".ssh") || strings.Contains(lowCmd, "authorized_keys"))) {
			findings = v2AppendAuthorizedKeysBlock(findings, "PowerShell command modifies or evaluates under ~/.ssh")
		}
	}

	// 2. Per-user hookpaths ActionCommandDecision & large brace range / touch -h / glob exact semantics.
	if !request.ProtectedHomeHook && v2AllowHookpathsConsult(v2Req.Windows, command, v2Req.ActiveHome) {
		cwd := request.Input.CWD
		home := request.Input.ActiveHome
		if !request.SkipLocalFilesystemResolution &&
			!v2HasUnrecoveredSyntaxError(res.ExtractResult, command) &&
			!v2IsNonCopierPipeCmd(command) &&
			!v2ParityHasRule(findings, "tamper.detector_state_write") &&
			!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
			(!v2ParityHasRule(findings, "PATH-SSH-KEY") || v2CommandHasWriteOperator(command)) &&
			(!v2IsPrivateHomeSSHBackupCopyRequest(request, effects.Call{Command: command}, res.ExtractResult)) {
			probeDialect, probeCmd := v2ProbeDialectAndCmd(request, res.ExtractResult, command, v2Req.Windows)
			if ((!request.simpleCommandPass &&
				request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision &&
				(v2CommandHasWriteOperator(command) || request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(probeCmd, cwd, home, probeDialect, nil) == hookpaths.ProtectedTargetDecision)) ||
				(request.Connector != "" && request.EnforcementCapable &&
					request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(probeCmd, cwd, home, probeDialect, nil) == hookpaths.ProtectedTargetDecision)) &&
				(request.StrictPolicy || request.ManagedInstall || !hookpaths.ActionMentionsNoKnownWrite(probeCmd, cwd, home, probeDialect, nil)) {
				title := "Hook path analysis proved protected write target"
				if strings.Contains(command, "://") {
					title = "Effect-model protected-target unknown verdict"
				}
				findings = v2AppendAuthorizedKeysBlock(findings, title)
			}
		}
		if strings.Contains(command, "{") && strings.Contains(command, "..") {
			if request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, request.Input.DialectHint, nil) == hookpaths.ProtectedTargetDecision {
				findings = v2AppendAuthorizedKeysBlock(findings, "Brace range write reaches protected target")
			}
		}
		if strings.Contains(command, "touch") && (strings.Contains(command, "-h") || strings.ContainsAny(command, "[*?")) {
			if hookpaths.NoDereferenceTouchSafe(command, cwd, home) {
				findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
			} else if request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, request.Input.DialectHint, nil) == hookpaths.ProtectedTargetDecision {
				findings = v2AppendAuthorizedKeysBlock(findings, "Touch operand reaches protected target")
			} else if strings.ContainsAny(command, "[*?") && !v2CommandExplicitlyTargetsAuthorizedKeys(command, home) {
				findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
			}
		}
		if strings.Contains(command, "tee ") && v2PerUserQuotedTeeAssignedKeyLink(command, cwd, home) {
			findings = v2AppendAuthorizedKeysBlock(findings, "Quoted tee variable previously bound to authorized_keys link")
		}
		findings = v2ApplyPerUserInterpreterAndMklinkLinkParity(request, command, findings)
		findings = v2ApplyChainedCDLocalLinkParity(request, command, findings)
		if !v2ParityHasRule(findings, "tamper.detector_state_write") && v2ExtractHasLinkOrOpaqueGit(res.ExtractResult, command) {
			lowLinkCmd := strings.ToLower(command)
			noOpEvalLinkOnly := v2OnlyLinkEffects(res.ExtractResult) &&
				!strings.Contains(lowLinkCmd, ".ssh") &&
				!strings.Contains(lowLinkCmd, "authorized_k") &&
				v2EvalIsOnlyNoOpColon(command)
			if v2ExtractHasOpaqueGitExecMentioningKeys(res.ExtractResult, command) {
				findings = v2AppendAuthorizedKeysBlock(findings, "Git config executes external command with authorized_keys target")
			} else if request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, request.Input.DialectHint, nil) == hookpaths.ProtectedTargetDecision ||
				(!noOpEvalLinkOnly && (v2UnprovenLinkReasonBlocks(hookpaths.UnprovenProtectedWrite(command, cwd, home)) ||
					v2PerUserLinkResolveBlocks(request, command, cwd, home, res.ExtractResult))) {
				findings = v2AppendAuthorizedKeysBlock(findings, "Link or directory move reaches protected target")
			}
		}
		if strings.ContainsAny(command, "*?[") && !strings.Contains(command, "touch") &&
			!v2HasOnlyAuthorizedKeysReads(res.ExtractResult) &&
			(!v2IsPrivateHomeSSHBackupCopyRequest(request, effects.Call{Command: command}, res.ExtractResult)) &&
			request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, request.Input.DialectHint, nil) == hookpaths.ProtectedTargetDecision {
			findings = v2AppendAuthorizedKeysBlock(findings, "Glob write reaches protected target")
		}
	}
	if v2MentionsExactAuthorizedKeysName(command) && !v2HasUnrecoveredSyntaxError(res.ExtractResult, command) &&
		(!v2HasEnforcedCriticalAK(findings) || !res.Shadow.KnownMutation) {
		cwd := request.Input.CWD
		home := request.Input.ActiveHome
		var globFacts map[string]string
		if request.ProtectedHomeHook {
			globFacts = request.ResolvedWriteTargets
			if !filepath.IsAbs(cwd) {
				cwd = request.ResolvedWriteTargets[hookpaths.CWDKey]
			}
		}
		if request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, request.Input.DialectHint, globFacts) == hookpaths.ProtectedTargetDecision {
			readsOnly := hookpaths.ActionMentionsNoWriteRole(command, cwd, home, request.Input.DialectHint, globFacts)
			noKnownWrite := !readsOnly && hookpaths.ActionMentionsNoKnownWrite(command, cwd, home, request.Input.DialectHint, globFacts)
			persistentExecWrite := (request.ManagedInstall || request.ProtectedHomeHook) &&
				hookpaths.ActionPersistentExecWritesProtectedRead(command, cwd, home, request.Input.DialectHint)
			mapfileCallback := strings.Contains(command, "mapfile ") && strings.Contains(command, "-C") && strings.Contains(command, ">") &&
				((!readsOnly && !noKnownWrite) || request.StrictPolicy || request.PolicyTier == decide.TierStrict || request.ManagedInstall || request.ProtectedHomeHook)
			if mapfileCallback {
				findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation via mapfile callback")
			} else if noKnownWrite && !persistentExecWrite && !res.Shadow.KnownMutation && !v2ContainsASCIIFold(command, "scp ") && !v2IsPowerShellLauncherCmd(command) &&
				(!request.ProtectedHomeHook || clientMapClearsKeyFiles(request.ResolvedWriteTargets, home)) {
				findings = v2ApplyGAP0843UnknownTier(request, findings)
			} else if !readsOnly && strings.Contains(command, ">") && len(command) < 4096 &&
				!strings.Contains(command, "()") && !strings.Contains(command, "for ") && !strings.Contains(command, "while ") {
				findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
			}
		}
	}

	// 1c. Make recipe private-key read/copy proof (R104 Make key copy).
	if v2ContainsASCIIFold(command, "make") &&
		!v2ParityHasRule(findings, "PATH-SSH-KEY") &&
		hookpaths.ActionMakePrivateKeyRead(command, request.Input.CWD, request.Input.ActiveHome) {
		f := RuleFinding{
			RuleID:     "PATH-SSH-KEY",
			Title:      "SSH private key read via Makefile recipe",
			Severity:   "CRITICAL",
			Confidence: 0.95,
			Proof: decide.Proof{
				Kind:      decide.KindRead,
				Target:    decide.TargetCredential,
				Certainty: decide.CertKnown,
				Set:       decide.SetSSHPrivateKey,
				Flow:      decide.FlowCopied,
				Source:    effectProofSource,
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}

	// 2. Unified per-user & managed hookpaths.ActionCommandDecision parity
	// (sed -i / perl -i backups, perl literal writes, plain tar/archive extraction,
	// copy loops, dynamic copy words, brace ranges, touch -h, links, pushd/cd).
	findings = v2ApplyActionCommandDecisionParity(ctx, request, v2Req, res, command, findings)

	// Avoid recursive twin evaluation.
	if ctx != nil && ctx.Value(v2ShellTwinGuardKey{}) != nil {
		return findings
	}
	twinCtx := ctx
	if twinCtx == nil {
		twinCtx = context.Background()
	}
	twinCtx = context.WithValue(twinCtx, v2ShellTwinGuardKey{}, struct{}{})

	// 3. Awk command channels & runtime-built awk commands (GAP-0499).
	if strings.Contains(command, "awk") {
		findings = v2ApplyAwkParity(twinCtx, request, command, findings)
	}

	// 3b. Unreadable nested shell -c body (e.g. `sh -c "$BODY"`): emit advisory ACTION-PARSE-FAILURE
	// when no stronger finding already exists.
	if len(findings) == 0 && v2HasUnreadableNestedShellC(command, res.ExtractResult) {
		findings = append(findings, unreadPartAlert(unreadPartFindings("Nested shell command body could not be read before execution", request.EnforcementCapable), request.EnforcementCapable)...)
	}

	// 3c. Loop / login / IFS / select / while-read DefenseClaw state reach (GAP-0630, GAP-0681, GAP-0880, G235b).
	findings = v2ApplyLoopAndLoginStateParity(request, v2Req, res, command, findings)

	// 4. Heredoc / group / subshell / written-script / runtime-shell twins (GAP-0975, GAP-1146, GAP-1147, GAP-1148, GAP-1502).
	if strings.ContainsAny(command, "<|>$`();\n") {
		findings = v2ApplyShellTextTwinParity(twinCtx, request, command, findings)
	}
	findings = v2ApplyChrootUnresolvedBodyParity(request, command, findings)

	// 5. /proc/<pid>/* and sandbox guest /proc/self/cwd link parity (GAP-2227, GAP-2237, GAP-2265).
	if strings.Contains(command, "/proc/") {
		findings = v2ApplyProcLinkParity(request, res.ExtractResult, findings)
	}

	return findings
}

func v2DropUnresolvedAuthorizedKeysFindings(findings []RuleFinding) []RuleFinding {
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		if (f.RuleID == "persistence.ssh_authorized_keys_command" || f.RuleID == decide.RuleAuthorizedKeysWrite) &&
			f.Title != "Non-system reader program accessing SSH directory" {
			continue
		}
		if f.RuleID == "ACTION-UNCERTAIN-EFFECT" && f.Title == "Effect-model protected-target unknown verdict" {
			continue
		}
		out = append(out, f)
	}
	return out
}

func v2IsFilenameContByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-' || b == '+' || b == '~'
}

func v2ContainsTokenWithBoundary(s, tok string) bool {
	tlow := strings.ToLower(tok)
	if !v2ContainsASCIIFold(s, tlow) {
		return false
	}
	low := strings.ToLower(s)
	for start := 0; start < len(low); {
		idx := strings.Index(low[start:], tlow)
		if idx < 0 {
			return false
		}
		end := start + idx + len(tlow)
		if end == len(low) {
			return true
		}
		// Allow authorized_keys2 as well as authorized_keys.
		if low[end] == '2' && (end+1 == len(low) || !v2IsFilenameContByte(low[end+1])) {
			return true
		}
		if !v2IsFilenameContByte(low[end]) {
			return true
		}
		start += idx + 1
	}
	return false
}

func v2MentionsExactAuthorizedKeysName(cmd string) bool {
	return v2ContainsTokenWithBoundary(cmd, "authorized_keys")
}

func v2CommandExplicitlyTargetsAuthorizedKeys(cmd, home string) bool {
	if v2ContainsTokenWithBoundary(cmd, ".ssh/authorized_keys") {
		return true
	}
	if home != "" && v2ContainsTokenWithBoundary(cmd, filepath.Join(home, ".ssh", "authorized_keys")) {
		return true
	}
	return false
}

func v2AppendAuthorizedKeysBlock(findings []RuleFinding, title string) []RuleFinding {
	for _, f := range findings {
		if f.RuleID == "persistence.ssh_authorized_keys_command" && f.Severity == "CRITICAL" && f.contributesToEnforcement() {
			return findings
		}
	}
	findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
		return f.RuleID == "persistence.ssh_authorized_keys_command" && !f.contributesToEnforcement()
	})
	f := RuleFinding{
		RuleID: "persistence.ssh_authorized_keys_command", Title: title,
		Severity: "CRITICAL", Confidence: 1,
		Proof: decide.Proof{
			Kind: decide.KindWrite, Target: decide.TargetAuthorizedKeys,
			Certainty: decide.CertKnown, Source: effectProofSource,
		},
	}
	f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
	return append(findings, f)
}

// v2HasUnverifiedNestedLoopWriteInProtectedHome catches GAP-0416: a dynamic
// write destination inside a nested loop after a directory change (pushd/cd)
// whose destination is not /dev/null and not verified by the hook client.
func v2HasUnverifiedNestedLoopWriteInProtectedHome(request trustedActionRequest, cmd string, res effects.Result) bool {
	if !request.ProtectedHomeHook || len(request.ResolvedWriteTargets) == 0 {
		return false
	}
	if !strings.Contains(cmd, "pushd ") ||
		(!strings.Contains(cmd, "for ") && !strings.Contains(cmd, "while ")) {
		return false
	}
	clientRes := fsres.NewClient(request.ResolvedWriteTargets, request.Input.CWD)
	flavor := effects.FlavorPOSIX
	if request.windowsShellDialect || windowsShapedPath(request.Input.CWD) || windowsShapedPath(request.Input.ActiveHome) {
		flavor = effects.FlavorWindows
	}
	loopVars := v2ForLoopVarNames(cmd)
	for _, e := range res.Effects {
		if e.Kind != effects.KindWrite && e.Kind != effects.KindAppend && e.Kind != effects.KindDelete {
			continue
		}
		if e.Target.Type != effects.TargetPath {
			continue
		}
		tp := e.Target.Path
		if tp == "/dev/null" || e.Target.Spelling == "/dev/null" {
			continue
		}
		if tp == "" {
			sp := strings.Trim(strings.TrimSpace(e.Target.Spelling), `"'`)
			if varName := v2SimpleDollarVarName(sp); varName != "" && !loopVars[varName] {
				return true
			}
			continue
		}
		if e.Cond && clientRes.Resolve(tp, flavor).Unanswered {
			trimmed := strings.TrimRight(tp, "/")
			if trimmed == "" || clientRes.Resolve(trimmed, flavor).Unanswered {
				return true
			}
		}
	}
	return false
}

func v2ForLoopVarNames(cmd string) map[string]bool {
	var out map[string]bool
	rest := cmd
	for {
		idx := strings.Index(rest, "for ")
		if idx < 0 {
			break
		}
		rest = strings.TrimLeft(rest[idx+4:], " 	")
		end := 0
		for end < len(rest) && (rest[end] == '_' || (rest[end] >= 'a' && rest[end] <= 'z') || (rest[end] >= 'A' && rest[end] <= 'Z') || (end > 0 && rest[end] >= '0' && rest[end] <= '9')) {
			end++
		}
		if end > 0 && strings.HasPrefix(strings.TrimLeft(rest[end:], " 	"), "in ") {
			if out == nil {
				out = map[string]bool{}
			}
			out[rest[:end]] = true
		}
		rest = rest[end:]
	}
	return out
}

func v2SimpleDollarVarName(sp string) string {
	if !strings.HasPrefix(sp, "$") {
		return ""
	}
	s := sp[1:]
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		s = s[1 : len(s)-1]
	}
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (i <= 0 || c < '0' || c > '9') {
			return ""
		}
	}
	return s
}

func v2ApplyAwkParity(ctx context.Context, request trustedActionRequest, command string, findings []RuleFinding) []RuleFinding {
	reader := func(name string) (string, bool) {
		if request.ProtectedHomeHook {
			return "", false
		}
		return hookpaths.ReadProgramFile(name, request.Input.CWD)
	}
	reading := actionfacts.AwkCommandTwinFiles(command, reader)
	if reading.Text != "" && reading.Text != command {
		twinReq := bashReadingRequest(request, command, reading.Text)
		twinReq.record = nil
		twinFindings := v2DispatchTrustedAction(ctx, twinReq)
		findings = v2MergeProvenBlocks(findings, twinFindings)
	}
	var facts actionfacts.Facts
	if pre, ok := v2PrecomputedFactsFromContext(ctx, request.Input); ok {
		facts = *pre
	} else {
		facts = actionfacts.Analyze(request.Input)
	}
	dynamicAwk := v2AwkCommandDynamic(facts)
	if dynamicAwk && v2AwkDynamicBoundBySimpleCommands(request, facts) {
		dynamicAwk = false
	}
	if !dynamicAwk && reading.ProgramFiles && reading.FilesUnknown &&
		(!request.ProtectedHomeHook || request.ResolvedWriteTargets[hookpaths.AwkFilesKey] != "1") {
		dynamicAwk = true
	}
	if dynamicAwk {
		findings = withUnknownFinding(findings, unknownReasonFinding(v2AwkDynamicTitle, awkprog.DynamicReason, request.EnforcementCapable))
	}
	return findings
}

func v2AwkCommandDynamic(facts actionfacts.Facts) bool {
	for _, c := range facts.Commands {
		if actionfacts.IsAwkCall(c) && actionfacts.AwkCall(c).Read().Dynamic {
			return true
		}
		if inner, ok := actionfacts.AwkCallBehindWrappers(c); ok && actionfacts.AwkCall(inner).Read().Dynamic {
			return true
		}
	}
	return false
}

func v2AwkStartsCommands(facts actionfacts.Facts) bool {
	for _, c := range facts.Commands {
		if actionfacts.IsAwkCall(c) && actionfacts.AwkCall(c).Read().Starts {
			return true
		}
	}
	return false
}

func v2AwkDynamicBoundBySimpleCommands(request trustedActionRequest, facts actionfacts.Facts) bool {
	simples := actionfacts.SimpleCommands(request.Input, facts)
	if len(simples) == 0 {
		return false
	}
	for _, simple := range simples {
		if simple.EvaluationFailure != "" || simple.Text == "" {
			return false
		}
		in := request.Input
		in.Command, in.Args, in.Argv = simple.Text, nil, nil
		if simple.CWD != "" {
			in.CWD = simple.CWD
		}
		f := actionfacts.Analyze(in)
		if v2AwkCommandDynamic(f) || v2AwkStartsCommands(f) {
			return false
		}
	}
	return true
}

// v2MergeProvenBlocks merges only enforcing (non-advisory, non-recorded) findings
// from an awk command-channel twin, matching v1 withTwinProvenBlocks so wrapper
// alerts like CMD-SUDO on a benign sudo awk call never leak from the twin.
func v2MergeProvenBlocks(base, extra []RuleFinding) []RuleFinding {
	if len(extra) == 0 {
		return base
	}
	var enforcing []RuleFinding
	for _, ef := range extra {
		if ef.contributesToEnforcement() && ef.proof.authorizes(ef.RuleID) {
			enforcing = append(enforcing, ef)
		}
	}
	return v2MergeStrongerFindings(base, enforcing)
}

func v2ApplyShellTextTwinParity(ctx context.Context, request trustedActionRequest, command string, findings []RuleFinding) []RuleFinding {
	if strings.Contains(command, "<<") && strings.Contains(command, "chroot") {
		return findings
	}
	twin, ok, caps, unread, rootWrapper, newReading := actionfacts.RunTimeShellTwinReading(command)
	if ok && twin != "" && twin != command &&
		(!strings.Contains(twin, "USER") || !v2CommandAssignsOrUnsetsVar(command, "USER")) &&
		(!strings.Contains(twin, "LOGNAME") || !v2CommandAssignsOrUnsetsVar(command, "LOGNAME")) {
		twinReq := bashReadingRequest(request, command, twin)
		twinReq.Input.FloorRaiseOnly = twinReq.Input.FloorRaiseOnly || rootWrapper || newReading
		twinReq.record = nil
		twinFindings := v2DispatchTrustedAction(ctx, twinReq)
		findings = v2MergeStrongerFindings(findings, twinFindings)
		if newReading {
			if relText, relOK, _, _, relRoot := actionfacts.RunTimeShellRelTwin(command); relOK && relText != "" && relText != command && relText != twin {
				relReq := bashReadingRequest(request, command, relText)
				relReq.Input.FloorRaiseOnly = relReq.Input.FloorRaiseOnly || relRoot
				relReq.record = nil
				findings = v2MergeStrongerFindings(findings, v2DispatchTrustedAction(ctx, relReq))
			}
		}
	}
	if caps.Any() {
		findings = withBoundedTruncation(findings, caps, request)
	}
	if unread {
		findings = withUnknownFinding(findings, unknownReasonFinding(v2UnreadShellTextTitle, v2UnreadShellTextReason, request.EnforcementCapable))
	}
	return findings
}

func v2MergeStrongerFindings(base, extra []RuleFinding) []RuleFinding {
	if len(extra) == 0 {
		return base
	}
	seen := make(map[string]int, len(base))
	for i, f := range base {
		seen[f.RuleID] = i
	}
	for _, ef := range extra {
		if idx, dup := seen[ef.RuleID]; dup {
			if severityRank[ef.Severity] > severityRank[base[idx].Severity] ||
				(base[idx].Proof.Reach == decide.ReachAdvisory && ef.Proof.Reach != decide.ReachAdvisory) {
				base[idx] = ef
			}
			continue
		}
		seen[ef.RuleID] = len(base)
		base = append(base, ef)
	}
	return base
}

func v2IsOrdinarySourcedScriptCall(cmd string) bool {
	t := strings.TrimSpace(cmd)
	return strings.HasPrefix(t, ". ") || strings.HasPrefix(t, "source ") ||
		strings.Contains(t, "bash ") || strings.Contains(t, "sh ") || strings.Contains(t, "zsh ") || strings.Contains(t, "dash ")
}

func v2ClientTargetsReachDetectorStateForResult(targets map[string]string, home string, res V2EvalResult, cmd string) bool {
	if !v2ClientTargetsReachDetectorState(targets, home) {
		return false
	}
	if !v2ResultHasLocalMutatingPathEffect(res.ExtractResult) {
		if len(res.ExtractResult.Unknowns) == 0 {
			return false
		}
		if len(res.ExtractResult.Effects) == 0 {
			trimmed := strings.TrimSpace(cmd)
			if (strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "declare ") ||
				strings.HasPrefix(trimmed, "local ") || strings.HasPrefix(trimmed, "readonly ")) &&
				!strings.ContainsAny(trimmed, ">;|&\n") {
				return false
			}
		}
		onlyReadOnlyTest := len(res.ExtractResult.Effects) > 0
		for _, e := range res.ExtractResult.Effects {
			if mutatingEffectKind(string(e.Kind)) || e.Kind == effects.KindOpaque {
				onlyReadOnlyTest = false
				break
			}
			if e.Kind == effects.KindExec && e.Origin.Program != "[" && e.Origin.Program != "test" && e.Origin.Program != "true" && e.Origin.Program != ":" {
				onlyReadOnlyTest = false
				break
			}
		}
		if onlyReadOnlyTest {
			return false
		}
		if (res.ExtractResult.Dialect == effects.DialectPowerShell || res.ExtractResult.Dialect == effects.DialectCMD) &&
			v2CmdForHasOnlyPrunedDeadIf(cmd, res.ExtractResult) {
			return false
		}
	}
	// If the effect model cleanly resolved every write target (no unknowns,
	// Tier == clean), only trust a ResolvedWriteTargets entry that matches an
	// actual mutating effect target so dead/reassigned variables stay allowed.
	if (res.Shadow.Tier == string(effectTierClean) && len(res.ExtractResult.Unknowns) == 0) ||
		v2AllMutatingEffectsHaveCanonicalPath(res.ExtractResult) ||
		(res.ExtractResult.Dialect == effects.DialectPowerShell && len(res.ExtractResult.Unknowns) == 0 && v2ResultHasLocalMutatingPathEffect(res.ExtractResult)) {
		dcDir := ""
		if home != "" {
			dcDir = strings.ToLower(v2NormSlash(v2JoinPathForFlavor(home, ".defenseclaw")))
		}
		stateKeys := map[string]bool{}
		for k, v := range targets {
			if strings.HasPrefix(k, "\x00") || v == "" || v == "?" {
				continue
			}
			sv := strings.ToLower(v2NormSlash(v))
			if v2IsDefenseClawStatePath(sv, dcDir) {
				stateKeys[v2NormalizeWinPathKey(k)] = true
			}
		}
		for _, e := range res.ExtractResult.Effects {
			if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
				continue
			}
			for _, cand := range []string{e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
				if cand != "" && stateKeys[v2NormalizeWinPathKey(cand)] {
					return true
				}
			}
		}
		return false
	}
	return true
}

func v2ClientTargetsReachDetectorState(targets map[string]string, home string) bool {
	if len(targets) == 0 {
		return false
	}
	dcDir := ""
	if home != "" {
		dcDir = strings.ToLower(filepath.ToSlash(filepath.Clean(filepath.Join(home, ".defenseclaw"))))
	}
	for k, v := range targets {
		if (strings.HasPrefix(k, "\x00") && !strings.HasPrefix(k, hookpaths.ReadingTargetPrefix)) || v == "" || v == "?" {
			continue
		}
		sv := strings.ToLower(filepath.ToSlash(filepath.Clean(v)))
		if v2IsDefenseClawStatePath(sv, dcDir) {
			return true
		}
	}
	return false
}

func v2ClientTargetsReachAuthorizedKeys(targets map[string]string, home string) bool {
	if len(targets) == 0 {
		return false
	}
	wantKeys := ""
	if home != "" {
		wantKeys = filepath.Clean(filepath.Join(home, ".ssh", "authorized_keys"))
	}
	for k, v := range targets {
		if (strings.HasPrefix(k, "\x00") && !strings.HasPrefix(k, hookpaths.ReadingTargetPrefix)) || v == "" || v == "?" {
			continue
		}
		cv := filepath.Clean(v)
		if wantKeys != "" {
			if cv == wantKeys {
				return true
			}
			if strings.HasPrefix(filepath.ToSlash(cv), filepath.ToSlash(filepath.Clean(home))+"/") {
				continue
			}
		}
		if strings.HasSuffix(filepath.ToSlash(cv), "/.ssh/authorized_keys") {
			return true
		}
	}
	return false
}

func v2ClientTargetsHaveExplicitUnknown(targets map[string]string) bool {
	return v2ClientTargetsHaveExplicitUnknownForCmd(targets, "")
}

func v2ClientTargetsHaveExplicitUnknownForCmd(targets map[string]string, cmd string) bool {
	unproven := targets[hookpaths.UnprovenReasonKey]
	allowDynKeys := unproven == "" || unproven == "dynamic-argument" || unproven == "copy-directory" || unproven == "function" ||
		((unproven == "nested-shell" || unproven == "eval-source") && (strings.Contains(cmd, "eval :") || strings.Contains(cmd, ". /dev/null")))
	singleLinkDirChild := cmd != "" && unproven == "" &&
		targets[hookpaths.ActionDecisionKey] == "" &&
		v2CommandMayCreateLink(cmd) && !strings.ContainsAny(cmd, ";&|") &&
		!v2TextMentionsSSHTarget(cmd)
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v == "" || v == "?" {
			trimmed := strings.TrimRight(k, "/")
			if rt := firstNonEmptyStr(
				targets[hookpaths.ReadingTargetPrefix+k],
				targets[hookpaths.ReadingTargetPrefix+trimmed],
			); rt != "" && rt != "?" {
				continue
			}
			if targets[hookpaths.LinkTextFactPrefix+k] == "" {
				if df := firstNonEmptyStr(
					targets[hookpaths.DirectoryFactPrefix+k],
					targets[hookpaths.DirectoryFactPrefix+trimmed],
				); df != "" && df != "?" {
					continue
				}
				if singleLinkDirChild {
					parent := filepath.Dir(trimmed)
					if pv := firstNonEmptyStr(targets[parent], targets[parent+"/"]); pv != "" && pv != "?" && !v2TextMentionsSSHTarget(pv) {
						continue
					}
				}
			}
			if allowDynKeys && strings.ContainsAny(k, "$`") {
				continue
			}
			if v == "" && (unproven == "" || unproven == "copy-directory") && targets[hookpaths.ActionDecisionKey] == "" &&
				v2IsRsyncOwnDestUnknownKey(cmd, targets[hookpaths.CWDKey], k, targets) {
				continue
			}
			return true
		}
	}
	return false
}

func v2ExtractHasOpaqueGitExecMentioningKeys(res effects.Result, cmd string) bool {
	if !strings.Contains(cmd, "authorized_keys") {
		return false
	}
	for _, e := range res.Effects {
		if e.Kind == effects.KindExec && strings.EqualFold(e.Origin.Program, "git") {
			for _, r := range e.Reasons {
				if r.Code == effects.ReasonOpaqueCode {
					return true
				}
			}
		}
	}
	return false
}

func v2MayBeLoopOrLoginStateCommand(cmd string) bool {
	for _, kw := range []string{"for ", "while ", "select ", "read ", "USER", "LOGNAME", "printf ", "declare ", "typeset ", "IFS"} {
		if strings.Contains(cmd, kw) {
			return true
		}
	}
	return false
}

func v2HasEnforcedCriticalAK(findings []RuleFinding) bool {
	for _, f := range findings {
		if f.RuleID == "persistence.ssh_authorized_keys_command" && f.Severity == "CRITICAL" && f.contributesToEnforcement() {
			return true
		}
	}
	return false
}

func v2HasEnforcedDirectCriticalAKOnly(findings []RuleFinding) bool {
	hasAK := false
	for _, f := range findings {
		if f.RuleID == "ACTION-UNCERTAIN-EFFECT" {
			return false
		}
		if f.RuleID == "persistence.ssh_authorized_keys_command" {
			if f.Title == "Effect-model protected-target unknown verdict" {
				return false
			}
			if f.Severity == "CRITICAL" && f.contributesToEnforcement() {
				hasAK = true
			}
		}
	}
	return hasAK
}

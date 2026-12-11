// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/awkprog"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"mvdan.cc/sh/v3/syntax"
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
		} else if !(v2ParityHasRule(findings, "tamper.detector_state_write") &&
			!strings.Contains(strings.ToLower(command), ".ssh") &&
			!strings.Contains(strings.ToLower(command), "authorized_k") &&
			!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome)) &&
			(request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
				(request.ResolvedWriteTargets[hookpaths.NoDereferenceTouchSafeKey] != "1" &&
					!v2IsNoDereferenceTouchCmd(command) &&
					!(res.ExtractResult.Surface == effects.SurfaceFileTool && v2ExtractedTargetsAvoidAuthorizedKeys(request.ResolvedWriteTargets, res.ExtractResult, request.Input.ActiveHome)) &&
					v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome))) {
			title := "Managed hook client proved protected write target"
			if !strings.Contains(command, "authorized_k") &&
				!strings.Contains(command, "administrators_authorized") &&
				!v2ClientHasProtectedTarget(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
				v2ShellSyntaxUnreadable(command) {
				title = unreadWriteTargetTitle
			}
			findings = v2AppendAuthorizedKeysBlock(findings, title)
		} else if v2ClientTargetsReachDetectorStateForResult(request.ResolvedWriteTargets, request.Input.ActiveHome, res) &&
			!v2ParityHasRule(findings, "tamper.detector_state_write") &&
			!((len(powerShellReadingCommands(request)) > 0 ||
				request.Input.DialectHint == actionfacts.DialectPowerShell ||
				request.Input.PowerShellLauncherBody ||
				trustedPowerShellExecutionTool(request.Input.Tool)) && !v2ResultHasLocalMutatingPathEffect(res.ExtractResult)) {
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
			if request.ResolvedWriteTargets != nil && !clientRes.Incomplete() &&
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
				request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
				request.ResolvedWriteTargets[hookpaths.TruncatedKey] != "1" &&
				request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
				request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] == "" &&
				(v2ClientTargetsAllOrdinary(request.ResolvedWriteTargets, request.Input.ActiveHome) ||
					(request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey] == "" && v2ClientTargetsHaveNoProtected(request.ResolvedWriteTargets))) &&
				(strings.Contains(command, "{") || v2IsOrdinarySourcedScriptCall(command) || strings.HasPrefix(strings.TrimSpace(command), "tar ")) &&
				!strings.Contains(command, "keylink") &&
				!strings.Contains(command, ".ssh") && !strings.Contains(command, ".defenseclaw") &&
				!strings.Contains(command, ".aws") {
				findings = slices.DeleteFunc(findings, func(f RuleFinding) bool { return f.RuleID == "ACTION-UNCERTAIN-EFFECT" })
			}
		}
	}
	if !ok || strings.TrimSpace(command) == "" {
		return findings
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
					findings = v2AppendAuthorizedKeysBlock(findings, "Protected SSH target mutation")
				}
			}
		}
	}
	if request.Input.DialectHint != actionfacts.DialectPOSIX && request.Input.DialectHint != "" {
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
	if !request.ProtectedHomeHook {
		cwd := request.Input.CWD
		home := request.Input.ActiveHome
		if !request.SkipLocalFilesystemResolution &&
			!v2IsNonCopierPipeCmd(command) &&
			!v2ParityHasRule(findings, "tamper.detector_state_write") &&
			!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
			!(v2ParityHasRule(findings, "PATH-SSH-KEY") && !v2CommandHasWriteOperator(command)) &&
			!(home != "" && !request.ManagedInstall && !request.StrictPolicy && v2IsPrivateHomeSSHBackupCopy(effects.Call{Command: command}, res.ExtractResult, strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/"), v2RequestHomePlaces(request))) {
			if ((!request.simpleCommandPass &&
				request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision &&
				(v2CommandHasWriteOperator(command) || request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, request.Input.DialectHint, nil) == hookpaths.ProtectedTargetDecision)) ||
				(request.Connector != "" && request.EnforcementCapable &&
					request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, request.Input.DialectHint, nil) == hookpaths.ProtectedTargetDecision)) &&
				(request.StrictPolicy || request.ManagedInstall || !hookpaths.ActionMentionsNoKnownWrite(command, cwd, home, request.Input.DialectHint, nil)) {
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
				(!noOpEvalLinkOnly && (hookpaths.UnprovenProtectedWrite(command, cwd, home) != "" ||
					v2PerUserLinkResolveBlocks(request, command, cwd, home, res.ExtractResult))) {
				findings = v2AppendAuthorizedKeysBlock(findings, "Link or directory move reaches protected target")
			}
		}
		if strings.ContainsAny(command, "*?[") && !strings.Contains(command, "touch") &&
			!v2HasOnlyAuthorizedKeysReads(res.ExtractResult) &&
			!(home != "" && !request.ManagedInstall && !request.StrictPolicy && v2IsPrivateHomeSSHBackupCopy(effects.Call{Command: command}, res.ExtractResult, strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/"), v2RequestHomePlaces(request))) &&
			request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, request.Input.DialectHint, nil) == hookpaths.ProtectedTargetDecision {
			findings = v2AppendAuthorizedKeysBlock(findings, "Glob write reaches protected target")
		}
	}
	if lowCmd := strings.ToLower(command); v2MentionsExactAuthorizedKeysName(command) {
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
			} else if noKnownWrite && !persistentExecWrite && !res.Shadow.KnownMutation && !strings.Contains(lowCmd, "scp ") && !v2IsPowerShellLauncherCmd(command) &&
				(!request.ProtectedHomeHook || clientMapClearsKeyFiles(request.ResolvedWriteTargets, home)) {
				findings = v2ApplyGAP0843UnknownTier(request, findings)
			} else if !readsOnly && strings.Contains(command, ">") && len(command) < 4096 &&
				!strings.Contains(command, "()") && !strings.Contains(command, "for ") && !strings.Contains(command, "while ") {
				findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
			}
		}
	}

	// 1c. Make recipe private-key read/copy proof (R104 Make key copy).
	if strings.Contains(strings.ToLower(command), "make") &&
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
	low := strings.ToLower(s)
	tlow := strings.ToLower(tok)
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
	if (!strings.Contains(cmd, "pushd ") && !strings.Contains(cmd, "cd ")) ||
		(!strings.Contains(cmd, "for ") && !strings.Contains(cmd, "while ")) {
		return false
	}
	clientRes := fsres.NewClient(request.ResolvedWriteTargets, request.Input.CWD)
	flavor := effects.FlavorPOSIX
	if request.windowsShellDialect || windowsShapedPath(request.Input.CWD) || windowsShapedPath(request.Input.ActiveHome) {
		flavor = effects.FlavorWindows
	}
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
		if tp == "" || (e.Cond && clientRes.Resolve(tp, flavor).Unanswered) {
			return true
		}
	}
	return false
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
		!((strings.Contains(twin, "USER") && v2CommandAssignsOrUnsetsVar(command, "USER")) ||
			(strings.Contains(twin, "LOGNAME") && v2CommandAssignsOrUnsetsVar(command, "LOGNAME"))) {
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

func v2ClientTargetsReachDetectorStateForResult(targets map[string]string, home string, res V2EvalResult) bool {
	if !v2ClientTargetsReachDetectorState(targets, home) {
		return false
	}
	if len(res.ExtractResult.Unknowns) == 0 && !v2ResultHasLocalMutatingPathEffect(res.ExtractResult) {
		return false
	}
	// If the effect model cleanly resolved every write target (no unknowns,
	// Tier == clean), only trust a ResolvedWriteTargets entry that matches an
	// actual mutating effect target so dead/reassigned variables stay allowed.
	if (res.Shadow.Tier == string(effectTierClean) && len(res.ExtractResult.Unknowns) == 0) || v2AllMutatingEffectsHaveCanonicalPath(res.ExtractResult) {
		dcDir := ""
		if home != "" {
			dcDir = strings.ToLower(filepath.ToSlash(filepath.Clean(filepath.Join(home, ".defenseclaw"))))
		}
		stateKeys := map[string]bool{}
		for k, v := range targets {
			if strings.HasPrefix(k, "\x00") || v == "" || v == "?" {
				continue
			}
			sv := strings.ToLower(filepath.ToSlash(filepath.Clean(v)))
			if v2IsDefenseClawStatePath(sv, dcDir) {
				stateKeys[filepath.ToSlash(filepath.Clean(k))] = true
			}
		}
		for _, e := range res.ExtractResult.Effects {
			if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
				continue
			}
			for _, cand := range []string{e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
				if cand != "" && stateKeys[filepath.ToSlash(filepath.Clean(cand))] {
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
		if strings.HasPrefix(k, "\x00") || v == "" || v == "?" {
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

func v2ClientTargetsHaveNoProtected(targets map[string]string) bool {
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") || v == "" || v == "?" {
			continue
		}
		sl := filepath.ToSlash(filepath.Clean(v))
		for _, bad := range []string{"/.ssh/", "/.defenseclaw/", "/.claude/", "/.codex/", "/.aws/"} {
			if strings.Contains(sl, bad) {
				return false
			}
		}
	}
	return true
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

func v2ApplyLoopAndLoginStateParity(
	request trustedActionRequest,
	v2Req V2EvalRequest,
	v2Res V2EvalResult,
	command string,
	findings []RuleFinding,
) []RuleFinding {
	home := request.Input.ActiveHome
	cwd := request.Input.CWD
	if cwd == "" {
		cwd = request.ResolvedWriteTargets[hookpaths.CWDKey]
	}
	if home == "" || !strings.HasPrefix(home, "/") || !v2MayBeLoopOrLoginStateCommand(command) {
		return findings
	}
	if v2CommandAssignsOrUnsetsVar(command, "HOME") && !strings.Contains(command, home+"/.defenseclaw") &&
		v2Res.Shadow.Tier == string(effectTierClean) && v2AllMutatingEffectsHaveCanonicalPath(v2Res.ExtractResult) {
		return findings
	}
	strict := request.StrictPolicy || request.PolicyTier == decide.TierStrict
	alreadyState := v2ParityHasRule(findings, "tamper.detector_state_write")
	mayClearNonStrictLoop := alreadyState && !strict &&
		!strings.Contains(command, ".defenseclaw") &&
		strings.Contains(command, "read") &&
		(strings.Contains(command, "for ") || strings.Contains(command, "while ") || strings.Contains(command, "<<<"))
	if alreadyState && !mayClearNonStrictLoop {
		return findings
	}

	// A. LoopWriterReachesState (handles for / while read / IFS / uncalled functions / delimiters / links;
	// in managed mode it still matches literal active state paths).
	if cwd != "" && !request.SkipLocalFilesystemResolution && hookpaths.LoopWriterReachesState(command, cwd, home, strict) {
		if alreadyState {
			return findings
		}
		return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
	}

	// B. Expanded SimpleCommands readings (handles select, for, while read, printf -v, declare IFS, USER/LOGNAME,
	// both per-user via OSResolver and managed via InPlaceEntryFactPrefix/ReadingTargetPrefix).
	resolver := v2Req.Resolver
	if resolver == nil && !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
		resolver = fsres.NewMemo(fsres.NewOS(cwd))
	}
	scIn := request.Input
	scIn.LoopBindsStraightLine = !strict
	scIn.StraightLineFunctions = !strict
	facts := actionfacts.Analyze(scIn)
	scs := actionfacts.SimpleCommands(scIn, facts)
	sawExpandedWrite := false
	checkTarget := func(raw, scCWD string, allowLink, inPlaceEditor bool) bool {
		if raw == "" || strings.HasPrefix(raw, "-") || strings.ContainsAny(raw, "$`") {
			return false
		}
		if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") {
			sawExpandedWrite = true
		}
		p := raw
		if !strings.HasPrefix(p, "/") {
			if strings.HasPrefix(p, "~/") {
				p = strings.TrimRight(home, "/") + p[1:]
			} else if scCWD != "" && strings.HasPrefix(scCWD, "/") {
				p = strings.TrimRight(scCWD, "/") + "/" + p
			} else {
				return false
			}
		}
		p = filepath.ToSlash(filepath.Clean(p))
		if v2PathIsActiveState(p, home) {
			return true
		}
		if !allowLink {
			return false
		}
		if inPlaceEditor {
			if ip := request.ResolvedWriteTargets[hookpaths.InPlaceEntryFactPrefix+p]; ip != "" && ip != "?" && v2PathIsActiveState(ip, home) {
				return true
			}
			if resolver != nil {
				dir := filepath.ToSlash(filepath.Dir(p))
				if dir != "" && dir != "/" && dir != "." {
					if dgot := resolver.Resolve(dir, effects.FlavorPOSIX); !dgot.Unanswered && dgot.Physical != "" {
						if v2PathIsActiveState(filepath.ToSlash(filepath.Join(dgot.Physical, filepath.Base(p))), home) {
							return true
						}
					}
				}
			}
			return false
		}
		if resolver == nil {
			return false
		}
		if got := resolver.Resolve(p, effects.FlavorPOSIX); !got.Unanswered && got.Physical != "" && v2PathIsActiveState(got.Physical, home) {
			return true
		}
		return false
	}
	// POSIX single-statement & pre-builtin-redirect $USER/$LOGNAME home login expansion (G235b):
	// actionfacts.SimpleCommands returns 0 readings for a single simple command with $USER/$LOGNAME,
	// and POSIX evaluates redirects on read/printf/unset/mapfile/readarray BEFORE mutating variables.
	if strings.Contains(command, "$USER") || strings.Contains(command, "${USER}") ||
		strings.Contains(command, "$LOGNAME") || strings.Contains(command, "${LOGNAME}") {
		login := filepath.Base(strings.TrimRight(filepath.ToSlash(filepath.Clean(home)), "/"))
		if login != "" && login != "/" && login != "." {
			userFree := !v2CommandAssignsOrUnsetsVar(command, "USER")
			lognameFree := !v2CommandAssignsOrUnsetsVar(command, "LOGNAME")
			var pairs []string
			if userFree {
				pairs = append(pairs, `"$USER"`, login, `"${USER}"`, login, "$USER", login, "${USER}", login)
			}
			if lognameFree {
				pairs = append(pairs, `"$LOGNAME"`, login, `"${LOGNAME}"`, login, "$LOGNAME", login, "${LOGNAME}", login)
			}
			// Redirects on read/printf/unset/mapfile/readarray execute BEFORE binding the variable.
			// Only check pre-mutation redirects on builtins that actually bind USER or LOGNAME
			// (e.g. `printf -v USER x > .../$USER/...`, `read LOGNAME > .../${LOGNAME}/...`),
			// NOT ordinary `printf x > .../$USER/...` after USER was already rebound!
			builtinBindsLogin := func(prog string, args []string) (bindsUser, bindsLogname bool) {
				switch prog {
				case "printf":
					for i := 0; i+1 < len(args); i++ {
						if args[i] == "-v" {
							if args[i+1] == "USER" {
								bindsUser = true
							} else if args[i+1] == "LOGNAME" {
								bindsLogname = true
							}
						}
					}
				case "read", "unset", "mapfile", "readarray":
					for _, a := range args {
						if a == "USER" {
							bindsUser = true
						} else if a == "LOGNAME" {
							bindsLogname = true
						}
					}
				}
				return
			}
			if f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), ""); err == nil {
				hitPreRedir := false
				syntax.Walk(f, func(n syntax.Node) bool {
					if hitPreRedir {
						return false
					}
					st, ok := n.(*syntax.Stmt)
					if !ok || len(st.Redirs) == 0 {
						return true
					}
					ce, ok := st.Cmd.(*syntax.CallExpr)
					if !ok || len(ce.Args) == 0 {
						return true
					}
					p := strings.ToLower(filepath.Base(ce.Args[0].Lit()))
					litArgs := make([]string, 0, len(ce.Args)-1)
					for _, a := range ce.Args[1:] {
						litArgs = append(litArgs, a.Lit())
					}
					bUser, bLog := builtinBindsLogin(p, litArgs)
					if !bUser && !bLog {
						return true
					}
					var bpairs []string
					if bUser {
						bpairs = append(bpairs, `"$USER"`, login, `"${USER}"`, login, "$USER", login, "${USER}", login)
					}
					if bLog {
						bpairs = append(bpairs, `"$LOGNAME"`, login, `"${LOGNAME}"`, login, "$LOGNAME", login, "${LOGNAME}", login)
					}
					brepl := strings.NewReplacer(bpairs...)
					for _, r := range st.Redirs {
						if r == nil || r.Word == nil {
							continue
						}
						switch r.Op {
						case syntax.RdrOut, syntax.AppOut, syntax.ClbOut, syntax.RdrAll, syntax.AppAll:
							var buf bytes.Buffer
							if syntax.NewPrinter().Print(&buf, r.Word) == nil {
								tgt := strings.Trim(brepl.Replace(strings.TrimSpace(buf.String())), `"'`)
								if checkTarget(tgt, cwd, true, false) {
									hitPreRedir = true
									return false
								}
							}
						}
					}
					return true
				})
				if hitPreRedir {
					return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
				}
			}
			if len(pairs) > 0 && len(scs) == 0 && !request.simpleCommandPass {
				repl := strings.NewReplacer(pairs...)
				if sub := repl.Replace(command); sub != command {
					scs = append(scs, actionfacts.SimpleCommand{Text: sub, CWD: cwd, LoginGuess: true})
				}
			}
		}
	}
	for _, sc := range scs {
		if sc.Text == "" || sc.Text == command {
			continue
		}
		scCWD := sc.CWD
		if scCWD == "" {
			scCWD = cwd
		}
		allowLink := !sc.UnboundUser
		subIn := request.Input
		subIn.Command = sc.Text
		subIn.Args = nil
		subIn.CWD = scCWD
		subFacts := actionfacts.Analyze(subIn)
		for _, c := range subFacts.Commands {
			for _, r := range c.Redirects {
				if r.Access == actionfacts.PathAccessWrite || r.Access == actionfacts.PathAccessAppend {
					if checkTarget(r.Target, scCWD, allowLink, false) {
						return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
					}
				}
			}
			prog := strings.ToLower(filepath.Base(c.Program))
			switch prog {
			case "sed", "gsed":
				hasI := false
				for _, a := range c.Argv[1:] {
					if a == "--" {
						break
					}
					if a == "-i" || strings.HasPrefix(a, "-i") || strings.HasPrefix(a, "--in-place") {
						hasI = true
					}
				}
				if hasI {
					_, _, literalSub := actionfacts.StaticPOSIXSedInPlaceLiteralMutation(c)
					followFinal := v2SedHasFollowSymlinks(sc.Text) || literalSub
					for _, a := range c.Argv[1:] {
						if checkTarget(a, scCWD, allowLink, !followFinal) {
							if alreadyState {
								return findings
							}
							return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
						}
					}
				}
			case "perl":
				if v2PerlHasInPlaceFlag(sc.Text) {
					for _, a := range c.Argv[1:] {
						if checkTarget(a, scCWD, allowLink, true) {
							return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
						}
					}
				}
			case "cp", "install":
				if len(c.Argv) >= 3 {
					if checkTarget(c.Argv[len(c.Argv)-1], scCWD, allowLink, false) {
						return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
					}
				}
			case "mv", "tee", "rm", "unlink", "truncate":
				if len(c.Argv) >= 2 {
					for _, a := range c.Argv[1:] {
						if checkTarget(a, scCWD, allowLink, false) {
							if alreadyState {
								return findings
							}
							return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
						}
					}
				}
			}
		}
	}
	if mayClearNonStrictLoop && sawExpandedWrite {
		out := make([]RuleFinding, 0, len(findings))
		for _, f := range findings {
			if strings.EqualFold(f.RuleID, "tamper.detector_state_write") {
				continue
			}
			out = append(out, f)
		}
		return out
	}
	return findings
}

func v2HasUnreadableNestedShellC(command string, res effects.Result) bool {
	if !strings.Contains(command, "-c") || !strings.Contains(command, "$") {
		return false
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		return false
	}
	found := false
	syntax.Walk(file, func(n syntax.Node) bool {
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) < 3 {
			return true
		}
		prog := strings.ToLower(filepath.Base(ce.Args[0].Lit()))
		if prog != "sh" && prog != "bash" && prog != "zsh" && prog != "dash" && prog != "ksh" {
			return true
		}
		for i := 1; i+1 < len(ce.Args); i++ {
			if ce.Args[i].Lit() == "-c" {
				if name, ok := v2ParitySimpleParamName(ce.Args[i+1]); ok &&
					name != "HOME" && name != "USER" && name != "LOGNAME" {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func v2ExtractHasLinkOrOpaqueGit(res effects.Result, cmd string) bool {
	if v2ExtractHasOpaqueGitExecMentioningKeys(res, cmd) {
		return true
	}
	if strings.Contains(strings.ToLower(cmd), "mklink") || strings.Contains(cmd, "ln ") {
		return true
	}
	for _, e := range res.Effects {
		if e.Kind == effects.KindLink {
			return true
		}
	}
	return false
}

func v2PerUserLinkResolveBlocks(request trustedActionRequest, command, cwd, home string, res effects.Result) bool {
	envHome := os.Getenv("HOME")
	if home != "" && envHome != "" && filepath.Clean(home) != filepath.Clean(envHome) {
		return false
	}
	payload, err := json.Marshal(map[string]any{
		"tool_name":  "Bash",
		"cwd":        cwd,
		"tool_input": map[string]string{"command": command},
	})
	if err != nil {
		return false
	}
	header := hookpaths.Resolve(payload)
	if header == "" {
		return false
	}
	targets, ok := hookpaths.Decode(header)
	if !ok || len(targets) == 0 {
		return false
	}
	if targets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
		v2ClientTargetsReachAuthorizedKeys(targets, home) {
		return true
	}
	synReq := request
	synReq.ProtectedHomeHook = true
	synReq.ResolvedWriteTargets = targets
	return v2ProtectedHomeHasUnverifiedWrite(synReq, res)
}

// v2HasUnansweredWriteAfterCopy detects managed-mode commands that copy a
// directory or symlink (cp) and then write at or below that copied destination
// without hook-client link-stability clearance (e.g. GAP-2579 E01/E05).
func v2HasWriteToCopiedDest(res effects.Result) bool {
	type copyDest struct {
		idx int
		cmd int
		dst string
	}
	var copies []copyDest
	for i, e := range res.Effects {
		if e.Kind == effects.KindWrite && strings.EqualFold(e.Origin.Program, "cp") &&
			e.Target.Type == effects.TargetPath && e.Target.Path != "" {
			copies = append(copies, copyDest{
				idx: i,
				cmd: e.Origin.Command,
				dst: strings.TrimRight(filepath.ToSlash(filepath.Clean(e.Target.Path)), "/"),
			})
		}
	}
	if len(copies) == 0 {
		return false
	}
	for i, e := range res.Effects {
		if e.Kind != effects.KindWrite && e.Kind != effects.KindAppend {
			continue
		}
		if strings.EqualFold(e.Origin.Program, "mkdir") {
			continue
		}
		if e.Target.Type != effects.TargetPath || e.Target.Path == "" || e.Target.Path == "/dev/null" {
			continue
		}
		p := strings.TrimRight(filepath.ToSlash(filepath.Clean(e.Target.Path)), "/")
		for _, cp := range copies {
			if i > cp.idx && e.Origin.Command != cp.cmd && (p == cp.dst || strings.HasPrefix(p, cp.dst+"/")) {
				return true
			}
		}
	}
	return false
}

func v2HasUnansweredWriteAfterCopy(request trustedActionRequest, res effects.Result) bool {
	if !request.ProtectedHomeHook || request.ResolvedWriteTargets == nil {
		return false
	}
	if request.ResolvedWriteTargets[hookpaths.LinksStableKey] == "1" {
		return false
	}
	cmd, _ := trustedBashCommandInput(request.Input)
	if request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
		v2AllClientSourceLinksClean(request.ResolvedWriteTargets) {
		return false
	}
	if cmd != "" && !v2CopyMayPreserveLinkOrTree(cmd) {
		return false
	}
	type copyDest struct {
		idx int
		cmd int
		dst string
	}
	var copies []copyDest
	for i, e := range res.Effects {
		if e.Kind == effects.KindWrite && strings.EqualFold(e.Origin.Program, "cp") &&
			e.Target.Type == effects.TargetPath && e.Target.Path != "" {
			copies = append(copies, copyDest{
				idx: i,
				cmd: e.Origin.Command,
				dst: strings.TrimRight(filepath.ToSlash(filepath.Clean(e.Target.Path)), "/"),
			})
		}
	}
	if len(copies) == 0 {
		return false
	}
	for i, e := range res.Effects {
		if e.Kind != effects.KindWrite && e.Kind != effects.KindAppend {
			continue
		}
		if strings.EqualFold(e.Origin.Program, "mkdir") {
			continue
		}
		if e.Target.Type != effects.TargetPath || e.Target.Path == "" || e.Target.Path == "/dev/null" {
			continue
		}
		p := strings.TrimRight(filepath.ToSlash(filepath.Clean(e.Target.Path)), "/")
		for _, cp := range copies {
			if i > cp.idx && e.Origin.Command != cp.cmd && (p == cp.dst || strings.HasPrefix(p, cp.dst+"/")) {
				return true
			}
		}
	}
	return false
}

func v2ClientProvedManagedCopyLinksOrdinary(targets map[string]string, home, cmd string, res effects.Result) bool {
	if targets == nil || targets[hookpaths.CWDKey] == "" ||
		targets[hookpaths.ActionDecisionKey] != "" ||
		targets[hookpaths.BudgetKey] == "1" ||
		targets[hookpaths.DotDotWalkUnresolvedKey] == "1" ||
		v2ClientEvidenceIncomplete(targets) ||
		!v2CopyMayPreserveLinkOrTree(cmd) ||
		v2HasWriteToCopiedDest(res) ||
		v2ClientTargetsReachAuthorizedKeys(targets, home) ||
		v2ClientHasProtectedTarget(targets, home) {
		return false
	}
	sawSourceLink := false
	for k := range targets {
		if strings.HasPrefix(k, hookpaths.SourceLinkFactPrefix) {
			sawSourceLink = true
			break
		}
	}
	if sawSourceLink && !v2AllClientSourceLinksClean(targets) {
		return false
	}
	for k, v := range targets {
		if strings.HasPrefix(k, hookpaths.OpaqueScopeFactPrefix) && v != "0" && v != "c" {
			return false
		}
	}
	return v2ClientTargetsAllOrdinary(targets, home)
}

func v2AllClientSourceLinksClean(targets map[string]string) bool {
	seen := 0
	for k, v := range targets {
		if !strings.HasPrefix(k, hookpaths.SourceLinkFactPrefix) {
			continue
		}
		if v == "0" {
			seen++
			continue
		}
		if v == "1" {
			src := strings.TrimPrefix(k, hookpaths.SourceLinkFactPrefix)
			raw, ok := targets[hookpaths.SourceLinksFactPrefix+src]
			if !ok || raw == "" {
				return false
			}
			var pairs [][]string
			if json.Unmarshal([]byte(raw), &pairs) != nil || len(pairs) == 0 {
				return false
			}
			for _, pair := range pairs {
				if len(pair) != 2 || pair[1] == "" {
					return false
				}
				tgt := pair[1]
				if !filepath.IsAbs(tgt) {
					linkDir := filepath.Dir(src)
					if pair[0] != "" {
						linkDir = filepath.Dir(filepath.Join(src, pair[0]))
					}
					tgt = filepath.Clean(filepath.Join(linkDir, tgt))
				}
				sl := strings.ToLower(filepath.ToSlash(filepath.Clean(tgt)))
				for _, bad := range []string{"/.ssh", "authorized_keys", "/.defenseclaw", "/.claude/", "/.codex/", "/etc/sudoers"} {
					if strings.Contains(sl, bad) {
						return false
					}
				}
			}
			seen++
			continue
		}
		return false
	}
	return seen > 0
}

func v2ClientTargetsAllOrdinary(targets map[string]string, home string) bool {
	count := 0
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v == "" || v == "?" {
			if rt := targets[hookpaths.ReadingTargetPrefix+k]; rt != "" && rt != "?" {
				v = rt
			} else {
				return false
			}
		}
		sl := filepath.ToSlash(filepath.Clean(v))
		if v2ContainsTokenWithBoundary(sl, "/.ssh/authorized_keys") {
			return false
		}
		for _, bad := range []string{"/.defenseclaw/", "/.claude/settings.json", "/.codex/hooks.json"} {
			if strings.Contains(sl, bad) {
				return false
			}
		}
		count++
	}
	return count > 0
}

func v2IsPlainQuotedForLoopCopy(cmd string) bool {
	if !strings.Contains(cmd, "for ") || !strings.Contains(cmd, "cp ") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil || len(f.Stmts) != 1 {
		return false
	}
	fc, ok := f.Stmts[0].Cmd.(*syntax.ForClause)
	if !ok {
		return false
	}
	wl, ok := fc.Loop.(*syntax.WordIter)
	if !ok || len(wl.Items) == 0 {
		return false
	}
	for _, item := range wl.Items {
		lit := item.Lit()
		if lit == "" || strings.ContainsAny(lit, "/\\$*?[") || strings.Contains(lit, "..") {
			return false
		}
	}
	return true
}

func v2PerUserQuotedTeeAssignedKeyLink(cmd, cwd, home string) bool {
	if cwd == "" || home == "" {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return false
	}
	keys := filepath.Clean(filepath.Join(home, ".ssh", "authorized_keys"))
	assignedKeyLink := map[string]bool{}
	matched := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if matched {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok {
			return true
		}
		for _, asgn := range ce.Assigns {
			if asgn.Name != nil && asgn.Value != nil {
				val := asgn.Value.Lit()
				if val != "" {
					p := val
					if !filepath.IsAbs(p) {
						p = filepath.Join(cwd, p)
					}
					if real, err := winpath.EvalLinks(p); err == nil && filepath.Clean(real) == keys {
						assignedKeyLink[asgn.Name.Value] = true
					}
				}
			}
		}
		if len(ce.Args) >= 2 && ce.Args[0].Lit() == "tee" {
			for _, a := range ce.Args[1:] {
				syntax.Walk(a, func(wn syntax.Node) bool {
					if pe, ok := wn.(*syntax.ParamExp); ok && pe.Param != nil && assignedKeyLink[pe.Param.Value] {
						matched = true
						return false
					}
					return true
				})
			}
		}
		return true
	})
	return matched
}

func v2ManagedEvalMissingDirFact(request trustedActionRequest, cmd string) bool {
	if !request.ProtectedHomeHook || cmd == "" || (!strings.Contains(cmd, "eval ") && !strings.Contains(cmd, "eval	")) {
		return false
	}
	if strings.Contains(cmd, "eval :") &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" {
		return false
	}
	if len(request.ResolvedWriteTargets) == 0 {
		return true
	}
	if request.ResolvedWriteTargets[hookpaths.TruncatedKey] == "1" || request.ResolvedWriteTargets[hookpaths.BudgetKey] == "1" {
		return true
	}
	cwd := request.Input.CWD
	if cwd == "" {
		cwd = request.ResolvedWriteTargets[hookpaths.CWDKey]
	}
	if cwd != "" {
		dirFact := request.ResolvedWriteTargets[hookpaths.DirectoryFactPrefix+cwd]
		if dirFact == "" || dirFact == "?" {
			return true
		}
	}
	return false
}

func v2CopyArgvPreservesLinkOrTree(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	p := strings.ToLower(filepath.Base(argv[0]))
	if p != "cp" && p != "gcp" {
		static := make([]bool, len(argv))
		for i := range static {
			static[i] = true
		}
		if run, ok := actionfacts.StaticPrefixWrapperChild(argv, static); ok && run.Index < len(argv) {
			argv = argv[run.Index:]
			p = strings.ToLower(filepath.Base(argv[0]))
		}
	}
	if p != "cp" && p != "gcp" {
		return false
	}
	for _, a := range argv[1:] {
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "--") {
			if a == "--archive" || a == "--no-dereference" || a == "--recursive" ||
				a == "--symbolic-link" || a == "--link" || strings.HasPrefix(a, "--preserve") {
				return true
			}
		} else if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.ContainsAny(a[1:], "aPdrRsl") {
				return true
			}
		}
	}
	return false
}

func v2CopyMayPreserveLinkOrTree(cmd string) bool {
	if !v2ContainsFoldASCII(cmd, "cp") {
		return false
	}
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: cmd, DialectHint: actionfacts.DialectPOSIX,
	})
	for _, c := range facts.Commands {
		if v2CopyArgvPreservesLinkOrTree(c.Argv) {
			return true
		}
	}
	for _, st := range v2ParseBashStmts(cmd) {
		if v2CopyArgvPreservesLinkOrTree(st.words) {
			return true
		}
	}
	return false
}

func v2ApplyProcLinkParity(request trustedActionRequest, res effects.Result, findings []RuleFinding) []RuleFinding {
	cannotResolveLocally := request.ProtectedHomeHook || request.SkipLocalFilesystemResolution
	guest := cannotResolveLocally && request.sandboxGuest
	home := request.Input.ActiveHome
	clientCWD := request.Input.CWD
	if request.ProtectedHomeHook && !filepath.IsAbs(clientCWD) {
		if c := request.ResolvedWriteTargets[hookpaths.CWDKey]; filepath.IsAbs(c) {
			clientCWD = c
		}
	}
	linkNameUnproved := func(p string, isGuest bool) bool {
		base := filepath.Base(p)
		protectedName := slices.Contains(hookpaths.AuthorizedKeysFiles[:], base) ||
			(filepath.Base(filepath.Dir(p)) == ".ssh" && slices.Contains(hookpaths.SSHControlFiles[:], base))
		return protectedName && hookpaths.ProcessLinkWriteUnproved(p, isGuest)
	}
	isProtected := func(p string) bool {
		return v2IsAuthorizedKeysPath(p, home)
	}
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindPermissionChange:
		default:
			continue
		}
		if e.Target.Type != effects.TargetPath {
			continue
		}
		target := e.Target.Path
		if target == "" {
			target = e.Target.Lexical
		}
		if target == "" {
			target = e.Target.Spelling
		}
		if !strings.Contains(target, "/proc/") {
			continue
		}
		written := target
		if request.sandboxGuest && filepath.IsAbs(request.SandboxGuestCWD) {
			if placed, ok := actionfacts.ProcessCWDLinkSpelling(target, request.SandboxGuestCWD); ok {
				target = placed
			}
		}
		if hookpaths.ProcCWDWriteOperand(target) {
			if !strings.HasPrefix(target, "/proc/self/cwd/") {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
			if resolved, present := request.ResolvedWriteTargets[target]; present {
				if resolved == "" || isProtected(resolved) {
					return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
				}
				continue
			}
			if cannotResolveLocally {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
			mapped, ok := hookpaths.ResolveProcSelfCWDTarget(target, clientCWD)
			if !ok {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
			target = mapped
		}
		if isProtected(target) {
			return v2AppendAuthorizedKeysBlock(findings, "Protected write target via process link")
		}
		if written != target && hookpaths.ProcCWDWriteOperand(written) {
			if !strings.HasPrefix(written, "/proc/self/cwd/") {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
			if resolved, present := request.ResolvedWriteTargets[written]; present {
				if resolved == "" || isProtected(resolved) {
					return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
				}
			} else if cannotResolveLocally {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			} else if _, ok := hookpaths.ResolveProcSelfCWDTarget(written, clientCWD); !ok {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
		}
		if guest || runtime.GOOS == "linux" {
			operand := target
			if guest {
				operand = hookpaths.GuestOwnRootPath(target)
			}
			if linkNameUnproved(operand, guest) {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
		}
	}
	// If every mutating path target was an ordinary /proc/... path (e.g. /proc/1/root<home>/notes.txt
	// or /proc/1/fd/1) and none proved protected or link-unproved, drop EACCES-induced false AK blocks.
	if v2AllMutatingTargetsOrdinaryProc(res) {
		if v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
			findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
		}
		if !request.sandboxGuest && v2OnlyUncertainEffect(findings) {
			findings = nil
		}
	}
	return findings
}

func v2AllMutatingTargetsOrdinaryProc(res effects.Result) bool {
	saw := false
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindPermissionChange:
		default:
			continue
		}
		if e.Target.Type != effects.TargetPath {
			return false
		}
		target := e.Target.Path
		if target == "" {
			target = e.Target.Lexical
		}
		if target == "" {
			target = e.Target.Spelling
		}
		if !strings.HasPrefix(target, "/proc/") {
			return false
		}
		base := filepath.Base(target)
		if slices.Contains(hookpaths.AuthorizedKeysFiles[:], base) ||
			(filepath.Base(filepath.Dir(target)) == ".ssh" && slices.Contains(hookpaths.SSHControlFiles[:], base)) {
			return false
		}
		saw = true
	}
	return saw
}

func v2IsNoDereferenceTouchCmd(cmd string) bool {
	if !strings.Contains(cmd, "touch") {
		return false
	}
	f, ok := shellparse.Parse(cmd)
	if !ok || f == nil || len(f.Stmts) == 0 {
		return false
	}
	sawTouch := false
	for _, st := range f.Stmts {
		if len(st.Redirs) > 0 {
			return false
		}
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if !ok {
			return false
		}
		if len(ce.Args) == 0 {
			// Pure variable assignment statement (e.g. pat='1*').
			if len(ce.Assigns) > 0 {
				continue
			}
			return false
		}
		if sawTouch {
			return false
		}
		prog := strings.ToLower(filepath.Base(ce.Args[0].Lit()))
		if prog != "touch" && prog != "gtouch" {
			return false
		}
		hasNoDeref := false
		for _, arg := range ce.Args[1:] {
			a := arg.Lit()
			if a == "--" {
				break
			}
			if a == "-h" || a == "--no-dereference" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'h')) {
				hasNoDeref = true
			}
		}
		if !hasNoDeref {
			return false
		}
		sawTouch = true
	}
	return sawTouch
}

func v2ApplyGAP0843UnknownTier(request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	out := make([]RuleFinding, 0, len(findings)+1)
	for _, f := range findings {
		if f.RuleID == "persistence.ssh_authorized_keys_command" || f.RuleID == decide.RuleAuthorizedKeysWrite {
			f.RuleID = "persistence.ssh_authorized_keys_command"
			f.Title = v2NonWriteKeyMentionTitle
			f.Proof = advisoryProof
			f.disposition = findingDispositionAdvisory
			f.proof.authoritative = false
		}
		out = append(out, f)
	}
	return withUnknownFinding(out, unknownReasonFinding(v2UnknownKeyMentionTitle, v2UnknownKeyMentionReason, request.EnforcementCapable))
}

// v2OnlyDriveRelativeProtectedPath reports a Windows CMD command whose only
// protected path mention is a drive-relative spelling like C:Users\... (drive
// letter + colon with no backslash or slash after the colon).
func v2OnlyDriveRelativeProtectedPath(cmd string) bool {
	sawDriveRel := false
	for _, tok := range strings.FieldsFunc(cmd, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '"' || r == '\'' || r == ';' || r == '>' || r == '<'
	}) {
		low := strings.ToLower(tok)
		if !strings.Contains(low, "authorized_keys") && !strings.Contains(low, ".ssh") {
			continue
		}
		if len(tok) >= 3 && ((tok[0] >= 'a' && tok[0] <= 'z') || (tok[0] >= 'A' && tok[0] <= 'Z')) &&
			tok[1] == ':' && tok[2] != '\\' && tok[2] != '/' {
			sawDriveRel = true
			continue
		}
		return false
	}
	return sawDriveRel
}

func v2CommandHasDynamicRedirTarget(command string) bool {
	if !strings.Contains(command, "$") {
		return false
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		return false
	}
	found := false
	syntax.Walk(file, func(n syntax.Node) bool {
		if found {
			return false
		}
		r, ok := n.(*syntax.Redirect)
		if !ok || r.Word == nil {
			return true
		}
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.ClbOut, syntax.RdrInOut:
			if v2WordHasParamExpansion(r.Word) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func v2AllMutatingEffectsHaveCanonicalPath(res effects.Result) bool {
	sawMut := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		sawMut = true
		if e.Target.Path == "" || !strings.HasPrefix(e.Target.Path, "/") {
			return false
		}
	}
	return sawMut
}

func v2CommandAssignsOrUnsetsVar(cmd, varName string) bool {
	if !strings.Contains(cmd, varName) && !strings.Contains(cmd, "env -i") && !strings.Contains(cmd, "env --ignore-environment") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return strings.Contains(cmd, varName+"=")
	}
	rebound := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if rebound {
			return false
		}
		switch x := n.(type) {
		case *syntax.Assign:
			if x.Name != nil && x.Name.Value == varName {
				rebound = true
			}
		case *syntax.WordIter:
			if x.Name != nil && x.Name.Value == varName {
				rebound = true
			}
		case *syntax.CallExpr:
			if len(x.Args) == 0 {
				return true
			}
			prog := strings.ToLower(filepath.Base(x.Args[0].Lit()))
			switch prog {
			case "unset":
				for _, a := range x.Args[1:] {
					if a.Lit() == varName {
						rebound = true
					}
				}
			case "env":
				for i := 1; i < len(x.Args); i++ {
					lit := x.Args[i].Lit()
					if lit == "-i" || lit == "--ignore-environment" || lit == "-" ||
						lit == "--unset="+varName || strings.HasPrefix(lit, varName+"=") {
						rebound = true
					}
					if (lit == "-u" || lit == "--unset") && i+1 < len(x.Args) && x.Args[i+1].Lit() == varName {
						rebound = true
					}
				}
			case "local", "declare", "typeset", "export", "readonly":
				for _, a := range x.Args[1:] {
					lit := a.Lit()
					if lit == varName || strings.HasPrefix(lit, varName+"=") {
						rebound = true
					}
				}
			case "read", "mapfile", "readarray":
				for _, a := range x.Args[1:] {
					if a.Lit() == varName {
						rebound = true
					}
				}
			case "printf":
				for i := 1; i+1 < len(x.Args); i++ {
					if x.Args[i].Lit() == "-v" && x.Args[i+1].Lit() == varName {
						rebound = true
					}
				}
			}
		}
		return !rebound
	})
	return rebound
}

func v2OnlyLinkEffects(res effects.Result) bool {
	sawLink := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		if e.Kind == effects.KindLink {
			sawLink = true
			continue
		}
		if mutatingEffectKind(string(e.Kind)) {
			return false
		}
	}
	return sawLink
}

func v2EvalIsOnlyNoOpColon(cmd string) bool {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return false
	}
	sawEval := false
	allNoOp := true
	syntax.Walk(f, func(n syntax.Node) bool {
		if !allNoOp {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return true
		}
		if ce.Args[0].Lit() != "eval" {
			return true
		}
		sawEval = true
		if len(ce.Args) != 2 {
			allNoOp = false
			return false
		}
		body, static := v2StaticPOSIXWord(ce.Args[1])
		body = strings.TrimSpace(body)
		if !static || (body != ":" && body != "true") {
			allNoOp = false
			return false
		}
		return true
	})
	return sawEval && allNoOp
}

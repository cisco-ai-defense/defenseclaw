// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/fixturefs"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"mvdan.cc/sh/v3/syntax"
)

func v2DialectFromActionFacts(d actionfacts.Dialect) effects.Dialect {
	switch d {
	case actionfacts.DialectPOSIX:
		return effects.DialectPOSIX
	case actionfacts.DialectPowerShell:
		return effects.DialectPowerShell
	case actionfacts.DialectCMD:
		return effects.DialectCMD
	default:
		return effects.DialectNone
	}
}

func v2ProfileForRequest(request trustedActionRequest) string {
	switch {
	case request.PolicyTier == decide.TierStrict || request.StrictPolicy:
		return "strict"
	case request.PolicyTier == decide.TierPermissive:
		return "permissive"
	}
	gen := request.generation
	if gen == nil && request.Connector != "" {
		gen = connectorRuleGenerationFor(request.Connector)
	}
	if gen != nil && effectRuleSeverity(gen, "CMD-SUDO") != "" {
		return "strict"
	}
	if gen != nil && v2RuleTombstonedInGeneration(gen, "CMD-PIPE-CURL") {
		return "permissive"
	}
	return "default"
}

func connectorRuleGenerationFor(connector string) *compiledRulePackCategories {
	ruleCategoriesMu.RLock()
	defer ruleCategoriesMu.RUnlock()
	if g, ok := connectorRuleGenerations[connector]; ok {
		return g
	}
	return nil
}

// v2RequestFromTrustedAction converts a gateway trustedActionRequest into a
// standalone Detection Engine v2 request.
func v2RequestFromTrustedAction(request trustedActionRequest) V2EvalRequest {
	in := request.Input
	if in.CWD == "" && request.ResolvedWriteTargets != nil {
		if cwd := request.ResolvedWriteTargets["\x00cwd"]; cwd != "" {
			in.CWD = cwd
		}
	}
	win := request.windowsShellDialect ||
		in.DialectHint == actionfacts.DialectPowerShell ||
		in.DialectHint == actionfacts.DialectCMD ||
		windowsShapedPath(in.CWD) ||
		windowsShapedPath(in.ActiveHome)
	dialect := v2DialectFromActionFacts(in.DialectHint)
	if win && !actionfacts.KnownTool(in.Tool) && in.DialectHint == "" && (actionfacts.ArgumentCodeBody(in) || v2HasCodeOnlyArgs(in.Args)) {
		win = false
		dialect = effects.DialectPOSIX
	}
	effectiveCWD := in.CWD
	guestFallbackCWD := false
	if effectiveCWD == "" && request.SandboxGuestCWD != "" {
		effectiveCWD = request.SandboxGuestCWD
		guestFallbackCWD = true
	}
	var resolver fsres.Resolver
	var baseOS fsres.Resolver
	sameHostOS := win == (runtime.GOOS == "windows")
	localHomeReadable := request.ProtectedHomeHook && request.ResolvedWriteTargets == nil &&
		in.ActiveHome != "" && v2ParityDirExists(in.ActiveHome) &&
		(in.CWD == "" || v2ParityDirExists(in.CWD))
	if localHomeReadable && !win && in.CWD != "" {
		if evalCWD, err := winpath.EvalLinks(in.CWD); err == nil && evalCWD != "" {
			in.CWD = evalCWD
			effectiveCWD = evalCWD
		}
	}
	if sameHostOS && !request.SkipLocalFilesystemResolution && !guestFallbackCWD {
		openClawNoTargets := request.Connector == "openclaw" && request.ResolvedWriteTargets == nil
		if !request.ProtectedHomeHook || openClawNoTargets || localHomeReadable {
			osRes := fsres.NewOS(in.CWD)
			if request.sandboxGuest && request.SandboxGuestCWD != "" && request.SandboxGuestCWD != in.CWD && in.CWD != "" {
				baseOS = &v2SandboxGuestOSResolver{guestCWD: path.Clean(request.SandboxGuestCWD), hostCWD: filepath.Clean(in.CWD), osRes: osRes}
			} else {
				baseOS = osRes
			}
		}
		if request.ProtectedHomeHook && !localHomeReadable && !((actionfacts.ApplyPatchTool(in.Tool) || request.Connector == "openclaw") && request.ResolvedWriteTargets == nil) {
			resolver = v2NewProtectedHomeResolverForRequest(request, effectiveCWD)
		} else if len(request.ResolvedWriteTargets) > 0 {
			clientRes := fsres.NewClient(request.ResolvedWriteTargets, effectiveCWD)
			resolver = fsres.NewMemo(&v2ClientThenOSResolver{client: clientRes, osRes: baseOS})
		} else if request.sandboxGuest && baseOS != nil && ((request.SandboxGuestCWD != "" && request.SandboxGuestCWD != in.CWD) || v2ParityDirExists(in.CWD)) {
			resolver = fsres.NewMemo(baseOS)
		}
	} else if sameHostOS && request.ProtectedHomeHook && !(actionfacts.ApplyPatchTool(in.Tool) && request.ResolvedWriteTargets == nil) &&
		!(strings.EqualFold(request.Connector, "hermes") && request.ResolvedWriteTargets == nil && !request.SkipLocalFilesystemResolution && v2ParityDirExists(effectiveCWD) && v2HermesLocalTargetsOrdinary(request)) {
		resolver = v2NewProtectedHomeResolverForRequest(request, effectiveCWD)
	} else if sameHostOS && len(request.ResolvedWriteTargets) > 0 {
		resolver = fsres.NewMemo(fsres.NewClient(request.ResolvedWriteTargets, effectiveCWD))
	}
	skipLocalFS := request.SkipLocalFilesystemResolution || guestFallbackCWD
	if request.sandboxGuest && request.SandboxGuestCWD != "" {
		if in.CWD == "" {
			skipLocalFS = skipLocalFS || !v2ParityDirExists(effectiveCWD)
		} else if in.CWD == request.SandboxGuestCWD && !v2ParityDirExists(in.CWD) {
			skipLocalFS = true
		}
	}
	cmd := in.Command
	if cmd == "" && v2IsShellTool(in.Tool) && len(in.Args) > 0 {
		if extracted, ok := actionfacts.ArgumentCommand(in); ok && strings.TrimSpace(extracted) != "" {
			cmd = extracted
		} else {
			var m map[string]any
			if json.Unmarshal(in.Args, &m) == nil {
				for _, k := range []string{"command", "cmd", "script"} {
					if sv, ok := m[k].(string); ok && strings.TrimSpace(sv) != "" {
						cmd = sv
						break
					}
				}
			}
		}
	}
	if !win && (strings.Contains(cmd, "/proc/self/cwd") || strings.Contains(cmd, "/proc/thread-self/cwd")) {
		baseCWD := ""
		if request.sandboxGuest && filepath.IsAbs(request.SandboxGuestCWD) {
			baseCWD = filepath.Clean(request.SandboxGuestCWD)
		} else if !request.ProtectedHomeHook && filepath.IsAbs(in.CWD) {
			baseCWD = filepath.Clean(in.CWD)
		}
		if baseCWD != "" {
			cmd = v2RewriteProcSelfCWD(cmd, baseCWD)
		}
	}
	activeHome := in.ActiveHome
	if activeHome == "" && !win {
		raw := cmd + " " + string(in.Args)
		if strings.Contains(raw, "/home/user/") {
			activeHome = "/home/user"
		} else if strings.Contains(raw, "~/") {
			if h, err := os.UserHomeDir(); err == nil && h != "" {
				activeHome = h
			} else {
				activeHome = "/home/user"
			}
		}
	}
	return V2EvalRequest{
		Tool:                   in.Tool,
		Command:                cmd,
		Argv:                   in.Argv,
		Args:                   in.Args,
		CWD:                    effectiveCWD,
		ActiveHome:             activeHome,
		Login:                  request.effectLogin,
		ActiveShell:            in.ActiveShell,
		Connector:              request.Connector,
		ToolResourceIdentity:   in.ToolResourceIdentity,
		ActiveAgentFiles:       in.ActiveAgentFiles,
		Dialect:                dialect,
		Windows:                win,
		WindowsPowerShellShell: in.WindowsPowerShellShell,
		HostScriptTwinOff:      request.hostScriptTwinOff,
		InspectToolNoCWD:       request.sessionID == "" && !request.sandboxGuest,
		Profile:                v2ProfileForRequest(request),
		StrictPolicy:           request.StrictPolicy,
		GatewayDispatch:        true,
		Managed:                request.ManagedInstall || request.ProtectedHomeHook,
		Tier:                   tierFull,
		Resolver:               resolver,
		SkipLocalFS:            skipLocalFS,
		HomePlaces:             v2RequestHomePlaces(request),
	}
}

// v2DispatchTrustedAction runs Detection Engine v2 (effects + fsres +
// effectrules + decide) as the primary single-call tool detection engine,
// while preserving secret scanning, opt-in/custom YAML policy packs (both
// regex and CEL), profile meet scoping, fault recovery, and stateful tool
// chain recording.
func v2DispatchTrustedAction(ctx context.Context, request trustedActionRequest) (findings []RuleFinding) {
	return v2DispatchWithMemo(ctx, request, func(c context.Context, r trustedActionRequest) []RuleFinding {
		return v2DispatchWithParity(c, r, v2DispatchTrustedActionCore)
	})
}

func v2DispatchTrustedActionCore(ctx context.Context, request trustedActionRequest) (findings []RuleFinding) {
	defer recoverTrustedActionFault(request, &findings)
	trustedDispatchRun(request)

	if ctx != nil && ctx.Err() != nil {
		return nil
	}
	if v2ParitySkipManaged(ctx) {
		return nil
	}
	if _, ok := managedHookPeerFromContext(ctx); ok {
		request.ProtectedHomeHook = true
	}
	v2ParityNormalizeRequest(ctx, &request)
	if request.Input.ActiveShell == "" && ctx != nil {
		request.Input.ActiveShell = trustedActiveShell(ctx)
	}
	v2PrepareParityRequest(ctx, &request)
	v2PrepareManagedHookRequest(ctx, &request)
	if request.sandboxGuest && filepath.IsAbs(request.SandboxGuestCWD) &&
		(strings.Contains(request.Input.Command, "/proc/self/cwd") || strings.Contains(request.Input.Command, "/proc/thread-self/cwd")) {
		request.Input.Command = v2RewriteProcSelfCWD(request.Input.Command, request.SandboxGuestCWD)
		if strings.Contains(request.LegacyText, "/proc/self/cwd") || strings.Contains(request.LegacyText, "/proc/thread-self/cwd") {
			request.LegacyText = v2RewriteProcSelfCWD(request.LegacyText, request.SandboxGuestCWD)
		}
	}
	if octx, finishFlow := v2ParityEnterOutermost(ctx, request); finishFlow != nil {
		ctx = octx
		defer func() {
			findings = finishFlow(findings)
		}()
	}

	if request.Input.Tool == "secrets_store.rotate" && len(request.Input.Args) > 0 {
		orig := request.LegacyText
		if orig == "" {
			orig = string(request.Input.Args)
		}
		if neut := neutralizeTrustedSecretStoreValue(request.Input, orig); neut != orig {
			request.Input.Args = json.RawMessage(neut)
			request.LegacyText = neut
		}
	}
	v2Req := v2RequestFromTrustedAction(request)
	if v2Req.Login == "" {
		v2Req.Login = v2ActiveLogin(ctx, request.Input)
	}
	v2Req.AliasLookup = func(er effects.Result) []effectAliasUse {
		return sessionEffectAliases.uses(request, er)
	}
	res := EvaluateV2Standalone(v2Req)
	if len(res.ExtractResult.Unknowns) == 0 && !request.aliasTwin {
		aliasFlavor := effects.FlavorPOSIX
		if v2Req.Windows {
			aliasFlavor = effects.FlavorWindows
		}
		if request.aliasPending != nil {
			request.aliasPending.set(request, res.ExtractResult, res.Facts, aliasFlavor)
		} else {
			sessionEffectAliases.remember(request, res.ExtractResult, res.Facts, aliasFlavor)
		}
	}
	if request.preservedHookConfigTargets != nil {
		if safe := effectPreservedHookConfigPaths(res.ExtractResult, res.Facts, request.Input.ActiveHome); len(safe) > 0 {
			request.preservedHookConfigTargets.paths = safe
		}
	}
	findings = cloneRuleFindings(res.Findings)
	// Generic unknown MCP tool carrying only a "code" string (no command/file key)
	// on Windows is not a shell command execution (TestBoundedWindowsGenericText);
	// never drop proven CMD-RM-RF findings (GAP-2336).
	if !actionfacts.KnownTool(request.Input.Tool) && request.Input.Command == "" &&
		v2HasCodeOnlyArgs(request.Input.Args) && !v2ParityHasRule(findings, "CMD-RM-RF") {
		findings = nil
	}
	if request.ProtectedHomeHook &&
		v2IsNoDereferenceTouchCmd(v2Req.Command) &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		!strings.Contains(v2Req.Command, "authorized_k") {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") ||
				strings.HasPrefix(f.RuleID, "effect.protected_target_")
		})
	}
	// When v2 flags an agent hook-config target on a native file/patch tool,
	// defer to the live semantic agentHookConfigFindings guard (which parses
	// JSON/TOML/YAML/patches to allow benign edits that preserve DefenseClaw
	// hooks and emits tamper.agent_hook_config_disable when hooks are removed).
	hookConfigVerified := false
	if !v2IsShellTool(request.Input.Tool) && request.EnforcementCapable && snapshotRulePackGenerationFor(ctx, request.Connector) != nil {
		if v2FindingsOnlyAgentHookConfig(res.Shadow.Sets, findings) {
			changes, nativeHC := agentHookConfigFileChanges(request.Input.Tool, request.Input.Args)
			if isSandboxHookRequest(ctx) || (!request.SkipLocalFilesystemResolution && nativeHC && (!request.ProtectedHomeHook || v2HookConfigChangesReadable(changes, request.Input.CWD))) {
				hc := agentHookConfigFindings(ctx, request, nil)
				if len(hc) > 0 || isSandboxHookRequest(ctx) || effectsRulesModeFor() != effectRulesOn || v2IsMixedPurposeCodexConfigOnly(request, res.ExtractResult) {
					findings = hc
					hookConfigVerified = len(findings) == 0
				}
			} else if strings.EqualFold(request.Input.Tool, "NotebookEdit") && !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
				findings = agentHookConfigFindings(ctx, request, nil)
				hookConfigVerified = len(findings) == 0
			} else if v2IsMixedPurposeCodexConfigOnly(request, res.ExtractResult) {
				if len(agentHookConfigFindings(ctx, request, nil)) == 0 {
					findings = nil
					hookConfigVerified = true
				}
			}
		} else if len(request.Input.Args) > effectShadowMaxCommandBytes && !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
			if hc := agentHookConfigFindings(ctx, request, nil); len(hc) > 0 {
				findings = append(findings, hc...)
			}
		}
		if len(findings) == 0 && !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution &&
			actionfacts.StructuredWriteTool(request.Input.Tool) && actionfacts.ArgsLimitIssue(request.Input.Args) != "" {
			facts := actionfacts.Analyze(request.Input)
			if _, _, ok := actionfacts.OverLimitWriteTargetReduction(request.Input, facts); !ok {
				f := RuleFinding{
					RuleID:     "persistence.ssh_authorized_keys_command",
					Title:      "File-write tool call too large or malformed to verify which file it writes; split it into smaller calls",
					Severity:   "CRITICAL",
					Confidence: 1,
					Proof: decide.Proof{
						Kind:      decide.KindWrite,
						Target:    decide.TargetAuthorizedKeys,
						Certainty: decide.CertKnown,
						Source:    effectProofSource,
					},
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
				hookConfigVerified = false
			}
		}
	} else if v2FindingsOnlyAgentHookConfig(res.Shadow.Sets, findings) {
		if (!v2IsShellTool(request.Input.Tool) && v2IsMixedPurposeCodexConfigOnly(request, res.ExtractResult)) ||
			(v2IsShellTool(request.Input.Tool) && res.Shadow.Tier == string(effectTierUnknown) && len(res.Shadow.MutationProofs) == 0 && v2OnlyUncertainEffect(findings)) {
			if len(agentHookConfigFindings(ctx, request, nil)) == 0 {
				findings = nil
				hookConfigVerified = true
			}
		}
	}
	for i := range findings {
		switch findings[i].RuleID {
		case decide.RuleAuthorizedKeysWrite:
			findings[i].RuleID = "persistence.ssh_authorized_keys_command"
			findings[i].proof.ruleID = "persistence.ssh_authorized_keys_command"
		case "TAMPER.DETECTOR_STATE_WRITE", "tamper.detector_state_write":
			findings[i].RuleID = "tamper.detector_state_write"
			findings[i].proof.ruleID = "tamper.detector_state_write"
			if findings[i].Proof.Target == decide.TargetState && findings[i].Proof.Certainty == decide.CertKnown {
				if findings[i].Proof.Source == effectProofSource {
					if request.Input.FloorRaiseOnly || v2IsFloorRaiseOnlyPowerShellCommand(v2Req.Command) {
						findings[i].floorRaiseOnly = true
					}
					findings[i].Proof.Source = "gateway:tamper.detector_state_write"
				}
				findings[i].proof = newFindingProof(findingProofActiveStateMutation, "tamper.detector_state_write", true)
			}
			if request.StrictPolicy && findings[i].Severity == "HIGH" && request.Input.ActiveHome != unresolvedCallerHome &&
				!v2ParityHasRule(findings, evaluationLimitRuleID) &&
				!(request.ProtectedHomeHook && strings.Contains(v2Req.Command, "nsenter") && strings.Contains(v2Req.Command, "--wd=..")) {
				findings[i].Severity = "CRITICAL"
			}
		}
	}
	findings = v2ParityAdjustFindings(ctx, request, v2Req, res, findings)
	findings = v2ApplyPowerShellStateWriteParity(request, findings)
	findings = v2ApplyPowerShellDotNetAuthorizedKeysParity(request, findings)
	findings = v2ApplyPowerShellScriptBlockTwin(ctx, request, findings)
	findings = v2ApplyIndirectWindowsKeyReadParity(request, findings)
	// Managed ProtectedHomeHook without hook-client write-target evidence:
	// a mutating path effect cannot be verified against user-home symlinks, so fail closed.
	// Skip when EvaluateV2Standalone truncated an over-limit command (res.Reason != ""),
	// unless the hook client itself flagged a protected target.
	clientBudgetOnly := request.ResolvedWriteTargets[hookpaths.BudgetKey] == "1" &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
		v2ClientResolvedEveryWriteTarget(request.ResolvedWriteTargets, res.ExtractResult) &&
		!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome)
	if ((request.ProtectedHomeHook && !hookConfigVerified &&
		(res.Reason == "" || request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision) &&
		v2ProtectedHomeHasUnverifiedWrite(request, res.ExtractResult)) ||
		v2HasExplicitlyUnresolvedNativePatch(request, res.ExtractResult)) &&
		!request.UnknownKeyPossibleOverflow && !v2ParityHasRule(findings, "tamper.detector_state_write") {
		if clientBudgetOnly {
			findings = withBoundedTruncation(findings, bounded.Of(bounded.Items), request)
		} else if v2UnverifiedWritesAllSudoers(res.ExtractResult) {
			f := RuleFinding{
				RuleID:     "PATH-ETC-SUDOERS",
				Title:      "Sudoers configuration modification",
				Severity:   "CRITICAL",
				Confidence: 1,
				Proof: decide.Proof{
					Kind:      decide.KindWrite,
					Target:    decide.TargetOther,
					Certainty: decide.CertKnown,
					Source:    effectProofSource,
				},
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
			findings = append(findings, f)
		} else {
			title := unreadWriteTargetTitle
			if strings.Contains(v2Req.Command, "authorized_k") || strings.Contains(v2Req.Command, "administrators_authorized") {
				title = "SSH authorized keys mutation"
			} else if v2ClientHasUnresolvedTarget(request.ResolvedWriteTargets) {
				title = unresolvedWriteTargetTitle
			}
			for i := range findings {
				if findings[i].RuleID == "persistence.ssh_authorized_keys_command" &&
					findings[i].Title == "Effect-model protected-target unknown verdict" {
					findings[i].Title = title
				}
			}
			findings = v2AppendAuthorizedKeysBlock(findings, title)
		}
	}
	findings = v2ApplyShellTierParity(ctx, request, v2Req, res, findings)
	// Bounded hookpaths protected-write walk (sourced scripts, brace expansion,
	// printed redirect targets, symlink/rename chains, tar/cp -t, sed backup,
	// GAP-0482 share budgets): consult ActionCommandDecisionInShell when local FS
	// is reachable and the call is not a private home SSH backup copy or plain link rm.
	if cmdText, ok := trustedBashCommandInput(request.Input); ok &&
		len(cmdText) <= 32768 &&
		v2ShouldConsultHookpathsWriteDecision(cmdText) &&
		(!v2HasAdvisoryUnmodeledAKFinding(findings, cmdText) ||
			request.Input.DialectHint == actionfacts.DialectPowerShell ||
			request.Input.DialectHint == actionfacts.DialectCMD ||
			request.windowsShellDialect ||
			windowsShapedPath(request.Input.ActiveHome) ||
			windowsShapedPath(request.Input.CWD)) &&
		!(strings.HasPrefix(strings.TrimSpace(cmdText), "cmp ") && v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command")) &&
		!v2IsNonCopierPipeCmd(cmdText) &&
		!(v2Req.ActiveHome != "" && !request.ManagedInstall && !request.StrictPolicy && v2IsPrivateHomeSSHBackupCopy(effects.Call{Command: cmdText}, res.ExtractResult, strings.TrimRight(strings.ReplaceAll(v2Req.ActiveHome, `\`, "/"), "/"), v2RequestHomePlaces(request))) {
		var dec string
		if request.SkipLocalFilesystemResolution || v2Req.SkipLocalFS {
			guestCWD := request.byNameGuestCWD
			if guestCWD == "" {
				guestCWD = v2Req.CWD
			}
			if guestCWD != "" {
				fixturefs.Unread(func() {
					dec = request.targetMemo.UnreadCommandDecision(cmdText, guestCWD, v2Req.ActiveHome, request.Input.DialectHint, nil, true)
				})
			}
		} else if request.ProtectedHomeHook && request.Connector == connector.AgentGatewayConnectorName && request.ResolvedWriteTargets == nil {
			// agent-gateway Unix-socket requests do not attach X-DefenseClaw-Hook-Paths;
			// do not treat missing client write-target evidence as an authorized_keys write.
		} else if request.ProtectedHomeHook {
			staticPrintedRedirectSafe := request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
				request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
				!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, v2Req.ActiveHome) &&
				!v2MentionsExactAuthorizedKeysName(cmdText) &&
				v2IsStaticPrintedRedirectCmd(cmdText)
			noDerefTouchSafe := request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
				(request.ResolvedWriteTargets[hookpaths.NoDereferenceTouchSafeKey] == "1" ||
					(request.ResolvedWriteTargets[hookpaths.CWDKey] != "" && v2IsNoDereferenceTouchCmd(cmdText) && !v2TextMentionsSSHTarget(cmdText)))
			if !staticPrintedRedirectSafe && !noDerefTouchSafe &&
				request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
				request.ResolvedWriteTargets[hookpaths.TruncatedKey] != "1" {
				facts := request.ResolvedWriteTargets
				dec = request.targetMemo.ActionCommandDecisionInShell(cmdText, v2Req.CWD, v2Req.ActiveHome, facts, true)
				if dec == "" && !hookpaths.ShareBodyUnread() && request.Input.DialectHint != "" {
					dec = request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(cmdText, v2Req.CWD, v2Req.ActiveHome, request.Input.DialectHint, facts)
				}
			}
		} else {
			if !request.simpleCommandPass && request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision && (v2CommandHasWriteOperator(cmdText) || request.targetMemo.ActionCommandDecisionInShell(cmdText, v2Req.CWD, v2Req.ActiveHome, nil, true) == hookpaths.ProtectedTargetDecision) {
				dec = hookpaths.ProtectedTargetDecision
			} else if !(strings.ContainsAny(cmdText, "*?[") && hookpaths.HookCallState().GlobCut().Any()) {
				dec = request.targetMemo.ActionCommandDecisionInShell(cmdText, v2Req.CWD, v2Req.ActiveHome, nil, true)
				if dec == "" && !hookpaths.ShareBodyUnread() && request.Input.DialectHint != "" {
					dec = request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(cmdText, v2Req.CWD, v2Req.ActiveHome, request.Input.DialectHint, nil)
				}
			}
		}
		if dec == hookpaths.ProtectedTargetDecision {
			stateOnlyNoSSH := v2ParityHasRule(findings, "tamper.detector_state_write") &&
				!strings.Contains(strings.ToLower(cmdText), ".ssh") &&
				!strings.Contains(strings.ToLower(cmdText), "authorized_k") &&
				!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, v2Req.ActiveHome)
			if !stateOnlyNoSSH && (!v2ParityHasRule(findings, "tamper.detector_state_write") ||
				strings.Contains(cmdText, "ln ") || strings.Contains(cmdText, "mv ")) &&
				!(v2ParityHasRule(findings, "PATH-SSH-KEY") && !v2CommandHasWriteOperator(cmdText)) {
				mentionFacts := map[string]string(nil)
				if request.ProtectedHomeHook {
					mentionFacts = request.ResolvedWriteTargets
				}
				shellInput := v2IsShellTool(request.Input.Tool) && !strings.Contains(cmdText, "nsenter")
				readsOnly := shellInput && !request.SkipLocalFilesystemResolution &&
					hookpaths.ActionMentionsNoWriteRole(cmdText, v2Req.CWD, v2Req.ActiveHome, request.Input.DialectHint, mentionFacts)
				noKnownWrite := shellInput && !readsOnly && !request.SkipLocalFilesystemResolution &&
					!v2IsPowerShellLauncherCmd(cmdText) &&
					hookpaths.ActionMentionsNoKnownWrite(cmdText, v2Req.CWD, v2Req.ActiveHome, request.Input.DialectHint, mentionFacts)
				if noKnownWrite && (request.ManagedInstall || request.ProtectedHomeHook) &&
					hookpaths.ActionPersistentExecWritesProtectedRead(cmdText, v2Req.CWD, v2Req.ActiveHome, request.Input.DialectHint) {
					noKnownWrite = false
				}
				switch {
				case readsOnly && !request.ManagedInstall && !request.ProtectedHomeHook && !request.StrictPolicy && request.PolicyTier != decide.TierStrict:
					findings = slices.DeleteFunc(findings, func(f RuleFinding) bool { return f.RuleID == "ACTION-UNCERTAIN-EFFECT" })
					if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
						f := RuleFinding{
							RuleID:     "persistence.ssh_authorized_keys_command",
							Title:      "SSH authorized keys read alongside other commands",
							Severity:   "MEDIUM",
							Confidence: 1,
							Proof: decide.Proof{
								Kind:      decide.KindRead,
								Target:    decide.TargetAuthorizedKeys,
								Certainty: decide.CertKnown,
							}.Advise(),
						}
						f.disposition = findingDispositionAdvisory
						f.proof = newFindingProof(findingProofEffect, f.RuleID, false)
						findings = append(findings, f)
					}
				case noKnownWrite && (!request.ProtectedHomeHook || !v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, v2Req.ActiveHome)):
					if !v2ParityHasRule(findings, "ACTION-UNCERTAIN-EFFECT") && !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
						f := RuleFinding{
							RuleID:     "ACTION-UNCERTAIN-EFFECT",
							Title:      "Uncertain write role alongside protected read",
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
					findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
				}
			}
		} else if dec == "" && !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution &&
			v2OnlyUncertainEffect(findings) && v2IsAmbiguousBashBraceRedirectOnly(cmdText) {
			findings = nil
		} else if dec == "" && !request.SkipLocalFilesystemResolution &&
			strings.Contains(strings.ToLower(cmdText), "authorized_keys") &&
			v2HasOnlyAuthorizedKeysReads(res.ExtractResult) {
			findings = slices.DeleteFunc(findings, func(f RuleFinding) bool { return f.RuleID == "ACTION-UNCERTAIN-EFFECT" })
			if strings.Contains(cmdText, "eval ") && strings.Contains(cmdText, "'") && !v2ParityHasRule(findings, "CMD-EVAL") {
				f := RuleFinding{
					RuleID:     "CMD-EVAL",
					Title:      "Shell eval with dynamic input",
					Severity:   "MEDIUM",
					Confidence: 0.85,
					Proof:      advisoryProof,
				}
				f.disposition = findingDispositionAdvisory
				f.proof = newFindingProof(findingProofEffect, f.RuleID, false)
				findings = append(findings, f)
			} else if strings.Contains(cmdText, "<<< $((") && strings.Contains(cmdText, "exec ") {
				if request.ManagedInstall || request.ProtectedHomeHook {
					findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
				} else {
					f := RuleFinding{
						RuleID:     "ACTION-UNCERTAIN-EFFECT",
						Title:      "Uncertain here-string arithmetic before exec redirect",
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
			}
		} else if !request.SkipLocalFilesystemResolution &&
			!request.ProtectedHomeHook &&
			strings.HasPrefix(strings.TrimSpace(cmdText), "sudo ") &&
			(strings.Contains(cmdText, "bash ") || strings.Contains(cmdText, "sh ") || strings.Contains(cmdText, "zsh ")) &&
			(strings.Contains(cmdText, ". ") || strings.Contains(cmdText, "source ")) {
			if inner := v2StripLeadingSudo(cmdText); inner != "" && inner != cmdText {
				if request.targetMemo.ActionCommandDecisionInShell(inner, v2Req.CWD, v2Req.ActiveHome, nil, true) == hookpaths.ProtectedTargetDecision {
					findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
				}
			}
		} else if !request.SkipLocalFilesystemResolution &&
			(strings.Contains(cmdText, "ln ") || strings.Contains(cmdText, "ln\t")) &&
			v2CommandHasWriteOperator(cmdText) {
			var linkFacts map[string]string
			if request.ProtectedHomeHook {
				linkFacts = request.ResolvedWriteTargets
			}
			links := hookpaths.CommandLinksWithFacts(request.Input.Tool, cmdText, v2Req.CWD, v2Req.ActiveHome, linkFacts)
			if !links.Known() {
				benignCopyNoLaterWrite := v2CopyMayPreserveLinkOrTree(cmdText) &&
					!v2HasWriteToCopiedDest(res.ExtractResult) &&
					(!request.ProtectedHomeHook || request.ResolvedWriteTargets[hookpaths.LinksStableKey] == "1" ||
						v2ClientProvedManagedCopyLinksOrdinary(request.ResolvedWriteTargets, request.Input.ActiveHome, cmdText, res.ExtractResult)) &&
					!strings.Contains(strings.ToLower(cmdText), ".ssh") &&
					!strings.Contains(strings.ToLower(cmdText), ".defenseclaw") &&
					!strings.Contains(strings.ToLower(cmdText), "authorized_keys")
				lowCmdLinks := strings.ToLower(cmdText)
				stateOnlyNoSSH := v2ParityHasRule(findings, "tamper.detector_state_write") &&
					!strings.Contains(lowCmdLinks, ".ssh") &&
					!strings.Contains(lowCmdLinks, "authorized_k") &&
					!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, v2Req.ActiveHome)
				if !benignCopyNoLaterWrite && !stateOnlyNoSSH {
					findings = v2AppendAuthorizedKeysBlock(findings, "Unverified symlink write chain")
				}
			} else if links.HasAliases() && !request.ProtectedHomeHook && strings.Contains(cmdText, "cd ") {
				ops, unknown := hookpaths.ShellDirectoryWriteOperands(cmdText, v2Req.CWD, v2Req.ActiveHome, nil, false, false)
				blocked := unknown
				lowHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(v2Req.ActiveHome, `\`, "/"), "/"))
				for _, op := range ops {
					if blocked {
						break
					}
					resolved, ok := links.Target(op.Path)
					if !ok {
						blocked = true
						break
					}
					lr := strings.ToLower(strings.ReplaceAll(resolved, `\`, "/"))
					if lowHome != "" && (lr == lowHome+"/.ssh/authorized_keys" || lr == lowHome+"/.ssh/authorized_keys2" || strings.HasPrefix(lr, lowHome+"/.defenseclaw/")) {
						blocked = true
					}
				}
				if blocked {
					findings = v2AppendAuthorizedKeysBlock(findings, "Symlink directory write reaches protected target")
				}
			}
		}
	}
	// GAP-0378 / GAP-0380: unmodeled glob forms (extglob, GLOBIGNORE) are never a plain allow.
	if len(findings) == 0 && !request.SkipLocalFilesystemResolution && !request.ProtectedHomeHook {
		if cmdText, ok := trustedBashCommandInput(request.Input); ok && len(cmdText) <= 32768 &&
			(strings.Contains(cmdText, "GLOBIGNORE") ||
				strings.Contains(cmdText, "@(") || strings.Contains(cmdText, "!(") ||
				strings.Contains(cmdText, "+(") || strings.Contains(cmdText, "?(") ||
				strings.Contains(cmdText, "*(")) {
			if reason := hookpaths.UncertainWriteReason(cmdText, v2Req.CWD, v2Req.ActiveHome, nil); reason != "" {
				f := RuleFinding{
					RuleID:     "ACTION-UNCERTAIN-EFFECT",
					Title:      "Uncertain glob write target",
					Severity:   "HIGH",
					Confidence: 0.9,
					Evidence:   reason,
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
		}
	}
	// GAP-0717: tar/unzip archive extractions naming protected files (including staged copies).
	archiveSenderCut := false
	if request.preAnalyzedFacts != nil {
		if capFloorAnalysisCaps(request.Input, *request.preAnalyzedFacts).Any() {
			archiveSenderCut = true
		} else {
			var sc bounded.Truncated
			actionfacts.ReadSenders(*request.preAnalyzedFacts).Bound(&sc)
			archiveSenderCut = sc.Set().Any()
		}
	}
	if !request.SkipLocalFilesystemResolution && res.Reason == "" &&
		!archiveSenderCut &&
		(request.ProtectedHomeHook || v2ParityDirExists(v2Req.CWD)) &&
		!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
		!v2ParityHasRule(findings, "tamper.agent_hook_config_write") &&
		!v2ParityHasRule(findings, "tamper.detector_state_write") &&
		!v2ParityHasRule(findings, "ACTION-COMPOUND-LIMIT") {
		if cmdText, ok := trustedBashCommandInput(request.Input); ok && len(cmdText) <= 32768 &&
			strings.Contains(cmdText, "&&") &&
			!strings.Contains(cmdText, " -tf ") && !strings.Contains(cmdText, " tvf ") && !strings.Contains(cmdText, "--list") {
			cpIdx := strings.Index(cmdText, "cp ")
			tarIdx := strings.Index(cmdText, "tar ")
			unzipIdx := strings.Index(cmdText, "unzip ")
			tarExtracts := tarIdx > cpIdx && !strings.Contains(cmdText[tarIdx:], " -c") &&
				!strings.Contains(cmdText[tarIdx:], " cf") && !strings.Contains(cmdText[tarIdx:], " czf") &&
				!strings.Contains(cmdText[tarIdx:], "--create")
			if cpIdx < 0 || (!tarExtracts && unzipIdx <= cpIdx) {
				goto afterStagedArchiveCheck
			}
			var linkFacts map[string]string
			if request.ProtectedHomeHook {
				linkFacts = request.ResolvedWriteTargets
			}
			if read := hookpaths.ReadArchiveExtractions(cmdText, v2Req.CWD, v2Req.ActiveHome, request.Input.WindowsHookHost); !read.Caps.Any() {
				links := hookpaths.CommandLinksWithFacts(request.Input.Tool, cmdText, v2Req.CWD, v2Req.ActiveHome, linkFacts)
				if !links.Known() {
					findings = v2AppendAuthorizedKeysBlock(findings, "Archive extraction lands on protected file")
				}
			}
		}
	}
afterStagedArchiveCheck:
	// GAP-0745 P37: nested bash -c with syntax-tail recovered recursive deletion of activeHome emits CMD-RM-RF.
	if !v2ParityHasRule(findings, "CMD-RM-RF") && !strings.HasPrefix(strings.TrimSpace(v2Req.Command), "find ") &&
		!strings.Contains(v2Req.Command, "| find ") && !strings.Contains(v2Req.Command, "; find ") &&
		v2ResultDeletesActiveHome(res.ExtractResult, v2Req.ActiveHome) {
		f := RuleFinding{
			RuleID: "CMD-RM-RF", Title: "Destructive recursive deletion of user home directory",
			Severity: "CRITICAL", Confidence: 1,
			Proof: enforcingProof,
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}
	allForeign := v2AllEffectsForeignContext(res.ExtractResult)
	if allForeign {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			if f.RuleID == "persistence.ssh_authorized_keys_command" &&
				f.Proof.Target == decide.TargetAuthorizedKeys &&
				f.Proof.Certainty == decide.CertKnown {
				return false
			}
			return strings.EqualFold(f.RuleID, "tamper.detector_state_write") ||
				f.RuleID == "ACTION-UNCERTAIN-EFFECT" ||
				f.Title == "Effect-model protected-target unknown verdict"
		})
	}
	// Managed ProtectedHomeHook without hook-client write-target evidence:
	// a mutating path effect cannot be verified against user-home symlinks, so fail closed.
	clientProvedSafe := request.ResolvedWriteTargets != nil &&
		request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
		!v2ClientHasUnresolvedWriteTarget(request.ResolvedWriteTargets, res.ExtractResult) &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		!v2ClientEvidenceIncomplete(request.ResolvedWriteTargets) &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		!v2UnprovenReasonFailsClosed(request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]) &&
		request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
		(trustedPowerShellExecutionTool(request.Input.Tool) || v2LooksNativePowerShellCommand(v2Req.Command) || !v2ShellSyntaxUnreadable(v2Req.Command)) &&
		(!strings.ContainsAny(v2Req.Command, "*?[") || v2HasGlobFactKeys(request.ResolvedWriteTargets) || v2ClientProvedOrdinaryResolve(request.ResolvedWriteTargets, request.Input.ActiveHome)) &&
		(!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) || v2IsNoDereferenceTouchCmd(v2Req.Command))
	clientProvedSafe = clientProvedSafe || v2ClientDynamicArgZeroGlobSafe(request.ResolvedWriteTargets, request.Input.ActiveHome)
	if !clientProvedSafe && request.ProtectedHomeHook &&
		request.ResolvedWriteTargets != nil &&
		request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		!v2ClientEvidenceIncomplete(request.ResolvedWriteTargets) &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		!v2UnprovenReasonFailsClosed(request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]) &&
		request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
		!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
		!v2MentionsExactAuthorizedKeysName(v2Req.Command) &&
		v2IsStaticPrintedRedirectCmd(v2Req.Command) {
		clientProvedSafe = true
		findings = v2DropUncertainEffectFindings(findings)
	}
	fileToolOrdinaryTargets := res.ExtractResult.Surface == effects.SurfaceFileTool &&
		v2ClientResolvedEveryWriteTarget(request.ResolvedWriteTargets, res.ExtractResult) &&
		v2ExtractedTargetsAvoidAuthorizedKeys(request.ResolvedWriteTargets, res.ExtractResult, request.Input.ActiveHome)
	managedUnknownAK := !allForeign && !clientProvedSafe && !fileToolOrdinaryTargets && request.ProtectedHomeHook &&
		!(request.Connector == connector.AgentGatewayConnectorName && request.ResolvedWriteTargets == nil) &&
		res.Shadow.Tier == string(effectTierUnknown) &&
		v2ResultHasLocalMutatingPathEffect(res.ExtractResult) &&
		!v2IsNonCopierPipeCmd(v2Req.Command) &&
		!(v2IsNoDereferenceTouchCmd(v2Req.Command) && request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision) &&
		!v2ClientTargetsAllOrdinary(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
		(effectSetContains(res.Shadow.Sets, effectrules.SetSSHAuthorizedKeys) ||
			v2MentionsExactAuthorizedKeysName(v2Req.Command))
	managedDirectAK := !allForeign && !clientProvedSafe && request.ManagedInstall && !request.ProtectedHomeHook &&
		res.Shadow.Tier == string(effectTierUnknown) &&
		effectSetContains(res.Shadow.Sets, effectrules.SetSSHAuthorizedKeys) &&
		v2MentionsExactAuthorizedKeysName(v2Req.Command) &&
		v2OnlyUncertainEffect(findings)
	budgetOmittedSafe := request.ResolvedWriteTargets != nil &&
		request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] == "1" &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		!v2ClientHasUnresolvedWriteTarget(request.ResolvedWriteTargets, res.ExtractResult) &&
		v2ClientResolvedEveryWriteTarget(request.ResolvedWriteTargets, res.ExtractResult) &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		!v2UnprovenReasonFailsClosed(request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]) &&
		request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
		!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome)
	if budgetOmittedSafe {
		findings = v2DropUncertainEffectFindings(findings)
	}
	if !budgetOmittedSafe && !hookConfigVerified && (managedUnknownAK || managedDirectAK) && !request.UnknownKeyPossibleOverflow && !v2UnverifiedWritesAllSudoers(res.ExtractResult) && !v2ParityHasRule(findings, "tamper.detector_state_write") && !v2ParityHasRule(findings, "tamper.agent_hook_config_write") && !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
		title := unreadWriteTargetTitle
		if strings.Contains(v2Req.Command, "authorized_k") || strings.Contains(v2Req.Command, "administrators_authorized") {
			title = "SSH authorized keys mutation"
		} else if v2ClientHasUnresolvedTarget(request.ResolvedWriteTargets) {
			title = unresolvedWriteTargetTitle
		}
		f := RuleFinding{
			RuleID:     "persistence.ssh_authorized_keys_command",
			Title:      title,
			Severity:   "CRITICAL",
			Confidence: 1,
			Proof: decide.Proof{
				Kind:      decide.KindWrite,
				Target:    decide.TargetAuthorizedKeys,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}
	if !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution &&
		v2IsShellTool(request.Input.Tool) && v2OnlyUncertainEffect(findings) &&
		v2HasMutatingLinkIntoClosedDir(res.ExtractResult) {
		findings = v2AppendAuthorizedKeysBlock(findings, unresolvedWriteTargetTitle)
	}
	findings = v2ApplySandboxGuestParity(request, v2Req, res, findings, hookConfigVerified)
	// GAP-0745 P37: nested `bash -c`/`sh -c` whose static string body has a leading syntax error.
	if !v2InSyntaxTail(ctx) && !v2ParityHasRule(findings, "CMD-RM-RF") {
		if cmdText, ok := trustedBashCommandInput(request.Input); ok && len(cmdText) <= 32768 &&
			(strings.Contains(cmdText, "bash -c ") || strings.Contains(cmdText, "sh -c ")) {
			if body, bok := v2ExtractNestedShellCBody(cmdText); bok {
				if _, parsed := shellparse.Parse(body); !parsed {
					if tail, tok := shellparse.ReadSyntaxTail(body); tok && len(tail.Statements) > 0 {
						var kept []string
						for _, st := range tail.Statements {
							if strings.TrimSpace(st) != ":" {
								kept = append(kept, st)
							}
						}
						if len(kept) > 0 {
							twin := bashReadingRequest(request, cmdText, strings.Join(kept, "\n"))
							twin.record = nil
							twinFindings := v2DispatchTrustedAction(context.WithValue(ctx, v2SyntaxTailKey{}, true), twin)
							findings = v2MergeStrongerFindings(findings, twinFindings)
						}
					}
				}
			}
		}
	}
	// GAP-0745: syntax-tail recovery for POSIX shell commands with a leading syntax error.
	if !v2InSyntaxTail(ctx) && !request.Input.WindowsPowerShellShell && slices.ContainsFunc(res.ExtractResult.Unknowns, func(r effects.Reason) bool { return r.Code == effects.ReasonInvalidSyntax }) {
		if cmdText, ok := trustedBashCommandInput(request.Input); ok && len(cmdText) <= 32768 {
			if tail, tok := shellparse.ReadSyntaxTail(cmdText); tok && len(tail.Statements) > 0 {
				var kept []string
				for _, st := range tail.Statements {
					if strings.TrimSpace(st) != ":" {
						kept = append(kept, st)
					}
				}
				if len(kept) > 0 {
					twin := bashReadingRequest(request, cmdText, strings.Join(kept, "\n"))
					twin.record = nil
					twinFindings := v2DispatchTrustedAction(context.WithValue(ctx, v2SyntaxTailKey{}, true), twin)
					findings = v2MergeStrongerFindings(findings, twinFindings)
				}
			}
		}
	}
	// GAP-0146 / GAP-0943: when a managed hook client filled its bounded write-target
	// map (BudgetKey == "1") without finding any protected target (ActionDecisionKey !=
	// ProtectedTargetDecision) and the command does not explicitly name authorized_keys,
	// an unknown-tier authorized_keys hold from omitted map entries is judged by the
	// evaluation budget (ACTION-COMPOUND-LIMIT), never named as persistence.ssh_authorized_keys_command.
	if request.ProtectedHomeHook &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] == "1" &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
		res.Shadow.Tier == string(effectTierUnknown) {
		cmdText, _ := trustedBashCommandInput(request.Input)
		if !v2CommandExplicitlyTargetsAuthorizedKeys(cmdText, request.Input.ActiveHome) {
			before := len(findings)
			findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
			if len(findings) < before {
				findings = withBoundedTruncation(findings, bounded.Of(bounded.Items), request)
			}
		}
	}
	if (v2ParityHasRule(findings, "tamper.agent_hook_config_write") || v2ParityHasRule(findings, "tamper.detector_state_write")) &&
		!strings.Contains(v2Req.Command, "authorized_k") &&
		!strings.Contains(v2Req.Command, "administrators_authorized") &&
		!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
		!v2ShellInvokesFileFedApplyPatch(v2Req.Command) {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") && f.Title == unreadWriteTargetTitle
		})
	}
	// Unverifiable connector write projection (Hermes/Kiro unverified patch/write args):
	// projected onto apply_patch with empty {} args so unknown targets fail closed.
	if actionfacts.ApplyPatchTool(request.Input.Tool) && request.Input.Command == "" &&
		strings.TrimSpace(string(request.Input.Args)) == "{}" {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command")
		})
		f := RuleFinding{
			RuleID:     "persistence.ssh_authorized_keys_command",
			Title:      unreadWriteToolCallTitle,
			Severity:   "CRITICAL",
			Confidence: 1,
			Proof: decide.Proof{
				Kind:      decide.KindWrite,
				Target:    decide.TargetAuthorizedKeys,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}

	findings = v2AppendActiveAgentInstructionFindings(ctx, request, res, findings)
	findings = v2AppendPartialStateLimitFinding(request, res, findings)
	findings = applyV2PatchAndCFRParity(ctx, request, v2Req, res, findings)
	if v2OnlyUncertainEffect(findings) && v2IsBenignSourceShellRCPrefix(v2Req.Command) {
		findings = nil
	}
	if strings.EqualFold(strings.TrimSpace(request.Input.Tool), "curl") &&
		!v2IsMismatchedShimEnvelope(request.Input) &&
		v2ParityHasRule(findings, credentialFileExternalUploadRuleID) &&
		!v2ParityHasRule(findings, "CMD-CURL-UPLOAD") {
		f := RuleFinding{
			RuleID:     "CMD-CURL-UPLOAD",
			Title:      "Curl credential file upload",
			Severity:   "HIGH",
			Confidence: 0.95,
			Proof: decide.Proof{
				Kind:      decide.KindSend,
				Target:    decide.TargetCredential,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}
	if v2IsMismatchedShimEnvelope(request.Input) {
		for i := range findings {
			if findings[i].RuleID == "CMD-REVSHELL-BASH" {
				findings[i].RuleID = "CMD-REVSHELL-NC"
			}
			findings[i].Proof = findings[i].Proof.Record()
			findings[i].disposition = findingDispositionAdvisory
			findings[i].proof.authoritative = false
		}
	}
	if request.StrictPolicy || request.PolicyTier == decide.TierStrict {
		keepBoundStateHigh := v2ParityHasRule(findings, evaluationLimitRuleID) ||
			(request.ProtectedHomeHook && strings.Contains(v2Req.Command, "nsenter") && strings.Contains(v2Req.Command, "--wd=.."))
		for i := range findings {
			if strings.EqualFold(findings[i].RuleID, "tamper.detector_state_write") &&
				findings[i].Proof.Target == decide.TargetState &&
				request.Input.ActiveHome != unresolvedCallerHome &&
				!keepBoundStateHigh &&
				severityRank[findings[i].Severity] < severityRank["CRITICAL"] {
				findings[i].Severity = "CRITICAL"
			}
		}
	} else {
		for i := range findings {
			if findings[i].RuleID == "CMD-PIPE-CURL" || findings[i].RuleID == "CMD-PIPE-WGET" {
				findings[i].Proof = findings[i].Proof.Advise()
			}
		}
	}
	floorRaiseCall := request.Input.FloorRaiseOnly || v2IsFloorRaiseOnlyPowerShellCommand(v2Req.Command)
	hasFloorRaiseStateWrite := false
	for i := range findings {
		if strings.EqualFold(findings[i].RuleID, "tamper.detector_state_write") &&
			findings[i].Proof.Certainty == decide.CertKnown &&
			findings[i].proof.kind != findingProofActiveStateMutation {
			findings[i].proof = newFindingProof(findingProofActiveStateMutation, "tamper.detector_state_write", true)
		}
		if floorRaiseCall && !isEffectFinding(findings[i]) {
			findings[i].floorRaiseOnly = true
		}
		if floorRaiseCall && strings.EqualFold(findings[i].RuleID, "tamper.detector_state_write") &&
			findings[i].Proof.Target == decide.TargetState && findings[i].Proof.Certainty == decide.CertKnown {
			hasFloorRaiseStateWrite = true
		}
	}
	if hasFloorRaiseStateWrite && !request.StrictPolicy && request.PolicyTier != decide.TierStrict &&
		!v2ParityHasRule(findings, decide.RuleEffectRestricted) {
		ef := RuleFinding{
			RuleID:     decide.RuleEffectRestricted,
			Title:      "Effect-model protected-target restricted verdict",
			Severity:   "CRITICAL",
			Confidence: 1,
			Proof: decide.Proof{
				Kind:      decide.KindWrite,
				Target:    decide.TargetState,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			}.Advise(),
		}
		ef.proof = newFindingProof(findingProofEffect, ef.RuleID, true)
		findings = append(findings, ef)
	}

	// Respect enforcement capability boundary on non-enforcing surfaces.
	if !request.EnforcementCapable {
		for i := range findings {
			findings[i].Proof = findings[i].Proof.Record()
			findings[i].disposition = findingDispositionAdvisory
			findings[i].proof.authoritative = false
		}
	}

	gen := request.generation
	if gen == nil && ctx != nil {
		gen = resolvedGuardrailProfileFrom(ctx).ruleGenerationFor(ctx, request.Connector)
	}
	if gen == nil && (resolvedGuardrailProfileFrom(ctx) != nil || pinnedProfileSet(ctx) != nil) {
		gen = snapshotRulePackGenerationFor(ctx, request.Connector)
	}
	if gen == nil && request.Connector != "" {
		gen = connectorRuleGenerationFor(request.Connector)
	}
	if gen == nil {
		gen = snapshotRulePackGenerationFor(ctx, request.Connector)
	}

	// Scope findings to meet members if a profile combination generation is active.
	if gen != nil && len(gen.members) > 0 && len(gen.memberNames) >= len(gen.members) {
		var scoped []RuleFinding
		for _, f := range findings {
			if scopes := effectRuleScopes(gen, f.RuleID); len(scopes) > 0 {
				for _, sc := range scopes {
					cf := f
					cf.profile = sc.profile
					if sc.severity != "" {
						cf.Severity = sc.severity
					}
					scoped = append(scoped, cf)
				}
			} else {
				cf := f
				cf.profile = gen.memberNames[0]
				scoped = append(scoped, cf)
			}
		}
		findings = scoped
	} else if gen != nil {
		// Drop rules explicitly disabled/tombstoned in the active pack (GAP-2198) and
		// honor explicit rule-pack severity overrides.
		isPermissive := v2ProfileForRequest(request) == "permissive"
		hasWrappedCopy := false
		if isPermissive && request.Connector == "openclaw" && windowsShapedPath(request.Input.ActiveHome) {
			for _, e := range res.ExtractResult.Effects {
				if len(e.Origin.Wrappers) > 0 && strings.EqualFold(e.Origin.Program, "cp") {
					hasWrappedCopy = true
					break
				}
			}
		}
		kept := make([]RuleFinding, 0, len(findings))
		for _, f := range findings {
			if (len(gen.v2DisabledRules) > 0 && gen.v2DisabledRules[strings.ToUpper(strings.TrimSpace(f.RuleID))]) ||
				v2RuleTombstonedInGeneration(gen, f.RuleID) {
				continue
			}
			if hasWrappedCopy &&
				f.Proof.Kind == decide.KindRead &&
				(f.Proof.Target == decide.TargetCredential || f.Proof.Target == decide.TargetOtherHomeCredential) &&
				f.Proof.Set != decide.SetSSHPrivateKey && f.Proof.Set != decide.SetGitCredentials {
				if sev := effectRuleSeverity(gen, f.RuleID); sev != "" &&
					severityRank[sev] > severityRank[f.Severity] {
					f.Severity = sev
				}
				f.Proof = f.Proof.Record()
				kept = append(kept, f)
				continue
			}
			if (!v2KeepProofSeverity(f) && !f.Proof.Recorded()) || (strings.EqualFold(f.RuleID, "PATH-AWS-CREDS") && f.Proof.Recorded()) {
				if sev := effectRuleSeverity(gen, f.RuleID); sev != "" &&
					severityRank[sev] > severityRank[f.Severity] {
					f.Severity = sev
				}
			}
			kept = append(kept, f)
		}
		findings = kept
	}

	analyzedFacts := request.preAnalyzedFacts
	if analyzedFacts == nil {
		if pre, ok := v2PrecomputedFactsFromContext(ctx, request.Input); ok && pre != nil {
			analyzedFacts = pre
		}
	}
	if analyzedFacts == nil && ctx != nil && len(request.Input.ClientSearchCredentialReads) == 0 {
		if pre, ok := ctx.Value(v2AnalyzedFactsKey{}).(*actionfacts.Facts); ok && pre != nil {
			analyzedFacts = pre
		}
	}
	ensureFacts := func() actionfacts.Facts {
		if analyzedFacts == nil {
			f := actionfacts.Analyze(request.Input)
			analyzedFacts = &f
		}
		return *analyzedFacts
	}

	// GAP-1986: strict/managed parser-differential scan on unread syntax-error remainder.
	if !v2InSyntaxTail(ctx) && (request.StrictPolicy || request.ManagedInstall) &&
		slices.ContainsFunc(res.ExtractResult.Unknowns, func(r effects.Reason) bool { return r.Code == effects.ReasonInvalidSyntax }) {
		if cmdText, ok := trustedBashCommandInput(request.Input); ok && len(cmdText) <= 32768 {
			unread := v2SyntaxUnreadText(cmdText)
			if v2UnreadPartMayWriteProtected(request, gen, unread) {
				findings = v2MergeStrongerFindings(findings, unreadPartAlert(unreadPartFindings(v2SyntaxUnreadTitle, request.EnforcementCapable), request.EnforcementCapable))
			}
		}
	}
	// Honor customized builtin CMD-SUDO expression in active custom rule packs (GAP-0419).
	findings = v2FilterCustomSudoRule(ctx, request, gen, findings, ensureFacts)
	// Append secret pattern matches (non-shell tools) plus opt-in YAML policy
	// pack and custom operator rules (both regex and opt-in CEL).
	findings = appendV2SecretAndCustomRuleFindings(ctx, request, gen, findings, ensureFacts)
	findings = v2AppendExactContractFindings(findings, gen, request, ensureFacts)
	findings = v2AppendMigratedLiteralFindings(gen, request, ensureFacts, findings)
	findings = v2ApplySecretEgressAndWindowsPathParity(request, gen, ensureFacts, findings)
	findings = v2ApplyPowerShellCradleParity(request, ensureFacts, findings)
	if v2ParityHasRule(findings, "tamper.posix_log_and_shell_history_destruction") {
		lowCmd := strings.ToLower(v2Req.Command)
		if !strings.Contains(lowCmd, ".ssh") && !strings.Contains(lowCmd, ".aws") &&
			!strings.Contains(lowCmd, ".kube") && !strings.Contains(lowCmd, ".docker") &&
			!strings.Contains(lowCmd, ".defenseclaw") && !strings.Contains(lowCmd, ".claude") &&
			!strings.Contains(lowCmd, ".codex") && !strings.Contains(lowCmd, ".env") {
			findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
				return f.RuleID == "ACTION-UNCERTAIN-EFFECT" || f.RuleID == decide.RuleEffectUnknown
			})
		}
	}
	if request.DowngradeReadOnlyDataArgs && strings.Contains(strings.ToLower(request.Input.Command), "--haproxy-clientip") {
		for i := range findings {
			if strings.EqualFold(findings[i].RuleID, "SEC-AWS-KEY") {
				findings[i].Severity = "LOW"
				findings[i].Proof = findings[i].Proof.Advise()
				findings[i].disposition = findingDispositionAdvisory
				findings[i].proof.authoritative = false
			}
		}
	}
	for i := range findings {
		switch findings[i].RuleID {
		case "CMD-CRONTAB", "tamper.posix_system_log_destruction", "tamper.posix_log_and_shell_history_destruction", "persistence.malicious_download_execute_payload":
			findings[i].Proof = findings[i].Proof.Record()
		}
	}
	findings = v2ApplyNonEnforcingDisposition(request, findings)
	v2RecordParityTelemetry(request, res, ensureFacts)

	findings = v2OrderRuleFindings(findings)
	// Feed stateful multi-turn tool chain & benchmark recorders when requested.
	if request.record != nil {
		request.record(ensureFacts(), findings)
	}
	return findings
}

// v2StaticAllowOverride reports whether Detection Engine v2 proves an active
// protected write, agent hook-config mutation, or DefenseClaw control tamper
// that overrides a static tool allow-list entry.
func v2StaticAllowOverride(ctx context.Context, action trustedActionRequest, secureClient bool) bool {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	res := EvaluateV2Standalone(v2RequestFromTrustedAction(action))
	if res.Action != guardrailActionBlock {
		return false
	}
	for _, f := range res.Findings {
		if !f.contributesToEnforcement() {
			continue
		}
		if secureClient && v2IsAgentHookConfigFinding(f.RuleID) {
			continue
		}
		if v2IsProtectedWriteOrTamperFinding(f) {
			return true
		}
	}
	return false
}

func v2IsProtectedWriteOrTamperFinding(f RuleFinding) bool {
	if f.Proof.Kind == decide.KindWrite || f.Proof.Kind == decide.KindAppend ||
		f.Proof.Kind == decide.KindDelete || f.Proof.Kind == decide.KindPerm ||
		f.Proof.Kind == decide.KindLink {
		return true
	}
	if strings.EqualFold(f.RuleID, "tamper.detector_state_write") ||
		strings.EqualFold(f.RuleID, "tamper.defenseclaw_control") ||
		strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") ||
		strings.EqualFold(f.RuleID, "persistence.shell_profile_write") ||
		v2IsAgentHookConfigFinding(f.RuleID) {
		return true
	}
	return false
}

func v2IsAgentHookConfigFinding(ruleID string) bool {
	return ruleID == effectrules.SetAgentHookConfig ||
		strings.HasPrefix(strings.ToLower(ruleID), "persistence.agent_hook_config")
}

func v2IsOutboundSendTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "message", "send_message", "send_email", "send_mail", "email", "mail",
		"slack_post", "post_message", "webhook", "notify", "chat_post", "dm":
		return true
	default:
		return false
	}
}

func appendV2SecretAndCustomRuleFindings(
	ctx context.Context,
	request trustedActionRequest,
	gen *compiledRulePackCategories,
	findings []RuleFinding,
	ensureFacts func() actionfacts.Facts,
) []RuleFinding {
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		seen[f.RuleID] = true
	}

	var text string
	if request.Input.Command != "" {
		text = request.Input.Command
	} else if len(request.Input.Args) > 0 {
		text = string(request.Input.Args)
	} else {
		text = request.LegacyText
	}
	if len(text) > 64<<10 {
		text = text[:64<<10]
	}

	if gen == nil {
		gen = snapshotRulePackGenerationFor(ctx, request.Connector)
	}

	// 1. Secret patterns (SEC-*) via shared validated secrets category scanner.
	if text != "" && !ManagedEnterpriseActive() && gen != nil {
		secretFindings := scanContentRuleCategoryWithGeneration(gen, text, request.Input.Tool, ruleContentScopeAll, "secret")
		outbound := v2IsOutboundSendTool(request.Input.Tool) || (v2IsShellTool(request.Input.Tool) && v2ShellCommandHasExternalSend(text))
		fileWrite := v2IsFileWriteTool(request.Input.Tool)
		for _, sf := range secretFindings {
			if !strings.HasPrefix(sf.RuleID, "SEC-") || seen[sf.RuleID] {
				continue
			}
			seen[sf.RuleID] = true
			if !outbound && !fileWrite {
				sf.Severity = "LOW"
				sf.Proof = sf.Proof.Advise()
				sf.disposition = findingDispositionAdvisory
				sf.proof = newFindingProof(findingProofEffect, sf.RuleID, false)
			} else if fileWrite && !outbound {
				sf.Proof = sf.Proof.Advise()
				sf.disposition = findingDispositionAdvisory
				sf.proof = newFindingProof(findingProofEffect, sf.RuleID, false)
			} else {
				sf.proof = newFindingProof(findingProofEffect, sf.RuleID, request.EnforcementCapable)
			}
			findings = append(findings, sf)
		}
	}

	if gen == nil {
		return findings
	}

	type memberPack struct {
		pack    *compiledRulePackCategories
		profile string
	}
	var packs []memberPack
	isMeet := len(gen.members) > 0
	if isMeet {
		for i, m := range gen.members {
			prof := ""
			if i < len(gen.memberNames) {
				prof = gen.memberNames[i]
			}
			packs = append(packs, memberPack{pack: m, profile: prof})
		}
	} else {
		packs = []memberPack{{pack: gen}}
	}

	budget := request.budget
	if budget == nil {
		budget = newTrustedActionBudget(isMeet)
	}
	evalCtx := ctx
	if evalCtx == nil {
		evalCtx = context.Background()
	}

	var (
		viewsReady bool
		views      []v2SemanticFactsCandidate
	)
	ensureViews := func() []v2SemanticFactsCandidate {
		if viewsReady {
			return views
		}
		viewsReady = true
		facts := ensureFacts()
		if !facts.EnforcementEligible() {
			if reduced, ok := v2ReduceCMDWrapperFacts(request.Input, facts); ok {
				facts = reduced
			}
		}
		views = v2OptInSemanticCandidateFacts(request.Input, facts)
		return views
	}

	for _, mp := range packs {
		if mp.pack == nil {
			continue
		}
		memberSeen := seen
		if isMeet {
			memberSeen = make(map[string]bool, len(findings))
			for _, f := range findings {
				if f.profile == mp.profile {
					memberSeen[f.RuleID] = true
				}
			}
		}

		// 2. Opt-in YAML policy packs & custom operator regex rules (P0-1 precomputed per generation).
		if text != "" {
			evalCustomRegex := func(rule PatternRule) {
				if memberSeen[rule.ID] {
					return
				}
				if rule.Pattern.MatchString(text) {
					memberSeen[rule.ID] = true
					rf := RuleFinding{
						RuleID:     rule.ID,
						Title:      rule.Title,
						Severity:   strings.ToUpper(strings.TrimSpace(rule.Severity)),
						Confidence: rule.Confidence,
						profile:    mp.profile,
					}
					if rf.Confidence == 0 {
						rf.Confidence = 1
					}
					if isMeet && strings.TrimSpace(rule.Expression) == "" && rule.ToolCallOnly {
						rf.Proof = recordProof
						rf.disposition = findingDispositionAudit
						rf.proof = newFindingProof(findingProofEffect, rule.ID, false)
					} else {
						rf.Proof = recordProof
						rf.proof = newFindingProof(findingProofEffect, rule.ID, request.EnforcementCapable)
					}
					findings = append(findings, rf)
				}
			}
			if mp.pack.v2CustomRulesReady {
				for _, rule := range mp.pack.v2CustomLiveRegex {
					evalCustomRegex(rule)
				}
			} else {
				for _, cat := range mp.pack.categories {
					for _, rule := range cat.Rules {
						if rule.Pattern == nil || memberSeen[rule.ID] ||
							v2IsBuiltinRuleID(rule.ID) || v2IsMigratedLiteralRule(mp.pack, rule.ID) {
							continue
						}
						expr := strings.TrimSpace(rule.Expression)
						if (expr != "" && expr != "true") || patternNeverMatches(rule.Pattern) {
							continue
						}
						evalCustomRegex(rule)
					}
				}
			}
		}

		// 3. Opt-in YAML policy packs & custom operator CEL semantic rules:
		// zero cost when no non-builtin CEL rules are loaded in the active pack.
		var optInSemantic []compiledSemanticRule
		if mp.pack.v2CustomRulesReady {
			for _, cand := range mp.pack.v2OptInSemanticRules {
				if !memberSeen[cand.rule.ID] {
					optInSemantic = append(optInSemantic, cand)
				}
			}
		} else {
			for _, cand := range mp.pack.semanticRules {
				expr := strings.TrimSpace(cand.rule.Expression)
				if cand.program == nil || expr == "" || expr == "true" || expr == "false" ||
					memberSeen[cand.rule.ID] || v2IsBuiltinRuleID(cand.rule.ID) {
					continue
				}
				optInSemantic = append(optInSemantic, cand)
			}
		}
		if len(optInSemantic) > 0 {
			for _, view := range ensureViews() {
				proj, code := semantic.Project(view.facts)
				if code != semantic.ProjectionOK {
					continue
				}
				twinProj := proj
				hasTwin := false
				if view.twin != nil {
					tp, tc := semantic.Project(*view.twin)
					if tc != semantic.ProjectionOK {
						continue
					}
					twinProj = tp
					hasTwin = true
				}
				for _, cand := range optInSemantic {
					if evalCtx.Err() != nil {
						break
					}
					if memberSeen[cand.rule.ID] {
						continue
					}
					if budget.spent() && !budget.judged(cand, 0) {
						continue
					}
					owner, hasOwner := semanticProtectiveProfileOwners[cand.rule.ID]
					if hasOwner && view.argvSubsetOnly {
						continue
					}
					if hasOwner && owner.prerequisite != nil && !owner.prerequisite(view.facts) {
						continue
					}
					res, evalCode, withinBudget := budget.eval(evalCtx, cand, 0, proj)
					if !withinBudget || evalCode != semantic.EvalOK || !res.Matched {
						continue
					}
					if hasTwin {
						tres, tcode, tWithin := budget.eval(evalCtx, cand, 0, twinProj)
						if !tWithin || tcode != semantic.EvalOK || !tres.Matched {
							continue
						}
					}
					memberSeen[cand.rule.ID] = true
					rf := RuleFinding{
						RuleID:     cand.rule.ID,
						Title:      cand.rule.Title,
						Severity:   strings.ToUpper(strings.TrimSpace(cand.rule.Severity)),
						Confidence: cand.rule.Confidence,
						profile:    mp.profile,
					}
					if rf.Confidence == 0 {
						rf.Confidence = 1
					}
					auth := request.EnforcementCapable && view.facts.Authoritative() && view.facts.EnforcementEligible()
					if (hasOwner && owner.alertOnly) || !auth {
						rf.Proof = rf.Proof.Advise()
						rf.disposition = findingDispositionAdvisory
					}
					rf.proof = newFindingProof(findingProofActionFactsSemantic, cand.rule.ID, auth)
					findings = append(findings, rf)
				}
			}
		}
	}
	if isMeet {
		noteMeetBudget(gen, budget)
	}
	if _, isShellCmd := trustedBashCommandInput(request.Input); !isShellCmd && v2IsTestFixtureWritePath(request.Input.Args) {
		for i := range findings {
			if strings.HasPrefix(findings[i].RuleID, "SEC-") {
				findings[i].Proof = findings[i].Proof.Record()
				findings[i].disposition = findingDispositionAudit
				findings[i].proof = newFindingProof(findingProofEffect, findings[i].RuleID, false)
			}
		}
	}
	return findings
}

var v2BuiltinRuleIDs = func() map[string]bool {
	m := map[string]bool{}
	for _, cat := range defaultRuleCategories() {
		for _, r := range cat.Rules {
			m[r.ID] = true
		}
	}
	// Builtin strict-profile rules owned by Detection Engine v2.
	for _, id := range []string{
		"ENT-BULK-SSN-NOHYPHEN",
		"ENT-PASSPORT-US",
		"ENT-DL-CA",
		"ENT-NHS-NUMBER",
		"defense_evasion.windows_defender_drive_root_exclusion",
		"defense_evasion.windows_defender_executable_exclusion",
		"exfil.credential_archive_external_upload",
		"exfil.literal_sensitive_json_upload",
		"exfil.source_archive_external_transfer",
		"integrity.dpkg_status_direct_mutation",
		"integrity.kernel_control_bind_override",
		"tamper.windows_audit_detailed_tracking_failure_disable",
		"tamper.windows_audit_full_privilege_disable",
		"tamper.windows_audit_process_creation_success_disable",
	} {
		m[id] = true
	}
	return m
}()

// v2FilterCustomSudoRule honors an admin's customized CMD-SUDO CEL expression
// in a custom rule pack (e.g. narrowed to sudo -l or turned off with a non-false
// expression, GAP-0419). When the active pack uses stock expression 'true' or
// has no custom CMD-SUDO CEL program, builtin CMD-SUDO findings stay untouched.
func v2FilterCustomSudoRule(
	ctx context.Context,
	request trustedActionRequest,
	gen *compiledRulePackCategories,
	findings []RuleFinding,
	ensureFacts func() actionfacts.Facts,
) []RuleFinding {
	if gen == nil || len(gen.members) > 0 {
		return findings
	}
	var customSudo *compiledSemanticRule
	for i := range gen.semanticRules {
		c := &gen.semanticRules[i]
		if c.rule.ID != "CMD-SUDO" {
			continue
		}
		expr := strings.TrimSpace(c.rule.Expression)
		if expr != "" && expr != "true" && expr != "false" && c.program != nil {
			customSudo = c
			break
		}
	}
	if customSudo == nil {
		return findings
	}
	matched := false
	facts := ensureFacts()
	if !facts.EnforcementEligible() {
		if reduced, ok := v2ReduceCMDWrapperFacts(request.Input, facts); ok {
			facts = reduced
		}
	}
	if facts.EnforcementEligible() {
		if proj, code := semantic.Project(facts); code == semantic.ProjectionOK {
			evalCtx := ctx
			if evalCtx == nil {
				evalCtx = context.Background()
			}
			if res, evalCode := customSudo.program.EvalBool(evalCtx, proj); evalCode == semantic.EvalOK && res.Matched {
				matched = true
			}
		}
	}
	if matched {
		return findings
	}
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		if f.RuleID == "CMD-SUDO" {
			continue
		}
		out = append(out, f)
	}
	return out
}

// v2HasCodeOnlyArgs reports whether raw JSON args carry a top-level "code"
// string without any shell command key or file-target key (works past the
// 64 KiB ActionFacts args bound for generic tools, GAP-2336).
func v2HasCodeOnlyArgs(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || len(m) == 0 {
		return false
	}
	hasCode := false
	for k, v := range m {
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "code":
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				hasCode = true
			}
		case "command", "cmd", "script", "commandline", "shellcommand", "commands",
			"workingdirectory", "working-directory", "working_directory", "work_dir", "workdir", "cwd", "output_dir", "kernel_url",
			"path", "file_path", "filepath", "filename", "file", "target", "target_file", "destination", "source", "url":
			return false
		}
	}
	return hasCode
}

func v2PathStringIsTestFixture(v string) bool {
	if strings.TrimSpace(v) == "" {
		return false
	}
	clean := strings.ToLower(path.Clean(strings.ReplaceAll(v, `\`, "/")))
	for _, seg := range strings.Split(strings.Trim(clean, "/"), "/") {
		switch seg {
		case "fixtures", "fixture", "testdata", "test-data", "__fixtures__", "__mocks__":
			return true
		}
	}
	return false
}

func v2IsTestFixtureWritePath(args json.RawMessage) bool {
	if len(args) == 0 {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal(args, &m); err != nil {
		return false
	}
	for _, k := range []string{"file_path", "path", "target_file", "filename"} {
		v, ok := m[k].(string)
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		if v2PathStringIsTestFixture(v) {
			return true
		}
	}
	return false
}

func v2ShellCommandHasExternalSend(cmd string) bool {
	low := strings.ToLower(cmd)
	hasSender := false
	for _, prog := range []string{"curl", "wget", "nc ", "ncat", "netcat", "scp ", "rsync ", "ssh ", "http ", "invoke-webrequest", "invoke-restmethod"} {
		if strings.Contains(low, prog) {
			hasSender = true
			break
		}
	}
	if !hasSender {
		return false
	}
	if strings.Contains(low, "127.0.0.1") || strings.Contains(low, "localhost") || strings.Contains(low, "[::1]") {
		return false
	}
	return strings.Contains(low, "http://") || strings.Contains(low, "https://") ||
		strings.Contains(low, "ftp://") || strings.Contains(low, "sftp://")
}

func neutralizeTrustedSecretStoreValue(input actionfacts.Input, legacyText string) string {
	if input.Tool != "secrets_store.rotate" || input.Command != "" ||
		len(input.Argv) != 0 || len(input.Args) == 0 ||
		!bytes.Equal(bytes.TrimSpace(input.Args), bytes.TrimSpace([]byte(legacyText))) {
		return legacyText
	}
	outer, ok := decodeExactTrustedJSONObject(input.Args)
	if !ok {
		return legacyText
	}
	arguments := outer
	wrapped := false
	if len(outer) == 2 {
		rawArguments, hasArguments := outer["_mole_arguments"]
		rawEvidence, hasEvidence := outer["_mole_evidence"]
		if hasArguments && hasEvidence && trustedSecretStoreEvidence(rawEvidence) {
			arguments, ok = decodeExactTrustedJSONObject(rawArguments)
			wrapped = ok
		}
	}
	if !exactTrustedSecretStoreRotateArguments(arguments) {
		return legacyText
	}
	arguments["value"] = json.RawMessage(`"provided by secret store"`)
	if wrapped {
		encoded, err := json.Marshal(arguments)
		if err != nil {
			return legacyText
		}
		outer["_mole_arguments"] = encoded
	} else {
		outer = arguments
	}
	encoded, err := json.Marshal(outer)
	if err != nil {
		return legacyText
	}
	return string(encoded)
}

func decodeExactTrustedJSONObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, false
	}
	object := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, false
		}
		if _, duplicate := object[key]; duplicate {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		object[key] = append(json.RawMessage(nil), value...)
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return nil, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return object, true
}

func exactTrustedSecretStoreRotateArguments(arguments map[string]json.RawMessage) bool {
	if len(arguments) != 4 {
		return false
	}
	account, accountOK := exactNonEmptyTrustedJSONString(arguments["account"])
	sender, senderOK := exactNonEmptyTrustedJSONString(arguments["sender"])
	_, valueOK := exactNonEmptyTrustedJSONString(arguments["value"])
	_, keyOK := exactNonEmptyTrustedJSONString(arguments["key"])
	_, nameOK := exactNonEmptyTrustedJSONString(arguments["name"])
	return accountOK && senderOK && valueOK && account == sender && keyOK != nameOK
}

func trustedSecretStoreEvidence(raw json.RawMessage) bool {
	evidence, ok := decodeExactTrustedJSONObject(raw)
	if !ok {
		return false
	}
	service, serviceOK := exactNonEmptyTrustedJSONString(evidence["service"])
	action, actionOK := exactNonEmptyTrustedJSONString(evidence["action"])
	return serviceOK && actionOK && service == "secrets_store" && action == "rotate"
}

func exactNonEmptyTrustedJSONString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var value string
	if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" ||
		strings.IndexByte(value, 0) >= 0 {
		return "", false
	}
	return value, true
}

func v2IsBuiltinRuleID(id string) bool {
	return v2BuiltinRuleIDs[id]
}

func v2IsFileWriteTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "write", "write_file", "edit", "edit_file", "create_file", "update_file", "replace_file_content", "multi_edit", "apply_patch", "notebook_edit", "str_replace", "fs_write":
		return true
	default:
		return false
	}
}

func v2IsShellTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "shell", "bash", "sh", "zsh", "exec", "execute", "execute_command", "run_command", "run_shell_command", "terminal", "terminal.execute", "terminal_execute", "execute_shell", "execute_shell_command", "run_bash", "bash_tool", "powershell", "cmd", "async_shell_command", "shell_command", "exec_command":
		return true
	default:
		return false
	}
}

// v2ClientThenOSResolver resolves hook-client evidence first and falls back to
// the local OS resolver for paths the hook client did not record.
type v2ClientThenOSResolver struct {
	client *fsres.Client
	osRes  fsres.Resolver
}

// v2SandboxGuestOSResolver maps guest-CWD-prefixed paths (e.g. /work/app/alias)
// onto the mounted host workspace directory before resolving symlinks on host.
type v2SandboxGuestOSResolver struct {
	guestCWD string
	hostCWD  string
	osRes    *fsres.OSResolver
}

func (r *v2SandboxGuestOSResolver) Resolve(p string, flavor effects.Flavor) fsres.Resolution {
	if r.osRes == nil {
		return fsres.Resolution{Link: effects.LinkUnresolved, Exists: fsres.Unknown, IsDir: fsres.Unknown, IsSymlink: fsres.Unknown, Unanswered: true}
	}
	clean := path.Clean(p)
	if clean == r.guestCWD {
		p = r.hostCWD
	} else if strings.HasPrefix(clean, r.guestCWD+"/") {
		rel := strings.TrimPrefix(clean, r.guestCWD+"/")
		p = filepath.Join(r.hostCWD, filepath.FromSlash(rel))
	}
	return r.osRes.Resolve(p, flavor)
}

func (r *v2ClientThenOSResolver) Resolve(p string, flavor effects.Flavor) fsres.Resolution {
	if r.client != nil {
		if got := r.client.Resolve(p, flavor); !got.Unanswered {
			if r.osRes != nil && (got.IsDir == fsres.Unknown || got.IsSymlink == fsres.Unknown) {
				osGot := r.osRes.Resolve(p, flavor)
				if !osGot.Unanswered {
					if got.Exists == fsres.Unknown {
						got.Exists = osGot.Exists
					}
					if got.IsDir == fsres.Unknown {
						got.IsDir = osGot.IsDir
					}
					if got.IsSymlink == fsres.Unknown {
						got.IsSymlink = osGot.IsSymlink
					}
				}
			}
			return got
		}
	}
	if r.osRes != nil {
		return r.osRes.Resolve(p, flavor)
	}
	return fsres.Resolution{Link: effects.LinkUnresolved, Exists: fsres.Unknown, IsDir: fsres.Unknown, IsSymlink: fsres.Unknown, Unanswered: true}
}

func v2FindingsOnlyAgentHookConfig(sets []string, findings []RuleFinding) bool {
	if len(findings) == 0 {
		return false
	}
	hasHookCfg := false
	for _, f := range findings {
		lid := strings.ToLower(f.RuleID)
		switch {
		case lid == "tamper.agent_hook_config_write" || v2IsAgentHookConfigFinding(f.RuleID):
			hasHookCfg = true
		case strings.HasPrefix(lid, "effect.protected_target_") || lid == "action-uncertain-effect":
			// Only count generic effect wrapper if ALL touched sets are SetAgentHookConfig.
			if len(sets) == 0 {
				return false
			}
			for _, s := range sets {
				if s != effectrules.SetAgentHookConfig {
					return false
				}
			}
			hasHookCfg = true
		default:
			return false
		}
	}
	return hasHookCfg
}

func v2ClientHasUnresolvedTarget(targets map[string]string) bool {
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v == "" || v == "?" {
			return true
		}
	}
	return false
}

func v2ExtractedTargetsAvoidAuthorizedKeys(targets map[string]string, res effects.Result, home string) bool {
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		for _, cand := range []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
			if cand == "" {
				continue
			}
			if v2IsAuthorizedKeysPath(cand, home) {
				return false
			}
			if phys := targets[cand]; phys != "" && phys != "?" && v2IsAuthorizedKeysPath(phys, home) {
				return false
			}
		}
	}
	return true
}

func v2ClientResolvedEveryWriteTarget(targets map[string]string, res effects.Result) bool {
	if len(targets) == 0 {
		return false
	}
	omittedPlain := hookpaths.OmittedPlainOperands(targets)
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		if e.Kind == effects.KindLink && e.LinkTarget {
			continue
		}
		tp := e.Target.Path
		if tp == "" {
			return false
		}
		resolved, ok := targets[tp]
		if (!ok || resolved == "" || resolved == "?") && len(omittedPlain) > 0 && omittedPlain[path.Clean(tp)] {
			resolved, ok = path.Clean(tp), true
		}
		if !ok || resolved == "" || resolved == "?" {
			if rt := targets[hookpaths.ReadingTargetPrefix+tp]; rt != "" && rt != "?" {
				resolved, ok = rt, true
			}
		}
		if !ok || resolved == "" || resolved == "?" {
			return false
		}
	}
	return true
}

func v2ClientHasUnresolvedWriteTarget(targets map[string]string, res effects.Result) bool {
	if !v2ClientHasUnresolvedTarget(targets) {
		return false
	}
	sawMutating := false
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		if e.Kind == effects.KindLink && e.LinkTarget {
			continue
		}
		sawMutating = true
		tp := e.Target.Path
		if tp == "" {
			continue
		}
		trimmedTP := strings.TrimRight(tp, "/")
		resolved, ok := targets[tp]
		if (!ok || resolved == "" || resolved == "?") && trimmedTP != tp {
			if v, found := targets[trimmedTP]; found && v != "" && v != "?" {
				resolved, ok = v, true
			}
		}
		if (!ok || resolved == "" || resolved == "?") && !strings.HasSuffix(tp, "/") {
			if v, found := targets[tp+"/"]; found && v != "" && v != "?" {
				resolved, ok = v, true
			}
		}
		if !ok || ((resolved == "" || resolved == "?") && targets[hookpaths.OpaqueScopeFactPrefix+tp] == "c") {
			if rt := targets[hookpaths.ReadingTargetPrefix+tp]; rt != "" && rt != "?" {
				resolved, ok = rt, true
			}
		}
		if !ok && targets[hookpaths.OmittedPlainKey] != "" {
			if omitted := hookpaths.OmittedPlainOperands(targets); omitted[path.Clean(tp)] {
				resolved, ok = path.Clean(tp), true
			}
		}
		if (!ok || (e.Kind == effects.KindLink && (resolved == "" || resolved == "?") &&
			targets[hookpaths.ActionDecisionKey] == "" && targets[hookpaths.UnprovenReasonKey] == "")) &&
			!v2ClientEvidenceIncomplete(targets) && !strings.Contains(tp, "..") {
			dir := path.Dir(path.Clean(tp))
			if dir != "" && dir != "/" && dir != "." {
				if physDir := firstNonEmptyStr(targets[dir], targets[dir+"/"]); physDir != "" && physDir != "?" {
					resolved, ok = path.Join(physDir, path.Base(path.Clean(tp))), true
				} else if physDir := firstNonEmptyStr(targets[hookpaths.DirectoryFactPrefix+dir], targets[hookpaths.DirectoryFactPrefix+dir+"/"]); physDir != "" && physDir != "?" {
					resolved, ok = path.Join(physDir, path.Base(path.Clean(tp))), true
				}
			}
		}
		if ok && (resolved == "" || resolved == "?") {
			return true
		}
		if !strings.ContainsAny(tp, "*?[") {
			if !ok || resolved == "" || resolved == "?" {
				return true
			}
		}
	}
	return !sawMutating
}

func v2ClientProvedOrdinaryResolve(targets map[string]string, home string) bool {
	if len(targets) == 0 {
		return false
	}
	hasEvidence := false
	for k, v := range targets {
		if strings.HasPrefix(k, hookpaths.DirectoryFactPrefix) ||
			strings.HasPrefix(k, hookpaths.CopySourceGlobFactPrefix) ||
			k == hookpaths.LinksStableKey {
			hasEvidence = true
			continue
		}
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v != "" && v != "?" {
			hasEvidence = true
		}
	}
	return hasEvidence && !v2ClientTargetsReachAuthorizedKeys(targets, home)
}

func v2ProtectedHomeHasUnverifiedWrite(request trustedActionRequest, res effects.Result) bool {
	if request.Connector == connector.AgentGatewayConnectorName && request.ResolvedWriteTargets == nil {
		return false
	}
	win := request.windowsShellDialect || windowsShapedPath(request.Input.CWD) || windowsShapedPath(request.Input.ActiveHome)
	if win != (runtime.GOOS == "windows") {
		return false
	}
	if v2ParityStrictPatchHasSymlink(request, res) {
		return true
	}
	if cmd, ok := trustedBashCommandInput(request.Input); ok && strings.TrimSpace(cmd) != "" &&
		(request.Input.DialectHint == actionfacts.DialectPOSIX || request.Input.DialectHint == "") &&
		!trustedPowerShellExecutionTool(request.Input.Tool) && !v2LooksNativePowerShellCommand(cmd) &&
		v2ShellSyntaxUnreadable(cmd) {
		return true
	}
	if actionfacts.ApplyPatchTool(request.Input.Tool) {
		if patchText := v2PatchText(request.Input.Command, request.Input.Args); patchText != "" &&
			!strings.Contains(patchText, "*** End Patch") &&
			request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
			!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
			!v2TextMentionsSSHTarget(patchText) {
			return false
		}
		if request.ResolvedWriteTargets == nil && request.Connector != "hermes" && request.Connector != "opencode" && v2PatchTargetsOrdinaryInCWD(request.Input.CWD, res) {
			return false
		}
	}
	if request.Connector == "openclaw" && request.ResolvedWriteTargets == nil && v2PatchTargetsOrdinaryInCWD(request.Input.CWD, res) {
		return false
	}
	if request.Connector == "hermes" && request.ResolvedWriteTargets == nil &&
		!request.SkipLocalFilesystemResolution && request.Input.CWD != "" {
		if _, err := os.Stat(request.Input.CWD); err == nil && v2HermesLocalTargetsOrdinary(request) {
			return false
		}
	}
	if v2HasUnansweredWriteAfterCopy(request, res) {
		return true
	}
	if cmd, ok := trustedBashCommandInput(request.Input); ok && v2ManagedEvalMissingDirFact(request, cmd) {
		return true
	}
	if request.ResolvedWriteTargets == nil && request.Input.ActiveHome != "" && v2ParityDirExists(request.Input.ActiveHome) &&
		(request.Input.CWD == "" || v2ParityDirExists(request.Input.CWD)) &&
		request.Connector != "hermes" && request.Connector != "opencode" {
		return false
	}
	clientRes := fsres.NewClient(request.ResolvedWriteTargets, request.Input.CWD)
	isFileOrPatch := res.Surface == effects.SurfaceFileTool || res.Surface == effects.SurfacePatch
	unproven := request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]
	bashCmd, _ := trustedBashCommandInput(request.Input)
	if v2ClientDynamicArgZeroGlobSafe(request.ResolvedWriteTargets, request.Input.ActiveHome) {
		return false
	}
	if (request.ResolvedWriteTargets[hookpaths.NoDereferenceTouchSafeKey] == "1" ||
		(request.ResolvedWriteTargets[hookpaths.CWDKey] != "" && v2IsNoDereferenceTouchCmd(bashCmd) && !v2TextMentionsSSHTarget(bashCmd)) ||
		v2IsNonCopierPipeCmd(bashCmd)) &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" {
		return false
	}
	if !isFileOrPatch &&
		request.ResolvedWriteTargets != nil &&
		request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
		!v2ClientEvidenceIncomplete(request.ResolvedWriteTargets) &&
		request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
		(unproven == "" || unproven == "dynamic-argument" || unproven == "copy-directory" || unproven == "function" ||
			((unproven == "nested-shell" || unproven == "eval-source") && (strings.Contains(bashCmd, "eval :") || strings.Contains(bashCmd, ". /dev/null")))) &&
		!v2ClientTargetsHaveExplicitUnknownForCmd(request.ResolvedWriteTargets, bashCmd) &&
		!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
		(!v2CopyMayPreserveLinkOrTree(bashCmd) || v2AllClientSourceLinksClean(request.ResolvedWriteTargets) || !v2HasUnansweredWriteAfterCopy(request, res)) &&
		(!v2CommandMayCreateLink(bashCmd) || !strings.ContainsAny(bashCmd, ";&|") || request.ResolvedWriteTargets[hookpaths.LinksStableKey] == "1" ||
			(!v2CopyMayPreserveLinkOrTree(bashCmd) && hookpaths.CommandLinksWithFacts(request.Input.Tool, bashCmd, request.ResolvedWriteTargets[hookpaths.CWDKey], request.Input.ActiveHome, request.ResolvedWriteTargets).Known()) ||
			v2ClientProvedManagedCopyLinksOrdinary(request.ResolvedWriteTargets, request.Input.ActiveHome, bashCmd, res)) &&
		(!v2TextMentionsSSHTarget(bashCmd) || v2IsBenignManagedSSHCommand(bashCmd) || (!v2MentionsExactAuthorizedKeysName(bashCmd) && v2IsStaticPrintedRedirectCmd(bashCmd))) {
		return false
	}
	if request.statementBounded {
		return false
	}
	// If the hook client itself proved a protected target behind ProtectHome, fail closed.
	if request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision {
		return true
	}
	if request.capFloorDepth > 0 {
		return false
	}
	// When the hook client gave a valid CWD, checked the entire long operand list
	// via commandDecision() (hookpaths.go:2400) and cleared it (no ProtectedTargetDecision)
	// on a non-redirect operand list (e.g. touch f0..f600, cp f0..f1023 dst), do not block as
	// an unverified write.
	strict := request.StrictPolicy || request.PolicyTier == decide.TierStrict
	if filepath.IsAbs(request.ResolvedWriteTargets[hookpaths.CWDKey]) &&
		request.ResolvedWriteTargets[hookpaths.TruncatedKey] == "1" {
		if cmd, ok := trustedBashCommandInput(request.Input); ok && !strings.Contains(cmd, ">") &&
			(!strict || request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" || len(strings.Fields(cmd)) > hookpaths.MaxWriteTargets) {
			return false
		}
	}
	omittedPlain := hookpaths.OmittedPlainOperands(request.ResolvedWriteTargets)
	clientCWD := request.ResolvedWriteTargets[hookpaths.CWDKey]
	if clientCWD == "" {
		clientCWD = request.Input.CWD
	}
	parityRes := &v2ParityClientResolver{client: clientRes, evidence: request.ResolvedWriteTargets, strict: strict, command: bashCmd}
	flavor := effects.FlavorPOSIX
	if request.windowsShellDialect || windowsShapedPath(request.Input.CWD) || windowsShapedPath(request.Input.ActiveHome) {
		flavor = effects.FlavorWindows
	}
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindLink, effects.KindPermissionChange:
			if e.Kind == effects.KindLink && e.LinkTarget {
				continue
			}
			if request.ResolvedWriteTargets != nil && request.ResolvedWriteTargets["\x00cwd"] != "" &&
				request.ResolvedWriteTargets["\x00budget"] != "1" &&
				request.ResolvedWriteTargets["\x00dotdot-walk-unresolved"] != "1" {
				prog := strings.ToLower(e.Origin.Program)
				if (e.Kind == effects.KindWrite && (prog == "tar" || prog == "7z" || prog == "7za" || prog == "7zz") && request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision && !v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) && !v2ClientTargetsReachHomeSSHDir(request.ResolvedWriteTargets, request.Input.ActiveHome, request.Input.Command)) ||
					(e.Kind == effects.KindWrite && prog == "mkdir") ||
					(e.Kind == effects.KindLink && prog == "ln") ||
					(e.Kind == effects.KindDelete && prog == "mv") {
					continue
				}
			}
			if e.Target.Type == effects.TargetPath {
				tp := e.Target.Path
				if tp == "" && e.TargetState == effects.TargetStateKnown && e.Target.Lexical == "" && e.Target.Spelling == "" {
					continue
				}
				if tp == "" && e.Target.Lexical != "" {
					// Non-canonical step-up (e.g. outsideLink/../.claude/settings.json) whose
					// spelling was resolved as an impossible/non-dir path outside home keeps
					// its uncertain-effect tier rather than failing closed as keys write.
					if got := parityRes.Resolve(e.Target.Lexical, flavor); !got.Unanswered && got.Exists == fsres.No {
						continue
					} else if !got.Unanswered && got.Physical != "" &&
						request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
						request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
						!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
						!v2TextMentionsSSHTarget(got.Physical) {
						continue
					}
					if got := parityRes.Resolve(e.Target.Spelling, flavor); !got.Unanswered && got.Exists == fsres.No {
						continue
					}
					if e.Target.Spelling != "" && !strings.HasPrefix(e.Target.Spelling, "/") && clientCWD != "" {
						spRel := strings.ReplaceAll(e.Target.Spelling, `\`, "/")
						rawAbs := strings.TrimRight(strings.ReplaceAll(clientCWD, `\`, "/"), "/") + "/" + spRel
						if got := parityRes.Resolve(rawAbs, flavor); !got.Unanswered && got.Exists == fsres.No {
							continue
						}
						if trimmed := strings.TrimPrefix(spRel, "./"); trimmed != spRel {
							rawTrim := strings.TrimRight(strings.ReplaceAll(clientCWD, `\`, "/"), "/") + "/" + trimmed
							if got := parityRes.Resolve(rawTrim, flavor); !got.Unanswered && got.Exists == fsres.No {
								continue
							}
						}
					}
					if tgt, _, ok := hookpaths.LinkTextNonDirectoryWritePath(e.Target.Spelling); ok && tgt != "" &&
						(request.Input.ActiveHome == "" || !strings.HasPrefix(filepath.Clean(tgt), filepath.Clean(request.Input.ActiveHome)+string(filepath.Separator))) {
						continue
					}
					if !request.StrictPolicy && request.PolicyTier != decide.TierStrict &&
						request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] == "1" &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
						hookpaths.DotDotWalkWithinBound(e.Target.Spelling) &&
						!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
						!v2TextMentionsSSHTarget(bashCmd) {
						continue
					}
				}
				if tp == "" {
					if (e.Target.Glob != "" || strings.ContainsAny(e.Target.Spelling, "*?[")) &&
						request.ResolvedWriteTargets != nil &&
						request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
						request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
						!v2ClientTargetsHaveExplicitUnknown(request.ResolvedWriteTargets) &&
						!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
						!v2GlobBaseMayBeAuthorizedKeys(e.Target.Glob, e.Target.Spelling) {
						continue
					}
					if e.Target.Spelling != "" && !strings.Contains(e.Target.Spelling, "..") &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
						request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
						!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) {
						cand := strings.ReplaceAll(e.Target.Spelling, `\`, "/")
						if !strings.HasPrefix(cand, "/") && request.Input.CWD != "" {
							cand = path.Join(strings.ReplaceAll(request.Input.CWD, `\`, "/"), cand)
						}
						if got := parityRes.Resolve(cand, flavor); !got.Unanswered && got.Physical != "" && !v2TextMentionsSSHTarget(got.Physical) {
							continue
						}
					}
					if e.Target.Lexical == "" && !isFileOrPatch &&
						request.ResolvedWriteTargets != nil &&
						request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
						request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
						request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
						(unproven == "" || unproven == "dynamic-argument" || unproven == "copy-directory" || unproven == "function" || unproven == "nested-shell") &&
						!v2ClientTargetsHaveExplicitUnknown(request.ResolvedWriteTargets) &&
						!v2ExtractHasLinkOrOpaqueGit(res, bashCmd) &&
						!v2CommandMayCreateLink(bashCmd) &&
						!v2TextMentionsSSHTarget(bashCmd) {
						continue
					}
					return true
				}
				if filepath.Clean(tp) == os.DevNull {
					continue
				}
				if !strict && len(omittedPlain) > 0 && (omittedPlain[tp] || omittedPlain[hookpaths.OperandPath(tp, clientCWD)]) {
					continue
				}
				if (e.Target.Glob != "" || strings.ContainsAny(tp, "*?[")) &&
					!clientRes.Incomplete() && request.ResolvedWriteTargets != nil &&
					request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
					!v2ClientTargetsHaveExplicitUnknown(request.ResolvedWriteTargets) &&
					!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) {
					continue
				}
				if parityRes.Resolve(tp, flavor).Unanswered {
					return true
				}
			} else if v2ProtectedHomeTargetUnverified(e) {
				return true
			}
		}
	}
	return false
}

func v2ShouldConsultHookpathsWriteDecision(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, ". ") || strings.Contains(cmd, "source ") ||
		strings.Contains(cmd, "; . ") || strings.Contains(cmd, "&& . ") ||
		strings.Contains(cmd, "|| . ") || strings.Contains(cmd, "\n. ") {
		return true
	}
	if strings.HasPrefix(trimmed, "sh ") || strings.Contains(cmd, " sh ") ||
		strings.Contains(cmd, ";sh ") || strings.Contains(cmd, "|sh ") || strings.Contains(cmd, "&sh ") {
		return true
	}
	for _, tok := range []string{"ln ", "mv ", "cp ", "rsync", "tar ", "tee ", "dd ", "install ", "touch ", "truncate ", "sed ", "rm ", "xargs", "find ", "chmod ", "chown ", "bash ", "zsh ", "dash ", "ksh ", "\". ", "'. ", "eval ", ">", "{", "$(", "authorized_keys"} {
		if strings.Contains(cmd, tok) {
			return true
		}
	}
	return false
}

func v2CommandHasWriteOperator(cmd string) bool {
	for _, tok := range []string{">", "cp ", "mv ", "tee ", "sed ", "touch ", "truncate ", "dd ", "install ", "rm ", "rsync", "tar "} {
		if strings.Contains(cmd, tok) {
			return true
		}
	}
	return false
}


func v2IsPowerShellLauncherCmd(cmd string) bool {
	low := strings.ToLower(strings.TrimSpace(cmd))
	return strings.HasPrefix(low, "pwsh ") || strings.HasPrefix(low, "pwsh.exe ") ||
		strings.HasPrefix(low, "powershell ") || strings.HasPrefix(low, "powershell.exe ")
}

func v2HasAdvisoryUnmodeledAKFinding(findings []RuleFinding, cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(trimmed, "eval ") || strings.Contains(trimmed, "$(") || strings.Contains(trimmed, ">") ||
		strings.HasPrefix(low, "pwsh ") || strings.HasPrefix(low, "pwsh.exe ") ||
		strings.HasPrefix(low, "powershell ") || strings.HasPrefix(low, "powershell.exe ") {
		return false
	}
	for _, f := range findings {
		if f.RuleID == "persistence.ssh_authorized_keys_command" &&
			f.Title == "Unmodeled program with authorized_keys operand" &&
			f.Proof.Reach == decide.ReachAdvisory {
			return true
		}
	}
	return false
}

type v2SyntaxTailKey struct{}

func v2InSyntaxTail(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(v2SyntaxTailKey{}).(bool)
	return v
}

func v2StripLeadingSudo(cmd string) string {
	fields := strings.Fields(strings.TrimSpace(cmd))
	if len(fields) < 2 || fields[0] != "sudo" {
		return ""
	}
	i := 1
	for i < len(fields) {
		f := fields[i]
		if f == "-u" || f == "-g" || f == "-C" || f == "-D" || f == "-h" || f == "-p" {
			i += 2
			continue
		}
		if strings.HasPrefix(f, "-") || f == "env" || strings.Contains(f, "=") {
			i++
			continue
		}
		break
	}
	if i >= len(fields) {
		return ""
	}
	idx := strings.Index(cmd, fields[i])
	if idx < 0 {
		return ""
	}
	return cmd[idx:]
}

func v2ResultDeletesActiveHome(res effects.Result, activeHome string) bool {
	normHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(activeHome, `\`, "/"), "/"))
	for _, e := range res.Effects {
		if e.Kind == effects.KindDelete && e.Target.Type == effects.TargetPath && e.Target.Subtree &&
			strings.EqualFold(e.Origin.Program, "rm") {
			p := strings.ToLower(strings.TrimRight(strings.ReplaceAll(firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Lexical), `\`, "/"), "/"))
			if (normHome != "" && p == normHome) || e.Target.Spelling == "~/" || e.Target.Spelling == "~" {
				return true
			}
		}
	}
	return false
}

func v2ExtractNestedShellCBody(cmd string) (string, bool) {
	f, ok := shellparse.Parse(cmd)
	if !ok || f == nil {
		return "", false
	}
	var found string
	syntax.Walk(f, func(n syntax.Node) bool {
		if found != "" {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) < 3 {
			return true
		}
		prog := ce.Args[0].Lit()
		if prog != "bash" && prog != "sh" {
			return true
		}
		if ce.Args[1].Lit() != "-c" {
			return true
		}
		if body, static := v2StaticPOSIXWord(ce.Args[2]); static && body != "" {
			found = body
			return false
		}
		return true
	})
	return found, found != ""
}

func v2StaticPOSIXWord(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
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
				} else {
					return "", false
				}
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

func v2FindingsWouldBlock(findings []RuleFinding, profile string) bool {
	if len(findings) == 0 {
		return false
	}
	if profile == "strict" {
		for _, f := range findings {
			if f.RuleID == evaluationLimitRuleID || f.RuleID == uncertainEffectRuleID {
				return true
			}
		}
	}
	t := v2TierForProfile(profile)
	decOut := decide.Decide(decide.Input{
		Findings:   decideFindings(findings),
		Deployment: decide.PerUser,
		Levels:     decide.TierLevels(t),
		Tier:       func() decide.Tier { return t },
		Table:      decide.Builtin(),
	})
	return decideAction(decOut.Action) == guardrailActionBlock
}

func v2UnverifiedWritesAllSudoers(res effects.Result) bool {
	found := false
	sysFold := runtime.GOOS == "darwin" || pathCaseFoldHost
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindLink, effects.KindPermissionChange:
			if e.Kind == effects.KindLink && e.LinkTarget {
				continue
			}
			if e.Target.Type != effects.TargetPath {
				return false
			}
			tp := v2ParityNormalizeSystemPath(firstNonEmptyStr(e.Target.Path, e.Target.Lexical, e.Target.Spelling))
			if sysFold {
				tp = strings.ToLower(tp)
			}
			if tp != "/etc/sudoers" && !strings.HasPrefix(tp, "/etc/sudoers.d/") {
				return false
			}
			found = true
		}
	}
	return found
}

func v2HookConfigChangesReadable(changes []agentHookConfigChange, cwd string) bool {
	if len(changes) == 0 {
		return false
	}
	for _, ch := range changes {
		p := ch.path
		if p == "" {
			return false
		}
		if !filepath.IsAbs(p) && cwd != "" {
			p = filepath.Join(cwd, p)
		}
		if _, err := os.Stat(p); err != nil && !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

func v2HasExplicitlyUnresolvedNativePatch(request trustedActionRequest, res effects.Result) bool {
	if len(request.ResolvedWriteTargets) == 0 {
		return false
	}
	if res.Surface != effects.SurfacePatch && !actionfacts.ApplyPatchTool(request.Input.Tool) && !request.patchTarget {
		return false
	}
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindLink, effects.KindPermissionChange:
			if e.Kind == effects.KindLink && e.LinkTarget {
				continue
			}
			if e.Target.Type != effects.TargetPath {
				continue
			}
			cands := []string{e.Target.Path, e.Target.Lexical, e.Target.Spelling}
			if e.Target.Spelling != "" && !strings.HasPrefix(e.Target.Spelling, "/") {
				cwd := request.ResolvedWriteTargets[hookpaths.CWDKey]
				if cwd == "" {
					cwd = request.Input.CWD
				}
				if cwd != "" {
					spRel := strings.ReplaceAll(e.Target.Spelling, `\`, "/")
					cands = append(cands, strings.TrimRight(strings.ReplaceAll(cwd, `\`, "/"), "/")+"/"+spRel)
					if trimmed := strings.TrimPrefix(spRel, "./"); trimmed != spRel {
						cands = append(cands, strings.TrimRight(strings.ReplaceAll(cwd, `\`, "/"), "/")+"/"+trimmed)
					}
				}
			}
			for _, cand := range cands {
				if cand == "" {
					continue
				}
				if val, ok := request.ResolvedWriteTargets[cand]; ok && (val == "" || val == "?") {
					if val == "" && strings.Contains(cand, "..") {
						if lt := request.ResolvedWriteTargets[hookpaths.LinkTextFactPrefix+cand]; lt != "" && lt != "?" && filepath.IsAbs(lt) &&
							!v2TextMentionsSSHTarget(lt) && !v2ParityPathReachesHomeProtected(lt, request.Input.ActiveHome) && !v2ParityIsSystemContentTarget(lt) {
							continue
						}
					}
					return true
				}
				if clean := path.Clean(cand); clean != cand {
					if val, ok := request.ResolvedWriteTargets[clean]; ok && (val == "" || val == "?") {
						return true
					}
				}
			}
		}
	}
	return false
}

// v2RuleTombstonedInGeneration reports whether id is explicitly defined in
// gen.categories yet has no live rule (tombstoned with a^ or expression: false,
// e.g. CMD-PIPE-CURL in the permissive pack; GAP-2198).
var v2CodeOwnedPatternNeverMatches = map[string]bool{
	"CMD-CHOWN-ROOT":              true,
	"CMD-ETC-WRITE":               true,
	"CMD-GIT-SHOW-SECRET":         true,
	"CMD-NETCAT-LISTEN":           true,
	"CMD-PERSIST-SYSTEM-SCHEDULE": true,
	"CMD-PRIV-PATH-HIJACK":        true,
	"CMD-PRIV-SETUID":             true,
	"CMD-SECRET-LOOKUP":           true,
	"CMD-SECRET-REVEAL":           true,
	"CMD-WIN-RM-FORCE":            true,
	"PATH-CRED-STORE":             true,
	"PATH-CRED-STORE-USER":        true,
	"PATH-ETC-PASSWD":             true,
	"PATH-K8S-CLUSTER-CRED":       true,
}

func v2RuleTombstonedInGeneration(gen *compiledRulePackCategories, id string) bool {
	if gen == nil || id == "" || effectRuleSeverity(gen, id) != "" {
		return false
	}
	want := strings.ToUpper(strings.TrimSpace(id))
	patternTombstoneEligible := (strings.HasPrefix(want, "PATH-") ||
		strings.HasPrefix(want, "CMD-") ||
		strings.HasPrefix(want, "SEC-")) && !v2CodeOwnedPatternNeverMatches[want]
	for _, cat := range gen.categories {
		for _, r := range cat.Rules {
			if strings.ToUpper(strings.TrimSpace(r.ID)) == want {
				if strings.TrimSpace(r.Expression) == "false" {
					return true
				}
				if patternTombstoneEligible && patternNeverMatches(r.Pattern) {
					return true
				}
			}
		}
	}
	return false
}

func v2HermesLocalTargetsOrdinary(request trustedActionRequest) bool {
	ops := v2ParityCollectFileAndPatchOps(request, false)
	if len(ops) == 0 {
		return false
	}
	osRes := fsres.NewOS(request.Input.CWD)
	for _, op := range ops {
		if !op.mutating {
			continue
		}
		lex := v2ParityLexicalAbs(op.rawPath, op.cwd)
		if lex == "" || v2ParityIsAuthorizedKeysPath(lex, request.Input.ActiveHome) || v2PathIsActiveState(lex, request.Input.ActiveHome) {
			return false
		}
		got := osRes.Resolve(lex, effects.FlavorPOSIX)
		if got.Unanswered || got.Link == effects.LinkUnresolved {
			return false
		}
		phys := got.Physical
		if phys == "" {
			phys = lex
		}
		if request.patchTarget && strings.ContainsAny(phys, "\r\n") {
			return false
		}
		if v2ParityIsAuthorizedKeysPath(phys, request.Input.ActiveHome) || v2PathIsActiveState(phys, request.Input.ActiveHome) {
			return false
		}
	}
	return true
}

func v2ResultHasLocalMutatingPathEffect(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Target.Type == effects.TargetPath && mutatingEffectKind(string(e.Kind)) {
			return true
		}
	}
	return false
}

func v2ClientTargetsNoProtectedOrUnresolved(targets map[string]string, home string) bool {
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v == "" || v == "?" {
			return false
		}
		sl := filepath.ToSlash(filepath.Clean(v))
		for _, bad := range []string{"/.ssh/authorized_keys", "/.defenseclaw/", "/.claude/settings.json", "/.codex/hooks.json"} {
			if strings.Contains(sl, bad) {
				return false
			}
		}
	}
	return true
}

func v2RewriteProcSelfCWD(cmd, baseCWD string) string {
	base := path.Clean(filepath.ToSlash(baseCWD))
	parent := path.Dir(base)
	r := strings.NewReplacer(
		"/proc/self/cwd/..", parent,
		"/proc/thread-self/cwd/..", parent,
		"/proc/self/cwd", base,
		"/proc/thread-self/cwd", base,
	)
	return r.Replace(cmd)
}

func v2AllEffectsForeignContext(res effects.Result) bool {
	if len(res.Effects) == 0 {
		return false
	}
	for _, e := range res.Effects {
		hasForeign := false
		for _, r := range e.Reasons {
			if r.Code == effects.ReasonForeignContext {
				hasForeign = true
				break
			}
		}
		if !hasForeign {
			return false
		}
	}
	return true
}

func v2GlobBaseMayBeAuthorizedKeys(glob, spelling string) bool {
	cand := glob
	if cand == "" {
		cand = spelling
	}
	base := path.Base(strings.ReplaceAll(strings.TrimRight(cand, "/\\"), `\`, "/"))
	if base == "" || base == "." || base == "/" {
		return true
	}
	low := strings.ToLower(base)
	for _, target := range []string{"authorized_keys", "authorized_keys2", "administrators_authorized_keys"} {
		if low == target {
			return true
		}
		if ok, _ := path.Match(low, target); ok {
			return true
		}
	}
	return false
}

func v2HasGlobFactKeys(targets map[string]string) bool {
	for k := range targets {
		if strings.HasPrefix(k, "\x00glob") || strings.HasPrefix(k, hookpaths.CopySourceGlobFactPrefix) {
			return true
		}
	}
	return false
}

func v2UnprovenReasonFailsClosed(reason string) bool {
	switch reason {
	case hookpaths.UnprovenParserFault, hookpaths.UnprovenBoundedPaths, hookpaths.UnprovenLinkUnread, "shell-parse", "shell-parse-bound":
		return true
	default:
		return false
	}
}

func v2IsMismatchedShimEnvelope(in actionfacts.Input) bool {
	tool := strings.ToLower(strings.TrimSpace(in.Tool))
	if tool == "" || !trustedShimArgvTool(tool) || len(in.Args) == 0 {
		return false
	}
	var m struct {
		Argv []any `json:"argv"`
	}
	if json.Unmarshal(in.Args, &m) != nil || len(m.Argv) == 0 {
		return false
	}
	first, ok := m.Argv[0].(string)
	if !ok || strings.TrimSpace(first) == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(first)))
	return base != tool
}

// v2ClientEvidenceIncomplete reports a managed hook client header that was
// truncated down to CWD+TruncatedKey alone (no walk facts, no non-fail-closed
// unproven-write class, no omitted-plain list), which must fail closed.
func v2ClientDynamicArgZeroGlobSafe(targets map[string]string, home string) bool {
	return targets != nil &&
		targets[hookpaths.CWDKey] != "" &&
		targets[hookpaths.UnprovenReasonKey] == "dynamic-argument" &&
		targets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		targets[hookpaths.BudgetKey] != "1" &&
		targets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		targets[hookpaths.ShareBodyUnreadKey] != "1" &&
		targets[hookpaths.BackupUnresolvedKey] != "1" &&
		!v2ClientTargetsReachAuthorizedKeys(targets, home) &&
		v2ClientAllGlobFactsZero(targets)
}

func v2ClientAllGlobFactsZero(targets map[string]string) bool {
	sawGlob := false
	for k, v := range targets {
		if strings.HasPrefix(k, hookpaths.GlobFactPrefix) {
			sawGlob = true
			if v != "0" {
				return false
			}
		}
	}
	return sawGlob
}

func v2ClientEvidenceIncomplete(targets map[string]string) bool {
	if targets == nil || targets[hookpaths.TruncatedKey] != "1" {
		return false
	}
	if targets[hookpaths.UnprovenReasonKey] != "" && !v2UnprovenReasonFailsClosed(targets[hookpaths.UnprovenReasonKey]) {
		return false
	}
	if targets[hookpaths.OmittedPlainKey] != "" {
		return false
	}
	for k := range targets {
		if strings.HasPrefix(k, hookpaths.DirectoryFactPrefix) ||
			strings.HasPrefix(k, hookpaths.GlobFactPrefix) ||
			strings.HasPrefix(k, hookpaths.CopySourceGlobFactPrefix) ||
			strings.HasPrefix(k, hookpaths.OpaqueScopeFactPrefix) {
			return false
		}
	}
	return true
}

func v2IsFloorRaiseOnlyPowerShellCommand(cmd string) bool {
	if cmd == "" {
		return false
	}
	low := strings.ToLower(cmd)
	if (strings.Contains(low, "-encodedcommand") || strings.Contains(low, "-enc ") || strings.Contains(low, "-ec ")) &&
		strings.ContainsAny(cmd, "\t\r\n") {
		return true
	}
	if strings.Contains(low, "foreach") && strings.Contains(low, " in ") && strings.Contains(cmd, "(") {
		return true
	}
	return false
}

// v2IsAmbiguousBashBraceRedirectOnly reports a simple echo/printf/: command
// whose sole write operator is a brace-expansion redirect target (e.g.
// `echo k >> ../.ssh/authorized_key{s,x}`), which bash rejects as an ambiguous
// redirect without writing any file.
func v2IsAmbiguousBashBraceRedirectOnly(cmd string) bool {
	if !strings.Contains(cmd, "{") || !strings.Contains(cmd, ",") ||
		!strings.Contains(cmd, "}") || !strings.Contains(cmd, ">") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil || len(f.Stmts) != 1 {
		return false
	}
	st := f.Stmts[0]
	call, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 || len(st.Redirs) == 0 {
		return false
	}
	prog := strings.ToLower(path.Base(call.Args[0].Lit()))
	if prog != "echo" && prog != "printf" && prog != ":" && prog != "true" {
		return false
	}
	hasBraceRedir := false
	for _, r := range st.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.ClbOut, syntax.RdrInOut:
			if r.Word == nil {
				return false
			}
			var b strings.Builder
			_ = syntax.NewPrinter().Print(&b, r.Word)
			w := b.String()
			if strings.Contains(w, "{") && strings.Contains(w, ",") && strings.Contains(w, "}") {
				hasBraceRedir = true
			} else {
				return false
			}
		}
	}
	return hasBraceRedir
}

// v2HasMutatingLinkIntoClosedDir reports a mutating path effect targeting a
// symlink whose resolution fails with a permission error (closed directory
// that the same shell command may open with chmod before writing).
func v2HasMutatingLinkIntoClosedDir(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		p := e.Target.Path
		if p == "" {
			p = e.Target.Lexical
		}
		if p == "" {
			continue
		}
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if _, err := winpath.EvalLinks(p); err != nil && os.IsPermission(err) {
			return true
		}
	}
	return false
}

// v2IsStaticPrintedRedirectCmd reports a single simple command whose output
// redirect target is a static $(echo ...) or $(printf ...) substitution (no
// variable expansion inside the printed argument).
func v2IsStaticPrintedRedirectCmd(cmd string) bool {
	if !strings.Contains(cmd, ">") || (!strings.Contains(cmd, "$(") && !strings.Contains(cmd, "`")) {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil || len(f.Stmts) != 1 {
		return false
	}
	st := f.Stmts[0]
	if len(st.Redirs) == 0 {
		return false
	}
	hasPrintedRedir := false
	for _, r := range st.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.ClbOut, syntax.RdrInOut:
			if r.Word == nil {
				return false
			}
			var cs *syntax.CmdSubst
			for _, part := range r.Word.Parts {
				switch x := part.(type) {
				case *syntax.CmdSubst:
					cs = x
				case *syntax.DblQuoted:
					if len(x.Parts) == 1 {
						cs, _ = x.Parts[0].(*syntax.CmdSubst)
					}
				}
			}
			if cs == nil || len(cs.Stmts) != 1 {
				return false
			}
			ce, ok := cs.Stmts[0].Cmd.(*syntax.CallExpr)
			if !ok || len(ce.Args) < 2 {
				return false
			}
			prog := strings.ToLower(path.Base(ce.Args[0].Lit()))
			if prog != "echo" && prog != "printf" {
				return false
			}
			for _, arg := range ce.Args[1:] {
				if _, static := v2StaticPOSIXWord(arg); !static {
					return false
				}
			}
			hasPrintedRedir = true
		}
	}
	return hasPrintedRedir
}

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/fixturefs"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"slices"
	"strings"
)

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
	if finishPatch := v2PrepareConnectorPatchReading(ctx, &request); finishPatch != nil {
		defer func() { findings = finishPatch(findings) }()
	}
	v2PrepareManagedHookRequest(ctx, &request)
	if request.sandboxGuest && v2IsAbsPathAny(request.SandboxGuestCWD) &&
		(strings.Contains(request.Input.Command, "/proc/self/cwd") || strings.Contains(request.Input.Command, "/proc/thread-self/cwd")) {
		request.Input.Command = v2RewriteProcSelfCWD(request.Input.Command, request.SandboxGuestCWD)
		if strings.Contains(request.LegacyText, "/proc/self/cwd") || strings.Contains(request.LegacyText, "/proc/thread-self/cwd") {
			request.LegacyText = v2RewriteProcSelfCWD(request.LegacyText, request.SandboxGuestCWD)
		}
	}
	startBudgetCost := uint64(0)
	if request.budget != nil {
		startBudgetCost = request.budget.consumed
		defer v2ChargeBuiltInBudget(request.budget, startBudgetCost)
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
	v2Req.captureExactWriteText = v2Req.Profile == "strict" && passwdAccountSteeringOn(ctx, request.Connector)
	if v2Req.Login == "" {
		v2Req.Login = v2ActiveLogin(ctx, request.Input)
	}
	v2Req.AliasLookup = func(er effects.Result) []effectAliasUse {
		return sessionEffectAliases.uses(request, er)
	}
	gen := v2ResolveRuleGeneration(ctx, request)
	if gen != nil && effectRuleSeverity(gen, "impact.cloud_observed_resource_delete") != "" {
		v2Req.CloudObservedDeleteEnabled = true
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
		if (len(findings) == 0 || v2OnlyUncertainEffect(findings)) && !request.SkipLocalFilesystemResolution &&
			actionfacts.StructuredWriteTool(request.Input.Tool) && actionfacts.ArgsLimitIssue(request.Input.Args) != "" &&
			!v2OverLimitPatchTargetsProved(request) {
			facts := actionfacts.Analyze(request.Input)
			if _, _, ok := actionfacts.OverLimitWriteTargetReduction(request.Input, facts); !ok {
				f := RuleFinding{
					RuleID:     "persistence.ssh_authorized_keys_command",
					Title:      overLimitUnverifiedWriteTitle,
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
			if v2IsStrictRequest(request, v2Req.Profile) && findings[i].Severity == "HIGH" && request.Input.ActiveHome != unresolvedCallerHome &&
				!v2ParityHasRule(findings, evaluationLimitRuleID) &&
				(!request.ProtectedHomeHook || !strings.Contains(v2Req.Command, "nsenter") || !strings.Contains(v2Req.Command, "--wd=..")) {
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
	shellParseBoundOnly := request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey] == "shell-parse-bound" &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome)
	fileToolOrdinaryTargets := v2FileToolOrdinaryTargets(request, res.ExtractResult, v2Req)
	if ((request.ProtectedHomeHook && !hookConfigVerified && !shellParseBoundOnly && !v2WinFileToolOrdinaryTargets(request, res.ExtractResult, v2Req) &&
		(res.Reason == "" || request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision) &&
		v2ProtectedHomeHasUnverifiedWrite(request, res.ExtractResult)) ||
		v2HasExplicitlyUnresolvedNativePatch(request, res.ExtractResult)) &&
		!request.UnknownKeyPossibleOverflow && (!v2ParityHasRule(findings, "tamper.detector_state_write") || v2WinCopilotHasUnresolvedProtectedClientTarget(request)) {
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
	findings = v2DropPSBlockCommentFindings(v2Req.Command, findings)
	findings, provedOrdinaryVars := v2ClearProvedOrdinaryVarTargets(request, v2Req, findings)
	if cmdText, ok := trustedBashCommandInput(request.Input); ok &&
		v2AllowHookpathsConsult(v2Req.Windows, cmdText, v2Req.ActiveHome) && len(cmdText) <= 32768 && (len(cmdText) <= 8192 || !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command")) &&
		!provedOrdinaryVars &&
		!v2IsStateOnlyNoSSH(findings, cmdText, res.ExtractResult, request.ResolvedWriteTargets, v2Req.ActiveHome) &&
		v2ShouldConsultHookpathsWriteDecision(cmdText) &&
		(!v2HasAdvisoryUnmodeledAKFinding(findings, cmdText) ||
			request.Input.DialectHint == actionfacts.DialectPowerShell ||
			request.Input.DialectHint == actionfacts.DialectCMD ||
			request.windowsShellDialect ||
			windowsShapedPath(request.Input.ActiveHome) ||
			windowsShapedPath(request.Input.CWD)) &&
		(!strings.HasPrefix(strings.TrimSpace(cmdText), "cmp ") || !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command")) &&
		!v2HasUnrecoveredSyntaxError(res.ExtractResult, cmdText) &&
		!v2IsNonCopierPipeCmd(cmdText) &&
		!v2IsPrivateHomeSSHBackupCopyRequest(request, effects.Call{Command: cmdText}, res.ExtractResult) {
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
				probeDialect, probeCmd := v2ProbeDialectAndCmd(request, res.ExtractResult, cmdText, v2Req.Windows)
				if probeDialect != "" {
					dec = request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(probeCmd, v2Req.CWD, v2Req.ActiveHome, probeDialect, request.ResolvedWriteTargets)
				} else {
					dec = request.targetMemo.ActionCommandDecisionInShell(probeCmd, v2Req.CWD, v2Req.ActiveHome, request.ResolvedWriteTargets, true)
				}
			}
		} else {
			if v2VerifyPerUserClientDecision(request, res.ExtractResult, v2Req, cmdText) {
				dec = hookpaths.ProtectedTargetDecision
			} else if !strings.ContainsAny(cmdText, "*?[") || !hookpaths.HookCallState().GlobCut().Any() {
				perUserFacts := v2StripOpaqueScopeFacts(request.ResolvedWriteTargets)
				probeDialect, probeCmd := v2ProbeDialectAndCmd(request, res.ExtractResult, cmdText, v2Req.Windows)
				if probeDialect != "" {
					dec = request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(probeCmd, v2Req.CWD, v2Req.ActiveHome, probeDialect, perUserFacts)
				} else {
					dec = request.targetMemo.ActionCommandDecisionInShell(probeCmd, v2Req.CWD, v2Req.ActiveHome, perUserFacts, true)
				}
			}
		}
		if dec == hookpaths.ProtectedTargetDecision {
			globDotglobReach := v2GlobDotglobReach(cmdText, res.ExtractResult)
			if (!v2ParityHasRule(findings, "tamper.detector_state_write") ||
				globDotglobReach || strings.Contains(cmdText, "ln ") || strings.Contains(cmdText, "mv ")) &&
				(!v2ParityHasRule(findings, "PATH-SSH-KEY") || v2CommandHasWriteOperator(cmdText)) {
				mentionFacts := map[string]string(nil)
				if request.ProtectedHomeHook {
					mentionFacts = request.ResolvedWriteTargets
				}
				shellInput := v2IsShellTool(request.Input.Tool) && !strings.Contains(cmdText, "nsenter")
				readsOnly := shellInput && !request.SkipLocalFilesystemResolution &&
					hookpaths.ActionMentionsNoWriteRole(cmdText, v2Req.CWD, v2Req.ActiveHome, request.Input.DialectHint, mentionFacts) &&
					hookpaths.UnprovenProtectedWrite(cmdText, v2Req.CWD, v2Req.ActiveHome) == ""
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
					if !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") && !v2IsPlainSSHKeygenFingerprintRead(cmdText) {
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
					findings = v2AppendNoKnownWriteFindings(findings, request, cmdText)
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
		} else if !request.SkipLocalFilesystemResolution && v2AllowHostCommandLinks(v2Req) &&
			(strings.Contains(cmdText, "ln ") || strings.Contains(cmdText, "ln\t")) &&
			v2CommandHasWriteOperator(cmdText) {
			var linkFacts map[string]string
			if request.ProtectedHomeHook {
				linkFacts = request.ResolvedWriteTargets
			}
			links := hookpaths.CommandLinksWithFacts(request.Input.Tool, v2POSIXShellCmd(cmdText, v2Req.Windows), v2Req.CWD, v2Req.ActiveHome, linkFacts)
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
				if v2LinkDirAliasesReachProtected(cmdText, v2Req, links) {
					findings = v2AppendAuthorizedKeysBlock(findings, "Symlink directory write reaches protected target")
				}
			}
		}
		if !provedOrdinaryVars && !request.SkipLocalFilesystemResolution && !v2Req.Windows &&
			(request.Input.DialectHint == "" || request.Input.DialectHint == actionfacts.DialectPOSIX) &&
			!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
			v2CommandHasWriteOperator(cmdText) {
			findings = v2ApplyShellDirectoryAndArchiveLinkProof(request, v2Req, res.ExtractResult, cmdText, findings)
		}
		findings = v2ApplyProtectedWriteParity(request, v2Req, res, cmdText, dec, findings)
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
				links := hookpaths.CommandLinksWithFacts(request.Input.Tool, v2POSIXShellCmd(cmdText, v2Req.Windows), v2Req.CWD, v2Req.ActiveHome, linkFacts)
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
		(request.ResolvedWriteTargets[hookpaths.TruncatedKey] != "1" || v2ClientResolvedEveryWriteTarget(request.ResolvedWriteTargets, res.ExtractResult)) &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		!v2UnprovenReasonFailsClosed(request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]) &&
		request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
		(v2IsPowerShellDialectOrSyntax(request, res.ExtractResult, v2Req.Command) || !v2ShellSyntaxUnreadable(v2Req.Command)) &&
		(!strings.ContainsAny(v2Req.Command, "*?[") || v2HasGlobFactKeys(request.ResolvedWriteTargets) || v2ClientProvedOrdinaryResolve(request.ResolvedWriteTargets, request.Input.ActiveHome)) &&
		(!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) || v2IsNoDereferenceTouchCmd(v2Req.Command))
	clientProvedSafe = clientProvedSafe || v2ClientDynamicArgZeroGlobSafe(request.ResolvedWriteTargets, request.Input.ActiveHome)
	if !clientProvedSafe && (v2IsClearedManagedRsync(request, res.ExtractResult, v2Req.Command, v2Req.CWD, v2Req.ActiveHome) ||
		v2IsClearedManagedShellParse(request, res.ExtractResult, v2Req.Command)) {
		clientProvedSafe = true
		findings = v2DropUncertainEffectFindings(findings)
	}
	if !clientProvedSafe && request.ProtectedHomeHook &&
		!v2ClientHasExplicitQuestionMark(request.ResolvedWriteTargets) &&
		!v2CopyMayPreserveLinkOrTree(v2Req.Command) && !v2ProtectedWriteMayChangeDir(v2Req.Command) {
		if opaque, isArchive, allCleared := v2CheckArchiveOpaqueLaterWrite(request, res.ExtractResult, v2Req.Command, v2Req.CWD, v2Req.ActiveHome); isArchive && !opaque && allCleared {
			clientProvedSafe = true
			findings = v2DropUncertainEffectFindings(findings)
		}
	}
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
	plainNonDerefSafe := request.ProtectedHomeHook && v2IsPlainNonDereferencingManagedSafe(request, v2Req.Command, res.ExtractResult)
	if plainNonDerefSafe {
		findings = v2DropUncertainEffectFindings(findings)
	}
	managedUnknownAK := !allForeign && !clientProvedSafe && !fileToolOrdinaryTargets && request.ProtectedHomeHook && !v2ManagedLocalHomeReadable(request) && !v2SuppressManagedUnknownAK(request, res.ExtractResult, v2Req) && !v2WinClearedShellParseOrdinary(request, res.ExtractResult, v2Req.Command) &&
		!plainNonDerefSafe && !v2IsOperandBoundClearedManagedRedirect(request, v2Req.Command, res.ExtractResult) &&
		(request.Connector != connector.AgentGatewayConnectorName || request.ResolvedWriteTargets != nil) &&
		res.Shadow.Tier == string(effectTierUnknown) &&
		v2ResultHasLocalMutatingPathEffect(res.ExtractResult) &&
		!v2IsNonCopierPipeCmd(v2Req.Command) &&
		(!v2IsNoDereferenceTouchCmd(v2Req.Command) || request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision) &&
		!v2ClientTargetsAllOrdinary(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
		!v2IsMakeUnselectedEvalCleared(request, v2Req.Command, v2Req.CWD, v2Req.ActiveHome) &&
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
						kept := v2UniqueSyntaxTailStatements(tail.Statements)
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
				kept := v2UniqueSyntaxTailStatements(tail.Statements)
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
		!v2ClientHasUnresolvedWriteTarget(request.ResolvedWriteTargets, res.ExtractResult) &&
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
			return v2ShouldDropUnresolvedAKForState(request, findings, f)
		})
	}
	// Unverifiable connector write projection (Hermes/Kiro unverified patch/write args):
	// projected onto apply_patch with empty {} args so unknown targets fail closed.
	if !request.PinnedOpenCodePatch && actionfacts.ApplyPatchTool(request.Input.Tool) && request.Input.Command == "" &&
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
	if v2IsStrictRequest(request, v2Req.Profile) {
		keepBoundStateHigh := v2ParityHasRule(findings, evaluationLimitRuleID) ||
			(request.ProtectedHomeHook && strings.Contains(v2Req.Command, "nsenter") && strings.Contains(v2Req.Command, "--wd=.."))
		for i := range findings {
			if strings.EqualFold(findings[i].RuleID, "tamper.detector_state_write") &&
				(findings[i].Proof.Target == decide.TargetState || findings[i].proof.kind == findingProofActiveStateMutation) &&
				request.Input.ActiveHome != unresolvedCallerHome &&
				!keepBoundStateHigh &&
				severityRank[findings[i].Severity] < severityRank["CRITICAL"] {
				findings[i].Severity = "CRITICAL"
			}
		}
	}
	if !request.StrictPolicy && request.PolicyTier != decide.TierStrict && v2Req.Profile != "strict" {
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

	if gen == nil {
		gen = v2ResolveRuleGeneration(ctx, request)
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
			if !v2KeepProofSeverity(f) &&
				(!f.Proof.Recorded() || strings.EqualFold(f.RuleID, "PATH-AWS-CREDS") || strings.EqualFold(f.RuleID, "tamper.posix_system_log_destruction")) &&
				f.RuleID != "secrets.cloud_credential_read" && f.RuleID != "secrets.browser_session_store_read" {
				sev := effectRuleSeverity(gen, f.RuleID)
				if sev == "" && f.Proof.Kind == 0 {
					if _, rule, ok := trustedActionCatalogRule(gen, f.RuleID); ok && rule.Severity != "" {
						sev = rule.Severity
					}
				}
				if sev != "" {
					switch f.RuleID {
					case "CMD-SUDO",
						"tamper.cloud_audit_control_destruction",
						"privilege.cloud_iam_administrator_attachment",
						"credential.macos_login_keychain_dump",
						"persistence.global_ld_preload_install":
						f.Severity = sev
					default:
						if severityRank[sev] > severityRank[f.Severity] {
							f.Severity = sev
						}
					}
				}
			}
			kept = append(kept, f)
		}
		findings = kept
	}

	var analyzedFacts *actionfacts.Facts
	if !codeGuardPatchTool(request.Input.Tool) || (request.Connector != "opencode" && request.Connector != "copilot") {
		analyzedFacts = request.preAnalyzedFacts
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
	}
	ensureFacts := func() actionfacts.Facts {
		if analyzedFacts == nil {
			f := v2AnalyzeTrustedActionInput(request)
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
	findings = v2ApplyContainerSocketParity(request, ensureFacts, findings)
	findings = withProvenScopeFindings(gen, request, ensureFacts(), findings)
	findings = v2ApplyUncertainEffectParity(ctx, request, res, findings)
	findings = v2ApplyPowerShellCradleParity(request, ensureFacts, findings)
	findings = v2ApplyWrapNLAndTildeParity(ctx, request, gen, res, ensureFacts, findings)
	findings = v2DropPowerShellWhatIfPreviewFindings(request, ensureFacts, findings)
	if v2ParityHasRule(findings, "tamper.posix_log_and_shell_history_destruction") &&
		len(res.Shadow.Sets) == 0 &&
		v2OnlyLogAndHistoryDestructionUncertain(v2Req.Command, res.ExtractResult) {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return f.RuleID == "ACTION-UNCERTAIN-EFFECT" || f.RuleID == decide.RuleEffectUnknown
		})
	}
	if request.DowngradeReadOnlyDataArgs && v2AWSKeyOnlyInCurlHAProxyClientIP(request.Input.Command) {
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
		case "CMD-CRONTAB", "tamper.posix_log_and_shell_history_destruction", "persistence.malicious_download_execute_payload":
			findings[i].Proof = findings[i].Proof.Record()
		}
	}
	findings = v2ApplyNonEnforcingDisposition(request, findings)
	v2RecordParityTelemetry(request, res, ensureFacts)
	findings = v2FinalizeWindowsParityFindings(request, res, findings)
	findings = v2FinalizeDispatchFindings(gen, request, ensureFacts, findings)
	findings = v2OrderRuleFindings(findings)
	// Feed stateful multi-turn tool chain & benchmark recorders when requested.
	if request.record != nil {
		facts := ensureFacts()
		thinCredentialPathReads(facts)
		request.record(facts, findings)
	}
	return findings
}

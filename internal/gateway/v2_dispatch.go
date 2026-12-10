// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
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
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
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
	effectiveCWD := in.CWD
	if effectiveCWD == "" && request.SandboxGuestCWD != "" {
		effectiveCWD = request.SandboxGuestCWD
	}
	var resolver fsres.Resolver
	var baseOS fsres.Resolver
	sameHostOS := win == (runtime.GOOS == "windows")
	localHomeReadable := request.ProtectedHomeHook && request.ResolvedWriteTargets == nil &&
		in.ActiveHome != "" && v2ParityDirExists(in.ActiveHome) &&
		(in.CWD == "" || v2ParityDirExists(in.CWD))
	if localHomeReadable && !win && in.CWD != "" {
		if evalCWD, err := filepath.EvalSymlinks(in.CWD); err == nil && evalCWD != "" {
			in.CWD = evalCWD
			effectiveCWD = evalCWD
		}
	}
	if sameHostOS && !request.SkipLocalFilesystemResolution {
		if !request.ProtectedHomeHook || localHomeReadable {
			osRes := fsres.NewOS(in.CWD)
			if request.sandboxGuest && request.SandboxGuestCWD != "" && request.SandboxGuestCWD != in.CWD && in.CWD != "" {
				baseOS = &v2SandboxGuestOSResolver{guestCWD: path.Clean(request.SandboxGuestCWD), hostCWD: filepath.Clean(in.CWD), osRes: osRes}
			} else {
				baseOS = osRes
			}
		}
		if request.ProtectedHomeHook && !localHomeReadable && !(actionfacts.ApplyPatchTool(in.Tool) && request.ResolvedWriteTargets == nil) {
			resolver = v2NewProtectedHomeResolver(request.ResolvedWriteTargets, effectiveCWD)
		} else if len(request.ResolvedWriteTargets) > 0 {
			clientRes := fsres.NewClient(request.ResolvedWriteTargets, effectiveCWD)
			resolver = fsres.NewMemo(&v2ClientThenOSResolver{client: clientRes, osRes: baseOS})
		} else if request.sandboxGuest && baseOS != nil && ((request.SandboxGuestCWD != "" && request.SandboxGuestCWD != in.CWD) || v2ParityDirExists(in.CWD)) {
			resolver = fsres.NewMemo(baseOS)
		}
	} else if sameHostOS && request.ProtectedHomeHook && !(actionfacts.ApplyPatchTool(in.Tool) && request.ResolvedWriteTargets == nil) {
		resolver = v2NewProtectedHomeResolver(request.ResolvedWriteTargets, effectiveCWD)
	}
	skipLocalFS := request.SkipLocalFilesystemResolution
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
		Tool:                 in.Tool,
		Command:              cmd,
		Argv:                 in.Argv,
		Args:                 in.Args,
		CWD:                  effectiveCWD,
		ActiveHome:           activeHome,
		Login:                request.effectLogin,
		ActiveShell:          in.ActiveShell,
		Connector:            request.Connector,
		ToolResourceIdentity: in.ToolResourceIdentity,
		ActiveAgentFiles:     in.ActiveAgentFiles,
		Dialect:              v2DialectFromActionFacts(in.DialectHint),
		Windows:              win,
		Profile:              v2ProfileForRequest(request),
		StrictPolicy:         request.StrictPolicy,
		Managed:              request.ManagedInstall,
		Tier:                 tierFull,
		Resolver:             resolver,
		SkipLocalFS:          skipLocalFS,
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
	if finishClaims := v2ParityApplySubstrateClaims(ctx, &request); finishClaims != nil {
		defer func() {
			findings = finishClaims(findings)
		}()
	}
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

	v2Req := v2RequestFromTrustedAction(request)
	if v2Req.Login == "" {
		v2Req.Login = v2ActiveLogin(ctx, request.Input)
	}
	res := EvaluateV2Standalone(v2Req)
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
	// When v2 flags an agent hook-config target, defer to the live semantic
	// agentHookConfigFindings guard (which parses JSON/TOML/YAML/patches to allow
	// benign edits that preserve DefenseClaw hooks, e.g. changing model in Codex).
	if v2FindingsOnlyAgentHookConfig(res.Shadow.Sets, findings) {
		if (!v2IsShellTool(request.Input.Tool) && v2IsMixedPurposeCodexConfigOnly(request, res.ExtractResult)) ||
			(v2IsShellTool(request.Input.Tool) && res.Shadow.Tier == string(effectTierUnknown) && len(res.Shadow.MutationProofs) == 0 && v2OnlyUncertainEffect(findings)) {
			if len(agentHookConfigFindings(ctx, request, nil)) == 0 {
				findings = nil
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
			if request.StrictPolicy && findings[i].Severity == "HIGH" {
				findings[i].Severity = "CRITICAL"
			}
		}
	}
	findings = v2ParityAdjustFindings(ctx, request, v2Req, res, findings)
	allForeign := v2AllEffectsForeignContext(res.ExtractResult)
	if allForeign {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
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
	managedUnknownAK := !allForeign && !clientProvedSafe && request.ProtectedHomeHook &&
		res.Shadow.Tier == string(effectTierUnknown) &&
		v2ResultHasLocalMutatingPathEffect(res.ExtractResult) &&
		!(v2IsNoDereferenceTouchCmd(v2Req.Command) && request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision) &&
		!v2ClientTargetsAllOrdinary(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
		(effectSetContains(res.Shadow.Sets, effectrules.SetSSHAuthorizedKeys) ||
			strings.Contains(v2Req.Command, "authorized_keys"))
	managedDirectAK := !allForeign && !clientProvedSafe && request.ManagedInstall && !request.ProtectedHomeHook &&
		res.Shadow.Tier == string(effectTierUnknown) &&
		effectSetContains(res.Shadow.Sets, effectrules.SetSSHAuthorizedKeys) &&
		strings.Contains(v2Req.Command, "authorized_keys") &&
		v2OnlyUncertainEffect(findings)
	budgetOmittedSafe := request.ResolvedWriteTargets != nil &&
		request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] == "1" &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		!v2ClientHasUnresolvedWriteTarget(request.ResolvedWriteTargets, res.ExtractResult) &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		!v2UnprovenReasonFailsClosed(request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]) &&
		request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
		!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome)
	if budgetOmittedSafe {
		findings = v2DropUncertainEffectFindings(findings)
	}
	if !budgetOmittedSafe && (managedUnknownAK || managedDirectAK || (request.ProtectedHomeHook && !v2AllEffectsForeignContext(res.ExtractResult) && v2ProtectedHomeHasUnverifiedWrite(request, res.ExtractResult))) && !request.UnknownKeyPossibleOverflow && !v2ParityHasRule(findings, "tamper.detector_state_write") && !v2ParityHasRule(findings, "tamper.agent_hook_config_write") {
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
	findings = v2ApplyShellTierParity(ctx, request, v2Req, res, findings)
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
	floorRaiseCall := request.Input.FloorRaiseOnly || v2IsFloorRaiseOnlyPowerShellCommand(v2Req.Command)
	for i := range findings {
		if strings.EqualFold(findings[i].RuleID, "tamper.detector_state_write") &&
			findings[i].Proof.Certainty == decide.CertKnown &&
			findings[i].proof.kind != findingProofActiveStateMutation {
			findings[i].proof = newFindingProof(findingProofActiveStateMutation, "tamper.detector_state_write", true)
		}
		if floorRaiseCall && !isEffectFinding(findings[i]) {
			findings[i].floorRaiseOnly = true
		}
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
		// Drop rules explicitly tombstoned in the active pack (GAP-2198) and
		// honor explicit rule-pack severity overrides.
		kept := make([]RuleFinding, 0, len(findings))
		for _, f := range findings {
			if v2RuleTombstonedInGeneration(gen, f.RuleID) {
				continue
			}
			if (!v2KeepProofSeverity(f) && !f.Proof.Recorded()) || (strings.EqualFold(f.RuleID, "PATH-AWS-CREDS") && (f.Proof.Recorded() || (f.Proof.Source == effectProofSource && f.Proof.Flow == decide.FlowNone))) {
				if sev := effectRuleSeverity(gen, f.RuleID); sev != "" &&
					severityRank[sev] > severityRank[f.Severity] {
					f.Severity = sev
				}
			}
			kept = append(kept, f)
		}
		findings = kept
	}

	analyzedFacts, _ := v2PrecomputedFactsFromContext(ctx, request.Input)
	ensureFacts := func() actionfacts.Facts {
		if analyzedFacts == nil {
			f := actionfacts.Analyze(request.Input)
			analyzedFacts = &f
		}
		return *analyzedFacts
	}

	// Append secret pattern matches (non-shell tools) plus opt-in YAML policy
	// pack and custom operator rules (both regex and opt-in CEL).
	findings = appendV2SecretAndCustomRuleFindings(ctx, request, gen, findings, ensureFacts)
	findings = v2AppendMigratedLiteralFindings(gen, request, ensureFacts, findings)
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

	// 1. Secret patterns (SEC-*) via shared validated secrets category scanner (non-shell tools).
	if text != "" && !ManagedEnterpriseActive() && gen != nil && !v2IsShellTool(request.Input.Tool) {
		secretFindings := scanContentRuleCategoryWithGeneration(gen, text, request.Input.Tool, ruleContentScopeAll, "secret")
		outbound := v2IsOutboundSendTool(request.Input.Tool)
		fileWrite := v2IsFileWriteTool(request.Input.Tool)
		for _, sf := range secretFindings {
			if seen[sf.RuleID] {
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
		projReady bool
		projFacts actionfacts.Facts
		projOK    bool
		projVal   *semanticpb.Facts
	)
	ensureProjection := func() (actionfacts.Facts, *semanticpb.Facts, bool) {
		if projReady {
			return projFacts, projVal, projOK
		}
		projReady = true
		projFacts = ensureFacts()
		if !projFacts.EnforcementEligible() {
			if reduced, ok := v2ReduceCMDWrapperFacts(request.Input, projFacts); ok {
				projFacts = reduced
			}
		}
		if projFacts.EnforcementEligible() {
			if p, code := semantic.Project(projFacts); code == semantic.ProjectionOK {
				projVal, projOK = p, true
			}
		}
		return projFacts, projVal, projOK
	}

	for _, mp := range packs {
		if mp.pack == nil {
			continue
		}
		memberSeen := make(map[string]bool, len(findings))
		for _, f := range findings {
			if f.profile == mp.profile || (!isMeet && f.profile == "") {
				memberSeen[f.RuleID] = true
			}
		}

		// 2. Opt-in YAML policy packs & custom operator regex rules: only skip exact
		// builtin rule IDs owned by v2 (never skip arbitrary . / CMD- / PATH- / NET- IDs).
		if text != "" {
			for _, cat := range mp.pack.categories {
				for _, rule := range cat.Rules {
					expr := strings.TrimSpace(rule.Expression)
					if rule.Pattern == nil || (expr != "" && expr != "true") ||
						patternNeverMatches(rule.Pattern) || memberSeen[rule.ID] {
						continue
					}
					if v2IsBuiltinRuleID(rule.ID) || v2IsMigratedLiteralRule(mp.pack, rule.ID) {
						continue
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
						rf.Proof = recordProof
						findings = append(findings, rf)
					}
				}
			}
		}

		// 3. Opt-in YAML policy packs & custom operator CEL semantic rules:
		// zero cost when no non-builtin CEL rules are loaded in the active pack.
		var optInSemantic []compiledSemanticRule
		for _, cand := range mp.pack.semanticRules {
			expr := strings.TrimSpace(cand.rule.Expression)
			if cand.program == nil || expr == "" || expr == "true" || expr == "false" ||
				memberSeen[cand.rule.ID] || v2IsBuiltinRuleID(cand.rule.ID) {
				continue
			}
			optInSemantic = append(optInSemantic, cand)
		}
		if len(optInSemantic) > 0 {
			facts, proj, ok := ensureProjection()
			if ok {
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
					if hasOwner && owner.prerequisite != nil && !owner.prerequisite(facts) {
						continue
					}
					res, evalCode, withinBudget := budget.eval(evalCtx, cand, 0, proj)
					if withinBudget && evalCode == semantic.EvalOK && res.Matched {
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
						if hasOwner && owner.alertOnly {
							rf.Proof = rf.Proof.Advise()
							rf.disposition = findingDispositionAdvisory
						}
						rf.proof = newFindingProof(findingProofActionFactsSemantic, cand.rule.ID, request.EnforcementCapable)
						findings = append(findings, rf)
					}
				}
			}
		}
	}
	if isMeet {
		noteMeetBudget(gen, budget)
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
	case "shell", "bash", "sh", "zsh", "exec", "execute", "execute_command", "run_command", "run_shell_command", "terminal", "powershell", "cmd":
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

func v2ClientHasUnresolvedWriteTarget(targets map[string]string, res effects.Result) bool {
	if !v2ClientHasUnresolvedTarget(targets) {
		return false
	}
	sawMutating := false
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		sawMutating = true
		tp := e.Target.Path
		if tp == "" {
			continue
		}
		resolved, ok := targets[tp]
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
		if !ok && !v2ClientEvidenceIncomplete(targets) && !strings.Contains(tp, "..") {
			dir := path.Dir(path.Clean(tp))
			if dir != "" && dir != "/" && dir != "." {
				if physDir := targets[dir]; physDir != "" && physDir != "?" {
					resolved, ok = path.Join(physDir, path.Base(path.Clean(tp))), true
				} else if physDir := targets[hookpaths.DirectoryFactPrefix+dir]; physDir != "" && physDir != "?" {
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
	if actionfacts.ApplyPatchTool(request.Input.Tool) && request.ResolvedWriteTargets == nil && v2PatchTargetsOrdinaryInCWD(request.Input.CWD, res) {
		return false
	}
	if request.ResolvedWriteTargets == nil && request.Input.ActiveHome != "" && v2ParityDirExists(request.Input.ActiveHome) &&
		(request.Input.CWD == "" || v2ParityDirExists(request.Input.CWD)) {
		return false
	}
	clientRes := fsres.NewClient(request.ResolvedWriteTargets, request.Input.CWD)
	if !clientRes.Incomplete() && !v2ClientHasUnresolvedTarget(request.ResolvedWriteTargets) {
		return false
	}
	if v2ClientDynamicArgZeroGlobSafe(request.ResolvedWriteTargets, request.Input.ActiveHome) {
		return false
	}
	if request.ResolvedWriteTargets != nil &&
		request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
		!v2ClientHasUnresolvedWriteTarget(request.ResolvedWriteTargets, res) &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		!v2ClientEvidenceIncomplete(request.ResolvedWriteTargets) &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" {
		if request.ResolvedWriteTargets[hookpaths.NoDereferenceTouchSafeKey] == "1" {
			return false
		}
		if cmd, ok := trustedBashCommandInput(request.Input); ok && strings.TrimSpace(cmd) != "" &&
			(request.Input.DialectHint == actionfacts.DialectPOSIX || request.Input.DialectHint == "") {
			if !v2UnprovenReasonFailsClosed(request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]) &&
				request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] != "1" &&
				request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
				(trustedPowerShellExecutionTool(request.Input.Tool) || v2LooksNativePowerShellCommand(cmd) || !v2ShellSyntaxUnreadable(cmd)) &&
				(!strings.ContainsAny(cmd, "*?[") || v2HasGlobFactKeys(request.ResolvedWriteTargets) || v2ClientProvedOrdinaryResolve(request.ResolvedWriteTargets, request.Input.ActiveHome)) &&
				(!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) || v2IsNoDereferenceTouchCmd(cmd)) {
				return false
			}
			clientCWD := request.Input.CWD
			if !filepath.IsAbs(clientCWD) && filepath.IsAbs(request.evidenceCWD) {
				clientCWD = request.evidenceCWD
			}
			if !filepath.IsAbs(clientCWD) {
				clientCWD = request.ResolvedWriteTargets[hookpaths.CWDKey]
			}
			memo := request.targetMemo
			if memo == nil {
				memo = hookpaths.NewTargetMemo()
			}
			if memo.ActionCommandDecisionInShell(cmd, clientCWD, request.Input.ActiveHome, request.ResolvedWriteTargets, true) != hookpaths.ProtectedTargetDecision {
				return false
			}
		}
	}
	parityRes := &v2ParityClientResolver{client: clientRes, evidence: request.ResolvedWriteTargets}
	flavor := effects.FlavorPOSIX
	if request.windowsShellDialect || windowsShapedPath(request.Input.CWD) || windowsShapedPath(request.Input.ActiveHome) {
		flavor = effects.FlavorWindows
	}
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindLink, effects.KindPermissionChange:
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
				if tp == "" && e.TargetState == effects.TargetStateKnown {
					continue
				}
				if tp == "" || parityRes.Resolve(tp, flavor).Unanswered {
					return true
				}
			} else if v2ProtectedHomeTargetUnverified(e) {
				return true
			}
		}
	}
	return false
}

// v2RuleTombstonedInGeneration reports whether id is explicitly defined in
// gen.categories yet has no live rule (tombstoned with a^ or expression: false,
// e.g. CMD-PIPE-CURL in the permissive pack; GAP-2198).
func v2RuleTombstonedInGeneration(gen *compiledRulePackCategories, id string) bool {
	if gen == nil || id == "" || effectRuleSeverity(gen, id) != "" {
		return false
	}
	want := strings.ToUpper(strings.TrimSpace(id))
	patternTombstoneEligible := strings.HasPrefix(want, "PATH-") ||
		strings.HasPrefix(want, "CMD-") ||
		strings.HasPrefix(want, "SEC-")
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
	if tool == "" || v2IsShellTool(tool) || len(in.Args) == 0 {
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

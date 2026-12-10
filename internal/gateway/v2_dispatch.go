// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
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
	if sameHostOS && !request.SkipLocalFilesystemResolution {
		if !request.ProtectedHomeHook {
			osRes := fsres.NewOS(in.CWD)
			if request.sandboxGuest && request.SandboxGuestCWD != "" && request.SandboxGuestCWD != in.CWD && in.CWD != "" {
				baseOS = &v2SandboxGuestOSResolver{guestCWD: path.Clean(request.SandboxGuestCWD), hostCWD: filepath.Clean(in.CWD), osRes: osRes}
			} else {
				baseOS = osRes
			}
		}
		if request.ProtectedHomeHook && !(actionfacts.ApplyPatchTool(in.Tool) && request.ResolvedWriteTargets == nil) {
			bashCmd, _ := trustedBashCommandInput(in)
			resolver = v2NewProtectedHomeResolver(request.ResolvedWriteTargets, effectiveCWD, bashCmd)
		} else if len(request.ResolvedWriteTargets) > 0 {
			clientRes := fsres.NewClient(request.ResolvedWriteTargets, effectiveCWD)
			resolver = fsres.NewMemo(&v2ClientThenOSResolver{client: clientRes, osRes: baseOS})
		} else if request.sandboxGuest && baseOS != nil && ((request.SandboxGuestCWD != "" && request.SandboxGuestCWD != in.CWD) || v2ParityDirExists(in.CWD)) {
			resolver = fsres.NewMemo(baseOS)
		}
	} else if sameHostOS && request.ProtectedHomeHook && !(actionfacts.ApplyPatchTool(in.Tool) && request.ResolvedWriteTargets == nil) &&
		!(strings.EqualFold(request.Connector, "hermes") && request.ResolvedWriteTargets == nil && !request.SkipLocalFilesystemResolution && v2ParityDirExists(effectiveCWD) && v2HermesLocalTargetsOrdinary(request)) {
		bashCmd, _ := trustedBashCommandInput(in)
		resolver = v2NewProtectedHomeResolver(request.ResolvedWriteTargets, effectiveCWD, bashCmd)
	}
	skipLocalFS := request.SkipLocalFilesystemResolution
	if request.sandboxGuest && request.SandboxGuestCWD != "" {
		if in.CWD == "" {
			skipLocalFS = skipLocalFS || !v2ParityDirExists(effectiveCWD)
		} else if in.CWD == request.SandboxGuestCWD && !v2ParityDirExists(in.CWD) {
			skipLocalFS = true
		}
	}
	return V2EvalRequest{
		Tool:                 in.Tool,
		Command:              in.Command,
		Argv:                 in.Argv,
		Args:                 in.Args,
		CWD:                  effectiveCWD,
		ActiveHome:           in.ActiveHome,
		ActiveShell:          in.ActiveShell,
		Connector:            request.Connector,
		ToolResourceIdentity: in.ToolResourceIdentity,
		ActiveAgentFiles:     in.ActiveAgentFiles,
		Dialect:              v2DialectFromActionFacts(in.DialectHint),
		Windows:              win,
		Profile:              v2ProfileForRequest(request),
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
	return v2DispatchWithParity(ctx, request, v2DispatchTrustedActionCore)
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
	// When v2 flags an agent hook-config target on a native file/patch tool,
	// defer to the live semantic agentHookConfigFindings guard (which parses
	// JSON/TOML/YAML/patches to allow benign edits that preserve DefenseClaw
	// hooks and emits tamper.agent_hook_config_disable when hooks are removed).
	hookConfigVerified := false
	if !v2IsShellTool(request.Input.Tool) && request.EnforcementCapable && snapshotRulePackGenerationFor(ctx, request.Connector) != nil {
		if v2FindingsOnlyAgentHookConfig(res.Shadow.Sets, findings) {
			changes, nativeHC := agentHookConfigFileChanges(request.Input.Tool, request.Input.Args)
			if isSandboxHookRequest(ctx) || (!request.SkipLocalFilesystemResolution && nativeHC && (!request.ProtectedHomeHook || v2HookConfigChangesReadable(changes, request.Input.CWD))) {
				findings = agentHookConfigFindings(ctx, request, nil)
				hookConfigVerified = len(findings) == 0
			} else if strings.EqualFold(request.Input.Tool, "NotebookEdit") && !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
				findings = agentHookConfigFindings(ctx, request, nil)
				hookConfigVerified = len(findings) == 0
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
	}
	for i := range findings {
		switch findings[i].RuleID {
		case decide.RuleAuthorizedKeysWrite:
			findings[i].RuleID = "persistence.ssh_authorized_keys_command"
			findings[i].proof.ruleID = "persistence.ssh_authorized_keys_command"
		case "TAMPER.DETECTOR_STATE_WRITE":
			findings[i].RuleID = "tamper.detector_state_write"
			findings[i].proof.ruleID = "tamper.detector_state_write"
		}
	}
	findings = v2ParityAdjustFindings(ctx, request, v2Req, res, findings)
	// Managed ProtectedHomeHook without hook-client write-target evidence:
	// a mutating path effect cannot be verified against user-home symlinks, so fail closed.
	clientBudgetOnly := request.ResolvedWriteTargets[hookpaths.BudgetKey] == "1" &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
		!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome)
	if ((request.ProtectedHomeHook && !hookConfigVerified && !clientBudgetOnly && v2ProtectedHomeHasUnverifiedWrite(request, res.ExtractResult)) ||
		v2HasExplicitlyUnresolvedNativePatch(request, res.ExtractResult)) &&
		!request.UnknownKeyPossibleOverflow && !v2ParityHasRule(findings, "tamper.detector_state_write") {
		ruleID := "persistence.ssh_authorized_keys_command"
		title := unreadWriteTargetTitle
		target := decide.TargetAuthorizedKeys
		if v2UnverifiedWritesAllSudoers(res.ExtractResult) {
			ruleID = "PATH-ETC-SUDOERS"
			title = "Sudoers configuration modification"
			target = decide.TargetOther
		}
		f := RuleFinding{
			RuleID:     ruleID,
			Title:      title,
			Severity:   "CRITICAL",
			Confidence: 1,
			Proof: decide.Proof{
				Kind:      decide.KindWrite,
				Target:    target,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}
	findings = v2ApplyShellTierParity(ctx, request, v2Req, res, findings)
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
	if request.StrictPolicy || request.PolicyTier == decide.TierStrict {
		for i := range findings {
			if strings.EqualFold(findings[i].RuleID, "tamper.detector_state_write") &&
				findings[i].Proof.Target == decide.TargetState &&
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

	// Respect enforcement capability boundary on non-enforcing surfaces.
	if !request.EnforcementCapable {
		for i := range findings {
			findings[i].Proof = findings[i].Proof.Record()
			findings[i].disposition = findingDispositionAdvisory
			findings[i].proof.authoritative = false
		}
	}

	gen := request.generation
	if gen == nil && (resolvedGuardrailProfileFrom(ctx) != nil || pinnedProfileSet(ctx) != nil) {
		gen = snapshotRulePackGenerationFor(ctx, request.Connector)
	}
	if gen == nil && request.Connector != "" {
		gen = connectorRuleGenerationFor(request.Connector)
	}
	if gen == nil {
		gen = snapshotRulePackGeneration(request.Connector)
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
		// Honor explicit rule-pack severity overrides (e.g. opt-in policy packs
		// raising a builtin rule from HIGH to CRITICAL).
		for i := range findings {
			if v2KeepProofSeverity(findings[i]) {
				continue
			}
			if sev := effectRuleSeverity(gen, findings[i].RuleID); sev != "" &&
				severityRank[sev] > severityRank[findings[i].Severity] {
				findings[i].Severity = sev
			}
		}
	}

	var analyzedFacts *actionfacts.Facts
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
		gen = snapshotRulePackGeneration(request.Connector)
	}

	// 1. Secret patterns (SEC-*) via shared validated secrets category scanner (non-shell tools).
	if text != "" && !ManagedEnterpriseActive() && gen != nil && !v2IsShellTool(request.Input.Tool) {
		secretFindings := scanContentRuleCategoryWithGeneration(gen, text, request.Input.Tool, ruleContentScopeAll, "secret")
		outbound := v2IsOutboundSendTool(request.Input.Tool)
		for _, sf := range secretFindings {
			if seen[sf.RuleID] {
				continue
			}
			seen[sf.RuleID] = true
			if !outbound {
				sf.Severity = "LOW"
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

	// 2. Opt-in YAML policy packs & custom operator regex rules: only skip exact
	// builtin rule IDs owned by v2 (never skip arbitrary . / CMD- / PATH- / NET- IDs).
	if text != "" {
		for _, cat := range gen.categories {
			for _, rule := range cat.Rules {
				expr := strings.TrimSpace(rule.Expression)
				if rule.Pattern == nil || (expr != "" && expr != "true") ||
					patternNeverMatches(rule.Pattern) || seen[rule.ID] {
					continue
				}
				if v2IsBuiltinRuleID(rule.ID) || v2IsMigratedLiteralRule(gen, rule.ID) {
					continue
				}
				if rule.Pattern.MatchString(text) {
					seen[rule.ID] = true
					rf := RuleFinding{
						RuleID:     rule.ID,
						Title:      rule.Title,
						Severity:   strings.ToUpper(strings.TrimSpace(rule.Severity)),
						Confidence: rule.Confidence,
					}
					if rf.Confidence == 0 {
						rf.Confidence = 1
					}
					rf.proof = newFindingProof(findingProofEffect, rule.ID, request.EnforcementCapable)
					findings = append(findings, rf)
				}
			}
		}
	}

	// 3. Opt-in YAML policy packs & custom operator CEL semantic rules:
	// zero cost when no non-builtin CEL rules are loaded in the active pack.
	type scopedSemanticCand struct {
		cand    compiledSemanticRule
		profile string
	}
	var optInSemantic []scopedSemanticCand
	if len(gen.members) > 0 && len(gen.memberNames) >= len(gen.members) {
		for mi, member := range gen.members {
			if member == nil {
				continue
			}
			for _, cand := range member.semanticRules {
				expr := strings.TrimSpace(cand.rule.Expression)
				if cand.program == nil || expr == "" || expr == "true" || expr == "false" ||
					v2IsBuiltinRuleID(cand.rule.ID) {
					continue
				}
				optInSemantic = append(optInSemantic, scopedSemanticCand{cand: cand, profile: gen.memberNames[mi]})
			}
		}
	} else {
		for _, cand := range gen.semanticRules {
			expr := strings.TrimSpace(cand.rule.Expression)
			if cand.program == nil || expr == "" || expr == "true" || expr == "false" ||
				seen[cand.rule.ID] || v2IsBuiltinRuleID(cand.rule.ID) {
				continue
			}
			optInSemantic = append(optInSemantic, scopedSemanticCand{cand: cand})
		}
	}
	if len(optInSemantic) > 0 {
		evalCtx := ctx
		if evalCtx == nil {
			evalCtx = context.Background()
		}
		facts := ensureFacts()
		if !facts.EnforcementEligible() {
			if reduced, ok := v2ReduceCMDWrapperFacts(request.Input, facts); ok {
				facts = reduced
			}
		}
		if facts.EnforcementEligible() {
			if proj, code := semantic.Project(facts); code == semantic.ProjectionOK {
				var consumed uint64
				seenScoped := map[string]bool{}
				for _, sc := range optInSemantic {
					cand := sc.cand
					if evalCtx.Err() != nil || consumed >= trustedActionDispatchMaxCost {
						break
					}
					if sc.profile == "" {
						if seen[cand.rule.ID] {
							continue
						}
					} else if seenScoped[sc.profile+"\x00"+cand.rule.ID] {
						continue
					}
					owner, hasOwner := semanticProtectiveProfileOwners[cand.rule.ID]
					if hasOwner && owner.prerequisite != nil && !owner.prerequisite(facts) {
						continue
					}
					res, evalCode := cand.program.EvalBool(evalCtx, proj)
					consumed += res.Cost
					if evalCode == semantic.EvalOK && res.Matched && consumed <= trustedActionDispatchMaxCost {
						if sc.profile == "" {
							seen[cand.rule.ID] = true
						} else {
							seenScoped[sc.profile+"\x00"+cand.rule.ID] = true
						}
						rf := RuleFinding{
							RuleID:     cand.rule.ID,
							Title:      cand.rule.Title,
							Severity:   strings.ToUpper(strings.TrimSpace(cand.rule.Severity)),
							Confidence: cand.rule.Confidence,
							profile:    sc.profile,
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

func v2ProtectedHomeHasUnverifiedWrite(request trustedActionRequest, res effects.Result) bool {
	win := request.windowsShellDialect || windowsShapedPath(request.Input.CWD) || windowsShapedPath(request.Input.ActiveHome)
	if win != (runtime.GOOS == "windows") {
		return false
	}
	if v2ParityStrictPatchHasSymlink(request, res) {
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
	if request.Connector == "hermes" && request.ResolvedWriteTargets == nil &&
		!request.SkipLocalFilesystemResolution && request.Input.CWD != "" {
		if _, err := os.Stat(request.Input.CWD); err == nil && v2HermesLocalTargetsOrdinary(request) {
			return false
		}
	}
	if v2HasUnansweredWriteAfterCopy(request, res) {
		return true
	}
	clientRes := fsres.NewClient(request.ResolvedWriteTargets, request.Input.CWD)
	isFileOrPatch := res.Surface == effects.SurfaceFileTool || res.Surface == effects.SurfacePatch
	unproven := request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]
	bashCmd, _ := trustedBashCommandInput(request.Input)
	if !isFileOrPatch &&
		request.ResolvedWriteTargets != nil &&
		request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
		(unproven == "" || unproven == "dynamic-argument" || unproven == "copy-directory" || unproven == "function") &&
		!v2ClientTargetsHaveExplicitUnknownForCmd(request.ResolvedWriteTargets, bashCmd) &&
		!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
		(!v2CopyMayPreserveLinkOrTree(bashCmd) || v2AllClientSourceLinksClean(request.ResolvedWriteTargets)) &&
		(!v2CommandMayCreateLink(bashCmd) || !strings.ContainsAny(bashCmd, ";&|") || request.ResolvedWriteTargets[hookpaths.LinksStableKey] == "1") &&
		(!v2TextMentionsSSHTarget(bashCmd) || v2IsBenignManagedSSHCommand(bashCmd)) {
		return false
	}
	parityRes := &v2ParityClientResolver{client: clientRes, evidence: request.ResolvedWriteTargets, command: bashCmd}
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
			if e.Target.Type == effects.TargetPath {
				tp := e.Target.Path
				if tp == "" && e.Target.Lexical != "" {
					// Non-canonical step-up (e.g. outsideLink/../.claude/settings.json) whose
					// spelling was resolved as an impossible/non-dir path outside home keeps
					// its uncertain-effect tier rather than failing closed as keys write.
					if got := parityRes.Resolve(e.Target.Lexical, flavor); !got.Unanswered && got.Exists == fsres.No {
						continue
					} else if !got.Unanswered && got.Physical != "" && !strings.Contains(e.Target.Lexical, "..") &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
						request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
						!v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
						!v2TextMentionsSSHTarget(got.Physical) {
						continue
					}
					if got := parityRes.Resolve(e.Target.Spelling, flavor); !got.Unanswered && got.Exists == fsres.No {
						continue
					}
					if tgt, _, ok := hookpaths.LinkTextNonDirectoryWritePath(e.Target.Spelling); ok && tgt != "" &&
						(request.Input.ActiveHome == "" || !strings.HasPrefix(filepath.Clean(tgt), filepath.Clean(request.Input.ActiveHome)+string(filepath.Separator))) {
						continue
					}
					if !request.StrictPolicy && request.PolicyTier != decide.TierStrict &&
						request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] == "1" &&
						request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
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
			for _, cand := range []string{e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
				if cand == "" {
					continue
				}
				if val, ok := request.ResolvedWriteTargets[cand]; ok && (val == "" || val == "?") {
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

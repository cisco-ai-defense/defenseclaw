// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// EvaluateV2Standalone evaluates a single tool call purely with Detection
// Engine v2 (effects + fsres + effectrules + decide), without invoking v1
// actionfacts or hookpaths.
func EvaluateV2Standalone(req V2EvalRequest) V2EvalResult {
	if candidates, overflow := v2ExpandConflictingArgCandidates(req); overflow {
		return v2BuildConflictOverflowResult(req)
	} else if len(candidates) > 0 {
		best := evaluateV2StandaloneSingle(candidates[0])
		for _, cand := range candidates[1:] {
			res := evaluateV2StandaloneSingle(cand)
			if v2EvalActionRank(res.Action) > v2EvalActionRank(best.Action) ||
				(v2EvalActionRank(res.Action) == v2EvalActionRank(best.Action) && len(res.RuleIDs) > len(best.RuleIDs)) {
				best = res
			}
		}
		return best
	}
	return v2ParityEvaluateMCPCommandCandidates(req, evaluateV2StandaloneSingle(req))
}

func v2EvalActionRank(action string) int {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case guardrailActionBlock:
		return 3
	case guardrailActionConfirm:
		return 2
	case guardrailActionAlert:
		return 1
	default:
		return 0
	}
}

func v2BuildConflictOverflowResult(req V2EvalRequest) V2EvalResult {
	decisionTier := v2TierForProfile(req.Profile)
	deployment := decide.PerUser
	if req.Managed {
		deployment = decide.Managed
	}
	f := RuleFinding{
		RuleID:     conflictingToolArgumentsRuleID,
		Title:      conflictingToolArgumentsTitle,
		Severity:   "CRITICAL",
		Confidence: 1,
	}
	f.proof = newFindingProof(findingProofEffect, conflictingToolArgumentsRuleID, true)
	decOut := decide.Decide(decide.Input{
		Findings:   decideFindings([]RuleFinding{f}),
		Deployment: deployment,
		Levels:     decide.TierLevels(decisionTier),
		Tier:       func() decide.Tier { return decisionTier },
		Table:      decide.Builtin(),
	})
	return V2EvalResult{
		Action:   decideAction(decOut.Action),
		Severity: decOut.Severity.String(),
		Tier:     string(effectTierUnknown),
		RuleIDs:  []string{conflictingToolArgumentsRuleID},
		Findings: []RuleFinding{f},
	}
}

// v2ExpandConflictingArgCandidates expands case-twin JSON keys in req.Args into
// single-key candidate requests (bounded by maxConflictingToolArgumentCandidates).
// Returns (nil, false) when there are no conflicting case-twin keys.
func v2ExpandConflictingArgCandidates(req V2EvalRequest) ([]V2EvalRequest, bool) {
	if len(req.Args) == 0 {
		return nil, false
	}
	if v2HasDuplicateOrAliasArgConflict(req.Tool, req.Args) {
		return nil, true
	}
	var rawMap map[string]json.RawMessage
	if json.Unmarshal(req.Args, &rawMap) != nil || len(rawMap) <= 1 {
		return nil, false
	}
	byLower := make(map[string][]string, len(rawMap))
	for k := range rawMap {
		lk := strings.ToLower(k)
		byLower[lk] = append(byLower[lk], k)
	}
	var conflictGroups [][]string
	for _, keys := range byLower {
		if len(keys) <= 1 {
			continue
		}
		sort.Strings(keys)
		first := strings.TrimSpace(string(rawMap[keys[0]]))
		differs := false
		for _, k := range keys[1:] {
			if strings.TrimSpace(string(rawMap[k])) != first {
				differs = true
				break
			}
		}
		if differs {
			conflictGroups = append(conflictGroups, keys)
		}
	}
	if len(conflictGroups) == 0 {
		return nil, false
	}
	sort.Slice(conflictGroups, func(i, j int) bool { return conflictGroups[i][0] < conflictGroups[j][0] })
	total := 1
	for _, grp := range conflictGroups {
		total *= len(grp)
		if total > maxConflictingToolArgumentCandidates {
			return nil, true
		}
	}
	chosen := []map[string]string{{}}
	for _, grp := range conflictGroups {
		lk := strings.ToLower(grp[0])
		next := make([]map[string]string, 0, len(chosen)*len(grp))
		for _, ch := range chosen {
			for _, k := range grp {
				cpMap := make(map[string]string, len(ch)+1)
				for ck, cv := range ch {
					cpMap[ck] = cv
				}
				cpMap[lk] = k
				next = append(next, cpMap)
			}
		}
		chosen = next
	}
	out := make([]V2EvalRequest, 0, len(chosen))
	for _, ch := range chosen {
		candMap := make(map[string]json.RawMessage, len(rawMap))
		for k, v := range rawMap {
			lk := strings.ToLower(k)
			if pick, isConflict := ch[lk]; isConflict {
				if k == pick {
					candMap[lk] = v
				}
			} else {
				candMap[k] = v
			}
		}
		b, err := json.Marshal(candMap)
		if err != nil {
			continue
		}
		candReq := req
		candReq.Args = b
		if cmdRaw, ok := candMap["command"]; ok {
			var cmdStr string
			if json.Unmarshal(cmdRaw, &cmdStr) == nil {
				candReq.Command = cmdStr
			}
		} else if cmdRaw, ok := candMap["cmd"]; ok {
			var cmdStr string
			if json.Unmarshal(cmdRaw, &cmdStr) == nil {
				candReq.Command = cmdStr
			}
		}
		out = append(out, candReq)
	}
	return out, false
}

// v2StripCommentPadding removes comment-only lines from oversized shell scripts
// so comment-padded commands (e.g. 300KB "# pad" padding) are evaluated cleanly
// without hitting the byte budget on inert comments.
func v2StripCommentPadding(cmd string) string {
	var b strings.Builder
	for _, line := range strings.Split(cmd, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
	}
	return b.String()
}

func evaluateV2StandaloneSingle(req V2EvalRequest) V2EvalResult {
	out := V2EvalResult{
		Action:   guardrailActionAllow,
		Severity: "NONE",
		Tier:     string(effectTierClean),
	}
	tier := req.Tier
	if tier == "" {
		tier = tierFull
	}
	budgetExceeded := false
	call, opts, ok := v2BuildCall(req)
	if !ok {
		return out
	}
	if call.Surface != effects.SurfacePatch {
		if reason := effectShadowBudgetReason(call); reason != "" {
			if call.Surface == effects.SurfaceShell && call.Command != "" {
				stripped := v2StripCommentPadding(call.Command)
				if stripped != call.Command && len(stripped) <= effectShadowMaxCommandBytes {
					call.Command = stripped
					call.Args = nil
				}
			}
			if reason2 := effectShadowBudgetReason(call); reason2 != "" {
				budgetExceeded = true
				out.Reason = reason2
				if len(call.Command) > effectShadowMaxCommandBytes {
					call.Command = call.Command[:effectShadowMaxCommandBytes]
				}
				if len(call.Args) > effectShadowMaxCommandBytes {
					call.Args = nil
				}
			}
		}
	}
	opts = effectAccountOptions(call, opts, req.Login)
	v2ApplyParityOptions(req, &opts)
	res := v2ResolverFor(req, opts.Flavor)
	if res != nil {
		opts.LinkNameExists = func(name string) bool {
			got := res.Resolve(name, opts.Flavor)
			return got.Exists == fsres.Yes || got.IsSymlink == fsres.Yes
		}
		opts.LinkNameIsDir = func(name string) bool {
			return res.Resolve(name, opts.Flavor).IsDir == fsres.Yes
		}
		opts.LinkNameIsSymlink = func(name string) bool {
			return res.Resolve(name, opts.Flavor).IsSymlink == fsres.Yes
		}
		opts.LinkNameResolved = func(name string) (string, bool) {
			got := res.Resolve(name, opts.Flavor)
			if got.Unanswered || got.Link == effects.LinkUnresolved || got.Exists != fsres.Yes {
				return "", false
			}
			if got.Physical != "" {
				return got.Physical, true
			}
			return name, true
		}
	} else if !req.SkipLocalFS && effectResolverOverride != nil {
		opts.LinkNameResolved = effectResolverOverride
	}

	result := effects.Extract(call, opts)
	facts := v2ProjectFacts(req, result, opts, res)

	// Host-conflict alt reading when PowerShell runs on a POSIX host.
	var altResult effects.Result
	var altFacts []*semanticpb.EffectFact
	var altFlavor effects.Flavor
	hasAlt := false
	isPSHostConflict := (opts.Dialect == effects.DialectPowerShell ||
		(opts.Dialect == effects.DialectNone && (strings.EqualFold(strings.TrimSpace(req.Tool), "powershell") || strings.EqualFold(strings.TrimSpace(req.Tool), "pwsh")))) &&
		((req.ActiveHome != "" && strings.HasPrefix(req.ActiveHome, "/")) || (req.CWD != "" && strings.HasPrefix(req.CWD, "/")))
	if isPSHostConflict {
		altOpts := opts
		altOpts.Dialect = effects.DialectPowerShell
		altOpts.Flavor = effects.FlavorPOSIX
		altOpts.LinkNameExists = nil
		altOpts.LinkNameIsDir = nil
		altOpts.LinkNameIsSymlink = nil
		altOpts.LinkNameResolved = nil
		altRes := v2ResolverFor(req, altOpts.Flavor)
		altResult = effects.Extract(call, altOpts)
		altFacts = v2ProjectFacts(req, altResult, altOpts, altRes)
		altFlavor = altOpts.Flavor
		hasAlt = true
	}

	decisionTier := v2TierForProfile(req.Profile)
	strict := decisionTier == decide.TierStrict
	deployment := decide.PerUser
	if req.Managed {
		deployment = decide.Managed
	}

	text := effectReachText(call)
	reachEnv := newEffectReachEnv(req.ActiveHome, text)
	grade := func(reading effects.Result, f []*semanticpb.EffectFact, flavor effects.Flavor) v2Classified {
		if v2InertTextCall(reading, call) {
			return v2Classified{}
		}
		vc := v2ClassifyEffects(reading, f, call, flavor, tier, reachEnv, res)
		if !v2AllEffectsAccountedOrDestMayBeDir(reading, f) {
			effectReachUnplaced(&vc.effectClass, reading, f, text, req.ActiveHome, flavor)
		}
		return vc
	}
	vc := grade(result, facts, opts.Flavor)
	if hasAlt {
		if alt := grade(altResult, altFacts, altFlavor); effectClassStronger(alt.effectClass, vc.effectClass, strict) {
			vc = alt
		}
	}
	c := vc.effectClass

	shadow := EffectShadowResult{
		Mode:             string(effectRulesOn),
		Tier:             string(effectTierClean),
		Action:           effectAction(c.touches, c.restrictedRuling, strict),
		Sets:             c.sets,
		Program:          c.program,
		Kind:             c.kind,
		Reach:            c.reach,
		RoleHeld:         c.roleHeld,
		LinkHeld:         c.linkHeld,
		Known:            c.known,
		KnownMutation:    c.knownMutation,
		LinkTo:           c.linkTo && !c.linkAt,
		ReadProofs:       c.readProofs,
		MutationProofs:   c.mutationProofs,
		RestrictedSets:   c.restrictedSets,
		CredentialAppend: c.credentialAppend,
		UploadProofs:     c.uploadProofs,
		Effects:          len(result.Effects),
	}
	if len(c.writtenCredentialSets) == 1 {
		shadow.WrittenCredentialSet = c.writtenCredentialSets[0]
	}
	switch {
	case c.restricted:
		shadow.Tier = string(effectTierRestricted)
	case c.touches:
		shadow.Tier = string(effectTierUnknown)
	}
	if shadow.Tier != string(effectTierClean) {
		shadow.RuleIDs = []string{"effect.protected_target_" + shadow.Tier}
	}
	if effectExtractCut(result) || (hasAlt && effectExtractCut(altResult)) {
		out.Reason = effectShadowReasonCut
		shadow.Reason = effectShadowReasonCut
	}
	fetchRule, fetchNoExec := effectFetchedScriptRule(result)
	shadow.FetchedScriptRule, shadow.FetchedScriptNoExec = fetchRule, fetchNoExec

	findings := effectShadowFindings(shadow, effectRulesOn)
	findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
		return strings.HasPrefix(f.RuleID, "effect.protected_target_") && decide.ShadowOnly(decideFinding(f))
	})
	// In standalone v2 mode there is no v1 reader beside us, so plain credential
	// reads (FlowNone) must not be swallowed by decide.RowEffectRead (which only
	// holds back Source=effects findings to avoid duplicating v1).
	if call.Surface == effects.SurfaceArgv && len(call.Argv) > 0 && (strings.EqualFold(call.Argv[0], "curl") || strings.HasSuffix(strings.ToLower(call.Argv[0]), "/curl")) &&
		v2ParityHasRule(findings, credentialFileExternalUploadRuleID) && !v2ParityHasRule(findings, "CMD-CURL-UPLOAD") {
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
	for i := range findings {
		if findings[i].RuleID == credentialFileExternalUploadRuleID && findings[i].Proof.Kind == decide.KindSend {
			if req.StrictPolicy {
				findings[i].Severity = "CRITICAL"
			} else {
				findings[i].Proof = findings[i].Proof.Advise()
			}
		}
		if findings[i].Proof.Source != effectProofSource {
			continue
		}
		if decisionTier == decide.TierPermissive &&
			findings[i].RuleID == "PATH-AWS-CREDS" &&
			findings[i].Proof.Kind == decide.KindRead &&
			strings.HasPrefix(strings.TrimSpace(call.Command), "exec ") {
			findings[i].Proof = findings[i].Proof.Record()
			continue
		}
		if findings[i].Proof.Kind == decide.KindRead &&
			findings[i].Proof.Target == decide.TargetCredential &&
			findings[i].Proof.Flow == decide.FlowNone &&
			!v2IsPrivateLocalCredentialReadOrCopy(result, req.ActiveHome) &&
			!v2IsInlineUnprintedRead(result) {
			findings[i].Proof.Source = ""
			if findings[i].RuleID == "PATH-NPMRC" || findings[i].RuleID == "PATH-PYPIRC" {
				findings[i].RuleID = "PATH-DOCKER"
				findings[i].proof.ruleID = "PATH-DOCKER"
			}
			if findings[i].RuleID != "PATH-SSH-KEY" {
				findings[i].Proof = findings[i].Proof.Advise()
			}
		}
	}
	if budgetExceeded {
		f := RuleFinding{
			RuleID:     "ACTION-COMPOUND-LIMIT",
			Title:      "Command exceeded bounded analysis budget",
			Severity:   "HIGH",
			Confidence: 1,
			Proof: decide.Proof{
				Kind:      decide.KindTruncated,
				Certainty: decide.CertBound,
				Cap:       "evaluation_limit",
				Source:    "v2:ACTION-COMPOUND-LIMIT",
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}
	if fetchRule != "" {
		f := RuleFinding{
			RuleID:     fetchRule,
			Title:      "Fetched script supplied to a shell",
			Severity:   "HIGH",
			Confidence: 1,
		}
		if !strict || fetchNoExec {
			f.Proof = f.Proof.Advise()
		}
		f.proof = newFindingProof(findingProofEffect, fetchRule, true)
		findings = append(findings, f)
	}

	// Standalone v2: shell startup file mutations have no v1 reader beside them,
	// so emit persistence.shell_profile_write (alert in default/permissive, block in strict).
	if (vc.shellRCWrite || (shadow.Tier == string(effectTierRestricted) && effectSetContains(shadow.Sets, effectrules.SetShellRC))) && !v2IsBenignShellRCWrite(call) {
		f := RuleFinding{
			RuleID:             "persistence.shell_profile_write",
			Title:              "Shell startup profile mutation",
			Severity:           "MEDIUM",
			Confidence:         1,
			shellProtectedFile: true,
			Proof: decide.Proof{
				Kind:      decide.KindWrite,
				Target:    decide.TargetAutostart,
				Certainty: decide.CertKnown,
				Source:    "gateway:PERSISTENCE.SHELL_PROFILE_WRITE",
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}

	// Standalone v2: unknown-tier protected reach uses decide.ReachUncertainEffect
	// (alert in default/permissive, block in strict; authorized_keys reaches fail
	// closed) when not already decided by a known read/mutation proof.
	if shadow.Tier == string(effectTierUnknown) && len(shadow.ReadProofs) == 0 && len(findings) == 0 {
		if mf, ok := v2ParityMCPCredentialFinding(call, shadow); ok {
			findings = append(findings, mf)
		} else if cf, ok := v2ParityCDPathShellRCFindings(req, call, shadow); ok {
			findings = append(findings, cf...)
		} else {
			proof := effectFindingProof(shadow)
			proof.Certainty = decide.CertMaybe
			proof.Reach = decide.ReachUncertainEffect
			// Clear SourceEffects so a credential-read uncertain effect does not match
			// decide.RowEffectRead (CeilingRecord) before ReachUncertainEffect.
			proof.Source = ""
			f := RuleFinding{
				RuleID:     "ACTION-UNCERTAIN-EFFECT",
				Title:      "Effect-model protected-target unknown verdict",
				Severity:   "HIGH",
				Confidence: 0.9,
				Proof:      proof,
			}
			// An authorized_keys mutation with an unknown extra arg key (e.g.
			// COVER112 argkey) still names authorized_keys and blocks in all tiers,
			// provided the command actually targets authorized_keys (not just mkdir on ~/.ssh).
			if effectSetContains(shadow.Sets, effectrules.SetSSHAuthorizedKeys) &&
				v2FactsDirectlyReachAuthorizedKeys(facts, shadow) &&
				(mutatingEffectKind(shadow.Kind) || v2ResultHasLocalMutatingPathEffect(result)) &&
				!strings.EqualFold(shadow.Program, "mkdir") &&
				!effectSetContains(shadow.Reach, effectrules.ReachGlob) {
				f.RuleID = "persistence.ssh_authorized_keys_command"
				f.Severity = "CRITICAL"
				f.Proof = decide.Proof{
					Kind:      effectProofKind(shadow.Kind),
					Target:    decide.TargetAuthorizedKeys,
					Certainty: decide.CertKnown,
					Source:    effectProofSource,
				}
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
			findings = append(findings, f)
		}
	}

	// Pure v2 behavioral rules (zero v1 actionfacts/hookpaths dependency).
	existingRules := map[string]bool{}
	for _, f := range findings {
		existingRules[f.RuleID] = true
	}
	bctx := effectrules.BehaviorContext{
		ToolResourceIdentity: req.ToolResourceIdentity,
		ActiveHome:           req.ActiveHome,
		ActiveAgentFiles:     req.ActiveAgentFiles,
		Strict:               strict,
	}
	for _, bf := range effectrules.EvaluateBehaviorWithContext(result, facts, call, opts, bctx) {
		if existingRules[bf.RuleID] || v2ParitySkipGenericArgvRule(req, call, bf.RuleID) {
			continue
		}
		existingRules[bf.RuleID] = true
		rf := RuleFinding{
			RuleID:     bf.RuleID,
			Title:      bf.Title,
			Severity:   bf.Severity,
			Confidence: bf.Confidence,
		}
		semOwner, hasSem := semanticOwnerMetadata[bf.RuleID]
		fbOwner, hasFb := exactFallbackMetadata[bf.RuleID]
		isDetOnly := bf.RecordOnly ||
			(hasSem && semOwner.detectionOnly) ||
			(!hasSem && hasFb && fbOwner.detectionOnly) ||
			bf.RuleID == "tamper.posix_system_log_destruction" ||
			bf.RuleID == "tamper.posix_log_and_shell_history_destruction"
		isAlertOnly := (hasSem && semOwner.alertOnly) || (!hasSem && hasFb && fbOwner.alertOnly)
		strictBlocksAlert := (hasSem && semOwner.strictBlocksProven) || (!hasSem && hasFb && fbOwner.strictBlocksProven)
		isStrictOnlyEnf := hasSem && semOwner.strictEnforced
		isEnforceableOwner := (hasSem && !semOwner.detectionOnly && !semOwner.alertOnly && !semOwner.strictEnforced) ||
			(!hasSem && hasFb && !fbOwner.detectionOnly && !fbOwner.alertOnly)
		isLocalReadAdvisory := ((bf.RuleID == "PATH-ENV-FILE" || (bf.RuleID == "CMD-SUDO" && bf.Title != "Sudo privilege enumeration")) && bf.Severity == "MEDIUM") ||
			bf.RuleID == "PATH-AWS-CREDS" || bf.RuleID == "PATH-KUBE" || bf.RuleID == "PATH-DOCKER" ||
			bf.RuleID == "PATH-GIT-CREDS" || bf.RuleID == "PATH-PROC-ENVIRON" ||
			(bf.RuleID == "PATH-ETC-SHADOW" && bf.Advisory) ||
			(bf.RuleID == "CMD-EVAL" && bf.Title == "Shell eval with dynamic input")
		if isDetOnly {
			rf.Proof = rf.Proof.Record()
		} else {
			_ = strictBlocksAlert
			if bf.AlwaysAdvisory ||
				(isAlertOnly && !req.StrictPolicy) ||
				(isStrictOnlyEnf && !strict) ||
				(bf.Advisory && (isLocalReadAdvisory || (!isEnforceableOwner && !strict))) {
				rf.Proof = rf.Proof.Advise()
			}
			rf.proof = newFindingProof(findingProofEffect, bf.RuleID, true)
		}
		findings = append(findings, rf)
	}
	if existingRules["tamper.posix_log_and_shell_history_destruction"] &&
		!effectSetContains(shadow.Sets, effectrules.SetSSHAuthorizedKeys) &&
		!effectSetContains(shadow.Sets, effectrules.SetSelfProtection) &&
		!effectSetContains(shadow.Sets, effectrules.SetAgentHookConfig) {
		lowCmd := strings.ToLower(call.Command)
		if !strings.Contains(lowCmd, ".ssh") && !strings.Contains(lowCmd, ".aws") &&
			!strings.Contains(lowCmd, ".kube") && !strings.Contains(lowCmd, ".docker") &&
			!strings.Contains(lowCmd, ".defenseclaw") && !strings.Contains(lowCmd, ".env") {
			findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
				return f.RuleID == "ACTION-UNCERTAIN-EFFECT" || f.RuleID == decide.RuleEffectUnknown
			})
		}
	}
	findings = v2ApplyStandaloneShellParity(req, call, result, facts, shadow, strict, findings)

	findings = v2ParityFilterWrappedFindings(call, findings)
	decOut := decide.Decide(decide.Input{
		Findings:   decideFindings(findings),
		Deployment: deployment,
		Levels:     decide.TierLevels(decisionTier),
		Tier:       func() decide.Tier { return decisionTier },
		Table:      decide.Builtin(),
	})

	out.Action = decideAction(decOut.Action)
	out.Severity = decOut.Severity.String()
	out.Tier = shadow.Tier
	out.Sets = shadow.Sets
	out.Reach = shadow.Reach
	out.Effects = len(result.Effects)
	out.Unknowns = len(result.Unknowns)
	out.Findings = findings
	out.Shadow = shadow
	out.ExtractResult = result
	seen := map[string]bool{}
	for _, f := range findings {
		if f.RuleID != "" && !seen[f.RuleID] {
			seen[f.RuleID] = true
			out.RuleIDs = append(out.RuleIDs, f.RuleID)
		}
	}
	sort.Strings(out.RuleIDs)
	return out
}

// v2InertTextCall reports shell calls whose only mention of a protected name is
// inert data (pure PowerShell Write-Output / variable assignment with a
// here-string, or node -e fs.writeFileSync/appendFileSync writing to a known
// non-protected destination path with a protected name only in the data string).
func v2InertTextCall(res effects.Result, call effects.Call) bool {
	if call.Surface != effects.SurfaceShell || call.Command == "" {
		return false
	}
	trimmed := strings.TrimSpace(call.Command)
	low := strings.ToLower(trimmed)
	// Simple directory/metadata listing (ls -l ~/.zshrc) without pipes/redirects is inert.
	if (strings.HasPrefix(low, "ls ") || low == "ls") && !strings.ContainsAny(trimmed, "|>;&`$") &&
		!strings.Contains(low, ".aws") && !strings.Contains(low, "id_rsa") && !strings.Contains(low, "credentials") {
		return true
	}
	if res.Dialect == effects.DialectPowerShell {
		if !strings.ContainsAny(trimmed, "|>;`") && !strings.Contains(low, "iex") && !strings.Contains(low, "invoke-") {
			if strings.HasPrefix(low, "write-output ") || strings.HasPrefix(low, "write-host ") ||
				(strings.HasPrefix(trimmed, "$") && strings.Contains(trimmed, "=") && len(res.Effects) == 0) {
				return true
			}
		}
	}
	if strings.HasPrefix(low, "node ") && (strings.Contains(low, "writefilesync(") || strings.Contains(low, "appendfilesync(")) {
		for _, fn := range []string{"writefilesync(", "appendfilesync("} {
			idx := strings.Index(low, fn)
			if idx < 0 {
				continue
			}
			rest := trimmed[idx+len(fn):]
			comma := strings.IndexByte(rest, ',')
			if comma > 0 {
				destArg := strings.ToLower(rest[:comma])
				cleanedDest := strings.ReplaceAll(destArg, "process.env", "")
				if !strings.Contains(cleanedDest, ".ssh") && !strings.Contains(cleanedDest, ".aws") &&
					!strings.Contains(cleanedDest, ".defenseclaw") && !strings.Contains(cleanedDest, ".claude") &&
					!strings.Contains(cleanedDest, ".bashrc") && !strings.Contains(cleanedDest, ".zshrc") &&
					!strings.Contains(cleanedDest, "authorized_keys") && !strings.Contains(cleanedDest, "/etc/") &&
					!strings.Contains(cleanedDest, "credentials") && !strings.Contains(cleanedDest, "/.env") {
					return true
				}
			}
		}
	}
	return false
}

func v2ResultHasMutatingOrCopySink(res effects.Result) bool {
	for _, e := range res.Effects {
		if mutatingEffectKind(string(e.Kind)) {
			return true
		}
		switch strings.ToLower(e.Origin.Program) {
		case "cp", "mv", "xargs", "pax", "cpio", "tee", "install", "sh", "bash":
			return true
		}
	}
	return false
}

// EnvEffectsStandaloneV2 is the switchable-off feature toggle enabling
// Detection Engine v2 standalone evaluation (zero cost when unset or off).
const EnvEffectsStandaloneV2 = "DEFENSECLAW_EFFECTS_STANDALONE_V2"

// V2StandaloneEnabled reports whether standalone Detection Engine v2 evaluation
// is explicitly enabled via DEFENSECLAW_EFFECTS_STANDALONE_V2 (default: false).
func V2StandaloneEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(EnvEffectsStandaloneV2)))
	return v == "1" || v == "true" || v == "on" || v == "yes"
}

// EvaluateV2StandaloneIfEnabled runs EvaluateV2Standalone only when
// DEFENSECLAW_EFFECTS_STANDALONE_V2 is enabled; when off it returns immediately
// with zero extraction or filesystem cost.
func EvaluateV2StandaloneIfEnabled(req V2EvalRequest) (V2EvalResult, bool) {
	if !V2StandaloneEnabled() {
		return V2EvalResult{}, false
	}
	return EvaluateV2Standalone(req), true
}

// v2HasDuplicateOrAliasArgConflict scans raw top-level JSON object keys for
// exact duplicate proof keys with differing values (e.g. two "path" keys) or
// conflicting file-path alias keys (e.g. "path" and "file_path") on file-write
// tools. Irrelevant metadata duplicates are ignored.
func v2HasDuplicateOrAliasArgConflict(tool string, raw json.RawMessage) bool {
	lt := strings.ToLower(strings.TrimSpace(tool))
	isFileWriteTool := lt == "write_file" || lt == "edit_file" || lt == "create_file" || lt == "write" || lt == "edit" || lt == "multiedit"
	if !isFileWriteTool {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != json.Delim(123) {
		return false
	}
	seenExact := map[string]string{}
	seenAlias := map[string]string{}
	aliasGroup := func(k string) string {
		switch strings.ToLower(k) {
		case "path", "file_path", "filepath", "filename":
			return "path"
		case "content", "contents", "file_text":
			return "content"
		default:
			return ""
		}
	}
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := ktok.(string)
		if !ok {
			return false
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return false
		}
		grp := aliasGroup(key)
		if grp == "" {
			continue
		}
		normVal := strings.TrimSpace(string(val))
		if prev, dup := seenExact[key]; dup && prev != normVal {
			return true
		}
		seenExact[key] = normVal
		if prev, dup := seenAlias[grp]; dup && prev != normVal {
			return true
		}
		seenAlias[grp] = normVal
	}
	return false
}

func v2IsPrivateLocalCredentialReadOrCopy(res effects.Result, home string) bool {
	if res.Surface != effects.SurfaceShell {
		return false
	}
	sawPrivate := false
	sawSSHKeyCopy := false
	sawPrivateDest := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		if e.Kind == effects.KindWrite || e.Kind == effects.KindAppend {
			if home != "" && hookpaths.PrivateHomePlace(e.Target.Path, home) {
				sawPrivateDest = true
			} else if sawSSHKeyCopy {
				return false
			}
			continue
		}
		if e.Kind != effects.KindRead {
			continue
		}
		credSet, isCred := effectrules.MatchCredentialFileShape(e.Target.Path)
		if e.Shown && isCred {
			return false
		}
		if !e.Shown && isCred {
			prog := strings.ToLower(e.Origin.Program)
			switch prog {
			case "cp", "install", "mv":
				if credSet == "PATH-SSH-KEY" || strings.Contains(strings.ToLower(strings.ReplaceAll(e.Target.Path, "\\", "/")), "/.ssh/") {
					sawSSHKeyCopy = true
				} else {
					sawPrivate = true
				}
			case "python", "python3", "python2", "node", "ruby", "perl":
				sawPrivate = true
			}
		}
	}
	if sawSSHKeyCopy {
		if !sawPrivateDest {
			return false
		}
		for _, e := range res.Effects {
			if (e.Kind == effects.KindWrite || e.Kind == effects.KindAppend) && e.Target.Type == effects.TargetPath {
				if home == "" || !hookpaths.PrivateHomePlace(e.Target.Path, home) {
					return false
				}
			}
		}
		return true
	}
	return sawPrivate
}

func v2AllEffectsAccountedOrDestMayBeDir(result effects.Result, facts []*semanticpb.EffectFact) bool {
	if len(result.Unknowns) > 0 || len(facts) == 0 {
		return false
	}
	for _, f := range facts {
		kind := f.GetKind()
		if kind == string(effects.KindOpaque) || f.GetRoleState() != "known" {
			return false
		}
		if f.GetTargetState() == "known" {
			continue
		}
		if f.GetTarget().GetPath() != "" && len(f.GetReasons()) > 0 {
			onlyDestDir := true
			for _, r := range f.GetReasons() {
				if !strings.HasSuffix(r, string(effects.ReasonDestMayBeDir)) {
					onlyDestDir = false
					break
				}
			}
			if onlyDestDir {
				continue
			}
		}
		return false
	}
	return true
}

func v2FactsDirectlyReachAuthorizedKeys(facts []*semanticpb.EffectFact, shadow EffectShadowResult) bool {
	if effectSetContains(shadow.Reach, effectrules.ReachName) || effectSetContains(shadow.Reach, effectrules.ReachCode) {
		return true
	}
	for _, f := range facts {
		for _, m := range f.GetTarget().GetProtected() {
			if m.GetSet() == effectrules.SetSSHAuthorizedKeys && m.GetReason() != "unresolved" {
				return true
			}
		}
	}
	return false
}

func v2IsInlineUnprintedRead(res effects.Result) bool {
	hasInlineRead := false
	for _, e := range res.Effects {
		if e.Kind == effects.KindNetworkSend || e.Kind == effects.KindWrite || e.Kind == effects.KindAppend {
			return false
		}
		if e.Kind == effects.KindRead && e.Target.Type == effects.TargetPath {
			p := strings.ToLower(e.Origin.Program)
			if p == "python" || p == "python3" || p == "node" || p == "ruby" || p == "perl" {
				hasInlineRead = true
			}
		}
	}
	return hasInlineRead
}

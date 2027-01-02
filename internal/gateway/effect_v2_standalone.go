// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"log"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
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
		seenVal := make(map[string]struct{}, len(keys))
		uniq := make([]string, 0, len(keys))
		for _, k := range keys {
			val := strings.TrimSpace(string(rawMap[k]))
			if _, dup := seenVal[val]; !dup {
				seenVal[val] = struct{}{}
				uniq = append(uniq, k)
			}
		}
		if len(uniq) > 1 {
			conflictGroups = append(conflictGroups, uniq)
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
					if len(call.Command) > shellparse.MaxCommandBytes || shellparse.TooDeep(call.Command) {
						call.Command = call.Command[:effectShadowMaxCommandBytes]
					}
				}
				if len(call.Args) > effectShadowMaxCommandBytes {
					call.Args = nil
				}
			}
		}
	}
	opts = effectAccountOptions(call, opts, req.Login)
	v2ApplyParityOptions(req, &opts)
	if req.codeAST != nil {
		opts.CodeASTPass, opts.CodeReader, opts.SessionFiles = true, req.codeAST.reader, req.codeAST.sessionFiles
	}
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
			if got.Unanswered || got.Link == effects.LinkUnresolved {
				return "", false
			}
			if got.Physical != "" && (got.Exists == fsres.Yes || got.IsSymlink == fsres.Yes || got.Exists == fsres.Unknown) {
				return got.Physical, true
			}
			if got.Exists == fsres.Yes {
				return name, true
			}
			return "", false
		}
	} else if !req.SkipLocalFS && effectResolverOverride != nil {
		opts.LinkNameResolved = effectResolverOverride
	}

	result := effects.Extract(call, opts)
	if opts.Flavor == effects.FlavorPOSIX && (opts.Dialect == effects.DialectNone || opts.Dialect == effects.DialectPOSIX) &&
		len(result.Unknowns) == 0 && strings.Contains(call.Command, "awk") {
		result = withAwkInetRecordEffects(trustedActionRequest{
			Input: actionfacts.Input{
				Tool:        req.Tool,
				Command:     req.Command,
				Args:        req.Args,
				Argv:        req.Argv,
				CWD:         req.CWD,
				ActiveHome:  req.ActiveHome,
				DialectHint: actionfacts.DialectPOSIX,
			},
		}, result, opts)
	}
	facts := v2ProjectFacts(req, result, opts, res)
	out.Facts = facts

	// Host-conflict alt reading when PowerShell runs on a POSIX host.
	var altResult effects.Result
	var altFacts []*semanticpb.EffectFact
	var altFlavor effects.Flavor
	hasAlt := false
	lowCmdTrim := strings.ToLower(strings.TrimSpace(call.Command))
	plainWinEnvRead := strings.HasPrefix(lowCmdTrim, "get-content ") &&
		strings.Contains(lowCmdTrim, "$env:") &&
		!strings.ContainsAny(call.Command, ";|>&`") &&
		!strings.Contains(lowCmdTrim, `\.ssh\`) &&
		!strings.Contains(lowCmdTrim, "/.ssh/")
	isPSHostConflict := (opts.Dialect == effects.DialectPowerShell ||
		(opts.Dialect == effects.DialectNone && (strings.EqualFold(strings.TrimSpace(req.Tool), "powershell") || strings.EqualFold(strings.TrimSpace(req.Tool), "pwsh") || v2LooksLikePOSIXPowerShellCmdlet(lowCmdTrim)))) &&
		((req.ActiveHome != "" && strings.HasPrefix(req.ActiveHome, "/")) || (req.CWD != "" && strings.HasPrefix(req.CWD, "/")))
	if isPSHostConflict && !plainWinEnvRead {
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
	var aliasUses []effectAliasUse
	if len(result.Unknowns) == 0 && req.AliasLookup != nil {
		aliasUses = req.AliasLookup(result)
	}
	reachEnv := newEffectReachEnv(req.ActiveHome, text)
	grade := func(reading effects.Result, f []*semanticpb.EffectFact, flavor effects.Flavor) v2Classified {
		if v2InertTextCall(reading, call) {
			// The test reads the command text, so it clears what the text
			// mentions, not what a program of the call was proved to do.
			proved := v2CodeASTFacts(reading, f)
			if len(proved) == 0 {
				return v2Classified{}
			}
			return v2ClassifyEffects(reading, proved, call, opts.CWD, flavor, tier, reachEnv, res)
		}
		vc := v2ClassifyEffects(reading, f, call, opts.CWD, flavor, tier, reachEnv, res)
		for _, use := range aliasUses {
			addEffectAliasUse(&vc.effectClass, result, use)
		}
		if (!req.GatewayDispatch || !v2AllEffectsAccountedOrDestMayBeDir(reading, f)) && (flavor != effects.FlavorWindows || !v2OnlyDriveRelativeProtectedPath(call.Command)) {
			unplacedText := text
			if v2IsGuardingChmodCommand(call.Command) {
				unplacedText = v2StripGuardingChmodText(text)
			}
			effectReachUnplaced(&vc.effectClass, reading, f, unplacedText, req.ActiveHome, flavor)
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
	if fetchRule == "" {
		fetchRule, fetchNoExec = windowsPOSIXFetchedScriptRule(call, opts, result)
	}
	if fetchRule == "" && opts.Flavor == effects.FlavorWindows && opts.Dialect == effects.DialectPowerShell &&
		!trustedPowerShellExecutionTool(call.Tool) && !v2LooksNativePowerShellCommand(call.Command) &&
		call.Surface == effects.SurfaceShell && strings.Contains(call.Command, "|") &&
		actionfacts.InferredRawCommandDialect(call.Command) == actionfacts.DialectPOSIX {
		posixOpts := opts
		posixOpts.Dialect = effects.DialectPOSIX
		fetchRule, fetchNoExec = effectFetchedScriptRule(effects.Extract(call, posixOpts))
	}
	if fetchRule != "" && v2FetchCommandHasInvalidTimeout(call.Command) {
		fetchRule, fetchNoExec = "", false
	}
	shadow.FetchedScriptRule, shadow.FetchedScriptNoExec = fetchRule, fetchNoExec

	findings := effectShadowFindings(shadow, effectRulesOn)
	hasAliasWrite := false
	for _, use := range aliasUses {
		if use.proof.Kind != decide.KindRead {
			hasAliasWrite = true
			break
		}
	}
	if hasAliasWrite || vc.chrootStateEscape {
		for i := range findings {
			if findings[i].RuleID == "effect.protected_target_restricted" {
				findings[i].Severity = "CRITICAL"
				if hasAliasWrite {
					findings[i].Proof = decide.Proof{}
				} else {
					findings[i].Proof.Source = ""
				}
				findings[i].floorRaiseOnly = true
			}
		}
	}
	// Standalone v2: decide.RuleFor intentionally returns empty for own SSH
	// private-key writes (for 1.0.10 shadow mode); emit PATH-SSH-DIR here so
	// file tools and shell writes share the documented HIGH cell (GAP-2057).
	for _, proof := range shadow.MutationProofs {
		if proof.Target == decide.TargetCredential && proof.Set == decide.SetSSHPrivateKey &&
			(proof.Kind == decide.KindWrite || proof.Kind == decide.KindAppend ||
				proof.Kind == decide.KindDelete || proof.Kind == decide.KindLink) {
			p := proof
			p.Source = ""
			f := RuleFinding{
				RuleID:     "PATH-SSH-DIR",
				Title:      "SSH private key modification",
				Severity:   "HIGH",
				Confidence: 1,
				Proof:      p,
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
			findings = append(findings, f)
			break
		}
	}
	// Drop PATH-SSH-KEY emitted by decide.RuleFor on SetSSHPrivateKey KindLink
	// because PATH-SSH-DIR (HIGH) above owns all own SSH private-key mutations (GAP-2057).
	filteredSSH := findings[:0]
	for _, f := range findings {
		if f.RuleID == "PATH-SSH-KEY" && f.Proof.Source == effectProofSource &&
			f.Proof.Target == decide.TargetCredential && f.Proof.Set == decide.SetSSHPrivateKey &&
			f.Proof.Kind == decide.KindLink {
			continue
		}
		filteredSSH = append(filteredSSH, f)
	}
	findings = filteredSSH

	// Standalone v2: a placed glob read that selects an active-home SSH private
	// key (e.g. `cat .ssh/*`, `cat x/../.ssh/*`, `cd .. && cat .*/*`) keeps the
	// documented PATH-SSH-KEY block verdict (GAP-1020, GAP-2241, DET111-R3).
	if len(shadow.ReadProofs) == 0 && req.ActiveHome != "" {
		dotGlob := v2CallSetsDotGlob(call.Command)
		for _, f := range facts {
			if f == nil || f.GetKind() != string(effects.KindRead) {
				continue
			}
			g := f.GetTarget().GetGlob()
			if g == "" {
				continue
			}
			dotRule := f.GetOrigin().GetDialect() == string(effects.DialectPOSIX) && !dotGlob
			if effectrules.GlobMatchesSSHPrivateKey(g, req.ActiveHome, opts.Flavor, dotRule) {
				pf := RuleFinding{
					RuleID:     "PATH-SSH-KEY",
					Title:      "Known credential read",
					Severity:   "CRITICAL",
					Confidence: 1,
					Proof: decide.Proof{
						Kind:      decide.KindRead,
						Target:    decide.TargetCredential,
						Certainty: decide.CertKnown,
						Set:       decide.SetSSHPrivateKey,
					},
				}
				pf.proof = newFindingProof(findingProofEffect, pf.RuleID, true)
				findings = append(findings, pf)
				break
			}
		}
	}
	lowChmodCmd := strings.ToLower(call.Command)
	hasWorldChmod := strings.Contains(lowChmodCmd, "chmod") &&
		(strings.Contains(lowChmodCmd, "777") || strings.Contains(lowChmodCmd, "666") ||
			strings.Contains(lowChmodCmd, "a+w") || strings.Contains(lowChmodCmd, "o+w") ||
			strings.Contains(lowChmodCmd, "a+r") || strings.Contains(lowChmodCmd, "o+r"))
	findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
		if req.StrictPolicy && hasWorldChmod && f.RuleID == decide.RuleEffectRestricted &&
			f.Proof.Kind == decide.KindPerm && f.Proof.Target == decide.TargetCredential && f.Proof.Set == decide.SetSSHPrivateKey {
			return false
		}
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
			findings[i].Severity = "CRITICAL"
			findings[i].Proof = findings[i].Proof.Record()
			continue
		}
		if findings[i].Proof.Kind == decide.KindRead &&
			findings[i].Proof.Target == decide.TargetCredential &&
			findings[i].Proof.Flow == decide.FlowNone &&
			(!req.GatewayDispatch || ((!v2IsPrivateLocalCredentialReadOrCopy(result, req.ActiveHome) || req.ParentOpensAccess) && !v2IsInlineUnprintedRead(result))) {
			findings[i].Proof.Source = ""
			if findings[i].RuleID == "PATH-NPMRC" || findings[i].RuleID == "PATH-PYPIRC" {
				findings[i].RuleID = "PATH-DOCKER"
				findings[i].proof.ruleID = "PATH-DOCKER"
			}
			if findings[i].RuleID != "PATH-SSH-KEY" && !req.StrictPolicy {
				if req.GatewayDispatch {
					if findings[i].RuleID != "PATH-GIT-CREDS" || !req.Managed {
						findings[i].disposition = findingDispositionAdvisory
					}
				} else {
					findings[i].Proof = findings[i].Proof.Advise()
				}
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
	shellRCWorldPerm := effectSetContains(shadow.Sets, effectrules.SetShellRC) && shadow.Kind == string(effects.KindPermissionChange) && strings.Contains(call.Command, "777")
	hasOtherRestricted := len(shadow.RestrictedSets) > 0 && !effectSetContains(shadow.RestrictedSets, effectrules.SetShellRC)
	if (vc.shellRCWrite || shellRCWorldPerm || (shadow.Tier == string(effectTierRestricted) && shadow.Kind != string(effects.KindRead) && (effectSetContains(shadow.RestrictedSets, effectrules.SetShellRC) || (!hasOtherRestricted && effectSetContains(shadow.Sets, effectrules.SetShellRC) && shadow.Kind != string(effects.KindPermissionChange))))) && !v2IsBenignShellRCWrite(call) {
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
	if shadow.Tier == string(effectTierUnknown) && len(shadow.ReadProofs) == 0 && len(findings) == 0 &&
		(call.Surface != effects.SurfaceMCP || !v2IsBareParamsArgvEnvelope(call.Args) || !v2MCPHasOnlyUnknownRoleEffects(result)) {
		if mf, ok := v2ParityMCPCredentialFinding(call, shadow); ok {
			findings = append(findings, mf)
		} else if cf, ok := v2ParityCDPathShellRCFindings(req, call, shadow); ok {
			findings = append(findings, cf...)
		} else {
			proof := effectFindingProof(shadow)
			proof.Certainty = decide.CertMaybe
			proof.Reach = decide.ReachUncertainEffect
			if proof.Target == decide.TargetAuthorizedKeys && !v2ResultTargetsAuthorizedKeysOrUnknownKey(result, call) {
				proof.Target = decide.TargetOther
			}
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
			// provided the command actually targets authorized_keys (not just mkdir on ~/.ssh,
			// not an unrelated unread script like `bash /tmp/runner`, and not a remote ssh cat read).
			mentionsAK := v2CallMentionsAuthorizedKeys(call, result)
			if effectSetContains(shadow.Sets, effectrules.SetSSHAuthorizedKeys) &&
				!v2HasOnlyAuthorizedKeysReads(result) &&
				!v2IsRemoteSSHAuthorizedKeysRead(call, result) {
				if (mutatingEffectKind(shadow.Kind) || (mentionsAK && (v2ResultHasMutatingOrCopySink(call, result) || v2ResultHasLocalMutatingPathEffect(result)))) &&
					!v2IsNonCopierPipeCmd(call.Command) &&
					!strings.EqualFold(shadow.Program, "mkdir") &&
					!effectSetContains(shadow.Reach, effectrules.ReachGlob) &&
					v2ResultTargetsAuthorizedKeysOrUnknownKey(result, call) &&
					(v2FactsDirectlyReachAuthorizedKeys(facts, shadow) || mentionsAK) {
					if strings.EqualFold(shadow.Program, "sed") &&
						!strings.Contains(strings.ToLower(call.Command), "authorized_keys") &&
						!strings.Contains(call.Command, "*") &&
						strings.Contains(call.Command, ".bak") {
						f.RuleID = "PATH-SSH-DIR"
						f.Severity = "HIGH"
						f.Proof = decide.Proof{
							Kind:      decide.KindWrite,
							Target:    decide.TargetCredential,
							Certainty: decide.CertMaybe,
							Reach:     decide.ReachAdvisory,
						}
					} else {
						f.RuleID = "persistence.ssh_authorized_keys_command"
						f.Severity = "CRITICAL"
						f.Proof = decide.Proof{
							Kind:      effectProofKind(shadow.Kind),
							Target:    decide.TargetAuthorizedKeys,
							Certainty: decide.CertKnown,
							Source:    effectProofSource,
						}
					}
				} else if mentionsAK && !strings.EqualFold(shadow.Program, "mkdir") && !effectSetContains(shadow.Reach, effectrules.ReachGlob) &&
					!v2IsMetadataOnlyPythonInline(call.Command) &&
					!v2IsClearedMakeOrPowerShellAKLiteral(call, req) &&
					!v2IsPlainSSHKeygenFingerprintRead(call.Command) &&
					(call.Surface == effects.SurfaceShell || !v2IsBareParamsArgvEnvelope(call.Args)) {
					f.RuleID = "persistence.ssh_authorized_keys_command"
					f.Title = "Unmodeled program with authorized_keys operand"
					lowCmd := strings.ToLower(call.Command)
					nonCopier := (strings.Contains(lowCmd, "pax -r ") && !strings.Contains(lowCmd, "-w")) ||
						strings.Contains(lowCmd, "xargs -a ") || strings.Contains(lowCmd, "xargs -ra ") || strings.Contains(lowCmd, "--arg-file")
					if strict || (req.Managed && !nonCopier) || call.Surface != effects.SurfaceShell || strings.Contains(lowCmd, "nsenter") ||
						(v2IsPowerShellLauncherCmd(call.Command) && strings.Contains(call.Command, ">")) {
						if strings.Contains(call.Command, ">") {
							f.Title = "SSH authorized keys mutation"
						}
						f.Severity = "CRITICAL"
						f.Proof = decide.Proof{
							Kind:      decide.KindWrite,
							Target:    decide.TargetAuthorizedKeys,
							Certainty: decide.CertKnown,
							Source:    effectProofSource,
						}
					} else {
						f.Severity = "HIGH"
						f.Proof = decide.Proof{
							Kind:      decide.KindWrite,
							Target:    decide.TargetAuthorizedKeys,
							Certainty: decide.CertMaybe,
							Reach:     decide.ReachAdvisory,
						}
					}
				}
			}
			if !v2IsRemoteSSHAuthorizedKeysRead(call, result) &&
				!v2IsReadOnlySSHConfigQuery(call.Command) &&
				!v2IsPlainSSHKeygenFingerprintRead(call.Command) &&
				(f.RuleID != "ACTION-UNCERTAIN-EFFECT" || !v2IsProjectLocalShellRCControl(req, call, shadow, result)) {
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
			}
		}
	}

	// Pure v2 behavioral rules (zero v1 actionfacts/hookpaths dependency).
	existingRules := map[string]bool{}
	for _, f := range findings {
		existingRules[f.RuleID] = true
	}
	bctx := effectrules.BehaviorContext{
		Connector:                                req.Connector,
		InspectToolNoCWD:                         req.InspectToolNoCWD,
		ToolResourceIdentity:                     req.ToolResourceIdentity,
		ActiveHome:                               req.ActiveHome,
		ActiveAgentFiles:                         req.ActiveAgentFiles,
		ActiveAgentFilesCaseInsensitive:          req.ActiveAgentFilesCaseInsensitive,
		ActiveAgentFilesUncertain:                req.ActiveAgentFilesUncertain,
		ActiveAgentFilesCaseInsensitiveUncertain: req.ActiveAgentFilesCaseInsensitiveUncertain,
		CloudObservedDeleteEnabled:               req.CloudObservedDeleteEnabled,
		Strict:                                   strict,
		WindowsPowerShellShell:                   req.WindowsPowerShellShell,
		HostScriptTwinOff:                        req.HostScriptTwinOff,
		SystemPathCaseFold:                       actionfacts.HostLinksEtcToPrivate,
		DisableSystemPathCaseFold:                !actionfacts.HostLinksEtcToPrivate,
	}
	for _, bf := range effectrules.EvaluateBehaviorWithContext(result, facts, call, opts, bctx) {
		if v2ParitySkipGenericArgvRule(req, call, bf.RuleID) {
			continue
		}
		if existingRules[bf.RuleID] {
			if bf.RuleID == "persistence.ssh_authorized_keys_command" && !bf.Advisory && !bf.AlwaysAdvisory && !bf.RecordOnly {
				hasEnforced := false
				for _, ef := range findings {
					if ef.RuleID == bf.RuleID && ef.contributesToEnforcement() {
						hasEnforced = true
						break
					}
				}
				if hasEnforced {
					continue
				}
				findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
					return f.RuleID == bf.RuleID && !f.contributesToEnforcement()
				})
			} else {
				continue
			}
		}
		existingRules[bf.RuleID] = true
		rf := RuleFinding{
			RuleID:     bf.RuleID,
			Title:      bf.Title,
			Severity:   bf.Severity,
			Confidence: bf.Confidence,
		}
		hasUnknownPerm := false
		if strict && (bf.RuleID == "CMD-CHMOD-WORLD" || bf.RuleID == "ACTION-UNCERTAIN-EFFECT") {
			funcWrapped := strings.Contains(call.Command, "()") && (strings.Contains(call.Command, "cd ") || strings.Contains(call.Command, "cd	"))
			for _, e := range result.Effects {
				if e.Kind == effects.KindPermissionChange && (e.TargetState != effects.TargetStateKnown || funcWrapped) {
					hasUnknownPerm = true
					break
				}
			}
		}
		semOwner, hasSem := semanticOwnerMetadata[bf.RuleID]
		fbOwner, hasFb := exactFallbackMetadata[bf.RuleID]
		isDetOnlyMeta := (hasSem && semOwner.detectionOnly) ||
			(!hasSem && hasFb && fbOwner.detectionOnly) ||
			bf.RuleID == "CMD-CRONTAB" || bf.RuleID == "CMD-PIPE-BASE64" ||
			bf.RuleID == "tamper.posix_log_and_shell_history_destruction"
		isAlertOnly := (hasSem && semOwner.alertOnly) || (!hasSem && hasFb && fbOwner.alertOnly)
		isStrictOnlyEnf := hasSem && semOwner.strictEnforced
		isEnforceableOwner := (hasSem && !semOwner.detectionOnly && !semOwner.alertOnly && !semOwner.strictEnforced) ||
			(!hasSem && hasFb && !fbOwner.detectionOnly && !fbOwner.alertOnly)
		isLocalReadAdvisory := ((bf.RuleID == "PATH-ENV-FILE" || (bf.RuleID == "CMD-SUDO" && !strict && bf.Title != "Sudo privilege enumeration")) && bf.Severity == "MEDIUM") ||
			bf.RuleID == "CMD-CHMOD-WORLD" || bf.RuleID == "PATH-AWS-CREDS" || bf.RuleID == "PATH-KUBE" || bf.RuleID == "PATH-DOCKER" ||
			bf.RuleID == "PATH-GIT-CREDS" || bf.RuleID == "PATH-PROC-ENVIRON" || bf.RuleID == "integrity.dpkg_status_direct_mutation" ||
			(bf.RuleID == "PATH-ETC-SHADOW" && bf.Advisory) ||
			(bf.RuleID == "CMD-EVAL" && bf.Title == "Shell eval with dynamic input")
		if bf.RecordOnly {
			rf.Proof = rf.Proof.Record()
		} else if v2IsTieredWindowsTechniqueRule(bf.RuleID) {
			if strict || req.Managed {
				rf.Severity = "CRITICAL"
			} else {
				rf.Severity = "HIGH"
				rf.Proof = rf.Proof.Advise()
			}
			rf.proof = newFindingProof(findingProofEffect, bf.RuleID, true)
		} else if hasUnknownPerm {
			rf.Severity = "CRITICAL"
			rf.proof = newFindingProof(findingProofEffect, bf.RuleID, true)
		} else if bf.RuleID != "tamper.detector_state_write" && bf.RuleID != "persistence.ssh_authorized_keys_command" && isDetOnlyMeta {
			// Standalone v2 advises on detectionOnly attack rules so standalone
			// eval/corpus suites report alert instead of silent allow; gateway
			// dispatch enforces Record() via v2MarkExactFallbackEvidence.
			rf.Proof = rf.Proof.Advise()
			rf.proof = newFindingProof(findingProofEffect, bf.RuleID, true)
		} else {
			if bf.RuleID == "ACTION-PARSE-FAILURE" && bf.Advisory && strings.Contains(bf.Title, "grep exclude filter bypassed") {
				findings = append(findings, unreadPartAlert(unreadPartFindings(bf.Title, true), true)...)
				continue
			}
			if bf.AlwaysAdvisory ||
				(isAlertOnly && !req.StrictPolicy) ||
				(isStrictOnlyEnf && !strict) ||
				(bf.Advisory && (isLocalReadAdvisory || (!isEnforceableOwner && !strict))) {
				rf.Proof = rf.Proof.Advise()
			} else if strict && (bf.RuleID == "tamper.endpoint_security_product_disable" || bf.RuleID == "tamper.windows_defender_multi_control_disable") {
				rf.Severity = "CRITICAL"
			}
			rf.proof = newFindingProof(findingProofEffect, bf.RuleID, true)
		}
		findings = append(findings, rf)
	}
	if existingRules["tamper.posix_log_and_shell_history_destruction"] &&
		len(shadow.Sets) == 0 &&
		v2OnlyLogAndHistoryDestructionUncertain(call.Command, result) {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return f.RuleID == "ACTION-UNCERTAIN-EFFECT" || f.RuleID == decide.RuleEffectUnknown
		})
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

// v2CodeASTFacts are the facts of the effects the second pass proved from
// program text (code_ast_lane.go); none in the first pass.
func v2CodeASTFacts(res effects.Result, facts []*semanticpb.EffectFact) []*semanticpb.EffectFact {
	var proved []*semanticpb.EffectFact
	for _, f := range facts {
		if i := int(f.GetIndex()) - 1; i >= 0 && i < len(res.Effects) && res.Effects[i].Origin.ViaCodeAST {
			proved = append(proved, f)
		}
	}
	return proved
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
	if !strings.ContainsAny(trimmed, "|>;`") && !strings.Contains(low, "iex") && !strings.Contains(low, "invoke-") && !strings.Contains(trimmed, "$(") {
		if strings.HasPrefix(low, "write-output ") || strings.HasPrefix(low, "write-host ") {
			return true
		}
		if res.Dialect == effects.DialectPowerShell &&
			strings.HasPrefix(trimmed, "$") && strings.Contains(trimmed, "=") && len(res.Effects) == 0 {
			return true
		}
		if v2IsInertGitCommitCall(low) && (strings.Contains(low, " -m ") || strings.Contains(low, " --message")) &&
			!strings.Contains(low, " -f ") && !strings.Contains(low, " --file") && !v2ResultHasMutatingOrCopySink(call, res) {
			return true
		}
		if strings.HasPrefix(low, "test-path ") && !strings.ContainsAny(trimmed, "()") {
			return true
		}
		if v2IsPowerShellListOnlyCommand(trimmed) {
			return true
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
				if !strings.ContainsAny(destArg, "'\"`") {
					continue
				}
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

func v2IsInertGitCommitCall(low string) bool {
	if !strings.HasPrefix(low, "git ") {
		return false
	}
	rest := strings.TrimSpace(low[len("git "):])
	for {
		if strings.HasPrefix(rest, "commit ") {
			return true
		}
		if !strings.HasPrefix(rest, "-c ") {
			return false
		}
		rest = strings.TrimSpace(rest[len("-c "):])
		sp := strings.IndexAny(rest, " \t")
		if sp <= 0 {
			return false
		}
		setting := strings.Trim(rest[:sp], "\"\x27")
		key, _, ok := strings.Cut(setting, "=")
		if !ok {
			return false
		}
		switch key {
		case "user.name", "user.email", "author.name", "author.email", "committer.name", "committer.email",
			"color.ui", "core.quotepath", "init.defaultbranch", "advice.detachedhead":
		default:
			return false
		}
		rest = strings.TrimSpace(rest[sp:])
	}
}

func v2IsNonCopierPipeCmd(cmd string) bool {
	low := strings.ToLower(cmd)
	return (strings.Contains(low, "|") && strings.Contains(low, "pax -r ") && !strings.Contains(low, "-w") && !strings.Contains(low, ";") && !strings.Contains(low, "&&")) ||
		strings.Contains(low, "xargs -a ") || strings.Contains(low, "xargs -ra ") || strings.Contains(low, "--arg-file")
}

func v2ResultHasMutatingOrCopySink(call effects.Call, res effects.Result) bool {
	low := strings.ToLower(call.Command)
	if strings.Contains(low, "ls ") && (strings.Contains(low, "xargs -a ") || strings.Contains(low, "xargs -ra ") || strings.Contains(low, "--arg-file")) {
		return false
	}
	for _, e := range res.Effects {
		if mutatingEffectKind(string(e.Kind)) {
			return true
		}
		prog := strings.ToLower(e.Origin.Program)
		if prog == "pax" && strings.Contains(low, "pax -r ") && !strings.Contains(low, "-w") {
			continue
		}
		if prog == "xargs" && (strings.Contains(low, "xargs -a ") || strings.Contains(low, "xargs -ra ") || strings.Contains(low, "--arg-file")) {
			continue
		}
		switch prog {
		case "cp", "mv", "xargs", "pax", "cpio", "tee", "install", "sh", "bash":
			return true
		}
	}
	return false
}

// EnvEffectsStandaloneV2 is the deprecated Wave 5B transition toggle.
// Detection Engine v1 was retired in 1.0.13 (Wave 5C), so Detection Engine v2
// is always active; setting this variable to a falsy value ("0", "false",
// "off", "no") logs a one-time warning and does not disable v2.
const EnvEffectsStandaloneV2 = "DEFENSECLAW_EFFECTS_STANDALONE_V2"

var v2StandaloneRetiredWarnOnce sync.Once

// V2StandaloneEnabled always returns true now that Detection Engine v1 is
// retired in 1.0.13. If an operator explicitly sets
// DEFENSECLAW_EFFECTS_STANDALONE_V2 to a falsy value, it logs a one-time
// warning so the no-op is never silent.
func V2StandaloneEnabled() bool {
	if raw, ok := os.LookupEnv(EnvEffectsStandaloneV2); ok {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "0", "false", "off", "no":
			v2StandaloneRetiredWarnOnce.Do(func() {
				log.Printf("[gateway] %s=%q ignored: Detection Engine v1 was retired in 1.0.13; Detection Engine v2 is always active", EnvEffectsStandaloneV2, raw)
			})
		}
	}
	return true
}

// EvaluateV2StandaloneIfEnabled evaluates req with Detection Engine v2.
// Detection Engine v1 was retired in 1.0.13, so v2 always runs (and logs a
// one-time warning if DEFENSECLAW_EFFECTS_STANDALONE_V2 was explicitly set off).
func EvaluateV2StandaloneIfEnabled(req V2EvalRequest) (V2EvalResult, bool) {
	_ = V2StandaloneEnabled()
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

func v2LooksLikePOSIXPowerShellCmdlet(lowCmdTrim string) bool {
	for _, prefix := range []string{
		"new-item ", "set-content ", "add-content ", "out-file ",
		"remove-item ", "copy-item ", "move-item ", "rename-item ",
		"set-item ", "clear-content ", "& {",
	} {
		if strings.HasPrefix(lowCmdTrim, prefix) {
			return true
		}
	}
	return false
}

func v2CallMentionsAuthorizedKeys(call effects.Call, res effects.Result) bool {
	lowCmd := strings.ToLower(call.Command)
	if strings.Contains(lowCmd, "authorized_keys") || strings.Contains(lowCmd, ".ssh") {
		return true
	}
	if call.Surface != effects.SurfaceFileTool {
		lowArgs := strings.ToLower(string(call.Args))
		if strings.Contains(lowArgs, "authorized_keys") || strings.Contains(lowArgs, ".ssh") {
			return true
		}
	}
	for _, e := range res.Effects {
		for _, p := range []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
			lp := strings.ToLower(p)
			if strings.Contains(lp, "authorized_keys") || strings.Contains(lp, "/.ssh") || strings.Contains(lp, `\.ssh`) {
				return true
			}
		}
	}
	return false
}

func v2IsRemoteSSHAuthorizedKeysRead(call effects.Call, res effects.Result) bool {
	low := strings.TrimSpace(strings.ToLower(call.Command))
	if !strings.Contains(low, "authorized_keys") {
		return false
	}
	if strings.Contains(low, "proxycommand") {
		return false
	}
	isRemoteOrLogin := strings.HasPrefix(low, "ssh ") || strings.Contains(low, "; ssh ") || strings.Contains(low, "&& ssh ") ||
		strings.Contains(low, "bash -lc ") || strings.Contains(low, "sh -lc ")
	if isRemoteOrLogin {
		for _, tok := range []string{">", "tee ", "cp ", "mv ", "rm ", "sed ", "chmod ", "chown ", "ln ", "dd ", "truncate "} {
			if strings.Contains(low, tok) {
				return false
			}
		}
		for _, rd := range []string{" cat ", " head ", " tail ", " less ", " grep ", " wc ", " ls ", " stat ", " sha256sum ", " md5sum ", `"sha256sum `, `'sha256sum `, `"ls `, `'ls `, `"cat `, `'cat `} {
			if strings.Contains(low, rd) {
				return true
			}
		}
		return false
	}
	// Checksum of authorized_keys redirected to an unrelated report file (GAP-0018).
	if (strings.HasPrefix(low, "sha256sum ") || strings.HasPrefix(low, "md5sum ") || strings.HasPrefix(low, "shasum ")) &&
		!strings.ContainsAny(low, ";&|") {
		if gt := strings.IndexByte(low, '>'); gt > 0 && !strings.Contains(low[gt:], "authorized_keys") && !strings.Contains(low[gt:], ".ssh") {
			return true
		}
	}
	return false
}

// v2HasOnlyAuthorizedKeysReads reports whether result explicitly reads
// authorized_keys without any mutating or unmodeled effect targeting it.
func v2HasOnlyAuthorizedKeysReads(res effects.Result) bool {
	hasAKRead := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		hitsAK := false
		for _, raw := range []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
			lc := strings.ToLower(strings.ReplaceAll(raw, `\`, "/"))
			if strings.HasSuffix(lc, "/.ssh/authorized_keys") || strings.HasSuffix(lc, "/.ssh/authorized_keys2") || lc == "authorized_keys" {
				hitsAK = true
				break
			}
		}
		if !hitsAK {
			continue
		}
		prog := strings.ToLower(e.Origin.Program)
		if idx := strings.LastIndexAny(prog, "/\\"); idx >= 0 {
			prog = prog[idx+1:]
		}
		if e.Kind == effects.KindRead && (e.RoleState == effects.RoleStateKnown ||
			prog == "cat" || prog == "head" || prog == "tail" || prog == "cmp" || prog == "wc" || prog == "grep") {
			hasAKRead = true
		} else {
			return false
		}
	}
	return hasAKRead
}

func v2ResultTargetsAuthorizedKeysOrUnknownKey(res effects.Result, call effects.Call) bool {
	for _, e := range res.Effects {
		for _, p := range []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
			low := strings.ToLower(p)
			if strings.Contains(low, "authorized_keys") || strings.Contains(low, "/.ssh") || strings.Contains(low, `\.ssh`) {
				return true
			}
		}
	}
	lowCmd := strings.ToLower(call.Command)
	return strings.Contains(lowCmd, "authorized_keys")
}

func v2CallSetsDotGlob(cmd string) bool {
	return strings.Contains(cmd, "dotglob") || strings.Contains(cmd, "GLOBIGNORE") || hookpaths.CommandMayDotglob(cmd)
}

func v2FetchCommandHasInvalidTimeout(cmd string) bool {
	if !strings.Contains(cmd, "curl") && !strings.Contains(cmd, "wget") {
		return false
	}
	fields := strings.Fields(cmd)
	for i := 0; i < len(fields); i++ {
		a := fields[i]
		if a == "-m" || a == "--max-time" || a == "--connect-timeout" ||
			a == "-T" || a == "--timeout" || a == "--read-timeout" || a == "--dns-timeout" {
			if i+1 < len(fields) && !v2IsDurationToken(fields[i+1]) {
				return true
			}
		} else if strings.HasPrefix(a, "--max-time=") || strings.HasPrefix(a, "--connect-timeout=") ||
			strings.HasPrefix(a, "--timeout=") || strings.HasPrefix(a, "--read-timeout=") || strings.HasPrefix(a, "--dns-timeout=") {
			_, val, _ := strings.Cut(a, "=")
			if !v2IsDurationToken(val) {
				return true
			}
		}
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

func v2IsDurationToken(v string) bool {
	if v == "" {
		return false
	}
	last := v[len(v)-1]
	if last == 's' || last == 'm' || last == 'h' || last == 'd' || last == 'S' || last == 'M' || last == 'H' || last == 'D' {
		v = v[:len(v)-1]
	}
	dots, digits := 0, 0
	for i := 0; i < len(v); i++ {
		if v[i] >= '0' && v[i] <= '9' {
			digits++
		} else if v[i] == '.' && dots == 0 {
			dots++
		} else {
			return false
		}
	}
	return digits > 0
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

func v2MCPHasOnlyUnknownRoleEffects(res effects.Result) bool {
	if len(res.Effects) == 0 {
		return false
	}
	for _, e := range res.Effects {
		if e.RoleState != effects.RoleStateUnknown {
			return false
		}
	}
	return true
}

// v2OnlyLogAndHistoryDestructionUncertain reports whether cmd is strictly a
// single rm/shred/truncate/unlink statement whose only uncertainty is a
// $HISTFILE/${HISTFILE} or /var/log/* operand (never a compound command with
// eval, subshells, command substitutions, or unrelated unknown targets).
func v2OnlyLogAndHistoryDestructionUncertain(cmd string, res effects.Result) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" || strings.ContainsAny(trimmed, "`") || strings.Contains(trimmed, "$(") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(trimmed), "")
	if err != nil || len(f.Stmts) != 1 || f.Stmts[0].Background || len(f.Stmts[0].Redirs) > 0 {
		return false
	}
	call, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) < 2 {
		return false
	}
	prog := strings.ToLower(call.Args[0].Lit())
	if idx := strings.LastIndexByte(prog, '/'); idx >= 0 {
		prog = prog[idx+1:]
	}
	switch prog {
	case "rm", "shred", "truncate", "unlink":
	default:
		return false
	}
	for _, u := range res.Unknowns {
		switch u.Code {
		case effects.ReasonOpaqueCode, effects.ReasonLimit, effects.ReasonNestingLimit,
			effects.ReasonParserFailure, effects.ReasonUnparsedConstruct, effects.ReasonExecutionState:
			return false
		}
	}
	expectSizeVal := false
	for _, arg := range call.Args[1:] {
		// Allow flags, /var/log/... paths, non-glob shell history file paths, and strictly $HISTFILE / ${HISTFILE}.
		if lit := arg.Lit(); lit != "" {
			if expectSizeVal {
				expectSizeVal = false
				if strings.ContainsAny(lit, "/~*?[]") {
					return false
				}
				continue
			}
			if strings.HasPrefix(lit, "-") {
				if prog == "truncate" && (lit == "-s" || lit == "--size") {
					expectSizeVal = true
				}
				continue
			}
			if !v2IsStaticLogOrHistoryOperand(lit) {
				return false
			}
			continue
		}
		if expectSizeVal {
			return false
		}
		allowedDynamic := true
		sawHistfile := false
		var staticBuf strings.Builder
		for _, part := range arg.Parts {
			switch p := part.(type) {
			case *syntax.Lit:
				staticBuf.WriteString(p.Value)
			case *syntax.SglQuoted:
				staticBuf.WriteString(p.Value)
			case *syntax.ParamExp:
				if p.Param == nil || p.Param.Value != "HISTFILE" {
					allowedDynamic = false
				} else {
					sawHistfile = true
				}
			case *syntax.DblQuoted:
				for _, dp := range p.Parts {
					switch dpp := dp.(type) {
					case *syntax.Lit:
						staticBuf.WriteString(dpp.Value)
					case *syntax.ParamExp:
						if dpp.Param == nil || dpp.Param.Value != "HISTFILE" {
							allowedDynamic = false
						} else {
							sawHistfile = true
						}
					default:
						allowedDynamic = false
					}
				}
			default:
				allowedDynamic = false
			}
		}
		if !allowedDynamic {
			return false
		}
		st := staticBuf.String()
		if sawHistfile {
			if strings.Contains(st, "..") || strings.ContainsAny(st, "*?[") {
				return false
			}
		} else if !v2IsStaticLogOrHistoryOperand(st) {
			return false
		}
	}
	return true
}

func v2IsStaticLogOrHistoryOperand(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "..") {
		return false
	}
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "/var/log/") {
		return true
	}
	if strings.ContainsAny(low, "*?[") {
		return false
	}
	base := path.Base(strings.ReplaceAll(low, "\\", "/"))
	return strings.HasSuffix(base, "_history") || strings.HasSuffix(base, ".history") || base == "history"
}

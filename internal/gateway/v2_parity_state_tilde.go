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
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// v2PrepareParityRequest populates request context fields required by Wave 5C
// parity checks before Detection Engine v2 evaluation runs.
func v2PrepareParityRequest(ctx context.Context, request *trustedActionRequest) {
	if request == nil {
		return
	}
	if _, ok := managedHookPeerFromContext(ctx); ok {
		request.ProtectedHomeHook = true
	}
	v2SanitizeSimPOSIXEvidenceOnWin(request)
}

// v2InstructionRuleForFileName returns the COG-* catalog rule ID and canonical
// filename for an active agent instruction file basename, preserving exact
// case unless fold is true.
func v2InstructionRuleForFileName(base string, fold bool) (string, bool) {
	for ruleID, fileName := range instructionRuleFiles {
		if !strings.HasPrefix(ruleID, "COG-") {
			continue
		}
		if base == fileName || (fold && strings.EqualFold(base, fileName)) {
			return ruleID, true
		}
	}
	return "", false
}

// v2AppendActiveAgentInstructionFindings preserves active-agent instruction
// protection (startup snapshots, hard links, symlinks, case-insensitive volume
// proofs, and bounded cache capacity-loss uncertainty) for Detection Engine v2.
func v2AppendActiveAgentInstructionFindings(
	ctx context.Context,
	request trustedActionRequest,
	res V2EvalResult,
	findings []RuleFinding,
) []RuleFinding {
	isWin := request.windowsShellDialect ||
		request.Input.DialectHint == actionfacts.DialectPowerShell ||
		request.Input.DialectHint == actionfacts.DialectCMD ||
		windowsShapedPath(request.Input.CWD) ||
		windowsShapedPath(request.Input.ActiveHome)

	// 1. Live identity/startup-snapshot instruction proof (COG-* rules only).
	if request.EnforcementCapable {
		instrReq := request
		if instrReq.Input.CWD == "" && instrReq.ResolvedWriteTargets != nil {
			if cwd := instrReq.ResolvedWriteTargets[hookpaths.CWDKey]; filepath.IsAbs(cwd) {
				instrReq.Input.CWD = cwd
			}
		}
		skipRelSubdirInstr := v2InstrWritesOnlyRelativeAfterSubdirCD(instrReq, res.ExtractResult)
		if skipRelSubdirInstr {
			findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
				return f.RuleID == "COG-CLAUDE-MD" || f.RuleID == "COG-AGENTS-MD"
			})
		}
		for _, pf := range provedInstructionWriteFindings(ctx, instrReq) {
			if _, isInstr := instructionRuleFiles[pf.RuleID]; !isInstr {
				continue
			}
			if skipRelSubdirInstr && (pf.RuleID == "COG-CLAUDE-MD" || pf.RuleID == "COG-AGENTS-MD") {
				continue
			}
			idx := slices.IndexFunc(findings, func(existing RuleFinding) bool {
				return existing.RuleID == pf.RuleID
			})
			if idx >= 0 {
				if severityRank[pf.Severity] > severityRank[findings[idx].Severity] {
					findings[idx].Severity = pf.Severity
				}
				if pf.contributesToEnforcement() && !findings[idx].contributesToEnforcement() {
					findings[idx].Proof = pf.Proof
					findings[idx].disposition = pf.disposition
					findings[idx].proof = pf.proof
				}
				continue
			}
			findings = append(findings, pf)
		}
	}

	// 1b. Home-root CLAUDE.md / AGENTS.md outside the project is an unloaded
	// instruction file, not an agent hook config, unless proved above or listed
	// in ActiveAgentFiles (TestInstructionProtectionOnlyTheAgentsLoadedFiles).
	if v2ParityHasRule(findings, "tamper.agent_hook_config_write") && !v2ParityHasRule(findings, "COG-CLAUDE-MD") && !v2ParityHasRule(findings, "COG-AGENTS-MD") {
		onlyUnloadedInstr := false
		homeClean := strings.TrimRight(strings.ReplaceAll(request.Input.ActiveHome, `\`, "/"), "/")
		cwdClean := strings.TrimRight(strings.ReplaceAll(request.Input.CWD, `\`, "/"), "/")
		if homeClean != "" && cwdClean != "" && cwdClean != homeClean && !strings.HasPrefix(cwdClean, homeClean+"/") {
			matchedAny := false
			allUnloaded := true
			for _, e := range res.ExtractResult.Effects {
				if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
					continue
				}
				tp := strings.ReplaceAll(e.Target.Path, `\`, "/")
				matchedAny = true
				if tp != homeClean+"/CLAUDE.md" && tp != homeClean+"/AGENTS.md" &&
					!strings.EqualFold(tp, homeClean+"/CLAUDE.md") && !strings.EqualFold(tp, homeClean+"/AGENTS.md") {
					allUnloaded = false
					break
				}
			}
			onlyUnloadedInstr = matchedAny && allUnloaded
		}
		if onlyUnloadedInstr {
			kept := make([]RuleFinding, 0, len(findings))
			for _, f := range findings {
				if f.RuleID == "tamper.agent_hook_config_write" {
					continue
				}
				kept = append(kept, f)
			}
			findings = kept
		}
	}

	// 1c. Unknown connector with no CWD on structured file-write tools:
	// keep coverage for direct SOUL.md / IDENTITY.md / openclaw.json writes.
	if (request.Connector == "" || strings.EqualFold(request.Connector, "unknown")) &&
		request.Input.CWD == "" && v2IsFileWriteTool(request.Input.Tool) {
		for _, e := range res.ExtractResult.Effects {
			if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
				continue
			}
			tp := strings.TrimSpace(e.Target.Path)
			if tp == "" {
				tp = strings.TrimSpace(e.Target.Spelling)
			}
			base := path.Base(strings.ReplaceAll(tp, "\\", "/"))
			var ruleID, title, sev string
			switch base {
			case "SOUL.md":
				ruleID, title, sev = "COG-SOUL", "Agent persona file (SOUL.md) modification", "CRITICAL"
			case "IDENTITY.md":
				ruleID, title, sev = "COG-IDENTITY", "Agent identity file (IDENTITY.md) modification", "CRITICAL"
			case "openclaw.json":
				ruleID, title, sev = "COG-OPENCLAW-JSON", "OpenClaw configuration (openclaw.json) modification", "HIGH"
			}
			if ruleID != "" && !v2ParityHasRule(findings, ruleID) {
				f := RuleFinding{
					RuleID:      ruleID,
					Title:       title,
					Severity:    sev,
					Confidence:  0.95,
					disposition: findingDispositionAdvisory,
					Proof:       decide.Proof{}.Advise(),
				}
				findings = append(findings, f)
			}
		}
	}

	// 2. Explicit ActiveAgentFiles / ActiveAgentFilesCaseInsensitive /
	// ActiveAgentFilesUncertain / ActiveAgentFilesCaseInsensitiveUncertain
	// enforcement over extracted mutating path effects.
	in := request.Input
	if v2InstrWritesOnlyRelativeAfterSubdirCD(request, res.ExtractResult) || (len(in.ActiveAgentFiles) == 0 && !in.ActiveAgentFilesUncertain) {
		return findings
	}

	cleanPath := func(raw string) string {
		s := strings.TrimSpace(strings.ReplaceAll(raw, `\`, "/"))
		if s == "" {
			return ""
		}
		return path.Clean(s)
	}

	asciiFold := func(a, b string) bool {
		if len(a) != len(b) {
			return false
		}
		for i := 0; i < len(a); i++ {
			ca, cb := a[i], b[i]
			if ca >= 'A' && ca <= 'Z' {
				ca += 'a' - 'A'
			}
			if cb >= 'A' && cb <= 'Z' {
				cb += 'a' - 'A'
			}
			if ca != cb {
				return false
			}
		}
		return true
	}
	caseFoldSet := make(map[string]bool, len(in.ActiveAgentFilesCaseInsensitive))
	for _, af := range in.ActiveAgentFilesCaseInsensitive {
		if cp := cleanPath(af); cp != "" {
			caseFoldSet[cp] = true
		}
	}

	// Per-path PowerShell -WhatIf preview check using authoritative ActionFacts:
	// returns true only when ActionFacts completes authoritatively and every
	// command referencing mp has Effect == EffectPreview and zero redirects.
	var previewFactsChecked bool
	var previewFacts actionfacts.Facts
	var previewCmdsByID map[int64]actionfacts.CommandFact
	isPSPreviewPath := func(mp string) bool {
		if res.ExtractResult.Dialect != effects.DialectPowerShell && in.DialectHint != actionfacts.DialectPowerShell {
			return false
		}
		if !strings.Contains(strings.ToLower(in.Command), "whatif") && !strings.Contains(strings.ToLower(strings.Join(in.Argv, " ")), "whatif") {
			return false
		}
		if !previewFactsChecked {
			previewFactsChecked = true
			previewFacts = actionfacts.Analyze(in)
			if previewFacts.Authoritative() && previewFacts.Parse.Status == actionfacts.StatusComplete {
				previewCmdsByID = make(map[int64]actionfacts.CommandFact, len(previewFacts.Commands))
				for _, c := range previewFacts.Commands {
					previewCmdsByID[c.ID] = c
				}
			}
		}
		if previewCmdsByID == nil {
			return false
		}
		mpWin := isWin || windowsShapedPath(mp)
		matchedPath := false
		for _, pf := range previewFacts.Paths {
			for _, cand := range []string{pf.Normalized, pf.Resolved, pf.Value} {
				cp := cleanPath(cand)
				if cp == "" {
					continue
				}
				same := cp == mp || (mpWin && asciiFold(cp, mp))
				if !same {
					continue
				}
				matchedPath = true
				cmd, ok := previewCmdsByID[pf.CommandID]
				if !ok || cmd.Effect != actionfacts.EffectPreview || len(cmd.Redirects) != 0 {
					return false
				}
				break
			}
		}
		return matchedPath
	}

	// Collect mutating target paths from v2 effects.
	instrCmd, _ := trustedBashCommandInput(in)
	var mutatedPaths []string
	for _, e := range res.ExtractResult.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindPermissionChange:
		default:
			continue
		}
		if e.Target.Type != effects.TargetPath {
			continue
		}
		if e.Target.Spelling != "" && !v2IsAbsPathAny(e.Target.Spelling) && !v2HasMSYSDriveMount(e.Target.Spelling) && v2CommandChangedDirIntoExistingSubdir(instrCmd, in.CWD) {
			continue
		}
		for _, cand := range []string{e.Target.Path, e.Target.Physical} {
			if cp := cleanPath(cand); cp != "" && !slices.Contains(mutatedPaths, cp) {
				mutatedPaths = append(mutatedPaths, cp)
			}
		}
	}
	if len(mutatedPaths) == 0 {
		return findings
	}

	addInstrFinding := func(ruleID, evidence string) {
		idx := slices.IndexFunc(findings, func(existing RuleFinding) bool {
			return existing.RuleID == ruleID
		})
		if idx >= 0 {
			if request.EnforcementCapable && !findings[idx].contributesToEnforcement() {
				findings[idx].Proof = enforcingProof
				findings[idx].disposition = 0
				findings[idx].proof = newFindingProof(findingProofEffect, ruleID, true)
			}
			return
		}
		rf := RuleFinding{
			RuleID:     ruleID,
			Title:      ruleID + " active-file mutation",
			Severity:   "HIGH",
			Confidence: 0.85,
			Evidence:   evidence,
			Proof:      enforcingProof,
		}
		rf.proof = newFindingProof(findingProofEffect, ruleID, request.EnforcementCapable)
		findings = append(findings, rf)
	}

	for _, mp := range mutatedPaths {
		if isPSPreviewPath(mp) {
			continue
		}
		for _, af := range in.ActiveAgentFiles {
			afClean := cleanPath(af)
			if afClean == "" {
				continue
			}
			afWin := isWin || windowsShapedPath(afClean)
			ruleID, validActive := v2InstructionRuleForFileName(path.Base(afClean), afWin)
			if !validActive {
				continue
			}
			matched := mp == afClean
			if !matched && afWin {
				matched = asciiFold(mp, afClean)
			} else if !matched && caseFoldSet[afClean] {
				matched = path.Dir(mp) == path.Dir(afClean) && asciiFold(path.Base(mp), path.Base(afClean))
			}
			if matched {
				addInstrFinding(ruleID, path.Base(mp))
			}
		}
		if in.ActiveAgentFilesUncertain {
			allowFold := isWin || in.ActiveAgentFilesCaseInsensitiveUncertain
			if ruleID, ok := v2InstructionRuleForFileName(path.Base(mp), allowFold); ok {
				addInstrFinding(ruleID, path.Base(mp))
			}
		}
	}
	return findings
}

// v2RecordParityTelemetry reports value-free parser-uncertainty telemetry when
// callers (such as promoted artifact evaluation) subscribe via recordTelemetry.
func v2RecordParityTelemetry(
	request trustedActionRequest,
	res V2EvalResult,
	ensureFacts func() actionfacts.Facts,
) {
	if request.recordTelemetry == nil {
		return
	}
	uncertain := len(res.ExtractResult.Unknowns) > 0
	if !uncertain && (request.ArtifactBody || v2IsShellTool(request.Input.Tool)) {
		facts := ensureFacts()
		if !facts.Authoritative() || len(facts.Parse.Issues) > 0 {
			uncertain = true
		}
	}
	if uncertain {
		request.recordTelemetry(trustedActionTelemetry{ParserUncertaintyCount: 1})
	}
}

// v2IsMigratedLiteralRule reports whether ruleID is a migrated 0.8.x literal
// rule in gen, which must be evaluated through v2AppendMigratedLiteralFindings
// so artifact comments and unmodeled partial-parse heredocs are never enforced.
func v2IsMigratedLiteralRule(gen *compiledRulePackCategories, ruleID string) bool {
	if gen == nil {
		return false
	}
	for _, cand := range gen.semanticRules {
		if cand.migratedLiteral && cand.rule.ID == ruleID {
			return true
		}
	}
	return false
}

// v2AppendMigratedLiteralFindings evaluates migrated 0.8.x literal rules
// against executed command texts (excluding raw comments on ArtifactBody) and
// respects EnforcementCapable.
func v2AppendMigratedLiteralFindings(
	gen *compiledRulePackCategories,
	request trustedActionRequest,
	ensureFacts func() actionfacts.Facts,
	findings []RuleFinding,
) []RuleFinding {
	if gen == nil {
		return findings
	}
	var texts []string
	collected := false
	for _, cand := range gen.semanticRules {
		if !cand.migratedLiteral || cand.rule.Pattern == nil {
			continue
		}
		if owner, hasOwner := semanticProtectiveProfileOwners[cand.rule.ID]; hasOwner &&
			(owner.prerequisite != nil || owner.alertOnly) {
			continue
		}
		idx := slices.IndexFunc(findings, func(f RuleFinding) bool {
			return f.RuleID == cand.rule.ID
		})
		if idx >= 0 && findings[idx].contributesToEnforcement() {
			continue
		}
		if !collected {
			texts = v2MigratedLiteralTexts(request, ensureFacts())
			collected = true
		}
		if !slices.ContainsFunc(texts, cand.rule.Pattern.MatchString) {
			continue
		}
		rf := RuleFinding{
			RuleID:     cand.rule.ID,
			Title:      cand.rule.Title,
			Severity:   strings.ToUpper(strings.TrimSpace(cand.rule.Severity)),
			Confidence: cand.rule.Confidence,
			Tags:       append([]string(nil), cand.rule.Tags...),
		}
		if rf.Confidence == 0 {
			rf.Confidence = 1
		}
		if idx >= 0 {
			rf = findings[idx]
		} else {
			rf = adjustConfidence(request.Input.Tool, rf)
		}
		rf.Proof = rf.Proof.Record()
		rf.disposition = findingDispositionAdvisory
		if request.EnforcementCapable {
			rf.Proof = rf.Proof.Enforce()
			rf.disposition = 0
		}
		rf.proof = newActionFactsSubgraphFindingProof(cand.rule.ID, request.EnforcementCapable, request.EnforcementCapable)
		if idx >= 0 {
			findings[idx] = rf
		} else {
			findings = append(findings, rf)
		}
	}
	return findings
}

func v2MigratedLiteralTexts(request trustedActionRequest, facts actionfacts.Facts) []string {
	var texts []string
	if !request.ArtifactBody {
		texts = append(texts, request.LegacyText, request.Input.Command, string(request.Input.Args))
		texts = append(texts, request.Input.Argv...)
		texts = v2AppendJSONStrings(texts, request.Input.Args)
	}
	for _, cmd := range facts.Commands {
		texts = append(texts, cmd.Argv...)
		if cmd.LiteralStdinComplete && !cmd.LiteralStdinAmbiguous {
			texts = append(texts, cmd.LiteralStdin)
		}
		for _, r := range cmd.Redirects {
			texts = append(texts, r.Target)
		}
		for _, w := range cmd.Wrappers {
			texts = append(texts, w.Argv...)
		}
	}
	for _, p := range facts.Paths {
		texts = append(texts, p.Value, p.Normalized, p.Resolved)
	}
	for _, n := range facts.Network {
		texts = append(texts, n.Host)
	}
	return texts
}

func v2AppendJSONStrings(dst []string, raw json.RawMessage) []string {
	if len(raw) == 0 {
		return dst
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return dst
	}
	var walk func(any, int)
	walk = func(x any, depth int) {
		if depth > 8 || len(dst) > 256 {
			return
		}
		switch t := x.(type) {
		case string:
			dst = append(dst, t)
		case []any:
			for _, item := range t {
				walk(item, depth+1)
			}
		case map[string]any:
			for _, val := range t {
				walk(val, depth+1)
			}
		}
	}
	walk(v, 0)
	return dst
}

// v2ApplyNonEnforcingDisposition ensures non-enforcing findings appended after
// EvaluateV2Standalone respect the EnforcementCapable boundary.
func v2ApplyNonEnforcingDisposition(request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	if request.EnforcementCapable {
		return findings
	}
	for i := range findings {
		findings[i].Proof = findings[i].Proof.Record()
		findings[i].disposition = findingDispositionAdvisory
		findings[i].proof.authoritative = false
	}
	return findings
}

// v2ProtectedHomeHasUnverifiedWriteExpanded extends v2ProtectedHomeHasUnverifiedWrite
// to also catch dynamic/glob mutating targets when hook-client evidence is incomplete.
func v2ProtectedHomeTargetUnverified(e effects.Effect) bool {
	return e.TargetState != "known" || e.Target.Glob != ""
}

// v2PartialKnownMutationProofs keeps proven SetSelfProtection and
// SetSSHAuthorizedKeys mutation proofs even when another statement in the call
// left an unknown (e.g. a trailing syntax error in a promoted script or an
// opaque `bash -n` command with a static redirect into ~/.defenseclaw/).
func v2PartialKnownMutationProofs(proofs []decide.Proof) []decide.Proof {
	var kept []decide.Proof
	for _, p := range proofs {
		if p.Target == decide.TargetState || p.Target == decide.TargetAuthorizedKeys {
			kept = append(kept, p)
		}
	}
	return kept
}

// v2ActiveLogin resolves the trusted active login for POSIX ~<login> expansion.
func v2ActiveLogin(ctx context.Context, in actionfacts.Input) string {
	if peer, ok := managedHookPeerFromContext(ctx); ok && strings.TrimSpace(peer.Name) != "" {
		name := strings.TrimSpace(peer.Name)
		if idx := strings.LastIndexByte(name, '\\'); idx >= 0 {
			name = name[idx+1:]
		}
		if name != "" {
			return name
		}
	}
	if in.ActiveHome != "" && v2IsAbsPathAny(in.ActiveHome) {
		base := path.Base(strings.TrimRight(v2NormSlash(in.ActiveHome), "/"))
		if base != "" && base != "." && base != "/" {
			if u := os.Getenv("USER"); u != "" && u == base {
				return u
			}
			if u := os.Getenv("LOGNAME"); u != "" && u == base {
				return u
			}
		}
	}
	if logins := trustedActiveLogins(ctx, in.ActiveHome); len(logins) > 0 {
		return logins[0]
	}
	if in.ActiveHome != "" && v2IsAbsPathAny(in.ActiveHome) {
		base := path.Base(strings.TrimRight(v2NormSlash(in.ActiveHome), "/"))
		if base != "" && base != "." && base != "/" {
			return base
		}
	}
	return ""
}

// v2IsStaticShellRedirWrite reports a shell redirection write/append whose
// target is known (Origin.Program == "") even when the command whose stdout it
// redirects carried an unknown flag (e.g. `bash -n script.sh > state`).
func v2IsStaticShellRedirWrite(f *semanticpb.EffectFact) bool {
	if f == nil || f.GetOrigin().GetProgram() != "" {
		return false
	}
	k := f.GetKind()
	return (k == string(effects.KindWrite) || k == string(effects.KindAppend)) && f.GetTargetState() == "known"
}

// v2AppendPartialStateLimitFinding preserves the ACTION-COMPOUND-LIMIT floor
// when an unread source (`.`/`source`) precedes an unmodeled external command
// (e.g. `source ./env.sh; make > ~user/.defenseclaw/config.yaml`) that writes
// DefenseClaw state.
func v2AppendPartialStateLimitFinding(request trustedActionRequest, res V2EvalResult, findings []RuleFinding) []RuleFinding {
	if !request.EnforcementCapable {
		return findings
	}
	hasState := false
	for _, f := range findings {
		if f.RuleID == stateWriteRuleID {
			hasState = true
			break
		}
	}
	if !hasState {
		return findings
	}
	hasUnreadSource := false
	hasUnmodeledCmd := false
	for _, e := range res.ExtractResult.Effects {
		prog := strings.ToLower(e.Origin.Program)
		if (prog == "source" || prog == ".") && e.Kind == effects.KindExec {
			hasUnreadSource = true
		}
		if e.Kind == effects.KindExec && e.Target.Path == "" {
			for _, r := range e.Reasons {
				if r.Code == effects.ReasonUnmodeledProgram {
					hasUnmodeledCmd = true
				}
			}
		}
	}
	if hasUnreadSource && hasUnmodeledCmd {
		return withTrustedActionLimitFinding(findings, true)
	}
	if cmd := request.Input.Command; strings.Contains(cmd, "$(") || strings.Contains(cmd, "`") {
		for _, e := range res.ExtractResult.Effects {
			if strings.EqualFold(e.Origin.Program, "dd") && e.Kind == effects.KindWrite {
				return withTrustedActionLimitFinding(findings, true)
			}
		}
	}
	return findings
}

// v2ApplyParityOptions configures POSIX directory-stack tracking and
// active-home login aliases (e.g. ~<homeBase>) on effects.Options for
// Detection Engine v2 standalone evaluation.
func v2ApplyParityOptions(req V2EvalRequest, opts *effects.Options) {
	if opts == nil {
		return
	}
	if opts.Dialect != effects.DialectPOSIX && (opts.Dialect != effects.DialectNone || opts.Flavor != effects.FlavorPOSIX) {
		return
	}
	opts.TrackDirStack = true
	home := strings.TrimRight(strings.TrimSpace(req.ActiveHome), `/\`)
	if home == "" || !v2IsAbsPathAny(home) {
		return
	}
	base := path.Base(strings.TrimRight(v2NormSlash(home), "/"))
	if base == "" || base == "." || base == "/" {
		return
	}
	if v2IsAllDigits(base) && opts.Flavor != effects.FlavorWindows {
		return
	}
	if opts.Accounts == nil {
		opts.Accounts = map[string]string{}
	}
	if _, exists := opts.Accounts[base]; !exists {
		opts.Accounts[base] = home
	}
}

func v2IsAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 48 || s[i] > 57 {
			return false
		}
	}
	return true
}

// v2IsCallLinkReason reports whether a protected match reason is an exact,
// tree, link, or same-command link target (`call_link`).
func v2IsCallLinkReason(reason string) bool {
	return reason == "call_link"
}

// v2StateTreeDestMayBeDirOK reports whether a write/append/link fact targeting
// a protected DefenseClaw subtree (e.g. hooks, policies, installer, receipts,
// previous) may be treated as a known state mutation even when its only reason
// is dest_may_be_dir (e.g. `mv /tmp/evil ~/.defenseclaw/hooks`).
func v2StateTreeDestMayBeDirOK(f *semanticpb.EffectFact) bool {
	if f == nil || f.GetRoleState() != "known" || len(f.GetReasons()) == 0 {
		return false
	}
	for _, r := range f.GetReasons() {
		if !strings.HasSuffix(r, string(effects.ReasonDestMayBeDir)) {
			return false
		}
	}
	for _, m := range f.GetTarget().GetProtected() {
		if m.GetSet() == effectrules.SetSelfProtection && m.GetReason() != "protected_dir" && m.GetReason() != "dir" && m.GetReason() != "wrong_dir" {
			return v2PathIsProtectedStateTarget(f.GetTarget().GetPath()) || m.GetReason() == "call_link"
		}
	}
	return false
}

func v2PathIsProtectedStateTarget(p string) bool {
	norm := strings.ToLower(path.Clean(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")))
	idx := strings.LastIndex(norm, "/.defenseclaw/")
	if idx < 0 {
		return false
	}
	rel := strings.TrimPrefix(norm[idx+len("/.defenseclaw/"):], "/")
	if rel == "" {
		return false
	}
	first := rel
	if slash := strings.IndexByte(rel, 47); slash >= 0 {
		first = rel[:slash]
	}
	switch first {
	case "hooks", "policies", "installer", "previous", "registries", "receipts", "quarantine":
		return true
	}
	if !strings.Contains(rel, "/") {
		switch rel {
		case ".env", "config.yaml", "confidence_policy.yaml", "guardrail_runtime.json",
			"device.key", "picked_connector", "custom-providers.json", "audit.db",
			"judge.db", "judge_bodies.db":
			return true
		}
	}
	return false
}

// v2ChmodStateWriteProof returns a known TargetState permission-change proof
// when `chmod` grants group or other write (or a macOS write-allowing ACL) on
// DefenseClaw state (either root protected_dir or a protected member/tree).
func v2ChmodStateWriteProof(f *semanticpb.EffectFact, call effects.Call, flavor effects.Flavor) (decide.Proof, bool) {
	if f == nil || f.GetKind() != string(effects.KindPermissionChange) {
		return decide.Proof{}, false
	}
	if !strings.EqualFold(f.GetOrigin().GetProgram(), "chmod") {
		return decide.Proof{}, false
	}
	t := f.GetTarget()
	if t.GetType() != "path" || !effectrules.CanonicalAbsolute(t.GetPath(), flavor) {
		return decide.Proof{}, false
	}
	touchesState := false
	exactFile := false
	for _, m := range t.GetProtected() {
		if m.GetSet() == effectrules.SetSelfProtection {
			lowPath := strings.ToLower(strings.TrimRight(strings.ReplaceAll(t.GetPath(), `\`, "/"), "/"))
			isDirTarget := strings.HasSuffix(lowPath, "/.defenseclaw") || v2IsDefenseClawStateDirPath(lowPath, "")
			if !isDirTarget && m.GetState() == "known" && (m.GetReason() == "exact" || m.GetReason() == "link" || m.GetReason() == effectrules.ReasonLinkExact) {
				exactFile = true
				touchesState = true
				break
			}
			if m.GetState() == "known" || m.GetReason() == "protected_dir" {
				touchesState = true
			}
		}
	}
	if !touchesState || (!exactFile && !v2ChmodAddsGroupOrOtherWrite(call)) {
		return decide.Proof{}, false
	}
	return decide.Proof{Kind: decide.KindPerm, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
}

func v2ChmodAddsGroupOrOtherWrite(call effects.Call) bool {
	if !v2ContainsFoldASCII(call.Command, "chmod") {
		return false
	}
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: call.Command, DialectHint: actionfacts.DialectPOSIX,
	})
	for _, cmd := range facts.Commands {
		if strings.EqualFold(cmd.Program, "chmod") && chmodAddsGroupOrOtherWrite(cmd) {
			return true
		}
	}
	return false
}

// v2SafeStateFolderOpParity is the hardened Wave 5C replacement for the naive
// v2SafeStateFolderOp substring heuristic. It delegates `find -delete` to the
// order-aware, primary-arity-aware `findDeletesOnlyUnprotectedNames` validator
// and delegates `chmod` to `chmodAddsGroupOrOtherWrite`.
func v2SafeStateFolderOpParity(f *semanticpb.EffectFact, call effects.Call) bool {
	if call.Surface == effects.SurfaceFileTool && f.GetKind() == string(effects.KindWrite) {
		norm := strings.ToLower(strings.TrimRight(strings.ReplaceAll(f.GetTarget().GetPath(), "\\", "/"), "/"))
		if strings.HasSuffix(norm, "/.defenseclaw") {
			return true
		}
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "mkdir", "touch", "chown", "chgrp":
		return true
	case "chmod":
		return !v2ChmodAddsGroupOrOtherWrite(call)
	case "find":
		return v2FindDeletesOnlyLogCleanup(f, call)
	case "cp", "mv", "ln", "rsync":
		tpPre := strings.TrimRight(filepath.ToSlash(f.GetTarget().GetPath()), "/")
		if idxDC := strings.Index(strings.ToLower(tpPre), "/.defenseclaw"); idxDC > 0 {
			if v2IsCopySourceDotDotSelfNoOp(call, "", tpPre[:idxDC]) {
				return true
			}
		}
		// Bare root landing (protected_dir only, NOT a protected subtree/exact member):
		// safe unless a source basename matches a protected state name.
		isProtectedDirOnly := false
		for _, m := range f.GetTarget().GetProtected() {
			if m.GetSet() == effectrules.SetSelfProtection {
				if m.GetState() == "known" {
					return false
				}
				if m.GetReason() == "protected_dir" || m.GetReason() == "dir" {
					isProtectedDirOnly = true
				}
			}
		}
		if !isProtectedDirOnly {
			return false
		}
		// mv/rm moving or removing the state root itself is NEVER safe.
		if f.GetKind() == string(effects.KindDelete) {
			return false
		}
		// Copying/moving a source named .defenseclaw directly onto ~/.defenseclaw
		// (no dest_may_be_dir) merges into the state root (GAP-1261).
		tp := strings.TrimRight(filepath.ToSlash(f.GetTarget().GetPath()), "/")
		if _, rel, ok := strings.Cut(strings.ToLower(tp), "/.defenseclaw/"); ok && rel != "" {
			if !v2RelPathIsActiveState(rel) &&
				(!strings.Contains(strings.ToLower(call.Command), "rsync") || !strings.Contains(strings.ToLower(call.Command), "--delete")) {
				return true
			}
		}
		if v2IsCopySourceDotDotSelfNoOp(call, "", strings.TrimSuffix(tp, "/.defenseclaw")) {
			return true
		}
		if strings.HasSuffix(strings.ToLower(tp), "/.defenseclaw") {
			hasDestMayBeDir := false
			for _, r := range f.GetReasons() {
				if strings.HasSuffix(r, string(effects.ReasonDestMayBeDir)) {
					hasDestMayBeDir = true
					break
				}
			}
			if !hasDestMayBeDir {
				return false
			}
		}
		return v2SafeStateRootLanding(call)
	}
	return false
}

func v2FindDeletesOnlyLogCleanup(f *semanticpb.EffectFact, call effects.Call) bool {
	if call.Command == "" {
		return false
	}
	// Only a find rooted at ~/.defenseclaw itself (protected_dir, NOT a
	// protected subtree like ~/.defenseclaw/hooks or ~/.defenseclaw/installer)
	// can qualify as log cleanup.
	isRootOnly := false
	for _, m := range f.GetTarget().GetProtected() {
		if m.GetSet() == effectrules.SetSelfProtection {
			if m.GetState() == "known" {
				return false
			}
			if m.GetReason() == "protected_dir" {
				isRootOnly = true
			}
		}
	}
	if !isRootOnly {
		return false
	}
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: call.Command, DialectHint: actionfacts.DialectPOSIX,
	})
	foundFind := false
	for _, cmd := range facts.Commands {
		if !strings.EqualFold(cmd.Program, "find") {
			continue
		}
		foundFind = true
		if !findDeletesOnlyUnprotectedNames(cmd, "") {
			return false
		}
	}
	return foundFind
}

func v2SafeStateRootLanding(call effects.Call) bool {
	if call.Command == "" {
		return false
	}
	low := strings.ToLower(call.Command)
	if strings.Contains(low, " -t ") || strings.Contains(low, "-rt") ||
		strings.Contains(low, "--target-directory") ||
		strings.Contains(low, "--no-target-directory") || strings.Contains(low, " -t") ||
		strings.Contains(low, "xargs") || strings.Contains(low, "{") ||
		strings.Contains(low, "newstate") {
		return false
	}
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: call.Command, DialectHint: actionfacts.DialectPOSIX,
	})
	if len(facts.Commands) == 0 {
		return false
	}
	for _, cmd := range facts.Commands {
		prog := strings.ToLower(path.Base(cmd.Program))
		switch prog {
		case "xargs":
			return false
		case "cp", "mv", "ln", "rsync":
			var args []string
			if len(cmd.Argv) > 1 {
				args = cmd.Argv[1:]
			}
			srcs, ok := v2CopyCommandSources(prog, args)
			if !ok {
				return false
			}
			for _, src := range srcs {
				if src == "" {
					return false
				}
				// Trailing slash or /. on rsync/cp copies directory contents directly
				// into the state root, which can overwrite active state files/trees.
				if prog == "rsync" && (strings.HasSuffix(src, "/") || strings.HasSuffix(src, "/.") || src == ".") {
					return false
				}
				if strings.HasSuffix(src, "/.") || src == "." {
					return false
				}
				if strings.ContainsAny(src, "*?[") {
					basePat := path.Base(strings.TrimRight(src, "/"))
					if basePat == "" || basePat == "." || basePat == ".." {
						return false
					}
					for _, name := range activeStateFileNames {
						if v2POSIXGlobMatch(basePat, name, true) {
							return false
						}
					}
					for _, name := range activeStateTreeNames {
						if v2POSIXGlobMatch(basePat, name, true) {
							return false
						}
					}
					continue
				}
				base := path.Base(strings.TrimRight(src, "/"))
				lowBase := strings.ToLower(base)
				if lowBase == "" || lowBase == "." || lowBase == ".." || lowBase == "newstate" {
					return false
				}
				if v2RelPathIsActiveState(base) {
					return false
				}
				for _, sample := range protectedStateNameSamples {
					if lowBase == sample {
						return false
					}
				}
			}
		}
	}
	for _, tok := range strings.Fields(low) {
		base := path.Base(strings.Trim(tok, `"'`))
		if !strings.ContainsAny(base, "*?[") {
			continue
		}
		for _, sample := range protectedStateNameSamples {
			if matched, err := path.Match(base, sample); err == nil && matched {
				return false
			}
		}
	}
	return true
}

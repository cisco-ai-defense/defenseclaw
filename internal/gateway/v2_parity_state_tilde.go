// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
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
		for _, pf := range provedHighWriteFindings(ctx, request, nil) {
			if _, isInstr := instructionRuleFiles[pf.RuleID]; !isInstr {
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

	// 2. Explicit ActiveAgentFiles / ActiveAgentFilesCaseInsensitive /
	// ActiveAgentFilesUncertain / ActiveAgentFilesCaseInsensitiveUncertain
	// enforcement over extracted mutating path effects.
	in := request.Input
	if len(in.ActiveAgentFiles) == 0 && !in.ActiveAgentFilesUncertain {
		return findings
	}

	cleanPath := func(raw string) string {
		s := strings.TrimSpace(strings.ReplaceAll(raw, `\`, "/"))
		if s == "" {
			return ""
		}
		return path.Clean(s)
	}

	caseFoldSet := make(map[string]bool, len(in.ActiveAgentFilesCaseInsensitive))
	for _, af := range in.ActiveAgentFilesCaseInsensitive {
		if cp := cleanPath(af); cp != "" {
			caseFoldSet[strings.ToLower(cp)] = true
		}
	}

	// Collect mutating target paths from v2 effects.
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
		for _, af := range in.ActiveAgentFiles {
			afClean := cleanPath(af)
			if afClean == "" {
				continue
			}
			allowFold := isWin || caseFoldSet[strings.ToLower(afClean)]
			if mp == afClean || (allowFold && strings.EqualFold(mp, afClean)) {
				if ruleID, ok := v2InstructionRuleForFileName(path.Base(afClean), allowFold); ok {
					addInstrFinding(ruleID, path.Base(mp))
				}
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
	if logins := trustedActiveLogins(ctx, in.ActiveHome); len(logins) > 0 {
		return logins[0]
	}
	if in.ActiveHome != "" && strings.HasPrefix(in.ActiveHome, "/") {
		base := filepath.Base(filepath.Clean(in.ActiveHome))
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
	return findings
}

// v2ApplyParityOptions configures POSIX directory-stack tracking and
// active-home login aliases (e.g. ~<homeBase>) on effects.Options for
// Detection Engine v2 standalone evaluation.
func v2ApplyParityOptions(req V2EvalRequest, opts *effects.Options) {
	if opts == nil || opts.Flavor != effects.FlavorPOSIX {
		return
	}
	opts.TrackDirStack = true
	home := strings.TrimRight(strings.TrimSpace(req.ActiveHome), "/")
	if home == "" || !strings.HasPrefix(home, "/") {
		return
	}
	base := path.Base(home)
	if base == "" || base == "." || base == "/" || v2IsAllDigits(base) {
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
	for _, m := range t.GetProtected() {
		if m.GetSet() == effectrules.SetSelfProtection &&
			(m.GetState() == "known" || m.GetReason() == "protected_dir") {
			touchesState = true
			break
		}
	}
	if !touchesState || !v2ChmodAddsGroupOrOtherWrite(call) {
		return decide.Proof{}, false
	}
	return decide.Proof{Kind: decide.KindPerm, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
}

func v2ChmodAddsGroupOrOtherWrite(call effects.Call) bool {
	if call.Command == "" {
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
		// Bare root landing (protected_dir only, NOT a protected subtree/exact member):
		// safe unless a source basename matches a protected state name.
		isProtectedDirOnly := false
		for _, m := range f.GetTarget().GetProtected() {
			if m.GetSet() == effectrules.SetSelfProtection {
				if m.GetState() == "known" {
					return false
				}
				if m.GetReason() == "protected_dir" {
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
		strings.Contains(low, "--no-target-directory") || strings.Contains(low, " -t") ||
		strings.Contains(low, "xargs") || strings.Contains(low, "{") ||
		strings.Contains(low, "newstate") {
		return false
	}
	for _, sample := range protectedStateNameSamples {
		if strings.Contains(low, sample) {
			return false
		}
	}
	return true
}

// v2LinkTargetIsNonMutating reports a KindLink fact that names the link target
// (e.g. `ln -s ~/.defenseclaw dc`), which creates a symlink elsewhere rather
// than mutating the protected path itself.
func v2LinkTargetIsNonMutating(result effects.Result, f *semanticpb.EffectFact) bool {
	return f.GetKind() == string(effects.KindLink) && effectFactIsLinkTarget(result, f)
}

// v2FindStateDeleteProof produces a known TargetState delete proof when
// `find ... -delete` on DefenseClaw state (root or protected subtree) fails
// the hardened log-cleanup check even if find carried an unknown primary
// (e.g. `find ~/.defenseclaw -frobnicate -name *.log -delete`, GAP-2075).
func v2FindStateDeleteProof(f *semanticpb.EffectFact, call effects.Call, flavor effects.Flavor) (decide.Proof, bool) {
	if f == nil || f.GetKind() != string(effects.KindDelete) || !strings.EqualFold(f.GetOrigin().GetProgram(), "find") {
		return decide.Proof{}, false
	}
	t := f.GetTarget()
	if t.GetType() != "path" || !effectrules.CanonicalAbsolute(t.GetPath(), flavor) {
		return decide.Proof{}, false
	}
	touchesState := false
	for _, m := range t.GetProtected() {
		if m.GetSet() == effectrules.SetSelfProtection &&
			(m.GetState() == "known" || m.GetReason() == "protected_dir") {
			touchesState = true
			break
		}
	}
	if !touchesState || v2FindDeletesOnlyLogCleanup(f, call) {
		return decide.Proof{}, false
	}
	return decide.Proof{Kind: decide.KindDelete, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
}

// v2NonFollowingCallLinkOp reports an operation on an exact command-created
// symlink name (`ln -s target link`, `rm link`, or plain `sed -i` without
// `--follow-symlinks`) that acts on the symlink entry itself rather than
// following through to the protected target.
func v2NonFollowingCallLinkOp(result effects.Result, f *semanticpb.EffectFact, call effects.Call) bool {
	if f == nil {
		return false
	}
	prot := f.GetTarget().GetProtected()
	if len(prot) == 0 {
		return false
	}
	for _, m := range prot {
		if m.GetReason() != "call_link" {
			return false
		}
	}
	tp := path.Clean(strings.ReplaceAll(f.GetTarget().GetPath(), `\`, "/"))
	if tp == "" {
		return false
	}
	isExactCreatedLink := false
	for _, e := range result.Effects {
		if e.Kind == effects.KindLink && !e.LinkTarget && e.Target.Path != "" {
			lp := path.Clean(strings.ReplaceAll(e.Target.Path, `\`, "/"))
			if lp == tp {
				isExactCreatedLink = true
				break
			}
		}
	}
	if !isExactCreatedLink {
		return false
	}
	switch f.GetKind() {
	case string(effects.KindLink), string(effects.KindDelete):
		return true
	case string(effects.KindWrite):
		prog := strings.ToLower(f.GetOrigin().GetProgram())
		if (prog == "sed" || prog == "gsed") && !v2SedHasFollowSymlinks(call.Command) {
			return true
		}
	}
	return false
}

func v2SedHasFollowSymlinks(cmd string) bool {
	if cmd == "" {
		return false
	}
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: cmd, DialectHint: actionfacts.DialectPOSIX,
	})
	for _, c := range facts.Commands {
		p := strings.ToLower(c.Program)
		if p != "sed" && p != "gsed" {
			continue
		}
		for _, arg := range c.Argv[1:] {
			if strings.HasPrefix(arg, "--fo") && strings.HasPrefix("--follow-symlinks", arg) {
				return true
			}
		}
	}
	return false
}

// v2CommandLinkInPlaceStateProof catches in-place editors (such as `perl -pi`)
// writing through a same-command symlink into DefenseClaw state (GAP-2522).
func v2CommandLinkInPlaceStateProof(result effects.Result, call effects.Call, home string, flavor effects.Flavor) (decide.Proof, bool) {
	if flavor != effects.FlavorPOSIX || home == "" || call.Command == "" {
		return decide.Proof{}, false
	}
	cleanHome := strings.TrimRight(path.Clean(home), "/")
	stateRoot := cleanHome + "/.defenseclaw"
	links := map[string]string{}
	for i := 0; i+1 < len(result.Effects); i++ {
		e1, e2 := result.Effects[i], result.Effects[i+1]
		if e1.Kind == effects.KindLink && e1.LinkTarget && e2.Kind == effects.KindLink && !e2.LinkTarget &&
			e1.Origin.Command == e2.Origin.Command && e1.Target.Path != "" && e2.Target.Path != "" {
			tgt := path.Clean(e1.Target.Path)
			if tgt == stateRoot || strings.HasPrefix(tgt, stateRoot+"/") {
				links[path.Clean(e2.Target.Path)] = tgt
			}
		}
	}
	if len(links) == 0 {
		return decide.Proof{}, false
	}
	for _, e := range result.Effects {
		if !strings.EqualFold(e.Origin.Program, "perl") || e.Target.Path == "" {
			continue
		}
		if !v2PerlHasInPlaceFlag(call.Command) {
			continue
		}
		ep := path.Clean(e.Target.Path)
		for linkPath, tgt := range links {
			if ep == linkPath || strings.HasPrefix(ep, linkPath+"/") {
				resolved := tgt
				if rest, ok := strings.CutPrefix(ep, linkPath+"/"); ok {
					resolved = path.Join(tgt, rest)
				}
				if resolved == stateRoot || strings.HasPrefix(resolved, stateRoot+"/") {
					return decide.Proof{Kind: decide.KindWrite, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
				}
			}
		}
	}
	return decide.Proof{}, false
}

func v2PerlHasInPlaceFlag(cmd string) bool {
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: cmd, DialectHint: actionfacts.DialectPOSIX,
	})
	for _, c := range facts.Commands {
		if !strings.EqualFold(c.Program, "perl") {
			continue
		}
		for _, a := range c.Argv[1:] {
			if a == "--" || a == "-e" || a == "-E" {
				break
			}
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 105) {
				return true
			}
		}
	}
	return false
}

// v2ParityClientResolver wraps fsres.Client for managed ProtectedHomeHook calls
// to also consult hookpaths.ReadingTargetPrefix answers (e.g. `cp $SRC out.txt`)
// and verified parent directories when the hook-client map is complete (never
// weakening truncated or headerless fail-closed behavior).
type v2ParityClientResolver struct {
	client             *fsres.Client
	evidence           map[string]string
	cwd                string
	omittedPlain       map[string]bool
	strict             bool
	clientClearedPlain bool
}

func v2NewProtectedHomeResolver(evidence map[string]string, cwd string) fsres.Resolver {
	client := fsres.NewClient(evidence, cwd)
	return fsres.NewMemo(&v2ParityClientResolver{
		client:       client,
		evidence:     evidence,
		cwd:          cwd,
		omittedPlain: hookpaths.OmittedPlainOperands(evidence),
	})
}

func v2NewProtectedHomeResolverForRequest(request trustedActionRequest, cwd string) fsres.Resolver {
	evidence := request.ResolvedWriteTargets
	client := fsres.NewClient(evidence, cwd)
	strict := request.StrictPolicy || request.PolicyTier == decide.TierStrict
	cleared := request.statementBounded
	if !cleared && len(evidence) > 0 &&
		evidence[hookpaths.TruncatedKey] == "1" &&
		evidence[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		strings.HasPrefix(evidence[hookpaths.CWDKey], "/") {
		if cmd, ok := trustedBashCommandInput(request.Input); ok && !strings.Contains(cmd, ">") &&
			(!strict || evidence[hookpaths.BudgetKey] != "1" || len(strings.Fields(cmd)) > hookpaths.MaxWriteTargets) {
			cleared = true
		}
	}
	clientCWD := evidence[hookpaths.CWDKey]
	if clientCWD == "" {
		clientCWD = cwd
	}
	return fsres.NewMemo(&v2ParityClientResolver{
		client:             client,
		evidence:           evidence,
		cwd:                clientCWD,
		omittedPlain:       hookpaths.OmittedPlainOperands(evidence),
		strict:             strict,
		clientClearedPlain: cleared,
	})
}

func (r *v2ParityClientResolver) Resolve(p string, flavor effects.Flavor) fsres.Resolution {
	if flavor == effects.FlavorPOSIX && path.Clean(p) == "/dev/null" {
		return fsres.Resolution{Link: effects.LinkNone, Exists: fsres.Yes, Physical: "/dev/null"}
	}
	got := r.client.Resolve(p, flavor)
	if !got.Unanswered || r.evidence == nil || p == "" {
		return got
	}
	if r.clientClearedPlain {
		return fsres.Resolution{Link: effects.LinkNone, Exists: fsres.No, Physical: p}
	}
	if !r.strict && len(r.omittedPlain) > 0 && (r.omittedPlain[p] || r.omittedPlain[hookpaths.OperandPath(p, r.cwd)]) {
		return fsres.Resolution{Link: effects.LinkNone, Exists: fsres.No, Physical: p}
	}
	if rt := r.evidence[hookpaths.ReadingTargetPrefix+p]; rt != "" && rt != "?" {
		res := fsres.Resolution{Link: effects.LinkNone, Exists: fsres.Unknown, IsDir: fsres.Unknown, IsSymlink: fsres.Unknown}
		if path.Clean(rt) != path.Clean(p) {
			res.Link = effects.LinkFollowed
			res.Physical = rt
		} else {
			res.Physical = rt
		}
		return res
	}
	if !r.client.Incomplete() && !strings.Contains(p, "..") {
		dir := path.Dir(path.Clean(p))
		base := path.Base(path.Clean(p))
		if dir != "" && dir != "/" && dir != "." && base != "" {
			if physDir := r.evidence[dir]; physDir != "" && physDir != "?" {
				res := fsres.Resolution{Link: effects.LinkNone, Exists: fsres.No, IsDir: fsres.No, IsSymlink: fsres.No}
				joined := path.Join(physDir, base)
				if path.Clean(physDir) != dir {
					res.Link = effects.LinkFollowed
				}
				res.Physical = joined
				return res
			}
			if physDir := r.evidence[hookpaths.DirectoryFactPrefix+dir]; physDir != "" && physDir != "?" {
				res := fsres.Resolution{Link: effects.LinkNone, Exists: fsres.Unknown, IsDir: fsres.Unknown, IsSymlink: fsres.Unknown}
				joined := path.Join(physDir, base)
				if path.Clean(physDir) != dir {
					res.Link = effects.LinkFollowed
				}
				res.Physical = joined
				return res
			}
		}
	}
	return got
}

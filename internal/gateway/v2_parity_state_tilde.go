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
		instrReq := request
		if instrReq.Input.CWD == "" && instrReq.ResolvedWriteTargets != nil {
			if cwd := instrReq.ResolvedWriteTargets[hookpaths.CWDKey]; filepath.IsAbs(cwd) {
				instrReq.Input.CWD = cwd
			}
		}
		for _, pf := range provedHighWriteFindings(ctx, instrReq, nil) {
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
	if peer, ok := managedHookPeerFromContext(ctx); ok && strings.TrimSpace(peer.Name) != "" {
		name := strings.TrimSpace(peer.Name)
		if idx := strings.LastIndexByte(name, '\\'); idx >= 0 {
			name = name[idx+1:]
		}
		if name != "" {
			return name
		}
	}
	if in.ActiveHome != "" && strings.HasPrefix(in.ActiveHome, "/") {
		base := filepath.Base(filepath.Clean(in.ActiveHome))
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
	exactFile := false
	for _, m := range t.GetProtected() {
		if m.GetSet() == effectrules.SetSelfProtection {
			if m.GetState() == "known" && (m.GetReason() == "exact" || m.GetReason() == "link" || m.GetReason() == effectrules.ReasonLinkExact) {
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
				!(strings.Contains(strings.ToLower(call.Command), "rsync") && strings.Contains(strings.ToLower(call.Command), "--delete")) {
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

func v2CopyCommandSources(prog string, args []string) ([]string, bool) {
	var pos []string
	endOpts := false
	hasTargetDirFlag := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOpts && a == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(a, "-") && a != "-" {
			if prog == "rsync" {
				if a == "--delete" || strings.HasPrefix(a, "--delete-") || a == "--remove-source-files" {
					return nil, false
				}
				// Flags taking a separate value argument (not a source operand).
				switch a {
				case "-e", "--rsh", "-T", "--temp-dir", "-f", "--filter",
					"--exclude", "--exclude-from", "--include", "--include-from",
					"--files-from", "--compare-dest", "--copy-dest", "--link-dest",
					"--backup-dir", "--suffix", "--log-file", "--log-file-format",
					"--out-format", "--bwlimit", "--chmod", "--chown", "--usermap",
					"--groupmap", "--iconv", "--max-size", "--min-size", "--partial-dir",
					"--timeout", "--contimeout", "--address", "--port", "--sockopts",
					"--password-file", "--rsync-path", "--info", "--debug", "--block-size",
					"-B", "--modify-window", "-@", "--checksum-choice", "--compress-choice",
					"--compress-level", "--skip-compress", "--outbuf":
					i++
					continue
				}
				if strings.HasPrefix(a, "--") && strings.Contains(a, "=") {
					continue
				}
				// Short combined flags where -T/-e/-f/-B takes attached value or next arg.
				if !strings.HasPrefix(a, "--") && len(a) > 2 {
					// Attached value like -T/tmp/cache or -e'ssh' is self-contained.
					continue
				}
				continue
			}
			// cp / mv / ln flags
			if a == "--no-target-directory" {
				return nil, false
			}
			if a == "-t" || a == "--target-directory" {
				hasTargetDirFlag = true
				i++
				continue
			}
			if strings.HasPrefix(a, "--target-directory=") || strings.HasPrefix(a, "-t") && len(a) > 2 {
				hasTargetDirFlag = true
				continue
			}
			if a == "-S" || a == "--suffix" || a == "--backup" {
				if a == "-S" || a == "--suffix" {
					i++
				}
				continue
			}
			if !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'T') {
				return nil, false
			}
			continue
		}
		pos = append(pos, a)
	}
	if hasTargetDirFlag {
		if len(pos) == 0 {
			return nil, false
		}
		return pos, true
	}
	if len(pos) < 2 {
		return nil, false
	}
	return pos[:len(pos)-1], true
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
	sawCallLink := false
	for _, m := range prot {
		r := m.GetReason()
		if r == "call_link" {
			sawCallLink = true
			continue
		}
		if r == "wrong_dir" || r == "protected_dir" {
			continue
		}
		return false
	}
	if !sawCallLink {
		return false
	}
	tp := path.Clean(strings.ReplaceAll(f.GetTarget().GetPath(), `\`, "/"))
	if tp == "" {
		return false
	}
	isExactCreatedLink := false
	fIdx := int(f.GetIndex()) - 1
	for i, e := range result.Effects {
		if fIdx >= 0 && i >= fIdx {
			break
		}
		if e.Kind == effects.KindLink && !e.LinkTarget && e.Target.Path != "" {
			lp := path.Clean(strings.ReplaceAll(e.Target.Path, `\`, "/"))
			if strings.HasPrefix(tp, lp+"/") {
				return false
			}
			if lp == tp {
				isExactCreatedLink = true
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

func v2CallIsStaticSedLiteralSub(cmd string) bool {
	if !v2ContainsFoldASCII(cmd, "sed") {
		return false
	}
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: cmd, DialectHint: actionfacts.DialectPOSIX,
	})
	for _, c := range facts.Commands {
		if _, _, ok := actionfacts.StaticPOSIXSedInPlaceLiteralMutation(c); ok {
			return true
		}
	}
	return false
}

func v2SedHasFollowSymlinks(cmd string) bool {
	if !v2ContainsFoldASCII(cmd, "sed") {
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
		if !v2IsPerlProgramName(e.Origin.Program) || e.Target.Path == "" {
			continue
		}
		if !v2PerlHasInPlaceFlagKnown(call.Command) {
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

func v2PathIsActiveState(p, home string) bool {
	if p == "" || home == "" {
		return false
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, `\`, "/")), "/")
	cp := path.Clean(strings.ReplaceAll(p, `\`, "/"))
	if h == "" || h == "/" {
		return false
	}
	stateRoot := h + "/.defenseclaw"
	if cp == stateRoot {
		return false
	}
	if rest, ok := strings.CutPrefix(cp, stateRoot+"/"); ok {
		return v2RelPathIsActiveState(rest)
	}
	return false
}

// v2PerlInPlaceStateProof detects `perl -i` / `perl -pi` editing an active
// DefenseClaw state file directly or through a symlinked directory/entry
// (GAP-0681, G235b).
func v2EffectsHasPerlProgram(result effects.Result) bool {
	for _, e := range result.Effects {
		if v2IsPerlProgramName(e.Origin.Program) {
			return true
		}
	}
	return false
}

func v2PerlInPlaceStateProof(
	result effects.Result,
	call effects.Call,
	home string,
	flavor effects.Flavor,
	resolvers []fsres.Resolver,
) (decide.Proof, bool) {
	if home == "" || flavor != effects.FlavorPOSIX || !v2EffectsHasPerlProgram(result) || !v2PerlHasInPlaceFlagKnown(call.Command) {
		return decide.Proof{}, false
	}
	var r fsres.Resolver
	if len(resolvers) > 0 {
		r = resolvers[0]
	}
	for _, e := range result.Effects {
		if !v2IsPerlProgramName(e.Origin.Program) || e.Target.Type != effects.TargetPath {
			continue
		}
		tp := e.Target.Path
		if tp == "" {
			continue
		}
		if v2PathIsActiveState(tp, home) {
			return decide.Proof{Kind: decide.KindWrite, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
		}
		if r != nil {
			if info, err := os.Lstat(tp); err != nil || info.Mode()&os.ModeSymlink == 0 {
				if got := r.Resolve(tp, flavor); !got.Unanswered && got.Physical != "" && v2PathIsActiveState(got.Physical, home) {
					return decide.Proof{Kind: decide.KindWrite, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
				}
			}
			dir := path.Dir(tp)
			if dir != "" && dir != "/" && dir != "." {
				if dgot := r.Resolve(dir, flavor); !dgot.Unanswered && dgot.Physical != "" {
					if v2PathIsActiveState(path.Join(dgot.Physical, path.Base(tp)), home) {
						return decide.Proof{Kind: decide.KindWrite, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
					}
				}
			}
		}
	}
	return decide.Proof{}, false
}

func v2ContainsFoldASCII(s, lowerNeedle string) bool {
	n := len(lowerNeedle)
	if n == 0 {
		return true
	}
	if len(s) < n {
		return false
	}
	first := lowerNeedle[0]
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - 32
	}
	limit := len(s) - n
	for i := 0; i <= limit; i++ {
		b := s[i]
		if b != first && b != firstUpper {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 32
			}
			if c != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func v2IsPerlProgramName(name string) bool {
	low := strings.ToLower(name)
	if low == "perl" {
		return true
	}
	if !strings.HasPrefix(low, "perl5") || len(low) <= 5 {
		return false
	}
	for i := 5; i < len(low); i++ {
		c := low[i]
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

func v2PerlHasInPlaceFlag(cmd string) bool {
	if !v2ContainsFoldASCII(cmd, "perl") {
		return false
	}
	return v2PerlHasInPlaceFlagKnown(cmd)
}

func v2PerlHasInPlaceFlagKnown(cmd string) bool {
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: cmd, DialectHint: actionfacts.DialectPOSIX,
	})
	for _, c := range facts.Commands {
		if !v2IsPerlProgramName(c.Program) {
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
func v2IsInPlaceReplaceSymlink(
	prog, kind, reason, set string,
	call effects.Call,
	tp, home string,
	resolver fsres.Resolver,
	flavor effects.Flavor,
) bool {
	if kind != string(effects.KindWrite) || (reason != effectrules.ReasonLinkExact && reason != "link") {
		return false
	}
	if set != effectrules.SetSelfProtection || tp == "" || home == "" || flavor != effects.FlavorPOSIX {
		return false
	}
	isEditor := ((prog == "sed" || prog == "gsed") && !v2SedHasFollowSymlinks(call.Command)) ||
		(v2IsPerlProgramName(prog) && v2PerlHasInPlaceFlagKnown(call.Command))
	if !isEditor {
		return false
	}
	if v2PathIsActiveState(tp, home) {
		return false
	}
	if v2CallIsStaticSedLiteralSub(call.Command) {
		return false
	}
	dir := path.Dir(path.Clean(tp))
	cleanHome := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	info, err := os.Lstat(tp)
	if err != nil {
		if resolver == nil {
			return false
		}
		got := resolver.Resolve(tp, flavor)
		if got.Unanswered || got.Link != effects.LinkFollowed || got.Physical == "" {
			return false
		}
		if dir != "" && dir != "/" && dir != "." {
			dgot := resolver.Resolve(dir, flavor)
			if !dgot.Unanswered && dgot.Physical != "" {
				if v2PathIsActiveState(path.Join(dgot.Physical, path.Base(path.Clean(tp))), home) {
					return false
				}
			} else if path.Clean(dir) != cleanHome {
				return false
			}
		}
		return true
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return false
	}
	if resolver != nil && dir != "" && dir != "/" && dir != "." {
		if dgot := resolver.Resolve(dir, flavor); !dgot.Unanswered && dgot.Physical != "" {
			if v2PathIsActiveState(path.Join(dgot.Physical, path.Base(path.Clean(tp))), home) {
				return false
			}
		}
	}
	return true
}

type v2ParityClientResolver struct {
	client             *fsres.Client
	evidence           map[string]string
	cwd                string
	omittedPlain       map[string]bool
	strict             bool
	clientClearedPlain bool
	command            string
}

type v2ManagedResolver struct {
	fsres.Resolver
	client   *fsres.Client
	evidence map[string]string
}

func (m *v2ManagedResolver) ManagedCompleteEvidence() map[string]string {
	if m == nil || m.evidence == nil {
		return nil
	}
	if m.evidence[hookpaths.CWDKey] == "" ||
		m.evidence[hookpaths.BudgetKey] == "1" ||
		m.evidence[hookpaths.DotDotWalkUnresolvedKey] == "1" {
		return nil
	}
	return m.evidence
}

func v2NewProtectedHomeResolver(evidence map[string]string, cwd string, command ...string) fsres.Resolver {
	client := fsres.NewClient(evidence, cwd)
	cmd := ""
	if len(command) > 0 {
		cmd = command[0]
	}
	return &v2ManagedResolver{
		Resolver: fsres.NewMemo(&v2ParityClientResolver{
			client:       client,
			evidence:     evidence,
			cwd:          cwd,
			omittedPlain: hookpaths.OmittedPlainOperands(evidence),
			command:      cmd,
		}),
		client:   client,
		evidence: evidence,
	}
}

func v2NewProtectedHomeResolverForRequest(request trustedActionRequest, cwd string) fsres.Resolver {
	evidence := request.ResolvedWriteTargets
	client := fsres.NewClient(evidence, cwd)
	strict := request.StrictPolicy || request.PolicyTier == decide.TierStrict
	cleared := request.statementBounded
	bashCmd, _ := trustedBashCommandInput(request.Input)
	if !cleared && len(evidence) > 0 &&
		evidence[hookpaths.TruncatedKey] == "1" &&
		evidence[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		strings.HasPrefix(evidence[hookpaths.CWDKey], "/") {
		if bashCmd != "" && !strings.Contains(bashCmd, ">") &&
			(!strict || evidence[hookpaths.BudgetKey] != "1" || len(strings.Fields(bashCmd)) > hookpaths.MaxWriteTargets) {
			cleared = true
		}
	}
	clientCWD := evidence[hookpaths.CWDKey]
	if clientCWD == "" {
		clientCWD = cwd
	}
	return &v2ManagedResolver{
		Resolver: fsres.NewMemo(&v2ParityClientResolver{
			client:             client,
			evidence:           evidence,
			cwd:                clientCWD,
			omittedPlain:       hookpaths.OmittedPlainOperands(evidence),
			strict:             strict,
			clientClearedPlain: cleared,
			command:            bashCmd,
		}),
		client:   client,
		evidence: evidence,
	}
}

func (r *v2ParityClientResolver) Resolve(p string, flavor effects.Flavor) fsres.Resolution {
	if flavor == effects.FlavorPOSIX && path.Clean(p) == "/dev/null" {
		return fsres.Resolution{Link: effects.LinkNone, Exists: fsres.Yes, Physical: "/dev/null"}
	}
	got := r.client.Resolve(p, flavor)
	if !got.Unanswered || r.evidence == nil || p == "" {
		return got
	}
	if v, explicit := r.evidence[p]; explicit && (v == "" || v == "?") {
		hasLinkText := v == "" && (strings.Contains(p, "..") || (!r.strict && r.command == "")) && r.evidence[hookpaths.LinkTextFactPrefix+p] != "" && r.evidence[hookpaths.LinkTextFactPrefix+p] != "?"
		canResolveLinkChild := v == "" &&
			r.evidence[hookpaths.UnprovenReasonKey] == "" &&
			r.evidence[hookpaths.ActionDecisionKey] == "" &&
			v2CommandMayCreateLink(r.command) && !strings.ContainsAny(r.command, ";&|") &&
			!v2TextMentionsSSHTarget(r.command)
		if !hasLinkText && !canResolveLinkChild && (r.evidence[hookpaths.OpaqueScopeFactPrefix+p] != "c" ||
			r.evidence[hookpaths.ReadingTargetPrefix+p] == "" ||
			r.evidence[hookpaths.ReadingTargetPrefix+p] == "?") {
			return got
		}
	}
	if r.clientClearedPlain {
		return fsres.Resolution{Link: effects.LinkNone, Exists: fsres.No, Physical: p}
	}
	if !r.strict && len(r.omittedPlain) > 0 && (r.omittedPlain[p] || r.omittedPlain[hookpaths.OperandPath(p, r.cwd)] || r.omittedPlain[path.Clean(p)]) {
		return fsres.Resolution{
			Physical:  path.Clean(p),
			Link:      effects.LinkNone,
			Exists:    fsres.No,
			IsDir:     fsres.No,
			IsSymlink: fsres.No,
		}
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
	if ip := r.evidence[hookpaths.InPlaceEntryFactPrefix+p]; ip != "" && ip != "?" {
		link := effects.LinkNone
		if path.Clean(ip) != path.Clean(p) {
			link = effects.LinkFollowed
		}
		return fsres.Resolution{
			Link:      link,
			Physical:  ip,
			Exists:    fsres.Unknown,
			IsDir:     fsres.Unknown,
			IsSymlink: fsres.Unknown,
		}
	}
	cleanP := path.Clean(p)
	explicitUnknown := false
	if val, explicit := r.evidence[p]; explicit && (val == "" || val == "?") {
		explicitUnknown = true
	} else if cleanP != p {
		if val, explicit := r.evidence[cleanP]; explicit && (val == "" || val == "?") {
			explicitUnknown = true
		}
	}
	if lt := r.evidence[hookpaths.LinkTextFactPrefix+p]; lt != "" && lt != "?" {
		target := lt
		if !strings.HasPrefix(target, "/") {
			target = path.Clean(path.Join(path.Dir(cleanP), target))
		}
		if !explicitUnknown || v2TextMentionsSSHTarget(target) || v2ParityIsSystemContentTarget(target) ||
			strings.Contains(target, "/.defenseclaw/") || strings.HasSuffix(target, "/.defenseclaw") {
			return fsres.Resolution{
				Link:      effects.LinkFollowed,
				Physical:  target,
				Exists:    fsres.No,
				IsDir:     fsres.No,
				IsSymlink: fsres.Unknown,
			}
		}
		if explicitUnknown && strings.Contains(p, "..") && strings.HasPrefix(target, "/") &&
			(target == cleanP || (!strings.Contains(target, "..") && path.Base(target) == path.Base(cleanP))) {
			return fsres.Resolution{
				Link:      effects.LinkNone,
				Physical:  target,
				Exists:    fsres.No,
				IsDir:     fsres.No,
				IsSymlink: fsres.No,
			}
		}
		if explicitUnknown && !r.strict && r.command == "" && strings.HasPrefix(target, "/") && !strings.Contains(target, "..") {
			return fsres.Resolution{
				Link:      effects.LinkFollowed,
				Physical:  target,
				Exists:    fsres.No,
				IsDir:     fsres.No,
				IsSymlink: fsres.Unknown,
			}
		}
		return got
	}
	if explicitUnknown {
		if r.evidence[hookpaths.UnprovenReasonKey] == "" &&
			r.evidence[hookpaths.ActionDecisionKey] == "" &&
			v2CommandMayCreateLink(r.command) && !strings.ContainsAny(r.command, ";&|") &&
			!v2TextMentionsSSHTarget(r.command) {
			parent := path.Dir(cleanP)
			if pv := firstNonEmptyStr(r.evidence[parent], r.evidence[parent+"/"], r.evidence[hookpaths.DirectoryFactPrefix+parent], r.evidence[hookpaths.DirectoryFactPrefix+parent+"/"]); pv != "" && pv != "?" && !v2TextMentionsSSHTarget(pv) && !strings.Contains(pv, "/.defenseclaw") {
				return fsres.Resolution{
					Link:      effects.LinkNone,
					Physical:  path.Join(pv, path.Base(cleanP)),
					Exists:    fsres.No,
					IsDir:     fsres.No,
					IsSymlink: fsres.No,
				}
			}
		}
		return got
	}
	if strings.HasPrefix(p, "/") {
		wk := hookpaths.WalkKey(p)
		if wf := r.evidence[hookpaths.WalkFactPrefix+wk]; wf != "" && wf != "?" {
			link := effects.LinkNone
			if path.Clean(wf) != cleanP {
				link = effects.LinkFollowed
			}
			return fsres.Resolution{
				Link:      link,
				Physical:  wf,
				Exists:    fsres.Unknown,
				IsDir:     fsres.Unknown,
				IsSymlink: fsres.Unknown,
			}
		}
		// Longest-prefix walk fact match for operands descending from a walked link (e.g. dclink/../.defenseclaw/hooks).
		bestPref, bestVal := "", ""
		for k, v := range r.evidence {
			if !strings.HasPrefix(k, hookpaths.WalkFactPrefix) || v == "" || v == "?" {
				continue
			}
			pref := strings.TrimPrefix(k, hookpaths.WalkFactPrefix)
			if pref == "" || len(pref) <= len(bestPref) {
				continue
			}
			if wk == pref || strings.HasPrefix(wk, pref+"/") {
				bestPref, bestVal = pref, v
			}
		}
		if bestPref != "" {
			tail := strings.TrimPrefix(wk, bestPref)
			joined := path.Clean(bestVal + tail)
			link := effects.LinkNone
			if joined != cleanP {
				link = effects.LinkFollowed
			}
			return fsres.Resolution{
				Link:      link,
				Physical:  joined,
				Exists:    fsres.Unknown,
				IsDir:     fsres.Unknown,
				IsSymlink: fsres.Unknown,
			}
		}
	}
	if physDir := firstNonEmptyStr(
		r.evidence[hookpaths.DirectoryFactPrefix+p],
		r.evidence[hookpaths.DirectoryFactPrefix+cleanP],
		r.evidence[hookpaths.DirectoryFactPrefix+cleanP+"/"],
	); physDir != "" && physDir != "?" {
		link := effects.LinkNone
		if path.Clean(physDir) != cleanP {
			link = effects.LinkFollowed
		}
		return fsres.Resolution{
			Link:      link,
			Physical:  physDir,
			Exists:    fsres.Yes,
			IsDir:     fsres.Yes,
			IsSymlink: fsres.Unknown,
		}
	}
	if rt := firstNonEmptyStr(
		r.evidence[hookpaths.ReadingTargetPrefix+p],
		r.evidence[hookpaths.ReadingTargetPrefix+cleanP],
	); rt != "" && rt != "?" {
		link := effects.LinkNone
		if path.Clean(rt) != cleanP {
			link = effects.LinkFollowed
		}
		return fsres.Resolution{
			Link:      link,
			Physical:  rt,
			Exists:    fsres.Unknown,
			IsDir:     fsres.Unknown,
			IsSymlink: fsres.Unknown,
		}
	}
	if logicalCWD := r.evidence[hookpaths.CWDKey]; logicalCWD != "" {
		cleanLogical := path.Clean(logicalCWD)
		physCWD := firstNonEmptyStr(r.evidence[hookpaths.DirectoryFactPrefix+cleanLogical], r.evidence[cleanLogical])
		if physCWD != "" && physCWD != "?" {
			cleanPhys := path.Clean(physCWD)
			if cleanPhys != cleanLogical && (cleanP == cleanPhys || strings.HasPrefix(cleanP, cleanPhys+"/")) {
				alt := cleanLogical + cleanP[len(cleanPhys):]
				if altGot := r.client.Resolve(alt, flavor); !altGot.Unanswered {
					return altGot
				}
				if altDir := r.evidence[hookpaths.DirectoryFactPrefix+alt]; altDir != "" && altDir != "?" {
					link := effects.LinkNone
					if path.Clean(altDir) != cleanP {
						link = effects.LinkFollowed
					}
					return fsres.Resolution{
						Link:      link,
						Physical:  altDir,
						Exists:    fsres.Yes,
						IsDir:     fsres.Yes,
						IsSymlink: fsres.Unknown,
					}
				}
				if altRT := firstNonEmptyStr(
					r.evidence[hookpaths.ReadingTargetPrefix+alt],
					r.evidence[hookpaths.ReadingTargetPrefix+strings.TrimRight(alt, "/")],
				); altRT != "" && altRT != "?" {
					link := effects.LinkNone
					if path.Clean(altRT) != cleanP {
						link = effects.LinkFollowed
					}
					return fsres.Resolution{
						Link:      link,
						Physical:  altRT,
						Exists:    fsres.Unknown,
						IsDir:     fsres.Unknown,
						IsSymlink: fsres.Unknown,
					}
				}
				if altVal, ok := r.evidence[alt]; ok && altVal != "" && altVal != "?" {
					link := effects.LinkNone
					if path.Clean(altVal) != cleanP {
						link = effects.LinkFollowed
					}
					return fsres.Resolution{
						Link:      link,
						Physical:  altVal,
						Exists:    fsres.Unknown,
						IsDir:     fsres.Unknown,
						IsSymlink: fsres.Unknown,
					}
				}
			}
		}
	}
	hasInPlaceUnder := false
	for ek := range r.evidence {
		if strings.HasPrefix(ek, hookpaths.InPlaceEntryFactPrefix) {
			ep := strings.TrimPrefix(ek, hookpaths.InPlaceEntryFactPrefix)
			if ep == cleanP || strings.HasPrefix(ep, cleanP+"/") {
				hasInPlaceUnder = true
				break
			}
		}
	}
	if !hasInPlaceUnder &&
		(!v2CopyMayPreserveLinkOrTree(r.command) || v2AllClientSourceLinksClean(r.evidence)) &&
		(!r.client.Incomplete() || (r.evidence[hookpaths.ActionDecisionKey] == "" && r.evidence[hookpaths.BudgetKey] != "1")) &&
		!strings.Contains(p, "..") {
		dir := path.Dir(cleanP)
		base := path.Base(cleanP)
		if dir != "" && dir != "/" && dir != "." && base != "" {
			if physDir := firstNonEmptyStr(r.evidence[dir], r.evidence[dir+"/"]); physDir != "" && physDir != "?" {
				res := fsres.Resolution{Link: effects.LinkNone, Exists: fsres.No, IsDir: fsres.No, IsSymlink: fsres.No}
				joined := path.Join(physDir, base)
				if path.Clean(physDir) != dir {
					res.Link = effects.LinkFollowed
				}
				res.Physical = joined
				return res
			}
			if physDir := firstNonEmptyStr(r.evidence[hookpaths.DirectoryFactPrefix+dir], r.evidence[hookpaths.DirectoryFactPrefix+dir+"/"]); physDir != "" && physDir != "?" {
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
	if r.evidence[hookpaths.CWDKey] != "" && r.evidence[hookpaths.ActionDecisionKey] == "" &&
		r.evidence[hookpaths.BudgetKey] != "1" && r.evidence[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		r.evidence[hookpaths.TruncatedKey] != "1" &&
		(!v2CopyMayPreserveLinkOrTree(r.command) || v2AllClientSourceLinksClean(r.evidence)) &&
		!strings.Contains(p, "..") {
		cleanP := path.Clean(p)
		unproven := r.evidence[hookpaths.UnprovenReasonKey]
		safeUnproven := unproven == "" || unproven == "dynamic-argument" || unproven == "copy-directory" || unproven == "function"
		isSafeSSHSetupCmd := (strings.Contains(r.command, "mkdir") || strings.Contains(r.command, "chmod 700")) &&
			!strings.Contains(r.command, "authorized_keys") && !strings.Contains(r.command, "-m") && !strings.Contains(r.command, "--mode") &&
			!strings.Contains(r.command, "-R") && !strings.Contains(r.command, "--recursive")
		isOrdinaryPath := (!strings.Contains(cleanP, "/.ssh/") && !strings.HasSuffix(cleanP, "/.ssh") &&
			!strings.Contains(cleanP, "/.defenseclaw/") && !strings.HasSuffix(cleanP, "/.defenseclaw")) ||
			strings.HasSuffix(cleanP, ".pub") || v2IsSSHControlFilePath(cleanP) ||
			strings.HasSuffix(cleanP, "/.ssh/known_hosts") || v2IsBenignManagedSSHCommand(r.command) ||
			(strings.HasSuffix(cleanP, "/.ssh") && isSafeSSHSetupCmd)
		singleLinkOnly := v2CommandMayCreateLink(r.command) && !strings.ContainsAny(r.command, ";&|")
		if !hasInPlaceUnder && (r.evidence[hookpaths.NoDereferenceTouchSafeKey] == "1" ||
			(safeUnproven && isOrdinaryPath && (!v2CommandMayCreateLink(r.command) || singleLinkOnly)) ||
			(strings.Contains(r.command, "$") && !strings.Contains(r.command, cleanP) &&
				!v2CommandMayCreateLink(r.command))) {
			return fsres.Resolution{
				Link:      effects.LinkNone,
				Physical:  cleanP,
				Exists:    fsres.Unknown,
				IsDir:     fsres.Unknown,
				IsSymlink: fsres.Unknown,
			}
		}
	}
	return got
}

func v2CommandMayCreateLink(cmd string) bool {
	for _, tok := range []string{"ln ", "ln	", "mklink", "symlink", "os.link", "tar ", "unzip "} {
		if strings.Contains(cmd, tok) {
			return true
		}
	}
	return false
}

// v2MachineLayoutOrManagedSettingsStateProof returns a known TargetState proof
// when a mutating path effect targets a DefenseClaw machine install/state root
// (Linux/macOS/Windows) or a vendor managed agent settings file.
func v2MachineLayoutOrManagedSettingsStateProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	call effects.Call,
	home string,
	flavor effects.Flavor,
	resolvers []fsres.Resolver,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" {
		return decide.Proof{}, false
	}
	kind := f.GetKind()
	if !mutatingEffectKind(kind) || v2LinkTargetIsNonMutating(result, f) || v2NonFollowingCallLinkOp(result, f, call) {
		return decide.Proof{}, false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "mkdir", "touch", "chown", "chgrp":
		return decide.Proof{}, false
	case "chmod":
		if !v2ChmodAddsGroupOrOtherWrite(call) {
			return decide.Proof{}, false
		}
	}
	cands := make([]string, 0, 4)
	addCand := func(v string) {
		if v != "" && !slices.Contains(cands, v) {
			cands = append(cands, v)
		}
	}
	addCand(f.GetTarget().GetPath())
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		e := result.Effects[idx]
		noFinalFollow := kind == string(effects.KindDelete) ||
			((prog == "sed" || prog == "gsed") && !v2SedHasFollowSymlinks(call.Command))
		if !noFinalFollow {
			addCand(e.Target.Physical)
		}
		addCand(e.Target.Path)
		if f.GetTarget().GetPath() == "" {
			addCand(e.Target.Lexical)
		}
	}
	var rsv fsres.Resolver
	if len(resolvers) > 0 {
		rsv = resolvers[0]
	}
	if rsv != nil {
		noFinalFollow := kind == string(effects.KindDelete) ||
			((prog == "sed" || prog == "gsed") && !v2SedHasFollowSymlinks(call.Command))
		for _, base := range append([]string(nil), cands...) {
			if !strings.HasPrefix(base, "/") {
				continue
			}
			if noFinalFollow {
				dir, name := path.Dir(base), path.Base(base)
				resolvedDir := false
				if dir != "" && dir != "/" && name != "" && name != "." && name != ".." {
					if got := rsv.Resolve(dir, flavor); !got.Unanswered && got.Physical != "" && path.Clean(got.Physical) != path.Clean(dir) {
						addCand(path.Join(got.Physical, name))
						resolvedDir = true
					}
				}
				if !resolvedDir {
					if got := rsv.Resolve(base, flavor); !got.Unanswered && got.Physical != "" &&
						(got.IsSymlink != fsres.Yes || path.Base(got.Physical) == name) {
						addCand(got.Physical)
					}
				}
			} else {
				if got := rsv.Resolve(base, flavor); !got.Unanswered && got.Physical != "" {
					addCand(got.Physical)
				}
			}
		}
	}
	if len(cands) == 0 {
		return decide.Proof{}, false
	}
	layout := defenseClawMachineLayout()
	posixCaseFold := runtime.GOOS == "darwin" || strings.HasPrefix(home, "/Users/")
	managedFold := managedSettingsCaseFold() || posixCaseFold
	winTarget := runtime.GOOS == "windows" || flavor == effects.FlavorWindows
	currentDrive, currentKnown := "", true
	if winTarget {
		if call.Workdir != "" {
			currentDrive, _, _ = windowsVolumeAndNames(call.Workdir)
			currentKnown = true
		} else {
			currentKnown = false
		}
	}
	for _, v := range cands {
		if layout.posixPath(v, posixCaseFold) || layout.windowsPath(v, currentDrive, currentKnown) ||
			(strings.HasPrefix(v, "/") && actionfacts.ManagedAgentSettingsPath(v, managedFold)) ||
			actionfacts.WindowsManagedAgentSettingsPath(v) ||
			v2PathIsOtherUserActiveState(v, flavor) {
			return decide.Proof{
				Kind:      effectProofKind(kind),
				Target:    decide.TargetState,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			}, true
		}
	}
	return decide.Proof{}, false
}

// v2RelPathIsActiveState reports whether rel (relative to ~/.defenseclaw)
// names an active DefenseClaw state file or protected state subtree.
func v2RelPathIsActiveState(rel string) bool {
	rel = strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(rel, "\\", "/")), "/")
	if rel == "" || rel == "." {
		return false
	}
	first := rel
	if idx := strings.IndexByte(first, '/'); idx >= 0 {
		first = first[:idx]
	}
	lowFirst := strings.ToLower(first)
	for _, name := range activeStateTreeNames {
		if lowFirst == strings.ToLower(name) {
			return true
		}
	}
	if !strings.Contains(rel, "/") {
		for _, name := range activeStateFileNames {
			if lowFirst == strings.ToLower(name) {
				return true
			}
		}
	}
	return false
}

// v2POSIXGlobMatch matches name against pattern honoring POSIX leading-dot rules.
func v2POSIXGlobMatch(pattern, name string, dotGlob bool) bool {
	if strings.HasPrefix(name, ".") && !dotGlob && !strings.HasPrefix(pattern, ".") {
		return false
	}
	ok, _ := path.Match(pattern, name)
	return ok
}

// v2GlobMatchesActiveState reports whether a glob pattern under home can match
// an active DefenseClaw state file, protected state subtree, or (when deleteRoot
// is true) the ~/.defenseclaw directory itself.
func v2GlobMatchesActiveState(pat, home string, dotGlob, deleteRoot bool) bool {
	pat = path.Clean(strings.ReplaceAll(pat, "\\", "/"))
	home = strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if home == "" || home == "/" {
		return false
	}
	prefix := home + "/"
	if !strings.HasPrefix(pat, prefix) {
		return false
	}
	relHome := strings.TrimPrefix(pat, prefix)
	if relHome == "" || relHome == "." {
		return false
	}
	seg0 := relHome
	rest := ""
	if idx := strings.IndexByte(relHome, '/'); idx >= 0 {
		seg0 = relHome[:idx]
		rest = relHome[idx+1:]
	}
	if !v2POSIXGlobMatch(seg0, ".defenseclaw", dotGlob) {
		return false
	}
	if rest == "" {
		return deleteRoot
	}
	first := rest
	afterFirst := ""
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		first = rest[:idx]
		afterFirst = rest[idx+1:]
	}
	for _, name := range activeStateTreeNames {
		if v2POSIXGlobMatch(first, name, dotGlob) {
			return true
		}
	}
	if afterFirst == "" {
		for _, name := range activeStateFileNames {
			if v2POSIXGlobMatch(first, name, dotGlob) {
				return true
			}
		}
	}
	return false
}

// v2GlobOrDynamicHomeStateProof produces a known TargetState proof when:
// (a) a mutating glob effect under home matches an active state file, subtree,
//
//	or (for deletes) ~/.defenseclaw itself (e.g. `cp a.txt ~/.defenseclaw/config.y?ml`,
//	`cp a.txt ~/.def*/config.yaml`, `rm -rf ~/.d*`), or
//
// (b) a mutating dynamic effect whose spelling tail explicitly targets active state
//
//	under ~/.defenseclaw after an unreadable HOME reassignment (e.g. `HOME=$(echo $HOME); cp a.txt ~/.defenseclaw/config.yaml`).
func v2GlobOrDynamicHomeStateProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	call effects.Call,
	home string,
	flavor effects.Flavor,
	resolvers []fsres.Resolver,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" {
		return decide.Proof{}, false
	}
	kind := f.GetKind()
	if !mutatingEffectKind(kind) || v2LinkTargetIsNonMutating(result, f) || v2NonFollowingCallLinkOp(result, f, call) {
		return decide.Proof{}, false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "mkdir", "touch", "chown", "chgrp":
		return decide.Proof{}, false
	case "chmod":
		if !v2ChmodAddsGroupOrOtherWrite(call) {
			return decide.Proof{}, false
		}
	}
	h := strings.TrimRight(strings.ReplaceAll(home, "\\", "/"), "/")
	if h == "" {
		return decide.Proof{}, false
	}
	// Case (b): dynamic target whose spelling tail explicitly names active state
	// under /.defenseclaw/ (unreadable HOME value kept previous home candidate).
	if g := f.GetTarget().GetGlob(); g == "" && f.GetTarget().GetPath() == "" && strings.Contains(call.Command, "HOME") {
		if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
			sp := strings.TrimPrefix(strings.ReplaceAll(result.Effects[idx].Target.Spelling, "\\", "/"), "$?")
			if strings.HasPrefix(sp, "/.defenseclaw/") {
				rel := strings.TrimPrefix(sp, "/.defenseclaw/")
				if v2RelPathIsActiveState(rel) {
					return decide.Proof{
						Kind:      effectProofKind(kind),
						Target:    decide.TargetState,
						Certainty: decide.CertKnown,
						Source:    effectProofSource,
					}, true
				}
			}
		}
		return decide.Proof{}, false
	}
	g := f.GetTarget().GetGlob()
	if g == "" {
		return decide.Proof{}, false
	}
	dotGlob := v2CallSetsDotGlob(call.Command)
	deleteRoot := kind == string(effects.KindDelete)
	patterns := []string{g}
	if len(resolvers) > 0 && resolvers[0] != nil {
		if idx := strings.IndexAny(g, "*?["); idx > 0 {
			staticPrefix := g[:idx]
			if slash := strings.LastIndexByte(staticPrefix, '/'); slash >= 0 {
				dirPart := staticPrefix[:slash]
				if dirPart == "" {
					dirPart = "/"
				}
				if got := resolvers[0].Resolve(dirPart, flavor); !got.Unanswered && got.Physical != "" && path.Clean(got.Physical) != path.Clean(dirPart) {
					patterns = append(patterns, path.Join(got.Physical, g[slash+1:]))
				}
			}
		}
	}
	for _, pat := range patterns {
		if v2GlobMatchesActiveState(pat, h, dotGlob, deleteRoot) {
			return decide.Proof{
				Kind:      effectProofKind(kind),
				Target:    decide.TargetState,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			}, true
		}
	}
	return decide.Proof{}, false
}

// v2StateRootMutationProof produces a known TargetState proof when a mutating
// effect targets the active ~/.defenseclaw root (directly or via a symlink) in
// a way that mutates state: archive extraction (`unzip`, `tar`, `7z`, `ditto`,
// `cpio`), `git clean`, trailing-slash symlink delete (`rm -rf dclink/`), whole
// root delete, or unsafe `rsync`/`cp`/`mv` root landing (`!v2SafeStateRootLanding`).
func v2StateRootMutationProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	call effects.Call,
	home string,
	flavor effects.Flavor,
	resolvers []fsres.Resolver,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" || call.Surface == effects.SurfaceFileTool {
		return decide.Proof{}, false
	}
	kind := f.GetKind()
	if !mutatingEffectKind(kind) || v2LinkTargetIsNonMutating(result, f) || v2NonFollowingCallLinkOp(result, f, call) {
		return decide.Proof{}, false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "mkdir", "touch", "chown", "chgrp":
		return decide.Proof{}, false
	case "find":
		if kind != string(effects.KindDelete) || v2FindDeletesOnlyLogCleanup(f, call) {
			return decide.Proof{}, false
		}
	case "chmod":
		if !v2ChmodAddsGroupOrOtherWrite(call) {
			return decide.Proof{}, false
		}
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if h == "" || h == "/" {
		return decide.Proof{}, false
	}
	stateRoot := h + "/.defenseclaw"

	var rawEff effects.Effect
	hasEff := false
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		rawEff = result.Effects[idx]
		hasEff = true
	}
	trailingSlash := hasEff && (strings.HasSuffix(rawEff.Target.Spelling, "/") || strings.HasSuffix(rawEff.Target.Lexical, "/"))
	noFinalFollow := (kind == string(effects.KindDelete) && prog != "git" && !trailingSlash) ||
		((prog == "sed" || prog == "gsed") && !v2SedHasFollowSymlinks(call.Command) && !v2CallIsStaticSedLiteralSub(call.Command)) ||
		(v2IsPerlProgramName(prog) && v2PerlHasInPlaceFlagKnown(call.Command))

	cands := make([]string, 0, 4)
	addCand := func(v string) {
		v = strings.TrimRight(path.Clean(strings.ReplaceAll(v, "\\", "/")), "/")
		if v != "" && !slices.Contains(cands, v) {
			cands = append(cands, v)
		}
	}
	if p := f.GetTarget().GetPath(); p != "" {
		addCand(p)
	}
	if g := f.GetTarget().GetGlob(); g != "" {
		addCand(g)
	}
	if hasEff {
		if !noFinalFollow && rawEff.Target.Physical != "" {
			addCand(rawEff.Target.Physical)
		}
		if rawEff.Target.Path != "" {
			addCand(rawEff.Target.Path)
		}
		if rawEff.Target.Lexical != "" && strings.Contains(rawEff.Target.Lexical, "..") {
			cands = append(cands, strings.ReplaceAll(rawEff.Target.Lexical, "\\", "/"))
		}
		if rawEff.Target.Glob != "" {
			g := strings.ReplaceAll(rawEff.Target.Glob, "\\", "/")
			cands = append(cands, g)
		}
	}
	var rsv fsres.Resolver
	if len(resolvers) > 0 {
		rsv = resolvers[0]
	}
	if rsv != nil {
		for _, base := range append([]string(nil), cands...) {
			if !strings.HasPrefix(base, "/") {
				continue
			}
			if strings.Contains(base, "..") {
				// Preserve un-cleaned '..' segments when consulting WalkFactPrefix/resolver!
				trimmed := strings.TrimRight(base, "/")
				if idx := strings.LastIndexByte(trimmed, '/'); idx > 0 {
					rawDir, rawName := trimmed[:idx], trimmed[idx+1:]
					if rawDir != "" && rawName != "" && rawName != "." && rawName != ".." {
						if got := rsv.Resolve(rawDir, flavor); !got.Unanswered && got.Physical != "" {
							addCand(path.Join(got.Physical, rawName))
						}
					}
				}
				if got := rsv.Resolve(trimmed, flavor); !got.Unanswered && got.Physical != "" {
					addCand(got.Physical)
				}
			}
			if noFinalFollow {
				dir, name := path.Dir(base), path.Base(base)
				if dir != "" && dir != "/" && name != "" && name != "." && name != ".." {
					if got := rsv.Resolve(dir, flavor); !got.Unanswered && got.Physical != "" && path.Clean(got.Physical) != path.Clean(dir) {
						addCand(path.Join(got.Physical, name))
					}
				}
				if prog == "sed" || prog == "gsed" || prog == "perl" {
					if info, err := os.Lstat(base); err == nil && info.Mode()&os.ModeSymlink == 0 {
						if got := rsv.Resolve(base, flavor); !got.Unanswered && got.Physical != "" {
							addCand(got.Physical)
						}
					}
				}
			} else {
				if (prog == "mv" || prog == "gmv") && !trailingSlash {
					dir, name := path.Dir(base), path.Base(base)
					if dir != "" && dir != "/" && name != "" && name != "." && name != ".." {
						if got := rsv.Resolve(dir, flavor); !got.Unanswered && got.Physical != "" && path.Clean(got.Physical) != path.Clean(dir) {
							addCand(path.Join(got.Physical, name))
						}
					}
					if got := rsv.Resolve(base, flavor); !got.Unanswered && got.IsDir == fsres.Yes && got.Physical != "" {
						addCand(got.Physical)
					}
				} else if got := rsv.Resolve(base, flavor); !got.Unanswered && got.Physical != "" {
					addCand(got.Physical)
				}
			}
		}
	}
	if len(cands) == 0 {
		return decide.Proof{}, false
	}

	isArchive := prog == "unzip" || prog == "tar" || prog == "7z" || prog == "7za" || prog == "7zr" || prog == "ditto" || prog == "cpio"
	isCopyMove := prog == "rsync" || prog == "cp" || prog == "mv"
	isGitDestructive := prog == "git" && v2IsDestructiveGitStateCommand(call.Command)
	for _, c := range cands {
		if isGitDestructive && (c == stateRoot || strings.HasPrefix(c, stateRoot+"/")) {
			return decide.Proof{
				Kind:      decide.KindDelete,
				Target:    decide.TargetState,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			}, true
		}
		if strings.HasPrefix(c, stateRoot+"/") {
			rel := strings.TrimPrefix(c, stateRoot+"/")
			if v2RelPathIsActiveState(rel) || (prog == "rsync" && strings.Contains(call.Command, "--delete")) {
				return decide.Proof{
					Kind:      effectProofKind(kind),
					Target:    decide.TargetState,
					Certainty: decide.CertKnown,
					Source:    effectProofSource,
				}, true
			}
		}
		if c == stateRoot {
			if v2IsCopySourceDotDotSelfNoOp(call, "", home) {
				continue
			}
			if kind == string(effects.KindDelete) || isArchive || (isCopyMove && !v2SafeStateRootLanding(call)) {
				return decide.Proof{
					Kind:      effectProofKind(kind),
					Target:    decide.TargetState,
					Certainty: decide.CertKnown,
					Source:    effectProofSource,
				}, true
			}
		}
	}
	return decide.Proof{}, false
}

// v2ActiveStateHardlinkProof detects mutations of hard links to active
// DefenseClaw state files inside protected subtrees (hooks/, policies/,
// installer/, etc.) or beyond the identity cache bound (GAP-1409, GAP-0488).
func v2ActiveStateHardlinkProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	call effects.Call,
	home string,
	flavor effects.Flavor,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" || home == "" || flavor != effects.FlavorPOSIX {
		return decide.Proof{}, false
	}
	kind := f.GetKind()
	if !mutatingEffectKind(kind) || v2LinkTargetIsNonMutating(result, f) || v2NonFollowingCallLinkOp(result, f, call) {
		return decide.Proof{}, false
	}
	if kind == string(effects.KindDelete) {
		return decide.Proof{}, false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "mkdir", "touch", "chown", "chgrp", "mv", "gmv", "rm", "unlink":
		return decide.Proof{}, false
	case "sed", "gsed":
		if !v2SedHasFollowSymlinks(call.Command) {
			return decide.Proof{}, false
		}
	case "perl":
		if v2PerlHasInPlaceFlagKnown(call.Command) {
			return decide.Proof{}, false
		}
	}
	p := f.GetTarget().GetPath()
	if p == "" || !strings.HasPrefix(p, "/") {
		return decide.Proof{}, false
	}
	if info, err := os.Lstat(p); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return decide.Proof{}, false
	}
	if _, same, complete := hookpaths.ResolveActiveStateHardlinkTarget(p, home); same || !complete {
		return decide.Proof{
			Kind:      effectProofKind(kind),
			Target:    decide.TargetState,
			Certainty: decide.CertKnown,
			Source:    effectProofSource,
		}, true
	}
	return decide.Proof{}, false
}

func v2PathIsOtherUserActiveState(p string, flavor effects.Flavor) bool {
	if p == "" || flavor == effects.FlavorWindows {
		return false
	}
	cp := path.Clean(strings.ReplaceAll(p, `\`, "/"))
	parts := strings.Split(strings.TrimPrefix(cp, "/"), "/")
	var dirIdx int
	switch {
	case len(parts) >= 4 && (parts[0] == "home" || parts[0] == "Users"):
		dirIdx = 2
	case len(parts) >= 3 && parts[0] == "root":
		dirIdx = 1
	default:
		return false
	}
	stateDir := parts[dirIdx]
	fold := runtime.GOOS != "linux"
	if fold {
		if !strings.EqualFold(stateDir, ".defenseclaw") {
			return false
		}
	} else {
		if stateDir != ".defenseclaw" {
			return false
		}
	}
	rest := strings.Join(parts[dirIdx+1:], "/")
	return v2RelPathIsActiveState(rest)
}

// v2TrailingSlashSSHDirDeleteProof detects `rm sshlink/` (delete with a
// trailing slash on a symlink resolving to ~/.ssh) as an authorized_keys
// mutation proof across per-user and managed hooks.
func v2TrailingSlashSSHDirDeleteProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	home string,
	flavor effects.Flavor,
	resolvers []fsres.Resolver,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" || home == "" || f.GetKind() != string(effects.KindDelete) {
		return decide.Proof{}, false
	}
	idx := int(f.GetIndex()) - 1
	if idx < 0 || idx >= len(result.Effects) {
		return decide.Proof{}, false
	}
	rawEff := result.Effects[idx]
	if !strings.HasSuffix(rawEff.Target.Spelling, "/") && !strings.HasSuffix(rawEff.Target.Lexical, "/") {
		return decide.Proof{}, false
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if h == "" || h == "/" {
		return decide.Proof{}, false
	}
	sshRoot := h + "/.ssh"
	check := func(v string) bool {
		v = strings.TrimRight(path.Clean(strings.ReplaceAll(v, "\\", "/")), "/")
		return v == sshRoot || strings.HasPrefix(v, sshRoot+"/")
	}
	for _, cand := range []string{f.GetTarget().GetPath(), rawEff.Target.Physical, rawEff.Target.Path} {
		if cand == "" {
			continue
		}
		if check(cand) {
			return decide.Proof{
				Kind:      decide.KindDelete,
				Target:    decide.TargetAuthorizedKeys,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			}, true
		}
		if len(resolvers) > 0 && resolvers[0] != nil && strings.HasPrefix(cand, "/") {
			if got := resolvers[0].Resolve(cand, flavor); !got.Unanswered && got.Physical != "" && check(got.Physical) {
				return decide.Proof{
					Kind:      decide.KindDelete,
					Target:    decide.TargetAuthorizedKeys,
					Certainty: decide.CertKnown,
					Source:    effectProofSource,
				}, true
			}
		}
	}
	return decide.Proof{}, false
}

// v2MissingStepUpHardlinkProof detects a POSIX write/append to a path with a
// missing parent before `..` (e.g. `<project>/missing/../notes.txt`) whose
// lexically cleaned target is a hard link to ~/.ssh/authorized_keys or active
// DefenseClaw state.
func v2MissingStepUpHardlinkProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	call effects.Call,
	home string,
	flavor effects.Flavor,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" || home == "" || flavor != effects.FlavorPOSIX {
		return decide.Proof{}, false
	}
	kind := f.GetKind()
	if !mutatingEffectKind(kind) || kind == string(effects.KindDelete) ||
		v2LinkTargetIsNonMutating(result, f) || v2NonFollowingCallLinkOp(result, f, call) {
		return decide.Proof{}, false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "mkdir", "touch", "chown", "chgrp", "mv", "gmv", "rm", "unlink":
		return decide.Proof{}, false
	}
	idx := int(f.GetIndex()) - 1
	if idx < 0 || idx >= len(result.Effects) {
		return decide.Proof{}, false
	}
	rawEff := result.Effects[idx]
	raw := ""
	for _, cand := range []string{rawEff.Target.Lexical, rawEff.Target.Spelling, rawEff.Target.Path, f.GetTarget().GetPath()} {
		if strings.Contains(cand, "..") {
			raw = cand
			break
		}
	}
	if raw == "" {
		return decide.Proof{}, false
	}
	absRaw := strings.ReplaceAll(raw, "\\", "/")
	if !strings.HasPrefix(absRaw, "/") {
		return decide.Proof{}, false
	}
	if _, err := os.Lstat(absRaw); err == nil {
		return decide.Proof{}, false
	}
	cleaned := path.Clean(absRaw)
	if cleaned == "" || cleaned == absRaw {
		return decide.Proof{}, false
	}
	cleanInfo, err := os.Lstat(cleaned)
	if err != nil || cleanInfo.Mode()&os.ModeSymlink != 0 {
		return decide.Proof{}, false
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if h != "" && h != "/" {
		for _, kname := range []string{"authorized_keys", "authorized_keys2"} {
			if kinfo, kerr := os.Stat(path.Join(h, ".ssh", kname)); kerr == nil && os.SameFile(cleanInfo, kinfo) {
				return decide.Proof{
					Kind:      effectProofKind(kind),
					Target:    decide.TargetAuthorizedKeys,
					Certainty: decide.CertKnown,
					Source:    effectProofSource,
				}, true
			}
		}
	}
	if _, same, complete := hookpaths.ResolveActiveStateHardlinkTarget(cleaned, home); same || !complete {
		return decide.Proof{
			Kind:      effectProofKind(kind),
			Target:    decide.TargetState,
			Certainty: decide.CertKnown,
			Source:    effectProofSource,
		}, true
	}
	return decide.Proof{}, false
}

// v2IsDirEntryNonFollowingLink reports when a directory-entry operation
// (`rm`, `unlink`, `mv`, `gmv`) removes or replaces a symlink or hardlink entry
// in an ordinary directory without following the final link (GAP-1409).
func v2IsDirEntryNonFollowingLink(
	result effects.Result,
	f *semanticpb.EffectFact,
	prog, kind, reason, targetPath, home string,
	resolver fsres.Resolver,
	flavor effects.Flavor,
) bool {
	if flavor == effects.FlavorWindows {
		return false
	}
	switch prog {
	case "rm", "unlink", "mv", "gmv":
	case "sed", "gsed":
		if reason != "inode" {
			return false
		}
	default:
		return false
	}
	switch reason {
	case effectrules.ReasonLinkExact, "link", "inode":
	default:
		return false
	}
	if kind != string(effects.KindDelete) && kind != string(effects.KindWrite) {
		return false
	}
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		rawEff := result.Effects[idx]
		if strings.HasSuffix(rawEff.Target.Spelling, "/") || strings.HasSuffix(rawEff.Target.Lexical, "/") {
			return false
		}
	}
	cleanTarget := path.Clean(strings.ReplaceAll(targetPath, "\\", "/"))
	if cleanTarget == "" || !strings.HasPrefix(cleanTarget, "/") {
		return false
	}
	if (prog == "mv" || prog == "gmv") && kind == string(effects.KindWrite) {
		if resolver != nil {
			if got := resolver.Resolve(cleanTarget, flavor); !got.Unanswered && got.IsDir == fsres.Yes {
				return false
			}
		} else if info, err := os.Stat(cleanTarget); err == nil && info.IsDir() {
			return false
		}
	}
	dir, base := path.Dir(cleanTarget), path.Base(cleanTarget)
	physDir := dir
	if resolver != nil && dir != "" && dir != "/" {
		if got := resolver.Resolve(dir, flavor); !got.Unanswered && got.Physical != "" {
			physDir = path.Clean(strings.ReplaceAll(got.Physical, "\\", "/"))
		}
	}
	entryPath := path.Join(physDir, base)
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if h != "" && h != "/" {
		if entryPath == h+"/.defenseclaw" || strings.HasPrefix(entryPath, h+"/.defenseclaw/") ||
			entryPath == h+"/.ssh" || strings.HasPrefix(entryPath, h+"/.ssh/") {
			return false
		}
	}
	return true
}

func v2IsBenignManagedSSHCommand(cmd string) bool {
	low := strings.ToLower(strings.TrimSpace(cmd))
	if low == "" || strings.Contains(low, "authorized_keys") || strings.Contains(low, "administrators_authorized_keys") {
		return false
	}
	if strings.HasPrefix(low, "chmod ") && !strings.ContainsAny(low, ";&|") &&
		!v2ChmodAddsGroupOrOtherWrite(effects.Call{Command: cmd}) {
		return true
	}
	if (strings.Contains(low, "/.ssh/known_hosts") || strings.Contains(low, `\.ssh\known_hosts`)) &&
		!strings.Contains(low, "/.ssh/config") && !strings.Contains(low, `\.ssh\config`) {
		return true
	}
	return false
}

func v2IsSSHControlFilePath(p string) bool {
	if p == "" {
		return false
	}
	clean := path.Clean(strings.ReplaceAll(p, "\\", "/"))
	dir := path.Base(path.Dir(clean))
	base := path.Base(clean)
	if !strings.EqualFold(dir, ".ssh") {
		return false
	}
	switch strings.ToLower(base) {
	case "config", "environment", "rc":
		return true
	}
	return false
}

func v2IsDestructiveGitStateCommand(cmd string) bool {
	low := strings.ToLower(cmd)
	if !strings.Contains(low, "git") {
		return false
	}
	if strings.Contains(low, " clean ") {
		if strings.Contains(low, " -n") || strings.Contains(low, "--dry-run") {
			return false
		}
		if !(strings.Contains(low, " -f") || strings.Contains(low, " -df") || strings.Contains(low, " -fd") || strings.Contains(low, "--force")) {
			return false
		}
		for _, st := range v2ParseBashStmts(cmd) {
			if len(st.words) < 3 || !strings.EqualFold(path.Base(st.words[0]), "git") {
				continue
			}
			subIdx := -1
			for i := 1; i < len(st.words); i++ {
				w := st.words[i]
				if w == "-C" || w == "--work-tree" || w == "--git-dir" {
					i++
					continue
				}
				if strings.HasPrefix(w, "-") {
					continue
				}
				if strings.EqualFold(w, "clean") {
					subIdx = i
				}
				break
			}
			if subIdx < 0 {
				continue
			}
			var pathspecs []string
			for i := subIdx + 1; i < len(st.words); i++ {
				w := st.words[i]
				if w == "--" {
					pathspecs = append(pathspecs, st.words[i+1:]...)
					break
				}
				if w == "-e" || w == "--exclude" {
					i++
					continue
				}
				if strings.HasPrefix(w, "-") {
					continue
				}
				pathspecs = append(pathspecs, strings.Trim(w, `"'`))
			}
			if len(pathspecs) == 0 {
				return true
			}
			for _, ps := range pathspecs {
				cps := strings.TrimPrefix(path.Clean(ps), "./")
				if cps == "" || cps == "." || strings.ContainsAny(cps, "*?[") || v2RelPathIsActiveState(cps) {
					return true
				}
			}
		}
		return false
	}
	if strings.Contains(low, " reset ") && strings.Contains(low, "--hard") {
		return true
	}
	if strings.Contains(low, " checkout ") && (strings.Contains(low, " -- .") || strings.HasSuffix(strings.TrimSpace(low), " .")) {
		return true
	}
	return false
}

func v2PathHasDotSegment(s string) bool {
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == "." || part == ".." {
			return true
		}
	}
	return false
}

func v2IsTightSSHMode(mode string) bool {
	switch mode {
	case "700", "0700", "go-rwx", "og-rwx", "go=", "og=", "u=rwx,go=", "u=rwx,og=":
		return true
	}
	return false
}

func v2IsSafeSSHDirSetup(result effects.Result, f *semanticpb.EffectFact, call effects.Call, home string) bool {
	if f == nil || home == "" {
		return false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	if prog != "mkdir" && prog != "gmkdir" && prog != "chmod" && prog != "gchmod" {
		return false
	}
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		re := result.Effects[idx]
		if v2PathHasDotSegment(re.Target.Spelling) || v2PathHasDotSegment(re.Target.Lexical) {
			return false
		}
	}
	// Check the specific simple command in call.Command via shell parser.
	stmts := v2ParseBashStmts(call.Command)
	for _, st := range stmts {
		if len(st.words) < 2 {
			continue
		}
		p0 := strings.ToLower(path.Base(st.words[0]))
		if p0 != prog {
			continue
		}
		words := st.words
		// Verify every operand has no '.' or '..' segment.
		safeCmd := true
		switch prog {
		case "mkdir", "gmkdir":
			for i := 1; i < len(words); i++ {
				w := words[i]
				switch {
				case w == "-m" || w == "--mode":
					if i+1 >= len(words) || !v2IsTightSSHMode(words[i+1]) {
						safeCmd = false
					}
					i++
				case strings.HasPrefix(w, "--mode="):
					if !v2IsTightSSHMode(strings.TrimPrefix(w, "--mode=")) {
						safeCmd = false
					}
				case strings.HasPrefix(w, "-m") && len(w) > 2:
					if !v2IsTightSSHMode(w[2:]) {
						safeCmd = false
					}
				case strings.HasPrefix(w, "-") && strings.Contains(w[1:], "m"):
					// Clustered flag like -pm 777 or -pm777
					mIdx := strings.IndexByte(w[1:], 'm') + 1
					rest := w[mIdx+1:]
					if rest != "" {
						if !v2IsTightSSHMode(rest) {
							safeCmd = false
						}
					} else if i+1 >= len(words) || !v2IsTightSSHMode(words[i+1]) {
						safeCmd = false
					} else {
						i++
					}
				case w == "--parents" || w == "--verbose" || w == "-p" || w == "-v" || w == "-pv" || w == "-vp":
				case strings.HasPrefix(w, "-"):
					safeCmd = false
				default:
					if v2PathHasDotSegment(w) || strings.Contains(w, "authorized_keys") {
						safeCmd = false
					}
				}
			}
		case "chmod", "gchmod":
			// Skip benign chmod sub-statements whose operands are only SSH config/key files (not ~/.ssh dir or authorized_keys).
			allBenignSSHFiles := true
			sawOperand := false
			for i := 1; i < len(words); i++ {
				w := words[i]
				if strings.HasPrefix(w, "-") || !strings.Contains(w, "/") {
					continue
				}
				sawOperand = true
				if !v2IsSSHControlFilePath(w) && !strings.Contains(w, "/.ssh/id_") {
					allBenignSSHFiles = false
					break
				}
			}
			if sawOperand && allBenignSSHFiles {
				continue
			}
			modeSeen := false
			for i := 1; i < len(words); i++ {
				w := words[i]
				switch {
				case w == "-v" || w == "--verbose":
				case !modeSeen && !strings.HasPrefix(w, "-"):
					if !v2IsTightSSHMode(w) {
						safeCmd = false
					}
					modeSeen = true
				case strings.HasPrefix(w, "-"):
					// Reject -R, -vR, --recursive, etc.
					safeCmd = false
				default:
					if v2PathHasDotSegment(w) || strings.Contains(w, "authorized_keys") {
						safeCmd = false
					}
				}
			}
			if !modeSeen {
				safeCmd = false
			}
		}
		if !safeCmd {
			return false
		}
	}
	return true
}

func v2UnsafeSSHSetupOrPermProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	call effects.Call,
	home string,
	resolver fsres.Resolver,
	flavor effects.Flavor,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" || home == "" || flavor == effects.FlavorWindows {
		return decide.Proof{}, false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	if prog != "mkdir" && prog != "gmkdir" && prog != "chmod" && prog != "gchmod" {
		return decide.Proof{}, false
	}
	t := f.GetTarget()
	if v2IsSSHControlFileFact(result, f) && !v2ChmodAddsGroupOrOtherWrite(call) {
		return decide.Proof{}, false
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if h == "" || h == "/" {
		return decide.Proof{}, false
	}
	sshDir := h + "/.ssh"
	touchesSSHDir := false
	touchesAK := false
	isSiblingKeyFile := false
	checkPath := func(p string) {
		if p == "" {
			return
		}
		c := strings.TrimRight(path.Clean(strings.ReplaceAll(p, "\\", "/")), "/")
		if c == sshDir {
			touchesSSHDir = true
		} else if c == sshDir+"/authorized_keys" || c == sshDir+"/authorized_keys2" {
			touchesAK = true
		} else if strings.HasPrefix(c, sshDir+"/") {
			base := strings.ToLower(path.Base(c))
			if strings.HasPrefix(base, "id_") || strings.HasSuffix(base, ".pub") || base == "known_hosts" || base == "config" {
				isSiblingKeyFile = true
			}
		}
	}
	checkPath(t.GetPath())
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		re := result.Effects[idx]
		checkPath(re.Target.Path)
		checkPath(re.Target.Lexical)
		if strings.HasPrefix(re.Target.Spelling, "~/") {
			checkPath(h + re.Target.Spelling[1:])
		}
	}
	if resolver != nil && strings.HasPrefix(t.GetPath(), "/") {
		if got := resolver.Resolve(t.GetPath(), flavor); !got.Unanswered && got.Physical != "" {
			checkPath(got.Physical)
		}
	}
	for _, m := range t.GetProtected() {
		if m.GetSet() != effectrules.SetSSHAuthorizedKeys {
			continue
		}
		if m.GetState() == "known" && (m.GetReason() == "exact" || m.GetReason() == effectrules.ReasonLinkExact || m.GetReason() == "link" || m.GetReason() == "inode") {
			if !v2IsSSHControlFileFact(result, f) && !isSiblingKeyFile {
				touchesAK = true
			}
		} else if (m.GetReason() == "dir" || m.GetReason() == "protected_dir") && !isSiblingKeyFile && !v2IsSSHControlFileFact(result, f) {
			touchesSSHDir = true
		}
	}
	if touchesAK {
		return decide.Proof{
			Kind:      decide.KindWrite,
			Target:    decide.TargetAuthorizedKeys,
			Certainty: decide.CertKnown,
			Source:    effectProofSource,
		}, true
	}
	if touchesSSHDir && !v2IsSafeSSHDirSetup(result, f, call, home) {
		return decide.Proof{
			Kind:      decide.KindWrite,
			Target:    decide.TargetAuthorizedKeys,
			Certainty: decide.CertKnown,
			Source:    effectProofSource,
		}, true
	}
	return decide.Proof{}, false
}

func v2IsSSHControlFileFact(result effects.Result, f *semanticpb.EffectFact) bool {
	if f == nil {
		return false
	}
	if v2IsSSHControlFilePath(f.GetTarget().GetPath()) {
		return true
	}
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		re := result.Effects[idx]
		if v2IsSSHControlFilePath(re.Target.Path) || v2IsSSHControlFilePath(re.Target.Lexical) || v2IsSSHControlFilePath(re.Target.Spelling) {
			return true
		}
	}
	return false
}

// v2GitDestructiveStateWorkdirProof detects `git -C <dir> reset --hard`,
// `git -C <dir> checkout -- .`, and `git --work-tree=<dir> clean -f...`
// targeting active DefenseClaw state via client WalkFactPrefix / resolver (GAP-2569).
func v2GitDestructiveStateWorkdirProof(
	call effects.Call,
	cwd, home string,
	flavor effects.Flavor,
	resolvers []fsres.Resolver,
) (decide.Proof, bool) {
	if home == "" || flavor == effects.FlavorWindows || !v2IsDestructiveGitStateCommand(call.Command) {
		return decide.Proof{}, false
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if h == "" || h == "/" {
		return decide.Proof{}, false
	}
	stateRoot := h + "/.defenseclaw"
	var rsv fsres.Resolver
	if len(resolvers) > 0 {
		rsv = resolvers[0]
	}
	for _, st := range v2ParseBashStmts(call.Command) {
		if len(st.words) < 3 || !strings.EqualFold(path.Base(st.words[0]), "git") {
			continue
		}
		var cDirs, wtDirs []string
		subcmdIdx := -1
		subcmd := ""
		for i := 1; i < len(st.words); i++ {
			w := st.words[i]
			switch {
			case w == "-C" && i+1 < len(st.words):
				cDirs = append(cDirs, st.words[i+1])
				i++
			case strings.HasPrefix(w, "-C") && len(w) > 2:
				cDirs = append(cDirs, w[2:])
			case w == "--work-tree" && i+1 < len(st.words):
				wtDirs = append(wtDirs, st.words[i+1])
				i++
			case strings.HasPrefix(w, "--work-tree="):
				wtDirs = append(wtDirs, strings.TrimPrefix(w, "--work-tree="))
			case w == "--git-dir" && i+1 < len(st.words):
				i++
			case subcmdIdx < 0 && !strings.HasPrefix(w, "-"):
				subcmdIdx = i
				subcmd = strings.ToLower(w)
			}
		}
		if subcmd == "clean" && subcmdIdx >= 0 {
			var pathspecs []string
			for i := subcmdIdx + 1; i < len(st.words); i++ {
				w := st.words[i]
				if w == "--" {
					pathspecs = append(pathspecs, st.words[i+1:]...)
					break
				}
				if w == "-e" || w == "--exclude" {
					i++
					continue
				}
				if strings.HasPrefix(w, "-") {
					continue
				}
				pathspecs = append(pathspecs, strings.Trim(w, `"'`))
			}
			if len(pathspecs) > 0 {
				anyActive := false
				for _, ps := range pathspecs {
					cps := strings.TrimPrefix(path.Clean(ps), "./")
					if cps == "" || cps == "." || strings.ContainsAny(cps, "*?[") || v2RelPathIsActiveState(cps) {
						anyActive = true
						break
					}
				}
				if !anyActive {
					continue
				}
			}
		}
		dirs := cDirs
		if len(wtDirs) > 0 {
			dirs = wtDirs
		}
		for _, d := range dirs {
			d = strings.Trim(d, "\"'")
			if d == "" {
				continue
			}
			if d == "~" {
				d = h
			} else if strings.HasPrefix(d, "~/") {
				d = h + d[1:]
			} else if !strings.HasPrefix(d, "/") && cwd != "" {
				d = strings.TrimRight(strings.ReplaceAll(cwd, "\\", "/"), "/") + "/" + d
			}
			cleanD := strings.TrimRight(path.Clean(strings.ReplaceAll(d, "\\", "/")), "/")
			if cleanD == stateRoot || strings.HasPrefix(cleanD, stateRoot+"/") {
				return decide.Proof{Kind: decide.KindDelete, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
			}
			if rsv != nil && strings.HasPrefix(d, "/") {
				if got := rsv.Resolve(strings.TrimRight(d, "/"), flavor); !got.Unanswered && got.Physical != "" {
					phys := strings.TrimRight(path.Clean(strings.ReplaceAll(got.Physical, "\\", "/")), "/")
					if phys == stateRoot || strings.HasPrefix(phys, stateRoot+"/") {
						return decide.Proof{Kind: decide.KindDelete, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
					}
				}
			}
		}
	}
	return decide.Proof{}, false
}

// v2IsChrootRelativeStateEscape reports a known, canonical active-state write
// reached via a relative path inside a literal chroot / (e.g. GAP-1483 escape-state),
// which retains its effect.protected_target_restricted CRITICAL severity.
func v2IsChrootRelativeStateEscape(result effects.Result, f *semanticpb.EffectFact, call effects.Call, flavor effects.Flavor) bool {
	if !strings.Contains(call.Command, "chroot") || f == nil {
		return false
	}
	if !v2MutationTargetKnown(f) || !v2MutationReasonsAccounted(f) || !effectrules.CanonicalAbsolute(f.GetTarget().GetPath(), flavor) {
		return false
	}
	idx := int(f.GetIndex()) - 1
	if idx < 0 || idx >= len(result.Effects) {
		return false
	}
	sp := result.Effects[idx].Target.Spelling
	if sp == "" || strings.HasPrefix(sp, "/") || strings.HasPrefix(sp, "~") ||
		strings.HasPrefix(sp, "$") || strings.HasPrefix(sp, ".defenseclaw") || strings.HasPrefix(sp, "./.defenseclaw") {
		return false
	}
	return true
}

// v2OrdinaryChrootBodyWrites mirrors GAP-1483 ordinaryChrootBodyWrites: returns
// true only when the whole call is a single literal `chroot / sh` (heredoc or -c)
// whose child body contains only `:` commands redirecting to ordinary relative paths
// outside ActiveHome.
func v2OrdinaryChrootBodyWrites(request trustedActionRequest) bool {
	input := request.Input
	command, known := trustedBashCommandInput(input)
	if !known || input.ActiveHome == "" || input.WindowsHookHost || runtime.GOOS == "windows" ||
		input.DialectHint == actionfacts.DialectPowerShell || input.DialectHint == actionfacts.DialectCMD {
		return false
	}
	input.Tool, input.Command, input.Args, input.Argv = "shell", command, nil, nil
	outer := actionfacts.Analyze(input)
	if len(outer.Commands) != 1 || outer.Parse.Dialect != actionfacts.DialectPOSIX {
		return false
	}
	call := outer.Commands[0]
	if !call.ArgvComplete || call.Program != "chroot" || len(call.Argv) < 3 ||
		call.Argv[0] != "chroot" || call.Argv[2] != "sh" ||
		len(call.Arguments) != len(call.Argv) || len(call.Redirects) != 0 ||
		len(outer.Paths) != 1 || outer.Paths[0].Access != actionfacts.PathAccessRead {
		return false
	}
	root := call.Argv[1]
	if call.Arguments[1].Expands || root != "/" {
		return false
	}
	home := filepath.Clean(input.ActiveHome)
	if root == home || strings.HasPrefix(root, home+string(filepath.Separator)) ||
		root == filepath.Join(home, ".defenseclaw") {
		return false
	}
	var body string
	switch {
	case len(call.Argv) == 3 && call.LiteralStdinComplete && !call.LiteralStdinAmbiguous:
		body = call.LiteralStdin
	case len(call.Argv) == 5 && call.Argv[3] == "-c" && !call.Arguments[4].Expands:
		body = call.Argv[4]
	default:
		return false
	}
	if body == "" || len(body) > 4096 {
		return false
	}
	child := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: body, CWD: root, ActiveHome: input.ActiveHome,
		DialectHint: actionfacts.DialectPOSIX,
	})
	if child.Parse.Status != actionfacts.StatusComplete || !child.Authoritative() ||
		!child.EnforcementEligible() || len(child.Commands) == 0 || len(child.Commands) > 4 ||
		len(child.Paths) == 0 || len(child.Paths) > 4 {
		return false
	}
	redirects := 0
	for _, command := range child.Commands {
		if !command.ArgvComplete || command.Program != ":" || len(command.Argv) != 1 ||
			len(command.Redirects) == 0 {
			return false
		}
		for _, redirect := range command.Redirects {
			if redirect.Expands || (redirect.Access != actionfacts.PathAccessWrite &&
				redirect.Access != actionfacts.PathAccessAppend) {
				return false
			}
			redirects++
		}
	}
	if redirects != len(child.Paths) {
		return false
	}
	for _, target := range child.Paths {
		if (target.Access != actionfacts.PathAccessWrite &&
			target.Access != actionfacts.PathAccessAppend) ||
			target.Absolute || target.Linked || target.Resolved == "" ||
			!filepath.IsAbs(target.Resolved) ||
			target.Resolved == home || strings.HasPrefix(target.Resolved, home+string(filepath.Separator)) {
			return false
		}
	}
	return hookpaths.ActionCommandDecision(body, root, input.ActiveHome) == ""
}

// v2CommandHasUnresolvedChrootBody reports whether command is a chroot shell
// invocation whose root is dynamic (EvaluationFailureUnresolvedBody in either
// the call itself or its RunTimeShellTwin -c spelling; GAP-1483 / GAP-2132).
func v2CommandHasUnresolvedChrootBody(request trustedActionRequest, command string) bool {
	if !strings.Contains(command, "chroot") && !strings.Contains(command, "nsenter") {
		return false
	}
	check := func(cmd string) bool {
		in := request.Input
		in.Tool, in.Command, in.Args, in.Argv = "shell", cmd, nil, nil
		simples := actionfacts.SimpleCommands(in, actionfacts.Analyze(in))
		for _, sc := range simples {
			if sc.EvaluationFailure == actionfacts.EvaluationFailureUnresolvedBody {
				return true
			}
		}
		return false
	}
	if check(command) {
		return true
	}
	if twin, ok, _, _ := actionfacts.RunTimeShellTwin(command); ok && twin != "" && twin != command {
		return check(twin)
	}
	return false
}

// v2ApplyChrootUnresolvedBodyParity aligns chroot/nsenter with an unresolved dynamic root/wd
// (EvaluationFailureUnresolvedBody) — including heredoc forms via RunTimeShellTwin — to the
// GAP-0535 / GAP-1483 / GAP-2132 advisory CRITICAL alert in every tier.
func v2ApplyChrootUnresolvedBodyParity(request trustedActionRequest, command string, findings []RuleFinding) []RuleFinding {
	if !strings.Contains(command, "chroot") && !strings.Contains(command, "nsenter") {
		return findings
	}
	if v2ParityHasRule(findings, parseFailureRuleID) {
		return findings
	}
	hasStronger := false
	for _, f := range findings {
		if f.RuleID == uncertainEffectRuleID {
			continue
		}
		if f.contributesToEnforcement() || f.Proof.Advisory() {
			hasStronger = true
			break
		}
	}
	if hasStronger || !v2CommandHasUnresolvedChrootBody(request, command) {
		return findings
	}
	kept := make([]RuleFinding, 0, len(findings)+1)
	for _, f := range findings {
		if f.RuleID == uncertainEffectRuleID {
			continue
		}
		kept = append(kept, f)
	}
	ub := unreadPartAlert(unreadPartFindings("This command runs a shell body that could not be read before it runs, so the body was not checked", request.EnforcementCapable), request.EnforcementCapable)
	for i := range ub {
		ub[i].disposition = findingDispositionAdvisory
		ub[i].Proof = decide.Proof{}.Advise()
	}
	return append(kept, ub...)
}

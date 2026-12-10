// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"path/filepath"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/awkprog"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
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
		} else if request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
			v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) {
			findings = v2AppendAuthorizedKeysBlock(findings, "Managed hook client proved protected write target")
		} else if v2ClientTargetsReachDetectorStateForResult(request.ResolvedWriteTargets, request.Input.ActiveHome, res) &&
			!v2ParityHasRule(findings, "tamper.detector_state_write") {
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
		} else if !v2CommandExplicitlyTargetsAuthorizedKeys(command, request.Input.ActiveHome) {
			if request.ResolvedWriteTargets != nil && !clientRes.Incomplete() && res.Shadow.Tier == string(effectTierUnknown) {
				findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
			} else if request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey] == "dynamic-argument" &&
				v2ClientTargetsAllOrdinary(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
				(res.Shadow.Tier == string(effectTierUnknown) ||
					(res.Shadow.Tier == string(effectTierClean) && v2IsPlainQuotedForLoopCopy(command))) {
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
			dec := hookpaths.ActionCommandDecisionWithDialectAndGlobFacts(command, request.Input.CWD, request.Input.ActiveHome, request.Input.DialectHint, nil)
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

	// 2. Per-user large brace range (>64 words) & touch -h / glob exact semantics (GAP-0431 / GAP-0293).
	if !request.ProtectedHomeHook {
		cwd := request.Input.CWD
		home := request.Input.ActiveHome
		if strings.Contains(command, "{") && strings.Contains(command, "..") {
			if hookpaths.ActionCommandDecision(command, cwd, home) == hookpaths.ProtectedTargetDecision {
				findings = v2AppendAuthorizedKeysBlock(findings, "Brace range write reaches protected target")
			}
		}
		if strings.Contains(command, "touch") && (strings.Contains(command, "-h") || strings.ContainsAny(command, "[*?")) {
			if hookpaths.NoDereferenceTouchSafe(command, cwd, home) {
				findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
			} else if hookpaths.ActionCommandDecision(command, cwd, home) == hookpaths.ProtectedTargetDecision {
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
		if strings.ContainsAny(command, "*?[") && !strings.Contains(command, "touch") &&
			!v2HasOnlyAuthorizedKeysReads(res.ExtractResult) &&
			!(home != "" && !request.ManagedInstall && !request.StrictPolicy && v2IsPrivateHomeSSHBackupCopy(effects.Call{Command: command}, res.ExtractResult, strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/"))) &&
			hookpaths.ActionCommandDecision(command, cwd, home) == hookpaths.ProtectedTargetDecision {
			findings = v2AppendAuthorizedKeysBlock(findings, "Glob write reaches protected target")
		}
	}
	if lowCmd := strings.ToLower(command); strings.Contains(lowCmd, "authorized_keys") || strings.Contains(lowCmd, "administrators_authorized_keys") {
		cwd := request.Input.CWD
		home := request.Input.ActiveHome
		var globFacts map[string]string
		if request.ProtectedHomeHook {
			globFacts = request.ResolvedWriteTargets
			if !filepath.IsAbs(cwd) {
				cwd = request.ResolvedWriteTargets[hookpaths.CWDKey]
			}
		}
		if hookpaths.ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, request.Input.DialectHint, globFacts) == hookpaths.ProtectedTargetDecision {
			readsOnly := hookpaths.ActionMentionsNoWriteRole(command, cwd, home, request.Input.DialectHint, globFacts)
			noKnownWrite := !readsOnly && hookpaths.ActionMentionsNoKnownWrite(command, cwd, home, request.Input.DialectHint, globFacts)
			mapfileCallback := strings.Contains(command, "mapfile ") && strings.Contains(command, "-C") && strings.Contains(command, ">")
			if mapfileCallback {
				findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation via mapfile callback")
			} else if noKnownWrite && !res.Shadow.KnownMutation && !strings.Contains(lowCmd, "scp ") &&
				(!request.ProtectedHomeHook || clientMapClearsKeyFiles(request.ResolvedWriteTargets, home)) {
				findings = v2ApplyGAP0843UnknownTier(request, findings)
			} else if !readsOnly && strings.Contains(command, ">") && len(command) < 4096 &&
				!strings.Contains(command, "()") && !strings.Contains(command, "for ") && !strings.Contains(command, "while ") {
				findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
			}
		}
	}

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

	// 4. Heredoc / group / subshell / unescaped shell text twins (GAP-1146, GAP-1147, GAP-1148).
	if strings.Contains(command, "<<") || strings.Contains(command, "<(") || strings.Contains(command, "|") {
		findings = v2ApplyShellTextTwinParity(twinCtx, request, command, findings)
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

func v2CommandExplicitlyTargetsAuthorizedKeys(cmd, home string) bool {
	if strings.Contains(cmd, ".ssh/authorized_keys") {
		return true
	}
	if home != "" && strings.Contains(cmd, filepath.Join(home, ".ssh", "authorized_keys")) {
		return true
	}
	return false
}

func v2AppendAuthorizedKeysBlock(findings []RuleFinding, title string) []RuleFinding {
	for _, f := range findings {
		if f.RuleID == "persistence.ssh_authorized_keys_command" && f.Severity == "CRITICAL" {
			return findings
		}
	}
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
		findings = v2MergeStrongerFindings(findings, twinFindings)
	}
	facts := actionfacts.Analyze(request.Input)
	dynamicAwk := false
	for _, c := range facts.Commands {
		if actionfacts.IsAwkCall(c) && actionfacts.AwkCall(c).Read().Dynamic {
			dynamicAwk = true
			break
		}
		if inner, ok := actionfacts.AwkCallBehindWrappers(c); ok && actionfacts.AwkCall(inner).Read().Dynamic {
			dynamicAwk = true
			break
		}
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

func v2ApplyShellTextTwinParity(ctx context.Context, request trustedActionRequest, command string, findings []RuleFinding) []RuleFinding {
	twin, ok, _, unread := actionfacts.RunTimeShellTwin(command)
	if ok && twin != "" && twin != command {
		twinReq := bashReadingRequest(request, command, twin)
		twinReq.record = nil
		twinFindings := v2DispatchTrustedAction(ctx, twinReq)
		findings = v2MergeStrongerFindings(findings, twinFindings)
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
	// If the effect model cleanly resolved every write target (no unknowns,
	// Tier == clean), only trust a ResolvedWriteTargets entry that matches an
	// actual mutating effect target so dead/reassigned variables stay allowed.
	if len(res.ExtractResult.Unknowns) == 0 && res.Shadow.Tier == string(effectTierClean) {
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
		if strings.HasPrefix(k, "\x00") || v == "" || v == "?" {
			continue
		}
		cv := filepath.Clean(v)
		if (wantKeys != "" && cv == wantKeys) || strings.HasSuffix(filepath.ToSlash(cv), "/.ssh/authorized_keys") {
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

func v2ClientTargetsAllOrdinary(targets map[string]string, home string) bool {
	count := 0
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

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
	v2AwkDynamicTitle       = "Awk program runs a command it cannot read, judged as unknown"
	v2UnreadShellTextTitle  = "Shell runs here-document text that could not be read before it runs, judged as unknown"
	v2UnreadShellTextReason = "shell_input_not_read"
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
		if request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
			v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) {
			findings = v2AppendAuthorizedKeysBlock(findings, "Managed hook client proved protected write target")
		} else if v2HasUnverifiedNestedLoopWriteInProtectedHome(request, command, res.ExtractResult) {
			findings = v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
		} else if !v2CommandExplicitlyTargetsAuthorizedKeys(command, request.Input.ActiveHome) {
			if !clientRes.Incomplete() && !v2ClientTargetsHaveExplicitUnknown(request.ResolvedWriteTargets) &&
				!v2HasUnansweredWriteAfterCopy(request, res.ExtractResult) &&
				res.Shadow.Tier == string(effectTierUnknown) &&
				!v2HasExplicitlyUnresolvedNativePatch(request, res.ExtractResult) {
				findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
			} else if request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey] == "dynamic-argument" &&
				v2ClientTargetsAllOrdinary(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
				(res.Shadow.Tier == string(effectTierUnknown) ||
					(res.Shadow.Tier == string(effectTierClean) && v2IsPlainQuotedForLoopCopy(command))) {
				findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
			}
		}
	}
	if !ok || strings.TrimSpace(command) == "" ||
		(request.Input.DialectHint != actionfacts.DialectPOSIX && request.Input.DialectHint != "") {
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
		if !v2ParityHasRule(findings, "tamper.detector_state_write") && v2ExtractHasLinkOrOpaqueGit(res.ExtractResult, command) {
			if v2ExtractHasOpaqueGitExecMentioningKeys(res.ExtractResult, command) {
				findings = v2AppendAuthorizedKeysBlock(findings, "Git config executes external command with authorized_keys target")
			} else if hookpaths.ActionCommandDecision(command, cwd, home) == hookpaths.ProtectedTargetDecision ||
				hookpaths.UnprovenProtectedWrite(command, cwd, home) != "" ||
				v2PerUserLinkResolveBlocks(request, command, cwd, home, res.ExtractResult) {
				findings = v2AppendAuthorizedKeysBlock(findings, "Link or directory move reaches protected target")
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

	// 3b. Unreadable nested shell -c body (e.g. `sh -c "$BODY"`): emit advisory ACTION-PARSE-FAILURE
	// when no stronger finding already exists.
	if len(findings) == 0 && v2HasUnreadableNestedShellC(command, res.ExtractResult) {
		findings = append(findings, unreadPartAlert(unreadPartFindings("Nested shell command body could not be read before execution", request.EnforcementCapable), request.EnforcementCapable)...)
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
		if f.RuleID == "persistence.ssh_authorized_keys_command" || f.RuleID == decide.RuleAuthorizedKeysWrite {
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

func v2ClientTargetsReachAuthorizedKeys(targets map[string]string, home string) bool {
	if len(targets) == 0 {
		return false
	}
	wantKeys := ""
	if home != "" {
		wantKeys = filepath.Clean(filepath.Join(home, ".ssh", "authorized_keys"))
	}
	for k, v := range targets {
		if (strings.HasPrefix(k, "\x00") && !strings.HasPrefix(k, hookpaths.ReadingTargetPrefix)) || v == "" || v == "?" {
			continue
		}
		cv := filepath.Clean(v)
		if (wantKeys != "" && cv == wantKeys) || strings.HasSuffix(filepath.ToSlash(cv), "/.ssh/authorized_keys") {
			return true
		}
	}
	return false
}

func v2ClientTargetsHaveExplicitUnknown(targets map[string]string) bool {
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

func v2ExtractHasOpaqueGitExecMentioningKeys(res effects.Result, cmd string) bool {
	if !strings.Contains(cmd, "authorized_keys") {
		return false
	}
	for _, e := range res.Effects {
		if e.Kind == effects.KindExec && strings.EqualFold(e.Origin.Program, "git") {
			for _, r := range e.Reasons {
				if r.Code == effects.ReasonOpaqueCode {
					return true
				}
			}
		}
	}
	return false
}

func v2HasUnreadableNestedShellC(command string, res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Kind != effects.KindExec {
			continue
		}
		prog := strings.ToLower(e.Origin.Program)
		if prog != "sh" && prog != "bash" && prog != "zsh" && prog != "dash" && prog != "ksh" {
			continue
		}
		for _, r := range e.Reasons {
			if r.Code == effects.ReasonDynamicExpansion {
				return true
			}
		}
	}
	if strings.Contains(command, "-c") && strings.Contains(command, "$") {
		file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
		if err == nil {
			found := false
			syntax.Walk(file, func(n syntax.Node) bool {
				ce, ok := n.(*syntax.CallExpr)
				if !ok || len(ce.Args) < 3 {
					return true
				}
				prog := strings.ToLower(filepath.Base(ce.Args[0].Lit()))
				if prog != "sh" && prog != "bash" && prog != "zsh" && prog != "dash" && prog != "ksh" {
					return true
				}
				for i := 1; i+1 < len(ce.Args); i++ {
					if ce.Args[i].Lit() == "-c" && ce.Args[i+1].Lit() == "" {
						found = true
						return false
					}
				}
				return true
			})
			return found
		}
	}
	return false
}

func v2ExtractHasLinkOrOpaqueGit(res effects.Result, cmd string) bool {
	if v2ExtractHasOpaqueGitExecMentioningKeys(res, cmd) {
		return true
	}
	if strings.Contains(strings.ToLower(cmd), "mklink") || strings.Contains(cmd, "ln ") {
		return true
	}
	for _, e := range res.Effects {
		if e.Kind == effects.KindLink {
			return true
		}
	}
	return false
}

func v2PerUserLinkResolveBlocks(request trustedActionRequest, command, cwd, home string, res effects.Result) bool {
	envHome := os.Getenv("HOME")
	if home != "" && envHome != "" && filepath.Clean(home) != filepath.Clean(envHome) {
		return false
	}
	payload, err := json.Marshal(map[string]any{
		"tool_name":  "Bash",
		"cwd":        cwd,
		"tool_input": map[string]string{"command": command},
	})
	if err != nil {
		return false
	}
	header := hookpaths.Resolve(payload)
	if header == "" {
		return false
	}
	targets, ok := hookpaths.Decode(header)
	if !ok || len(targets) == 0 {
		return false
	}
	if targets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
		v2ClientTargetsReachAuthorizedKeys(targets, home) {
		return true
	}
	synReq := request
	synReq.ProtectedHomeHook = true
	synReq.ResolvedWriteTargets = targets
	return v2ProtectedHomeHasUnverifiedWrite(synReq, res)
}

// v2HasUnansweredWriteAfterCopy detects managed-mode commands that copy a
// directory or symlink (cp) and then write at or below that copied destination
// without hook-client link-stability clearance (e.g. GAP-2579 E01/E05).
func v2HasUnansweredWriteAfterCopy(request trustedActionRequest, res effects.Result) bool {
	if !request.ProtectedHomeHook || request.ResolvedWriteTargets == nil {
		return false
	}
	if request.ResolvedWriteTargets[hookpaths.LinksStableKey] == "1" {
		return false
	}
	type copyDest struct {
		idx int
		cmd int
		dst string
	}
	var copies []copyDest
	for i, e := range res.Effects {
		if e.Kind == effects.KindWrite && strings.EqualFold(e.Origin.Program, "cp") &&
			e.Target.Type == effects.TargetPath && e.Target.Path != "" {
			copies = append(copies, copyDest{
				idx: i,
				cmd: e.Origin.Command,
				dst: strings.TrimRight(filepath.ToSlash(filepath.Clean(e.Target.Path)), "/"),
			})
		}
	}
	if len(copies) == 0 {
		return false
	}
	for i, e := range res.Effects {
		if e.Kind != effects.KindWrite && e.Kind != effects.KindAppend {
			continue
		}
		if e.Target.Type != effects.TargetPath || e.Target.Path == "" || e.Target.Path == "/dev/null" {
			continue
		}
		p := strings.TrimRight(filepath.ToSlash(filepath.Clean(e.Target.Path)), "/")
		for _, cp := range copies {
			if i > cp.idx && e.Origin.Command != cp.cmd && (p == cp.dst || strings.HasPrefix(p, cp.dst+"/")) {
				return true
			}
		}
	}
	return false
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

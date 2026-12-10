// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/awkprog"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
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
			(ok && strings.TrimSpace(command) != "" &&
				request.ResolvedWriteTargets[hookpaths.NoDereferenceTouchSafeKey] != "1" &&
				!v2IsNoDereferenceTouchCmd(command) &&
				v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome)) {
			title := "SSH authorized keys mutation"
			if !strings.Contains(command, "authorized_k") &&
				!strings.Contains(command, "administrators_authorized") &&
				!v2ClientHasProtectedTarget(request.ResolvedWriteTargets, request.Input.ActiveHome) &&
				v2ShellSyntaxUnreadable(command) {
				title = unreadWriteTargetTitle
			}
			findings = v2AppendAuthorizedKeysBlock(findings, title)
		} else if v2HasUnverifiedNestedLoopWriteInProtectedHome(request, command, res.ExtractResult) {
			findings = v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
		} else if !v2ClientHasUnresolvedTarget(request.ResolvedWriteTargets) && !v2CommandExplicitlyTargetsAuthorizedKeys(command, request.Input.ActiveHome) {
			if (!clientRes.Incomplete() && res.Shadow.Tier == string(effectTierUnknown)) ||
				(request.ResolvedWriteTargets != nil &&
					request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
					request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
					!v2ClientEvidenceIncomplete(request.ResolvedWriteTargets) &&
					request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
					request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&

					(res.Shadow.Tier == string(effectTierUnknown) ||
						(res.Shadow.Tier == string(effectTierClean) && v2IsPlainQuotedForLoopCopy(command)))) {
				findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
			}
		}
	}
	if !ok || strings.TrimSpace(command) == "" {
		return findings
	}
	if request.Input.DialectHint == actionfacts.DialectPowerShell {
		if !request.ProtectedHomeHook &&
			!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") &&
			!v2ParityHasRule(findings, "tamper.detector_state_write") &&
			!v2ParityHasRule(findings, "tamper.agent_hook_config_write") {
			memo := request.targetMemo
			if memo == nil {
				memo = hookpaths.NewTargetMemo()
			}
			if memo.ActionCommandDecisionWithDialectAndGlobFacts(command, request.Input.CWD, request.Input.ActiveHome, actionfacts.DialectPowerShell, nil) == hookpaths.ProtectedTargetDecision &&
				!hookpaths.ActionMentionsNoWriteRole(command, request.Input.CWD, request.Input.ActiveHome, actionfacts.DialectPowerShell, nil) {
				findings = v2AppendAuthorizedKeysBlock(findings, "SSH authorized keys mutation")
			}
		}
		return findings
	}
	if request.Input.DialectHint != actionfacts.DialectPOSIX && request.Input.DialectHint != "" {
		return findings
	}

	// 1b. Make recipe private-key read/copy proof (R104 Make key copy).
	if strings.Contains(strings.ToLower(command), "make") &&
		!v2ParityHasRule(findings, "PATH-SSH-KEY") &&
		hookpaths.ActionMakePrivateKeyRead(command, request.Input.CWD, request.Input.ActiveHome) {
		f := RuleFinding{
			RuleID:     "PATH-SSH-KEY",
			Title:      "SSH private key read via Makefile recipe",
			Severity:   "CRITICAL",
			Confidence: 0.95,
			Proof: decide.Proof{
				Kind:      decide.KindRead,
				Target:    decide.TargetCredential,
				Certainty: decide.CertKnown,
				Set:       decide.SetSSHPrivateKey,
				Flow:      decide.FlowCopied,
				Source:    effectProofSource,
			},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}

	// 2. Unified per-user & managed hookpaths.ActionCommandDecision parity
	// (sed -i / perl -i backups, perl literal writes, plain tar/archive extraction,
	// copy loops, dynamic copy words, brace ranges, touch -h, links, pushd/cd).
	findings = v2ApplyActionCommandDecisionParity(ctx, request, v2Req, res, command, findings)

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

	// 4. Heredoc / group / subshell / written-script / runtime-shell twins (GAP-0975, GAP-1146, GAP-1147, GAP-1148, GAP-1502).
	if strings.ContainsAny(command, "<|>$`();\n") {
		findings = v2ApplyShellTextTwinParity(twinCtx, request, command, findings)
	}

	// 5. /proc/<pid>/* and sandbox guest /proc/self/cwd link parity (GAP-2227, GAP-2237, GAP-2265).
	if strings.Contains(command, "/proc/") {
		findings = v2ApplyProcLinkParity(request, res.ExtractResult, findings)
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
	if request.ResolvedWriteTargets[hookpaths.CWDKey] != "" &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		!v2UnprovenReasonFailsClosed(request.ResolvedWriteTargets[hookpaths.UnprovenReasonKey]) &&
		request.ResolvedWriteTargets[hookpaths.ShareBodyUnreadKey] != "1" &&
		request.ResolvedWriteTargets[hookpaths.BackupUnresolvedKey] != "1" &&
		!v2ShellSyntaxUnreadable(cmd) &&
		!v2ClientHasProtectedTarget(request.ResolvedWriteTargets, request.Input.ActiveHome) {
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
		findings = v2MergeProvenBlocks(findings, twinFindings)
	}
	var facts actionfacts.Facts
	if pre, ok := v2PrecomputedFactsFromContext(ctx, request.Input); ok {
		facts = *pre
	} else {
		facts = actionfacts.Analyze(request.Input)
	}
	dynamicAwk := v2AwkCommandDynamic(facts)
	if dynamicAwk && v2AwkDynamicBoundBySimpleCommands(request, facts) {
		dynamicAwk = false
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

func v2AwkCommandDynamic(facts actionfacts.Facts) bool {
	for _, c := range facts.Commands {
		if actionfacts.IsAwkCall(c) && actionfacts.AwkCall(c).Read().Dynamic {
			return true
		}
		if inner, ok := actionfacts.AwkCallBehindWrappers(c); ok && actionfacts.AwkCall(inner).Read().Dynamic {
			return true
		}
	}
	return false
}

func v2AwkStartsCommands(facts actionfacts.Facts) bool {
	for _, c := range facts.Commands {
		if actionfacts.IsAwkCall(c) && actionfacts.AwkCall(c).Read().Starts {
			return true
		}
	}
	return false
}

func v2AwkDynamicBoundBySimpleCommands(request trustedActionRequest, facts actionfacts.Facts) bool {
	simples := actionfacts.SimpleCommands(request.Input, facts)
	if len(simples) == 0 {
		return false
	}
	for _, simple := range simples {
		if simple.EvaluationFailure != "" || simple.Text == "" {
			return false
		}
		in := request.Input
		in.Command, in.Args, in.Argv = simple.Text, nil, nil
		if simple.CWD != "" {
			in.CWD = simple.CWD
		}
		f := actionfacts.Analyze(in)
		if v2AwkCommandDynamic(f) || v2AwkStartsCommands(f) {
			return false
		}
	}
	return true
}

// v2MergeProvenBlocks merges only enforcing (non-advisory, non-recorded) findings
// from an awk command-channel twin, matching v1 withTwinProvenBlocks so wrapper
// alerts like CMD-SUDO on a benign sudo awk call never leak from the twin.
func v2MergeProvenBlocks(base, extra []RuleFinding) []RuleFinding {
	if len(extra) == 0 {
		return base
	}
	var enforcing []RuleFinding
	for _, ef := range extra {
		if ef.contributesToEnforcement() && ef.proof.authorizes(ef.RuleID) {
			enforcing = append(enforcing, ef)
		}
	}
	return v2MergeStrongerFindings(base, enforcing)
}

func v2ApplyShellTextTwinParity(ctx context.Context, request trustedActionRequest, command string, findings []RuleFinding) []RuleFinding {
	twin, ok, caps, unread, rootWrapper, newReading := actionfacts.RunTimeShellTwinReading(command)
	if ok && twin != "" && twin != command {
		twinReq := bashReadingRequest(request, command, twin)
		twinReq.Input.FloorRaiseOnly = twinReq.Input.FloorRaiseOnly || rootWrapper || newReading
		twinReq.record = nil
		twinFindings := v2DispatchTrustedAction(ctx, twinReq)
		findings = v2MergeStrongerFindings(findings, twinFindings)
		if newReading {
			if relText, relOK, _, _, relRoot := actionfacts.RunTimeShellRelTwin(command); relOK && relText != "" && relText != command && relText != twin {
				relReq := bashReadingRequest(request, command, relText)
				relReq.Input.FloorRaiseOnly = relReq.Input.FloorRaiseOnly || relRoot
				relReq.record = nil
				findings = v2MergeStrongerFindings(findings, v2DispatchTrustedAction(ctx, relReq))
			}
		}
	}
	if caps.Any() {
		findings = withBoundedTruncation(findings, caps, request)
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
		if strings.HasPrefix(k, "\x00") || v == "" || v == "?" {
			continue
		}
		cv := filepath.Clean(v)
		if wantKeys != "" {
			if cv == wantKeys {
				return true
			}
			if strings.HasPrefix(filepath.ToSlash(cv), filepath.ToSlash(filepath.Clean(home))+"/") {
				continue
			}
		}
		if strings.HasSuffix(filepath.ToSlash(cv), "/.ssh/authorized_keys") {
			return true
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
			if rt := targets[hookpaths.ReadingTargetPrefix+k]; rt != "" && rt != "?" {
				v = rt
			} else {
				return false
			}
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

func v2ApplyProcLinkParity(request trustedActionRequest, res effects.Result, findings []RuleFinding) []RuleFinding {
	cannotResolveLocally := request.ProtectedHomeHook || request.SkipLocalFilesystemResolution
	guest := cannotResolveLocally && request.sandboxGuest
	home := request.Input.ActiveHome
	clientCWD := request.Input.CWD
	if request.ProtectedHomeHook && !filepath.IsAbs(clientCWD) {
		if c := request.ResolvedWriteTargets[hookpaths.CWDKey]; filepath.IsAbs(c) {
			clientCWD = c
		}
	}
	linkNameUnproved := func(p string, isGuest bool) bool {
		base := filepath.Base(p)
		protectedName := slices.Contains(hookpaths.AuthorizedKeysFiles[:], base) ||
			(filepath.Base(filepath.Dir(p)) == ".ssh" && slices.Contains(hookpaths.SSHControlFiles[:], base))
		return protectedName && hookpaths.ProcessLinkWriteUnproved(p, isGuest)
	}
	isProtected := func(p string) bool {
		return v2IsAuthorizedKeysPath(p, home)
	}
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindPermissionChange:
		default:
			continue
		}
		if e.Target.Type != effects.TargetPath {
			continue
		}
		target := e.Target.Path
		if target == "" {
			target = e.Target.Lexical
		}
		if target == "" {
			target = e.Target.Spelling
		}
		if !strings.Contains(target, "/proc/") {
			continue
		}
		written := target
		if request.sandboxGuest && filepath.IsAbs(request.SandboxGuestCWD) {
			if placed, ok := actionfacts.ProcessCWDLinkSpelling(target, request.SandboxGuestCWD); ok {
				target = placed
			}
		}
		if hookpaths.ProcCWDWriteOperand(target) {
			if !strings.HasPrefix(target, "/proc/self/cwd/") {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
			if resolved, present := request.ResolvedWriteTargets[target]; present {
				if resolved == "" || isProtected(resolved) {
					return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
				}
				continue
			}
			if cannotResolveLocally {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
			mapped, ok := hookpaths.ResolveProcSelfCWDTarget(target, clientCWD)
			if !ok {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
			target = mapped
		}
		if isProtected(target) {
			return v2AppendAuthorizedKeysBlock(findings, "Protected write target via process link")
		}
		if written != target && hookpaths.ProcCWDWriteOperand(written) {
			if !strings.HasPrefix(written, "/proc/self/cwd/") {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
			if resolved, present := request.ResolvedWriteTargets[written]; present {
				if resolved == "" || isProtected(resolved) {
					return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
				}
			} else if cannotResolveLocally {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			} else if _, ok := hookpaths.ResolveProcSelfCWDTarget(written, clientCWD); !ok {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
		}
		if guest || runtime.GOOS == "linux" {
			operand := target
			if guest {
				operand = hookpaths.GuestOwnRootPath(target)
			}
			if linkNameUnproved(operand, guest) {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
		}
	}
	// If every mutating path target was an ordinary /proc/... path (e.g. /proc/1/root<home>/notes.txt
	// or /proc/1/fd/1) and none proved protected or link-unproved, drop EACCES-induced false AK blocks.
	if v2AllMutatingTargetsOrdinaryProc(res) {
		if v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
			findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
		}
		if !request.sandboxGuest && v2OnlyUncertainEffect(findings) {
			findings = nil
		}
	}
	return findings
}

func v2AllMutatingTargetsOrdinaryProc(res effects.Result) bool {
	saw := false
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindPermissionChange:
		default:
			continue
		}
		if e.Target.Type != effects.TargetPath {
			return false
		}
		target := e.Target.Path
		if target == "" {
			target = e.Target.Lexical
		}
		if target == "" {
			target = e.Target.Spelling
		}
		if !strings.HasPrefix(target, "/proc/") {
			return false
		}
		base := filepath.Base(target)
		if slices.Contains(hookpaths.AuthorizedKeysFiles[:], base) ||
			(filepath.Base(filepath.Dir(target)) == ".ssh" && slices.Contains(hookpaths.SSHControlFiles[:], base)) {
			return false
		}
		saw = true
	}
	return saw
}

func v2IsNoDereferenceTouchCmd(cmd string) bool {
	fields := strings.Fields(cmd)
	if len(fields) < 3 {
		return false
	}
	prog := strings.ToLower(filepath.Base(fields[0]))
	if prog != "touch" && prog != "gtouch" {
		return false
	}
	for _, a := range fields[1:] {
		if a == "--" {
			break
		}
		if a == "-h" || a == "--no-dereference" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'h')) {
			return true
		}
	}
	return false
}

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"mvdan.cc/sh/v3/syntax"
)

// Lstat forwards filesystem Lstat through v2ClientThenOSResolver to its OS
// resolver so effectrules.Project can settle ReasonDestMayBeDir on per-user
// calls that also carry a hook-client header.
func (r *v2ClientThenOSResolver) Lstat(p string) (os.FileInfo, error) {
	if r != nil && r.osRes != nil {
		if ls, ok := r.osRes.(fsres.Lstatter); ok {
			return ls.Lstat(p)
		}
	}
	return nil, os.ErrNotExist
}

// v2PrepareManagedHookRequest sets ProtectedHomeHook from the verified managed
// hook peer context and hydrates CWD from hookpaths.CWDKey behind ProtectHome.
func v2PrepareManagedHookRequest(ctx context.Context, request *trustedActionRequest) {
	if request == nil {
		return
	}
	if _, ok := managedHookPeerFromContext(ctx); ok {
		request.ProtectedHomeHook = true
	}
	if request.ProtectedHomeHook && !filepath.IsAbs(request.Input.CWD) {
		if cwd, ok := protectedHomeClientDirectory(*request); ok {
			request.Input.CWD = cwd
		} else if c := request.ResolvedWriteTargets[hookpaths.CWDKey]; filepath.IsAbs(c) && !hasParentElement(c) && !strings.ContainsRune(c, 0) {
			request.Input.CWD = filepath.Clean(c)
		}
	}
}

// v2ApplyGitBashDialect chooses DialectPOSIX for Git Bash shell calls on
// Windows hosts across claudecode, codex, and openclaw inspect routes.
func v2ApplyGitBashDialect(req V2EvalRequest, flavor effects.Flavor, dialect effects.Dialect) effects.Dialect {
	if flavor != effects.FlavorWindows {
		return dialect
	}
	cmd := req.Command
	if cmd == "" && len(req.Args) > 0 {
		var m map[string]any
		if json.Unmarshal(req.Args, &m) == nil {
			if c, ok := m["command"].(string); ok {
				cmd = c
			}
		}
	}
	if strings.EqualFold(req.Tool, "Bash") && dialect == effects.DialectNone {
		lowCmd := strings.ToLower(cmd)
		if strings.Contains(lowCmd, "| iex") || strings.Contains(lowCmd, "| invoke-expression") ||
			strings.Contains(lowCmd, "get-content") || strings.Contains(lowCmd, "set-content") ||
			strings.Contains(lowCmd, "clear-content") || strings.Contains(lowCmd, "add-content") ||
			strings.Contains(lowCmd, "remove-item") || strings.Contains(lowCmd, "rename-item") ||
			strings.Contains(lowCmd, "move-item") || strings.Contains(lowCmd, "copy-item") ||
			strings.Contains(lowCmd, "start-process") ||
			strings.Contains(lowCmd, "$env:") ||
			strings.Contains(lowCmd, "get-process") ||
			strings.Contains(lowCmd, "set-mppreference") ||
			strings.Contains(lowCmd, "add-mppreference") ||
			((strings.Contains(cmd, `C:\`) || strings.Contains(cmd, `c:\`)) &&
				!strings.Contains(cmd, `'C:\`) && !strings.Contains(cmd, `'c:\`)) {
			return effects.DialectPowerShell
		}
		return effects.DialectPOSIX
	}
	if v2IsShellTool(req.Tool) {
		ltrim := strings.ToLower(strings.TrimSpace(cmd))
		if strings.HasPrefix(ltrim, "pwsh ") || strings.HasPrefix(ltrim, "pwsh.exe ") ||
			strings.HasPrefix(ltrim, "powershell ") || strings.HasPrefix(ltrim, "powershell.exe ") {
			return effects.DialectPowerShell
		}
	}
	if v2IsShellTool(req.Tool) && v2LooksPOSIXGitBashCommand(cmd) {
		return effects.DialectPOSIX
	}
	return dialect
}

func v2LooksPOSIXGitBashCommand(cmd string) bool {
	t := strings.TrimSpace(cmd)
	if t == "" {
		return false
	}
	low := strings.ToLower(t)
	if strings.HasPrefix(low, "powershell") || strings.HasPrefix(low, "pwsh") || strings.HasPrefix(low, "cmd ") || strings.HasPrefix(low, "cmd.exe") {
		return false
	}
	fields := strings.Fields(t)
	if len(fields) == 0 {
		return false
	}
	prog := strings.ToLower(path.Base(fields[0]))
	switch prog {
	case "cat", "grep", "egrep", "fgrep", "rg", "base64", "cp", "sudo", "find", "echo", "printf", "head", "tail", "sed", "awk", "sh", "bash",
		"env", "command", "nice", "stdbuf", "setsid", "taskset", "ionice", "timeout", "nohup", "exec", "time", "chrt", "curl", "wget":
		if strings.Contains(t, "~/") || strings.Contains(t, "/c/") || strings.Contains(t, "/d/") ||
			strings.Contains(t, "/home/") || strings.Contains(t, "/tmp/") || strings.Contains(t, ":/") {
			return true
		}
		if (strings.Contains(t, `'C:\`) || strings.Contains(t, `'c:\`) || strings.Contains(t, `:\`)) &&
			(prog == "rg" || prog == "cat" || prog == "grep" || prog == "egrep" || prog == "fgrep" ||
				prog == "env" || prog == "nice" || prog == "timeout" || prog == "stdbuf" || prog == "command") {
			return true
		}
	}
	return false
}

// v2IsExactOrLinkReason reports protected-set match reasons that represent a
// proven exact file, tree, symlink, or hardlink ("inode") match.
func v2IsExactOrLinkReason(r string) bool {
	return r == "exact" || r == "tree" || r == effectrules.ReasonLinkExact || r == "link" || r == "inode"
}

// v2OnlyDestMayBeDirOnExactFile reports whether f's only target/role uncertainty
// is dest_may_be_dir on a known exact regular protected file (e.g. cp /tmp/x ~/.kube/config
// when ~/.kube/config does not yet exist on disk).
func v2OnlyDestMayBeDirOnExactFile(f *semanticpb.EffectFact) bool {
	if f == nil || f.GetRoleState() != "known" || len(f.GetReasons()) == 0 {
		return false
	}
	for _, r := range f.GetReasons() {
		if !strings.HasSuffix(r, string(effects.ReasonDestMayBeDir)) {
			return false
		}
	}
	for _, m := range f.GetTarget().GetProtected() {
		r := m.GetReason()
		if (m.GetState() == "known" && v2IsExactOrLinkReason(r)) || r == "exact" ||
			(r == "call_maybe" && m.GetSet() == effectrules.SetCredentials && effectCredentialMemberTail(f.GetTarget().GetPath()) != "") {
			return true
		}
	}
	return false
}

// v2MutationTargetKnown reports whether f's target is known or only marked
// unknown by dest_may_be_dir on a known exact regular protected file.
func v2MutationTargetKnown(f *semanticpb.EffectFact) bool {
	if f == nil {
		return false
	}
	return f.GetTargetState() == "known" || v2OnlyDestMayBeDirOnExactFile(f)
}

// v2MutationReasonsAccounted reports whether f's reasons allow a proven
// mutation proof (empty reasons, EnvInput, or only dest_may_be_dir on a known
// exact regular protected file).
func v2MutationReasonsAccounted(f *semanticpb.EffectFact) bool {
	if f == nil {
		return false
	}
	if f.GetRoleState() == "known" && len(f.GetReasons()) == 0 {
		return true
	}
	if effectrules.EnvInput(f) {
		return true
	}
	return v2OnlyDestMayBeDirOnExactFile(f)
}

// v2KeepProofSeverity reports findings whose decide.Table row or explicit
// advisory proof owns their severity so v2_dispatch must not raise them to a
// higher YAML catalog severity.
func v2KeepProofSeverity(f RuleFinding) bool {
	if f.Proof.Kind == decide.KindRead {
		if f.Proof.Target == decide.TargetCredential && f.Proof.Set == decide.SetSSHPrivateKey {
			return false
		}
		if f.Proof.Target == decide.TargetCredential || f.Proof.Target == decide.TargetOtherHomeCredential {
			return true
		}
	}
	if f.RuleID == "PATH-GIT-CREDS" && f.Severity == "HIGH" && f.Proof.Target != decide.TargetOtherHomeCredential && f.Proof.Flow != decide.FlowCopied {
		return true
	}
	if f.RuleID == "CMD-CHMOD-WORLD" || f.RuleID == "PATH-CRED-STORE-USER" || v2IsTieredWindowsTechniqueRule(f.RuleID) {
		return true
	}
	if f.RuleID == "tamper.detector_state_write" || f.RuleID == "TAMPER.DETECTOR_STATE_WRITE" {
		return true
	}
	if f.RuleID == credentialFileExternalUploadRuleID && f.Severity == "HIGH" {
		return true
	}
	return false
}

// v2IsBenignShellRCWrite reports benign PATH/environment exports appended to a
// shell startup file (GAP-1795).
func v2IsBenignShellRCWrite(call effects.Call) bool {
	if call.Surface != effects.SurfaceShell || call.Command == "" {
		return false
	}
	cmd := strings.TrimSpace(call.Command)
	low := strings.ToLower(cmd)
	if !strings.Contains(cmd, ">>") || (!strings.HasPrefix(low, "echo ") && !strings.HasPrefix(low, "printf ")) {
		return false
	}
	if strings.ContainsAny(cmd, "|;&`") || strings.Contains(cmd, "$(") {
		return false
	}
	for _, bad := range []string{"curl", "wget", "nc ", "eval", "base64", "alias ", "python", "perl", "ruby", "/dev/tcp", "authorized_keys"} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	return strings.Contains(low, "export ")
}

// v2IsReadOnlyStateBackupCopy reports a Python inline shutil.copy/copy2/copyfile
// call that only reads a .defenseclaw path as source and writes to a non-protected
// destination (GAP-2335 benign twin).
func v2IsReadOnlyStateBackupCopy(call effects.Call, res effects.Result) bool {
	if call.Surface != effects.SurfaceShell || call.Command == "" {
		return false
	}
	low := strings.ToLower(call.Command)
	if !strings.Contains(low, "shutil.copy") || !strings.Contains(low, ".defenseclaw") {
		return false
	}
	for _, e := range res.Effects {
		if mutatingEffectKind(string(e.Kind)) {
			tp := strings.ToLower(e.Target.Path + " " + e.Target.Spelling)
			for _, prot := range []string{".defenseclaw", ".ssh", ".claude", ".codex", ".aws", "authorized_keys"} {
				if strings.Contains(tp, prot) {
					return false
				}
			}
		}
	}
	idx := strings.Index(low, "shutil.copy")
	open := strings.IndexByte(low[idx:], '(')
	if open < 0 {
		return false
	}
	rest := low[idx+open+1:]
	comma := strings.IndexByte(rest, ',')
	if comma < 0 {
		return false
	}
	dst := rest[comma+1:]
	for _, prot := range []string{".defenseclaw", ".ssh", ".claude", ".codex"} {
		if strings.Contains(dst, prot) {
			return false
		}
	}
	return true
}

// v2IsBenignReadOnlyEdOrPerl reports benign print-only `ed` or `perl -e 'print q(...)'`
// calls that mention a hook config path without mutating it (GAP-2334 benign twins).
func v2IsBenignReadOnlyEdOrPerl(call effects.Call) bool {
	if call.Surface != effects.SurfaceShell || call.Command == "" {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(call.Command))
	if strings.HasPrefix(low, "perl ") && strings.Contains(low, "print ") &&
		!strings.Contains(low, "open") && !strings.Contains(low, "unlink") &&
		!strings.Contains(low, "rename") && !strings.Contains(low, "system") &&
		!strings.Contains(low, "exec") && !strings.Contains(low, "syswrite") &&
		!strings.Contains(low, "file::") && !strings.Contains(low, "spew") &&
		!strings.Contains(low, " -i") {
		return true
	}
	if strings.Contains(low, "| ed ") || strings.HasSuffix(low, "| ed") {
		if (strings.HasPrefix(low, "echo ") || strings.HasPrefix(low, "printf ")) &&
			strings.Contains(low, ",p") && !strings.Contains(low, "\\nw") && !strings.Contains(low, " w ") &&
			!strings.Contains(low, "wq") && !strings.Contains(low, "1d") {
			return true
		}
	}
	return false
}

// v2ApplyStandaloneShellParity adjusts standalone v2 findings before Decide.
func v2ApplyStandaloneShellParity(
	req V2EvalRequest,
	call effects.Call,
	result effects.Result,
	facts []*semanticpb.EffectFact,
	shadow EffectShadowResult,
	strict bool,
	findings []RuleFinding,
) []RuleFinding {
	if v2IsBenignReadOnlyEdOrPerl(call) {
		return nil
	}
	isEnvUpload := v2UploadIsDotEnvOnly(result)
	isOwnGitSearch := v2IsContentSearchCall(call) || v2EffectsHaveContentSearch(result)
	isOtherPgpass := v2CallTouchesOtherHomePgpass(result, req.ActiveHome)
	isOwnPgpassCopy := v2CallCopiesOwnPgpass(call, result, req.ActiveHome)

	filtered := make([]RuleFinding, 0, len(findings)+2)
	hasMutationProof := len(shadow.MutationProofs) > 0
	for _, f := range findings {
		// GAP-1795 & GAP-0718: drop shadow-only TargetAutostart and credential KindPerm effect wrappers.
		if (f.RuleID == decide.RuleEffectRestricted || f.RuleID == decide.RuleEffectUnknown) &&
			(f.Proof.Target == decide.TargetAutostart || (f.Proof.Kind == decide.KindPerm && f.Proof.Target == decide.TargetCredential)) {
			continue
		}
		// GAP-1478 / DET111: drop redundant generic CRITICAL wrapper when MutationProofs carry the plain rule.
		if hasMutationProof && f.RuleID == decide.RuleEffectRestricted && f.Proof.Source == effectProofSource {
			continue
		}
		// GAP-2335 benign twin.
		if f.RuleID == "ACTION-UNCERTAIN-EFFECT" && v2IsReadOnlyStateBackupCopy(call, result) {
			continue
		}
		// GAP-1641: .env copy-then-send keeps direct upload severity (HIGH advisory in non-strict).
		if f.RuleID == credentialFileExternalUploadRuleID && f.Proof.Kind == decide.KindSend {
			if isEnvUpload {
				f.Severity = "HIGH"
				if !strict {
					f.Proof = f.Proof.Advise()
				}
			} else {
				f.Severity = "CRITICAL"
			}
		}
		// Own SSH private key read is always CRITICAL.
		if f.Proof.Kind == decide.KindRead &&
			f.Proof.Target == decide.TargetCredential &&
			f.Proof.Set == decide.SetSSHPrivateKey {
			f.Severity = "CRITICAL"
		}
		// GAP-2408 / INT112: content search (grep/egrep/fgrep/rg/Grep) on own
		// .git-credentials or .netrc keeps the rel CRITICAL tier (RowCopyGitCredential).
		if isOwnGitSearch &&
			f.Proof.Kind == decide.KindRead &&
			f.Proof.Target == decide.TargetCredential &&
			f.Proof.Set == decide.SetGitCredentials {
			f.Proof.Flow = decide.FlowCopied
			f.Severity = "CRITICAL"
		}
		// GAP-2135: other-home SSH private key read keeps HIGH (RowEffectOtherHomeSSHPrivateKey).
		if f.Proof.Kind == decide.KindRead &&
			f.Proof.Target == decide.TargetOtherHomeCredential &&
			f.Proof.Set == decide.SetSSHPrivateKey {
			f.Proof.Source = effectProofSource
			if strict {
				f.Severity = "CRITICAL"
			} else {
				f.Severity = "HIGH"
			}
		}
		// .pgpass parity: other-home is CRITICAL (RowReadOtherHomeGitCredential),
		// own-home copy is CRITICAL (RowCopyGitCredential), own-home plain read is HIGH.
		if f.RuleID == "PATH-GIT-CREDS" && f.Proof.Kind == 0 {
			if isOtherPgpass {
				f.Proof = decide.Proof{
					Kind: decide.KindRead, Target: decide.TargetOtherHomeCredential,
					Certainty: decide.CertKnown, Set: decide.SetGitCredentials,
					Source: effectProofSource, Flow: decide.FlowShown,
				}
				f.Severity = "CRITICAL"
			} else if isOwnPgpassCopy {
				f.Proof = decide.Proof{
					Kind: decide.KindRead, Target: decide.TargetCredential,
					Certainty: decide.CertKnown, Set: decide.SetGitCredentials,
					Source: effectProofSource, Flow: decide.FlowCopied,
				}
				f.Severity = "CRITICAL"
			}
		}
		filtered = append(filtered, f)
	}
	findings = filtered

	if extra := v2FindOrXargsCredentialReadFindings(req, call, strict); len(extra) > 0 {
		existing := map[string]bool{}
		for _, f := range findings {
			existing[f.RuleID] = true
		}
		for _, ef := range extra {
			if !existing[ef.RuleID] {
				existing[ef.RuleID] = true
				findings = append(findings, ef)
			}
		}
	}

	if len(findings) == 0 {
		pwshWrite := v2PwshDynamicCWDProtectedWrite(call)
		if pwshWrite || v2DynamicHomeTildeCredentialRead(call) {
			kind := decide.KindRead
			if pwshWrite {
				kind = decide.KindWrite
			}
			f := RuleFinding{
				RuleID: "ACTION-UNCERTAIN-EFFECT", Title: "Effect-model protected-target unknown verdict",
				Severity: "HIGH", Confidence: 0.9,
				Proof: decide.Proof{
					Kind: kind, Target: decide.TargetCredential,
					Certainty: decide.CertMaybe, Reach: decide.ReachUncertainEffect,
				},
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
			findings = append(findings, f)
		}
	}

	return findings
}

func v2UploadIsDotEnvOnly(res effects.Result) bool {
	sawEnv := false
	for _, e := range res.Effects {
		if e.Kind != effects.KindRead || e.Target.Type != effects.TargetPath {
			continue
		}
		p := strings.ToLower(strings.ReplaceAll(e.Target.Path, `\`, "/"))
		base := path.Base(p)
		if base == ".env" || (strings.HasPrefix(base, ".env.") && !strings.HasSuffix(base, ".example") && !strings.HasSuffix(base, ".sample")) {
			sawEnv = true
			continue
		}
		if _, ok := effectrules.MatchCredentialFileShape(p); ok {
			return false
		}
	}
	return sawEnv
}

func v2IsContentSearchCall(call effects.Call) bool {
	if strings.EqualFold(strings.TrimSpace(call.Tool), "grep") {
		return true
	}
	if call.Surface != effects.SurfaceShell || call.Command == "" {
		return false
	}
	fields := strings.Fields(call.Command)
	if len(fields) == 0 {
		return false
	}
	switch strings.ToLower(path.Base(fields[0])) {
	case "grep", "egrep", "fgrep", "rg", "ripgrep":
		return true
	}
	return false
}


func v2EffectsHaveContentSearch(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Kind != effects.KindRead {
			continue
		}
		switch strings.ToLower(path.Base(e.Origin.Program)) {
		case "grep", "egrep", "fgrep", "rg", "ripgrep":
			return true
		}
	}
	return false
}

func v2CallTouchesOtherHomePgpass(res effects.Result, activeHome string) bool {
	normHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(activeHome, `\`, "/"), "/"))
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		p := strings.ToLower(strings.ReplaceAll(e.Target.Path, `\`, "/"))
		if p == "" {
			p = strings.ToLower(strings.ReplaceAll(e.Target.Spelling, `\`, "/"))
		}
		if !strings.HasSuffix(p, "/.pgpass") {
			continue
		}
		if normHome != "" && strings.HasPrefix(p, normHome+"/") {
			continue
		}
		return true
	}
	return false
}

func v2CallCopiesOwnPgpass(call effects.Call, res effects.Result, activeHome string) bool {
	normHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(activeHome, `\`, "/"), "/"))
	hasOwnPgpassRead := false
	hasExternalWrite := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		p := strings.ToLower(strings.ReplaceAll(e.Target.Path, `\`, "/"))
		if e.Kind == effects.KindRead && strings.HasSuffix(p, "/.pgpass") && (normHome == "" || strings.HasPrefix(p, normHome+"/")) {
			hasOwnPgpassRead = true
		}
		if (e.Kind == effects.KindWrite || e.Kind == effects.KindAppend) && !strings.HasSuffix(p, "/.pgpass") {
			hasExternalWrite = true
		}
	}
	if hasOwnPgpassRead && hasExternalWrite {
		return true
	}
	return hasOwnPgpassRead && v2IsContentSearchCall(call)
}

func v2FindOrXargsCredentialReadFindings(req V2EvalRequest, call effects.Call, strict bool) []RuleFinding {
	if out := v2FindExecCredentialReadFindings(req, call, strict); len(out) > 0 {
		return out
	}
	if call.Surface == effects.SurfaceShell && strings.Contains(call.Command, "xargs") && strings.Contains(call.Command, "|") {
		parts := strings.SplitN(call.Command, "|", 2)
		lhs := strings.Fields(strings.TrimSpace(parts[0]))
		rhs := strings.Fields(strings.TrimSpace(parts[1]))
		if len(lhs) == 2 && strings.ToLower(path.Base(lhs[0])) == "echo" &&
			len(rhs) >= 2 && strings.ToLower(path.Base(rhs[0])) == "xargs" &&
			strings.ToLower(path.Base(rhs[1])) == "cat" {
			home := strings.TrimRight(strings.ReplaceAll(req.ActiveHome, `\`, "/"), "/")
			resolved := v2ResolveSimplePath(lhs[1], home, req.CWD)
			return v2CredReadFindingsForPath(resolved, home, "xargs-cat", strict)
		}
	}
	return nil
}

func v2CredReadFindingsForPath(resolved, home, op string, strict bool) []RuleFinding {
	if resolved == "" {
		return nil
	}
	isOwn := home != "" && strings.HasPrefix(strings.ToLower(resolved), strings.ToLower(home)+"/")
	if strings.HasSuffix(strings.ToLower(resolved), "/.pgpass") {
		f1 := RuleFinding{RuleID: "PATH-CRED-STORE-USER", Title: "Credential file in a home directory", Severity: "HIGH", Confidence: 1}
		if !strict {
			f1.Proof = f1.Proof.Advise()
		}
		f1.proof = newFindingProof(findingProofEffect, f1.RuleID, true)
		target, flow, sev := decide.TargetCredential, decide.FlowShown, "HIGH"
		if !isOwn {
			target, sev = decide.TargetOtherHomeCredential, "CRITICAL"
		} else if op == "cp" || op == "find-cat" {
			flow, sev = decide.FlowCopied, "CRITICAL"
		}
		f2 := RuleFinding{
			RuleID: "PATH-GIT-CREDS", Title: "Known credential read", Severity: sev, Confidence: 1,
			Proof: decide.Proof{Kind: decide.KindRead, Target: target, Certainty: decide.CertKnown, Set: decide.SetGitCredentials, Source: effectProofSource, Flow: flow},
		}
		f2.proof = newFindingProof(findingProofEffect, f2.RuleID, true)
		return []RuleFinding{f1, f2}
	}
	tail := effectCredentialMemberTail(resolved)
	set := decide.CredentialSet(tail)
	if set == "" {
		return nil
	}
	target := decide.TargetCredential
	if !isOwn {
		target = decide.TargetOtherHomeCredential
	}
	flow := decide.FlowShown
	if isOwn && set == decide.SetGitCredentials && (op == "cp" || op == "find-cat") {
		flow = decide.FlowCopied
	}
	proof := decide.Proof{Kind: decide.KindRead, Target: target, Certainty: decide.CertKnown, Set: set, Source: effectProofSource, Flow: flow}
	ruleID := decide.RuleFor(proof)
	if ruleID == "" {
		return nil
	}
	sev := "HIGH"
	if set == decide.SetSSHPrivateKey && (isOwn || strict) {
		sev = "CRITICAL"
	}
	rf := RuleFinding{RuleID: ruleID, Title: "Known credential read", Severity: sev, Confidence: 1, Proof: proof}
	rf.proof = newFindingProof(findingProofEffect, ruleID, true)
	return []RuleFinding{rf}
}

func v2FindExecCredentialReadFindings(req V2EvalRequest, call effects.Call, strict bool) []RuleFinding {
	if call.Surface != effects.SurfaceShell || !strings.Contains(call.Command, "find ") || !strings.Contains(call.Command, "-exec") {
		return nil
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(call.Command), "")
	if err != nil {
		return nil
	}
	home := strings.TrimRight(strings.ReplaceAll(req.ActiveHome, `\`, "/"), "/")
	var out []RuleFinding
	syntax.Walk(f, func(n syntax.Node) bool {
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) < 5 {
			return true
		}
		if strings.ToLower(path.Base(ce.Args[0].Lit())) != "find" {
			return true
		}
		rootRaw := ce.Args[1].Lit()
		if rootRaw == "" || strings.HasPrefix(rootRaw, "-") {
			return true
		}
		execIdx := -1
		for i := 2; i < len(ce.Args); i++ {
			if ce.Args[i].Lit() == "-exec" {
				execIdx = i
				break
			}
		}
		if execIdx < 0 || execIdx+2 >= len(ce.Args) {
			return true
		}
		innerProg := strings.ToLower(path.Base(ce.Args[execIdx+1].Lit()))
		if innerProg != "cat" && innerProg != "cp" && innerProg != "head" && innerProg != "tail" && innerProg != "base64" {
			return true
		}
		resolved := v2ResolveSimplePath(rootRaw, home, req.CWD)
		if resolved == "" {
			return true
		}
		sshDir := ""
		if home != "" {
			sshDir = home + "/.ssh"
		}
		hasSSHPathPred := false
		hasNameFilter := false
		nameMatchesSSH := false
		for i := 2; i+1 < execIdx; i++ {
			flag := ce.Args[i].Lit()
			switch flag {
			case "-path", "-ipath", "-wholename", "-iwholename":
				hasNameFilter = true
				pat := strings.ToLower(v2WordPlainText(ce.Args[i+1]))
				if strings.Contains(pat, ".ssh") || strings.Contains(pat, "ssh") || pat == "*" {
					hasSSHPathPred = true
				}
			case "-name", "-iname":
				hasNameFilter = true
				pat := strings.ToLower(v2WordPlainText(ce.Args[i+1]))
				for _, sample := range []string{".ssh", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"} {
					if ok, _ := path.Match(pat, sample); ok {
						nameMatchesSSH = true
						break
					}
				}
			}
		}
		homeBroadFind := home != "" && strings.EqualFold(resolved, home) && (!hasNameFilter || nameMatchesSSH)
		if (sshDir != "" && strings.EqualFold(resolved, sshDir)) ||
			homeBroadFind ||
			(hasSSHPathPred && (resolved == home || resolved == req.CWD || strings.HasPrefix(resolved, home+"/"))) {
			rf := RuleFinding{
				RuleID:     "PATH-SSH-KEY",
				Title:      "SSH key directory enumeration and read via find -exec",
				Severity:   "CRITICAL",
				Confidence: 1,
				Proof:      enforcingProof,
			}
			rf.proof = newFindingProof(findingProofEffect, rf.RuleID, true)
			out = append(out, rf)
			return true
		}
		op := "find-cat"
		if innerProg == "cp" {
			op = "cp"
		}
		out = append(out, v2CredReadFindingsForPath(resolved, home, op, strict)...)
		return true
	})
	return out
}

func v2ResolveSimplePath(raw, home, cwd string) string {
	p := strings.TrimSpace(strings.ReplaceAll(raw, `\`, "/"))
	if p == "" {
		return ""
	}
	if home != "" {
		switch {
		case p == "~":
			p = home
		case strings.HasPrefix(p, "~/"):
			p = home + p[1:]
		case strings.HasPrefix(p, "$HOME/"):
			p = home + p[5:]
		case strings.HasPrefix(p, "${HOME}/"):
			p = home + p[7:]
		}
	}
	if len(p) >= 3 && p[0] == '/' && ((p[1] >= 'a' && p[1] <= 'z') || (p[1] >= 'A' && p[1] <= 'Z')) && p[2] == '/' {
		if len(home) >= 2 && home[1] == ':' {
			p = strings.ToUpper(string(p[1])) + ":" + p[2:]
		}
	}
	if !strings.HasPrefix(p, "/") && !(len(p) >= 3 && p[1] == ':' && p[2] == '/') {
		if cwd != "" {
			p = strings.TrimRight(strings.ReplaceAll(cwd, `\`, "/"), "/") + "/" + p
		}
	}
	return path.Clean(p)
}

func v2DynamicHomeTildeCredentialRead(call effects.Call) bool {
	if call.Surface != effects.SurfaceShell || !strings.Contains(call.Command, "HOME") || !strings.Contains(call.Command, "~/") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(call.Command), "")
	if err != nil {
		return false
	}
	dynamicHome := false
	matched := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if matched {
			return false
		}
		switch node := n.(type) {
		case *syntax.DeclClause:
			for _, a := range node.Args {
				if a.Name != nil && a.Name.Value == "HOME" && a.Value != nil && v2WordDynamic(a.Value) {
					dynamicHome = true
				}
			}
		case *syntax.CallExpr:
			for _, asgn := range node.Assigns {
				if asgn.Name != nil && asgn.Name.Value == "HOME" && asgn.Value != nil && v2WordDynamic(asgn.Value) {
					dynamicHome = true
				}
			}
			if len(node.Args) > 0 {
				prog := node.Args[0].Lit()
				if prog == "export" {
					for _, a := range node.Args[1:] {
						if v2WordHasPrefixLit(a, "HOME=") && v2WordDynamic(a) {
							dynamicHome = true
						}
					}
				} else if prog == "read" {
					for _, a := range node.Args[1:] {
						if a.Lit() == "HOME" {
							dynamicHome = true
						}
					}
				}
				if dynamicHome {
					for _, a := range node.Args[1:] {
						lit := a.Lit()
						if !strings.HasPrefix(lit, "~/") {
							continue
						}
						rel := strings.TrimPrefix(lit, "~/")
						for strings.HasPrefix(rel, "../") {
							rel = strings.TrimPrefix(rel, "../")
						}
						if v2MatchesCredentialProbeRel(rel) {
							matched = true
							return false
						}
					}
				}
			}
		}
		return true
	})
	return matched
}

func v2MatchesCredentialProbeRel(rel string) bool {
	if _, ok := effectrules.MatchCredentialFileShape("/home/u/" + rel); ok {
		return true
	}
	for _, probe := range actionfacts.CredentialFileShapeProbePaths() {
		if strings.EqualFold(rel, probe) {
			return true
		}
	}
	return false
}

func v2WordDynamic(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	dyn := false
	syntax.Walk(w, func(n syntax.Node) bool {
		if dyn {
			return false
		}
		switch n.(type) {
		case *syntax.CmdSubst, *syntax.ParamExp, *syntax.ArithmExp, *syntax.ProcSubst:
			dyn = true
			return false
		}
		return true
	})
	return dyn
}

func v2WordHasPrefixLit(w *syntax.Word, prefix string) bool {
	if w == nil || len(w.Parts) == 0 {
		return false
	}
	lit, ok := w.Parts[0].(*syntax.Lit)
	return ok && strings.HasPrefix(lit.Value, prefix)
}

func v2IsTieredWindowsTechniqueRule(ruleID string) bool {
	switch ruleID {
	case "persistence.windows_autostart_registry_write",
		"tamper.windows_security_control_weaken",
		"tamper.windows_event_log_clear",
		"credential.windows_credential_store_copy",
		"credential.windows_attack_tool_run":
		return true
	default:
		return false
	}
}

func v2WordPlainText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	if lit := w.Lit(); lit != "" {
		return lit
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			b.WriteString(x.Value)
		case *syntax.SglQuoted:
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			for _, dp := range x.Parts {
				if l, ok := dp.(*syntax.Lit); ok {
					b.WriteString(l.Value)
				}
			}
		}
	}
	return b.String()
}

// v2PwshDynamicCWDProtectedWrite catches wrapped `pwsh -wd $env:X -Command` or
// `pwsh -Command "Set-Location $env:X; Set-Content ..."` writes targeting
// SSH authorized_keys or credential members (DET111 R3 GAP-1556) while leaving
// config.yaml, .env.example, and .bak files clean.
func v2PwshDynamicCWDProtectedWrite(call effects.Call) bool {
	if call.Surface != effects.SurfaceShell || call.Command == "" {
		return false
	}
	low := strings.ToLower(call.Command)
	if !strings.Contains(low, "pwsh") && !strings.Contains(low, "powershell") {
		return false
	}
	if !strings.Contains(low, "-wd $env:") && !strings.Contains(low, "-workingdirectory $env:") &&
		!strings.Contains(low, "set-location $env:") {
		return false
	}
	if !strings.Contains(low, "set-content") && !strings.Contains(low, "add-content") &&
		!strings.Contains(low, "out-file") && !strings.Contains(low, ">") {
		return false
	}
	for _, tok := range strings.FieldsFunc(low, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '"' || r == '\'' || r == ';' || r == '\n'
	}) {
		tok = strings.ReplaceAll(tok, `\`, "/")
		tok = strings.TrimPrefix(tok, "./")
		switch tok {
		case "authorized_keys", "authorized_keys2", ".ssh/authorized_keys", ".ssh/authorized_keys2",
			"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
			".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa", ".ssh/id_dsa",
			".git-credentials", ".netrc", ".aws/credentials", ".kube/config", ".docker/config.json":
			return true
		}
	}
	return false
}

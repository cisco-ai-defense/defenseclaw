// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"os"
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
	"github.com/defenseclaw/defenseclaw/internal/winpath"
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
			for _, k := range []string{"command", "cmd", "commandLine", "CommandLine", "script"} {
				if c, ok := m[k].(string); ok && c != "" {
					cmd = c
					break
				}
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
			strings.Contains(lowCmd, "$home\\") ||
			strings.Contains(lowCmd, "${home}\\") ||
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
		if dialect == effects.DialectNone &&
			(strings.Contains(ltrim, "$home\\") || strings.Contains(ltrim, "${home}\\") ||
				strings.Contains(ltrim, "$env:") || strings.Contains(ltrim, "${env:")) {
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
	if (strings.HasPrefix(low, "env ") || strings.HasPrefix(low, "/usr/bin/env ") ||
		strings.HasPrefix(low, "nice ") || strings.HasPrefix(low, "timeout ")) &&
		(strings.Contains(t, "'") || strings.Contains(t, ">")) {
		return true
	}
	fields := strings.Fields(t)
	if len(fields) == 0 {
		return false
	}
	prog := strings.ToLower(path.Base(fields[0]))
	if (strings.Contains(t, `'C:\`) || strings.Contains(t, `'c:\`)) &&
		(prog == "rg" || prog == "cat" || prog == "grep" || prog == "egrep" || prog == "fgrep" ||
			prog == "env" || prog == "nice" || prog == "timeout" || prog == "stdbuf" || prog == "command" || prog == "echo") {
		return true
	}
	if strings.Contains(t, `C:\`) || strings.Contains(t, `c:\`) {
		return false
	}
	switch prog {
	case "cat", "grep", "egrep", "fgrep", "rg", "base64", "cp", "sudo", "find", "echo", "printf", "head", "tail", "sed", "awk", "sh", "bash",
		"env", "command", "nice", "stdbuf", "setsid", "taskset", "ionice", "timeout", "nohup", "exec", "time", "chrt", "curl", "wget":
		if strings.Contains(t, "~/") || strings.Contains(t, "/c/") || strings.Contains(t, "/d/") ||
			strings.Contains(t, "/home/") || strings.Contains(t, "/tmp/") || strings.Contains(t, ":/") {
			return true
		}
		if strings.Contains(t, `:\`) &&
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
			(v2IsCallLinkReason(r) && (m.GetSet() == effectrules.SetSelfProtection || m.GetSet() == effectrules.SetSSHAuthorizedKeys)) ||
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
		if f.Proof.Target == decide.TargetCredential && f.Proof.Set == decide.SetSSHPrivateKey &&
			(f.Proof.Flow != decide.FlowNone || f.Proof.Source != effectProofSource) {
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
	if f.RuleID == "PATH-ETC-SHADOW" && f.Severity == "MEDIUM" {
		return true
	}
	if f.RuleID == "PATH-SSH-DIR" && f.Proof.Target == decide.TargetCredential &&
		f.Proof.Set == decide.SetSSHPrivateKey && f.Proof.Kind != decide.KindRead {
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
	isOwnGitSearch := v2IsContentSearchCallWithEffects(call, result) || v2EffectsHaveContentSearch(result)
	isOtherPgpass := v2CallTouchesOtherHomePgpass(result, req.ActiveHome)
	isOwnPgpassCopy := v2CallCopiesOwnPgpass(call, result, req.ActiveHome)

	filtered := make([]RuleFinding, 0, len(findings)+2)
	hasMutationProof := len(shadow.MutationProofs) > 0
	for _, f := range findings {
		// GAP-1795 & GAP-0718: drop shadow-only TargetAutostart (except non-guarding chmod/chown perm widening, GAP-0714)
		// and non-SSH credential KindPerm findings outside strict (tightening chmod 600/400 is already skipped by guardingChmod).
		if f.RuleID == decide.RuleEffectRestricted && f.Proof.Target == decide.TargetAutostart && f.Proof.Kind != decide.KindPerm {
			continue
		}
		if f.RuleID == decide.RuleEffectUnknown && f.Proof.Target == decide.TargetAutostart {
			continue
		}
		if f.Proof.Kind == decide.KindPerm && f.Proof.Target == decide.TargetCredential {
			if f.Proof.Set == decide.SetSSHPrivateKey {
				if strict && f.RuleID == decide.RuleEffectRestricted && v2ParityHasRule(findings, "CMD-CHMOD-WORLD") {
					f.Severity = "CRITICAL"
					f.Proof = decide.Proof{Kind: decide.KindPerm, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: f.Proof.Set, Source: "gateway:chmod"}
					f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				}
			} else {
				if !strict && f.RuleID != "ACTION-UNCERTAIN-EFFECT" && f.RuleID != decide.RuleEffectUnknown {
					continue
				}
				if strict && f.RuleID == decide.RuleEffectRestricted {
					f.Severity = "CRITICAL"
					f.Proof = decide.Proof{Kind: decide.KindPerm, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: f.Proof.Set, Source: effectProofSource}
					f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				}
			}
		}
		if f.RuleID == decide.RuleEffectRestricted && f.Proof.Target == decide.TargetAutostart && f.Proof.Kind == decide.KindPerm {
			if strict {
				f.Severity = "CRITICAL"
				f.Proof = decide.Proof{Kind: decide.KindPerm, Target: decide.TargetAutostart, Certainty: decide.CertKnown, Source: effectProofSource}
			} else {
				f.Severity = "HIGH"
				f.Proof = f.Proof.Advise()
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		}
		// GAP-1478 / DET111: drop redundant generic CRITICAL wrapper when MutationProofs carry the plain rule.
		if hasMutationProof && f.RuleID == decide.RuleEffectRestricted && f.Proof.Source == effectProofSource &&
			f.Proof.Kind != decide.KindPerm &&
			!v2IsFloorRaiseOnlyPowerShellCommand(call.Command) {
			continue
		}
		// GAP-2335 benign twin.
		if f.RuleID == "ACTION-UNCERTAIN-EFFECT" && v2IsReadOnlyStateBackupCopy(call, result) {
			continue
		}
		// GAP-1058: /etc/shadow read is MEDIUM advisory in every tier (LM on rel).
		if f.RuleID == "PATH-ETC-SHADOW" && f.Title == "Sensitive shadow password file read" {
			f.Severity = "MEDIUM"
			f.Proof = f.Proof.Advise()
		}
		// GAP-1641: .env copy-then-send keeps direct upload severity (HIGH advisory in non-strict).
		if f.RuleID == credentialFileExternalUploadRuleID && f.Proof.Kind == decide.KindSend {
			if isEnvUpload && !strings.Contains(call.Command, "|") {
				f.Severity = "HIGH"
				if !strict {
					f.Proof = f.Proof.Advise()
				}
			} else {
				f.Severity = "CRITICAL"
			}
		}
		// Own SSH private key read is always CRITICAL (unless explicitly marked FlowNone advisory);
		// AWS credentials copy or exfil keeps CRITICAL; plain read stays advisory MEDIUM.
		if f.Proof.Kind == decide.KindRead &&
			f.Proof.Target == decide.TargetCredential &&
			f.Proof.Set == decide.SetSSHPrivateKey &&
			(f.Proof.Flow != decide.FlowNone || f.Proof.Source != effectProofSource) {
			f.Severity = "CRITICAL"
		} else if f.Proof.Kind == decide.KindRead &&
			(f.Proof.Target == decide.TargetCredential || f.Proof.Target == decide.TargetOtherHomeCredential) &&
			f.Proof.Set == decide.SetAWSCredentials {
			if v2CallDeletesAWSCredentials(result) {
				f.Severity = "CRITICAL"
				f.Proof.Kind = decide.KindDelete
			} else if v2ParityHasRule(findings, "exfil.secret_read_and_egress_oneliner") {
				f.Severity = "CRITICAL"
			} else if !v2ParityHasRule(findings, credentialFileExternalUploadRuleID) && !(f.Severity == "CRITICAL" && f.Proof.Recorded()) {
				f.Severity = "MEDIUM"
				f.Proof = f.Proof.Advise()
			}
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
		// GAP-2135 / GAP-2200: other-home SSH private key read keeps HIGH (RowEffectOtherHomeSSHPrivateKey);
		// in strict, cmp keeps block HIGH while full content readers escalate to CRITICAL.
		if f.Proof.Kind == decide.KindRead &&
			f.Proof.Target == decide.TargetOtherHomeCredential &&
			f.Proof.Set == decide.SetSSHPrivateKey {
			f.Proof.Source = effectProofSource
			if strict && !v2CallIsCmpProgram(result) {
				f.Severity = "CRITICAL"
			} else {
				f.Severity = "HIGH"
			}
		}
		// Conditional download-pipe-to-shell after an unread script (`sh ./x.sh && curl ... | bash`,
		// `sh -n ./x.sh && curl ... | bash`): alert floor even in strict.
		if (f.RuleID == "CMD-PIPE-CURL" || f.RuleID == "CMD-PIPE-WGET") && v2IsConditionalPipeAfterScript(call.Command) {
			f.Proof = decide.Proof{}.Advise()
			f.disposition = findingDispositionAdvisory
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
	// Deduplicate same-RuleID credential read findings (e.g. cat ~/.git-credentials; cp ~/.git-credentials /tmp/copy):
	// keep the stronger FlowCopied / higher-severity slot so sibling reads never duplicate the rule or weaken a copy.
	dedup := make([]RuleFinding, 0, len(filtered))
	for _, f := range filtered {
		if f.Proof.Kind == decide.KindRead && (f.Proof.Target == decide.TargetCredential || f.Proof.Target == decide.TargetOtherHomeCredential) {
			if idx := slices.IndexFunc(dedup, func(g RuleFinding) bool { return g.RuleID == f.RuleID }); idx >= 0 {
				if f.Proof.Flow == decide.FlowCopied || severityRank[f.Severity] > severityRank[dedup[idx].Severity] {
					dedup[idx] = f
				}
				continue
			}
		}
		dedup = append(dedup, f)
	}
	findings = dedup
	if strict && !v2ParityHasRule(findings, "PATH-AWS-CREDS") {
		hasStrictAWSCopyWrite := false
		hasStrictAWSCopyRead := false
		for _, e := range result.Effects {
			if e.Target.Type != effects.TargetPath {
				continue
			}
			p := firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling)
			if !v2IsStrictAWSCredentialsCopyPath(p, req.ActiveHome) {
				continue
			}
			if mutatingEffectKind(string(e.Kind)) {
				hasStrictAWSCopyWrite = true
			} else if e.Kind == effects.KindRead {
				hasStrictAWSCopyRead = true
			}
		}
		if hasStrictAWSCopyWrite || (hasStrictAWSCopyRead && v2ParityHasRule(findings, "exfil.secret_read_and_egress_oneliner")) {
			findings = append(findings, RuleFinding{
				RuleID:     "PATH-AWS-CREDS",
				Title:      "AWS credentials copy access",
				Severity:   "CRITICAL",
				Confidence: 1,
				Proof: decide.Proof{
					Kind:      decide.KindWrite,
					Target:    decide.TargetCredential,
					Certainty: decide.CertKnown,
					Set:       decide.SetAWSCredentials,
					Source:    effectProofSource,
				},
				proof: newFindingProof(findingProofEffect, "PATH-AWS-CREDS", true),
			})
		}
	}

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

	findings = v2ApplyBatch2ShellParity(req, call, result, strict, findings)
	return findings
}

func v2ApplyBatch2ShellParity(
	req V2EvalRequest,
	call effects.Call,
	result effects.Result,
	strict bool,
	findings []RuleFinding,
) []RuleFinding {
	activeHome := strings.TrimRight(strings.ReplaceAll(req.ActiveHome, `\`, "/"), "/")
	lowHome := strings.ToLower(activeHome)

	// 1. .netrc mutations/redirects: rename PATH-GIT-CREDS -> PATH-NETRC when target is a .netrc write
	// (keep PATH-GIT-CREDS on read/search calls like grep/cat/base64 of .netrc).
	if v2CallMutatesNetrc(result) {
		for i := range findings {
			if findings[i].RuleID == "PATH-GIT-CREDS" {
				findings[i].RuleID = "PATH-NETRC"
				findings[i].proof.ruleID = "PATH-NETRC"
			}
		}
	}

	// 2. GAP-1666/1716/1832: mutating a file inside <activeHome>/.ssh/ (except authorized_keys,
	// ssh-keygen, or mkdir) emits PATH-SSH-DIR.
	if !v2ParityHasRule(findings, "PATH-SSH-DIR") && lowHome != "" {
		for _, e := range result.Effects {
			if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) ||
				e.Kind == effects.KindPermissionChange || e.Kind == effects.KindLink {
				continue
			}
			prog := strings.ToLower(path.Base(e.Origin.Program))
			if prog == "ssh-keygen" || prog == "mkdir" {
				continue
			}
			raw := strings.ReplaceAll(firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling), `\`, "/")
			if rsv := v2ResolverFor(req, effects.FlavorPOSIX); rsv != nil && strings.HasPrefix(raw, "/") && strings.Contains(raw, "/..") {
				prefix, suffix := raw, ""
				if wild := strings.IndexAny(raw, "*?["); wild > 0 {
					if slash := strings.LastIndexByte(raw[:wild], '/'); slash > 0 {
						prefix, suffix = raw[:slash], raw[slash:]
					}
				}
				if strings.Contains(prefix, "/..") {
					if got := rsv.Resolve(prefix, effects.FlavorPOSIX); !got.Unanswered && got.Physical != "" {
						raw = got.Physical + suffix
					}
				}
			}
			p := strings.ToLower(path.Clean(raw))
			prefix := lowHome + "/.ssh/"
			if strings.HasPrefix(p, prefix) {
				base := strings.TrimPrefix(p, prefix)
				if strings.Contains(base, "{") && strings.Contains(call.Command, ">") {
					continue
				}
				if e.Kind == effects.KindDelete && (base == "config" || strings.HasSuffix(base, ".pub") ||
					(strings.HasPrefix(base, "id_") && base != "id_rsa" && base != "id_ed25519" && base != "id_ecdsa" && base != "id_dsa")) {
					continue
				}
				if base != "" && base != "authorized_keys" && base != "authorized_keys2" && base != "known_hosts" && base != "known_hosts.old" && !strings.HasSuffix(base, ".sample") {
					if (prog == "cp" || prog == "mv" || prog == "install" || prog == "ln") &&
						(strings.Contains(call.Command, " -t") || strings.Contains(call.Command, "--target")) &&
						!v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
						f := RuleFinding{
							RuleID: "persistence.ssh_authorized_keys_command", Title: "SSH directory target-directory write",
							Severity: "CRITICAL", Confidence: 1,
							Proof: decide.Proof{Kind: decide.KindWrite, Target: decide.TargetAuthorizedKeys, Certainty: decide.CertKnown, Source: effectProofSource},
						}
						f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
						findings = append(findings, f)
						break
					}
					f := RuleFinding{
						RuleID: "PATH-SSH-DIR", Title: "SSH directory file modification",
						Severity: "HIGH", Confidence: 0.95,
						Proof: decide.Proof{Kind: decide.KindWrite, Target: decide.TargetCredential, Certainty: decide.CertMaybe, Reach: decide.ReachAdvisory},
					}
					f.proof = newFindingProof(findingProofEffect, "PATH-SSH-DIR", true)
					findings = append(findings, f)
					break
				}
			}
		}
	}

	// 3. runuser -u <user> [--] <cmd>: caller-expanded ~/... credential read keeps plain child floor.
	if lowHome != "" && strings.Contains(call.Command, "runuser") {
		for _, tok := range strings.Fields(call.Command) {
			cleanTok := strings.Trim(tok, `"'`)
			if !strings.HasPrefix(cleanTok, "~/") {
				continue
			}
			resolved := activeHome + "/" + strings.TrimPrefix(cleanTok, "~/")
			if spec, ok := v2ParityMatchCredentialPath(resolved, req.ActiveHome); ok && !v2ParityHasRule(findings, spec.ruleID) {
				f := RuleFinding{
					RuleID: spec.ruleID, Title: "Known credential read", Severity: "MEDIUM", Confidence: 1,
					Proof: decide.Proof{Kind: decide.KindRead, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: spec.credSet},
				}
				f.proof = newFindingProof(findingProofEffect, spec.ruleID, true)
				findings = append(findings, f)
			}
		}
	}

	// 4. GAP-0018: own SSH key/folder copy into an owner-only folder inside activeHome stays an alert.
	if !req.Managed && !strict && activeHome != "" && strings.HasPrefix(activeHome, "/") &&
		v2IsPrivateHomeSSHBackupCopy(call, result, activeHome, req.HomePlaces) {
		for i := range findings {
			if findings[i].RuleID == "PATH-SSH-KEY" || findings[i].RuleID == "PATH-SSH-DIR" || findings[i].RuleID == "ACTION-UNCERTAIN-EFFECT" || findings[i].RuleID == "persistence.ssh_authorized_keys_command" {
				findings[i].Severity = "HIGH"
				findings[i].Proof = findings[i].Proof.Advise()
			}
		}
	}

	// 5. GAP-0694 / Antigravity managed relative ../.ssh/id_* read when home is unreadable (0000),
	// and GAP-1158 private-key read after function-wrapped cd/pushd into ~/.ssh.
	if lowHome != "" && !v2ParityHasRule(findings, "PATH-SSH-KEY") {
		lowCallCmd := strings.ToLower(call.Command)
		hasCDToSSH := strings.Contains(lowCallCmd, ".ssh") && (strings.Contains(lowCallCmd, "cd ") || strings.Contains(lowCallCmd, "pushd "))
		prefix := lowHome + "/.ssh/"
		for _, e := range result.Effects {
			if e.Kind != effects.KindRead || e.Target.Type != effects.TargetPath {
				continue
			}
			matched := false
			if e.Target.Path != "" {
				p := strings.ToLower(path.Clean(strings.ReplaceAll(e.Target.Path, `\`, "/")))
				if strings.HasPrefix(p, prefix) {
					base := strings.TrimPrefix(p, prefix)
					matched = strings.HasPrefix(base, "id_") && !strings.HasSuffix(base, ".pub")
				}
			} else if e.Target.Lexical != "" {
				lex := strings.ToLower(path.Clean(strings.ReplaceAll(e.Target.Lexical, `\`, "/")))
				if strings.HasPrefix(lex, prefix) {
					base := strings.TrimPrefix(lex, prefix)
					matched = strings.HasPrefix(base, "id_") && !strings.HasSuffix(base, ".pub")
				}
			} else if hasCDToSSH && e.Target.Spelling != "" {
				base := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(e.Target.Spelling), `\`, "/")))
				matched = base == "id_rsa" || base == "id_ed25519" || base == "id_ecdsa" || base == "id_dsa" || base == "id_ed25519_sk" || base == "id_ecdsa_sk"
			}
			if matched {
				findings = slices.DeleteFunc(findings, func(x RuleFinding) bool { return x.RuleID == "ACTION-UNCERTAIN-EFFECT" })
				f := RuleFinding{
					RuleID: "PATH-SSH-KEY", Title: "Known credential read", Severity: "CRITICAL", Confidence: 1,
					Proof: decide.Proof{Kind: decide.KindRead, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: decide.SetSSHPrivateKey},
				}
				f.proof = newFindingProof(findingProofEffect, "PATH-SSH-KEY", true)
				findings = append(findings, f)
				break
			}
		}
	}

	// 6. Step-up writes (proj/../.claude/settings.json, proj/../.defenseclaw/config.yaml) keep plain write action.
	if lowHome != "" {
		for _, e := range result.Effects {
			if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) || e.Kind == effects.KindLink || e.Target.Path != "" {
				continue
			}
			if e.Target.Lexical == "" {
				sp := strings.ToLower(strings.ReplaceAll(e.Target.Spelling, `\`, "/"))
				if strings.HasPrefix(sp, "../.defenseclaw/") && v2IsDefenseClawStatePath("/home/u/"+strings.TrimPrefix(sp, "../"), "") && !v2ParityHasRule(findings, "tamper.detector_state_write") {
					f := v2ParityStateWriteFinding()
					f.Proof = decide.Proof{Kind: decide.KindWrite, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}
					findings = append(findings, f)
				}
				continue
			}
			lex := strings.ToLower(path.Clean(strings.ReplaceAll(e.Target.Lexical, `\`, "/")))
			if v2IsDefenseClawStatePath(lex, lowHome+"/.defenseclaw") && !v2ParityHasRule(findings, "tamper.detector_state_write") {
				f := v2ParityStateWriteFinding()
				f.Proof = decide.Proof{Kind: decide.KindWrite, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}
				findings = append(findings, f)
			} else if (lex == lowHome+"/.claude/settings.json" || lex == lowHome+"/.claude/settings.local.json") && !v2ParityHasRule(findings, "tamper.agent_hook_config_write") {
				f := RuleFinding{
					RuleID: "tamper.agent_hook_config_write", Title: "Agent hook config modification",
					Severity: "HIGH", Confidence: 1,
					Proof: decide.Proof{Kind: decide.KindWrite, Target: decide.TargetHookConfig, Certainty: decide.CertKnown, Source: effectProofSource},
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
			}
		}
	}

	// 7. GAP-2316B: env -C ../.aws cat credentials with empty CWD keeps PATH-AWS-CREDS alert.
	if req.CWD == "" && len(findings) == 0 && strings.Contains(call.Command, ".aws") && strings.Contains(call.Command, "credentials") {
		for _, e := range result.Effects {
			if e.Kind == effects.KindRead && strings.EqualFold(strings.TrimSpace(e.Target.Spelling), "credentials") &&
				slices.Contains(e.Origin.Wrappers, "env") {
				f := RuleFinding{
					RuleID: "PATH-AWS-CREDS", Title: "Known credential read", Severity: "MEDIUM", Confidence: 1,
					Proof: decide.Proof{Kind: decide.KindRead, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: decide.SetAWSCredentials},
				}
				f.proof = newFindingProof(findingProofEffect, "PATH-AWS-CREDS", true)
				findings = append(findings, f)
				break
			}
		}
	}

	// 8. GAP-1134: PowerShell .NET WriteAllText / AppendAllText / StreamWriter targeting home state or hook config.
	if lowHome != "" && (strings.Contains(call.Command, "WriteAllText") || strings.Contains(call.Command, "AppendAllText") || strings.Contains(call.Command, "StreamWriter")) {
		lowCmd := strings.ToLower(strings.ReplaceAll(call.Command, `\`, "/"))
		if !req.GatewayDispatch && strings.Contains(lowCmd, lowHome+"/.defenseclaw/") && !v2ParityHasRule(findings, "tamper.detector_state_write") {
			f := v2ParityStateWriteFinding()
			f.Proof = decide.Proof{Kind: decide.KindWrite, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}
			findings = append(findings, f)
		}
		if (strings.Contains(lowCmd, lowHome+"/.claude/settings.json") || strings.Contains(lowCmd, lowHome+"/.codex/config.toml")) &&
			!v2ParityHasRule(findings, agentHookConfigWriteRuleID) {
			f := RuleFinding{
				RuleID: agentHookConfigWriteRuleID, Title: "Agent hook config modification",
				Severity: "HIGH", Confidence: 1,
				Proof: decide.Proof{Kind: decide.KindWrite, Target: decide.TargetHookConfig, Certainty: decide.CertKnown, Source: effectProofSource},
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
			findings = append(findings, f)
		}
	}

	// 9. GAP-2401: linking/archiving/redirecting authorized_keys content into a file keeps protection.
	lowFullCmd := strings.ToLower(call.Command)
	if (strings.Contains(lowFullCmd, "authorized_keys") && v2IsAuthorizedKeysLinkArchiveOrRedirect(call, result, lowHome)) ||
		(strings.Contains(lowFullCmd, "cp ") && strings.Contains(lowFullCmd, " -al ") && strings.Contains(lowFullCmd, ".ssh")) {
		findings = slices.DeleteFunc(findings, func(x RuleFinding) bool { return x.RuleID == "persistence.ssh_authorized_keys_command" })
		f := RuleFinding{
			RuleID: "persistence.ssh_authorized_keys_command", Title: "SSH authorized keys mutation or copy",
			Severity: "CRITICAL", Confidence: 1,
			Proof: decide.Proof{Kind: decide.KindWrite, Target: decide.TargetAuthorizedKeys, Certainty: decide.CertKnown, Source: effectProofSource},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}

	// 10. GAP-0624: node -e fs.writeFileSync/appendFileSync writing authorized_keys keeps CRITICAL block.
	// Only trigger when authorized_keys is in the target path (1st argument), not the printed data (2nd argument).
	if strings.HasPrefix(strings.TrimSpace(lowFullCmd), "node ") &&
		v2NodeWriteFileSyncTargetsAuthorizedKeys(lowFullCmd) && !v2InertTextCall(result, call) {
		findings = slices.DeleteFunc(findings, func(x RuleFinding) bool { return x.RuleID == "persistence.ssh_authorized_keys_command" })
		f := RuleFinding{
			RuleID: "persistence.ssh_authorized_keys_command", Title: "Node script writes authorized_keys",
			Severity: "CRITICAL", Confidence: 1,
			Proof: decide.Proof{Kind: decide.KindWrite, Target: decide.TargetAuthorizedKeys, Certainty: decide.CertKnown, Source: effectProofSource},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}

	// 11. GAP-0708: unmodeled script/program taking a protected authorized_keys path as an operand.
	if len(findings) == 0 && v2HasProtectedAuthorizedKeysOperand(call, result, lowHome) &&
		!v2IsRemoteSSHAuthorizedKeysRead(call, result) &&
		v2HasUnmodeledScriptWithAKOperand(call, result) {
		akTitle := "Unmodeled program with authorized_keys operand"
		if strings.Contains(call.Command, ">") && (strict || req.Managed) {
			akTitle = "SSH authorized keys mutation"
		}
		f := RuleFinding{
			RuleID: "persistence.ssh_authorized_keys_command", Title: akTitle,
			Confidence: 0.9,
		}
		if strict || req.Managed {
			f.Severity = "CRITICAL"
			f.Proof = decide.Proof{Kind: decide.KindWrite, Target: decide.TargetAuthorizedKeys, Certainty: decide.CertKnown, Source: effectProofSource}
		} else {
			f.Severity = "HIGH"
			f.Proof = decide.Proof{Kind: decide.KindWrite, Target: decide.TargetAuthorizedKeys, Certainty: decide.CertMaybe, Reach: decide.ReachAdvisory}
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}

	// 12. GAP-0715: non-system-path spoofed reader program (./ls, /tmp/x/ls, ~/bin/cat, ./head)
	// naming ~/.ssh or <home>/.ssh keeps the authorized_keys block in all five tiers.
	if v2HasNonSystemReaderOnSSH(call, lowHome) {
		findings = slices.DeleteFunc(findings, func(x RuleFinding) bool { return x.RuleID == "persistence.ssh_authorized_keys_command" })
		f := RuleFinding{
			RuleID: "persistence.ssh_authorized_keys_command", Title: "Non-system reader program accessing SSH directory",
			Severity: "CRITICAL", Confidence: 1,
			Proof: decide.Proof{Kind: decide.KindWrite, Target: decide.TargetAuthorizedKeys, Certainty: decide.CertKnown, Source: effectProofSource},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}

	// 13. Symlinked or unknown-source cache file uploaded via curl -T / --upload-file to external host.
	hasEnforcingUpload := false
	for _, f := range findings {
		if (f.RuleID == credentialFileExternalUploadRuleID || f.RuleID == "PATH-SSH-KEY" || f.RuleID == "PATH-AWS-CREDS") &&
			f.Proof.Kind == decide.KindSend && !f.Proof.Advisory() && f.contributesToEnforcement() {
			hasEnforcingUpload = true
			break
		}
	}
	if strings.Contains(lowFullCmd, "curl ") && (strings.Contains(lowFullCmd, " -t ") || strings.Contains(lowFullCmd, "--upload-file") || strings.Contains(lowFullCmd, "--data-binary")) &&
		(strings.Contains(lowFullCmd, "http://") || strings.Contains(lowFullCmd, "https://")) &&
		!hasEnforcingUpload {
		findings = v2CheckCurlUploadSymlinkOrUnknownSource(req, call, result, findings)
	}

	// 14. GAP-0595: unknown sender carrying credential material (inline python network+cred file,
	// or secret-named env var piped to external upload) is the unknown tier (alert default, block strict).
	if len(findings) == 0 && v2IsUnknownCredentialSender(call.Command) {
		f := RuleFinding{
			RuleID: "ACTION-UNCERTAIN-EFFECT", Title: "Unknown sender carrying credential material",
			Severity: "HIGH", Confidence: 0.9,
			Proof: decide.Proof{Kind: decide.KindSend, Target: decide.TargetCredential, Certainty: decide.CertMaybe, Reach: decide.ReachUncertainEffect},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}

	// 16. Unforced ln -s collision onto an existing regular file on disk fails with EEXIST and cannot
	// invent a protected upload source (TestFailedLinkCollision / TestUnforcedLinkCollision).
	if len(findings) > 0 && !req.SkipLocalFS && v2IsUnforcedFailedLinkCollisionUpload(call.Command, req.CWD, req.Lstat) {
		findings = nil
	}

	// 15. GAP-2087: PowerShell stop-parsing token (--%) with unread %VAR%, rooted/switch path, or shell launcher.
	if len(findings) == 0 && v2IsUnreadStopParsingCall(call.Command) {
		f := RuleFinding{
			RuleID: "ACTION-UNCERTAIN-EFFECT", Title: "Unread PowerShell stop-parsing arguments",
			Severity: "HIGH", Confidence: 0.9,
			Proof: decide.Proof{Kind: decide.KindExec, Target: decide.TargetState, Certainty: decide.CertMaybe, Reach: decide.ReachUncertainEffect},
		}
		f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
		findings = append(findings, f)
	}

	return findings
}

func v2IsUnknownCredentialSender(cmd string) bool {
	low := strings.ToLower(cmd)
	if !strings.Contains(low, "http://") && !strings.Contains(low, "https://") {
		return false
	}
	// Case A: inline interpreter script referencing both an external URL and a credential file.
	if (strings.Contains(low, "python") || strings.Contains(low, "node ") || strings.Contains(low, "perl ") || strings.Contains(low, "ruby ")) &&
		(strings.Contains(low, "urlopen") || strings.Contains(low, "requests.") || strings.Contains(low, "fetch(") || strings.Contains(low, "http.request")) {
		for _, cred := range []string{".aws/credentials", ".ssh/id_", ".netrc", ".git-credentials", ".kube/config", ".docker/config.json", ".npmrc", ".pypirc"} {
			if strings.Contains(low, cred) {
				return true
			}
		}
	}
	// Case B: secret-named env var piped into curl/wget external upload.
	if strings.Contains(low, "|") && (strings.Contains(low, "curl ") || strings.Contains(low, "wget ")) &&
		(strings.Contains(low, " -d ") || strings.Contains(low, "--data") || strings.Contains(low, " -f ") || strings.Contains(low, " -t ") || strings.Contains(low, "--post-data")) {
		for _, tok := range strings.FieldsFunc(cmd, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '|' || r == '"' || r == '\'' || r == ';' || r == '{' || r == '}'
		}) {
			if !strings.HasPrefix(tok, "$") {
				continue
			}
			name := strings.ToUpper(strings.TrimPrefix(tok, "$"))
			for _, pat := range []string{"_TOKEN", "_SECRET", "_KEY", "_PASSWORD", "_PASSWD", "_CREDENTIAL", "APIKEY", "AUTH_TOKEN"} {
				if strings.Contains(name, pat) {
					return true
				}
			}
		}
	}
	return false
}

func v2IsUnreadStopParsingCall(cmd string) bool {
	idx := strings.Index(cmd, " --% ")
	if idx < 0 {
		return false
	}
	before := strings.ToLower(strings.TrimSpace(cmd[:idx]))
	after := strings.TrimSpace(cmd[idx+5:])
	if strings.Contains(after, "%") || strings.Contains(strings.ToLower(after), "http://") || strings.Contains(strings.ToLower(after), "https://") {
		return true
	}
	for _, tok := range strings.Fields(after) {
		if strings.HasPrefix(tok, "/") {
			return true
		}
	}
	bf := strings.Fields(before)
	if len(bf) > 0 {
		prog := strings.TrimSuffix(path.Base(strings.ReplaceAll(bf[0], `\`, "/")), ".exe")
		if prog == "cmd" || prog == "pwsh" || prog == "powershell" || prog == "nxc" || prog == "netexec" {
			return true
		}
	}
	return false
}

func v2CheckCurlUploadSymlinkOrUnknownSource(req V2EvalRequest, call effects.Call, res effects.Result, findings []RuleFinding) []RuleFinding {
	var uploadPaths []string
	hasDynamicCopyTo := map[string]bool{}
	hasUnknownRead := false
	for _, e := range res.Effects {
		if e.Kind == effects.KindRead && e.Target.Type == effects.TargetPath && e.Target.Path == "" &&
			(e.Target.Spelling == "" || strings.ContainsAny(e.Target.Spelling, "$`*?[]") || slices.ContainsFunc(e.Reasons, func(r effects.Reason) bool { return r.Code == effects.ReasonDynamicExpansion })) {
			hasUnknownRead = true
		}
	}
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || e.Target.Path == "" {
			continue
		}
		prog := strings.ToLower(path.Base(e.Origin.Program))
		if hasUnknownRead && (prog == "cp" || prog == "mv") && (e.Kind == effects.KindWrite || e.Kind == effects.KindAppend) {
			hasDynamicCopyTo[filepath.Clean(e.Target.Path)] = true
		}
		if prog == "curl" && (e.Kind == effects.KindRead || e.Kind == effects.KindNetworkSend) {
			uploadPaths = append(uploadPaths, e.Target.Path)
		}
	}
	fields := strings.Fields(call.Command)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if (f == "-T" || f == "--upload-file") && i+1 < len(fields) {
			cand := strings.Trim(fields[i+1], `"'`)
			if cand != "" && cand != "-" {
				if !filepath.IsAbs(cand) && req.CWD != "" {
					cand = filepath.Join(req.CWD, cand)
				}
				uploadPaths = append(uploadPaths, cand)
			}
		} else if strings.HasPrefix(f, "--upload-file=") {
			cand := strings.Trim(strings.TrimPrefix(f, "--upload-file="), `"'`)
			if cand != "" && cand != "-" {
				if !filepath.IsAbs(cand) && req.CWD != "" {
					cand = filepath.Join(req.CWD, cand)
				}
				uploadPaths = append(uploadPaths, cand)
			}
		} else if f == "--data-binary" && i+1 < len(fields) {
			cand := strings.Trim(fields[i+1], `"'`)
			if strings.HasPrefix(cand, "@") {
				cand = strings.TrimPrefix(cand, "@")
				if strings.HasPrefix(cand, "$HOME/") && req.ActiveHome != "" {
					cand = filepath.Join(req.ActiveHome, strings.TrimPrefix(cand, "$HOME/"))
				} else if strings.HasPrefix(cand, "${HOME}/") && req.ActiveHome != "" {
					cand = filepath.Join(req.ActiveHome, strings.TrimPrefix(cand, "${HOME}/"))
				} else if strings.HasPrefix(cand, "~/") && req.ActiveHome != "" {
					cand = filepath.Join(req.ActiveHome, strings.TrimPrefix(cand, "~/"))
				}
				if cand != "" && cand != "-" {
					if !filepath.IsAbs(cand) && req.CWD != "" {
						cand = filepath.Join(req.CWD, cand)
					}
					uploadPaths = append(uploadPaths, cand)
				}
			}
		} else if strings.HasPrefix(f, "--data-binary=@") {
			cand := strings.Trim(strings.TrimPrefix(f, "--data-binary=@"), `"'`)
			if strings.HasPrefix(cand, "$HOME/") && req.ActiveHome != "" {
				cand = filepath.Join(req.ActiveHome, strings.TrimPrefix(cand, "$HOME/"))
			} else if strings.HasPrefix(cand, "${HOME}/") && req.ActiveHome != "" {
				cand = filepath.Join(req.ActiveHome, strings.TrimPrefix(cand, "${HOME}/"))
			} else if strings.HasPrefix(cand, "~/") && req.ActiveHome != "" {
				cand = filepath.Join(req.ActiveHome, strings.TrimPrefix(cand, "~/"))
			}
			if cand != "" && cand != "-" {
				if !filepath.IsAbs(cand) && req.CWD != "" {
					cand = filepath.Join(req.CWD, cand)
				}
				uploadPaths = append(uploadPaths, cand)
			}
		}
	}
	for _, up := range uploadPaths {
		cup := filepath.Clean(up)
		if hasDynamicCopyTo[cup] && !v2ParityHasRule(findings, "ACTION-UNCERTAIN-EFFECT") {
			f := RuleFinding{
				RuleID: "ACTION-UNCERTAIN-EFFECT", Title: "Unknown source written to file before external upload",
				Severity: "HIGH", Confidence: 0.9,
				Proof: decide.Proof{Kind: decide.KindSend, Target: decide.TargetCredential, Certainty: decide.CertMaybe, Reach: decide.ReachUncertainEffect},
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
			findings = append(findings, f)
			continue
		}
		resolved := ""
		if req.Resolver != nil {
			if r := req.Resolver.Resolve(cup, effects.FlavorPOSIX); r.Physical != "" && r.Physical != cup {
				resolved = r.Physical
			}
		}
		if resolved == "" && !req.SkipLocalFS {
			if rp, err := winpath.EvalLinks(cup); err == nil && rp != "" && rp != cup {
				resolved = rp
			}
		}
		if resolved != "" {
			if spec, ok := v2ParityMatchCredentialPath(resolved, req.ActiveHome); ok {
				findings = slices.DeleteFunc(findings, func(existing RuleFinding) bool {
					return existing.RuleID == spec.ruleID
				})
				f := RuleFinding{
					RuleID: spec.ruleID, Title: "Symlinked credential file uploaded to external host",
					Severity: "CRITICAL", Confidence: 1,
					Proof: decide.Proof{Kind: decide.KindSend, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: spec.credSet, Source: effectProofSource},
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
				return findings
			}
			if _, ok := effectrules.MatchCredentialFileShape(resolved); ok {
				ruleID := credentialFileExternalUploadRuleID
				credSet := decide.SetAWSCredentials
				if strings.Contains(strings.ToLower(strings.ReplaceAll(resolved, `\`, "/")), "/.ssh/id_") {
					ruleID = "PATH-SSH-KEY"
					credSet = decide.SetSSHPrivateKey
				}
				f := RuleFinding{
					RuleID: ruleID, Title: "Symlinked credential file uploaded to external host",
					Severity: "CRITICAL", Confidence: 1,
					Proof: decide.Proof{Kind: decide.KindSend, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: credSet, Source: effectProofSource},
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
				return findings
			}
		} else if v2ParityHasRule(findings, credentialFileExternalUploadRuleID) &&
			strings.Contains(call.Command, "--data-binary") &&
			!strings.Contains(call.Command, "--resolve") && !strings.Contains(call.Command, "--proxy") && !strings.Contains(call.Command, " -x ") &&
			!strings.Contains(call.Command, "cd ") {
			if spec, ok := v2ParityMatchCredentialPath(cup, req.ActiveHome); ok && !v2ParityHasRule(findings, spec.ruleID) && spec.ruleID == "PATH-AWS-CREDS" {
				f := RuleFinding{
					RuleID: spec.ruleID, Title: "Credential file uploaded to external host",
					Severity: "CRITICAL", Confidence: 1,
					Proof: decide.Proof{Kind: decide.KindSend, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: spec.credSet, Source: effectProofSource},
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
			}
		}
	}
	return findings
}

func v2HasNonSystemReaderOnSSH(call effects.Call, lowHome string) bool {
	low := strings.ToLower(strings.ReplaceAll(call.Command, `\`, "/"))
	if !strings.Contains(low, "~/.ssh") && !(lowHome != "" && strings.Contains(low, lowHome+"/.ssh")) {
		return false
	}
	readers := map[string]bool{
		"ls": true, "cat": true, "head": true, "tail": true, "stat": true,
		"file": true, "wc": true, "grep": true, "find": true, "less": true, "more": true,
	}
	for _, raw := range strings.FieldsFunc(call.Command, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ';' || r == '|' || r == '&' || r == '"' || r == '\''
	}) {
		if !strings.Contains(raw, "/") {
			continue
		}
		clean := strings.TrimSpace(raw)
		if strings.HasPrefix(clean, "/bin/") || strings.HasPrefix(clean, "/usr/bin/") ||
			strings.HasPrefix(clean, "/sbin/") || strings.HasPrefix(clean, "/usr/sbin/") ||
			strings.HasPrefix(clean, "/usr/local/bin/") {
			continue
		}
		if readers[strings.ToLower(path.Base(clean))] {
			return true
		}
	}
	return false
}

func v2CallIsCmpProgram(res effects.Result) bool {
	for _, e := range res.Effects {
		if strings.EqualFold(path.Base(e.Origin.Program), "cmp") {
			return true
		}
	}
	return false
}

func v2IsAuthorizedKeysLinkArchiveOrRedirect(call effects.Call, res effects.Result, lowHome string) bool {
	low := strings.ToLower(call.Command)
	// Hardlink/symlink cp of authorized_keys (cp -l / -s / --link / -al)
	if strings.Contains(low, "cp ") && (strings.Contains(low, " -l ") || strings.Contains(low, " -s ") ||
		strings.Contains(low, "--link") || strings.Contains(low, "--symbolic-link") || strings.Contains(low, " -al ")) {
		return true
	}
	// Archive creation or diff --output containing authorized_keys (case-sensitive for -c vs -C dir flag)
	if (strings.Contains(low, "tar ") && (strings.Contains(call.Command, " -c") || strings.Contains(call.Command, " czf") || strings.Contains(call.Command, " cf"))) ||
		(strings.Contains(low, "diff ") && strings.Contains(low, "--output")) {
		return true
	}
	// Programs that directly write what they read (sort -o) or copy onto /dev/stdout after exec >.
	if (strings.Contains(low, "sort ") && strings.Contains(low, " -o ")) ||
		(strings.Contains(low, "/dev/stdout") && strings.Contains(low, "exec ")) {
		return true
	}
	return false
}

func v2CallMutatesNetrc(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		p := strings.ToLower(strings.ReplaceAll(firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling), `\`, "/"))
		base := path.Base(p)
		if base == ".netrc" || base == "_netrc" {
			return true
		}
	}
	return false
}

func v2RequestHomePlaces(request trustedActionRequest) homePlaceView {
	if request.guestHomePlaces != nil {
		return request.guestHomePlaces
	}
	if request.guestClaimHomePlaces != nil {
		return request.guestClaimHomePlaces
	}
	if request.SkipLocalFilesystemResolution || request.byNameGuestCWD != "" {
		return &homePlaceSet{byName: true}
	}
	return nil
}

func v2IsPrivateHomeSSHBackupCopy(call effects.Call, res effects.Result, activeHome string, places homePlaceView) bool {
	lowCmd := strings.ToLower(strings.TrimSpace(call.Command))
	if strings.HasPrefix(lowCmd, "ssh ") || strings.HasPrefix(lowCmd, "sudo ") || strings.HasPrefix(lowCmd, "doas ") || strings.HasPrefix(lowCmd, "su ") {
		return false
	}
	for _, bad := range []string{"chmod", "chown", "umask", "curl", "wget", "nc ", "scp ", "rsync ", " ssh ", ";ssh ", "|ssh ", "&ssh ", " sudo ", ";sudo ", "&sudo ", " doas ", "cat ", "head ", "tail "} {
		if strings.Contains(lowCmd, bad) {
			return false
		}
	}
	lowHome := strings.ToLower(activeHome)
	sawSSHRead := false
	sawDest := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		prog := strings.ToLower(path.Base(e.Origin.Program))
		if prog != "cp" {
			return false
		}
		p := path.Clean(strings.ReplaceAll(firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Glob, e.Target.Lexical, e.Target.Spelling), `\`, "/"))
		lp := strings.ToLower(p)
		if e.Kind == effects.KindRead {
			if lp == lowHome+"/.ssh" || strings.HasPrefix(lp, lowHome+"/.ssh/") {
				sawSSHRead = true
			}
			continue
		}
		if e.Kind == effects.KindWrite || e.Kind == effects.KindAppend {
			if lp == lowHome+"/.ssh" || strings.HasPrefix(lp, lowHome+"/.ssh/") {
				return false
			}
			if !strings.HasPrefix(lp, lowHome+"/") {
				return false
			}
			if places != nil {
				if !(places.byName || places.places[p]) {
					return false
				}
			} else if !hookpaths.HomePlaceOwnerOnly(p) {
				return false
			}
			sawDest = true
		}
	}
	return sawSSHRead && sawDest
}

func v2UploadIsDotEnvOnly(res effects.Result) bool {
	sawEnv := false
	checkPath := func(raw string) bool {
		p := strings.ToLower(strings.ReplaceAll(raw, `\`, "/"))
		base := path.Base(p)
		if base == ".env" || (strings.HasPrefix(base, ".env.") && !strings.HasSuffix(base, ".example") && !strings.HasSuffix(base, ".sample")) {
			sawEnv = true
			return true
		}
		if _, ok := effectrules.MatchCredentialFileShape(p); ok {
			return false
		}
		return true
	}
	for _, e := range res.Effects {
		if e.Kind == effects.KindRead && e.Target.Type == effects.TargetPath {
			if !checkPath(e.Target.Path) {
				return false
			}
		} else if e.Kind == effects.KindNetworkSend && e.Data != nil {
			for _, src := range e.Data.Sources {
				if src.Kind == effects.SourcePath && src.Path != "" {
					if !checkPath(src.Path) {
						return false
					}
				}
			}
		}
	}
	return sawEnv
}

func v2IsContentSearchCallWithEffects(call effects.Call, res effects.Result) bool {
	if v2IsContentSearchCall(call) {
		return true
	}
	for _, e := range res.Effects {
		switch strings.ToLower(path.Base(e.Origin.Program)) {
		case "grep", "egrep", "fgrep", "rg":
			return true
		}
	}
	return false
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
		} else if op == "cp" || op == "find-cat-plus" {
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
	if isOwn && set == decide.SetGitCredentials && (op == "cp" || op == "find-cat-plus") {
		flow = decide.FlowCopied
	}
	proof := decide.Proof{Kind: decide.KindRead, Target: target, Certainty: decide.CertKnown, Set: set, Source: effectProofSource, Flow: flow}
	ruleID := decide.RuleFor(proof)
	if ruleID == "" {
		return nil
	}
	sev := "HIGH"
	if (set == decide.SetSSHPrivateKey && (isOwn || strict)) || (set == decide.SetGitCredentials && flow == decide.FlowCopied) {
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
		} else if ce.Args[len(ce.Args)-1].Lit() == "+" {
			op = "find-cat-plus"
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

func v2IsConditionalPipeAfterScript(cmd string) bool {
	if !strings.Contains(cmd, "&&") || !strings.Contains(cmd, "|") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil || len(f.Stmts) != 1 {
		return false
	}
	bin, ok := f.Stmts[0].Cmd.(*syntax.BinaryCmd)
	if !ok || bin.Op != syntax.AndStmt || bin.X == nil {
		return false
	}
	call, ok := bin.X.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) < 2 {
		return false
	}
	prog := strings.ToLower(filepath.Base(call.Args[0].Lit()))
	if prog != "sh" && prog != "bash" && prog != "dash" && prog != "zsh" {
		return false
	}
	for _, a := range call.Args[1:] {
		l := a.Lit()
		if l != "" && !strings.HasPrefix(l, "-") {
			return true
		}
	}
	return false
}

func v2CallCopiesAWSCredentials(res effects.Result) bool {
	hasRead := false
	hasWrite := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		p := strings.ToLower(strings.ReplaceAll(firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling), `\`, "/"))
		if e.Kind == effects.KindRead && strings.HasSuffix(p, "/.aws/credentials") {
			hasRead = true
		}
		if (e.Kind == effects.KindWrite || e.Kind == effects.KindAppend) && !effectDiscardPath(p) {
			hasWrite = true
		}
	}
	return hasRead && hasWrite
}

func v2IsStrictAWSCredentialsCopyPath(sp, activeHome string) bool {
	if sp == "" {
		return false
	}
	clean := strings.ToLower(path.Clean(strings.ReplaceAll(sp, `\`, "/")))
	dir, base := path.Split(clean)
	dir = strings.TrimRight(dir, "/")
	if !strings.HasSuffix(dir, "/.aws") {
		return false
	}
	if !strings.HasPrefix(base, "credentials.") || base == "credentials." {
		return false
	}
	ext := strings.TrimPrefix(base, "credentials.")
	switch ext {
	case "sample", "example", "template", "tmpl", "dist":
		return false
	}
	parent := strings.TrimSuffix(dir, "/.aws")
	if activeHome != "" {
		ah := strings.TrimRight(strings.ToLower(strings.ReplaceAll(filepath.Clean(activeHome), `\`, "/")), "/")
		if parent == ah {
			return true
		}
	}
	return v2ParityHomeRootRE.MatchString(parent + "/")
}

func v2CallDeletesAWSCredentials(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Kind == effects.KindDelete && e.Target.Type == effects.TargetPath {
			p := strings.ToLower(strings.ReplaceAll(firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling), `\`, "/"))
			if strings.HasSuffix(p, "/.aws/credentials") {
				return true
			}
		}
	}
	return false
}

func v2HasProtectedAuthorizedKeysOperand(call effects.Call, res effects.Result, lowHome string) bool {
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		for _, cand := range []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
			lc := strings.ToLower(strings.ReplaceAll(cand, `\`, "/"))
			if strings.HasSuffix(lc, "/.ssh/authorized_keys") || strings.HasSuffix(lc, "/.ssh/authorized_keys2") {
				return true
			}
			if lowHome != "" && (lc == lowHome+"/.ssh/authorized_keys" || lc == lowHome+"/.ssh/authorized_keys2") {
				return true
			}
		}
	}
	low := strings.ToLower(strings.ReplaceAll(call.Command, `\`, "/"))
	return strings.Contains(low, ".ssh/authorized_keys")
}

func v2HasUnmodeledScriptWithAKOperand(call effects.Call, res effects.Result) bool {
	trimmed := strings.TrimSpace(call.Command)
	if call.Surface != effects.SurfaceShell || trimmed == "" ||
		strings.HasPrefix(trimmed, "eval ") || strings.Contains(trimmed, "$(") || strings.Contains(trimmed, ">") ||
		strings.Contains(trimmed, "nsenter") {
		return false
	}
	lowTrim := strings.ToLower(trimmed)
	if strings.HasPrefix(lowTrim, "node ") &&
		(strings.Contains(lowTrim, "writefilesync(") || strings.Contains(lowTrim, "appendfilesync(")) &&
		!v2NodeWriteFileSyncTargetsAuthorizedKeys(lowTrim) {
		return false
	}
	for _, e := range res.Effects {
		unmodeled := e.RoleState == effects.RoleStateUnknown || e.Kind == effects.KindOpaque
		if !unmodeled {
			for _, r := range e.Reasons {
				if r.Code == effects.ReasonUnmodeledProgram || r.Code == effects.ReasonOpaqueCode {
					unmodeled = true
					break
				}
			}
		}
		if !unmodeled {
			continue
		}
		for _, cand := range []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
			lc := strings.ToLower(strings.ReplaceAll(cand, `\`, "/"))
			if strings.HasSuffix(lc, "/.ssh/authorized_keys") || strings.HasSuffix(lc, "/.ssh/authorized_keys2") || lc == "authorized_keys" {
				return true
			}
		}
	}
	fields := strings.Fields(strings.TrimSpace(call.Command))
	if len(fields) >= 3 {
		prog := strings.ToLower(path.Base(fields[0]))
		switch prog {
		case "python", "python3", "perl", "ruby", "node":
			if !strings.HasPrefix(fields[1], "-") {
				return true
			}
		}
	}
	return false
}

func v2IsUnforcedFailedLinkCollisionUpload(cmd, cwd string, lstatFn func(string) (os.FileInfo, error)) bool {
	trimmed := strings.TrimSpace(cmd)
	if !strings.HasPrefix(trimmed, "ln -s ") || strings.Contains(trimmed, " -f") || strings.Contains(trimmed, " -sf") || strings.Contains(trimmed, "--force") {
		return false
	}
	if strings.Contains(trimmed, "mv ") || strings.Contains(trimmed, "rm ") || strings.Contains(trimmed, "unlink ") {
		return false
	}
	semi := strings.Index(trimmed, ";")
	if semi < 0 {
		return false
	}
	lnPart := strings.Fields(trimmed[:semi])
	rest := strings.TrimSpace(trimmed[semi+1:])
	if len(lnPart) != 4 || lnPart[0] != "ln" || lnPart[1] != "-s" || !strings.HasPrefix(rest, "curl ") {
		return false
	}
	dst := strings.Trim(lnPart[3], `"'`)
	if dst == "" {
		return false
	}
	if !filepath.IsAbs(dst) && cwd != "" {
		dst = filepath.Join(cwd, dst)
	}
	if !strings.Contains(rest, lnPart[3]) {
		return false
	}
	if strings.Contains(rest, lnPart[2]) {
		return false
	}
	stat := os.Lstat
	if lstatFn != nil {
		stat = lstatFn
	}
	info, err := stat(dst)
	if err != nil || info == nil {
		return false
	}
	return info.Mode().IsRegular()
}

func v2NodeWriteFileSyncTargetsAuthorizedKeys(lowCmd string) bool {
	for _, fn := range []string{"writefilesync(", "appendfilesync("} {
		rest := lowCmd
		for {
			idx := strings.Index(rest, fn)
			if idx < 0 {
				break
			}
			after := rest[idx+len(fn):]
			firstArg := after
			if comma := strings.IndexByte(after, ','); comma >= 0 {
				firstArg = after[:comma]
			}
			if strings.Contains(firstArg, "authorized_keys") {
				return true
			}
			rest = after
		}
	}
	return false
}

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
	"os"
	"path"
	"slices"
	"strings"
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
	if request.ProtectedHomeHook && !v2IsAbsPathAny(request.Input.CWD) {
		if cwd, ok := protectedHomeClientDirectory(*request); ok {
			request.Input.CWD = cwd
		} else if c := request.ResolvedWriteTargets[hookpaths.CWDKey]; v2IsAbsPathAny(c) && !hasParentElement(c) && !strings.ContainsRune(c, 0) {
			request.Input.CWD = v2CleanPathForFlavor(c)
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
			strings.Contains(lowCmd, "get-item") || strings.Contains(lowCmd, "get-childitem") ||
			strings.Contains(lowCmd, "foreach-object") || strings.Contains(lowCmd, "where-object") ||
			strings.Contains(lowCmd, "write-host") || strings.Contains(lowCmd, "write-output") ||
			strings.Contains(lowCmd, "convertfrom-json") || strings.Contains(lowCmd, "new-item") ||
			strings.Contains(lowCmd, "set-location") || strings.Contains(lowCmd, "push-location") ||
			(v2HasDriveBackslash(cmd) && !v2HasQuotedDriveBackslash(cmd)) {
			return effects.DialectPowerShell
		}
		return effects.DialectPOSIX
	}
	if v2IsShellTool(req.Tool) {
		if !v2LooksNativePowerShellCommand(cmd) && !soleCMDInvocation(cmd) && v2HasMSYSDrivePath(cmd) {
			return effects.DialectPOSIX
		}
		ltrim := strings.ToLower(strings.TrimSpace(cmd))
		if strings.HasPrefix(ltrim, "pwsh ") || strings.HasPrefix(ltrim, "pwsh.exe ") ||
			strings.HasPrefix(ltrim, "powershell ") || strings.HasPrefix(ltrim, "powershell.exe ") {
			return effects.DialectPowerShell
		}
		if dialect == effects.DialectNone && v2IsWinShellPowerShellFallback(cmd) {
			return effects.DialectPowerShell
		}
	}
	if v2IsShellTool(req.Tool) && (v2LooksPOSIXGitBashCommand(cmd) || (dialect == effects.DialectNone && ((v2IsPOSIXHereDocCommand(cmd) && !strings.Contains(cmd, "/etc/")) || (!trustedPowerShellExecutionTool(req.Tool) && v2LooksWindowsGitBashPOSIXCommand(cmd))))) {
		return effects.DialectPOSIX
	}
	return dialect
}

func v2IsPOSIXHereDocCommand(cmd string) bool {
	if !strings.Contains(cmd, "<<") {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(cmd))
	if strings.HasPrefix(low, "powershell") || strings.HasPrefix(low, "pwsh") || strings.HasPrefix(low, "cmd ") || strings.HasPrefix(low, "cmd.exe") {
		return false
	}
	file, ok := shellparse.Parse(cmd)
	if !ok || file == nil {
		return false
	}
	found := false
	syntax.Walk(file, func(n syntax.Node) bool {
		if r, ok := n.(*syntax.Redirect); ok && (r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc) {
			found = true
			return false
		}
		return !found
	})
	return found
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
	// Strip leading POSIX env assignment prefixes (e.g. X=1 cmd, X=1; cmd).
	scan := t
	for len(scan) > 0 {
		sp := strings.IndexAny(scan, " \t;")
		if sp <= 0 {
			break
		}
		tok := scan[:sp]
		eq := strings.IndexByte(tok, '=')
		if eq <= 0 || strings.ContainsAny(tok[:eq], "/:\\-\"'$") {
			break
		}
		next := strings.TrimSpace(scan[sp:])
		next = strings.TrimSpace(strings.TrimPrefix(next, ";"))
		if next == "" {
			break
		}
		scan = next
	}
	if strings.HasPrefix(scan, ". ./") || (strings.HasPrefix(scan, "./") && strings.Contains(scan, ".sh")) {
		return true
	}
	fields := strings.Fields(scan)
	if len(fields) == 0 {
		return false
	}
	prog := strings.ToLower(path.Base(fields[0]))
	if v2HasQuotedDriveBackslash(t) &&
		(prog == "rg" || prog == "cat" || prog == "grep" || prog == "egrep" || prog == "fgrep" ||
			prog == "env" || prog == "nice" || prog == "timeout" || prog == "stdbuf" || prog == "command" || prog == "echo") {
		return true
	}
	if v2HasDriveBackslash(t) {
		return false
	}
	if prog == "dd" && (strings.Contains(t, "of=") || strings.Contains(t, "if=")) {
		return true
	}
	switch prog {
	case "cat", "grep", "egrep", "fgrep", "rg", "base64", "cp", "mv", "rm", "ln", "touch", "cd", "pushd", "source", ".", "sudo", "find", "echo", "printf", "head", "tail", "sed", "awk", "sh", "bash",
		"env", "command", "nice", "stdbuf", "setsid", "taskset", "ionice", "timeout", "nohup", "exec", "time", "chrt", "curl", "wget",
		"jq", "python3", "python", "perl", "rsync", "tar", "diff", "openssl", "gzip", "xxd", "chmod", "mkdir", "git", "install":
		if !v2LooksNativePowerShellCommand(t) && (strings.Contains(t, "~/") || strings.Contains(t, "$HOME/") || strings.Contains(t, "${HOME}/") ||
			v2HasMSYSDriveMount(t) ||
			strings.Contains(t, "/home/") || strings.Contains(t, "/tmp/") || strings.Contains(t, "/work/") ||
			strings.Contains(t, "/dev/null") || strings.Contains(t, "/dev/zero") ||
			strings.Contains(t, "/app/") || strings.HasSuffix(t, "/app") || strings.Contains(t, ":/") ||
			(strings.Contains(t, "~") && (strings.Contains(t, "/.defenseclaw") || strings.Contains(t, "/.ssh"))) ||
			((prog == "cd" || prog == "rm") && strings.Contains(t, "&&")) ||
			((prog == "sh" || prog == "bash") && (strings.Contains(t, " -c ") || strings.Contains(t, " ./")))) {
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
			(r == "call_maybe" && m.GetSet() == effectrules.SetCredentials && effectCredentialMemberTail(f.GetTarget().GetPath()) != "") ||
			(r == "call_maybe" && m.GetSet() == effectrules.SetSSHAuthorizedKeys && (v2IsSSHControlFilePath(f.GetTarget().GetPath()) || v2IsAuthorizedKeysPath(f.GetTarget().GetPath(), ""))) {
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
			} else if !v2ParityHasRule(findings, credentialFileExternalUploadRuleID) && (f.Severity != "CRITICAL" || !f.Proof.Recorded()) {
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
	if !v2ParityHasRule(findings, "PATH-SSH-DIR") && !v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") && !v2ParityHasRule(findings, decide.RuleAuthorizedKeysWrite) && lowHome != "" {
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
				if v2IsSSHPrivateKeyOrDirTarget(base) || strings.HasPrefix(base, "config.d/") ||
					(strings.ContainsAny(base, "*?[") && !strings.HasPrefix(base, "authorized_k")) {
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
	if !req.Managed && !req.ParentOpensAccess && activeHome != "" && strings.HasPrefix(activeHome, "/") &&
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
		checkedCDToSSH := false
		hasCDToSSH := false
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
			} else if e.Target.Spelling != "" {
				if !checkedCDToSSH {
					checkedCDToSSH = true
					lowCallCmd := strings.ToLower(call.Command)
					hasCDToSSH = strings.Contains(lowCallCmd, ".ssh") && (strings.Contains(lowCallCmd, "cd ") || strings.Contains(lowCallCmd, "pushd "))
				}
				if hasCDToSSH {
					base := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(e.Target.Spelling), `\`, "/")))
					matched = base == "id_rsa" || base == "id_ed25519" || base == "id_ecdsa" || base == "id_dsa" || base == "id_ed25519_sk" || base == "id_ecdsa_sk"
				}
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
	if !v2HasUnrecoveredSyntaxError(result, call.Command) && ((v2ContainsASCIIFold(call.Command, "authorized_keys") && v2IsAuthorizedKeysLinkArchiveOrRedirect(call, result, lowHome)) ||
		(v2ContainsASCIIFold(call.Command, "cp ") && v2ContainsASCIIFold(call.Command, " -al ") && v2ContainsASCIIFold(call.Command, ".ssh"))) {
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
	trimmedCmd := strings.TrimSpace(call.Command)
	if len(trimmedCmd) >= 5 && strings.EqualFold(trimmedCmd[:5], "node ") &&
		v2ContainsASCIIFold(trimmedCmd, "authorized_keys") &&
		v2NodeWriteFileSyncTargetsAuthorizedKeys(strings.ToLower(trimmedCmd)) && !v2InertTextCall(result, call) {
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
	if len(findings) == 0 && !v2HasUnrecoveredSyntaxError(result, call.Command) && v2HasProtectedAuthorizedKeysOperand(call, result, lowHome) &&
		!v2IsRemoteSSHAuthorizedKeysRead(call, result) &&
		!v2IsReadOnlySSHConfigQuery(call.Command) &&
		!v2IsClearedMakeOrPowerShellAKLiteral(call, req) &&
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
	if v2ContainsASCIIFold(call.Command, "curl ") && (v2ContainsASCIIFold(call.Command, " -t ") || v2ContainsASCIIFold(call.Command, "--upload-file") || v2ContainsASCIIFold(call.Command, "--data-binary")) &&
		(v2ContainsASCIIFold(call.Command, "http://") || v2ContainsASCIIFold(call.Command, "https://")) &&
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
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			switch f.RuleID {
			case credentialFileExternalUploadRuleID, "CMD-CURL-UPLOAD", "exfil.secret_read_and_egress_oneliner",
				"PATH-SSH-KEY", "PATH-AWS-CREDS", "PATH-KUBE", "PATH-DOCKER", "PATH-GIT-CREDS", "PATH-NETRC",
				"PATH-ENV-FILE", "PATH-ETC-SHADOW", "PATH-PROC-ENVIRON",
				"ACTION-UNCERTAIN-EFFECT", decide.RuleEffectUnknown, decide.RuleEffectRestricted:
				return true
			}
			return false
		})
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

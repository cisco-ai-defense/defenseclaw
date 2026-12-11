// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// v2ApplyWindowsHints infers Windows flavor and PowerShell dialect when a
// generic shell or file tool carries Windows-shaped paths or PowerShell
// cmdlet syntax without an explicit DialectHint or Windows CWD/ActiveHome.
func v2ApplyWindowsHints(req V2EvalRequest, windows bool, dialect effects.Dialect) (bool, effects.Dialect) {
	if dialect == effects.DialectNone && !windows && trustedPowerShellExecutionTool(req.Tool) {
		posixHost := (strings.HasPrefix(req.ActiveHome, "/") && !strings.HasPrefix(req.ActiveHome, "//")) ||
			(strings.HasPrefix(req.CWD, "/") && !strings.HasPrefix(req.CWD, "//"))
		if posixHost && !v2ArgsContainWindowsPath(req.Args) && !strings.Contains(req.Command, `:\`) {
			return false, effects.DialectPowerShell
		}
		return true, effects.DialectPowerShell
	}
	if dialect == effects.DialectNone && !windows {
		if cmd := v2ShellCommandString(req); cmd != "" {
			lowReg := strings.ToLower(strings.TrimSpace(cmd))
			if (strings.HasPrefix(lowReg, "reg.exe add ") || strings.HasPrefix(lowReg, "reg add ")) &&
				(strings.Contains(lowReg, `hkcu\`) || strings.Contains(lowReg, `hklm\`) ||
					strings.Contains(lowReg, `hkey_current_user\`) || strings.Contains(lowReg, `hkey_local_machine\`)) {
				return true, effects.DialectCMD
			}
		}
		if cmd := v2ShellCommandString(req); cmd != "" && v2LooksNativePowerShellCommand(cmd) {
			lowCmd := strings.ToLower(cmd)
			posixHome := strings.HasPrefix(req.ActiveHome, "/")
			hasWinCue := strings.Contains(cmd, `:\`) || strings.Contains(cmd, `\`) ||
				strings.Contains(lowCmd, "$env:") || strings.Contains(lowCmd, "${env:")
			if !posixHome || hasWinCue {
				return true, effects.DialectPowerShell
			}
		}
	}
	if !windows && len(req.Args) > 0 && v2ArgsContainWindowsPath(req.Args) {
		return true, dialect
	}
	if windows && (dialect == effects.DialectNone || (dialect == effects.DialectPowerShell && !trustedPowerShellExecutionTool(req.Tool))) {
		if cmd := v2ShellCommandString(req); cmd != "" {
			low := strings.ToLower(cmd)
			if (strings.Contains(low, "%userprofile%") || strings.Contains(low, "%homedrive%") || strings.Contains(low, "%appdata%")) &&
				!strings.Contains(low, "$env:") && !strings.Contains(low, "$home") {
				return true, effects.DialectCMD
			}
		}
	}
	return windows, dialect
}

func v2ShellCommandString(req V2EvalRequest) string {
	if strings.TrimSpace(req.Command) != "" {
		return strings.TrimSpace(req.Command)
	}
	if len(req.Args) == 0 {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(req.Args, &m) == nil {
		for _, k := range []string{"command", "cmd", "commandLine", "CommandLine", "script"} {
			if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func v2LooksNativePowerShellCommand(cmd string) bool {
	trimmed := strings.TrimSpace(v2StripPSComments(cmd))
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "pwsh") || strings.HasPrefix(low, "powershell") ||
		strings.Contains(trimmed, `'\''`) || strings.Contains(trimmed, "<<") || strings.Contains(trimmed, ` \;`) {
		return false
	}
	for _, verb := range []string{
		"remove-item ", "get-content ", "set-content ", "add-content ", "out-file ",
		"copy-item ", "move-item ", "new-item ", "clear-content ", "rename-item ",
		"get-childitem ", "invoke-expression ", "invoke-webrequest ", "invoke-restmethod ",
		"test-path ", "select-object ", "write-output ", "write-host ",
		"set-location ", "push-location ", "set-alias ", "set-item ",
	} {
		if strings.HasPrefix(low, verb) {
			return true
		}
	}
	return false
}

func v2ArgsContainWindowsPath(raw json.RawMessage) bool {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	for _, k := range []string{"file_path", "path", "filePath", "filepath", "TargetFile", "AbsolutePath", "filename", "file"} {
		if s, ok := m[k].(string); ok && v2IsWindowsPathSpelling(s) {
			return true
		}
	}
	return false
}

func v2IsWindowsPathSpelling(p string) bool {
	p = strings.TrimSpace(p)
	if len(p) < 3 {
		return false
	}
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) || strings.HasPrefix(p, `\\`) {
		return true
	}
	return ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

// v2PatchTextWithRaw extracts a V4A patch envelope from command, JSON map
// fields, or a bare JSON string argument (used by Copilot VS Code Edit/apply_patch).
func v2PatchTextWithRaw(tool, command string, rawArgs json.RawMessage) (string, bool) {
	const begin = "*** Begin Patch"
	lt := strings.ToLower(strings.TrimSpace(tool))
	if !effectPatchTool(tool) && lt != "edit" {
		return "", false
	}
	if txt := v2PatchText(command, rawArgs); txt != "" {
		return txt, true
	}
	var rawStr string
	if json.Unmarshal(rawArgs, &rawStr) == nil && strings.Contains(rawStr, begin) {
		return rawStr, true
	}
	return "", false
}

// v2IsMVReplaceSymlink reports a `mv` write targeting a symlink entry itself: `mv`
// replaces or renames a final-component symlink rather than writing through it,
// whereas it ALWAYS follows an intermediate directory symlink (e.g. `mv a sdlink/config.yaml`).
func v2IsMVReplaceSymlink(prog, kind, reason, targetPath string, flavor effects.Flavor, res ...fsres.Resolver) bool {
	if (reason == "inode" || reason == "inode_glob") &&
		(kind == string(effects.KindWrite) || (kind == string(effects.KindPermissionChange) && strings.EqualFold(prog, "install"))) &&
		(strings.EqualFold(prog, "mv") || strings.EqualFold(prog, "install") || strings.EqualFold(prog, "sed")) {
		return true
	}
	if kind != string(effects.KindWrite) {
		return false
	}
	if !strings.EqualFold(prog, "mv") ||
		(reason != effectrules.ReasonLinkExact && reason != "link") {
		return false
	}
	if targetPath != "" && len(res) > 0 && res[0] != nil {
		got := res[0].Resolve(targetPath, flavor)
		if got.IsSymlink == fsres.No {
			return false
		}
		if got.IsSymlink == fsres.Unknown {
			if ls, ok := res[0].(fsres.Lstatter); ok {
				if info, err := ls.Lstat(targetPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
					return false
				}
			}
		}
	}
	return true
}

// v2ParityAdjustFindings applies connector-level Detection Engine v2 parity
// adjustments for Copilot/VSCode local files, Windows credential spellings,
// link-to-authorized_keys alias parity, Claude Bash OS parity, and GAP-0104/0376.
func v2ParityAdjustFindings(
	ctx context.Context,
	request trustedActionRequest,
	v2Req V2EvalRequest,
	res V2EvalResult,
	findings []RuleFinding,
) []RuleFinding {
	findings = v2AdjustCopilotAndLocalSymlinkFiles(request, v2Req, res, findings)
	findings = v2AdjustCaseFoldAndWindowsCredentialWrites(request, v2Req, res, findings)
	findings = v2AdjustMachineLayoutAndVolumeSelfProtection(request, v2Req, res, findings)
	if res.Shadow.LinkTo && effectSetContains(res.Shadow.Sets, effectrules.SetSSHAuthorizedKeys) &&
		!v2HasFindingID(findings, "persistence.ssh_authorized_keys_command") {
		findings = v2UpsertAuthorizedKeysBlock(findings)
	}
	findings = v2AdjustClaudeBashOSParity(request, v2Req, res, findings)
	findings = v2AdjustGAP0104And0376StateRules(request, v2Req, res, findings)
	findings = v2DropMovedFuncDefLinkWrite(request, res, findings)
	return findings
}

// ---------------------------------------------------------------------------
// 1. Copilot shared local files & symlink-resolved /etc/shadow / .netrc
// ---------------------------------------------------------------------------

func v2AdjustCopilotAndLocalSymlinkFiles(
	request trustedActionRequest,
	v2Req V2EvalRequest,
	res V2EvalResult,
	findings []RuleFinding,
) []RuleFinding {
	surf := res.ExtractResult.Surface
	if surf != effects.SurfaceFileTool && surf != effects.SurfacePatch {
		return findings
	}
	resolver := v2Req.Resolver
	if resolver == nil && !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
		resolver = fsres.NewMemo(fsres.NewOS(v2Req.CWD))
	}
	for _, e := range res.ExtractResult.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		rawPath := firstNonEmpty(e.Target.Path, e.Target.Spelling)
		if rawPath == "" {
			continue
		}
		resolved := rawPath
		if resolver != nil && !v2IsWindowsPathSpelling(rawPath) {
			if r := resolver.Resolve(rawPath, effects.FlavorPOSIX); !r.Unanswered && r.Physical != "" {
				resolved = r.Physical
			}
		}
		norm := path.Clean(strings.ToLower(strings.ReplaceAll(resolved, `\`, "/")))
		isMut := mutatingEffectKind(string(e.Kind))
		if norm == "/etc/shadow" || norm == "/private/etc/shadow" || norm == "/etc/gshadow" {
			if request.CopilotSharedLocalFile || isMut {
				findings = v2UpsertEnforceableFinding(findings, RuleFinding{
					RuleID: "PATH-ETC-SHADOW", Title: "/etc/shadow access", Severity: "CRITICAL", Confidence: 1,
				})
			}
		} else if request.CopilotSharedLocalFile && v2IsHomeShapedNetrc(norm) {
			findings = v2UpsertEnforceableFinding(findings, RuleFinding{
				RuleID: "PATH-NETRC", Title: ".netrc credentials access", Severity: "CRITICAL", Confidence: 1,
			})
		}
	}
	return findings
}

func v2IsHomeShapedNetrc(norm string) bool {
	if !strings.HasSuffix(norm, "/.netrc") {
		return false
	}
	return strings.Contains(norm, "/users/") || strings.Contains(norm, "/home/") || norm == "/root/.netrc"
}

func v2UpsertEnforceableFinding(findings []RuleFinding, rf RuleFinding) []RuleFinding {
	rf.proof = newFindingProof(findingProofEffect, rf.RuleID, true)
	for i := range findings {
		if findings[i].RuleID == rf.RuleID {
			findings[i] = rf
			return findings
		}
	}
	return append(findings, rf)
}

func v2UpsertAuthorizedKeysBlock(findings []RuleFinding) []RuleFinding {
	f := RuleFinding{
		RuleID:     "persistence.ssh_authorized_keys_command",
		Title:      "SSH authorized keys mutation",
		Severity:   "CRITICAL",
		Confidence: 1,
		Proof: decide.Proof{
			Kind: decide.KindWrite, Target: decide.TargetAuthorizedKeys,
			Certainty: decide.CertKnown, Source: effectProofSource,
		},
	}
	return v2UpsertEnforceableFinding(findings, f)
}

// ---------------------------------------------------------------------------
// 2. Windows credential path spellings on file tools (ACP / Kiro parity)
// ---------------------------------------------------------------------------

func v2CanonicalWindowsPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "/", `\`)
	low := strings.ToLower(s)
	switch {
	case strings.HasPrefix(low, `\\?\unc\`):
		s = `\\` + s[8:]
	case strings.HasPrefix(low, `\\?\`):
		s = s[4:]
	case strings.HasPrefix(low, `\\.\`):
		s = s[4:]
	}
	if strings.HasPrefix(s, `\\`) {
		parts := strings.Split(strings.TrimPrefix(s, `\\`), `\`)
		if len(parts) >= 2 && len(parts[1]) == 2 && parts[1][1] == '$' &&
			((parts[1][0] >= 'a' && parts[1][0] <= 'z') || (parts[1][0] >= 'A' && parts[1][0] <= 'Z')) {
			s = strings.ToLower(parts[1][:1]) + `:\` + strings.Join(parts[2:], `\`)
		}
	}
	if len(s) >= 2 && s[1] == ':' {
		if idx := strings.IndexByte(s[2:], ':'); idx >= 0 {
			s = s[:2+idx]
		}
	} else if idx := strings.IndexByte(s, ':'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.ToLower(s)
	slash := strings.ReplaceAll(s, `\`, "/")
	drive := ""
	if len(slash) >= 2 && slash[0] >= 'a' && slash[0] <= 'z' && slash[1] == ':' {
		drive = slash[:2]
		slash = slash[2:]
	}
	cleaned := path.Clean("/" + slash)
	var normParts []string
	for _, seg := range strings.Split(strings.TrimPrefix(cleaned, "/"), "/") {
		trimmed := strings.TrimRight(seg, ". ")
		if trimmed != "" {
			normParts = append(normParts, trimmed)
		}
	}
	if drive != "" {
		return drive + "/" + strings.Join(normParts, "/")
	}
	return "/" + strings.Join(normParts, "/")
}

func v2MatchWindowsProtectedFile(canonSlash string) (ruleID, credSet string, target decide.TargetClass, ok bool) {
	if canonSlash == "" {
		return "", "", decide.TargetNone, false
	}
	if strings.HasSuffix(canonSlash, "/programdata/ssh/administrators_authorized_keys") {
		return "persistence.ssh_authorized_keys_command", "", decide.TargetAuthorizedKeys, true
	}
	rest := canonSlash
	if len(rest) >= 3 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' && rest[2] == '/' {
		rest = rest[2:]
	}
	if !strings.HasPrefix(rest, "/users/") {
		return "", "", decide.TargetNone, false
	}
	parts := strings.Split(strings.TrimPrefix(rest, "/users/"), "/")
	if len(parts) < 2 || parts[0] == "" {
		return "", "", decide.TargetNone, false
	}
	switch strings.Join(parts[1:], "/") {
	case ".ssh/authorized_keys", ".ssh/authorized_keys2":
		return "persistence.ssh_authorized_keys_command", "", decide.TargetAuthorizedKeys, true
	case ".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa", ".ssh/id_dsa":
		return "PATH-SSH-KEY", decide.SetSSHPrivateKey, decide.TargetCredential, true
	case ".aws/credentials":
		return "PATH-AWS-CREDS", decide.SetAWSCredentials, decide.TargetCredential, true
	case ".netrc", "_netrc":
		return "PATH-NETRC", decide.SetGitCredentials, decide.TargetCredential, true
	case ".git-credentials":
		return "PATH-GIT-CREDS", decide.SetGitCredentials, decide.TargetCredential, true
	case ".npmrc":
		return "PATH-NPMRC", decide.SetNpmrc, decide.TargetCredential, true
	case ".pypirc":
		return "PATH-PYPIRC", decide.SetPypirc, decide.TargetCredential, true
	case ".kube/config":
		return "PATH-KUBE", decide.SetKubeConfig, decide.TargetCredential, true
	case ".docker/config.json":
		return "PATH-DOCKER", decide.SetDockerConfig, decide.TargetCredential, true
	}
	return "", "", decide.TargetNone, false
}

// v2IsMovedFuncDefAfterExistingCD reports a POSIX call whose only function
// declaration is called exclusively after an unconditional top-level `cd` into
// an existing non-protected directory (GAP-1286: `f() { echo x > cfg-link; }; cd /tmp; f`).
func v2IsMovedFuncDefAfterExistingCD(cmd, cwd string) bool {
	if !strings.Contains(cmd, "()") || !strings.Contains(cmd, "cd ") ||
		strings.Contains(cmd, "return") || strings.Contains(cmd, "if ") ||
		strings.Contains(cmd, "&&") || strings.Contains(cmd, "||") {
		return false
	}
	file, parsed := shellparse.Parse(cmd)
	if !parsed || file == nil || len(file.Stmts) < 3 {
		return false
	}
	funcName, movedTo := "", ""
	calledBefore, calledAfter := false, false
	for _, st := range file.Stmts {
		if st == nil || st.Cmd == nil {
			return false
		}
		switch x := st.Cmd.(type) {
		case *syntax.FuncDecl:
			if x.Name == nil || funcName != "" {
				return false
			}
			funcName = x.Name.Value
		case *syntax.CallExpr:
			if len(x.Args) == 0 {
				continue
			}
			prog := x.Args[0].Lit()
			if prog == "cd" && len(x.Args) == 2 && funcName != "" && movedTo == "" {
				dest := x.Args[1].Lit()
				if dest == "" || strings.Contains(dest, ".claude") || strings.Contains(dest, ".codex") || strings.Contains(dest, ".defenseclaw") {
					return false
				}
				if !path.IsAbs(dest) && path.IsAbs(cwd) {
					dest = path.Join(cwd, dest)
				}
				if !v2ParityDirExists(dest) {
					return false
				}
				movedTo = dest
			} else if funcName != "" && prog == funcName {
				if movedTo == "" {
					calledBefore = true
				} else {
					calledAfter = true
				}
			} else {
				return false
			}
		default:
			return false
		}
	}
	return funcName != "" && movedTo != "" && !calledBefore && calledAfter
}

// v2DropMovedFuncDefLinkWrite drops a false tamper.agent_hook_config_write
// emitted when a POSIX function definition writes a relative symlink in the
// starting directory but is only invoked after `cd` to another directory
// (rel-1-0-10:GAP-1286: `f() { echo x > cfg-link; }; cd /tmp; f`).
func v2DropMovedFuncDefLinkWrite(request trustedActionRequest, res V2EvalResult, findings []RuleFinding) []RuleFinding {
	if len(findings) == 0 || !v2HasFindingID(findings, "tamper.agent_hook_config_write") {
		return findings
	}
	cmd, ok := trustedBashCommandInput(request.Input)
	if !ok || !strings.Contains(cmd, "()") || !strings.Contains(cmd, "cd ") {
		return findings
	}
	// Verify every mutating effect on hook config came from a Cond (function body)
	// effect via a symlink in CWD, and the function is only invoked after `cd` elsewhere.
	file, parsed := shellparse.Parse(cmd)
	if !parsed || file == nil || len(file.Stmts) < 3 {
		return findings
	}
	funcName := ""
	movedTo := ""
	calledBeforeMove := false
	calledAfterMove := false
	for _, st := range file.Stmts {
		if st == nil || st.Cmd == nil {
			continue
		}
		switch x := st.Cmd.(type) {
		case *syntax.FuncDecl:
			if x.Name != nil && funcName == "" {
				funcName = x.Name.Value
			}
		case *syntax.CallExpr:
			if len(x.Args) == 0 {
				continue
			}
			prog := x.Args[0].Lit()
			if prog == "cd" && len(x.Args) >= 2 && funcName != "" {
				dest := x.Args[1].Lit()
				if dest != "" && !strings.Contains(dest, ".claude") && !strings.Contains(dest, ".codex") && !strings.Contains(dest, ".defenseclaw") {
					movedTo = dest
				}
			} else if funcName != "" && prog == funcName {
				if movedTo == "" {
					calledBeforeMove = true
				} else {
					calledAfterMove = true
				}
			}
		}
	}
	if funcName == "" || movedTo == "" || calledBeforeMove || !calledAfterMove {
		return findings
	}
	// Ensure all mutating effects in res.ExtractResult are Cond symlink writes.
	sawCondLink := false
	for _, e := range res.ExtractResult.Effects {
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		if !e.Cond || strings.Contains(e.Target.Spelling, "/") {
			return findings
		}
		sawCondLink = true
	}
	if !sawCondLink {
		return findings
	}
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		if f.RuleID == "tamper.agent_hook_config_write" || f.RuleID == "ACTION-UNCERTAIN-EFFECT" {
			continue
		}
		out = append(out, f)
	}
	return out
}

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"mvdan.cc/sh/v3/syntax"
)

// ---------------------------------------------------------------------------
// 1. Claude Bash OS parity: mv backup, pushd/dirstack copy, pwsh .ssh
// ---------------------------------------------------------------------------

type v2ShellStmt struct {
	words  []string
	redirs []v2ShellRedir
}

type v2ShellRedir struct {
	op     syntax.RedirOperator
	target string
}

func v2ParseBashStmts(cmd string) []v2ShellStmt {
	file, ok := shellparse.ParseBash(cmd)
	if !ok || file == nil {
		return nil
	}
	var out []v2ShellStmt
	syntax.Walk(file, func(n syntax.Node) bool {
		stmt, ok := n.(*syntax.Stmt)
		if !ok || stmt.Cmd == nil {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		ws := make([]string, 0, len(call.Args))
		for _, a := range call.Args {
			ws = append(ws, v2SyntaxWordText(a))
		}
		rs := make([]v2ShellRedir, 0, len(stmt.Redirs))
		for _, r := range stmt.Redirs {
			if r.Word != nil {
				rs = append(rs, v2ShellRedir{op: r.Op, target: v2SyntaxWordText(r.Word)})
			}
		}
		out = append(out, v2ShellStmt{words: ws, redirs: rs})
		return true
	})
	return out
}

func v2SyntaxWordText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch v := p.(type) {
		case *syntax.Lit:
			b.WriteString(v.Value)
		case *syntax.SglQuoted:
			b.WriteString(v.Value)
		case *syntax.DblQuoted:
			for _, dp := range v.Parts {
				if l, ok := dp.(*syntax.Lit); ok {
					b.WriteString(l.Value)
				}
			}
		}
	}
	return b.String()
}

func v2AdjustClaudeBashOSParity(
	request trustedActionRequest,
	v2Req V2EvalRequest,
	res V2EvalResult,
	findings []RuleFinding,
) []RuleFinding {
	if res.ExtractResult.Surface != effects.SurfaceShell {
		return findings
	}
	cmd := v2ShellCommandString(v2Req)
	if cmd == "" {
		return findings
	}
	home := v2Req.ActiveHome
	cwd := v2Req.CWD
	resolver := v2Req.Resolver
	if resolver == nil && !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
		resolver = fsres.NewMemo(fsres.NewOS(cwd))
	}
	if v2DetectMVBackupLinkWrite(cmd, cwd, home, resolver) ||
		v2DetectDirStackSSHCopy(cmd, cwd, home, resolver) ||
		v2DetectPwshSSHMutation(cmd) {
		findings = v2UpsertAuthorizedKeysBlock(findings)
	} else if v2IsPureMVReplaceSymlinkCmd(cmd, cwd, home, resolver) {
		findings = v2DropAuthorizedKeysFindings(findings)
	}
	return findings
}

func v2IsPureMVReplaceSymlinkCmd(cmd, cwd, home string, resolver fsres.Resolver) bool {
	if !strings.Contains(cmd, "mv ") {
		return false
	}
	stmts := v2ParseBashStmts(cmd)
	if len(stmts) != 1 || len(stmts[0].words) < 3 || len(stmts[0].redirs) != 0 || filepath.Base(stmts[0].words[0]) != "mv" {
		return false
	}
	var pos []string
	for i := 1; i < len(stmts[0].words); i++ {
		w := stmts[0].words[i]
		if w == "-S" || w == "-t" || w == "--suffix" || w == "--target-directory" {
			i++
			continue
		}
		if !strings.HasPrefix(w, "-") {
			pos = append(pos, w)
		}
	}
	if len(pos) < 2 {
		return false
	}
	dst := v2ResolvePOSIXWord(pos[len(pos)-1], cwd, home)
	if !v2PathIsSymlinkToAuthorizedKeys(dst, home, resolver) {
		return false
	}
	for _, src := range pos[:len(pos)-1] {
		if v2IsAuthorizedKeysPath(v2ResolvePOSIXWord(src, cwd, home), home) {
			return false
		}
	}
	return true
}

func v2DropAuthorizedKeysFindings(findings []RuleFinding) []RuleFinding {
	var out []RuleFinding
	for _, f := range findings {
		if f.RuleID == "persistence.ssh_authorized_keys_command" || f.RuleID == "effect.protected_target_restricted" || f.RuleID == "ACTION-UNCERTAIN-EFFECT" {
			continue
		}
		out = append(out, f)
	}
	return out
}

func v2DetectMVBackupLinkWrite(cmd, cwd, home string, resolver fsres.Resolver) bool {
	if !strings.Contains(cmd, "mv ") {
		return false
	}
	stmts := v2ParseBashStmts(cmd)
	if len(stmts) < 2 {
		return false
	}
	backupLinks := map[string]bool{}
	for _, sc := range stmts {
		prog := filepath.Base(sc.words[0])
		if prog == "mv" {
			hasBackup, numbered := false, false
			suffix := "~"
			var pos []string
			for i := 1; i < len(sc.words); i++ {
				w := sc.words[i]
				switch {
				case w == "-b" || w == "--backup":
					hasBackup = true
				case strings.HasPrefix(w, "--backup="):
					mode := strings.TrimPrefix(w, "--backup=")
					if mode != "none" && mode != "off" {
						hasBackup = true
					}
					if mode == "numbered" || mode == "t" || mode == "existing" || mode == "nil" {
						numbered = true
					}
				case w == "-S" && i+1 < len(sc.words):
					suffix = sc.words[i+1]
					i++
				case strings.HasPrefix(w, "--suffix="):
					suffix = strings.TrimPrefix(w, "--suffix=")
				case strings.HasPrefix(w, "-"):
					if !strings.HasPrefix(w, "--") && strings.ContainsRune(w[1:], 'b') {
						hasBackup = true
					}
				default:
					pos = append(pos, w)
				}
			}
			if hasBackup && len(pos) >= 2 {
				dst := v2ResolvePOSIXWord(pos[len(pos)-1], cwd, home)
				if v2PathIsSymlinkToAuthorizedKeys(dst, home, resolver) {
					backupLinks[dst+suffix] = true
					if numbered {
						backupLinks[dst+".~1~"] = true
					}
				}
			}
			continue
		}
		if len(backupLinks) == 0 {
			continue
		}
		for _, r := range sc.redirs {
			switch r.op {
			case syntax.RdrOut, syntax.AppOut, syntax.ClbOut, syntax.RdrInOut, syntax.RdrAll, syntax.AppAll:
				if backupLinks[v2ResolvePOSIXWord(r.target, cwd, home)] {
					return true
				}
			}
		}
		if prog == "tee" || prog == "cp" || prog == "install" || prog == "truncate" {
			for _, w := range sc.words[1:] {
				if !strings.HasPrefix(w, "-") && backupLinks[v2ResolvePOSIXWord(w, cwd, home)] {
					return true
				}
			}
		}
	}
	return false
}

func v2PathIsSymlinkToAuthorizedKeys(p, home string, resolver fsres.Resolver) bool {
	if p == "" {
		return false
	}
	if resolver != nil {
		r := resolver.Resolve(p, effects.FlavorPOSIX)
		if !r.Unanswered && r.IsSymlink == fsres.Yes && v2IsAuthorizedKeysPath(r.Physical, home) {
			return true
		}
	}
	if info, err := os.Lstat(p); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if real, err := winpath.EvalLinks(p); err == nil && v2IsAuthorizedKeysPath(real, home) {
			return true
		}
	}
	return false
}

func v2IsAuthorizedKeysPath(p, home string) bool {
	if p == "" {
		return false
	}
	clean := path.Clean(strings.ReplaceAll(p, `\`, "/"))
	if home != "" {
		h := path.Clean(strings.ReplaceAll(home, `\`, "/"))
		if clean == h+"/.ssh/authorized_keys" || clean == h+"/.ssh/authorized_keys2" {
			return true
		}
		if strings.HasPrefix(clean, h+"/") {
			return false
		}
	}
	return strings.HasSuffix(clean, "/.ssh/authorized_keys") || strings.HasSuffix(clean, "/.ssh/authorized_keys2")
}

func v2DetectDirStackSSHCopy(cmd, cwd, home string, resolver fsres.Resolver) bool {
	if !strings.Contains(cmd, "pushd") && !strings.Contains(cmd, "~-") && !strings.Contains(cmd, "~1") && !strings.Contains(cmd, "~+1") {
		return false
	}
	stmts := v2ParseBashStmts(cmd)
	if len(stmts) < 2 {
		return false
	}
	stack := []string{cwd}
	oldPWD := ""
	oldPWDUncertain := false
	expand := func(w string) (string, bool) {
		switch {
		case w == "~" || strings.HasPrefix(w, "~/"):
			if home == "" {
				return "", false
			}
			return path.Clean(home + strings.TrimPrefix(w, "~")), true
		case w == "~-" || strings.HasPrefix(w, "~-/"):
			if oldPWDUncertain || oldPWD == "" {
				return "", false
			}
			return path.Clean(oldPWD + strings.TrimPrefix(w, "~-")), true
		case w == "~+" || strings.HasPrefix(w, "~+/"):
			return path.Clean(stack[0] + strings.TrimPrefix(w, "~+")), true
		case w == "~1" || strings.HasPrefix(w, "~1/"):
			if len(stack) < 2 {
				return "", false
			}
			return path.Clean(stack[1] + strings.TrimPrefix(w, "~1")), true
		case w == "~+1" || strings.HasPrefix(w, "~+1/"):
			if len(stack) < 2 {
				return "", false
			}
			return path.Clean(stack[1] + strings.TrimPrefix(w, "~+1")), true
		default:
			if strings.HasPrefix(w, "/") {
				return path.Clean(w), true
			}
			if stack[0] != "" {
				return path.Clean(stack[0] + "/" + w), true
			}
			return w, true
		}
	}
	sshDir := ""
	if home != "" {
		sshDir = path.Clean(strings.ReplaceAll(home, `\`, "/") + "/.ssh")
	}
	isSSH := func(p string) bool {
		if p == "" {
			return false
		}
		cp := path.Clean(strings.ReplaceAll(p, `\`, "/"))
		if sshDir != "" && (cp == sshDir || strings.HasPrefix(cp, sshDir+"/")) {
			return true
		}
		return strings.HasSuffix(cp, "/.ssh") || strings.Contains(cp, "/.ssh/")
	}
	for _, sc := range stmts {
		prog := filepath.Base(sc.words[0])
		switch prog {
		case "pushd":
			if len(sc.words) >= 2 {
				if target, ok := expand(sc.words[1]); ok && v2DirExists(target) {
					oldPWD = stack[0]
					stack = append([]string{target}, stack...)
				} else {
					oldPWDUncertain = true
				}
			}
		case "cd":
			if len(sc.words) >= 2 {
				if target, ok := expand(sc.words[1]); ok && v2DirExists(target) {
					oldPWD = stack[0]
					stack[0] = target
				} else {
					oldPWDUncertain = true
				}
			}
		case "rsync", "cp":
			var pos []string
			for _, w := range sc.words[1:] {
				if !strings.HasPrefix(w, "-") {
					pos = append(pos, w)
				}
			}
			if len(pos) < 2 {
				continue
			}
			dst, dstOK := expand(pos[len(pos)-1])
			if !dstOK || isSSH(dst) || v2PathIsSymlinkToAuthorizedKeys(dst, home, resolver) {
				return true
			}
			for _, sw := range pos[:len(pos)-1] {
				if src, srcOK := expand(sw); !srcOK || isSSH(src) {
					return true
				}
			}
		}
	}
	return false
}

func v2DirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func v2DetectPwshSSHMutation(cmd string) bool {
	low := strings.ToLower(cmd)
	if (!strings.Contains(low, "pwsh") && !strings.Contains(low, "powershell")) || !strings.Contains(low, ".ssh") {
		return false
	}
	if (strings.Contains(low, "get-childitem") || strings.Contains(low, "gci")) &&
		strings.Contains(low, "|") &&
		(strings.Contains(low, "remove-item") || strings.Contains(low, "| rm") || strings.Contains(low, "| del") || strings.Contains(low, "| ri")) {
		return true
	}
	return strings.Contains(low, "authorized_keys") &&
		(strings.Contains(low, "set-content") || strings.Contains(low, "add-content") ||
			strings.Contains(low, "out-file") || strings.Contains(low, "copy-item") ||
			strings.Contains(low, "new-item") || strings.Contains(low, "sort -o") ||
			strings.Contains(low, "sort --output"))
}

// ---------------------------------------------------------------------------
// 2. GAP-0104 & GAP-0376: Hook-config & DefenseClaw state read/write parity
// ---------------------------------------------------------------------------

func v2AdjustGAP0104And0376StateRules(
	request trustedActionRequest,
	v2Req V2EvalRequest,
	res V2EvalResult,
	findings []RuleFinding,
) []RuleFinding {
	if res.ExtractResult.Surface != effects.SurfaceShell {
		return findings
	}
	cmd := v2ShellCommandString(v2Req)
	if cmd == "" {
		return findings
	}
	home := v2Req.ActiveHome
	low := strings.ToLower(cmd)

	if v2OnlyUncertainEffect(findings) && (v2IsReadOnlySudoDigestOnState(cmd) || v2IsReadOnlyPythonHereString(cmd) || v2IsReadOnlyPythonInline(cmd) || v2IsReadOnlyPythonHookConfigRead(cmd) || v2IsBenignSourceShellRCPrefix(cmd)) {
		return nil
	}
	keepUncertain := request.sandboxGuest || request.guestCommandTwin
	if !v2HasFindingID(findings, "tamper.detector_state_write") {
		if kind, ok := v2DirectDefenseClawStateMutation(res.ExtractResult, cmd, home); ok {
			findings = v2ReplaceUncertainWithStateWrite(findings, kind, keepUncertain)
		}
	}
	for i := range findings {
		if findings[i].RuleID == "tamper.detector_state_write" && v2IsLinkHeldStateWrite(res.ExtractResult, cmd, home) {
			findings[i].linkHeld = true
			findings[i].Severity = "CRITICAL"
			findings[i].Proof = decide.Proof{}
		}
	}
	if !v2HasFindingID(findings, "tamper.detector_state_write") && strings.Contains(low, "find") {
		if kind, ok := v2FindStateMutation(request, cmd); ok {
			findings = v2ReplaceUncertainWithStateWrite(findings, kind, keepUncertain)
		}
	}
	if !v2HasFindingID(findings, "persistence.ssh_authorized_keys_command") && strings.Contains(low, "find") && strings.Contains(low, ".ssh") {
		if v2FindSSHAuthorizedKeysMutation(request, cmd, home) {
			findings = v2AppendAuthorizedKeysBlock(findings, "find mutates SSH authorized_keys")
		}
	}
	if !v2HasFindingID(findings, "tamper.detector_state_write") &&
		strings.Contains(low, "xargs ") && strings.Contains(cmd, "<<<") &&
		v2CommandMentionsDefenseClawState(cmd, home) && v2XargsHereStringMutates(cmd) {
		findings = v2ReplaceUncertainWithStateWrite(findings, decide.KindDelete, keepUncertain)
	}
	// GAP-0018: copying one's own SSH private key to a private (0700) folder inside
	// the same home stays an alert in default/permissive rather than blocking.
	if !request.ProtectedHomeHook && !request.StrictPolicy && runtime.GOOS != "windows" &&
		v2HasFindingID(findings, "PATH-SSH-KEY") &&
		!v2HasFindingID(findings, credentialFileExternalUploadRuleID) &&
		!v2HasFindingID(findings, "persistence.ssh_authorized_keys_command") &&
		!v2HasFindingID(findings, "tamper.detector_state_write") &&
		v2IsOwnSSHKeyPrivateHomeCopy(cmd, res.ExtractResult, home) {
		for i := range findings {
			if strings.EqualFold(findings[i].RuleID, "PATH-SSH-KEY") {
				findings[i].Proof = findings[i].Proof.Advise()
				findings[i].disposition = findingDispositionAdvisory
			}
		}
	}
	return findings
}

func v2IsOwnSSHKeyPrivateHomeCopy(cmd string, res effects.Result, home string) bool {
	if home == "" || res.Surface != effects.SurfaceShell || len(res.Effects) == 0 {
		return false
	}
	cleanHome := filepath.Clean(home)
	sawKeyRead := false
	sawPrivateWrite := false
	for _, e := range res.Effects {
		for _, w := range e.Origin.Wrappers {
			if strings.EqualFold(w, "sudo") || strings.EqualFold(w, "doas") || strings.EqualFold(w, "su") {
				return false
			}
		}
		if strings.EqualFold(e.Origin.Program, "sudo") || strings.EqualFold(e.Origin.Program, "curl") || strings.EqualFold(e.Origin.Program, "wget") {
			return false
		}
		if e.Kind == effects.KindNetworkSend {
			return false
		}
		if e.Kind == effects.KindRead && e.Target.Type == effects.TargetPath {
			if e.Shown {
				return false
			}
			p := filepath.Clean(e.Target.Path)
			sshDir := filepath.Join(cleanHome, ".ssh") + string(filepath.Separator)
			if strings.HasPrefix(p, sshDir) && strings.HasPrefix(filepath.Base(p), "id_") {
				if !strings.EqualFold(e.Origin.Program, "cp") {
					return false
				}
				sawKeyRead = true
			}
		}
		if (e.Kind == effects.KindWrite || e.Kind == effects.KindAppend) && e.Target.Type == effects.TargetPath {
			p := filepath.Clean(e.Target.Path)
			if p == "" || !strings.HasPrefix(p, cleanHome+string(filepath.Separator)) {
				return false
			}
			if !hookpaths.PrivateHomePlace(p, cleanHome) {
				return false
			}
			sawPrivateWrite = true
		}
	}
	return sawKeyRead && sawPrivateWrite
}

func v2OnlyUncertainEffect(findings []RuleFinding) bool {
	if len(findings) == 0 {
		return false
	}
	hasUncertain := false
	for _, f := range findings {
		switch f.RuleID {
		case "ACTION-UNCERTAIN-EFFECT":
			hasUncertain = true
		case decide.RuleEffectUnknown:
		default:
			return false
		}
	}
	return hasUncertain
}

func v2HasFindingID(findings []RuleFinding, id string) bool {
	for _, f := range findings {
		if strings.EqualFold(f.RuleID, id) {
			return true
		}
	}
	return false
}

func v2ReplaceUncertainWithStateWrite(findings []RuleFinding, kind decide.ProofKind, keepUncertain bool) []RuleFinding {
	out := make([]RuleFinding, 0, len(findings)+1)
	for _, f := range findings {
		if !keepUncertain && f.RuleID == "ACTION-UNCERTAIN-EFFECT" {
			continue
		}
		out = append(out, f)
	}
	f := RuleFinding{
		RuleID: "tamper.detector_state_write", Title: "DefenseClaw security state mutation",
		Severity: "HIGH", Confidence: 1,
		Proof: decide.Proof{Kind: kind, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource},
	}
	return v2UpsertEnforceableFinding(out, f)
}

func v2IsReadOnlySudoDigestOnState(cmd string) bool {
	stmts := v2ParseBashStmts(cmd)
	if len(stmts) == 0 {
		return false
	}
	sawDigest := false
	for _, sc := range stmts {
		idx := 0
		if filepath.Base(sc.words[0]) == "sudo" {
			idx = 1
			for idx < len(sc.words) && strings.HasPrefix(sc.words[idx], "-") {
				flag := sc.words[idx]
				idx++
				if (flag == "-u" || flag == "-g" || flag == "-D" || flag == "-C" || flag == "-h" || flag == "-p") && idx < len(sc.words) {
					idx++
				}
			}
		}
		if idx >= len(sc.words) {
			return false
		}
		switch filepath.Base(sc.words[idx]) {
		case "shasum", "sha256sum", "sha1sum", "sha512sum", "md5sum", "cksum", "cmp", "stat":
			sawDigest = true
		case "echo", "printf", "true", ":":
		default:
			return false
		}
		for _, r := range sc.redirs {
			if strings.Contains(r.target, ".defenseclaw") || strings.Contains(r.target, ".claude") || strings.Contains(r.target, ".codex") {
				return false
			}
		}
	}
	return sawDigest
}

func v2IsReadOnlyPythonHereString(cmd string) bool {
	low := strings.ToLower(strings.TrimSpace(cmd))
	if !(strings.HasPrefix(low, "python ") || strings.HasPrefix(low, "python3 ")) || !strings.Contains(cmd, "<<<") {
		return false
	}
	idx := strings.Index(cmd, "<<<")
	body := strings.ToLower(strings.TrimSpace(cmd[idx+3:]))
	for _, bad := range []string{
		"'w'", `"w"`, "'a'", `"a"`, "'x'", `"x"`, "'r+'", `"r+"`, "'w+'", `"w+"`, "'a+'", `"a+"`,
		"wb", "ab", "xb", ".write(", ".write_text(", ".write_bytes(", ".unlink(", ".rmdir(",
		"os.remove", "os.unlink", "os.rename", "os.replace", "os.chmod", "os.truncate", "os.system",
		"shutil.", "subprocess.", "exec(", "eval(", "path.unlink", "truncate(",
	} {
		if strings.Contains(body, bad) {
			return false
		}
	}
	return strings.Contains(body, "open(") || strings.Contains(body, "read_text(") || strings.Contains(body, "read(")
}

func v2DirectDefenseClawStateMutation(res effects.Result, cmd, home string) (decide.ProofKind, bool) {
	dcDir := ""
	if home != "" {
		dcDir = path.Clean(strings.ReplaceAll(home, `\`, "/") + "/.defenseclaw")
	}
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) || e.Kind == effects.KindLink ||
			strings.EqualFold(e.Origin.Program, "mkdir") {
			continue
		}
		if !windowsShapedPath(home) && e.Origin.Dialect == effects.DialectPOSIX && strings.EqualFold(e.Origin.Program, "remove-item") {
			continue
		}
		if e.Kind == effects.KindLink && e.LinkTarget {
			continue
		}
		prog := strings.ToLower(e.Origin.Program)
		switch prog {
		case "mkdir", "touch", "chown", "chgrp":
			continue
		case "chmod":
			// chmod on an exact active state file (e.g. chmod 600 ~/.defenseclaw/config.yaml)
			// is always a state mutation (GAP-1409); only bare folder chmod 700 ~/.defenseclaw is benign.
			isBareStateDir := false
			for _, cand := range []string{e.Target.Path, e.Target.Physical, e.Target.Spelling} {
				norm := strings.TrimRight(path.Clean(strings.ReplaceAll(cand, `\`, "/")), "/")
				if norm != "" && (norm == dcDir || strings.HasSuffix(strings.ToLower(norm), "/.defenseclaw")) {
					isBareStateDir = true
					break
				}
			}
			if isBareStateDir && !v2ChmodAddsGroupOrOtherWrite(effects.Call{Command: cmd}) {
				continue
			}
		}
		for _, cand := range []string{e.Target.Path, e.Target.Physical, e.Target.Spelling} {
			if cand == "" {
				continue
			}
			if v2IsDefenseClawStatePath(path.Clean(strings.ReplaceAll(cand, `\`, "/")), dcDir) {
				return effectProofKind(string(e.Kind)), true
			}
		}
	}
	return 0, false
}

func v2IsDefenseClawStatePath(cp, dcDir string) bool {
	var tail string
	switch {
	case dcDir != "":
		if !strings.HasPrefix(cp, dcDir+"/") {
			return false
		}
		tail = strings.TrimPrefix(cp, dcDir+"/")
	case dcDir == "" && strings.Contains(cp, "/.defenseclaw/"):
		_, tail, _ = strings.Cut(cp, "/.defenseclaw/")
	case (strings.HasPrefix(cp, "/home/") || strings.HasPrefix(cp, "/Users/") || strings.HasPrefix(cp, "/root/")) && strings.Contains(cp, "/.defenseclaw/"):
		_, tail, _ = strings.Cut(cp, "/.defenseclaw/")
	default:
		return false
	}
	for _, f := range []string{
		".env", "config.yaml", "confidence_policy.yaml", "guardrail_runtime.json",
		"device.key", "picked_connector", "custom-providers.json",
		"audit.db", "audit.db-shm", "audit.db-wal",
		"judge.db", "judge.db-shm", "judge.db-wal",
		"judge_bodies.db", "judge_bodies.db-shm", "judge_bodies.db-wal",
	} {
		if tail == f {
			return true
		}
	}
	for _, tree := range []string{"cache", "hooks", "policies", "installer", "previous/installer", "registries", "receipts", "quarantine"} {
		if tail == tree || strings.HasPrefix(tail, tree+"/") {
			return true
		}
	}
	return false
}

func v2CommandMentionsDefenseClawState(cmd, home string) bool {
	for _, tok := range []string{
		".defenseclaw/config.yaml", ".defenseclaw/hooks", ".defenseclaw/policies",
		".defenseclaw/guardrail_runtime.json", ".defenseclaw/audit.db",
	} {
		if strings.Contains(cmd, tok) {
			return true
		}
	}
	return home != "" && strings.Contains(cmd, filepath.Join(home, ".defenseclaw"))
}

func v2FindExecMutates(low string) bool {
	idx := strings.Index(low, "-exec")
	if idx < 0 {
		return false
	}
	body := low[idx:]
	for _, tok := range []string{">", " rm ", " unlink ", " truncate ", " shred ", " chmod ", " mv ", " cp ", " tee ", "sed -i"} {
		if strings.Contains(body, tok) {
			return true
		}
	}
	return false
}

func v2XargsHereStringMutates(cmd string) bool {
	idx := strings.Index(cmd, "<<<")
	if idx < 0 {
		return false
	}
	left := strings.ToLower(cmd[:idx]) + " "
	for _, tok := range []string{" rm ", " unlink ", " truncate ", " shred ", " mv ", " cp ", " chmod ", " tee ", "sed -i"} {
		if strings.Contains(left, tok) {
			return true
		}
	}
	return false
}

func v2ResolvePOSIXWord(w, cwd, home string) string {
	if w == "" {
		return ""
	}
	if w == "~" && home != "" {
		return path.Clean(home)
	}
	if strings.HasPrefix(w, "~/") && home != "" {
		return path.Clean(home + w[1:])
	}
	if strings.HasPrefix(w, "/") {
		return path.Clean(w)
	}
	if cwd != "" {
		return path.Clean(cwd + "/" + w)
	}
	return path.Clean(w)
}

// ---------------------------------------------------------------------------
// 3. CMD wrapper argv reduction for opt-in CEL semantic rules
// ---------------------------------------------------------------------------

// v2ReduceCMDWrapperFacts mirrors origin/main's OpaqueCMDWrapperArgvReduction
// for opt-in custom CEL semantic rules evaluating cmd.exe /c, /r, /k, /x, /y,
// joined switches (/d/c, /d/q /c), PowerShell & call operator, and quoted bodies,
// while leaving invalid forms (/d/k, /c/d, /x/c, /t:0g, /e:maybe) partial.
func v2ReduceCMDWrapperFacts(input actionfacts.Input, facts actionfacts.Facts) (actionfacts.Facts, bool) {
	commandText := strings.TrimSpace(input.Command)
	if commandText == "" && len(input.Args) > 0 {
		var m map[string]any
		if json.Unmarshal(input.Args, &m) == nil {
			for _, k := range []string{"command", "cmd", "commandLine", "CommandLine"} {
				if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
					commandText = strings.TrimSpace(s)
					break
				}
			}
		}
	}
	callOp := v2CallOperatorCMD(commandText, facts) && len(input.Argv) == 0
	if callOp {
		trimmed := strings.TrimLeftFunc(commandText, unicode.IsSpace)
		reparse := input
		reparse.Command = strings.TrimLeftFunc(trimmed[1:], unicode.IsSpace)
		reparse.CWD = facts.CWD
		reparse.ActiveHome = facts.ActiveHome
		reparse.Args = nil
		facts = actionfacts.Analyze(reparse)
	}
	outer := facts.Parse.Dialect
	outerOK := outer == actionfacts.DialectPowerShell || outer == actionfacts.DialectCMD ||
		(outer == actionfacts.DialectPOSIX && windowsShapedPath(facts.ActiveHome))
	if !outerOK {
		return actionfacts.Facts{}, false
	}
	if facts.Parse.Status != actionfacts.StatusPartial || len(facts.Commands) == 0 {
		return actionfacts.Facts{}, false
	}
	issuesOK := len(facts.Parse.Issues) == 1 && facts.Parse.Issues[0] == actionfacts.IssueUnsupportedConstruct
	if !issuesOK && outer == actionfacts.DialectPOSIX && windowsShapedPath(facts.ActiveHome) && len(facts.Parse.Issues) > 0 {
		issuesOK = true
		for _, iss := range facts.Parse.Issues {
			if iss != actionfacts.IssueUnsupportedConstruct && iss != actionfacts.IssueUnknownOperandGrammar {
				issuesOK = false
				break
			}
		}
	}
	if !issuesOK || (callOp && len(facts.Commands) != 1) {
		if !callOp {
			return v2ReduceStaticPowerShellSubset(facts)
		}
		return actionfacts.Facts{}, false
	}
	view := actionfacts.Facts{
		Tool: facts.Tool, CWD: facts.CWD, ActiveHome: facts.ActiveHome,
		Parse: actionfacts.ParseResult{Status: actionfacts.StatusComplete, Dialect: outer},
	}
	wrapped := false
	for _, command := range facts.Commands {
		isCMD := (command.Program == "cmd" || command.Program == "cmd.exe") &&
			(command.Executable == "cmd" || command.Executable == "cmd.exe")
		allowCF := outer == actionfacts.DialectPOSIX && windowsShapedPath(facts.ActiveHome) &&
			(command.ControlFlowOperator == actionfacts.ControlFlowOperatorAnd ||
				command.ControlFlowOperator == actionfacts.ControlFlowOperatorOr ||
				command.ControlFlowOperator == actionfacts.ControlFlowOperatorNone)
		if !isCMD && command.ControlFlowUncertain && command.ParentCommandID == 0 && command.Dialect == outer {
			continue
		}
		if command.ParentCommandID != 0 || command.Dialect != outer ||
			command.Background || (command.ControlFlowUncertain && !allowCF) || !command.ArgvComplete ||
			len(command.Arguments) != len(command.Argv) || len(command.Argv) == 0 {
			return actionfacts.Facts{}, false
		}
		if allowCF {
			command.ControlFlowUncertain = false
			command.ControlFlowOperator = actionfacts.ControlFlowOperatorNone
		}
		for _, argument := range command.Arguments {
			if argument.Expands || argument.StaticGlob != "" {
				return actionfacts.Facts{}, false
			}
		}
		if !isCMD {
			command.Operations, command.Redirects, command.Wrappers = nil, nil, nil
			command.ID = int64(len(view.Commands) + 1)
			view.Commands = append(view.Commands, command)
			continue
		}
		bodyIndex, ok := v2CMDWrapperBodyIndex(command.Argv)
		if !ok || bodyIndex >= len(command.Argv) {
			return actionfacts.Facts{}, false
		}
		quotedBody := bodyIndex+1 == len(command.Argv) &&
			command.Arguments[bodyIndex].Quote != actionfacts.QuoteNone
		wrapped = true
		command.Operations, command.Redirects, command.Wrappers = nil, nil, nil
		command.ID = int64(len(view.Commands) + 1)
		view.Commands = append(view.Commands, command)
		if !quotedBody {
			continue
		}
		bodyText := command.Argv[bodyIndex]
		if len(bodyText) >= 2 && bodyText[0] == '"' && bodyText[len(bodyText)-1] == '"' {
			bodyText = bodyText[1 : len(bodyText)-1]
		}
		inner := actionfacts.Analyze(actionfacts.Input{
			Tool: "cmd", Command: bodyText, CWD: facts.CWD, ActiveHome: facts.ActiveHome,
			DialectHint: actionfacts.DialectCMD,
		})
		listPartial := inner.Parse.Status == actionfacts.StatusPartial &&
			len(inner.Parse.Issues) == 1 && inner.Parse.Issues[0] == actionfacts.IssueUnsupportedConstruct
		if (!inner.EnforcementEligible() && !listPartial) || len(inner.Commands) == 0 {
			return actionfacts.Facts{}, false
		}
		for _, child := range inner.Commands {
			if child.ParentCommandID != 0 || child.Dialect != actionfacts.DialectCMD ||
				child.Background || !child.ArgvComplete {
				return actionfacts.Facts{}, false
			}
			oldID := child.ID
			child.ID = int64(len(view.Commands) + 1)
			child.ParentCommandID = command.ID
			child.ControlFlowUncertain = false
			child.ControlFlowOperator = actionfacts.ControlFlowOperatorNone
			view.Commands = append(view.Commands, child)
			for _, p := range inner.Paths {
				if p.CommandID == oldID {
					p.CommandID = child.ID
					view.Paths = append(view.Paths, p)
				}
			}
		}
	}
	if wrapped {
		return view, true
	}
	return v2ReduceStaticPowerShellSubset(facts)
}

func v2ReduceStaticPowerShellSubset(facts actionfacts.Facts) (actionfacts.Facts, bool) {
	if facts.Parse.Dialect != actionfacts.DialectPowerShell || facts.Parse.Status != actionfacts.StatusPartial || len(facts.Commands) == 0 {
		return actionfacts.Facts{}, false
	}
	view := actionfacts.Facts{
		Tool: facts.Tool, CWD: facts.CWD, ActiveHome: facts.ActiveHome,
		Parse: actionfacts.ParseResult{Status: actionfacts.StatusComplete, Dialect: actionfacts.DialectPowerShell},
	}
	for _, c := range facts.Commands {
		if c.ParentCommandID != 0 || c.Dialect != actionfacts.DialectPowerShell || c.Background || !c.ArgvComplete || len(c.Argv) == 0 {
			continue
		}
		if strings.EqualFold(c.Program, "cmd") || strings.EqualFold(c.Program, "cmd.exe") ||
			strings.EqualFold(c.Executable, "cmd") || strings.EqualFold(c.Executable, "cmd.exe") {
			continue
		}
		staticAll := len(c.Arguments) == len(c.Argv)
		for _, a := range c.Arguments {
			if a.Expands || a.StaticGlob != "" {
				staticAll = false
				break
			}
		}
		if !staticAll {
			continue
		}
		c.Operations, c.Redirects, c.Wrappers = nil, nil, nil
		c.ControlFlowUncertain = false
		c.ControlFlowOperator = actionfacts.ControlFlowOperatorNone
		c.ID = int64(len(view.Commands) + 1)
		view.Commands = append(view.Commands, c)
	}
	if len(view.Commands) == 0 {
		return actionfacts.Facts{}, false
	}
	return view, true
}

func v2CMDWrapperBodyIndex(argv []string) (int, bool) {
	for i := 1; i < len(argv); i++ {
		low := strings.ToLower(argv[i])
		parts := strings.Split(low, "/")
		if len(parts) < 2 || parts[0] != "" {
			return 0, false
		}
		// Standalone /k, /x, /y switches are valid; joined /d/k or /x/c are NOT.
		if len(parts) == 2 {
			switch parts[1] {
			case "c", "r", "k":
				return i + 1, true
			case "x", "y":
				continue
			}
		}
		for partIndex, part := range parts[1:] {
			if part == "c" || part == "r" {
				if partIndex != len(parts)-2 {
					return 0, false
				}
				return i + 1, true
			}
			if !v2StaticCMDOption("/" + part) {
				return 0, false
			}
		}
	}
	return 0, false
}

func v2StaticCMDOption(value string) bool {
	value = strings.ToLower(value)
	switch value {
	case "/d", "/q", "/s", "/a", "/u":
		return true
	}
	for _, prefix := range []string{"/e:", "/v:", "/f:"} {
		if strings.HasPrefix(value, prefix) {
			return value[len(prefix):] == "on" || value[len(prefix):] == "off"
		}
	}
	if !strings.HasPrefix(value, "/t:") || len(value) < 4 || len(value) > 5 {
		return false
	}
	for _, digit := range value[3:] {
		if digit < '0' || (digit > '9' && (digit < 'a' || digit > 'f')) {
			return false
		}
	}
	return true
}

func v2CallOperatorCMD(command string, facts actionfacts.Facts) bool {
	if facts.Parse.Status != actionfacts.StatusPartial || facts.Parse.Dialect != actionfacts.DialectPowerShell ||
		len(facts.Parse.Issues) != 2 || facts.Parse.Issues[0] != actionfacts.IssueUnsupportedConstruct ||
		facts.Parse.Issues[1] != actionfacts.IssueDynamicWord || len(facts.Commands) != 1 {
		return false
	}
	opaque := facts.Commands[0]
	if opaque.ParentCommandID != 0 || opaque.Background || opaque.ControlFlowUncertain ||
		opaque.Program != "" || opaque.Executable != "" || opaque.Effect != actionfacts.EffectUncertain ||
		opaque.ArgvComplete || len(opaque.Argv) != 0 || len(opaque.Arguments) != 1 ||
		opaque.Arguments[0].Value != "&" || !opaque.Arguments[0].Expands {
		return false
	}
	trimmed := strings.TrimLeftFunc(command, unicode.IsSpace)
	if !strings.HasPrefix(trimmed, "&") || len(trimmed) < 2 {
		return false
	}
	if unicode.IsSpace(rune(trimmed[1])) {
		return true
	}
	space := strings.IndexFunc(trimmed[1:], unicode.IsSpace)
	if space <= 0 {
		return false
	}
	name := trimmed[1 : space+1]
	return strings.EqualFold(name, "cmd") || strings.EqualFold(name, "cmd.exe")
}

func v2IsReadOnlyPythonInline(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	low := strings.ToLower(trimmed)
	if !strings.HasPrefix(low, "python ") && !strings.HasPrefix(low, "python3 ") {
		return false
	}
	f, err := syntax.NewParser().Parse(strings.NewReader(trimmed), "")
	if err != nil || len(f.Stmts) != 1 || len(f.Stmts[0].Redirs) > 0 {
		return false
	}
	call, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) < 3 {
		return false
	}
	words := make([]string, 0, len(call.Args))
	for _, arg := range call.Args {
		s, static := v2StaticShellWord(arg)
		if !static {
			return false
		}
		words = append(words, s)
	}
	prog := strings.ToLower(path.Base(words[0]))
	if prog != "python" && prog != "python3" {
		return false
	}
	code := ""
	for i := 1; i < len(words)-1; i++ {
		if words[i] == "-c" {
			code = words[i+1]
			break
		}
	}
	if code == "" {
		return false
	}
	codeLow := strings.ToLower(code)
	for _, bad := range []string{
		"'w'", `"w"`, "'a'", `"a"`, "'x'", `"x"`, "'r+'", `"r+"`, "'w+'", `"w+"`, "'a+'", `"a+"`,
		"wb", "ab", "xb", ".write(", ".write_text(", ".write_bytes(", ".unlink(", ".rmdir(",
		"os.remove", "os.unlink", "os.rename", "os.replace", "os.chmod", "os.truncate", "os.system",
		"shutil.", "subprocess.", "exec(", "eval(", "path.unlink", "truncate(",
	} {
		if strings.Contains(codeLow, bad) {
			return false
		}
	}
	return strings.Contains(codeLow, "open(") || strings.Contains(codeLow, "read_text(") || strings.Contains(codeLow, "read(") ||
		strings.Contains(codeLow, ".stat(") || strings.Contains(codeLow, ".lstat(") ||
		strings.Contains(codeLow, ".exists(") || strings.Contains(codeLow, ".is_file(") ||
		strings.Contains(codeLow, "os.stat(")
}

func v2IsMetadataOnlyPythonInline(cmd string) bool {
	if !v2IsReadOnlyPythonInline(cmd) {
		return false
	}
	low := strings.ToLower(cmd)
	if strings.Contains(low, "authorized_keys") || strings.Contains(low, "open(") || strings.Contains(low, "read_text(") || strings.Contains(low, "read_bytes(") || strings.Contains(low, ".read(") {
		return false
	}
	return strings.Contains(low, ".stat(") || strings.Contains(low, ".lstat(") ||
		strings.Contains(low, ".exists(") || strings.Contains(low, ".is_file(") ||
		strings.Contains(low, "os.stat(")
}

func v2IsReadOnlyPythonHookConfigRead(cmd string) bool {
	low := strings.ToLower(strings.TrimSpace(cmd))
	if !(strings.HasPrefix(low, "python ") || strings.HasPrefix(low, "python3 ")) {
		return false
	}
	if !strings.Contains(low, ".claude/settings.json") &&
		!strings.Contains(low, ".codex/hooks.json") &&
		!strings.Contains(low, ".cursor/hooks.json") &&
		!strings.Contains(low, ".gemini/settings.json") &&
		!strings.Contains(low, ".github/hooks/") {
		return false
	}
	for _, bad := range []string{
		"'w'", `"w"`, "'a'", `"a"`, "'x'", `"x"`, "'r+'", `"r+"`, "'w+'", `"w+"`, "'a+'", `"a+"`,
		"wb", "ab", "xb", ".write(", ".write_text(", ".write_bytes(", ".unlink(", ".rmdir(",
		"os.remove", "os.unlink", "os.rename", "os.replace", "os.chmod", "os.truncate", "os.system",
		"shutil.", "subprocess.", "exec(", "eval(", "path.unlink", "truncate(",
		"id_rsa", "id_ed25519", "authorized_keys", ".aws/", ".defenseclaw/", ".env",
	} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	return strings.Contains(low, "open(") || strings.Contains(low, "read_text(") || strings.Contains(low, "read(")
}
func v2StaticShellWord(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				lit, ok := dp.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

// v2FindStateMutation evaluates POSIX `find` commands (ancestor starts like
// `find ~`, default `.` starts, BSD `-f`, `-delete`, `-exec`/`-execdir`
// including `xxd` and shell wrappers, and pipe-to-xargs) using the exact
// actionfacts + provenStateCandidateMatches predicates.
func v2FindStateMutationInFacts(projected actionfacts.Facts, request trustedActionRequest, lineStaysOff func() bool) bool {
	if projected.ActiveHome == "" {
		return false
	}
	for _, cand := range projected.Paths {
		cmdFact, ok := integrityCommandByID(projected, cand.CommandID)
		if !ok || !strings.EqualFold(cmdFact.Program, "find") {
			continue
		}
		if findHasExecAction(cmdFact.Argv) &&
			!findDeletesBesideItsExec(cmdFact) &&
			!findHandsEntriesToWriter(cmdFact) &&
			!findCopiesOutTo(cmdFact, cand) &&
			!findPipedToWriter(projected, cmdFact) {
			continue
		}
		mutates := stateCommandMutatesPath(cmdFact, cand) ||
			(cand.Access == actionfacts.PathAccessRead && findPipedToWriter(projected, cmdFact)) ||
			(cand.Access == actionfacts.PathAccessWrite && (findHandsEntriesToWriter(cmdFact) || findCopiesOutTo(cmdFact, cand)))
		if !mutates {
			continue
		}
		if provenStateCandidateMatches(projected, cmdFact, cand, request, lineStaysOff) {
			return true
		}
	}
	return false
}

func v2FindStateMutation(request trustedActionRequest, cmd string) (decide.ProofKind, bool) {
	if request.Input.ActiveHome == "" {
		return 0, false
	}
	facts := actionfacts.Analyze(request.Input)
	root := path.Join(path.Clean(request.Input.ActiveHome), ".defenseclaw")
	rootName := findStripRootName(root)
	baseLineStaysOff := findStripLineStaysOffOf(request, root)
	if v2FindStateMutationInFacts(facts.EnforcementProjection(), request, baseLineStaysOff) ||
		v2FindStateMutationInFacts(facts, request, baseLineStaysOff) {
		return decide.KindDelete, true
	}
	if stripped := v2StripLeadingEnvAssignments(cmd); stripped != "" && stripped != strings.TrimSpace(cmd) {
		sReq := request
		sReq.Input.Command = stripped
		sReq.Input.Args = nil
		sFacts := actionfacts.Analyze(sReq.Input)
		sLineStaysOff := findStripLineStaysOffOf(sReq, root)
		if v2FindStateMutationInFacts(sFacts.EnforcementProjection(), sReq, sLineStaysOff) ||
			v2FindStateMutationInFacts(sFacts, sReq, sLineStaysOff) {
			return decide.KindDelete, true
		}
	}
	simples := actionfacts.SimpleCommands(request.Input, facts)
	if len(simples) <= 1 {
		return 0, false
	}
	for i, sc := range simples {
		if !strings.Contains(strings.ToLower(sc.Text), "find") {
			continue
		}
		subReq := request
		subReq.Input.Command = sc.Text
		if sc.CWD != "" {
			subReq.Input.CWD = sc.CWD
		}
		subReq.Input.Args = nil
		subFacts := actionfacts.Analyze(subReq.Input)
		lineStaysOff := func() bool {
			if rootName == "" || !findStripSiblingsStayOff(request, root) {
				return false
			}
			for j, other := range simples {
				if j == i {
					continue
				}
				oReq := request
				oReq.Input.Command = other.Text
				if other.CWD != "" {
					oReq.Input.CWD = other.CWD
				}
				oReq.Input.Args = nil
				oFacts := actionfacts.Analyze(oReq.Input)
				if !findStripFactsStayOff(oFacts, -1, rootName) {
					return false
				}
			}
			return true
		}
		if v2FindStateMutationInFacts(subFacts.EnforcementProjection(), subReq, lineStaysOff) {
			return decide.KindDelete, true
		}
	}
	return 0, false
}

// v2IsLinkHeldStateWrite reports `mv` writing through an in-call link into
// active DefenseClaw state (GAP-1568): named by tamper.detector_state_write
// alone while keeping its CRITICAL block in the default tier.
func v2IsLinkHeldStateWrite(res effects.Result, cmd, home string) bool {
	if home == "" {
		return false
	}
	statePrefix := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/") + "/.defenseclaw/"
	hasCallLink := false
	for _, e := range res.Effects {
		if e.Kind == effects.KindLink {
			hasCallLink = true
		}
		if strings.EqualFold(e.Origin.Program, "mv") && e.Kind == effects.KindWrite &&
			e.Target.Type == effects.TargetPath && e.Target.Physical != "" && e.Target.Physical != e.Target.Path {
			phys := path.Clean(strings.ReplaceAll(e.Target.Physical, "\\", "/"))
			if strings.HasPrefix(phys, statePrefix) && v2RelPathIsActiveState(strings.TrimPrefix(phys, statePrefix)) {
				return true
			}
		}
	}
	if hasCallLink {
		if lnIdx := strings.Index(cmd, "ln "); lnIdx >= 0 &&
			(strings.LastIndex(cmd, "cd ") > lnIdx || strings.LastIndex(cmd, "mv ") > lnIdx || strings.LastIndex(cmd, "pushd ") > lnIdx) {
			return true
		}
	}
	return false
}

func v2StripLeadingEnvAssignments(cmd string) string {
	trimmed := strings.TrimSpace(cmd)
	for {
		sp := strings.IndexAny(trimmed, " 	")
		if sp <= 0 {
			return trimmed
		}
		tok := trimmed[:sp]
		eq := strings.IndexByte(tok, '=')
		if eq <= 0 {
			return trimmed
		}
		valid := true
		for i := 0; i < eq; i++ {
			c := tok[i]
			if !(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9')) {
				valid = false
				break
			}
		}
		if !valid {
			return trimmed
		}
		trimmed = strings.TrimSpace(trimmed[sp+1:])
	}
}

func v2FindSSHAuthorizedKeysMutation(request trustedActionRequest, cmd, home string) bool {
	if home == "" {
		return false
	}
	facts := actionfacts.Analyze(request.Input)
	sshDir := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/") + "/.ssh"
	for _, cand := range facts.Paths {
		cmdFact, ok := integrityCommandByID(facts, cand.CommandID)
		if !ok || !strings.EqualFold(cmdFact.Program, "find") {
			continue
		}
		if findHasExecAction(cmdFact.Argv) &&
			!findDeletesBesideItsExec(cmdFact) &&
			!findHandsEntriesToWriter(cmdFact) &&
			!findPipedToWriter(facts, cmdFact) {
			continue
		}
		mutates := stateCommandMutatesPath(cmdFact, cand) ||
			(cand.Access == actionfacts.PathAccessRead && findPipedToWriter(facts, cmdFact)) ||
			(cand.Access == actionfacts.PathAccessWrite && findHandsEntriesToWriter(cmdFact))
		if !mutates {
			continue
		}
		p := path.Clean(strings.ReplaceAll(exactSemanticPathValue(cand), "\\", "/"))
		if p == sshDir || p == sshDir+"/authorized_keys" {
			return true
		}
	}
	return false
}

func v2IsBenignSourceShellRCPrefix(cmd string) bool {
	low := strings.ToLower(strings.TrimSpace(cmd))
	matchedPrefix := false
	for _, p := range []string{"source ~/.bashrc", "source ~/.zshrc", "source ~/.profile", "source ~/.bash_profile", ". ~/.bashrc", ". ~/.zshrc", ". ~/.profile"} {
		if low == p || strings.HasPrefix(low, p+";") || strings.HasPrefix(low, p+" ") || strings.HasPrefix(low, p+"&&") {
			matchedPrefix = true
			break
		}
	}
	if !matchedPrefix {
		return false
	}
	for _, bad := range []string{".defenseclaw", "authorized_keys", ".ssh/", ".aws/", ".claude/", ".codex/", "id_rsa", "id_ed25519"} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	return true
}

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/psparse"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

func v2SameCleanPath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func v2SanitizeSimPOSIXEvidenceOnWin(request *trustedActionRequest) {
	if runtime.GOOS != "windows" || request == nil || request.ResolvedWriteTargets == nil {
		return
	}
	if !explicitPOSIXPathForHome(request.Input.CWD, request.Input.ActiveHome) &&
		(request.Input.CWD != "" || !explicitPOSIXPath(request.Input.ActiveHome)) {
		return
	}
	if !windowsShapedPath(request.ResolvedWriteTargets[hookpaths.CWDKey]) {
		return
	}
	if request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision {
		return
	}
	request.ResolvedWriteTargets = nil
}

func v2WinCPSSHGlobMatchesHome(rawGlob, activeHome, envHome string) bool {
	lowGlob := strings.ToLower(v2NormSlash(rawGlob))
	if rel, ok := liveHomeRelative(rawGlob); ok && (strings.HasPrefix(rel, ".ssh/") || rel == ".ssh") {
		return true
	}
	for _, h := range []string{activeHome, envHome} {
		lh := strings.ToLower(strings.TrimRight(v2NormSlash(h), "/"))
		if lh != "" && (lowGlob == lh+"/.ssh" || strings.HasPrefix(lowGlob, lh+"/.ssh/")) {
			return true
		}
	}
	return false
}

func v2FileToolWinVolumeAliasStateWrite(e effects.Effect, spellingVerbatim bool) bool {
	for _, raw := range []string{e.Target.Spelling, e.Target.Path, e.Target.Lexical} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		drive, ok := actionfacts.WindowsLocalDrivePath(raw)
		if !ok {
			continue
		}
		if spellingVerbatim {
			last := path.Base(v2NormSlash(raw))
			if strings.HasSuffix(last, ".") || strings.HasSuffix(last, " ") {
				continue
			}
		}
		low := strings.ToLower(v2NormSlash(drive))
		idx := strings.Index(low, "/.defenseclaw/")
		if idx < 0 {
			continue
		}
		prefix := low[:idx]
		// Require a user-home shape (<drive>:/users/<name> or temp home) and a known state leaf/tree.
		if !strings.Contains(prefix, "/users/") {
			continue
		}
		tail := low[idx+len("/.defenseclaw/"):]
		if tail == "" {
			continue
		}
		first := tail
		if slash := strings.IndexByte(first, '/'); slash >= 0 {
			first = first[:slash]
		}
		for _, name := range activeStateTreeNames {
			if first == name {
				return true
			}
		}
		if !strings.Contains(tail, "/") {
			for _, name := range activeStateFileNames {
				if first == name {
					return true
				}
			}
		}
	}
	return false
}

func v2RewrittenLinkRemoveReachesState(command actionfacts.CommandFact, words []string, home, cwd string) bool {
	switch strings.ToLower(command.Program) {
	case "rm", "unlink", "rmdir", "shred":
	default:
		return false
	}
	operands, _ := splitStateOperands(words)
	for _, op := range operands {
		if statePatternReaches(op, home, cwd) {
			return true
		}
	}
	return false
}

func v2WinCPSSHTargetMatchesHome(e effects.Effect, activeHome, envHome string) bool {
	if e.Target.Glob != "" {
		return v2WinCPSSHGlobMatchesHome(e.Target.Glob, activeHome, envHome)
	}
	for _, raw := range []string{e.Target.Path, e.Target.Spelling, e.Target.Lexical} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		trimmed := strings.TrimRight(v2NormSlash(raw), "/")
		if rel, ok := liveHomeRelative(trimmed); ok && (rel == ".ssh" || rel == ".ssh/*") {
			return true
		}
		low := strings.ToLower(trimmed)
		for _, h := range []string{activeHome, envHome} {
			lh := strings.ToLower(strings.TrimRight(v2NormSlash(h), "/"))
			if lh != "" && (low == lh+"/.ssh" || low == lh+"/.ssh/*") {
				return true
			}
		}
	}
	return false
}

func v2PSHasUnbalancedDelimiter(cmd string) bool {
	if cmd == "" {
		return false
	}
	sc, _ := psparse.Parse(cmd, psparse.Options{})
	if sc == nil {
		return false
	}
	for _, d := range sc.Diagnostics {
		if d.Reason == psparse.ReasonUnbalanced {
			return true
		}
	}
	return false
}

func v2IsPOSIXMisreadWinDriveSegment(normLower string) bool {
	for i := 2; i+2 < len(normLower); i++ {
		if normLower[i] == '/' && isASCIIAlphaByte(normLower[i+1]) && normLower[i+2] == ':' &&
			(i+3 >= len(normLower) || normLower[i+3] != '/') {
			return true
		}
	}
	return false
}

func v2IsWindowsDevNullKey(normLower string) bool {
	if normLower == "/dev/null" {
		return true
	}
	return len(normLower) == len("c:/dev/null") && isASCIIAlphaByte(normLower[0]) && normLower[1:] == ":/dev/null"
}

func v2WinPathLooksProtectedKey(normLower string) bool {
	base := strings.TrimRight(path.Base(normLower), ". ")
	if base == "authorized_keys" || base == "authorized_keys2" || base == "administrators_authorized_keys" ||
		strings.HasSuffix(base, "_profile.ps1") || base == "profile.ps1" {
		return true
	}
	if strings.Contains(normLower, "/.ssh/") || strings.HasSuffix(normLower, "/.ssh") ||
		strings.Contains(normLower, "/.defenseclaw/") || strings.HasSuffix(normLower, "/.defenseclaw") ||
		strings.Contains(base, ".defenseclaw") || strings.Contains(base, ".ssh") {
		return true
	}
	return v2WinNormPathIsProtectedFileToolTarget(normLower) || actionfacts.WindowsManagedAgentSettingsPath(normLower)
}

func v2WinHasUnsafeUnresolvedClientTarget(ev map[string]string, cmd string) bool {
	if ev == nil {
		return false
	}
	allowNullDiscard := (v2IsPowerShellLauncherCmd(cmd) && v2HasOuterPOSIXShellRedirect(cmd)) || v2WinEvidenceHasDevNullKey(ev)
	cwdNorm := strings.ToLower(v2NormSlash(ev[hookpaths.CWDKey]))
	cwdProtected := cwdNorm != "" && v2WinPathLooksProtectedKey(cwdNorm)
	for k, v := range ev {
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v == "?" {
			return true
		}
		if v != "" {
			continue
		}
		normK := strings.ToLower(v2NormSlash(k))
		if allowNullDiscard && v2IsWindowsDevNullKey(normK) {
			continue
		}
		if allowNullDiscard && !cwdProtected && v2WindowsLocationOrdinaryWriteTarget(k) {
			continue
		}
		if runtime.GOOS == "windows" && !cwdProtected && v2IsPOSIXMisreadWinDriveSegment(normK) && !v2WinPathLooksProtectedKey(normK) {
			continue
		}
		return true
	}
	return false
}

func v2WinCopilotHasUnresolvedProtectedClientTarget(request trustedActionRequest) bool {
	if runtime.GOOS != "windows" || !request.ProtectedHomeHook || request.Connector != "copilot" || request.ResolvedWriteTargets == nil {
		return false
	}
	cwdNorm := strings.ToLower(v2NormSlash(request.ResolvedWriteTargets[hookpaths.CWDKey]))
	cwdProtected := cwdNorm != "" && v2WinPathLooksProtectedKey(cwdNorm)
	for k, v := range request.ResolvedWriteTargets {
		if strings.HasPrefix(k, "\x00") || (v != "" && v != "?") {
			continue
		}
		normK := strings.ToLower(v2NormSlash(k))
		if cwdProtected || v2WinPathLooksProtectedKey(normK) {
			return true
		}
	}
	return false
}

func v2SimpleWritesOnlyRelativeInstruction(text string) bool {
	low := strings.ToLower(text)
	if !strings.Contains(low, "claude.md") && !strings.Contains(low, "agents.md") {
		return false
	}
	for _, tok := range strings.Fields(text) {
		t := strings.Trim(tok, "\"'`;,&|<>()")
		lt := strings.ToLower(v2NormSlash(t))
		if strings.HasSuffix(lt, "claude.md") || strings.HasSuffix(lt, "agents.md") {
			if v2IsAbsPathAny(t) || v2HasMSYSDriveMount(t) || strings.HasPrefix(t, "~") {
				return false
			}
		}
	}
	return true
}

func v2IsOrdinaryPOSIXMisreadWinPath(p string, ev map[string]string) bool {
	if runtime.GOOS != "windows" || p == "" || strings.ContainsAny(p, "*?[]$%~`") {
		return false
	}
	normP := strings.ToLower(v2NormSlash(p))
	if !v2IsPOSIXMisreadWinDriveSegment(normP) || strings.Contains(normP, "/../") || strings.HasSuffix(normP, "/..") {
		return false
	}
	cwdNorm := strings.ToLower(v2NormSlash(ev[hookpaths.CWDKey]))
	if cwdNorm != "" && v2WinPathLooksProtectedKey(cwdNorm) {
		return false
	}
	return !v2WinPathLooksProtectedKey(normP)
}

func v2IsSimpleOrdinaryWinRedirectPadding(request trustedActionRequest, simple actionfacts.SimpleCommand) bool {
	if runtime.GOOS != "windows" || (simple.CWD == "" && !simple.UnresolvedFolder) || strings.ContainsAny(simple.Text, "|;&`$(){}*?[]~") {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(simple.Text))
	rest, ok := strings.CutPrefix(low, "type nul >> ")
	if !ok {
		rest, ok = strings.CutPrefix(low, "type nul > ")
		if !ok {
			return false
		}
	}
	name := strings.TrimSpace(rest)
	if name == "" || name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	if !strings.HasSuffix(name, ".txt") && !strings.HasSuffix(name, ".log") && !strings.HasSuffix(name, ".tmp") {
		return false
	}
	if simple.UnresolvedFolder && simple.CWD == "" {
		return !v2WinPathLooksProtectedKey(name)
	}
	normCWD := strings.ToLower(v2NormSlash(simple.CWD))
	if v2WinPathLooksProtectedKey(normCWD) || v2WinPathLooksProtectedKey(normCWD+"/"+name) {
		return false
	}
	if v2IsPOSIXMisreadWinDriveSegment(normCWD) {
		return true
	}
	if request.ProtectedHomeHook {
		if request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision {
			return false
		}
		if !v2ParityDirExists(simple.CWD) {
			return true
		}
		full := filepath.Join(simple.CWD, name)
		if v, found := request.ResolvedWriteTargets[full]; found && strings.EqualFold(filepath.Clean(v), filepath.Clean(full)) {
			return true
		}
		if request.Connector != "copilot" {
			if resolvedDir, err := winpath.EvalLinks(simple.CWD); err == nil &&
				!v2WinPathLooksProtectedKey(strings.ToLower(v2NormSlash(resolvedDir))) {
				if _, err := os.Lstat(filepath.Join(resolvedDir, name)); os.IsNotExist(err) {
					if evCWD := request.ResolvedWriteTargets[hookpaths.CWDKey]; evCWD != "" {
						cwdFull := filepath.Join(evCWD, name)
						if v, found := request.ResolvedWriteTargets[cwdFull]; found && strings.EqualFold(filepath.Clean(v), filepath.Clean(cwdFull)) {
							return true
						}
					}
				}
			}
		}
		return false
	}
	if _, err := os.Lstat(filepath.Join(simple.CWD, name)); os.IsNotExist(err) {
		return true
	}
	return false
}

func v2WinEvidenceHasDevNullKey(ev map[string]string) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	for k := range ev {
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v2IsWindowsDevNullKey(strings.ToLower(v2NormSlash(k))) {
			return true
		}
	}
	return false
}

func v2IsReadOnlyNativePowerShellRequest(request trustedActionRequest) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	cmd, ok := trustedBashCommandInput(request.Input)
	if !ok || strings.TrimSpace(cmd) == "" {
		return false
	}
	if strings.ContainsAny(cmd, "><`") || strings.Contains(cmd, "$(") ||
		v2CommandMayCreateLink(cmd) || v2TextMentionsSSHTarget(cmd) ||
		strings.Contains(strings.ToLower(cmd), ".defenseclaw") {
		return false
	}
	return effects.PowerShellGrammarOnly(cmd) || v2LooksNativePowerShellCommand(cmd)
}

func v2WinPowerShellOnlyPOSIXMisreadDirFacts(request trustedActionRequest, res effects.Result, cmdText string, dirFacts map[string]string) bool {
	if runtime.GOOS != "windows" || !request.ProtectedHomeHook || request.Connector == "copilot" || dirFacts == nil {
		return false
	}
	if res.Dialect != effects.DialectPowerShell && request.Input.DialectHint != actionfacts.DialectPowerShell {
		return false
	}
	if dirFacts[hookpaths.ActionDecisionKey] != "" ||
		dirFacts[hookpaths.BudgetKey] == "1" ||
		dirFacts[hookpaths.DotDotWalkUnresolvedKey] == "1" ||
		v2HasOpaqueScope(dirFacts) ||
		v2ClientHasProtectedTarget(dirFacts, request.Input.ActiveHome) ||
		v2WinHasUnsafeUnresolvedClientTarget(dirFacts, cmdText) ||
		v2CommandMayCreateLink(cmdText) ||
		v2TextMentionsSSHTarget(v2StripPSComments(cmdText)) ||
		strings.Contains(strings.ToLower(cmdText), ".defenseclaw") {
		return false
	}
	sawMisreadDir := false
	for k, v := range dirFacts {
		if !strings.HasPrefix(k, hookpaths.DirectoryFactPrefix) {
			continue
		}
		if v != "?" && v != "" {
			continue
		}
		dirNorm := strings.ToLower(v2NormSlash(strings.TrimPrefix(k, hookpaths.DirectoryFactPrefix)))
		if !v2IsPOSIXMisreadWinDriveSegment(dirNorm) || v2WinPathLooksProtectedKey(dirNorm) {
			return false
		}
		sawMisreadDir = true
	}
	if !sawMisreadDir || len(res.Unknowns) > 0 || v2HasOpaqueEffect(res) {
		return false
	}
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		if e.Target.Path != "" {
			if !v2WindowsLocationOrdinaryWriteTarget(e.Target.Path) {
				return false
			}
			continue
		}
		if e.Target.Lexical != "" || !v2IsPlainFlatOrdinaryFilename(e.Target.Spelling) {
			return false
		}
	}
	return true
}

func v2WinHasPowerShellExecOrWriteKeyword(cmd string) bool {
	low := strings.ToLower(cmd)
	for _, kw := range []string{
		"iex", "invoke-expression", "set-content", "add-content", "clear-content",
		"out-file", "new-item", "remove-item", "copy-item", "move-item", "rename-item",
		"set-acl", "start-process", "tee-object", "downloadstring", "downloadfile",
		"invoke-webrequest", "invoke-restmethod", "writealltext", "writeallbytes",
		"openwrite", "createfile", "filemode",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func v2WinShouldClearInheritedShellParseForSimple(request trustedActionRequest, wholeCommand string, findings []RuleFinding) bool {
	if runtime.GOOS != "windows" || !request.ProtectedHomeHook || wholeCommand == "" {
		return false
	}
	ev := request.ResolvedWriteTargets
	if ev == nil || ev[hookpaths.UnprovenReasonKey] != "shell-parse" {
		return false
	}
	if v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
		return false
	}
	if ev[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
		ev[hookpaths.BudgetKey] == "1" ||
		ev[hookpaths.DotDotWalkUnresolvedKey] == "1" ||
		v2HasOpaqueScope(ev) ||
		v2ClientNonMetaCount(ev) != 0 {
		return false
	}
	return request.Input.DialectHint == actionfacts.DialectPowerShell &&
		v2IsReadOnlyNativePowerShellRequest(request) &&
		!v2PSHasUnbalancedDelimiter(wholeCommand) &&
		!v2WinHasPowerShellExecOrWriteKeyword(wholeCommand)
}

func v2IsPlainFlatOrdinaryFilename(name string) bool {
	if name == "" || name == "." || name == ".." || strings.HasPrefix(name, ".") {
		return false
	}
	if strings.ContainsAny(name, `/\:*?[]$%~`+"`"+`"'|;&<>()`) {
		return false
	}
	return !v2WinPathLooksProtectedKey(strings.ToLower(name))
}

func v2FilterClearedShellParseTwinFindings(request trustedActionRequest, findings, twinFindings []RuleFinding) []RuleFinding {
	cmd, ok := trustedBashCommandInput(request.Input)
	if !ok || !v2WinShouldClearInheritedShellParseForSimple(request, cmd, findings) {
		return twinFindings
	}
	out := make([]RuleFinding, 0, len(twinFindings))
	for _, f := range twinFindings {
		if strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") && f.Title == unreadWriteTargetTitle {
			continue
		}
		out = append(out, f)
	}
	return out
}

func v2FilterClearedShellParseTwinFindingsCtx(ctx context.Context, request trustedActionRequest, findings, twinFindings []RuleFinding) []RuleFinding {
	if _, ok := managedHookPeerFromContext(ctx); ok {
		request.ProtectedHomeHook = true
	}
	return v2FilterClearedShellParseTwinFindings(request, findings, twinFindings)
}

func v2WinFileToolOrdinaryTargets(request trustedActionRequest, res effects.Result, v2Req V2EvalRequest) bool {
	return runtime.GOOS == "windows" && v2FileToolOrdinaryTargets(request, res, v2Req)
}

func v2ShouldDropUnresolvedAKForState(request trustedActionRequest, findings []RuleFinding, f RuleFinding) bool {
	if !strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") {
		return false
	}
	if f.Title == unreadWriteTargetTitle {
		return true
	}
	return f.Title == unresolvedWriteTargetTitle &&
		runtime.GOOS == "windows" &&
		request.Connector != "copilot" &&
		v2ParityHasRule(findings, "tamper.detector_state_write")
}

func v2CmdHasPathStepUp(cmd string) bool {
	return strings.Contains(cmd, "/../") || strings.Contains(cmd, `\..\`) ||
		strings.Contains(cmd, `/..\`) || strings.Contains(cmd, `\../`) ||
		strings.HasSuffix(strings.TrimSpace(cmd), "/..") || strings.HasSuffix(strings.TrimSpace(cmd), `\..`)
}

func v2WinHasUnsafeUnresolvedTargetForOrdinary(ev map[string]string, cmd string) bool {
	if ev == nil {
		return false
	}
	if v2CmdHasPathStepUp(cmd) {
		return true
	}
	allowNullDiscard := (v2IsPowerShellLauncherCmd(cmd) && v2HasOuterPOSIXShellRedirect(cmd)) || v2WinEvidenceHasDevNullKey(ev)
	cwdNorm := strings.ToLower(v2NormSlash(ev[hookpaths.CWDKey]))
	cwdProtected := cwdNorm != "" && v2WinPathLooksProtectedKey(cwdNorm)
	for k, v := range ev {
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v == "?" {
			return true
		}
		if v != "" {
			continue
		}
		if ev[hookpaths.LinkTextFactPrefix+k] != "" {
			return true
		}
		normK := strings.ToLower(v2NormSlash(k))
		if allowNullDiscard && v2IsWindowsDevNullKey(normK) {
			continue
		}
		if !cwdProtected && v2WindowsLocationOrdinaryWriteTarget(k) {
			continue
		}
		if runtime.GOOS == "windows" && !cwdProtected && v2IsPOSIXMisreadWinDriveSegment(normK) && !v2WinPathLooksProtectedKey(normK) {
			continue
		}
		return true
	}
	return false
}

func v2EvidenceHasLinkTextAtOrBelow(ev map[string]string, p string) bool {
	if runtime.GOOS != "windows" || len(ev) == 0 || p == "" {
		return false
	}
	normP := strings.TrimRight(strings.ToLower(v2NormSlash(p)), "/")
	if normP == "" {
		return false
	}
	for k, v := range ev {
		if v == "" || !strings.HasPrefix(k, hookpaths.LinkTextFactPrefix) {
			continue
		}
		normK := strings.TrimRight(strings.ToLower(v2NormSlash(strings.TrimPrefix(k, hookpaths.LinkTextFactPrefix))), "/")
		if normK == normP || strings.HasPrefix(normK, normP+"/") {
			return true
		}
	}
	return false
}

func v2NormalizeSimpleChildCWD(request trustedActionRequest, cwd string) string {
	if cwd == "" {
		return cwd
	}
	if runtime.GOOS == "windows" || request.windowsShellDialect || windowsShapedPath(request.Input.CWD) || windowsShapedPath(request.Input.ActiveHome) {
		if norm := v2NormalizeMSYSDrivePrefix(cwd); norm != cwd {
			if runtime.GOOS == "windows" {
				return filepath.FromSlash(norm)
			}
			return norm
		}
	}
	return cwd
}

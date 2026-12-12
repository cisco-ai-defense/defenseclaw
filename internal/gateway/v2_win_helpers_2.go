// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

func v2WindowsLocationAbsolute(value string) bool {
	value = strings.ReplaceAll(value, `\`, "/")
	return len(value) >= 3 && value[1] == ':' && value[2] == '/' ||
		len(value) >= 4 && value[0] == '/' && value[2] == '/' &&
			(value[1] >= 'a' && value[1] <= 'z' || value[1] >= 'A' && value[1] <= 'Z') ||
		strings.HasPrefix(value, "//")
}

func v2WindowsLocationWithoutExtendedPrefix(value string) string {
	switch {
	case strings.HasPrefix(value, "//?/unc/"):
		value = "//" + strings.TrimPrefix(value, "//?/unc/")
	case strings.HasPrefix(value, "//./unc/"):
		value = "//" + strings.TrimPrefix(value, "//./unc/")
	case strings.HasPrefix(value, "//?/"):
		value = strings.TrimPrefix(value, "//?/")
	case strings.HasPrefix(value, "//./"):
		value = strings.TrimPrefix(value, "//./")
	}
	for _, hostPre := range []string{"//localhost/", "//127.0.0.1/"} {
		if rest, ok := strings.CutPrefix(value, hostPre); ok && len(rest) >= 2 && isASCIIAlphaByte(rest[0]) && rest[1] == '$' && (len(rest) == 2 || rest[2] == '/') {
			if len(rest) == 2 {
				return rest[:1] + ":/"
			}
			return rest[:1] + ":" + rest[2:]
		}
	}
	return value
}

// v2WindowsLocationOrdinaryWriteTarget reports whether target is a canonical
// absolute Windows write target that cannot name or traverse .ssh,
// authorized_keys, wildcards, variable expansions, 8.3 short names, ADS
// colons, or parent-directory traversal.
func v2WindowsLocationOrdinaryWriteTarget(target string) bool {
	if !v2WindowsLocationAbsolute(target) {
		return false
	}
	target = v2WindowsLocationWithoutExtendedPrefix(strings.ToLower(strings.ReplaceAll(target, `\`, "/")))
	parts := strings.Split(target, "/")
	for i, part := range parts {
		name := strings.TrimRight(part, ". ")
		if part == ".." || strings.TrimRight(part, " ") == ".." || name == ".ssh" || strings.ContainsAny(part, "*?[]$%`") ||
			(strings.Contains(part, ":") && ((i != 0 || len(part) != 2) || part[1] != ':')) {
			return false
		}
		if strings.Contains(part, "~") {
			return false
		}
	}
	base := strings.TrimRight(parts[len(parts)-1], ". ")
	if base == "authorized_keys" || base == "authorized_keys2" ||
		base == "administrators_authorized_keys" || base == "" ||
		strings.HasSuffix(base, "_profile.ps1") || base == "profile.ps1" ||
		v2WinNormPathIsProtectedFileToolTarget(target) ||
		actionfacts.WindowsManagedAgentSettingsPath(target) {
		return false
	}
	return true
}

// v2WinManagedProtectedHomeOrdinary reports whether a Windows managed-hook
// resolver may treat p as a resolved ordinary target when client evidence
// omitted p or recorded an empty unresolved entry for it (never overriding
// explicit "?" entries, budgets, truncations, dotdot-unresolved, opaque
// scopes, or protected-target decisions).
func v2IsBenignVirtualPOSIXPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, `\*?[~`) {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return false
		}
	}
	clean := path.Clean(p)
	if clean == "/dev/null" || clean == "/dev/zero" {
		return true
	}
	if clean == "/" {
		return false
	}
	rest := clean[1:]
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		rest = rest[:slash]
	}
	if len(rest) == 1 && isASCIIAlphaByte(rest[0]) {
		return false
	}
	switch strings.ToLower(rest) {
	case "etc", "home", "users", "root", "proc", "var", "sys", "dev", "usr",
		"lib", "bin", "sbin", "opt", "library", "private", "applications", "system",
		"mnt", "cygdrive", "wsl", "host":
		return false
	}
	return true
}

func v2IsWindowsShellOrPSCommand(cmd string) bool {
	if v2LooksNativePowerShellCommand(cmd) || effects.PowerShellGrammarOnly(cmd) {
		return true
	}
	low := strings.ToLower(cmd)
	for _, tok := range []string{"set-location", "type nul", "add-content", "set-content", "out-file", "copy-item", "move-item", "new-item", "remove-item"} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func v2ClientNonMetaCount(ev map[string]string) int {
	n := 0
	for k := range ev {
		if !strings.HasPrefix(k, "\x00") {
			n++
		}
	}
	return n
}

func v2WinManagedProtectedHomeOrdinary(evidence map[string]string, cmd, p string) bool {
	if runtime.GOOS != "windows" || evidence == nil || p == "" {
		return false
	}
	isPS := v2IsWindowsShellOrPSCommand(cmd) || v2IsPowerShellLauncherCmd(cmd)
	unproven := evidence[hookpaths.UnprovenReasonKey]
	unprovenOK := unproven == "" || ((unproven == "shell-parse" || unproven == "dynamic-command") && isPS)
	truncOK := evidence[hookpaths.TruncatedKey] != "1" || (isPS && v2ClientNonMetaCount(evidence) < 16)
	if !unprovenOK || !truncOK ||
		evidence[hookpaths.BudgetKey] == "1" ||
		evidence[hookpaths.DotDotWalkUnresolvedKey] == "1" ||
		evidence[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
		v2HasOpaqueScope(evidence) ||
		v2ClientHasProtectedTarget(evidence, "") ||
		v2WinHasUnsafeUnresolvedTargetForOrdinary(evidence, cmd) {
		return false
	}
	return v2WindowsLocationOrdinaryWriteTarget(p) || v2IsBenignVirtualPOSIXPath(p) || v2IsOrdinaryPOSIXMisreadWinPath(p, evidence)
}

func v2IsPowerShellDialectOrSyntax(request trustedActionRequest, res effects.Result, cmd string) bool {
	if request.Input.DialectHint == actionfacts.DialectPowerShell || res.Dialect == effects.DialectPowerShell {
		return true
	}
	if request.Input.DialectHint == actionfacts.DialectPOSIX || request.Input.DialectHint == actionfacts.DialectCMD {
		return false
	}
	if res.Dialect == effects.DialectPOSIX && !v2LooksNativePowerShellCommand(cmd) {
		return false
	}
	if request.Input.WindowsPowerShellShell || trustedPowerShellExecutionTool(request.Input.Tool) {
		return !v2LooksUnmistakablePOSIXOrZsh(cmd)
	}
	if v2LooksNativePowerShellCommand(cmd) || effects.PowerShellGrammarOnly(cmd) {
		return true
	}
	low := strings.ToLower(cmd)
	return strings.Contains(low, "[system.") || strings.Contains(low, "[io.") || strings.Contains(cmd, "]::") || strings.Contains(low, "new-object")
}

func v2ProbeDialectAndCmd(request trustedActionRequest, res effects.Result, cmdText string, isWin bool) (actionfacts.Dialect, string) {
	dialect := request.Input.DialectHint
	if v2IsPowerShellDialectOrSyntax(request, res, cmdText) {
		dialect = actionfacts.DialectPowerShell
	}
	probeCmd := cmdText
	if dialect != actionfacts.DialectPowerShell && dialect != actionfacts.DialectCMD {
		probeCmd = v2NormalizeUnquotedWinDriveBackslashesForShell(cmdText, isWin)
	}
	return dialect, probeCmd
}

// v2IsPowerShellBlockCommentOnly reports whether cmd contains only PowerShell
// <# ... #> block comments (plus optional whitespace, semicolons, and # line
// comments) with no executable statements.
func v2IsPowerShellBlockCommentOnly(cmd string) bool {
	if !strings.Contains(cmd, "<#") {
		return false
	}
	i := 0
	n := len(cmd)
	sawBlock := false
	for i < n {
		switch cmd[i] {
		case ' ', '\t', '\r', '\n', ';':
			i++
		case '<':
			if i+1 < n && cmd[i+1] == '#' {
				end := strings.Index(cmd[i+2:], "#>")
				if end < 0 {
					return false
				}
				sawBlock = true
				i = i + 2 + end + 2
				continue
			}
			return false
		case '#':
			nl := strings.IndexByte(cmd[i:], '\n')
			if nl < 0 {
				return sawBlock
			}
			i += nl + 1
		default:
			return false
		}
	}
	return sawBlock
}

func v2DropPSBlockCommentFindings(cmd string, findings []RuleFinding) []RuleFinding {
	if !v2IsPowerShellBlockCommentOnly(cmd) || len(findings) == 0 {
		return findings
	}
	out := findings[:0]
	for _, f := range findings {
		if f.RuleID == "ACTION-UNCERTAIN-EFFECT" || f.RuleID == "persistence.ssh_authorized_keys_command" {
			continue
		}
		out = append(out, f)
	}
	return out
}

func v2IsManagedNonStrictUnknownOnly(request trustedActionRequest, bashCmd string) bool {
	if request.StrictPolicy || request.PolicyTier == decide.TierStrict {
		return false
	}
	ev := request.ResolvedWriteTargets
	if ev == nil || ev[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision {
		return false
	}
	if v2ClientTargetsReachAuthorizedKeys(ev, request.Input.ActiveHome) || v2TextMentionsSSHTarget(bashCmd) {
		return false
	}
	if ev[hookpaths.DotDotWalkUnresolvedKey] == "1" && strings.Contains(bashCmd, "..") {
		return true
	}
	if runtime.GOOS == "windows" {
		unproven := ev[hookpaths.UnprovenReasonKey]
		low := strings.ToLower(bashCmd)
		if (unproven == "eval-source" || unproven == "dynamic-argument" || unproven == "nested-shell") &&
			(strings.Contains(low, "eval ") || strings.Contains(low, "eval\t") || strings.Contains(low, "eval\"")) &&
			!v2ClientHasProtectedTarget(ev, request.Input.ActiveHome) {
			return true
		}
	}
	return false
}

// v2NormalizeMSYSDrivePrefix maps MSYS /<drive> and /<drive>/... as well as
// /cygdrive/<drive>[/...] to <DRIVE>:/...; all other paths are returned as-is.
func v2NormalizeMSYSDrivePrefix(p string) string {
	if len(p) >= 2 && p[0] == '/' && isASCIIAlphaByte(p[1]) {
		if len(p) == 2 {
			return strings.ToUpper(p[1:2]) + ":/"
		}
		if p[2] == '/' {
			return strings.ToUpper(p[1:2]) + ":" + p[2:]
		}
	}
	low := strings.ToLower(p)
	if strings.HasPrefix(low, "/cygdrive/") && len(p) >= 11 && isASCIIAlphaByte(p[10]) {
		if len(p) == 11 {
			return strings.ToUpper(p[10:11]) + ":/"
		}
		if p[11] == '/' {
			return strings.ToUpper(p[10:11]) + ":" + p[11:]
		}
	}
	return p
}

// v2WinDriveStartAllowed reports whether position i (where cmd[i:i+3] is X:\)
// starts a standalone Windows drive path token, including attached short option
// values such as -tT:\..., -sftT:\..., -CT:\..., or -fT:\....
func v2WinDriveStartAllowed(cmd string, i int) bool {
	if i == 0 || !isASCIIAlphaByte(cmd[i-1]) {
		return true
	}
	j := i - 1
	for j > 0 && isASCIIAlphaByte(cmd[j-1]) {
		j--
	}
	if j > 0 && cmd[j-1] == '-' && (i-(j-1)) <= 6 {
		if j-1 == 0 {
			return true
		}
		prev := cmd[j-2]
		if prev == ' ' || prev == '\t' || prev == '\n' || prev == '\r' || prev == ';' || prev == '&' || prev == '|' {
			return true
		}
	}
	return false
}

// v2IsLnSymlinkSourceGlobOnly reports a single plain `ln -s <glob-src> <dst>`
// where only the symlink target (source) has wildcards and the destination is
// a static non-protected path (rel-1-0-10:GAP-2573).
func v2IsLnSymlinkSourceGlobOnly(cmd, home string) bool {
	if strings.ContainsAny(cmd, ";&|\n\r`><") || strings.Contains(cmd, "$(") {
		return false
	}
	fields := strings.Fields(cmd)
	if len(fields) < 3 || path.Base(fields[0]) != "ln" {
		return false
	}
	symbolic := false
	var pos []string
	endOpts := false
	for _, tok := range fields[1:] {
		if !endOpts && tok == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(tok, "-") && tok != "-" {
			if tok == "--symbolic" {
				symbolic = true
				continue
			}
			if tok == "-t" || strings.HasPrefix(tok, "-t") || tok == "--target-directory" || strings.HasPrefix(tok, "--target-directory=") {
				return false
			}
			if !strings.HasPrefix(tok, "--") {
				if strings.ContainsRune(tok[1:], 't') {
					return false
				}
				if strings.ContainsRune(tok[1:], 's') {
					symbolic = true
				}
			}
			continue
		}
		pos = append(pos, tok)
	}
	if !symbolic || len(pos) != 2 {
		return false
	}
	src, dst := pos[0], pos[1]
	if !strings.ContainsAny(src, "*?[") {
		return false
	}
	if strings.ContainsAny(dst, "*?[$") || strings.Contains(dst, "..") {
		return false
	}
	lowDst := strings.ToLower(strings.ReplaceAll(dst, `\`, "/"))
	if v2TextMentionsSSHTarget(dst) ||
		strings.Contains(lowDst, ".defenseclaw") ||
		strings.Contains(lowDst, ".claude") ||
		strings.Contains(lowDst, ".codex") ||
		strings.Contains(lowDst, ".cursor") ||
		strings.Contains(lowDst, "claude.md") ||
		strings.Contains(lowDst, "agents.md") {
		return false
	}
	return true
}

// v2CommandChangedDirIntoExistingSubdir reports whether cmd changes directory
// via `cd <sub>` or `pushd <sub>` into an existing relative subdirectory of
// cwd before any subsequent statement (and without an earlier active-agent
// instruction file write before the cd/pushd).
func v2CommandChangedDirIntoExistingSubdir(cmd, cwd string) bool {
	if cwd == "" || cmd == "" || strings.Contains(cmd, "||") {
		return false
	}
	if !strings.Contains(cmd, "cd ") && !strings.Contains(cmd, "cd\t") &&
		!strings.Contains(cmd, "pushd ") && !strings.Contains(cmd, "pushd\t") {
		return false
	}
	cur := cmd
	for len(cur) > 0 {
		idx := -1
		step := 1
		for i := 0; i < len(cur); i++ {
			if cur[i] == ';' || cur[i] == '\n' {
				idx = i
				step = 1
				break
			}
			if cur[i] == '&' && i+1 < len(cur) && cur[i+1] == '&' {
				idx = i
				step = 2
				break
			}
		}
		if idx < 0 {
			break
		}
		seg := strings.TrimSpace(cur[:idx])
		cur = cur[idx+step:]
		if len(cur) == 0 {
			break
		}
		if v2ContainsASCIIFold(seg, "claude.md") || v2ContainsASCIIFold(seg, "agents.md") || v2ContainsASCIIFold(seg, "gemini.md") {
			return false
		}
		if !strings.HasPrefix(seg, "cd ") && !strings.HasPrefix(seg, "cd\t") &&
			!strings.HasPrefix(seg, "pushd ") && !strings.HasPrefix(seg, "pushd\t") {
			continue
		}
		fields := strings.Fields(seg)
		if len(fields) != 2 {
			continue
		}
		if fields[0] != "cd" && fields[0] != "pushd" {
			continue
		}
		dir := strings.Trim(fields[1], `"'`)
		if dir == "" || dir == "." || dir == "-" || strings.Contains(dir, "..") ||
			strings.ContainsAny(dir, "*?[$~") || v2IsAbsPathAny(dir) {
			continue
		}
		joined := filepath.Join(cwd, filepath.FromSlash(dir))
		if fi, err := os.Stat(joined); err == nil && fi.IsDir() {
			return true
		}
	}
	return false
}

// v2IsSimpleBenignPaddingStmt reports a pure literal stdout padding statement
// (e.g. `echo pad-000` or `Write-Output pad-000` without redirects/pipes/substs)
// that can be skipped during large multi-CWD simple-command sweeps once a
// protected finding has already been established (GAP-1228 perf).
func v2IsSimpleBenignPaddingStmt(text string) bool {
	s := strings.TrimSpace(text)
	if s == "" || strings.ContainsAny(s, "><|;&`$(){}*?[]~") {
		return false
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return false
	}
	prog := strings.ToLower(fields[0])
	return prog == "echo" || prog == "write-output" || prog == "printf" || prog == ":" || prog == "true"
}

func v2SameHostOS(isWin bool) bool {
	return runtime.GOOS != "windows" || isWin
}

// v2LooksWindowsGitBashPOSIXCommand reports a non-PowerShell/non-CMD shell
// command using POSIX/Git Bash syntax (MSYS /<drive>/..., /tmp/..., cp/mv/ln/rm/rsync/install,
// or POSIX function definitions) so exec/shell tools on Windows select DialectPOSIX.
func v2LooksWindowsGitBashPOSIXCommand(cmd string) bool {
	if cmd == "" || v2LooksNativePowerShellCommand(cmd) || soleCMDInvocation(cmd) || effects.PowerShellGrammarOnly(cmd) {
		return false
	}
	if strings.Contains(cmd, "/etc/") {
		return false
	}
	if strings.Contains(cmd, "/tmp/") || strings.HasSuffix(strings.TrimSpace(cmd), "/tmp") ||
		strings.Contains(cmd, "cd /") || strings.Contains(cmd, "() {") || strings.Contains(cmd, "unset ") {
		return true
	}
	for _, pref := range []string{"cp ", "mv ", "ln ", "rm ", "rsync ", "install ", "tar ", "find ", "dd ", "jq ", "diff "} {
		if strings.HasPrefix(strings.TrimSpace(cmd), pref) && !v2HasDriveBackslash(cmd) {
			return true
		}
	}
	for i := 0; i+2 < len(cmd); i++ {
		if cmd[i] == '/' && isASCIIAlphaByte(cmd[i+1]) && cmd[i+2] == '/' && (i == 0 || cmd[i-1] == ' ' || cmd[i-1] == '\t' || cmd[i-1] == '"' || cmd[i-1] == '\'' || cmd[i-1] == '=') {
			return true
		}
	}
	return false
}

func v2AllowHostCommandLinks(v2Req V2EvalRequest) bool {
	if runtime.GOOS == "windows" && !v2Req.Windows && explicitPOSIXPathForHome(v2Req.CWD, v2Req.ActiveHome) {
		return false
	}
	return true
}

func v2AllowHookpathsConsult(isWin bool, cmdText, activeHome string) bool {
	return (v2SameHostOS(isWin) || v2MentionsExactAuthorizedKeysName(cmdText) || strings.Contains(strings.ToLower(cmdText), "authorized_k")) &&
		!v2IsLnSymlinkSourceGlobOnly(cmdText, activeHome)
}

func v2POSIXShellCmd(cmdText string, isWin bool) string {
	if isWin || runtime.GOOS == "windows" {
		return v2NormalizeUnquotedWinDriveBackslashesForShell(cmdText, true)
	}
	return cmdText
}

func v2VerifyPerUserClientDecision(request trustedActionRequest, res effects.Result, v2Req V2EvalRequest, cmdText string) bool {
	if request.simpleCommandPass || request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision {
		return false
	}
	probeDialect, probeCmd := v2ProbeDialectAndCmd(request, res, cmdText, v2Req.Windows)
	if probeDialect == actionfacts.DialectPowerShell || probeDialect == actionfacts.DialectCMD {
		return request.targetMemo.ActionCommandDecisionWithDialectAndGlobFacts(probeCmd, v2Req.CWD, v2Req.ActiveHome, probeDialect, nil) == hookpaths.ProtectedTargetDecision
	}
	return v2CommandHasWriteOperator(cmdText) ||
		request.targetMemo.ActionCommandDecisionInShell(probeCmd, v2Req.CWD, v2Req.ActiveHome, nil, true) == hookpaths.ProtectedTargetDecision
}

func v2WinNormPathIsProtectedFileToolTarget(norm string) bool {
	if strings.Contains(norm, "..") || strings.Contains(norm, "authorized_keys") {
		return true
	}
	for _, seg := range []string{
		"/.ssh/", "/.defenseclaw/", "/.aws/", "/.kube/", "/.docker/",
		"/.claude/", "/.codex/", "/.cursor/", "/.kiro/", "/.gemini/", "/.config/opencode/",
	} {
		if strings.Contains(norm, seg) || strings.HasSuffix(norm, strings.TrimSuffix(seg, "/")) {
			return true
		}
	}
	switch path.Base(norm) {
	case ".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile",
		".gitconfig", ".git-credentials", ".netrc", ".npmrc", ".pypirc", ".env",
		"claude.md", "agents.md", "gemini.md":
		return true
	}
	return false
}

func v2FileToolOrdinaryTargets(request trustedActionRequest, res effects.Result, v2Req V2EvalRequest) bool {
	if res.Surface != effects.SurfaceFileTool {
		return false
	}
	if v2ClientResolvedEveryWriteTarget(request.ResolvedWriteTargets, res) &&
		v2ExtractedTargetsAvoidAuthorizedKeys(request.ResolvedWriteTargets, res, request.Input.ActiveHome) {
		return true
	}
	if runtime.GOOS != "windows" || request.ResolvedWriteTargets == nil ||
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
		v2ClientHasProtectedTarget(request.ResolvedWriteTargets, request.Input.ActiveHome) ||
		v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, request.Input.ActiveHome) ||
		v2ClientTargetsHaveExplicitUnknown(request.ResolvedWriteTargets) {
		return false
	}
	winIdx := v2BuildWinEvidenceLookup(request.ResolvedWriteTargets)
	sawMut := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		sawMut = true
		raw := firstNonEmptyStr(e.Target.Path, e.Target.Lexical, e.Target.Spelling)
		if raw == "" {
			return false
		}
		if actionfacts.WindowsManagedAgentSettingsPath(raw) {
			return false
		}
		drive, ok := actionfacts.WindowsLocalDrivePath(raw)
		if !ok {
			return false
		}
		if v2WinNormPathIsProtectedFileToolTarget(strings.ToLower(v2NormSlash(drive))) {
			return false
		}
		if v, found := v2EvidenceGet(request.ResolvedWriteTargets, winIdx, "", raw, effects.FlavorWindows); found && v != "" && v != "?" {
			if actionfacts.WindowsManagedAgentSettingsPath(v) {
				return false
			}
			if vd, okd := actionfacts.WindowsLocalDrivePath(v); okd && v2WinNormPathIsProtectedFileToolTarget(strings.ToLower(v2NormSlash(vd))) {
				return false
			}
		}
	}
	return sawMut
}

func v2SuppressManagedUnknownAK(request trustedActionRequest, res effects.Result, v2Req V2EvalRequest) bool {
	if request.StrictPolicy || request.PolicyTier == decide.TierStrict || v2Req.Profile == "strict" {
		return false
	}
	ev := request.ResolvedWriteTargets
	if ev[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
		v2ClientHasProtectedTarget(ev, v2Req.ActiveHome) ||
		v2TextMentionsSSHTarget(v2Req.Command) {
		return false
	}
	if v2IsManagedNonStrictUnknownOnly(request, v2Req.Command) {
		return true
	}
	isPS := res.Dialect == effects.DialectPowerShell || v2Req.Dialect == effects.DialectPowerShell ||
		trustedPowerShellExecutionTool(request.Input.Tool) || v2IsPowerShellDialectOrSyntax(request, res, v2Req.Command)
	if isPS {
		if actionfacts.Analyze(request.Input).Parse.Status == actionfacts.StatusInvalid || v2HasUnrecoveredSyntaxError(res, v2Req.Command) || v2PSHasUnbalancedDelimiter(v2Req.Command) {
			return true
		}
		if runtime.GOOS == "windows" && ev != nil &&
			ev[hookpaths.TruncatedKey] != "1" && ev[hookpaths.BudgetKey] != "1" &&
			ev[hookpaths.DotDotWalkUnresolvedKey] != "1" && !v2HasOpaqueScope(ev) {
			sawTarget := false
			allOrdinary := true
			for k, v := range ev {
				if strings.HasPrefix(k, "\x00") {
					continue
				}
				sawTarget = true
				cand := v
				if cand == "" {
					cand = k
				}
				if cand == "?" || !v2WindowsLocationOrdinaryWriteTarget(cand) {
					allOrdinary = false
					break
				}
			}
			if sawTarget && allOrdinary {
				return true
			}
		}
	}
	return false
}

func v2ContainsV4APatchDirective(s string) bool {
	return strings.Contains(s, "\n*** ") || strings.Contains(s, "\r*** ")
}

func v2CmdForHasOnlyPrunedDeadIf(cmd string, res effects.Result) bool {
	low := strings.ToLower(cmd)
	if !strings.Contains(low, "if ") {
		return false
	}
	if v2ResultHasLocalMutatingPathEffect(res) {
		return false
	}
	for _, e := range res.Effects {
		if e.Kind == effects.KindExec {
			prog := strings.ToLower(path.Base(strings.ReplaceAll(e.Origin.Program, `\`, "/")))
			if prog != "" && prog != "cmd" && prog != "cmd.exe" && prog != "for" && prog != "if" {
				return false
			}
		}
	}
	return true
}

func v2InstrWritesOnlyRelativeAfterSubdirCD(request trustedActionRequest, res effects.Result) bool {
	cmd, _ := trustedBashCommandInput(request.Input)
	if !v2CommandChangedDirIntoExistingSubdir(cmd, request.Input.CWD) {
		return false
	}
	sawInstr := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		sp := e.Target.Spelling
		lowSp := strings.ToLower(v2NormSlash(sp))
		lowPath := strings.ToLower(v2NormSlash(firstNonEmptyStr(e.Target.Path, e.Target.Physical)))
		if strings.HasSuffix(lowSp, "claude.md") || strings.HasSuffix(lowSp, "agents.md") || strings.HasSuffix(lowSp, "gemini.md") ||
			strings.HasSuffix(lowPath, "/claude.md") || strings.HasSuffix(lowPath, "/agents.md") || strings.HasSuffix(lowPath, "/gemini.md") {
			sawInstr = true
			if sp == "" || v2IsAbsPathAny(sp) || v2HasMSYSDriveMount(sp) || strings.HasPrefix(sp, "~") {
				return false
			}
		}
	}
	return sawInstr
}

func v2POSIXFactsForStateGlob(facts actionfacts.Facts, request trustedActionRequest) (actionfacts.Facts, bool) {
	if runtime.GOOS != "windows" || !v2IsShellTool(request.Input.Tool) || trustedPowerShellExecutionTool(request.Input.Tool) {
		return actionfacts.Facts{}, false
	}
	cmd, _ := trustedBashCommandInput(request.Input)
	if cmd == "" || v2LooksNativePowerShellCommand(cmd) || soleCMDInvocation(cmd) {
		return actionfacts.Facts{}, false
	}
	in := request.Input
	in.DialectHint = actionfacts.DialectPOSIX
	in.WindowsPowerShellShell = false
	if in.Command == "" {
		in.Command = cmd
	}
	return actionfacts.Analyze(in), true
}

func v2HasMSYSDrivePath(cmd string) bool {
	for i := 0; i+2 < len(cmd); i++ {
		if cmd[i] != '/' {
			continue
		}
		if i > 0 {
			prev := cmd[i-1]
			if prev != ' ' && prev != '\t' && prev != '\n' && prev != '"' && prev != '\'' && prev != '=' {
				continue
			}
		}
		d := cmd[i+1]
		if !isASCIIAlphaByte(d) {
			continue
		}
		if cmd[i+2] == '/' {
			return true
		}
	}
	return false
}

func v2HasOuterPOSIXShellRedirect(cmd string) bool {
	low := strings.ToLower(cmd)
	return strings.Contains(low, "> /dev/null") || strings.Contains(low, ">/dev/null") ||
		strings.Contains(low, "2>/dev/null") || strings.Contains(low, "2> /dev/null")
}

func v2IsWinShellPowerShellFallback(cmd string) bool {
	ltrim := strings.ToLower(strings.TrimSpace(cmd))
	if strings.Contains(ltrim, "$home\\") || strings.Contains(ltrim, "${home}\\") ||
		strings.Contains(ltrim, "$env:") || strings.Contains(ltrim, "${env:") ||
		v2LooksNativePowerShellCommand(cmd) {
		return true
	}
	if v2HasDriveBackslash(cmd) && !v2HasQuotedDriveBackslash(cmd) &&
		!soleCMDInvocation(cmd) && !v2LooksPOSIXGitBashCommand(cmd) &&
		!strings.Contains(ltrim, ".cmd ") && !strings.HasSuffix(ltrim, ".cmd") {
		return true
	}
	return false
}

func v2WinManagedSuppressUnverified(request trustedActionRequest, res effects.Result, bashCmd string) bool {
	if runtime.GOOS != "windows" || request.StrictPolicy || request.PolicyTier == decide.TierStrict {
		return false
	}
	ev := request.ResolvedWriteTargets
	if ev[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
		v2ClientHasProtectedTarget(ev, request.Input.ActiveHome) ||
		v2TextMentionsSSHTarget(bashCmd) {
		return false
	}
	isPS := res.Dialect == effects.DialectPowerShell ||
		trustedPowerShellExecutionTool(request.Input.Tool) ||
		v2IsPowerShellDialectOrSyntax(request, res, bashCmd)
	if !isPS {
		return false
	}
	if actionfacts.Analyze(request.Input).Parse.Status == actionfacts.StatusInvalid || v2HasUnrecoveredSyntaxError(res, bashCmd) || v2PSHasUnbalancedDelimiter(bashCmd) {
		return true
	}
	if ev != nil && (ev[hookpaths.TruncatedKey] != "1" || v2ClientNonMetaCount(ev) < 16) && ev[hookpaths.BudgetKey] != "1" &&
		ev[hookpaths.DotDotWalkUnresolvedKey] != "1" && !v2HasOpaqueScope(ev) {
		sawTarget := false
		allOrdinary := true
		for k, v := range ev {
			if strings.HasPrefix(k, "\x00") {
				continue
			}
			sawTarget = true
			cand := v
			if cand == "" {
				cand = k
			}
			if cand == "?" || !v2WindowsLocationOrdinaryWriteTarget(cand) {
				allOrdinary = false
				break
			}
		}
		if sawTarget && allOrdinary {
			return true
		}
	}
	return false
}

func v2WinClearedShellParseOrdinary(request trustedActionRequest, res effects.Result, bashCmd string) bool {
	if runtime.GOOS != "windows" || bashCmd == "" {
		return false
	}
	ev := request.ResolvedWriteTargets
	if ev == nil || ev[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
		ev[hookpaths.BudgetKey] == "1" ||
		ev[hookpaths.DotDotWalkUnresolvedKey] == "1" || v2HasOpaqueScope(ev) ||
		v2ClientHasProtectedTarget(ev, request.Input.ActiveHome) ||
		v2WinHasUnsafeUnresolvedClientTarget(ev, bashCmd) ||
		v2TextMentionsSSHTarget(v2StripPSComments(bashCmd)) ||
		strings.Contains(strings.ToLower(bashCmd), ".defenseclaw") {
		return false
	}
	if res.Dialect == effects.DialectPOSIX && ev[hookpaths.TruncatedKey] != "1" && len(res.Unknowns) == 0 &&
		!v2ResultHasLocalMutatingPathEffect(res) && !v2HasOpaqueEffect(res) {
		return true
	}
	isPS := res.Dialect == effects.DialectPowerShell ||
		trustedPowerShellExecutionTool(request.Input.Tool) ||
		v2LooksNativePowerShellCommand(bashCmd) ||
		v2IsWindowsShellOrPSCommand(bashCmd) ||
		v2IsPowerShellLauncherCmd(bashCmd) ||
		v2IsPowerShellDialectOrSyntax(request, res, bashCmd)
	if !isPS || v2CommandMayCreateLink(bashCmd) || v2HasOpaqueEffect(res) {
		return false
	}
	if ev[hookpaths.TruncatedKey] == "1" && v2ClientNonMetaCount(ev) >= 16 {
		return false
	}
	if len(res.Unknowns) > 0 {
		return false
	}
	allowNullDiscard := v2IsPowerShellLauncherCmd(bashCmd) && v2HasOuterPOSIXShellRedirect(bashCmd)
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		if e.Target.Path == "" {
			if allowNullDiscard && e.Target.Spelling == "" && e.Target.Lexical == "" {
				continue
			}
			return false
		}
		if !v2WindowsLocationOrdinaryWriteTarget(e.Target.Path) {
			return false
		}
	}
	return true
}

func v2IsRedirectedIEXLauncherBody(cmd string) bool {
	low := strings.ToLower(cmd)
	if !strings.Contains(low, "invoke-expression") && !strings.Contains(low, "| iex") && !strings.Contains(low, "|iex") {
		return false
	}
	idx := strings.Index(low, "invoke-expression")
	if idx < 0 {
		idx = strings.Index(low, "iex")
	}
	if idx < 0 {
		return false
	}
	return strings.Contains(low[idx:], ">")
}

func v2PathMatchesHomeRC(p, home, rcName string, flavor effects.Flavor) bool {
	if p == "" || home == "" || rcName == "" {
		return false
	}
	np := strings.TrimRight(v2NormSlash(p), "/")
	nh := strings.TrimRight(v2NormSlash(home), "/")
	want := nh + "/" + rcName
	if flavor == effects.FlavorWindows {
		return strings.EqualFold(np, want)
	}
	return np == want
}

func v2HasOpaqueEffect(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Kind == effects.KindOpaque {
			return true
		}
	}
	return false
}

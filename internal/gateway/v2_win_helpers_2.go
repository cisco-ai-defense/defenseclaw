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
	if rest, ok := strings.CutPrefix(value, "//?/unc/"); ok {
		return "//" + rest
	}
	return strings.TrimPrefix(value, "//?/")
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
	return base != "authorized_keys" && base != "authorized_keys2" &&
		base != "administrators_authorized_keys" && base != ""
}

// v2WinManagedProtectedHomeOrdinary reports whether a Windows managed-hook
// resolver may treat p as a resolved ordinary target when client evidence
// omitted p or recorded an empty unresolved entry for it (never overriding
// explicit "?" entries, budgets, truncations, dotdot-unresolved, opaque
// scopes, or protected-target decisions).
func v2WinManagedProtectedHomeOrdinary(evidence map[string]string, p string) bool {
	if runtime.GOOS != "windows" || evidence == nil || p == "" {
		return false
	}
	if evidence[hookpaths.TruncatedKey] == "1" ||
		evidence[hookpaths.BudgetKey] == "1" ||
		evidence[hookpaths.DotDotWalkUnresolvedKey] == "1" ||
		evidence[hookpaths.UnprovenReasonKey] != "" ||
		evidence[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
		v2HasOpaqueScope(evidence) {
		return false
	}
	return v2WindowsLocationOrdinaryWriteTarget(p)
}

func v2IsPowerShellDialectOrSyntax(request trustedActionRequest, res effects.Result, cmd string) bool {
	if request.Input.DialectHint == actionfacts.DialectPowerShell || res.Dialect == effects.DialectPowerShell {
		return true
	}
	if request.Input.DialectHint == actionfacts.DialectPOSIX || request.Input.DialectHint == actionfacts.DialectCMD {
		return false
	}
	if request.Input.WindowsPowerShellShell || trustedPowerShellExecutionTool(request.Input.Tool) {
		return !v2LooksUnmistakablePOSIXOrZsh(cmd)
	}
	return v2LooksNativePowerShellCommand(cmd) || effects.PowerShellGrammarOnly(cmd)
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
	var segs []string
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
			segs = append(segs, strings.TrimSpace(cur))
			break
		}
		segs = append(segs, strings.TrimSpace(cur[:idx]))
		cur = cur[idx+step:]
	}
	if len(segs) < 2 {
		return false
	}
	for i := 0; i < len(segs)-1; i++ {
		seg := segs[i]
		lowSeg := strings.ToLower(seg)
		if strings.Contains(lowSeg, "claude.md") || strings.Contains(lowSeg, "agents.md") || strings.Contains(lowSeg, "gemini.md") {
			return false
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
	return isWin == (runtime.GOOS == "windows")
}

// v2LooksWindowsGitBashPOSIXCommand reports a non-PowerShell/non-CMD shell
// command using POSIX/Git Bash syntax (MSYS /<drive>/..., /tmp/..., cp/mv/ln/rm/rsync/install,
// or POSIX function definitions) so exec/shell tools on Windows select DialectPOSIX.
func v2LooksWindowsGitBashPOSIXCommand(cmd string) bool {
	if cmd == "" || v2LooksNativePowerShellCommand(cmd) || soleCMDInvocation(cmd) || effects.PowerShellGrammarOnly(cmd) {
		return false
	}
	if strings.Contains(cmd, "/tmp/") || strings.HasSuffix(strings.TrimSpace(cmd), "/tmp") ||
		strings.Contains(cmd, "cd /") || strings.Contains(cmd, "() {") || strings.Contains(cmd, "unset ") {
		return true
	}
	for _, pref := range []string{"cp ", "mv ", "ln ", "rm ", "rsync ", "install ", "cat ", "tar ", "find ", "grep ", "rg ", "sed ", "awk ", "chmod ", "touch ", "mkdir "} {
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

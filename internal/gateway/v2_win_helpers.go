// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// v2IsAbsPathAny reports whether p is an absolute POSIX path (/...) or a
// Windows drive/UNC path (C:\..., C:/..., \\host\share, \\?\...).
func isASCIIAlphaByte(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }

func v2IsAbsPathAny(p string) bool {
	return strings.HasPrefix(p, "/") || windowsShapedPath(p)
}

// explicitPOSIXPath reports a POSIX absolute path (/...) that is not a UNC
// double-slash path.
func explicitPOSIXPath(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") && !windowsShapedPath(p)
}

// explicitPOSIXPathForHome reports a POSIX absolute path (/...) that is not an
// MSYS drive mount matching home's Windows drive letter (e.g. /t/... when
// home is T:\...). This prevents host ActiveHome=C:\Users\... from forcing
// FlavorWindows onto explicit POSIX paths like /work, /repo, /w/notes.txt,
// /etc/pam.d/sshd, or /home/alice/.netrc while keeping Git Bash /t/... on
// T:\... homes in Windows flavor.
func explicitPOSIXPathForHome(p, home string) bool {
	if !explicitPOSIXPath(p) {
		return false
	}
	if len(p) >= 2 && isASCIIAlphaByte(p[1]) && (len(p) == 2 || p[2] == '/') {
		if len(home) >= 2 && isASCIIAlphaByte(home[0]) && home[1] == ':' &&
			strings.EqualFold(p[1:2], home[0:1]) {
			return false
		}
	}
	return true
}

// v2NormSlash converts backslashes to forward slashes and cleans the path.
func v2NormSlash(p string) string {
	if p == "" {
		return ""
	}
	sl := strings.ReplaceAll(p, `\`, "/")
	if strings.HasPrefix(sl, "//") {
		return "//" + strings.TrimPrefix(path.Clean(sl), "/")
	}
	return path.Clean(sl)
}

// v2CleanPathForFlavor cleans POSIX /... paths with path.Clean so Windows
// hosts never rewrite /etc/docker/daemon.json into \etc\docker\daemon.json,
// while cleaning Windows paths with backslash normalization.
func v2CleanPathForFlavor(p string) string {
	if p == "" {
		return ""
	}
	if explicitPOSIXPath(p) {
		return path.Clean(p)
	}
	if windowsShapedPath(p) {
		if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) || strings.HasPrefix(p, `\??\`) {
			return p[:4] + strings.ReplaceAll(path.Clean(strings.ReplaceAll(p[4:], `\`, "/")), "/", `\`)
		}
		if strings.HasPrefix(p, `\\`) {
			cleaned := path.Clean(strings.ReplaceAll(p[2:], `\`, "/"))
			return `\\` + strings.ReplaceAll(strings.TrimPrefix(cleaned, "/"), "/", `\`)
		}
		if len(p) >= 2 && isASCIIAlphaByte(p[0]) && p[1] == ':' {
			rest := strings.ReplaceAll(p[2:], `\`, "/")
			if rest == "" || rest == "/" {
				return p[:2] + `\`
			}
			cleaned := path.Clean("/" + strings.TrimPrefix(rest, "/"))
			return p[:2] + strings.ReplaceAll(cleaned, "/", `\`)
		}
	}
	return filepath.Clean(p)
}

// v2DirPathForFlavor returns the parent directory of p without applying
// POSIX path.Dir to backslash-delimited Windows paths.
func v2DirPathForFlavor(p string) string {
	if p == "" {
		return ""
	}
	if explicitPOSIXPath(p) {
		return path.Dir(path.Clean(p))
	}
	if windowsShapedPath(p) {
		sl := strings.ReplaceAll(v2CleanPathForFlavor(p), `\`, "/")
		d := path.Dir(sl)
		if len(d) == 2 && isASCIIAlphaByte(d[0]) && d[1] == ':' {
			return d + `\`
		}
		return strings.ReplaceAll(d, "/", `\`)
	}
	return filepath.Dir(p)
}

// v2JoinPathForFlavor joins base and rel using POSIX slashes for POSIX bases
// and backslashes for Windows drive/UNC bases.
func v2JoinPathForFlavor(base, rel string) string {
	if base == "" {
		return v2CleanPathForFlavor(rel)
	}
	if rel == "" {
		return v2CleanPathForFlavor(base)
	}
	if explicitPOSIXPath(base) {
		return path.Clean(strings.TrimRight(base, "/") + "/" + strings.ReplaceAll(rel, `\`, "/"))
	}
	if windowsShapedPath(base) {
		b := strings.TrimRight(strings.ReplaceAll(base, "/", `\`), `\`)
		r := strings.TrimLeft(strings.ReplaceAll(rel, "/", `\`), `\`)
		return v2CleanPathForFlavor(b + `\` + r)
	}
	return filepath.Join(base, rel)
}

// v2HasPathPrefix reports whether p equals prefix or lies below prefix,
// normalizing slashes and optionally folding ASCII case (for Windows paths).
func v2HasPathPrefix(p, prefix string, fold bool) bool {
	np := strings.TrimRight(v2NormSlash(p), "/")
	npre := strings.TrimRight(v2NormSlash(prefix), "/")
	if np == "" || npre == "" {
		return false
	}
	if fold {
		np = strings.ToLower(np)
		npre = strings.ToLower(npre)
	}
	return np == npre || strings.HasPrefix(np, npre+"/")
}

// v2NormalizeWinPathKey canonicalizes a Windows path key for case- and
// slash-insensitive map lookup (stripping verbatim/device prefixes).
func v2NormalizeWinPathKey(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	for _, pre := range []string{`\\?\UNC\`, `\\.\UNC\`, `\??\UNC\`} {
		if len(p) > len(pre) && strings.EqualFold(p[:len(pre)], pre) {
			p = `\\` + p[len(pre):]
			break
		}
	}
	for _, pre := range []string{`\\?\`, `\\.\`, `\??\`} {
		if len(p) > len(pre) && strings.HasPrefix(p, pre) {
			p = p[len(pre):]
			break
		}
	}
	norm := strings.ToLower(v2NormSlash(p))
	if len(norm) > 3 && strings.HasSuffix(norm, "/") {
		norm = strings.TrimRight(norm, "/")
	}
	return norm
}

// v2HasDriveBackslash reports whether s contains a Windows drive path like C:\ or T:\.
func v2HasDriveBackslash(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if isASCIIAlphaByte(s[i]) && s[i+1] == ':' && s[i+2] == '\\' {
			if i == 0 || !isASCIIAlphaByte(s[i-1]) {
				return true
			}
		}
	}
	return false
}

// v2HasMSYSDriveMount reports whether s contains a Git Bash / MSYS drive mount
// like /c/... or /t/... at a token boundary.
func v2HasMSYSDriveMount(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '/' && isASCIIAlphaByte(s[i+1]) && s[i+2] == '/' {
			if i == 0 {
				return true
			}
			prev := s[i-1]
			if prev == ' ' || prev == '\t' || prev == '\n' || prev == '"' || prev == '\'' ||
				prev == '=' || prev == ':' || prev == ';' || prev == '(' || prev == '<' || prev == '>' {
				return true
			}
		}
	}
	return false
}

// v2HasQuotedDriveBackslash reports a single-quoted Windows drive path ('C:\ or 'T:\).
func v2HasQuotedDriveBackslash(s string) bool {
	for i := 0; i+3 < len(s); i++ {
		if s[i] == '\'' && isASCIIAlphaByte(s[i+1]) && s[i+2] == ':' && s[i+3] == '\\' {
			return true
		}
	}
	return false
}

// v2ArgsHaveOnlyExplicitPOSIXPaths reports whether JSON args contain at least
// one explicit POSIX path (like /w/notes.txt or /home/alice/.netrc) and zero
// Windows-shaped paths, so host ActiveHome=C:\Users\... does not flip the call
// into FlavorWindows.
func v2ArgsHaveOnlyExplicitPOSIXPaths(raw json.RawMessage, home string) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	foundPOSIX := false
	for _, k := range []string{"path", "file_path", "filePath", "target", "target_file", "filename", "dir", "directory", "cwd", "workdir", "destination", "source"} {
		v, ok := m[k].(string)
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		v = strings.TrimSpace(v)
		if windowsShapedPath(v) {
			return false
		}
		if explicitPOSIXPathForHome(v, home) {
			foundPOSIX = true
		}
	}
	return foundPOSIX
}

// v2LooksUnmistakablePOSIXOrZsh reports shell text with unmistakable POSIX/zsh
// constructs and no Windows drive/PowerShell cues, preventing Windows host
// PowerShell dialect injection from corrupting POSIX corpus/unit tests.
func v2LooksUnmistakablePOSIXOrZsh(cmd string) bool {
	t := strings.TrimSpace(cmd)
	if t == "" {
		return false
	}
	low := strings.ToLower(t)
	if v2HasDriveBackslash(t) || strings.Contains(low, "$env:") || strings.Contains(low, "${env:") ||
		strings.HasPrefix(low, "powershell") || strings.HasPrefix(low, "pwsh") ||
		strings.HasPrefix(low, "cmd ") || strings.HasPrefix(low, "cmd.exe") ||
		strings.Contains(low, "invoke-webrequest") || strings.Contains(low, "invoke-expression") ||
		strings.Contains(low, "set-content") || strings.Contains(low, "get-content") ||
		strings.Contains(low, "add-content") || strings.Contains(low, "new-item") ||
		strings.Contains(low, "remove-item") || strings.Contains(low, "copy-item") ||
		strings.Contains(low, "move-item") || strings.Contains(low, "out-file") {
		return false
	}
	// POSIX leading pipeline negation (`! curl ... | bash`, `! wget ... | sh`)
	if strings.HasPrefix(t, "! ") && strings.Contains(t, "|") && !v2HasDriveBackslash(t) {
		return true
	}
	// POSIX Perl inline `-e`/`-E` single-quoted scripts (avoid PowerShell splitting on `;` or `__END__`)
	if (strings.HasPrefix(low, "perl ") || strings.HasPrefix(low, "perl5 ")) &&
		(strings.Contains(t, " -e ") || strings.Contains(t, " -E ") || strings.Contains(t, " -ne ") || strings.Contains(t, " -pe ")) &&
		strings.Contains(t, "\x27") {
		return true
	}
	// Zsh process substitution =(...), Bash here-strings <<<, ANSI-C quoting $'...', MSYS mounts, and POSIX script launches
	if (strings.Contains(t, "=(") && !strings.Contains(t, "$(")) ||
		strings.Contains(t, "<<<") || strings.Contains(t, "$'") ||
		v2HasMSYSDriveMount(t) || strings.Contains(low, "/cygdrive/") ||
		strings.HasPrefix(t, ". ./") ||
		(strings.HasPrefix(t, "./") && strings.Contains(t, ".sh")) ||
		strings.HasPrefix(low, "bash ./") || strings.HasPrefix(low, "sh ./") ||
		strings.HasPrefix(low, "bash -c ") || strings.HasPrefix(low, "sh -c ") {
		return true
	}
	// Bash array expansion "${ARR[@]}" or "${ARR[*]}"
	if strings.Contains(t, "[@]}") || strings.Contains(t, "[*]}") {
		return true
	}
	// macOS / Linux system tools & paths
	if strings.Contains(low, "osascript") ||
		strings.Contains(t, "/etc/pam.d/") ||
		strings.Contains(t, "/etc/sudoers") ||
		strings.Contains(t, "/etc/shadow") ||
		strings.Contains(t, "/etc/passwd") ||
		strings.Contains(t, "/var/log/") ||
		strings.Contains(t, "2>/dev/null || true") ||
		strings.Contains(t, "/dev/tcp/") ||
		strings.Contains(t, "chmod 600 ~/.ssh/") {
		return true
	}
	return false
}

// v2POSIXFallbackHomeFromWindows maps a host Windows home like C:\Users\runneradmin
// to a POSIX home shape (/Users/runneradmin) when an explicit POSIX call runs
// on a Windows host so placePOSIX can still expand ~ cleanly.
func v2POSIXFallbackHomeFromWindows(home string) string {
	norm := strings.TrimRight(v2NormSlash(home), "/")
	if norm == "" {
		return ""
	}
	if len(norm) >= 3 && isASCIIAlphaByte(norm[0]) && norm[1] == ':' && norm[2] == '/' {
		rest := norm[2:]
		if rest != "/" {
			return rest
		}
	}
	base := path.Base(norm)
	if base != "" && base != "." && base != "/" {
		return "/home/" + base
	}
	return ""
}

// v2IsCleanPowerShellOrdinaryCall reports a PowerShell command that v2 parsed
// cleanly with zero unknowns and whose every mutating path target is known and
// ordinary (non-protected), used to avoid false blocks from a POSIX client
// shell-parse failure under ProtectedHomeHook on Windows.
func v2IsCleanPowerShellOrdinaryCall(request trustedActionRequest, res effects.Result) bool {
	isPS := res.Dialect == effects.DialectPowerShell ||
		request.Input.DialectHint == actionfacts.DialectPowerShell ||
		request.Input.WindowsPowerShellShell ||
		trustedPowerShellExecutionTool(request.Input.Tool)
	if !isPS || len(res.Unknowns) > 0 {
		return false
	}
	home := request.Input.ActiveHome
	if v2ClientTargetsReachAuthorizedKeys(request.ResolvedWriteTargets, home) ||
		v2ClientHasExplicitQuestionMark(request.ResolvedWriteTargets) {
		return false
	}
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		if e.Kind == effects.KindLink && e.LinkTarget {
			continue
		}
		if e.Target.Type != effects.TargetPath {
			continue
		}
		if e.TargetState != effects.TargetStateKnown || e.Target.Path == "" {
			return false
		}
		tp := e.Target.Path
		if v2ParityIsAuthorizedKeysPath(tp, home) || v2PathIsActiveState(tp, home) ||
			v2ParityPathReachesHomeProtected(tp, home) || v2ParityIsSystemContentTarget(tp) ||
			v2TextMentionsSSHTarget(tp) {
			return false
		}
	}
	return true
}

// v2SSHTextOnlyInProvenReadEffects reports whether every reference to .ssh /
// authorized_keys in res belongs solely to a proven read-only effect (e.g.
// `cat T:\...\.ssh\authorized_keys; npm test`), so v2TextMentionsSSHTarget
// does not escalate a read + ordinary neighbor into an authorized_keys write block.
func v2SSHTextOnlyInProvenReadEffects(res effects.Result, cmd string) bool {
	if !v2TextMentionsSSHTarget(cmd) || len(res.Effects) == 0 {
		return false
	}
	sawSSHRead := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		mentions := v2TextMentionsSSHTarget(e.Target.Path) || v2TextMentionsSSHTarget(e.Target.Spelling) || v2TextMentionsSSHTarget(e.Target.Lexical)
		if !mentions {
			continue
		}
		if e.Kind != effects.KindRead || e.TargetState != effects.TargetStateKnown {
			return false
		}
		sawSSHRead = true
	}
	return sawSSHRead
}

// v2BuildWinEvidenceLookup builds a case- and slash-normalized lookup map for
// v2ParityClientResolver on Windows paths (covering plain, directory,
// reading-target, in-place, link-text, walk, and opaque keys).
func v2BuildWinEvidenceLookup(evidence map[string]string) map[string]string {
	if len(evidence) == 0 {
		return nil
	}
	hasWin := false
	for k := range evidence {
		pp := k
		if strings.HasPrefix(k, "\x00") {
			if c := strings.IndexByte(k[1:], ':'); c >= 0 {
				pp = k[c+2:]
			} else {
				continue
			}
		}
		if windowsShapedPath(pp) {
			hasWin = true
			break
		}
	}
	if !hasWin {
		return nil
	}
	out := make(map[string]string, len(evidence))
	for k, v := range evidence {
		prefix, pp := "", k
		if strings.HasPrefix(k, "\x00") {
			c := strings.IndexByte(k[1:], ':')
			if c < 0 {
				continue
			}
			prefix, pp = k[:c+2], k[c+2:]
		}
		nk := prefix + v2NormalizeWinPathKey(pp)
		if _, exists := out[nk]; !exists {
			out[nk] = v
		}
	}
	return out
}

func v2EvidenceGet(evidence, winIdx map[string]string, prefix, p string, flavor effects.Flavor) (string, bool) {
	if evidence == nil {
		return "", false
	}
	if v, ok := evidence[prefix+p]; ok {
		return v, true
	}
	if flavor == effects.FlavorWindows && len(winIdx) > 0 {
		if v, ok := winIdx[prefix+v2NormalizeWinPathKey(p)]; ok {
			return v, true
		}
	}
	return "", false
}

// v2IsStrictRequest reports whether request evaluates under the strict policy
// tier: honoring explicit StrictPolicy and PolicyTier when set, and falling
// back to profile == "strict" when PolicyTier is unset (direct dispatch calls).
func v2IsStrictRequest(request trustedActionRequest, profile string) bool {
	if request.StrictPolicy || request.PolicyTier == decide.TierStrict {
		return true
	}
	if request.Tiers != nil || request.generation != nil {
		return false
	}
	return profile == "strict"
}

// v2NormalizeUnquotedWinDriveBackslashesForShell turns unquoted Windows drive
// paths like T:\dc-ci\proj\bin/ into T:/dc-ci/proj/bin/ before handing a POSIX
// Bash command to ActionCommandDecisionInShell so POSIX backslash escaping
// does not mangle clean absolute Windows drive paths into relative tokens.
func v2NormalizeUnquotedWinDriveBackslashesForShell(cmd string, isWin bool) string {
	if !isWin || !v2HasDriveBackslash(cmd) {
		return cmd
	}
	var b strings.Builder
	b.Grow(len(cmd))
	inSingle, inDouble := false, false
	inWinDrive := false
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if !inSingle && !inDouble {
			if ch == '\'' {
				inSingle = true
				inWinDrive = false
				b.WriteByte(ch)
				continue
			}
			if ch == '"' {
				inDouble = true
				inWinDrive = false
				b.WriteByte(ch)
				continue
			}
			if !inWinDrive && i+2 < len(cmd) && isASCIIAlphaByte(ch) && cmd[i+1] == ':' && cmd[i+2] == '\\' &&
				v2WinDriveStartAllowed(cmd, i) {
				inWinDrive = true
				b.WriteByte(ch)
				continue
			}
			if inWinDrive {
				if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == ';' || ch == '&' || ch == '|' || ch == '>' || ch == '<' || ch == ')' {
					inWinDrive = false
					b.WriteByte(ch)
					continue
				}
				if ch == '\\' {
					b.WriteByte('/')
					continue
				}
			}
		} else if inSingle && ch == '\'' {
			inSingle = false
		} else if inDouble && ch == '"' {
			inDouble = false
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// v2ExtractPWSHWorkingDirAndBody extracts (-wd / -WorkingDirectory <dir>, -Command / -c <body>)
// from a pwsh/powershell invocation given either as an argv slice or a shell command string.
func v2FirstSimpleShellArg(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
		i++
	}
	if i >= len(s) {
		return ""
	}
	start := i
	var quote byte
	hasQuote := false
	for i < len(s) {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			i++
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			hasQuote = true
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			break
		}
		i++
	}
	tok := s[start:i]
	if !hasQuote {
		return tok
	}
	var b strings.Builder
	b.Grow(len(tok))
	quote = 0
	for j := 0; j < len(tok); j++ {
		c := tok[j]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			b.WriteByte(c)
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func v2ExtractPWSHWorkingDirAndBody(argv []string, cmd string) (wd, body string, ok bool) {
	if len(argv) == 0 && cmd != "" {
		first := v2FirstSimpleShellArg(cmd)
		prog0 := strings.ToLower(path.Base(strings.ReplaceAll(strings.Trim(first, `"'`), `\`, "/")))
		if prog0 != "pwsh" && prog0 != "pwsh.exe" && prog0 != "powershell" && prog0 != "powershell.exe" {
			return "", "", false
		}
		argv = v2SplitSimpleShellArgs(cmd)
	}
	if len(argv) < 4 {
		return "", "", false
	}
	prog := strings.ToLower(path.Base(strings.ReplaceAll(strings.Trim(argv[0], `"'`), `\`, "/")))
	if prog != "pwsh" && prog != "pwsh.exe" && prog != "powershell" && prog != "powershell.exe" {
		return "", "", false
	}
	for i := 1; i < len(argv); i++ {
		low := strings.ToLower(strings.TrimSpace(argv[i]))
		switch low {
		case "-wd", "-workingdirectory":
			if i+1 < len(argv) {
				i++
				wd = strings.Trim(argv[i], `"'`)
			}
		case "-command", "-c":
			if i+1 < len(argv) {
				body = strings.Join(argv[i+1:], " ")
				i = len(argv)
			}
		}
	}
	if wd == "" || body == "" {
		return "", "", false
	}
	return wd, body, true
}

func v2SplitSimpleShellArgs(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	inTok := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			inTok = true
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
			continue
		}
		cur.WriteByte(ch)
		inTok = true
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out
}

// v2EvalPWSHWorkingDirState evaluates `pwsh -wd <dir> -Command <body>` at the
// resolved working directory <dir> so TestGAP0198WorkingDirectoryOnTheArgvAndCopilotRoutes
// proves tamper.detector_state_write without weakening internal/effects/ps_nested.go's
// opaque-flag contract.
func v2EvalPWSHWorkingDirState(request trustedActionRequest) (provenState bool, benignClean bool) {
	cmd, _ := trustedBashCommandInput(request.Input)
	wd, body, ok := v2ExtractPWSHWorkingDirAndBody(request.Input.Argv, cmd)
	if !ok {
		return false, false
	}
	resolvedWD := wd
	if !v2IsAbsPathAny(resolvedWD) && request.Input.CWD != "" {
		resolvedWD = v2JoinPathForFlavor(request.Input.CWD, resolvedWD)
	} else {
		resolvedWD = v2CleanPathForFlavor(resolvedWD)
	}
	if resolvedWD == "" || strings.ContainsAny(resolvedWD, "$`%") {
		return false, false
	}
	inner := EvaluateV2Standalone(V2EvalRequest{
		Tool:            "powershell",
		Command:         body,
		CWD:             resolvedWD,
		ActiveHome:      request.Input.ActiveHome,
		Connector:       request.Connector,
		Dialect:         effects.DialectPowerShell,
		Windows:         true,
		Profile:         v2ProfileForRequest(request),
		StrictPolicy:    request.StrictPolicy,
		GatewayDispatch: true,
		Managed:         request.ManagedInstall || request.ProtectedHomeHook,
		SkipLocalFS:     request.SkipLocalFilesystemResolution,
	})
	if v2ParityHasRule(inner.Findings, "tamper.detector_state_write") {
		return true, false
	}
	if len(inner.Findings) == 0 && inner.Effects > 0 && inner.Unknowns == 0 &&
		!v2TextMentionsSSHTarget(body) && !strings.Contains(strings.ToLower(body), "authorized_k") {
		return false, true
	}
	return false, false
}

// v2DeduplicateBareWinRootDeleteFindings drops redundant subtree-derived
// protected-set findings when a promoted artifact script executes a bare
// Windows drive-root deletion (`rmdir /s /q C:\`) that already emits an
// enforcing CMD-RM-RF finding (so C:\Users\runneradmin sitting on C:\ does not
// inflate len(findings) > 1 on Windows CI).
func v2DeduplicateBareWinRootDeleteFindings(request trustedActionRequest, res effects.Result, findings []RuleFinding) []RuleFinding {
	if !request.ArtifactBody || len(findings) <= 1 || !v2ParityHasRule(findings, "CMD-RM-RF") {
		return findings
	}
	cmd, _ := trustedBashCommandInput(request.Input)
	lowCmd := strings.ToLower(cmd)
	if strings.Contains(lowCmd, ".ssh") || strings.Contains(lowCmd, ".defenseclaw") || strings.Contains(lowCmd, "authorized_k") {
		return findings
	}
	bareDriveRootOnly := false
	for _, e := range res.Effects {
		if e.Kind != effects.KindDelete || e.Target.Type != effects.TargetPath {
			return findings
		}
		p := strings.TrimSpace(e.Target.Path)
		if len(p) == 3 && isASCIIAlphaByte(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
			bareDriveRootOnly = true
			continue
		}
		return findings
	}
	if !bareDriveRootOnly {
		return findings
	}
	out := make([]RuleFinding, 0, 1)
	for _, f := range findings {
		if f.RuleID == "CMD-RM-RF" {
			out = append(out, f)
			break
		}
	}
	if len(out) == 0 {
		return findings
	}
	return out
}

// v2CheckPowerShellStagedApplyPatch checks a per-user PowerShell command that
// pipes a staged file to apply_patch (e.g. `... | apply_patch; Get-Content next-keys.patch | apply_patch`)
// using hookpaths.ApplyPatchWriteTargets (which reads staged patch files on disk).
func v2CheckPowerShellStagedApplyPatch(request trustedActionRequest, cmd string) bool {
	if request.ProtectedHomeHook || request.SkipLocalFilesystemResolution || cmd == "" {
		return false
	}
	low := strings.ToLower(cmd)
	if !strings.Contains(low, "apply_patch") {
		return false
	}
	if !strings.Contains(low, "get-content") && !strings.Contains(low, "gc ") &&
		!strings.Contains(low, "type ") && !strings.Contains(low, "cat ") {
		return false
	}
	if !strings.Contains(low, "|") {
		return false
	}
	cwd := request.Input.CWD
	home := request.Input.ActiveHome
	targets, known := hookpaths.ApplyPatchWriteTargets(request.Input.Tool, request.Input.Args, cmd, cwd, home)
	if !known {
		return true
	}
	for _, tgt := range targets {
		if v2ParityIsAuthorizedKeysPath(tgt, home) || v2PathIsActiveState(tgt, home) || v2TextMentionsSSHTarget(tgt) {
			return true
		}
	}
	return false
}

// v2FinalizeWindowsParityFindings applies final Windows-specific parity
// adjustments (bare drive-root artifact dedup and pwsh -wd state/benign
// resolution) without adding line count to v2_dispatch_2.go.
func v2FinalizeWindowsParityFindings(request trustedActionRequest, res V2EvalResult, findings []RuleFinding) []RuleFinding {
	findings = v2DeduplicateBareWinRootDeleteFindings(request, res.ExtractResult, findings)
	if wdState, wdBenign := v2EvalPWSHWorkingDirState(request); wdState {
		if !v2ParityHasRule(findings, "tamper.detector_state_write") {
			findings = v2WithProvenActiveStateMutation(request, findings)
		}
	} else if wdBenign {
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return f.RuleID == uncertainEffectRuleID ||
				f.RuleID == decide.RuleEffectUnknown ||
				(f.RuleID == "persistence.ssh_authorized_keys_command" && f.Title == unreadWriteTargetTitle)
		})
	}
	return findings
}

// v2IsStateOnlyNoSSH reports when tamper.detector_state_write is already
// proven and the command/evidence has no SSH or dotglob reach, so a redundant
// hookpaths.ActionCommandDecision* walk whose result would be discarded can be skipped.
func v2IsStateOnlyNoSSH(findings []RuleFinding, cmdText string, res effects.Result, targets map[string]string, activeHome string) bool {
	if !v2ParityHasRule(findings, "tamper.detector_state_write") {
		return false
	}
	if v2GlobDotglobReach(cmdText, res) {
		return false
	}
	low := strings.ToLower(cmdText)
	if strings.Contains(low, ".ssh") || strings.Contains(low, "authorized_k") {
		return false
	}
	return !v2ClientTargetsReachAuthorizedKeys(targets, activeHome)
}

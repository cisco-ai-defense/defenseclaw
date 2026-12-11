// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

func v2PrecomputedFactsFromContext(ctx context.Context, in actionfacts.Input) (*actionfacts.Facts, bool) {
	if ctx == nil || in.Command == "" {
		return nil, false
	}
	e, ok := ctx.Value(v2PrecomputedFactsKey{}).(v2PrecomputedFactsEntry)
	if !ok || e.facts == nil {
		return nil, false
	}
	if e.tool == in.Tool && e.command == in.Command && e.cwd == in.CWD && e.home == in.ActiveHome && e.dialect == in.DialectHint {
		return e.facts, true
	}
	return nil, false
}

func v2ClientStateTreeNames(targets map[string]string) map[string]string {
	var names map[string]string
	for key, value := range targets {
		if !strings.HasPrefix(key, hookpaths.StateTreeNamePrefix) {
			continue
		}
		if names == nil {
			names = map[string]string{}
		}
		names[key] = value
	}
	return names
}

func v2ClientResolvedPathTargets(targets map[string]string) map[string]string {
	var paths map[string]string
	for spelling, physical := range targets {
		if (!strings.HasPrefix(spelling, "/") && !filepath.IsAbs(spelling)) ||
			(!strings.HasPrefix(physical, "/") && !filepath.IsAbs(physical)) {
			continue
		}
		if paths == nil {
			paths = map[string]string{}
		}
		paths[spelling] = physical
	}
	for key, text := range targets {
		spelling, ok := strings.CutPrefix(key, hookpaths.LinkTextFactPrefix)
		if !ok || (!strings.HasPrefix(spelling, "/") && !filepath.IsAbs(spelling)) ||
			(!strings.HasPrefix(text, "/") && !filepath.IsAbs(text)) {
			continue
		}
		if _, answered := paths[spelling]; !answered {
			if paths == nil {
				paths = map[string]string{}
			}
			paths[spelling] = text
		}
	}
	return paths
}

func v2ClientWorkingDirectories(targets map[string]string, cwd string) []string {
	var dirs []string
	cwd = filepath.Clean(cwd)
	for key, physical := range targets {
		logical, ok := strings.CutPrefix(key, hookpaths.DirectoryFactPrefix)
		if !ok || !filepath.IsAbs(logical) || !filepath.IsAbs(physical) {
			continue
		}
		if filepath.IsAbs(cwd) && filepath.Clean(logical) != cwd && filepath.Clean(physical) != cwd {
			continue
		}
		dirs = append(dirs, filepath.Clean(logical))
	}
	if client := targets[hookpaths.CWDKey]; !filepath.IsAbs(cwd) && filepath.IsAbs(client) &&
		!slices.Contains(dirs, filepath.Clean(client)) {
		dirs = append(dirs, filepath.Clean(client))
	}
	slices.Sort(dirs)
	return dirs
}

func v2WithLocalWriteAnswers(request trustedActionRequest, answers map[string]string, targets []string) map[string]string {
	if request.SkipLocalFilesystemResolution || request.ProtectedHomeHook || len(targets) == 0 {
		return answers
	}
	for _, target := range targets {
		spellings := []string{actionfacts.OperandPath(target, request.Input.CWD)}
		if raw, steps := actionfacts.StepUpSpelling(target, request.Input.CWD); steps && raw != spellings[0] {
			spellings = append(spellings, raw)
		}
		for _, spelling := range spellings {
			if !filepath.IsAbs(spelling) || len(spelling) > hookpaths.MaxWriteTargetPathBytes {
				continue
			}
			if _, answered := request.ResolvedWriteTargets[spelling]; answered {
				continue
			}
			answer := ""
			if request.targetMemo != nil {
				if physical, ok := request.targetMemo.ResolveWriteTarget(spelling); ok {
					answer = physical
				}
			}
			if answer == "" {
				if text, reached := hookpaths.LinkTextWriteTarget(spelling); reached {
					answer = text
				}
			}
			if answer == "" || filepath.Clean(answer) == filepath.Clean(spelling) {
				continue
			}
			if answers == nil {
				answers = map[string]string{}
			}
			answers[spelling] = answer
		}
	}
	return answers
}

// v2ExactWrappedOrdinaryCurlUpload proves the narrow negative that the plain
// child of a static wrapper (e.g. `time curl -T ...`) has exactly one ordinary
// Kubernetes cache file source, matching origin/main exactWrappedOrdinaryCurlUpload.
func v2ExactWrappedOrdinaryCurlUpload(request trustedActionRequest) bool {
	input := request.Input
	if request.parentPatch != nil {
		input = *request.parentPatch
	}
	command, known := trustedBashCommandInput(input)
	if !known || !strings.Contains(strings.ToLower(command), "curl") {
		return false
	}
	plain, exact, _ := canonicalWrapperPlanOf(request, command).ExactTwin()
	if !exact || plain == command {
		return false
	}
	child := input
	child.Command, child.Args, child.Argv = plain, nil, nil
	facts := actionfacts.Analyze(child)
	if !facts.Authoritative() || len(facts.Commands) != 1 || len(facts.Paths) != 1 || len(facts.Network) != 1 {
		return false
	}
	c := facts.Commands[0]
	base := strings.ToLower(path.Base(strings.ReplaceAll(c.Program, `\`, "/")))
	if c.Effect != actionfacts.EffectExecute || !c.ArgvComplete ||
		(base != "curl" && base != "curl.exe") || !hasOperation(c, actionfacts.OperationUpload) ||
		!hasExternalUpload(facts, c.ID) {
		return false
	}
	for _, flow := range facts.DataFlows {
		if flow.From == actionfacts.DataStdin || flow.To == actionfacts.DataStdin {
			return false
		}
	}
	dataOptions := 0
	for _, arg := range c.Argv[1:] {
		if v2CurlUploadDataOption(arg) {
			dataOptions++
		}
	}
	if dataOptions != 1 {
		return false
	}
	read := facts.Paths[0]
	if read.CommandID != c.ID || read.Access != actionfacts.PathAccessRead ||
		read.Resolved == "" || strings.ContainsAny(read.Resolved, "*?[") {
		return false
	}
	file := path.Clean(strings.ReplaceAll(read.Resolved, `\`, "/"))
	if _, credential := actionfacts.MatchCredentialFileShape(file); credential {
		return false
	}
	_, suffix, inCache := strings.Cut(file, "/.kube/cache/")
	return inCache && (suffix == "notes.txt" ||
		strings.HasPrefix(suffix, "discovery/") || strings.HasPrefix(suffix, "http/"))
}

func v2CurlUploadDataOption(arg string) bool {
	for _, option := range []string{"-T", "-d", "-F", "--upload-file", "--data", "--data-ascii",
		"--data-binary", "--data-raw", "--data-urlencode", "--json", "--form", "--form-string"} {
		if arg == option || strings.HasPrefix(arg, option+"=") ||
			len(option) == 2 && strings.HasPrefix(arg, option) && len(arg) > 2 {
			return true
		}
	}
	return false
}

func v2OverBudgetOwnSSHFolderCopy(request trustedActionRequest, command string) bool {
	rest, ok := v2OwnSSHFolderCopyWithoutHelpers(command, request.Input.ActiveHome)
	if !ok {
		return false
	}
	home := strings.TrimRight(strings.ReplaceAll(request.Input.ActiveHome, `\`, "/"), "/")
	if home == "" {
		return false
	}
	call := effects.Call{Surface: effects.SurfaceShell, Tool: "Bash", Command: rest}
	er := effects.Extract(call, effects.Options{Dialect: effects.DialectPOSIX, Flavor: effects.FlavorPOSIX, Home: home, CWD: request.Input.CWD})
	places := v2RequestHomePlaces(request)
	if v2IsPrivateHomeSSHBackupCopy(call, er, home, places) {
		return true
	}
	if request.guestHomePlaces == nil {
		// Without kit home places, treat any home place outside .ssh as private (origin/main GAP-0922).
		return v2IsPrivateHomeSSHBackupCopy(call, er, home, nil)
	}
	return false
}

func v2OwnSSHFolderCopyWithoutHelpers(command, home string) (string, bool) {
	file, err := shellparse.ParseBashRawErr(command)
	if err != nil {
		return "", false
	}
	home = strings.TrimRight(home, "/")
	var helper func(stmt *syntax.Stmt) bool
	helper = func(stmt *syntax.Stmt) bool {
		if stmt == nil || len(stmt.Redirs) != 0 || stmt.Background || stmt.Coprocess || stmt.Negated {
			return false
		}
		switch cmd := stmt.Cmd.(type) {
		case *syntax.BinaryCmd:
			return cmd.Op == syntax.AndStmt && helper(cmd.X) && helper(cmd.Y)
		case *syntax.CallExpr:
			if len(cmd.Assigns) != 0 || len(cmd.Args) == 0 {
				return false
			}
			for _, arg := range cmd.Args {
				if _, known := hookpaths.StaticWord(arg, home); !known {
					return false
				}
			}
			name, _ := hookpaths.StaticWord(cmd.Args[0], home)
			switch strings.ToLower(path.Base(name)) {
			case "echo", "printf", "true", ":", "pwd":
				return true
			}
		}
		return false
	}
	var kept []string
	printer := syntax.NewPrinter()
	for _, stmt := range file.Stmts {
		if helper(stmt) {
			continue
		}
		var out strings.Builder
		if err := printer.Print(&out, stmt); err != nil {
			return "", false
		}
		kept = append(kept, out.String())
	}
	if len(kept) == 0 {
		return "", false
	}
	return strings.Join(kept, "; "), true
}

// v2CommandTargetsSudoersDropInOnly reports whether non-comment command text
// references /etc/sudoers.d/ without also referencing /etc/sudoers itself.
func v2CommandTargetsSudoersDropInOnly(cmd string) bool {
	if len(cmd) > 64<<10 || (!strings.Contains(cmd, "sudoers.d/") && !strings.Contains(cmd, "SUDOERS.D/")) {
		return false
	}
	stripped := strings.ToLower(v2StripShellComments(cmd))
	if !strings.Contains(stripped, "/etc/sudoers.d/") {
		return false
	}
	// Remove all /etc/sudoers.d/ prefixes; reject if "sudoers" still appears anywhere
	// (catches /etc/./sudoers, /etc//sudoers, cd /etc && ... sudoers, /etc/sudoers.d/../sudoers).
	withoutDropIn := strings.ReplaceAll(stripped, "/etc/sudoers.d/", "")
	return !strings.Contains(withoutDropIn, "sudoers")
}

// v2StripShellComments strips unquoted '#' line comments from shell text.
func v2StripShellComments(cmd string) string {
	if !strings.Contains(cmd, "#") {
		return cmd
	}
	var b strings.Builder
	b.Grow(len(cmd))
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			b.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			b.WriteByte(c)
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			b.WriteByte(c)
			continue
		}
		if c == '#' && !inSingle && !inDouble && (i == 0 || cmd[i-1] == ' ' || cmd[i-1] == '\t' || cmd[i-1] == '\n' || cmd[i-1] == ';') {
			for i < len(cmd) && cmd[i] != '\n' {
				i++
			}
			if i < len(cmd) {
				b.WriteByte('\n')
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// v2AWSKeyOnlyInCurlHAProxyClientIP reports whether every AWS access key ID in
// cmd appears strictly as the option value of curl's --haproxy-clientip flag
// (never in comments, data flags, or another command).
func v2IsShellEnvAssign(tok string) bool {
	name, _, hasEq := strings.Cut(tok, "=")
	if !hasEq || name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && c != '_' && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func v2SplitSingleSimpleCommandTokens(s string) ([]string, bool) {
	var out []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(c)
			continue
		}
		if !inSingle {
			if c == '`' || (c == '$' && i+1 < len(s) && s[i+1] == '(') {
				return nil, false
			}
		}
		if !inSingle && !inDouble {
			switch c {
			case ';', '|', '&', '\n', '\r', '<', '>':
				return nil, false
			case ' ', '\t':
				flush()
				continue
			}
		}
		cur.WriteByte(c)
	}
	if inSingle || inDouble {
		return nil, false
	}
	flush()
	return out, true
}

var reV2OpenAIKeyToken = regexp.MustCompile(`sk-(?:proj-)?[A-Za-z0-9_-]{20,}`)

func v2OpenAIKeyOnlyInURLHostname(raw string) bool {
	if !reV2OpenAIKeyToken.MatchString(raw) || strings.Contains(raw, "\\") {
		return false
	}
	low := strings.ToLower(raw)
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Hostname() == "" || !reV2OpenAIKeyToken.MatchString(u.Hostname()) {
		return false
	}
	if u.User != nil && reV2OpenAIKeyToken.MatchString(u.User.String()) {
		return false
	}
	if reV2OpenAIKeyToken.MatchString(u.Path) || reV2OpenAIKeyToken.MatchString(u.RawPath) ||
		reV2OpenAIKeyToken.MatchString(u.RawQuery) || reV2OpenAIKeyToken.MatchString(u.Fragment) {
		return false
	}
	// Removing the hostname once must leave zero OpenAI key tokens anywhere in raw.
	return !reV2OpenAIKeyToken.MatchString(strings.Replace(raw, u.Hostname(), "", 1))
}

func v2StripSingleTrailingStdoutRedirect(s string, hasKey func(string) bool) (string, bool) {
	inSingle, inDouble, escaped := false, false, false
	gt := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && c == '>' {
			gt = i
			break
		}
	}
	if inSingle || inDouble {
		return "", false
	}
	if gt < 0 {
		return s, true
	}
	if gt == 0 || (s[gt-1] != ' ' && s[gt-1] != '\t') {
		return "", false
	}
	after := s[gt+1:]
	after = strings.TrimPrefix(after, ">")
	if len(after) == 0 || after[0] == '(' || after[0] == '&' || after[0] == '|' || after[0] == '>' || after[0] == '<' {
		return "", false
	}
	target := strings.Trim(after, " \t")
	if target == "" {
		return "", false
	}
	toks, ok := v2SplitSingleSimpleCommandTokens(target)
	if !ok || len(toks) != 1 {
		return "", false
	}
	t := strings.Trim(toks[0], "'\"")
	if t == "" || strings.HasPrefix(t, "-") || strings.ContainsAny(t, "()") || hasKey(t) {
		return "", false
	}
	return strings.TrimSpace(s[:gt]), true
}

func v2AWSKeyOnlyInCurlHAProxyClientIP(cmd string) bool {
	if len(cmd) > 64<<10 || !strings.Contains(cmd, "--haproxy-clientip") {
		return false
	}
	trimmed := strings.TrimSpace(cmd)
	hasPSCallOp := len(trimmed) >= 2 && trimmed[0] == '&' && (trimmed[1] == ' ' || trimmed[1] == '\t')
	// Do not strip '#' comments for curl.exe or PowerShell '&' invocations:
	// cmd.exe treats '#' as a literal argument.
	stripped := trimmed
	if hasPSCallOp {
		stripped = strings.TrimLeft(trimmed[1:], " \t")
	} else if !v2ContainsASCIIFold(trimmed, "curl.exe") {
		stripped = v2StripShellComments(trimmed)
	}
	if !v2ContainsASCIIFold(stripped, "curl") || !strings.Contains(stripped, "--haproxy-clientip") {
		return false
	}
	var ok bool
	stripped, ok = v2StripSingleTrailingStdoutRedirect(stripped, v2HasAWSKeyToken)
	if !ok {
		return false
	}
	toks, ok := v2SplitSingleSimpleCommandTokens(stripped)
	if !ok || len(toks) == 0 {
		return false
	}
	start := 0
	if !hasPSCallOp {
		for start < len(toks) && v2IsShellEnvAssign(toks[start]) {
			if v2HasAWSKeyToken(toks[start]) {
				return false
			}
			start++
		}
	}
	if start >= len(toks) {
		return false
	}
	prog := strings.ToLower(path.Base(strings.ReplaceAll(strings.Trim(toks[start], "'\""), "\\", "/")))
	if prog != "curl" && prog != "curl.exe" {
		return false
	}
	sawKeyInOpt := false
	afterEndOfOpts := false
	for i := start + 1; i < len(toks); i++ {
		tok := strings.Trim(toks[i], "'\"")
		if !afterEndOfOpts && tok == "--" {
			afterEndOfOpts = true
			continue
		}
		if !afterEndOfOpts && strings.HasPrefix(tok, "-") {
			// Match curl flags case-sensitively (-F != -f, -K != -k, -X != -x).
			switch tok {
			case "--haproxy-clientip":
				if i+1 >= len(toks) {
					return false
				}
				nextVal := strings.Trim(toks[i+1], "'\"")
				i++
				if v2HasAWSKeyToken(nextVal) {
					sawKeyInOpt = true
				}
				continue
			case "--haproxy-protocol", "--no-haproxy-protocol", "--next", "--proxytunnel",
				"-4", "--ipv4", "-6", "--ipv6", "-s", "--silent", "-S", "--show-error",
				"-f", "--fail", "-L", "--location", "-k", "--insecure", "-i", "--include",
				"-v", "--verbose", "-I", "--head", "--compressed", "--http1.1", "--http2":
				continue
			case "--noproxy", "--proxy", "-x", "--socks5-hostname", "--cert", "--url", "--resolve", "--connect-to":
				if i+1 >= len(toks) {
					return false
				}
				nextVal := strings.Trim(toks[i+1], "'\"")
				i++
				if v2HasAWSKeyToken(nextVal) {
					return false
				}
				continue
			default:
				if strings.HasPrefix(tok, "--haproxy-clientip=") {
					if v2HasAWSKeyToken(tok[len("--haproxy-clientip="):]) {
						sawKeyInOpt = true
					}
					continue
				}
				matchedOpt := false
				for _, pfx := range []string{"--noproxy=", "--proxy=", "--socks5-hostname=", "--cert=", "--url=", "--resolve=", "--connect-to="} {
					if strings.HasPrefix(tok, pfx) {
						if v2HasAWSKeyToken(tok[len(pfx):]) {
							return false
						}
						matchedOpt = true
						break
					}
				}
				if matchedOpt {
					continue
				}
				// Reject any unlisted flag (-d, --data*, -H, -F, -K, -g, etc.) so option values
				// can never desync and spoof --haproxy-clientip.
				return false
			}
		}
		if v2HasAWSKeyToken(tok) {
			return false
		}
	}
	return sawKeyInOpt
}

// v2OpenAIKeyInCurlHTTPSProxy reports whether cmd is a single simple curl/curl.exe
// command passing an explicit https:// proxy option (--proxy / -x) where EVERY
// OpenAI key token appears strictly inside the proxy or origin URL hostname
// (never in bodies, headers, proxy-user, paths, query strings, userinfo, or after '--').
func v2OpenAIKeyInCurlHTTPSProxy(cmd string) bool {
	if len(cmd) > 64<<10 || (!strings.Contains(cmd, "--proxy") && !strings.Contains(cmd, "-x")) {
		return false
	}
	// Do not strip '#' comments for curl.exe: cmd.exe treats '#' as a literal argument.
	stripped := cmd
	if !v2ContainsASCIIFold(cmd, "curl.exe") {
		stripped = v2StripShellComments(cmd)
	}
	if !reV2OpenAIKeyToken.MatchString(stripped) {
		return false
	}
	toks, ok := v2SplitSingleSimpleCommandTokens(stripped)
	if !ok || len(toks) == 0 {
		return false
	}
	start := 0
	for start < len(toks) && v2IsShellEnvAssign(toks[start]) {
		if reV2OpenAIKeyToken.MatchString(toks[start]) {
			return false
		}
		start++
	}
	if start >= len(toks) {
		return false
	}
	prog := strings.ToLower(path.Base(strings.ReplaceAll(strings.Trim(toks[start], "'\""), "\\", "/")))
	if prog != "curl" && prog != "curl.exe" {
		return false
	}
	sawHTTPSProxy := false
	sawKeyInHost := false
	afterEndOfOpts := false
	for i := start + 1; i < len(toks); i++ {
		tok := strings.Trim(toks[i], "'\"")
		if !afterEndOfOpts && tok == "--" {
			afterEndOfOpts = true
			continue
		}
		if !afterEndOfOpts {
			if tok == "--proxy" || tok == "-x" {
				if i+1 >= len(toks) {
					return false
				}
				val := strings.Trim(toks[i+1], "'\"")
				i++
				sawHTTPSProxy = strings.HasPrefix(strings.ToLower(val), "https://")
				if reV2OpenAIKeyToken.MatchString(val) {
					if !v2OpenAIKeyOnlyInURLHostname(val) {
						return false
					}
					sawKeyInHost = true
				}
				continue
			}
			if strings.HasPrefix(tok, "--proxy=") || (len(tok) > 2 && strings.HasPrefix(tok, "-x") && strings.Contains(strings.ToLower(tok), "://")) {
				val := tok[len("--proxy="):]
				if strings.HasPrefix(tok, "-x") {
					val = tok[2:]
				}
				sawHTTPSProxy = strings.HasPrefix(strings.ToLower(val), "https://")
				if reV2OpenAIKeyToken.MatchString(val) {
					if !v2OpenAIKeyOnlyInURLHostname(val) {
						return false
					}
					sawKeyInHost = true
				}
				continue
			}
			if tok == "--url" {
				if i+1 >= len(toks) {
					return false
				}
				val := strings.Trim(toks[i+1], "'\"")
				i++
				if reV2OpenAIKeyToken.MatchString(val) {
					if !v2OpenAIKeyOnlyInURLHostname(val) {
						return false
					}
					sawKeyInHost = true
				}
				continue
			}
			if strings.HasPrefix(tok, "--url=") {
				val := tok[len("--url="):]
				if reV2OpenAIKeyToken.MatchString(val) {
					if !v2OpenAIKeyOnlyInURLHostname(val) {
						return false
					}
					sawKeyInHost = true
				}
				continue
			}
			if strings.HasPrefix(tok, "-") {
				if reV2OpenAIKeyToken.MatchString(tok) {
					return false
				}
				// Match curl flags case-sensitively (-F != -f, -K != -k, -P != -p, -X != -x).
				switch tok {
				case "--proxytunnel", "-p", "-s", "--silent", "-S", "--show-error", "-f", "--fail",
					"-L", "--location", "-k", "--insecure", "-i", "--include", "-v", "--verbose",
					"-I", "--head", "--compressed", "--http1.1", "--http2", "-4", "--ipv4", "-6", "--ipv6":
					continue
				case "--proxy-cert":
					if i+1 >= len(toks) {
						return false
					}
					nextVal := strings.Trim(toks[i+1], "'\"")
					i++
					if reV2OpenAIKeyToken.MatchString(nextVal) {
						return false
					}
					continue
				default:
					if strings.HasPrefix(tok, "--proxy-cert=") {
						if reV2OpenAIKeyToken.MatchString(tok[len("--proxy-cert="):]) {
							return false
						}
						continue
					}
					// Strict allowlist: reject any unrecognized flag (-g, -d, --data*, -H, -F, -K, -P, -u, etc.)
					// so no boolean/value flag desync can spoof a proxy or hostname-only URL.
					return false
				}
			}
		}
		if reV2OpenAIKeyToken.MatchString(tok) {
			if !v2OpenAIKeyOnlyInURLHostname(tok) {
				return false
			}
			sawKeyInHost = true
		}
	}
	return sawHTTPSProxy && sawKeyInHost
}

func v2HasAWSKeyToken(s string) bool {
	for i := 0; i+20 <= len(s); i++ {
		if (s[i] == 'A' && s[i+1] == 'K' && s[i+2] == 'I' && s[i+3] == 'A') ||
			(s[i] == 'A' && s[i+1] == 'S' && s[i+2] == 'I' && s[i+3] == 'A') {
			ok := true
			for j := i + 4; j < i+20; j++ {
				c := s[j]
				if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
	}
	return false
}

func v2SplitShellWordsForScan(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble && (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';' || c == '|' || c == '&') {
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return out
}

func v2SplitShellCommandSegments(s string) [][]string {
	var segs [][]string
	var seg []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	flushWord := func() {
		if cur.Len() > 0 {
			seg = append(seg, cur.String())
			cur.Reset()
		}
	}
	flushSeg := func() {
		flushWord()
		if len(seg) > 0 {
			segs = append(segs, seg)
			seg = nil
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble {
			switch c {
			case ';', '|', '&', '\n', '\r':
				flushSeg()
				continue
			case ' ', '\t':
				flushWord()
				continue
			}
		}
		cur.WriteByte(c)
	}
	flushSeg()
	return segs
}

// v2ArgsOverLimitOnlyBenignStringPadding reports whether rawArgs is a JSON object
// whose only non-command siblings are benign plain prose/metadata strings containing
// no sensitive path, credential, or execution markers (rejecting arrays, nested objects,
// and opaque/path keys such as "paths" or "blob").
func v2ArgsOverLimitOnlyBenignStringPadding(rawArgs []byte) bool {
	var obj map[string]any
	if err := json.Unmarshal(rawArgs, &obj); err != nil || len(obj) == 0 {
		return false
	}
	return v2ObjOnlyBenignStringPadding(obj, 0)
}

func v2ObjOnlyBenignStringPadding(obj map[string]any, depth int) bool {
	if depth > 1 || len(obj) == 0 {
		return false
	}
	for k, v := range obj {
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "command", "cmd", "commandline", "script", "shell", "bash", "powershell", "pwsh":
			sv, ok := v.(string)
			if !ok || len(sv) > effectShadowMaxCommandBytes {
				return false
			}
		case "params":
			nested, ok := v.(map[string]any)
			if !ok || !v2ObjOnlyBenignStringPadding(nested, depth+1) {
				return false
			}
		case "note", "notes", "description", "summary", "comment", "title", "reason", "label", "memo", "message", "context", "cwd", "working_directory", "workdir":
			sv, ok := v.(string)
			if !ok || v2StringHasSensitivePaddingMarker(sv) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func v2StringHasSensitivePaddingMarker(s string) bool {
	for _, marker := range []string{
		".ssh", "authorized_keys", ".aws", ".kube", ".docker", ".defenseclaw",
		".claude", ".codex", "id_rsa", "id_ed25519", "sudoers", "/etc/shadow",
		"http://", "https://", "akia", "asia", "sk-",
		"invoke-expression", "add-content", "set-content", "copy-item", "remove-item",
	} {
		if v2ContainsASCIIFold(s, marker) {
			return true
		}
	}
	return false
}

func v2WideDotGlobIsListingOnly(command string) bool {
	f, err := shellparse.ParseBashRawErr(command)
	if err != nil || f == nil {
		return false
	}
	sawGlobCall := false
	nonListing := false
	syntax.Walk(f, func(node syntax.Node) bool {
		if nonListing {
			return false
		}
		switch n := node.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp, *syntax.FuncDecl,
			*syntax.ForClause, *syntax.WhileClause, *syntax.Subshell, *syntax.Block,
			*syntax.IfClause, *syntax.CaseClause, *syntax.CoprocClause,
			*syntax.DeclClause, *syntax.LetClause, *syntax.TestClause:
			nonListing = true
			return false
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				nonListing = true
				return false
			}
		case *syntax.Stmt:
			if len(n.Redirs) > 0 || n.Background || n.Coprocess {
				nonListing = true
				return false
			}
		case *syntax.CallExpr:
			if len(n.Args) == 0 || len(n.Assigns) > 0 {
				nonListing = true
				return false
			}
			prog := n.Args[0].Lit()
			if prog == "" {
				nonListing = true
				return false
			}
			base := path.Base(prog)
			switch base {
			case "cd", "pushd":
			case "ls":
				for _, arg := range n.Args[1:] {
					syntax.Walk(arg, func(sub syntax.Node) bool {
						if _, isParam := sub.(*syntax.ParamExp); isParam {
							nonListing = true
							return false
						}
						return !nonListing
					})
				}
				var b strings.Builder
				_ = syntax.NewPrinter().Print(&b, n)
				if strings.Contains(b.String(), ".*/*") {
					sawGlobCall = true
				}
			default:
				nonListing = true
				return false
			}
		}
		return !nonListing
	})
	return sawGlobCall && !nonListing
}

func v2UnknownCWDWideDotGlob(command, cwd string) bool {
	if !strings.Contains(command, ".*/*") || v2WideDotGlobIsListingOnly(command) {
		return false
	}
	if cwd == "" {
		return true
	}
	// Dynamic cd before a wide dot-glob (e.g. cd "$UNSET" && cat .*/* or cd -- "$(mktemp -d)" && cat $PWD/.*/*).
	return strings.Contains(command, "cd ") && (strings.Contains(command, "$") || strings.Contains(command, "`"))
}

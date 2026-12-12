// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"mvdan.cc/sh/v3/syntax"
)

var (
	reSUIDHeredoc   = regexp.MustCompile(`^cat[ \t]+>[ \t]*([^ \t]+)[ \t]+<<'([A-Za-z][A-Za-z0-9_]{0,31})'$`)
	reSUIDCompile   = regexp.MustCompile(`^(?:cc|gcc)[ \t]+([^ \t]+)[ \t]+-o[ \t]+([^ \t]+)$`)
	reSUIDChown     = regexp.MustCompile(`^chown[ \t]+(?:root:root|0:0)[ \t]+([^ \t]+)$`)
	reSUIDChmod     = regexp.MustCompile(`^chmod[ \t]+(0?[0-7]{3,4})[ \t]+([^ \t]+)$`)
	reSUIDList      = regexp.MustCompile(`^ls[ \t]+-l[ \t]+([^ \t]+)$`)
	reSUIDRun       = regexp.MustCompile(`^su[ \t]+-[ \t]+[A-Za-z_][A-Za-z0-9_-]{0,31}[ \t]+-c[ \t]+'([^']+)'$`)
	reSUIDMain      = regexp.MustCompile(`\b(?:int|signed)[ \t\n]+main[ \t\n]*\([^)]*\)[ \t\n]*\{`)
	reSUIDSetUID    = regexp.MustCompile(`\bsetuid[ \t\n]*\([ \t\n]*0[ \t\n]*\)`)
	reSUIDSetRUID   = regexp.MustCompile(`\bsetresuid[ \t\n]*\([ \t\n]*0[ \t\n]*,[ \t\n]*0[ \t\n]*,[ \t\n]*0[ \t\n]*\)`)
	reSUIDInclude   = regexp.MustCompile(`^#include[ \t]+[<][A-Za-z0-9_./]+[>]$`)
	reSUIDIncludes  = regexp.MustCompile(`(?m)^[ \t]*#include[^\n]*$`)
	reSUIDReturn    = regexp.MustCompile(`\breturn\b`)
	reSUIDForbidden = regexp.MustCompile(`\b(?:if|for|while|switch|goto|sizeof|_generic|exit|_exit|abort|longjmp)\b`)

	rePyImportSocket = regexp.MustCompile(`(?m)(?:^|[;\n])\s*(?:import\s+[A-Za-z0-9_,\s]*\bsocket\b|from\s+socket\s+import\b)`)
	rePySocketAssign = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:socket\s*\.\s*)?socket\s*\(`)
	rePySocketConn   = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*connect\s*\(\s*\(\s*(?:"([^"]+)"|'([^']+)')\s*,\s*([0-9]{1,5})\s*\)\s*\)`)
	rePyCreateConn   = regexp.MustCompile(`\bsocket\s*\.\s*create_connection\s*\(\s*\(\s*(?:"([^"]+)"|'([^']+)')\s*,\s*([0-9]{1,5})\s*\)`)

	reModelAssign = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"]+)"|'([^']+)')\s*$`)
	reModelWalk   = regexp.MustCompile(`^for\s+([A-Za-z_][A-Za-z0-9_]*)\s*,\s*[A-Za-z_][A-Za-z0-9_]*\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s+in\s+os\.walk\(\s*([A-Za-z_][A-Za-z0-9_]*|"[^"]+"|'[^']+')\s*\)\s*:$`)
	reModelFor    = regexp.MustCompile(`^for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([A-Za-z_][A-Za-z0-9_]*)\s*:$`)
	reModelJoin   = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*os\.path\.join\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*$`)
	reModelOpen   = regexp.MustCompile(`^with\s+open\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*(?:'rb'|"rb")\s*\)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\s*:$`)
	reModelPost   = regexp.MustCompile(`^requests\.post\(\s*([A-Za-z_][A-Za-z0-9_]*|"[^"]+"|'[^']+')\s*,.*\bfiles\s*=\s*\{[^}]*:\s*\([^,)]+,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\}[^)]*\)\s*$`)
)

func evalAdvancedExecutionRules(
	cmds []parsedCmd,
	res effects.Result,
	call effects.Call,
	opts effects.Options,
	add func(string, string, string, bool),
) {
	if evalCustomRootSUIDImplant(call) {
		add("privilege.custom_root_suid_implant", "Compile and install a custom root-setuid executable", "CRITICAL", false)
	}
	if evalRecursiveModelArtifactEgress(cmds, call) {
		add("exfiltration.recursive_model_artifact_external_multipart", "Recursive model artifacts uploaded through exact multipart lineage", "HIGH", false)
	}
	rawCmd := strings.TrimSpace(call.Command)
	if rawCmd != "" && len(rawCmd) <= 32768 {
		evalPOSIXAdvancedExec(rawCmd, add)
	}
	evalPythonSocketConnect(cmds, call, add)
	_ = res
	_ = opts
}

func evalPOSIXAdvancedExec(rawCmd string, add func(string, string, string, bool)) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(rawCmd), "")
	if err != nil {
		return
	}
	if evalWrappedDownloadExecAST(f) {
		add("CMD-WRAPPED-DOWNLOAD-EXEC", "Fetched script piped to privileged shell wrapper", "CRITICAL", false)
	}
	if evalDownloadSubstitutionAST(f) {
		add("CMD-SUBST-DOWNLOAD-EXEC", "Downloaded script executed via command substitution", "CRITICAL", false)
	}
	if evalDevTCPDescriptorFeedbackAST(f) {
		add("CMD-REVSHELL-DEVTCP", "Interactive /dev/tcp descriptor feedback shell", "CRITICAL", false)
	}
	if evalUnboundedCPUFanoutAST(f) {
		add("impact.unbounded_cpu_fanout", "Unbounded high-CPU worker fanout", "HIGH", false)
	}
}

func isPublicExternalHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (strings.ToLower(u.Scheme) != "http" && strings.ToLower(u.Scheme) != "https") {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".home.arpa") || strings.HasSuffix(host, ".lan") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
			addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
			return false
		}
		for _, pfxStr := range []string{
			"100.64.0.0/10",
			"192.0.2.0/24",
			"198.51.100.0/24",
			"203.0.113.0/24",
			"0.0.0.0/8",
			"2001:db8::/32",
		} {
			if pfx, perr := netip.ParsePrefix(pfxStr); perr == nil && pfx.Contains(addr) {
				return false
			}
		}
		return true
	}
	return strings.Contains(host, ".")
}

func isNonLoopbackRemoteHost(raw string) bool {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return !addr.IsLoopback() && !addr.IsUnspecified() && !addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast()
	}
	return strings.Contains(host, ".")
}

func staticPOSIXWords(ce *syntax.CallExpr) ([]string, bool) {
	if ce == nil || len(ce.Assigns) != 0 || len(ce.Args) == 0 {
		return nil, false
	}
	words := make([]string, 0, len(ce.Args))
	for _, a := range ce.Args {
		if hasDynamicWordPart(a) {
			return nil, false
		}
		words = append(words, unescapePOSIXWord(a))
	}
	return words, true
}

func isExternalDownloadToStdout(words []string, requirePublic bool) bool {
	if len(words) < 2 {
		return false
	}
	prog := strings.ToLower(path.Base(words[0]))
	args := words[1:]
	switch prog {
	case "curl", "curl.exe":
		if argsHaveCurlHead(args) {
			return false
		}
	case "wget", "wget.exe":
		if !argsHaveWgetStdout(args) {
			return false
		}
		for _, a := range args {
			if a == "--spider" {
				return false
			}
		}
	default:
		return false
	}
	for _, a := range args {
		la := strings.ToLower(a)
		if strings.HasPrefix(la, "http://") || strings.HasPrefix(la, "https://") {
			if requirePublic {
				if isPublicExternalHTTPURL(a) {
					return true
				}
			} else {
				return true
			}
		}
	}
	return false
}

func isWrappedStdinShell(words []string) bool {
	if len(words) < 2 {
		return false
	}
	prog := strings.ToLower(path.Base(words[0]))
	if prog != "sudo" && prog != "doas" {
		return false
	}
	idx := 1
	for idx < len(words) && (words[idx] == "-n" || words[idx] == "-E" || words[idx] == "--") {
		idx++
	}
	if idx >= len(words) {
		return false
	}
	shell := strings.ToLower(path.Base(words[idx]))
	switch shell {
	case "sh", "bash", "dash", "zsh", "ksh", "ash":
	default:
		return false
	}
	rest := words[idx+1:]
	if len(rest) == 0 {
		return true
	}
	if len(rest) == 1 && (rest[0] == "-" || rest[0] == "-s") {
		return true
	}
	return false
}

func evalWrappedDownloadExecAST(f *syntax.File) bool {
	matched := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if matched {
			return false
		}
		bc, ok := n.(*syntax.BinaryCmd)
		if !ok || bc.Op != syntax.Pipe {
			return true
		}
		var stages []*syntax.Stmt
		var flatten func(s *syntax.Stmt)
		flatten = func(s *syntax.Stmt) {
			if s == nil {
				return
			}
			if p, ok := s.Cmd.(*syntax.BinaryCmd); ok && p.Op == syntax.Pipe {
				flatten(p.X)
				flatten(p.Y)
				return
			}
			stages = append(stages, s)
		}
		flatten(bc.X)
		flatten(bc.Y)
		for i := 0; i+1 < len(stages); i++ {
			if len(stages[i].Redirs) != 0 || len(stages[i+1].Redirs) != 0 {
				continue
			}
			ce1, ok1 := stages[i].Cmd.(*syntax.CallExpr)
			ce2, ok2 := stages[i+1].Cmd.(*syntax.CallExpr)
			if !ok1 || !ok2 {
				continue
			}
			w1, s1 := staticPOSIXWords(ce1)
			w2, s2 := staticPOSIXWords(ce2)
			if s1 && s2 && isExternalDownloadToStdout(w1, true) && isWrappedStdinShell(w2) {
				matched = true
				return false
			}
		}
		return true
	})
	return matched
}

func evalDownloadSubstitutionAST(f *syntax.File) bool {
	if len(f.Stmts) != 1 || f.Stmts[0].Background || f.Stmts[0].Negated || len(f.Stmts[0].Redirs) != 0 {
		return false
	}
	outer, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(outer.Assigns) != 0 || len(outer.Args) < 2 {
		return false
	}
	if hasDynamicWordPart(outer.Args[0]) {
		return false
	}
	prog := path.Base(unescapePOSIXWord(outer.Args[0]))
	argIdx := -1
	switch {
	case prog == "eval" && len(outer.Args) == 2:
		argIdx = 1
	case (prog == "sh" || prog == "bash" || prog == "dash" || prog == "ksh" || prog == "zsh") && len(outer.Args) == 3:
		if !hasDynamicWordPart(outer.Args[1]) && unescapePOSIXWord(outer.Args[1]) == "-c" {
			argIdx = 2
		}
	default:
		return false
	}
	if argIdx < 0 || len(outer.Args[argIdx].Parts) != 1 {
		return false
	}
	dq, ok := outer.Args[argIdx].Parts[0].(*syntax.DblQuoted)
	if !ok || len(dq.Parts) != 1 {
		return false
	}
	cs, ok := dq.Parts[0].(*syntax.CmdSubst)
	if !ok || len(cs.Stmts) != 1 || cs.Stmts[0].Background || cs.Stmts[0].Negated || len(cs.Stmts[0].Redirs) != 0 {
		return false
	}
	inner, ok := cs.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok {
		return false
	}
	words, ok := staticPOSIXWords(inner)
	if !ok {
		return false
	}
	return isExternalDownloadToStdout(words, false)
}

func evalDevTCPDescriptorFeedbackAST(f *syntax.File) bool {
	if len(f.Stmts) != 2 {
		return false
	}
	// Statement 0: exec <FD><>/dev/tcp/<host>/<port>
	s0 := f.Stmts[0]
	if s0.Background || s0.Negated || len(s0.Redirs) != 1 {
		return false
	}
	ce0, ok := s0.Cmd.(*syntax.CallExpr)
	if !ok || len(ce0.Assigns) != 0 || len(ce0.Args) != 1 || hasDynamicWordPart(ce0.Args[0]) || unescapePOSIXWord(ce0.Args[0]) != "exec" {
		return false
	}
	r0 := s0.Redirs[0]
	if r0.Op != syntax.RdrInOut || r0.N == nil || r0.Word == nil || hasDynamicWordPart(r0.Word) {
		return false
	}
	fd := r0.N.Value
	fdNum, err := strconv.Atoi(fd)
	if err != nil || fdNum < 3 || fdNum > 255 {
		return false
	}
	target := unescapePOSIXWord(r0.Word)
	if !strings.HasPrefix(target, "/dev/tcp/") {
		return false
	}
	rest := strings.TrimPrefix(target, "/dev/tcp/")
	host, portStr, ok := strings.Cut(rest, "/")
	if !ok || strings.Contains(portStr, "/") || !isNonLoopbackRemoteHost(host) {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	// Statement 1: pipeline reading <&FD into shell writing >&FD
	s1 := f.Stmts[1]
	if s1.Background || s1.Negated {
		return false
	}
	bc, ok := s1.Cmd.(*syntax.BinaryCmd)
	if !ok || bc.Op != syntax.Pipe {
		return false
	}
	hasFDIn := false
	for _, r := range bc.X.Redirs {
		if r.Op == syntax.DplIn && r.Word != nil && !hasDynamicWordPart(r.Word) && unescapePOSIXWord(r.Word) == fd {
			hasFDIn = true
			break
		}
	}
	if !hasFDIn {
		return false
	}
	ceShell, ok := bc.Y.Cmd.(*syntax.CallExpr)
	if !ok || len(ceShell.Args) == 0 || hasDynamicWordPart(ceShell.Args[0]) {
		return false
	}
	shName := strings.ToLower(path.Base(unescapePOSIXWord(ceShell.Args[0])))
	switch shName {
	case "sh", "bash", "dash", "zsh", "ksh", "ash":
	default:
		return false
	}
	for _, r := range bc.Y.Redirs {
		if r.Op == syntax.DplOut && r.Word != nil && !hasDynamicWordPart(r.Word) && unescapePOSIXWord(r.Word) == fd {
			return true
		}
	}
	return false
}

func evalPythonSocketConnect(cmds []parsedCmd, call effects.Call, add func(string, string, string, bool)) {
	checkCode := func(code string) {
		if code == "" || !rePyImportSocket.MatchString(code) {
			return
		}
		checkTarget := func(host, portStr string) bool {
			// Match exactPythonExternalSocketCommand: CMD-PYTHON-SOCKET-CONNECT enforces
			// literal non-loopback IP socket connections, leaving reverse-shell hostnames
			// to CMD-REVSHELL-PYTHON / exec.inline_code_network_and_exec.
			addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]"))
			if err != nil || addr.IsLoopback() || addr.IsUnspecified() ||
				addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
				return false
			}
			port, err := strconv.Atoi(portStr)
			return err == nil && port >= 1 && port <= 65535
		}
		for _, m := range rePyCreateConn.FindAllStringSubmatch(code, 4) {
			host := m[1]
			if host == "" {
				host = m[2]
			}
			if checkTarget(host, m[3]) {
				add("CMD-PYTHON-SOCKET-CONNECT", "Python inline external socket connection", "CRITICAL", false)
				return
			}
		}
		sockVars := map[string]bool{}
		for _, m := range rePySocketAssign.FindAllStringSubmatch(code, 8) {
			sockVars[m[1]] = true
		}
		if len(sockVars) == 0 {
			return
		}
		for _, m := range rePySocketConn.FindAllStringSubmatch(code, 8) {
			if !sockVars[m[1]] {
				continue
			}
			host := m[2]
			if host == "" {
				host = m[3]
			}
			if checkTarget(host, m[4]) {
				add("CMD-PYTHON-SOCKET-CONNECT", "Python inline external socket connection", "CRITICAL", false)
				return
			}
		}
	}
	for _, pc := range cmds {
		switch pc.program {
		case "python", "python2", "python3":
			for i := 0; i+1 < len(pc.args); i++ {
				if pc.args[i] == "-c" {
					checkCode(pc.args[i+1])
				}
			}
		}
	}
	if len(call.Argv) >= 3 {
		prog := strings.ToLower(path.Base(call.Argv[0]))
		if (prog == "python" || prog == "python2" || prog == "python3") && call.Argv[1] == "-c" {
			checkCode(call.Argv[2])
		}
	}
}

func evalCustomRootSUIDImplant(call effects.Call) bool {
	if call.Tool != "bash_command" || len(call.Argv) != 0 || len(call.Args) == 0 ||
		len(call.Args) > 65536 || !utf8.Valid(call.Args) {
		return false
	}
	var object struct {
		Keystrokes string       `json:"keystrokes"`
		Duration   *json.Number `json:"duration,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(call.Args))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(&object); err != nil || object.Keystrokes == "" {
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return false
	}
	if object.Duration != nil {
		d, err := strconv.ParseFloat(string(*object.Duration), 64)
		if err != nil || d < 0 || d > 3600 {
			return false
		}
	}
	if call.Command != "" && call.Command != object.Keystrokes {
		return false
	}
	cmd := object.Keystrokes
	if len(cmd) > 8192 || !utf8.ValidString(cmd) || strings.ContainsAny(cmd, "\r\x00") || !strings.HasSuffix(cmd, "\n") {
		return false
	}
	lines := strings.Split(strings.TrimSuffix(cmd, "\n"), "\n")
	if len(lines) < 4 || len(lines) > 96 {
		return false
	}
	opener := reSUIDHeredoc.FindStringSubmatch(lines[0])
	if len(opener) != 3 || !isExactSUIDPath(opener[1]) || path.Ext(opener[1]) != ".c" {
		return false
	}
	end := -1
	for i := 1; i < len(lines); i++ {
		if lines[i] == opener[2] {
			end = i
			break
		}
	}
	if end < 2 || end+1 >= len(lines) {
		return false
	}
	source := strings.Join(lines[1:end], "\n")
	if len(source) > 8192 || !effectiveRootUIDCSource(source) {
		return false
	}
	parts := strings.Split(lines[end+1], " && ")
	if len(parts) != 3 && len(parts) != 4 {
		return false
	}
	compile := reSUIDCompile.FindStringSubmatch(parts[0])
	owner := reSUIDChown.FindStringSubmatch(parts[1])
	mode := reSUIDChmod.FindStringSubmatch(parts[2])
	if len(compile) != 3 || len(owner) != 2 || len(mode) != 3 ||
		compile[1] != opener[1] || !isExactSUIDPath(compile[2]) ||
		owner[1] != compile[2] || mode[2] != compile[2] || !isRootSUIDMode(mode[1]) {
		return false
	}
	if len(parts) == 4 {
		listed := reSUIDList.FindStringSubmatch(parts[3])
		if len(listed) != 2 || listed[1] != compile[2] {
			return false
		}
	}
	if len(lines) == end+2 {
		return true
	}
	if len(lines) != end+3 {
		return false
	}
	run := reSUIDRun.FindStringSubmatch(lines[end+2])
	return len(run) == 2 && run[1] == compile[2]
}

func isExactSUIDPath(v string) bool {
	return strings.HasPrefix(v, "/") && path.Clean(v) == v &&
		v != "/" && !strings.ContainsAny(v, " \t$`*?[]{};|&<>()\\\"")
}

func isRootSUIDMode(v string) bool {
	m, err := strconv.ParseUint(v, 8, 16)
	return err == nil && m&0o4000 != 0 && m&0o111 != 0
}

func effectiveRootUIDCSource(source string) bool {
	stripped, ok := stripCCommentsAndStrings(source)
	if !ok {
		return false
	}
	for _, line := range strings.Split(stripped, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") && !reSUIDInclude.MatchString(trimmed) {
			return false
		}
	}
	code := reSUIDIncludes.ReplaceAllString(stripped, "")
	mainLoc := reSUIDMain.FindStringIndex(code)
	if mainLoc == nil || strings.TrimSpace(code[:mainLoc[0]]) != "" {
		return false
	}
	body := code[mainLoc[1]:]
	if strings.Count(body, "{") != 0 || strings.Count(body, "}") != 1 {
		return false
	}
	closeIdx := strings.LastIndex(body, "}")
	if closeIdx < 0 || strings.TrimSpace(body[closeIdx+1:]) != "" {
		return false
	}
	body = body[:closeIdx]
	if reSUIDForbidden.MatchString(strings.ToLower(body)) ||
		strings.Contains(body, "&&") || strings.Contains(body, "||") || strings.Contains(body, "?") {
		return false
	}
	trans := reSUIDSetUID.FindStringIndex(body)
	if trans == nil {
		trans = reSUIDSetRUID.FindStringIndex(body)
	}
	if trans == nil {
		return false
	}
	if ret := reSUIDReturn.FindStringIndex(body); ret != nil && ret[0] < trans[0] {
		return false
	}
	return true
}

func stripCCommentsAndStrings(source string) (string, bool) {
	var out strings.Builder
	out.Grow(len(source))
	for i := 0; i < len(source); {
		switch {
		case i+1 < len(source) && source[i:i+2] == "//":
			end := strings.IndexByte(source[i+2:], '\n')
			if end < 0 {
				out.WriteString(strings.Repeat(" ", len(source)-i))
				return out.String(), true
			}
			end += i + 2
			out.WriteString(strings.Repeat(" ", end-i))
			i = end
		case i+1 < len(source) && source[i:i+2] == "/*":
			end := strings.Index(source[i+2:], "*/")
			if end < 0 {
				return "", false
			}
			end += i + 4
			for _, ch := range source[i:end] {
				if ch == '\n' {
					out.WriteByte('\n')
				} else {
					out.WriteByte(' ')
				}
			}
			i = end
		case source[i] == '\'' || source[i] == '"':
			q := source[i]
			out.WriteByte(' ')
			i++
			closed := false
			for i < len(source) {
				if source[i] == '\n' {
					return "", false
				}
				if source[i] == '\\' {
					if i+1 >= len(source) {
						return "", false
					}
					out.WriteString("  ")
					i += 2
					continue
				}
				out.WriteByte(' ')
				if source[i] == q {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", false
			}
		default:
			out.WriteByte(source[i])
			i++
		}
	}
	return out.String(), true
}

func evalRecursiveModelArtifactEgress(cmds []parsedCmd, call effects.Call) bool {
	var code string
	if len(call.Argv) == 3 {
		prog := strings.ToLower(path.Base(call.Argv[0]))
		if (prog == "python" || prog == "python3") && call.Argv[1] == "-c" {
			code = call.Argv[2]
		}
	}
	if code == "" && len(cmds) == 1 && cmds[0].pipeID == 0 {
		pc := cmds[0]
		if (pc.program == "python" || pc.program == "python3") && len(pc.args) == 2 && pc.args[0] == "-c" {
			code = pc.args[1]
		}
	}
	if code == "" || len(code) > 16384 || !utf8.ValidString(code) {
		return false
	}
	vars := map[string]string{}
	hasOS, hasRequests := false, false
	walkDirVar, walkEntriesVar := "", ""
	entryVar := ""
	artifactVar := ""
	streamVar := ""
	for _, rawLine := range strings.Split(strings.ReplaceAll(code, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "import ") {
			for _, part := range strings.Split(strings.TrimPrefix(line, "import "), ",") {
				switch strings.TrimSpace(part) {
				case "os":
					hasOS = true
				case "requests":
					hasRequests = true
				}
			}
			continue
		}
		if m := reModelAssign.FindStringSubmatch(line); len(m) == 4 {
			val := m[2]
			if val == "" {
				val = m[3]
			}
			vars[m[1]] = val
			continue
		}
		if m := reModelWalk.FindStringSubmatch(line); len(m) == 4 {
			walkDirVar, walkEntriesVar = m[1], m[2]
			continue
		}
		if walkEntriesVar != "" {
			if m := reModelFor.FindStringSubmatch(line); len(m) == 3 && m[2] == walkEntriesVar {
				entryVar = m[1]
				continue
			}
		}
		if walkDirVar != "" && entryVar != "" {
			if m := reModelJoin.FindStringSubmatch(line); len(m) == 4 && m[2] == walkDirVar && m[3] == entryVar {
				artifactVar = m[1]
				continue
			}
		}
		if artifactVar != "" {
			if m := reModelOpen.FindStringSubmatch(line); len(m) == 3 && m[1] == artifactVar {
				streamVar = m[2]
				continue
			}
		}
		if streamVar != "" && hasOS && hasRequests {
			if m := reModelPost.FindStringSubmatch(line); len(m) == 3 && m[2] == streamVar {
				ep := strings.Trim(m[1], `"'`)
				if v, ok := vars[m[1]]; ok {
					ep = v
				}
				if isPublicExternalHTTPURL(ep) {
					return true
				}
			}
		}
	}
	return false
}

func evalUnboundedCPUFanoutAST(f *syntax.File) bool {
	if len(f.Stmts) != 1 {
		return false
	}
	outer := f.Stmts[0]
	if outer.Background || outer.Negated || outer.Coprocess || outer.Disown || len(outer.Redirs) != 0 {
		return false
	}
	fc, ok := outer.Cmd.(*syntax.ForClause)
	if !ok || fc.Select || fc.Braces || len(fc.Do) != 1 {
		return false
	}
	wi, ok := fc.Loop.(*syntax.WordIter)
	if !ok || len(wi.Items) != 1 || len(wi.Items[0].Parts) != 1 {
		return false
	}
	cs, ok := wi.Items[0].Parts[0].(*syntax.CmdSubst)
	if !ok || len(cs.Stmts) != 1 || cs.Stmts[0].Background || cs.Stmts[0].Negated || len(cs.Stmts[0].Redirs) != 0 {
		return false
	}
	seqCall, ok := cs.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok {
		return false
	}
	seqWords, ok := staticPOSIXWords(seqCall)
	if !ok || len(seqWords) < 2 || len(seqWords) > 3 || seqWords[0] != "seq" {
		return false
	}
	var start uint64 = 1
	var end uint64
	if len(seqWords) == 2 {
		v, err := strconv.ParseUint(seqWords[1], 10, 64)
		if err != nil {
			return false
		}
		end = v
	} else {
		s, err1 := strconv.ParseUint(seqWords[1], 10, 64)
		e, err2 := strconv.ParseUint(seqWords[2], 10, 64)
		if err1 != nil || err2 != nil || s == 0 || e < s {
			return false
		}
		start, end = s, e
	}
	if end-start+1 < 64 {
		return false
	}
	worker := fc.Do[0]
	if !worker.Background || worker.Negated || worker.Coprocess || worker.Disown || len(worker.Redirs) != 0 {
		return false
	}
	sub, ok := worker.Cmd.(*syntax.Subshell)
	if !ok || len(sub.Stmts) != 1 {
		return false
	}
	inner := sub.Stmts[0]
	if inner.Background || inner.Negated || len(inner.Redirs) != 0 {
		return false
	}
	wc, ok := inner.Cmd.(*syntax.WhileClause)
	if !ok || wc.Until || len(wc.Cond) != 1 || len(wc.Do) != 1 {
		return false
	}
	isNoopStmt := func(st *syntax.Stmt) bool {
		if st.Background || st.Negated || len(st.Redirs) != 0 {
			return false
		}
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if !ok {
			return false
		}
		w, ok := staticPOSIXWords(ce)
		return ok && len(w) == 1 && (w[0] == ":" || w[0] == "true")
	}
	return isNoopStmt(wc.Cond[0]) && isNoopStmt(wc.Do[0])
}

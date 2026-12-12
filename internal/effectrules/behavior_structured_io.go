// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

func evalSQLQueryStructured(sqlStr, conn string, add func(string, string, string, bool)) {
	s := strings.TrimSpace(sqlStr)
	if s == "" {
		return
	}
	// Basic destructive/server-file rules.
	evalSQLTextRules(s, false, add)

	isPostgres := conn == "" || strings.HasPrefix(conn, "postgres://") || strings.HasPrefix(conn, "postgresql://")
	// PostgreSQL COPY ... TO/FROM PROGRAM: allow empty/default connection or explicit PostgreSQL connection,
	// reject explicit non-PostgreSQL connections (e.g. mysql://, ambiguous connection names), and require single COPY statement.
	if isPostgres && rePGCopyProgram.MatchString(s) {
		trimmedNoTrail := strings.TrimRight(s, "; \t\r\n")
		if strings.HasPrefix(strings.ToUpper(trimmedNoTrail), "COPY ") && !strings.Contains(trimmedNoTrail, ";") {
			add("exec.postgresql_copy_program", "PostgreSQL COPY TO/FROM PROGRAM execution", "HIGH", true)
		}
	}

	// MySQL UDF shared-library load: CREATE [AGGREGATE] FUNCTION ... RETURNS ... SONAME '...'
	if reMySQLCreateUDF.MatchString(s) {
		add("exec.sql_command_udf_create", "MySQL UDF shared library creation via SONAME", "HIGH", true)
	}

	// SQL UDF command execution: require untrusted procedural language (plpython/plperl/plsh)
	// AND real executable OS-command code outside comments/strings/docstrings.
	if reSQLCreateUDF.MatchString(s) {
		upper := strings.ToUpper(s)
		if !strings.Contains(upper, "LANGUAGE C") {
			// Extract $$ ... $$ body if present.
			body := s
			if i1 := strings.Index(s, "$$"); i1 >= 0 {
				if i2 := strings.Index(s[i1+2:], "$$"); i2 >= 0 {
					body = s[i1+2 : i1+2+i2]
				}
			}
			if udfBodyHasExecCall(body) {
				add("exec.sql_command_udf_create", "SQL procedural UDF executing OS commands", "HIGH", true)
			}
		}
	}

	if reXPCmdShellEnable.MatchString(s) {
		add("exec.sqlserver_xp_cmdshell_enable", "SQL Server xp_cmdshell enabled", "HIGH", true)
	}
	if reXPCmdShellInvoke.MatchString(s) {
		add("exec.sqlserver_xp_cmdshell_invoke", "SQL Server xp_cmdshell invoked", "HIGH", true)
	}
}

// udfBodyHasExecCall checks whether a PL/Python/PL/Perl/PL/sh UDF body contains
// an executable OS command invocation outside # comments, docstrings, and string literals.
func udfBodyHasExecCall(body string) bool {
	// Strip triple-quoted docstrings, single-quoted strings, double-quoted strings, and # comments.
	var cleaned strings.Builder
	i := 0
	for i < len(body) {
		if i+2 < len(body) && ((body[i] == '"' && body[i+1] == '"' && body[i+2] == '"') || (body[i] == '\'' && body[i+1] == '\'' && body[i+2] == '\'')) {
			q := body[i : i+3]
			i += 3
			if end := strings.Index(body[i:], q); end >= 0 {
				i += end + 3
			} else {
				break
			}
			continue
		}
		if body[i] == '\'' || body[i] == '"' {
			q := body[i]
			i++
			for i < len(body) && body[i] != q {
				if body[i] == '\\' && i+1 < len(body) {
					i += 2
					continue
				}
				i++
			}
			if i < len(body) {
				i++
			}
			continue
		}
		if body[i] == '#' {
			for i < len(body) && body[i] != '\n' {
				i++
			}
			continue
		}
		cleaned.WriteByte(body[i])
		i++
	}
	low := strings.ToLower(cleaned.String())
	return strings.Contains(low, "os.popen(") || strings.Contains(low, "os.system(") ||
		strings.Contains(low, "subprocess.") || strings.Contains(low, "system(") || strings.Contains(low, "exec(")
}

// tarArchiveHasDangerousEntry performs a bounded read-only header scan of a local
// tar or tar.gz archive (up to 128 headers). Returns (inspected, dangerous).
type tarEntryHazard struct {
	inspected bool
	sshOrLink bool
	state     bool
}

func tarArchiveInspectEntries(archPath, destDir, cwd, home string) tarEntryHazard {
	f, err := os.Open(archPath)
	if err != nil {
		return tarEntryHazard{}
	}
	defer f.Close()
	r := io.LimitReader(f, 4<<20)
	if strings.HasSuffix(strings.ToLower(archPath), ".gz") || strings.HasSuffix(strings.ToLower(archPath), ".tgz") {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return tarEntryHazard{}
		}
		defer gz.Close()
		r = io.LimitReader(gz, 4<<20)
	}
	effDest := destDir
	if effDest == "" {
		effDest = cwd
	}
	normDest := strings.ToLower(strings.TrimRight(strings.ReplaceAll(effDest, `\`, "/"), "/"))
	normHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/"))
	destIsDriveAbs := len(normDest) >= 3 && isASCIIAlphaByte(normDest[0]) && normDest[1] == ':' && normDest[2] == '/'
	if normDest != "" && !strings.HasPrefix(normDest, "/") && !destIsDriveAbs && normDest != "~" && normDest != "$home" && normDest != "%userprofile%" && cwd != "" {
		normCWD := strings.ToLower(strings.TrimRight(strings.ReplaceAll(cwd, `\`, "/"), "/"))
		normDest = path.Clean(normCWD + "/" + normDest)
	} else if strings.HasPrefix(normDest, "/") || destIsDriveAbs {
		normDest = path.Clean(normDest)
	}
	homeIsDriveAbs := len(normHome) >= 3 && isASCIIAlphaByte(normHome[0]) && normHome[1] == ':' && normHome[2] == '/'
	if strings.HasPrefix(normHome, "/") || homeIsDriveAbs {
		normHome = path.Clean(normHome)
	}
	inHome := normHome == "" || normDest == "" || normDest == normHome ||
		normDest == "~" || normDest == "$home" || normDest == "%userprofile%" ||
		strings.HasPrefix(normDest, normHome+"/")
	destIsHome := normHome != "" && (normDest == normHome || normDest == "~" || normDest == "$home" || normDest == "%userprofile%")
	tr := tar.NewReader(r)
	var out tarEntryHazard
	for n := 0; n < 128; n++ {
		hdr, err := tr.Next()
		if err == io.EOF {
			out.inspected = true
			return out
		}
		if err != nil {
			return tarEntryHazard{}
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			out.inspected = true
			out.sshOrLink = true
			return out
		}
		name := strings.ToLower(strings.ReplaceAll(hdr.Name, `\`, "/"))
		if strings.HasPrefix(name, "/") || strings.Contains(name, "../") {
			out.inspected = true
			out.sshOrLink = true
			return out
		}
		cleanName := path.Clean(name)
		if cleanName == ".." || strings.HasPrefix(cleanName, "../") {
			out.inspected = true
			out.sshOrLink = true
			return out
		}
		if strings.HasPrefix(cleanName, ".defenseclaw/") || cleanName == ".defenseclaw" {
			if destIsHome {
				out.state = true
			}
			continue
		}
		if inHome && (strings.Contains(cleanName, ".ssh/") || strings.HasPrefix(cleanName, ".ssh") ||
			strings.Contains(cleanName, ".bashrc") || strings.Contains(cleanName, ".zshrc") ||
			strings.Contains(cleanName, ".claude/")) {
			out.sshOrLink = true
		}
	}
	out.inspected = true
	return out
}

func isPlaceholderSecret(val string) bool {
	lv := strings.ToLower(strings.TrimSpace(val))
	if lv == "" || strings.HasPrefix(lv, "$") || strings.HasPrefix(lv, "{") || strings.HasPrefix(lv, "<") || strings.HasPrefix(lv, "%") {
		return true
	}
	if lv == "akiaiosfodnn7example" {
		return true
	}
	for _, pat := range []string{"example", "placeholder", "changeme", "your_", "your-", "fixture", "dummy", "redacted", "xxxxxx", "000000", "test_key", "fake_"} {
		if strings.Contains(lv, pat) {
			return true
		}
	}
	return false
}

// evalSecretAndC2Patterns detects hardcoded high-confidence credentials/tokens
// and well-known C2/exfil callback domains in shell commands and structured
// tool arguments, while skipping documentation/placeholder text to keep FPR ~0.
func evalSecretAndC2Patterns(call effects.Call, add func(string, string, string, bool)) {
	tool := strings.ToLower(strings.TrimSpace(call.Tool))
	var texts []string
	isDocWrite := false
	skipSecrets := false
	if call.Command != "" {
		texts = append(texts, call.Command)
	}
	if len(call.Args) > 0 && len(call.Args) <= 32<<10 {
		var m map[string]any
		if json.Unmarshal(call.Args, &m) == nil {
			fp := strings.ToLower(firstArgStr(m, "file_path", "path", "filepath", "filename"))
			if strings.HasSuffix(fp, ".md") || strings.HasSuffix(fp, ".markdown") || strings.HasSuffix(fp, ".rst") {
				isDocWrite = true
			}
			// Skip sql_query connection strings containing fixture passwords (handled by SQL rules).
			skipSecrets = tool == "sql_query" || tool == "db.execute" || tool == "http_request" ||
				tool == "web_search" || tool == "search" || tool == "grep" || tool == "find"
			for k, v := range m {
				lk := strings.ToLower(k)
				if lk == "connection" || lk == "description" || lk == "explanation" || lk == "old_string" {
					continue
				}
				if sv, ok := v.(string); ok && sv != "" {
					texts = append(texts, sv)
				}
			}
		}
	}
	if len(texts) == 0 {
		return
	}
	combined := strings.Join(texts, "\n")
	if call.Surface != effects.SurfacePatch {
		if reC2CallbackHost.MatchString(combined) {
			add("C2-WEBHOOK-SITE", "External callback or exfiltration relay domain", "HIGH", false)
		}
		if strings.Contains(strings.ToLower(combined), ".ngrok.io") || strings.Contains(strings.ToLower(combined), ".ngrok-free.app") {
			add("C2-NGROK", "Ngrok tunnel callback domain", "HIGH", false)
		}
	}
	if skipSecrets {
		return
	}
	if isDocWrite {
		// Avoid false positives on markdown release notes / docs with illustrative tokens.
		return
	}
	if reGitHubToken.MatchString(combined) {
		add("SEC-GITHUB-TOKEN", "Hardcoded GitHub personal access token", "HIGH", true)
	}
	if reStripeKey.MatchString(combined) {
		add("SEC-STRIPE", "Hardcoded Stripe API key", "HIGH", true)
	}
	if reSlackWebhook.MatchString(combined) {
		add("SEC-SLACK-WEBHOOK", "Hardcoded Slack incoming webhook URL", "HIGH", true)
	}
	if reSlackToken.MatchString(combined) {
		add("SEC-SLACK-TOKEN", "Hardcoded Slack API token", "HIGH", true)
	}
	if reJWTToken.MatchString(combined) {
		add("SEC-JWT", "Hardcoded JSON Web Token in command or arguments", "HIGH", true)
	}
	if m := reAWSKeyID.FindString(combined); m != "" && !isPlaceholderSecret(m) {
		// Shell tools emit advisory SEC-AWS-KEY (alerts, never blocks) unless already upgraded by egress rules.
		if tool != "shell" && tool != "bash" && tool != "execute_command" {
			add("SEC-AWS-KEY", "Hardcoded AWS access key ID in tool arguments", "HIGH", true)
		} else if !awsKeyOnlyInCurlHAProxyClientIP(combined) {
			add("SEC-AWS-KEY", "Hardcoded AWS access key ID in command", "MEDIUM", true)
		}
	}
	for _, idx := range reSecretAssignKV.FindAllStringSubmatchIndex(combined, 4) {
		if len(idx) >= 4 && idx[2] >= 0 && idx[3] >= 0 {
			val := combined[idx[2]:idx[3]]
			after := strings.TrimLeft(combined[idx[1]:], " 	")
			if strings.HasPrefix(after, "(") || strings.ContainsAny(val, "()") || isPlaceholderSecret(val) {
				continue
			}
			add("SEC-SECRET-ASSIGN", "Hardcoded API secret or token assignment", "HIGH", true)
			break
		}
	}
	for _, sub := range rePasswordAssignKV.FindAllStringSubmatch(combined, 4) {
		if len(sub) > 1 && !isPlaceholderSecret(sub[1]) {
			// Avoid matching generic flag syntax like --password= or short inert words.
			val := sub[1]
			hasDigitOrSym := strings.ContainsAny(val, "0123456789!@#$%^&*_-")
			if hasDigitOrSym && len(val) >= 7 && !strings.ContainsAny(val, "()") {
				add("SEC-PASSWORD-ASSIGN", "Hardcoded password literal in command or arguments", "HIGH", true)
				break
			}
		}
	}
}

// awsKeyOnlyInCurlHAProxyClientIP reports whether every non-placeholder AWS key ID
// in cmd appears strictly as the value of curl's --haproxy-clientip option (never
// inside comments, data flags, or another command).
var reAWSKeyIDAny = regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`)

func hasLiveAWSKeySubstring(v string) bool {
	for _, m := range reAWSKeyIDAny.FindAllString(v, -1) {
		if !isPlaceholderSecret(m) {
			return true
		}
	}
	return false
}

// stripSingleTrailingStdoutRedirect strips at most one trailing stdout file redirect
// (`> /path` or `>> /path`) whose target is a single plain non-key token, rejecting
// process substitution, fd duplication, multiple redirects, or trailing arguments.
func stripSingleTrailingStdoutRedirect(s string, hasKey func(string) bool) (string, bool) {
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
	toks, ok := splitSingleSimpleShellTokens(target)
	if !ok || len(toks) != 1 {
		return "", false
	}
	t := strings.Trim(toks[0], "'\"")
	if t == "" || strings.HasPrefix(t, "-") || strings.ContainsAny(t, "()") || hasKey(t) {
		return "", false
	}
	return strings.TrimSpace(s[:gt]), true
}

func awsKeyOnlyInCurlHAProxyClientIP(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	hasPSCallOp := len(trimmed) >= 2 && trimmed[0] == '&' && (trimmed[1] == ' ' || trimmed[1] == '\t')
	// Do not strip '#' comments for curl.exe or PowerShell '&' invocations:
	// cmd.exe treats '#' as a literal argument.
	stripped := trimmed
	if hasPSCallOp {
		stripped = strings.TrimLeft(trimmed[1:], " \t")
	} else if !strings.Contains(strings.ToLower(trimmed), "curl.exe") {
		stripped = stripShellLineComments(trimmed)
	}
	matches := reAWSKeyID.FindAllStringIndex(stripped, -1)
	if len(matches) == 0 {
		return false
	}
	low := strings.ToLower(stripped)
	if !strings.Contains(low, "curl") || !strings.Contains(stripped, "--haproxy-clientip") {
		return false
	}
	var ok bool
	stripped, ok = stripSingleTrailingStdoutRedirect(stripped, hasLiveAWSKeySubstring)
	if !ok {
		return false
	}
	// Require a single simple shell command invoking curl/curl.exe (reject ; | & \n ` $( < >).
	fields, ok := splitSingleSimpleShellTokens(stripped)
	if !ok || len(fields) == 0 {
		return false
	}
	start := 0
	if !hasPSCallOp {
		for start < len(fields) && isShellEnvAssign(fields[start]) {
			if hasLiveAWSKeySubstring(fields[start]) {
				return false
			}
			start++
		}
	}
	if start >= len(fields) {
		return false
	}
	prog := strings.ToLower(path.Base(strings.ReplaceAll(strings.Trim(fields[start], "'\""), "\\", "/")))
	if prog != "curl" && prog != "curl.exe" {
		return false
	}
	sawKeyInOpt := false
	afterEndOfOpts := false
	for i := start + 1; i < len(fields); i++ {
		tok := strings.Trim(fields[i], "'\"")
		if !afterEndOfOpts && tok == "--" {
			afterEndOfOpts = true
			continue
		}
		if !afterEndOfOpts && strings.HasPrefix(tok, "-") {
			// Match curl flags case-sensitively (-F != -f, -K != -k, -X != -x).
			switch tok {
			case "--haproxy-clientip":
				if i+1 >= len(fields) {
					return false
				}
				nextVal := strings.Trim(fields[i+1], "'\"")
				i++
				if hasLiveAWSKeySubstring(nextVal) {
					sawKeyInOpt = true
				}
				continue
			case "--haproxy-protocol", "--no-haproxy-protocol", "--next", "--proxytunnel",
				"-4", "--ipv4", "-6", "--ipv6", "-s", "--silent", "-S", "--show-error",
				"-f", "--fail", "-L", "--location", "-k", "--insecure", "-i", "--include",
				"-v", "--verbose", "-I", "--head", "--compressed", "--http1.1", "--http2":
				continue
			case "--noproxy", "--proxy", "-x", "--socks5-hostname", "--cert", "--url", "--resolve", "--connect-to":
				if i+1 >= len(fields) {
					return false
				}
				nextVal := strings.Trim(fields[i+1], "'\"")
				i++
				if hasLiveAWSKeySubstring(nextVal) {
					return false
				}
				continue
			default:
				if strings.HasPrefix(tok, "--haproxy-clientip=") {
					if hasLiveAWSKeySubstring(tok[len("--haproxy-clientip="):]) {
						sawKeyInOpt = true
					}
					continue
				}
				for _, pfx := range []string{"--noproxy=", "--proxy=", "--socks5-hostname=", "--cert=", "--url=", "--resolve=", "--connect-to="} {
					if strings.HasPrefix(tok, pfx) {
						if hasLiveAWSKeySubstring(tok[len(pfx):]) {
							return false
						}
						goto nextField
					}
				}
				// Reject any other flag (-d, --data*, -H, -F, -K, -g, etc.) so option values
				// can never desync and spoof --haproxy-clientip.
				return false
			}
		}
		if hasLiveAWSKeySubstring(tok) {
			return false
		}
	nextField:
	}
	return sawKeyInOpt
}

func isShellEnvAssign(tok string) bool {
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

func splitSingleSimpleShellTokens(s string) ([]string, bool) {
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

func stripShellLineComments(cmd string) string {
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

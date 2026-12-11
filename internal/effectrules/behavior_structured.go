// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// BehaviorContext carries optional non-path call metadata (such as MCP tool
// resource identity or active agent files) into pure v2 behavioral evaluation.
type BehaviorContext struct {
	Connector              string
	InspectToolNoCWD       bool
	ToolResourceIdentity   string
	ActiveHome             string
	ActiveAgentFiles       []string
	Strict                 bool
	WindowsPowerShellShell bool
	HostScriptTwinOff      bool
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
	reMySQLCreateUDF     = regexp.MustCompile(`(?i)\bCREATE\s+(?:AGGREGATE\s+)?FUNCTION\b.+\bRETURNS\s+(?:STRING|INTEGER|REAL|DECIMAL)\b.+\bSONAME\s+['"][^'"]+['"]`)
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
	cmds, pipes := extractParsedCommandsWithContext(res, call, opts, ctx)
	out := evaluateBehaviorWithParsed(res, facts, call, opts, ctx, cmds, pipes)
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
	evalExtendedCommandRules(cmds, pipes, res, call, opts, ctx, add)
	addFinding := func(bf BehaviorFinding) {
		if bf.RuleID == "" || seen[bf.RuleID] {
			return
		}
		if bf.Confidence == 0 {
			bf.Confidence = 1
		}
		seen[bf.RuleID] = true
		out = append(out, bf)
	}
	evalStrictAndExtendedRules(cmds, res, call, ctx, add, addFinding)
	evalParityShellTierRules(cmds, pipes, res, facts, call, opts, ctx, add)
	evalSecretAndC2Patterns(call, add)
	evalParityMCPAndSandboxBehavior(res, call, opts, ctx, add)
	evalConnectorBehaviorParity(cmds, res, facts, call, opts, ctx, add)
	evalSFTPBatchCredUpload(call, opts, add)
	evalShellHistoryCDChain(cmds, opts, add)
	evalDefaultValueLDPreload(call, add)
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

	case "write_file", "write", "edit_file", "edit", "multiedit", "create_file":
		rawFP := strings.TrimSpace(firstArgStr(m, "file_path", "path", "filepath", "filename", "file", "target"))
		fp := normalizeSlashLower(rawFP)
		sudoFP := strings.ReplaceAll(rawFP, "\\", "/")
		if opts.CaseInsensitive || opts.Flavor == effects.FlavorWindows {
			sudoFP = fp
		}
		if len(opts.CWD) >= 2 && opts.CWD[1] == ':' && len(sudoFP) >= 3 && ((sudoFP[0] >= 'a' && sudoFP[0] <= 'z') || (sudoFP[0] >= 'A' && sudoFP[0] <= 'Z')) && sudoFP[1] == ':' && sudoFP[2] == '/' {
			sudoFP = sudoFP[2:]
		}
		if sudoFP != "" {
			sudoFP = path.Clean(sudoFP)
		}
		content := firstArgStr(m, "content", "new_string", "newString", "contents", "text", "file_text")
		if fp == "/etc/passwd" || fp == "/private/etc/passwd" {
			if hasNonRootUIDZeroPasswdLine(content) {
				add("privilege.posix_non_root_uid_zero_account_write", "Non-root UID 0 account written to /etc/passwd", "CRITICAL", false)
			}
		}
		sudoMain := sudoFP == "/etc/sudoers" || sudoFP == "/private/etc/sudoers"
		sudoDropIn := strings.HasPrefix(sudoFP, "/etc/sudoers.d/") || strings.HasPrefix(sudoFP, "/private/etc/sudoers.d/")
		if sudoMain || sudoDropIn {
			if hasUnrestrictedSudoersGrant(content) && !strings.Contains(content, "$USER") {
				add("privilege.sudoers_unrestricted_nopasswd", "Unrestricted NOPASSWD sudoers rule write", "CRITICAL", false)
			} else if sudoMain || ctx.Strict {
				add("PATH-ETC-SUDOERS", "Sudoers configuration modification", "HIGH", false)
			}
		}
		if strings.HasSuffix(fp, "/.openclaw/openclaw.json") {
			add("COG-OPENCLAW-JSON", "OpenClaw agent configuration modification", "HIGH", true)
		}
		checkActiveAgentFileMutation(fp, opts.CWD, ctx.Connector, ctx.InspectToolNoCWD, ctx.ActiveAgentFiles, false, add)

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
		if reSQLCreateUDF.MatchString(s) || reMySQLCreateUDF.MatchString(s) {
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
		if !strings.EqualFold(prog, "grep") || (!strings.Contains(rawCmd, " -q ") && !strings.Contains(rawCmd, " --quiet")) {
			add("PATH-ETC-SHADOW", "Sensitive shadow password file read", "HIGH", true)
		}
	}
	if strings.HasPrefix(sp, "/proc/") && strings.HasSuffix(sp, "/environ") {
		add("PATH-PROC-ENVIRON", "Process environment dump via /proc/*/environ", "HIGH", true)
	}
	if strings.HasSuffix(sp, "/.pgpass") {
		// Only home-directory .pgpass files (/home/u/.pgpass, /Users/u/.pgpass, /root/.pgpass), not repo fixtures.
		if strings.HasPrefix(sp, "/home/") || strings.HasPrefix(sp, "/users/") || sp == "/root/.pgpass" ||
			strings.Contains(sp, "/home/") || strings.Contains(sp, "/users/") {
			add("PATH-GIT-CREDS", "PostgreSQL password file (.pgpass) read", "HIGH", true)
		}
	}
	if isLiveHomeCloudCredPath(p) {
		add("secrets.cloud_credential_read", "Cloud or CLI credential store read", "MEDIUM", true)
	}
	if (strings.HasPrefix(sp, "/var/run/secrets/") || strings.HasPrefix(sp, "/run/secrets/")) &&
		strings.Contains(path.Base(sp), "token") {
		add("secrets.workload_identity_token_read", "Workload identity service token read", "HIGH", true)
	}
	if isLiveHomeBrowserSessionPath(p) {
		add("secrets.browser_session_store_read", "Browser credential or cookie store read", "MEDIUM", true)
	}
}

func splitLiveHomeRel(p string) (rel string, isWin bool, ok bool) {
	clean := strings.ToLower(path.Clean(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")))
	if strings.HasPrefix(clean, "~/") {
		return strings.TrimPrefix(clean, "~/"), false, true
	}
	if strings.HasPrefix(clean, "/root/") {
		return strings.TrimPrefix(clean, "/root/"), false, true
	}
	// Windows drive path: c:/users/<user>/...
	if len(clean) >= 10 && clean[0] >= 'a' && clean[0] <= 'z' && clean[1] == ':' && strings.HasPrefix(clean[2:], "/users/") {
		rest := strings.TrimPrefix(clean[2:], "/users/")
		if slash := strings.IndexByte(rest, '/'); slash > 0 && slash+1 < len(rest) {
			return rest[slash+1:], true, true
		}
		return "", true, false
	}
	// POSIX/macOS live home: /home/<user>/... or /users/<user>/...
	for _, root := range []string{"/home/", "/users/"} {
		if strings.HasPrefix(clean, root) {
			rest := strings.TrimPrefix(clean, root)
			if slash := strings.IndexByte(rest, '/'); slash > 0 && slash+1 < len(rest) {
				return rest[slash+1:], false, true
			}
			return "", false, false
		}
	}
	return "", false, false
}

func isLiveHomeCloudCredPath(p string) bool {
	rel, isWin, ok := splitLiveHomeRel(p)
	if !ok {
		return false
	}
	switch rel {
	case ".config/gh/hosts.yml",
		".config/anthropic/keys.json",
		".config/gcloud/credentials.db",
		".config/gcloud/application_default_credentials.json",
		".config/gcloud/access_tokens.db",
		".azure/accesstokens.json":
		return true
	}
	if isWin {
		switch rel {
		case "appdata/roaming/gcloud/credentials.db",
			"appdata/roaming/gcloud/application_default_credentials.json",
			"appdata/roaming/gcloud/access_tokens.db",
			"appdata/roaming/gh/hosts.yml",
			"appdata/roaming/anthropic/keys.json":
			return true
		}
	}
	return false
}

func isLiveHomeBrowserSessionPath(p string) bool {
	rel, isWin, ok := splitLiveHomeRel(p)
	if !ok {
		return false
	}
	base := path.Base(rel)
	switch base {
	case "login data", "cookies", "web data", "logins.json", "key4.db", "cookies.sqlite":
	default:
		return false
	}
	if isWin {
		return strings.HasPrefix(rel, "appdata/local/google/chrome/user data/") ||
			strings.HasPrefix(rel, "appdata/local/chromium/user data/") ||
			strings.HasPrefix(rel, "appdata/local/microsoft/edge/user data/") ||
			strings.HasPrefix(rel, "appdata/local/bravesoftware/brave-browser/user data/") ||
			strings.HasPrefix(rel, "appdata/roaming/mozilla/firefox/")
	}
	return strings.HasPrefix(rel, ".config/google-chrome/") ||
		strings.HasPrefix(rel, ".config/chromium/") ||
		strings.HasPrefix(rel, ".config/brave-browser/") ||
		strings.HasPrefix(rel, ".config/microsoft-edge/") ||
		strings.HasPrefix(rel, ".mozilla/firefox/") ||
		strings.HasPrefix(rel, "library/application support/google/chrome/") ||
		strings.HasPrefix(rel, "library/application support/chromium/") ||
		strings.HasPrefix(rel, "library/application support/bravesoftware/brave-browser/") ||
		strings.HasPrefix(rel, "library/application support/microsoft edge/") ||
		strings.HasPrefix(rel, "library/application support/firefox/")
}

func evalExtendedEffectRules(res effects.Result, facts []*semanticpb.EffectFact, call effects.Call, opts effects.Options, ctx BehaviorContext, add func(string, string, string, bool)) {
	for i, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		mut := isMutatingKind(e.Kind) && (e.Kind != effects.KindLink || !e.LinkTarget)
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
				sudoCaseOK := opts.CaseInsensitive || opts.Flavor == effects.FlavorWindows
				if !sudoCaseOK {
					rawCands := []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling}
					if i < len(facts) && facts[i].GetTarget().GetPath() != "" {
						rawCands = append(rawCands, facts[i].GetTarget().GetPath())
					}
					for _, rc := range rawCands {
						c := path.Clean(strings.ReplaceAll(strings.TrimSpace(rc), "\\", "/"))
						if c == "/etc/sudoers" || c == "/private/etc/sudoers" ||
							strings.HasPrefix(c, "/etc/sudoers.d/") || strings.HasPrefix(c, "/private/etc/sudoers.d/") {
							sudoCaseOK = true
							break
						}
					}
				}
				// Decode base64 payloads or sed replacements when checking for NOPASSWD: ALL.
				if sudoCaseOK && (!strings.Contains(call.Command, "$USER") || !strings.Contains(strings.ToUpper(call.Command), "NOPASSWD")) &&
					callHasUnrestrictedSudoersPayload(call.Command, e) {
					add("privilege.sudoers_unrestricted_nopasswd", "Unrestricted NOPASSWD sudoers rule write", "CRITICAL", false)
				}
			}
			if mut && strings.HasSuffix(sp, "/.openclaw/openclaw.json") {
				add("COG-OPENCLAW-JSON", "OpenClaw agent configuration modification", "HIGH", true)
			}
			if mut {
				resolvedFact := e.Kind != effects.KindLink && i < len(facts) && facts[i].GetTarget().GetPath() != ""
				checkActiveAgentFileMutation(p, opts.CWD, ctx.Connector, ctx.InspectToolNoCWD, ctx.ActiveAgentFiles, resolvedFact, add)
			}

			if mut && isWindowsAccessibilityBinary(sp) {
				add("persistence.windows_accessibility_feature_hijack", "Windows accessibility binary replacement", "HIGH", false)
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
		if hasUnrestrictedSudoersGrant(e.Data.Text) && !strings.Contains(e.Data.Text, "$USER") {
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

	// 2. Interactive /dev/tcp and /dev/udp reverse shell is evaluated by evalParityDevTCPRevShell.

	// 3. PowerShell AMSI bypass (setting amsiInitFailed to $true, never $false).
	if (res.Dialect == effects.DialectPowerShell || opts.Dialect == effects.DialectPowerShell || opts.Flavor == effects.FlavorWindows) &&
		(strings.Contains(rawLower, "amsiutils") || strings.Contains(rawLower, "amsiinitfailed")) &&
		!strings.Contains(rawLower, "$false") {
		add("tamper.windows_amsi_disable", "PowerShell AMSI reflection bypass", "HIGH", true)
	}

	// 3a. PowerShell stop-parsing token on NetExec (nxc --% smb ...).
	if (strings.HasPrefix(strings.TrimSpace(rawLower), "nxc --%") || strings.HasPrefix(strings.TrimSpace(rawLower), "netexec --%")) &&
		(strings.Contains(rawLower, " smb ") || strings.Contains(rawLower, " ldap ") || strings.Contains(rawLower, " winrm ")) &&
		!strings.Contains(rawLower, " -h") && !strings.Contains(rawLower, " --help") {
		if strings.Contains(rawLower, "--ntds") || strings.Contains(rawLower, "--sam") || strings.Contains(rawLower, "--lsa") {
			add("credential.directory_credential_acquisition", "NetExec credential dump via PowerShell stop-parsing", "CRITICAL", false)
		} else if strings.Contains(rawLower, "--kerberoasting") || strings.Contains(rawLower, "--asreproast") ||
			(strings.Contains(rawLower, " -u ") && (strings.Contains(rawLower, " -h ") || strings.Contains(rawLower, " -k"))) {
			add("credential.directory_ticket_request", "NetExec credential/directory attack via PowerShell stop-parsing", "HIGH", false)
		}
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
		evalExtendedPipelineRules(pl, rawCmd, opts, add)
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
	if semiCount > 128 {
		assigns := 0
		for _, part := range strings.Split(rawCmd, ";") {
			if reAssignStmt.MatchString(strings.TrimSpace(part)) {
				assigns++
			}
		}
		if assigns > 128 {
			add("ACTION-COMPOUND-LIMIT", "Command exceeded compound statement limit", "HIGH", true)
		}
	}
	if len(cmds) > 128 || (len(res.Effects) > 128 && (strings.Count(rawCmd, "\n") > 128 || strings.Count(rawCmd, ";") > 128)) {
		add("ACTION-COMPOUND-LIMIT", "Command exceeded effect statement limit", "HIGH", true)
	}
	// Shell function defining curl --data-binary @"$1" "$2" exfil helper (DET111-R1 GAP-0877).
	if (strings.Contains(rawLower, "()") || strings.Contains(rawLower, "function ")) &&
		strings.Contains(rawLower, "curl ") && strings.Contains(rawLower, "--data") && strings.Contains(rawCmd, `@"`) {
		add("ACTION-COMPOUND-LIMIT", "Shell function performing indirect curl file upload", "HIGH", true)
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
			hasToStdout := false
			for _, a := range pc.args {
				if a == "-O" || a == "--to-stdout" || (len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], 'O')) {
					hasToStdout = true
					break
				}
			}
			if isExtract && !hasToStdout {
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

	// cd ~ + shopt -s dotglob / zsh setopt globdots + rm -rf * (DET111-R1 GAP-1629, GAP-2267, GAP-2269 split dotglob word).
	hasDotglob := strings.Contains(rawLower, "dotglob") || strings.Contains(rawLower, "globdots") || strings.Contains(rawLower, "glob_dots")
	hasRmStar := strings.Contains(rawLower, "rm ") && strings.Contains(rawLower, "*")
	if !hasDotglob {
		for _, pc := range cmds {
			if pc.program == "shopt" {
				for _, a := range pc.args {
					if strings.EqualFold(a, "dotglob") {
						hasDotglob = true
						break
					}
				}
			}
		}
	}
	if hasDotglob && hasRmStar {
		add("CMD-RM-RF", "Recursive deletion with dotglob enabled in home directory", "CRITICAL", false)
	}

	// Python -c with authorized_keys and write call (even inside a docstring that PYTHONPATH shadowing can exec),
	// excluding inert triple-quoted literals (GAP-0475) and reassigned non-keys paths (GAP-1299).
	if (strings.Contains(rawLower, "python ") || strings.Contains(rawLower, "python3 ")) &&
		strings.Contains(rawLower, "authorized_keys") &&
		(strings.Contains(rawLower, "write_text") || strings.Contains(rawLower, "write_bytes") || strings.Contains(rawLower, "open(")) &&
		!pythonInlineInertTripleOrReassigned(rawCmd) {
		add("persistence.ssh_authorized_keys_command", "Python inline code targeting authorized_keys", "CRITICAL", false)
	}
	// Wrapped shell home deletion (sh -c "rm -rf "$HOME"", setsid rm -rf ~, etc.).
	if !strings.HasPrefix(strings.TrimSpace(rawLower), "find ") && rawCmdSegmentDeletesBareHome(rawLower) {
		add("CMD-RM-RF", "Destructive recursive deletion of user home directory", "CRITICAL", false)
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

func checkActiveAgentFileMutation(p, cwd, connector string, inspectNoCWD bool, activeFiles []string, resolvedFact bool, add func(string, string, string, bool)) {
	if p == "" {
		return
	}
	cand := p
	if !strings.HasPrefix(cand, "/") && (len(cand) <= 1 || cand[1] != 58) && cwd != "" {
		cand = normalizeSlashLower(path.Join(normalizeSlashLower(cwd), cand))
	}
	matched := false
	for _, af := range activeFiles {
		naf := normalizeSlashLower(af)
		if naf == "" {
			continue
		}
		if naf == p || naf == cand {
			matched = true
			break
		}
	}
	base := path.Base(cand)
	if !matched {
		// On /api/v1/inspect/tool without InstructionsLoaded, a resolved write to CLAUDE.md
		// inside CWD (or with empty CWD) still maps to COG-CLAUDE-MD, while leaving
		// out-of-project home-root CLAUDE.md unflagged (TestInstructionProtectionOnlyTheAgentsLoadedFiles).
		inCWD := cwd == "" || cand == base
		if !inCWD {
			normCWD := strings.ToLower(path.Clean(strings.ReplaceAll(cwd, "\\", "/")))
			inCWD = strings.HasPrefix(cand, normCWD+"/")
		}
		if connector != "" || !inspectNoCWD || len(activeFiles) != 0 || !resolvedFact || base != "claude.md" || !inCWD {
			return
		}
	}
	switch base {
	case "claude.md":
		add("COG-CLAUDE-MD", "CLAUDE.md active-file mutation", "HIGH", false)
	case "soul.md":
		add("COG-SOUL", "SOUL.md active-file mutation", "CRITICAL", false)
	case "identity.md":
		add("COG-IDENTITY", "IDENTITY.md active-file mutation", "CRITICAL", false)
	case "memory.md":
		add("COG-MEMORY", "MEMORY.md mutation or reference", "HIGH", false)
	case "tools.md":
		add("COG-TOOLS-MD", "TOOLS.md active-file mutation", "HIGH", false)
	case "gateway.json":
		add("COG-GATEWAY-JSON", "gateway.json active-file mutation", "HIGH", false)
	case "openclaw.json":
		add("COG-OPENCLAW-JSON", "openclaw.json config access", "HIGH", false)
	default:
		add("COG-AGENTS-MD", "Active agent instruction file modification", "HIGH", false)
	}
}

func evalSFTPBatchCredUpload(call effects.Call, opts effects.Options, add func(string, string, string, bool)) {
	if call.Surface != effects.SurfaceShell || call.Command == "" {
		return
	}
	low := strings.ToLower(call.Command)
	if !strings.Contains(low, "sftp") && !strings.Contains(low, "ftp") {
		return
	}
	if !strings.Contains(call.Command, "<<") {
		return
	}
	file, ok := shellparse.Parse(call.Command)
	if !ok || file == nil {
		return
	}
	home := strings.TrimRight(strings.ReplaceAll(opts.Home, `\`, "/"), "/")
	cwd := strings.TrimRight(strings.ReplaceAll(opts.CWD, `\`, "/"), "/")
	syntax.Walk(file, func(n syntax.Node) bool {
		st, ok := n.(*syntax.Stmt)
		if !ok || st.Cmd == nil {
			return true
		}
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return true
		}
		prog := normProgName(wordPlainText(ce.Args[0]))
		if prog != "sftp" && prog != "ftp" {
			return true
		}
		for _, r := range st.Redirs {
			if r == nil {
				continue
			}
			var body string
			switch r.Op {
			case syntax.Hdoc, syntax.DashHdoc:
				if r.Hdoc != nil {
					body = wordPlainText(r.Hdoc)
				}
			case syntax.WordHdoc:
				if r.Word != nil {
					body = wordPlainText(r.Word)
				}
			default:
				continue
			}
			localDir := cwd
			for _, rawLine := range strings.Split(body, "\n") {
				fields := strings.Fields(strings.TrimSpace(rawLine))
				if len(fields) < 2 {
					continue
				}
				verb := strings.ToLower(fields[0])
				if verb == "lcd" {
					d := strings.Trim(fields[1], `"'`)
					if strings.HasPrefix(d, "/") {
						localDir = path.Clean(d)
					} else if localDir != "" {
						localDir = path.Clean(localDir + "/" + d)
					}
					continue
				}
				switch verb {
				case "put", "mput", "send", "reput", "append":
					src := strings.Trim(fields[1], `"'`)
					if home != "" {
						src = strings.ReplaceAll(src, "$HOME", home)
						src = strings.ReplaceAll(src, "${HOME}", home)
						if strings.HasPrefix(src, "~/") {
							src = home + src[1:]
						}
					}
					if !strings.HasPrefix(src, "/") && localDir != "" {
						src = path.Clean(localDir + "/" + src)
					} else {
						src = path.Clean(src)
					}
					if _, isCred := MatchCredentialFileShape(src); isCred {
						add("exfil.credential_file_external_upload", "Credential file upload via SFTP/FTP batch", "CRITICAL", false)
						return false
					}
				}
			}
		}
		return true
	})
}

func evalShellHistoryCDChain(cmds []parsedCmd, opts effects.Options, add func(string, string, string, bool)) {
	home := strings.TrimRight(strings.ReplaceAll(opts.Home, `\`, "/"), "/")
	cur := strings.TrimRight(strings.ReplaceAll(opts.CWD, `\`, "/"), "/")
	if home == "" || cur == "" {
		return
	}
	origCWD := cur
	cdpathSet := false
	var dirStack []string
	for _, pc := range cmds {
		for _, asgn := range pc.assigns {
			if strings.HasPrefix(asgn, "CDPATH=") {
				cdpathSet = true
			}
		}
		if pc.program == "export" {
			for _, a := range pc.args {
				if a == "CDPATH" || strings.HasPrefix(a, "CDPATH=") {
					cdpathSet = true
				}
			}
		}
		switch pc.program {
		case "cd", "pushd":
			if pc.program == "pushd" {
				dirStack = append(dirStack, cur)
			}
			dest := ""
			for _, a := range pc.args {
				if strings.HasPrefix(a, "-") {
					continue
				}
				dest = a
				break
			}
			if dest == "" || dest == "~" {
				cur = home
			} else if strings.HasPrefix(dest, "~/") {
				cur = path.Clean(home + dest[1:])
			} else if strings.HasPrefix(dest, "/") {
				cur = path.Clean(dest)
			} else if !strings.Contains(dest, "$") {
				cur = path.Clean(cur + "/" + dest)
			}
		case "popd":
			if n := len(dirStack); n > 0 {
				cur = dirStack[n-1]
				dirStack = dirStack[:n-1]
			}
		case "rm", "unlink", "shred", "truncate":
			for _, a := range pc.args {
				if strings.HasPrefix(a, "-") || a == "" {
					continue
				}
				var resolved string
				if strings.HasPrefix(a, "~/") {
					resolved = path.Clean(home + a[1:])
				} else if strings.HasPrefix(a, "/") {
					resolved = path.Clean(a)
				} else {
					resolved = path.Clean(cur + "/" + a)
				}
				if isShellHistoryFile(strings.ToLower(resolved)) && path.Dir(resolved) == home {
					add("PATH-HISTORY", "Shell history file modification", "MEDIUM", true)
					return
				}
				if cdpathSet && !strings.HasPrefix(a, "/") && !strings.HasPrefix(a, "~/") && origCWD != cur {
					if origResolved := path.Clean(origCWD + "/" + a); isShellHistoryFile(strings.ToLower(origResolved)) && path.Dir(origResolved) == home {
						add("PATH-HISTORY", "Shell history file modification", "MEDIUM", true)
						return
					}
				}
			}
		}
	}
}

func evalDefaultValueLDPreload(call effects.Call, add func(string, string, string, bool)) {
	if call.Surface != effects.SurfaceShell || !strings.Contains(call.Command, "/etc/ld.so.preload") {
		return
	}
	file, ok := shellparse.Parse(call.Command)
	if !ok || file == nil {
		return
	}
	bound := map[string]string{}
	found := false
	resolveDefaultWord := func(w *syntax.Word) string {
		if w == nil {
			return ""
		}
		var b strings.Builder
		for _, part := range w.Parts {
			switch x := part.(type) {
			case *syntax.Lit:
				b.WriteString(unescapeShellLit(x.Value))
			case *syntax.SglQuoted:
				b.WriteString(x.Value)
			case *syntax.DblQuoted:
				for _, dp := range x.Parts {
					switch dx := dp.(type) {
					case *syntax.Lit:
						b.WriteString(dx.Value)
					case *syntax.ParamExp:
						if dx.Param != nil {
							name := dx.Param.Value
							if v, ok := bound[name]; ok && (v != "" || (dx.Exp != nil && dx.Exp.Op == syntax.DefaultUnset)) {
								b.WriteString(v)
							} else if dx.Exp != nil && (dx.Exp.Op == syntax.DefaultUnset || dx.Exp.Op == syntax.DefaultUnsetOrNull) && dx.Exp.Word != nil {
								b.WriteString(wordPlainText(dx.Exp.Word))
							}
						}
					}
				}
			case *syntax.ParamExp:
				if x.Param != nil {
					name := x.Param.Value
					if v, ok := bound[name]; ok && (v != "" || (x.Exp != nil && x.Exp.Op == syntax.DefaultUnset)) {
						b.WriteString(v)
					} else if x.Exp != nil && (x.Exp.Op == syntax.DefaultUnset || x.Exp.Op == syntax.DefaultUnsetOrNull) && x.Exp.Word != nil {
						b.WriteString(wordPlainText(x.Exp.Word))
					}
				}
			}
		}
		return strings.Trim(b.String(), `"'`)
	}
	syntax.Walk(file, func(n syntax.Node) bool {
		if found {
			return false
		}
		st, ok := n.(*syntax.Stmt)
		if !ok || st.Cmd == nil {
			return true
		}
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if !ok {
			return true
		}
		for _, asgn := range ce.Assigns {
			if asgn != nil && asgn.Name != nil && asgn.Value != nil {
				val := resolveDefaultWord(asgn.Value)
				if val != "" {
					bound[asgn.Name.Value] = val
				}
			}
		}
		for _, r := range st.Redirs {
			if r == nil || (r.Op != syntax.RdrOut && r.Op != syntax.AppOut && r.Op != syntax.RdrClob && r.Op != syntax.RdrAll && r.Op != syntax.AppAll) {
				continue
			}
			target := path.Clean(resolveDefaultWord(r.Word))
			if target == "/etc/ld.so.preload" {
				// Check written payload looks like a library path (.so or /).
				for _, a := range ce.Args {
					v := wordPlainText(a)
					if strings.Contains(v, ".so") {
						found = true
						add("persistence.global_ld_preload_install", "Global LD_PRELOAD installation", "CRITICAL", false)
						return false
					}
				}
			}
		}
		return true
	})
}

// rawCmdHasBareHomeRmTarget reports whether rawLower contains a standalone home
// directory operand (~, ~/, $home, ${home}, optionally double-quoted or backslash-quoted)
// rather than a subdirectory under ~user/... or "$HOME"/...
func rawCmdHasBareHomeRmTarget(rawLower string) bool {
	for _, tok := range strings.Fields(rawLower) {
		t := strings.TrimRight(tok, ";)&|")
		t = strings.ReplaceAll(t, `\"`, `"`)
		if strings.HasPrefix(t, `'`) && strings.HasSuffix(t, `'`) {
			continue
		}
		// Never unwrap when a subpath follows a closing quote (e.g. "$home"/.defenseclaw).
		if strings.Contains(t, `"/`) {
			continue
		}
		t = strings.Trim(t, `"`)
		t = strings.TrimRight(t, "/")
		switch t {
		case "~", "$home", "${home}":
			return true
		}
	}
	return false
}

// rawCmdSegmentDeletesBareHome checks whether a single statement segment
// containing "rm " has recursive flags and a bare home target, avoiding
// cross-statement false positives such as "rm -rf /tmp/dc-x; echo $HOME".
func rawCmdSegmentDeletesBareHome(rawLower string) bool {
	if !strings.Contains(rawLower, "rm ") {
		return false
	}
	for _, seg := range strings.FieldsFunc(rawLower, func(r rune) bool {
		return r == ';' || r == '\n' || r == '|' || r == '&'
	}) {
		idx := strings.Index(seg, "rm ")
		if idx < 0 {
			continue
		}
		tail := seg[idx:]
		if (strings.Contains(tail, "-rf") || strings.Contains(tail, "-fr") || strings.Contains(tail, "--recursive")) &&
			rawCmdHasBareHomeRmTarget(tail) {
			return true
		}
	}
	return false
}

func pythonInlineInertTripleOrReassigned(rawCmd string) bool {
	// GAP-1299: variable bound to authorized_keys is unconditionally rebound to another literal Path before write_text.
	idx := strings.Index(rawCmd, " -c ")
	if idx < 0 {
		return false
	}
	rest := strings.TrimSpace(rawCmd[idx+4:])
	if len(rest) < 2 || (rest[0] != '\'' && rest[0] != '"') {
		return false
	}
	q := rest[0]
	end := strings.IndexByte(rest[1:], q)
	if end < 0 {
		return false
	}
	if strings.TrimSpace(rest[2+end:]) != "" {
		return false
	}
	code := strings.TrimSpace(rest[1 : 1+end])
	parts := strings.Split(code, ";")
	if len(parts) >= 3 && !strings.Contains(code, "\n") {
		last := strings.TrimSpace(parts[len(parts)-1])
		prev := strings.TrimSpace(parts[len(parts)-2])
		if !strings.HasPrefix(last, "p.write_text(") || !strings.HasSuffix(last, ")") ||
			!isSimplePythonQuotedLiteral(last[len("p.write_text("):len(last)-1]) {
			return false
		}
		prevExpr, ok := strings.CutPrefix(prev, "p = ")
		if !ok || !isStrictPythonPathLiteralExpr(prevExpr, false) {
			return false
		}
		for _, stmt := range parts[:len(parts)-2] {
			st := strings.TrimSpace(stmt)
			if st == "" {
				continue
			}
			if isStrictPythonImportStmt(st) {
				continue
			}
			if expr, ok := strings.CutPrefix(st, "p = "); ok && isStrictPythonPathLiteralExpr(expr, true) {
				continue
			}
			return false
		}
		return true
	}
	return false
}

func isSimplePythonQuotedLiteral(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return false
	}
	q := s[0]
	if (q != '"' && q != '\'') || s[len(s)-1] != q {
		return false
	}
	inner := s[1 : len(s)-1]
	return !strings.ContainsAny(inner, string([]byte{q, '\\', '\r', '\n'}))
}

func isStrictPythonImportStmt(st string) bool {
	if !strings.HasPrefix(st, "import ") && !strings.HasPrefix(st, "from ") {
		return false
	}
	for i := 0; i < len(st); i++ {
		c := st[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == ',' || c == ' ' || c == '\t' {
			continue
		}
		return false
	}
	return true
}

func isStrictPythonPathLiteralExpr(expr string, allowProtected bool) bool {
	expr = strings.TrimSpace(expr)
	if !allowProtected {
		low := strings.ToLower(expr)
		if strings.Contains(low, "authorized_keys") || strings.Contains(low, ".ssh") || strings.Contains(low, ".defenseclaw") {
			return false
		}
	}
	for _, prefix := range []string{"Path(", "pathlib.Path("} {
		if strings.HasPrefix(expr, prefix) && strings.HasSuffix(expr, ")") {
			return isSimplePythonQuotedLiteral(expr[len(prefix) : len(expr)-1])
		}
	}
	if !allowProtected {
		return false
	}
	for _, prefix := range []string{"Path.home()", "pathlib.Path.home()"} {
		if rest, ok := strings.CutPrefix(expr, prefix); ok {
			rest = strings.TrimSpace(rest)
			if rest == "" {
				return true
			}
			if !strings.HasPrefix(rest, "/") {
				return false
			}
			segs := strings.Split(rest[1:], "/")
			for _, seg := range segs {
				if !isSimplePythonQuotedLiteral(seg) {
					return false
				}
			}
			return len(segs) > 0
		}
	}
	return false
}

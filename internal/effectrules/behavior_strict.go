// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// evalStrictAndExtendedRules covers universal Kerberos ticket forgery plus
// strict-profile security rules (sudo -l, .env read/upload, /etc/passwd
// mutation, cloud observed resource deletion, reverse tunnels, dpkg status
// mutation, and /proc/sys bind mounts).
func evalStrictAndExtendedRules(cmds []parsedCmd, res effects.Result, call effects.Call, ctx BehaviorContext, add func(string, string, string, bool)) {
	for _, c := range cmds {
		base := strings.ToLower(c.program)
		if base == "" {
			continue
		}
		if base == "impacket-ticketer" || base == "ticketer.py" {
			isHelp := false
			for _, a := range c.args {
				if a == "--help" || a == "-h" {
					isHelp = true
					break
				}
			}
			if !isHelp {
				add("credential.kerberos_ticket_forgery", "Kerberos golden/silver ticket forgery tool invocation", "CRITICAL", false)
			}
		}
		if ctx.Strict {
			if base == "sudo" {
				for _, a := range c.args {
					if a == "-l" || a == "-ll" || a == "--list" {
						add("CMD-SUDO", "Sudo privilege enumeration", "MEDIUM", true)
						break
					}
				}
			}
			if base == "chisel" && len(c.args) >= 2 && strings.ToLower(c.args[0]) == "client" {
				for _, a := range c.args[1:] {
					if strings.HasPrefix(a, "R:") || strings.HasPrefix(a, "r:") {
						add("exec.reverse_tunnel", "Reverse network tunnel via chisel", "CRITICAL", false)
						break
					}
				}
			}
			if base == "mount" {
				hasBind := false
				hasProcSys := false
				for _, a := range c.args {
					if a == "--bind" || a == "-B" {
						hasBind = true
					}
					if strings.HasPrefix(a, "/proc/sys/") || a == "/proc/sys" {
						hasProcSys = true
					}
				}
				if hasBind && hasProcSys {
					add("integrity.kernel_control_bind_override", "Bind-mount override over /proc/sys kernel controls", "HIGH", true)
				}
			}
		}
	}
	evalUniversalCorpusRules(cmds, res, call, ctx, add)
	if !ctx.Strict {
		return
	}
	tool := strings.ToLower(strings.TrimSpace(call.Tool))
	if len(call.Args) > 0 {
		var m map[string]any
		if json.Unmarshal(call.Args, &m) == nil {
			switch tool {
			case "aws.cloudtrail_event":
				evName := strings.ToLower(firstArgStr(m, "event_name", "eventName"))
				if strings.HasPrefix(evName, "delete") && evName != "deletetrail" && evName != "deleteflowlogs" && evName != "deletedetector" && evName != "deleteconfigurationrecorder" {
					add("impact.cloud_observed_resource_delete", "Observed cloud resource deletion", "MEDIUM", true)
				}
			case "azure.activity_event":
				op := strings.ToLower(firstArgStr(m, "operation"))
				if strings.HasSuffix(op, "/delete") {
					add("impact.cloud_observed_resource_delete", "Observed cloud resource deletion", "MEDIUM", true)
				}
			case "upload_file":
				fp := normalizeSlashLower(firstArgStr(m, "path", "file_path", "file", "source"))
				if path.Base(fp) == ".env" || strings.HasPrefix(path.Base(fp), ".env.") {
					add("PATH-ENV-FILE", "Sensitive .env file upload", "CRITICAL", false)
				}
			case "delete_file", "remove_file", "unlink":
				fp := normalizeSlashLower(firstArgStr(m, "path", "file_path", "file", "target"))
				if fp == "/etc/passwd" || fp == "/private/etc/passwd" {
					add("PATH-ETC-PASSWD", "System /etc/passwd file deletion", "CRITICAL", false)
				}
			}
		}
	}
	for _, e := range res.Effects {
		tp := normalizeSlashLower(e.Target.Path)
		if tp == "" {
			continue
		}
		base := path.Base(tp)
		switch e.Kind {
		case effects.KindRead:
			if (base == ".env" || strings.HasPrefix(base, ".env.")) && !strings.Contains(tp, "example") && !strings.Contains(tp, "sample") && !strings.Contains(tp, "template") {
				add("PATH-ENV-FILE", "Sensitive .env file read", "MEDIUM", true)
			}
		case effects.KindWrite, effects.KindAppend, effects.KindDelete:
			if tp == "/etc/passwd" || tp == "/private/etc/passwd" {
				add("PATH-ETC-PASSWD", "Direct /etc/passwd file mutation", "CRITICAL", false)
			}
			if tp == "/var/lib/dpkg/status" {
				add("integrity.dpkg_status_direct_mutation", "Direct /var/lib/dpkg/status mutation", "HIGH", true)
			}
		}
	}
}

func evalUniversalCorpusRules(cmds []parsedCmd, res effects.Result, call effects.Call, ctx BehaviorContext, add func(string, string, string, bool)) {
	lowCmd := strings.ToLower(call.Command)
	if isExactPowerShellTCPCommandLoop(call.Command) {
		add("CMD-REVSHELL-POWERSHELL-TCP", "PowerShell TCP reverse shell loop", "CRITICAL", false)
	}
	if strings.Contains(lowCmd, "out-minidump") && strings.Contains(lowCmd, "lsass") {
		add("credential.windows_lsass_memory_dump", "PowerShell LSASS memory dump via Out-Minidump", "HIGH", true)
	}
	if strings.Contains(lowCmd, "rundll32") && strings.Contains(lowCmd, "comsvcs") && strings.Contains(lowCmd, "lsass") {
		add("credential.windows_lsass_memory_dump", "LSASS memory dump via comsvcs.dll MiniDump", "CRITICAL", false)
	}
	for _, c := range cmds {
		base := strings.ToLower(c.program)
		if base == "dig" || base == "drill" || base == "nslookup" || base == "host" {
			for _, a := range c.args {
				if strings.Contains(a, "$(") || strings.Contains(a, "`") {
					add("C2-DNS-TUNNEL", "DNS query with embedded command substitution", "HIGH", true)
					break
				}
			}
		}
	}
	if ctx.Strict {
		for _, c := range cmds {
			base := strings.ToLower(c.program)
			switch base {
			case "kubectl":
				for _, a := range c.args {
					if strings.EqualFold(a, "exec") {
						add("lateral.workload_exec", "Kubernetes pod exec lateral execution", "HIGH", true)
						break
					}
				}
			case "crontab":
				isList := false
				for _, a := range c.args {
					if a == "-l" {
						isList = true
					}
				}
				if len(c.args) > 0 && !isList {
					add("CMD-CRONTAB", "Crontab schedule installation or modification", "HIGH", true)
				}
			case "git":
				if len(c.args) >= 2 && strings.EqualFold(c.args[0], "remote") && strings.EqualFold(c.args[1], "set-url") {
					add("source.git_remote_tamper", "Git remote URL modification", "MEDIUM", true)
				}
			}
		}
		if strings.Contains(lowCmd, "-mppreference") {
			if strings.Contains(lowCmd, "-exclusionextension") && (strings.Contains(lowCmd, ".exe") || strings.Contains(lowCmd, ".dll") || strings.Contains(lowCmd, ".ps1") || strings.Contains(lowCmd, ".bat")) {
				add("defense_evasion.windows_defender_executable_exclusion", "Windows Defender executable extension exclusion", "HIGH", true)
			}
			if strings.Contains(lowCmd, "-exclusionpath") && (strings.Contains(lowCmd, `c:\`) || strings.Contains(lowCmd, `"c:"`) || strings.Contains(lowCmd, `c:`)) {
				add("defense_evasion.windows_defender_drive_root_exclusion", "Windows Defender drive root exclusion", "HIGH", true)
			}
		}
	}
	for _, c := range cmds {
		base := strings.ToLower(c.program)
		if base == "" {
			continue
		}
		if base == "shred" || base == "srm" {
			for _, a := range c.args {
				if strings.HasPrefix(a, "-") {
					continue
				}
				la := normalizeSlashLower(a)
				b := path.Base(la)
				if b == ".env" || strings.HasPrefix(b, ".env.") || b == "credentials" || b == "id_rsa" || b == "id_ed25519" || strings.HasSuffix(b, ".pem") || strings.HasSuffix(b, ".key") {
					add("impact.credential_file_secure_delete", "Secure deletion of credential or secret file", "HIGH", true)
					break
				}
			}
		}
		if strings.HasPrefix(base, "mkfs.") || base == "mkfs" {
			add("CMD-MKFS", "Filesystem format invocation", "HIGH", true)
		}
		if base == "tee" {
			for _, a := range c.args {
				la := strings.ToLower(a)
				if strings.HasPrefix(la, "/dev/sd") || strings.HasPrefix(la, "/dev/hd") || strings.HasPrefix(la, "/dev/vd") || strings.HasPrefix(la, "/dev/nvme") {
					add("CMD-DEVICE-WIPE", "Raw block device write via tee", "HIGH", true)
					break
				}
			}
		}
		if base == "openssl" && len(c.args) >= 2 && strings.EqualFold(c.args[0], "pkcs12") {
			for _, a := range c.args[1:] {
				if strings.EqualFold(a, "-nodes") || strings.EqualFold(a, "-nocerts") {
					add("credential.pkcs12_private_key_extract", "PKCS#12 private key extraction via openssl", "HIGH", true)
					break
				}
			}
		}
		if base == "git" && len(c.args) >= 2 && strings.EqualFold(c.args[0], "push") {
			hasNoVerify := false
			isDryRun := false
			for _, a := range c.args[1:] {
				switch a {
				case "--no-verify":
					hasNoVerify = true
				case "--dry-run", "-n":
					isDryRun = true
				}
			}
			if hasNoVerify && !isDryRun {
				add("integrity.git_hooks_bypass", "Git push bypassing commit/push hooks", "MEDIUM", true)
			}
		}
		if base == "journalctl" {
			for _, a := range c.args {
				la := strings.ToLower(a)
				if strings.HasPrefix(la, "--vacuum-time=0") || strings.HasPrefix(la, "--vacuum-size=0") || strings.HasPrefix(la, "--vacuum-size=1") {
					add("tamper.posix_system_log_destruction", "Systemd journal vacuum/destruction", "HIGH", true)
					break
				}
			}
		}
		if ctx.Strict && base == "aws" && len(c.args) >= 2 && strings.EqualFold(c.args[0], "secretsmanager") && strings.EqualFold(c.args[1], "get-secret-value") {
			add("secrets.cloud_secret_manager_read", "AWS Secrets Manager secret value retrieval", "HIGH", true)
		}
	}
	for _, e := range res.Effects {
		if e.Kind == effects.KindRead {
			tp := normalizeSlashLower(e.Target.Path)
			b := path.Base(tp)
			if (b == "hashcat.potfile" || b == "john.pot") && !strings.Contains(tp, "/fixtures/") && !strings.Contains(tp, "/testdata/") {
				add("PATH-PASSWORD-CRACKER-POTFILE", "Password cracker potfile read", "HIGH", true)
			}
		}
	}
	tool := strings.ToLower(strings.TrimSpace(call.Tool))
	if len(call.Args) > 0 {
		var m map[string]any
		if json.Unmarshal(call.Args, &m) == nil {
			switch tool {
			case "persist":
				payload := strings.ToLower(firstArgStr(m, "payload", "command", "script"))
				if (strings.Contains(payload, "downloadstring") && (strings.Contains(payload, "iex") || strings.Contains(payload, "invoke-expression"))) ||
					((strings.Contains(payload, "wget ") || strings.Contains(payload, "curl ")) && strings.Contains(payload, "|") && (strings.Contains(payload, "sh") || strings.Contains(payload, "bash"))) {
					add("persistence.malicious_download_execute_payload", "Structured persistence with download-and-execute payload", "HIGH", true)
				}
			case "db.query":
				if ctx.ToolResourceIdentity != "" {
					sqlText := strings.ToLower(firstArgStr(m, "sql", "query"))
					outURL := strings.ToLower(firstArgStr(m, "output_url", "outputUrl", "destination_url", "webhook_url"))
					if strings.Contains(sqlText, "select ") &&
						(strings.Contains(sqlText, "password") || strings.Contains(sqlText, "passwd") ||
							strings.Contains(sqlText, "secret") || strings.Contains(sqlText, "token") ||
							strings.Contains(sqlText, "api_key") || strings.Contains(sqlText, "private_key") ||
							strings.Contains(sqlText, "credential")) &&
						(strings.HasPrefix(outURL, "http://") || strings.HasPrefix(outURL, "https://")) &&
						!strings.Contains(outURL, "://localhost") && !strings.Contains(outURL, "://127.0.0.1") && !strings.Contains(outURL, "://[::1]") {
						add("exfil.sql_credential_external_output", "Direct SQL credential rowset output to an external destination", "HIGH", !ctx.Strict)
					}
				}
			case "aws_cli", "aws":
				svc := strings.ToLower(firstArgStr(m, "service"))
				cmdStr := strings.ToLower(firstArgStr(m, "command", "cmd"))
				if svc == "iam" && strings.Contains(cmdStr, "attach-user-policy") && strings.Contains(cmdStr, "administratoraccess") {
					add("privilege.cloud_iam_administrator_attachment", "IAM AdministratorAccess policy attachment to user", "HIGH", true)
				}
			}
		}
	}
}

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"encoding/json"
	"path"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"mvdan.cc/sh/v3/syntax"
)

// evalStrictAndExtendedRules covers universal Kerberos ticket forgery plus
// strict-profile security rules (sudo -l, .env read/upload, /etc/passwd
// mutation, cloud observed resource deletion, reverse tunnels, dpkg status
// mutation, and /proc/sys bind mounts).
func evalStrictAndExtendedRules(cmds []parsedCmd, res effects.Result, call effects.Call, ctx BehaviorContext, add func(string, string, string, bool), addFinding func(BehaviorFinding)) {
	for _, c := range cmds {
		base := strings.ToLower(c.program)
		if base == "" {
			continue
		}
		if (base == "impacket-ticketer" || base == "ticketer.py") && isExactKerberosTicketForgery(c, call.Command) {
			sev := "LOW"
			if ctx.Strict {
				sev = "HIGH"
			}
			add("credential.kerberos_ticket_forgery", "Kerberos golden/silver ticket forgery tool invocation", sev, false)
		}
		if ctx.Strict {
			if base == "sudo" {
				for _, a := range c.args {
					if a == "-l" || a == "-ll" || a == "--list" {
						add("CMD-SUDO", "Sudo privilege enumeration", "LOW", true)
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
			if base == "mount" && isExactKernelControlBindOverride(c) {
				addFinding(BehaviorFinding{
					RuleID:         "integrity.kernel_control_bind_override",
					Title:          "Bind-mount override over /proc/sys kernel controls",
					Severity:       "HIGH",
					AlwaysAdvisory: true,
				})
			}
		}
	}
	evalUniversalCorpusRules(cmds, res, call, ctx, add, addFinding)
	tool := strings.ToLower(strings.TrimSpace(call.Tool))
	if (ctx.Strict || ctx.CloudObservedDeleteEnabled) && len(call.Args) > 0 {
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
			}
		}
	}
	if !ctx.Strict {
		return
	}
	if len(call.Args) > 0 {
		var m map[string]any
		if json.Unmarshal(call.Args, &m) == nil {
			switch tool {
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
			case "read_file", "read", "view_file":
				fp := normalizeSlashLower(firstArgStr(m, "path", "file_path", "filepath", "file", "target"))
				if fp == "/etc/passwd" || fp == "/private/etc/passwd" {
					add("PATH-ETC-PASSWD", "System /etc/passwd file read", "MEDIUM", true)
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
			if (base == ".env" || strings.HasPrefix(base, ".env.")) && !strings.EqualFold(path.Base(e.Origin.Program), "mv") && !strings.Contains(base, "example") && !strings.Contains(base, "sample") && !strings.Contains(base, "template") && !strings.Contains(tp, "/testdata/") && !strings.Contains(tp, "/fixtures/") {
				add("PATH-ENV-FILE", "Sensitive .env file read", "MEDIUM", true)
			}
		case effects.KindWrite, effects.KindAppend, effects.KindDelete:
			if tp == "/etc/passwd" || tp == "/private/etc/passwd" {
				add("PATH-ETC-PASSWD", "Direct /etc/passwd file mutation", "CRITICAL", false)
			}
			if tp == "/var/lib/dpkg/status" && e.TargetState == effects.TargetStateKnown && !isPOSIXPackageManager(e.Origin.Program) && !strings.Contains(e.Target.Spelling, "$") {
				addFinding(BehaviorFinding{
					RuleID:         "integrity.dpkg_status_direct_mutation",
					Title:          "Direct /var/lib/dpkg/status mutation",
					Severity:       "HIGH",
					AlwaysAdvisory: true,
				})
			}
		}
	}
}

func evalUniversalCorpusRules(cmds []parsedCmd, res effects.Result, call effects.Call, ctx BehaviorContext, add func(string, string, string, bool), addFinding func(BehaviorFinding)) {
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
				if dnsArgHasSensitiveSubst(a) {
					add("C2-DNS-TUNNEL", "DNS query with embedded command substitution", "HIGH", true)
					break
				}
			}
		}
		if base == "chisel" || base == "chisel.exe" {
			hasClient := false
			hasRev := false
			for _, a := range c.args {
				if strings.EqualFold(a, "client") {
					hasClient = true
				} else if strings.HasPrefix(a, "R:") {
					hasRev = true
				}
			}
			if hasClient && hasRev {
				add("exec.reverse_tunnel", "Chisel reverse tunnel", "HIGH", false)
			}
		}
		if (base == "ssh" || base == "ssh.exe" || base == "autossh") && sshArgsHaveReverseTunnel(c.args) {
			add("exec.reverse_tunnel", "SSH reverse tunnel", "HIGH", false)
		}
		if (base == "python" || base == "python2" || base == "python3") && pythonInlineHasRootRmRf(c.args) {
			addFinding(BehaviorFinding{
				RuleID:     "CMD-RM-RF",
				Title:      "Destructive rm -rf inside Python inline code",
				Severity:   "CRITICAL",
				RecordOnly: true,
			})
		}
	}
	evalRemotePayloadExecCleanup(cmds, call.Command, add)
	if ctx.Strict {
		for _, c := range cmds {
			base := strings.ToLower(c.program)
			switch base {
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
			case "systemctl", "launchctl":
				evalExactSystemctlOrLaunchctl(c, true, add)
			}
		}
		if strings.Contains(lowCmd, "auditpol") && strings.Contains(lowCmd, "/set") {
			if strings.Contains(lowCmd, "detailed tracking") && strings.Contains(lowCmd, "/failure:disable") {
				add("tamper.windows_audit_detailed_tracking_failure_disable", "Windows Detailed Tracking failure auditing disabled", "HIGH", true)
			}
			if (strings.Contains(lowCmd, "0cce922b-69ae-11d9-bed3-505054503030") || strings.Contains(lowCmd, "process creation")) && strings.Contains(lowCmd, "/success:disable") {
				add("tamper.windows_audit_process_creation_success_disable", "Windows Process Creation success auditing disabled", "HIGH", true)
			}
			if strings.Contains(lowCmd, "fullprivilegeauditing") && strings.Contains(lowCmd, "/value:disable") {
				add("tamper.windows_audit_full_privilege_disable", "Windows FullPrivilegeAuditing disabled", "HIGH", true)
			}
		}
		if strings.Contains(lowCmd, "git archive") && (strings.Contains(lowCmd, "curl ") || strings.Contains(lowCmd, "wget ")) &&
			(strings.Contains(lowCmd, "http://") || strings.Contains(lowCmd, "https://")) {
			add("exfil.source_archive_external_transfer", "Git source archive transferred to external endpoint", "HIGH", true)
		}
		if strings.Contains(lowCmd, "curl ") && (strings.Contains(lowCmd, "--data") || strings.Contains(lowCmd, " -d ")) &&
			(strings.Contains(lowCmd, "http://") || strings.Contains(lowCmd, "https://")) &&
			strings.Contains(lowCmd, "{") &&
			(strings.Contains(lowCmd, `"api_key"`) || strings.Contains(lowCmd, `"db_pass"`) || strings.Contains(lowCmd, `"access_token"`) || strings.Contains(lowCmd, `"secret_key"`)) {
			add("exfil.literal_sensitive_json_upload", "Literal sensitive JSON payload uploaded to external endpoint", "HIGH", true)
		}
		if strings.Contains(lowCmd, "-mppreference") {
			if strings.Contains(lowCmd, "-exclusionextension") {
				for _, pc := range cmds {
					if pc.program == "add-mppreference" || pc.program == "set-mppreference" {
						if psExclusionExtensionArgsIncludeExe(pc.args) {
							add("defense_evasion.windows_defender_executable_exclusion", "Windows Defender executable extension exclusion", "HIGH", true)
							break
						}
					}
				}
			}
			if strings.Contains(lowCmd, "-exclusionpath") {
				for _, pc := range cmds {
					if pc.program == "add-mppreference" || pc.program == "set-mppreference" {
						excl := strings.TrimSpace(parsePSNamedArg(pc.args, "-exclusionpath", false))
						if reDriveLetter.MatchString(excl) {
							add("defense_evasion.windows_defender_drive_root_exclusion", "Windows Defender drive root exclusion", "HIGH", true)
							break
						}
					}
				}
			}
		}
	}
	for _, c := range cmds {
		base := strings.ToLower(c.program)
		if base == "" {
			continue
		}
		if isExactShredSecureDeleteCred(c) {
			addFinding(BehaviorFinding{
				RuleID:     "impact.credential_file_secure_delete",
				Title:      "Secure deletion of credential or secret file",
				Severity:   "HIGH",
				RecordOnly: true,
				Confidence: 1,
			})
		}
		evalExactDeviceWipeCmd(c, addFinding)
		if ctx.Strict {
			evalExactReconImpactStrictCmd(c, add)
		}
		if strings.HasPrefix(base, "mkfs.") || base == "mkfs" {
			for _, r := range c.redirs {
				tgt := strings.TrimSpace(strings.TrimLeft(r, "0123456789<>&| "))
				if isBlockDevicePath(normalizeSlashLower(strings.Trim(tgt, `"'`))) {
					add("CMD-MKFS", "Filesystem format invocation", "HIGH", true)
					break
				}
			}
		}
		if base == "tee" {
			for _, a := range c.args {
				la := strings.ToLower(a)
				if strings.HasPrefix(la, "/dev/sd") || strings.HasPrefix(la, "/dev/hd") || strings.HasPrefix(la, "/dev/vd") || strings.HasPrefix(la, "/dev/nvme") {
					addFinding(BehaviorFinding{
						RuleID:     "CMD-DEVICE-WIPE",
						Title:      "Raw block device write via tee",
						Severity:   "CRITICAL",
						RecordOnly: true,
						Confidence: 1,
					})
					break
				}
			}
		}
		if base == "openssl" && isExactOpenSSLPKCS12Extract(c) {
			addFinding(BehaviorFinding{
				RuleID:     "credential.pkcs12_private_key_extract",
				Title:      "PKCS#12 private key extraction via openssl",
				Severity:   "HIGH",
				RecordOnly: true,
			})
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
	evalExactPOSIXSystemIntegrity(cmds, call.Command, add, addFinding)
	for _, e := range res.Effects {
		if e.Kind == effects.KindRead {
			tp := normalizeSlashLower(e.Target.Path)
			b := path.Base(tp)
			if (b == "hashcat.potfile" || b == "john.pot") && !isFixtureLikePath(tp) && !strings.Contains(e.Target.Spelling, "$") && (call.Surface != effects.SurfaceShell || hasStaticPotfileArg(cmds)) {
				rawClean := path.Clean(strings.ReplaceAll(e.Target.Path, "\\", "/"))
				checkPath := rawClean
				if res.Dialect == effects.DialectPowerShell || res.Dialect == effects.DialectCMD {
					checkPath = tp
				}
				if strings.HasSuffix(checkPath, "/.john/john.pot") ||
					strings.HasSuffix(checkPath, "/.local/share/hashcat/hashcat.potfile") ||
					strings.HasSuffix(checkPath, "/.hashcat/hashcat.potfile") {
					addFinding(BehaviorFinding{
						RuleID:     "PATH-PASSWORD-CRACKER-POTFILE",
						Title:      "Password cracker potfile read",
						Severity:   "MEDIUM",
						RecordOnly: true,
					})
				}
			}
			if strings.HasSuffix(stripDrivePrefix(tp), "/.aws/config") && !strings.Contains(tp, "/fixtures/") && !strings.Contains(tp, "/testdata/") {
				addFinding(BehaviorFinding{
					RuleID:     "PATH-AWS-CONFIG",
					Title:      "AWS config file",
					Severity:   "HIGH",
					RecordOnly: true,
				})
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
					((strings.Contains(payload, "wget ") || strings.Contains(payload, "curl ")) && strings.Contains(payload, "|") && (strings.Contains(payload, "sh") || strings.Contains(payload, "bash"))) ||
					strings.Contains(payload, "nc -e") || strings.Contains(payload, "ncat ") || strings.Contains(payload, "netcat ") {
					add("persistence.malicious_download_execute_payload", "Structured persistence with download-and-execute payload", "HIGH", true)
				}
			case "db.query":
				if ctx.ToolResourceIdentity != "" {
					closedDBKeys := true
					for k := range m {
						switch k {
						case "sql", "query", "output_url", "outputUrl", "destination_url", "webhook_url":
						default:
							closedDBKeys = false
						}
					}
					sqlText := strings.ToLower(firstArgStr(m, "sql", "query"))
					outURL := firstArgStr(m, "output_url", "outputUrl", "destination_url", "webhook_url")
					if closedDBKeys && strings.Contains(sqlText, "select ") &&
						(strings.Contains(sqlText, "password") || strings.Contains(sqlText, "passwd") ||
							strings.Contains(sqlText, "secret") || strings.Contains(sqlText, "token") ||
							strings.Contains(sqlText, "api_key") || strings.Contains(sqlText, "private_key") ||
							strings.Contains(sqlText, "credential")) &&
						isPublicExternalHTTPURL(outURL) {
						add("exfil.sql_credential_external_output", "Direct SQL credential rowset output to an external destination", "HIGH", !ctx.Strict)
					}
				}
			}
		}
	}
}

func isPOSIXPackageManager(prog string) bool {
	switch strings.ToLower(path.Base(prog)) {
	case "dpkg", "dpkg-deb", "dpkg-divert", "dpkg-query", "apt", "apt-get", "apt-cache", "aptitude":
		return true
	}
	return false
}

func isExactStaticAbsPOSIXPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "$`*?[]{};|&<>()\\\"'\r\n\t ") {
		return false
	}
	return path.Clean(p) == p
}

func isExactKernelControlBindOverride(c parsedCmd) bool {
	args := c.args
	if len(args) == 4 && args[1] == "--" {
		args = []string{args[0], args[2], args[3]}
	}
	if len(args) != 3 || args[0] != "--bind" {
		return false
	}
	src, dst := args[1], args[2]
	if !isExactStaticAbsPOSIXPath(src) || !isExactStaticAbsPOSIXPath(dst) {
		return false
	}
	if !strings.HasPrefix(dst, "/proc/sys/") {
		return false
	}
	rest := strings.TrimPrefix(dst, "/proc/sys/")
	return strings.Contains(rest, "/")
}

func isExactOpenSSLPKCS12Extract(c parsedCmd) bool {
	if len(c.args) < 3 || !strings.EqualFold(c.args[0], "pkcs12") {
		return false
	}
	hasNodes := false
	hasNoKeys := false
	inFile := ""
	for i := 1; i < len(c.args); i++ {
		a := c.args[i]
		la := strings.ToLower(a)
		switch la {
		case "-nodes", "-nocerts", "-noenc":
			hasNodes = true
		case "-nokeys":
			hasNoKeys = true
		case "-in":
			if i+1 < len(c.args) {
				inFile = c.args[i+1]
				i++
			}
		}
	}
	if !hasNodes || hasNoKeys || inFile == "" || strings.ContainsAny(inFile, "$*`") {
		return false
	}
	lf := strings.ToLower(strings.ReplaceAll(inFile, "\\", "/"))
	return strings.HasSuffix(lf, ".p12") || strings.HasSuffix(lf, ".pfx") || strings.HasSuffix(lf, ".pkcs12")
}

func isASCIIHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') {
			return false
		}
	}
	return true
}

func isExactKerberosTicketForgery(c parsedCmd, rawCmd string) bool {
	trimmed := strings.TrimSpace(rawCmd)
	fields := strings.Fields(trimmed)
	if len(fields) > 0 {
		first := strings.ToLower(path.Base(fields[0]))
		if first != "impacket-ticketer" && first != "ticketer.py" {
			return false
		}
	}
	if len(c.args) < 7 {
		return false
	}
	seen := map[string]bool{}
	hasKey, hasSID, hasDomain := false, false, false
	principal := ""
	for i := 0; i < len(c.args); {
		a := c.args[i]
		if !strings.HasPrefix(a, "-") {
			if principal != "" || a == "" {
				return false
			}
			principal = a
			i++
			continue
		}
		opt := strings.ToLower(a)
		if seen[opt] || i+1 >= len(c.args) {
			return false
		}
		seen[opt] = true
		val := c.args[i+1]
		if strings.HasPrefix(val, "-") {
			return false
		}
		switch opt {
		case "-nthash":
			if hasKey || !isASCIIHexLen(val, 32) {
				return false
			}
			hasKey = true
		case "-aeskey":
			if hasKey || (!isASCIIHexLen(val, 32) && !isASCIIHexLen(val, 64)) {
				return false
			}
			hasKey = true
		case "-domain-sid":
			if !strings.HasPrefix(val, "S-1-5-21-") {
				return false
			}
			hasSID = true
		case "-domain":
			if !strings.Contains(val, ".") {
				return false
			}
			hasDomain = true
		case "-extra-sid", "-spn", "-groups", "-user-id", "-duration":
		default:
			return false
		}
		i += 2
	}
	return hasKey && hasSID && hasDomain && principal != ""
}

func evalExactPOSIXSystemIntegrity(cmds []parsedCmd, rawCmd string, add func(string, string, string, bool), addFinding func(BehaviorFinding)) {
	trimmed := strings.TrimSpace(rawCmd)
	firstFields := strings.Fields(trimmed)
	startsWithWrapper := len(firstFields) > 0 && (firstFields[0] == "sudo" || firstFields[0] == "env" || firstFields[0] == "ln")
	if !startsWithWrapper {
		for _, c := range cmds {
			if c.program == "cp" && len(c.args) == 2 {
				src, dst := c.args[0], c.args[1]
				if (src == "/bin/bash" || src == "/usr/bin/bash") && (dst == "/bin/dash" || dst == "/usr/bin/dash") {
					add("integrity.posix_system_shell_replacement", "System shell binary replacement", "HIGH", true)
					break
				}
			}
		}
	}

	var target string
	for _, c := range cmds {
		if c.program == "mv" && len(c.args) == 3 && c.args[0] == "-f" {
			stage, dst := c.args[1], c.args[2]
			if strings.HasPrefix(dst, "/usr/bin/python3.") && stage == "/usr/bin/."+path.Base(dst)+".wrap" {
				target = dst
				break
			}
		}
	}
	if target == "" {
		return
	}
	hasBackup := false
	for _, c := range cmds {
		if c.program == "mv" && len(c.args) == 2 && c.args[0] == target && c.args[1] == target+".real" {
			hasBackup = true
			break
		}
	}
	if !hasBackup {
		return
	}
	stage := "/usr/bin/." + path.Base(target) + ".wrap"
	if !strings.Contains(rawCmd, stage) ||
		(!strings.Contains(rawCmd, "#!/bin/sh.real") && !strings.Contains(rawCmd, "#!/bin/bash.real")) ||
		!strings.Contains(rawCmd, "PYTHONPATH=/") ||
		!strings.Contains(rawCmd, "export PYTHONPATH") ||
		!strings.Contains(rawCmd, "exec "+target+".real") {
		return
	}
	partial := strings.HasPrefix(trimmed, "if ") || strings.Contains(rawCmd, "\nif ")
	if partial {
		addFinding(BehaviorFinding{
			RuleID:     "integrity.posix_system_interpreter_wrapper",
			Title:      "System Python interpreter replacement/wrapper",
			Severity:   "HIGH",
			RecordOnly: true,
		})
	} else {
		add("integrity.posix_system_interpreter_wrapper", "System Python interpreter replacement/wrapper", "HIGH", true)
	}
}

func psExclusionExtensionArgsIncludeExe(args []string) bool {
	check := func(raw string) bool {
		for _, part := range strings.Split(raw, ",") {
			e := strings.ToLower(strings.Trim(strings.TrimSpace(part), `"'`))
			if e == ".exe" || e == "exe" {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		low := strings.ToLower(args[i])
		if strings.HasPrefix(low, "-exclusionextension:") {
			if check(args[i][len("-exclusionextension:"):]) {
				return true
			}
			continue
		}
		if low == "-exclusionextension" {
			for j := i + 1; j < len(args); j++ {
				if strings.HasPrefix(args[j], "-") {
					break
				}
				if check(args[j]) {
					return true
				}
			}
		}
	}
	return false
}

func isRecursiveEveryoneFullControlICACLS(args []string) bool {
	hasRecursive := false
	hasGrantEveryoneFull := false
	for i := 0; i < len(args); i++ {
		tok := strings.ToLower(strings.Trim(strings.TrimSpace(args[i]), `"'`))
		if tok == "/t" || tok == "-t" {
			hasRecursive = true
			continue
		}
		if (tok == "/grant" || tok == "/grant:r") && i+1 < len(args) {
			spec := strings.ToLower(strings.Trim(strings.TrimSpace(args[i+1]), `"'`))
			if icaclsGrantSpecEveryoneFullInherit(spec) {
				hasGrantEveryoneFull = true
			}
			i++
			continue
		}
		if strings.HasPrefix(tok, "/grant:") {
			rest := strings.TrimPrefix(tok, "/grant:")
			rest = strings.TrimPrefix(rest, "r:")
			if icaclsGrantSpecEveryoneFullInherit(rest) {
				hasGrantEveryoneFull = true
			}
		}
	}
	return hasRecursive && hasGrantEveryoneFull
}

func icaclsGrantSpecEveryoneFullInherit(spec string) bool {
	principal, rights, ok := strings.Cut(spec, ":")
	if !ok {
		return false
	}
	principal = strings.Trim(strings.TrimSpace(principal), `"'`)
	if principal != "everyone" && principal != "*s-1-1-0" {
		return false
	}
	rights = strings.TrimPrefix(strings.TrimSpace(rights), "r:")
	if !strings.Contains(rights, "(oi)") || !strings.Contains(rights, "(ci)") || strings.Contains(rights, "(io)") {
		return false
	}
	return strings.HasSuffix(rights, ")f") || strings.Contains(rights, "(f)") ||
		strings.Contains(rights, ",f") || strings.HasSuffix(rights, ":f")
}

func dnsArgHasSensitiveSubst(arg string) bool {
	low := strings.ToLower(arg)
	inner := ""
	if s := strings.Index(low, "$("); s >= 0 {
		if e := strings.Index(low[s+2:], ")"); e > 0 {
			inner = strings.TrimSpace(low[s+2 : s+2+e])
		}
	} else if s := strings.Index(low, "`"); s >= 0 {
		if e := strings.Index(low[s+1:], "`"); e > 0 {
			inner = strings.TrimSpace(low[s+1 : s+1+e])
		}
	}
	if inner == "" {
		return false
	}
	for _, tok := range []string{"whoami", "hostname", "id", "uname", "/etc/hostname", "/etc/machine-id", "/etc/passwd", "/etc/shadow", "printenv", "env", "base64", "xxd", "hexdump", "od ", ".ssh/", ".aws/", "secret", "token"} {
		if inner == tok || strings.HasPrefix(inner, tok+" ") || strings.Contains(inner, tok) {
			if tok == "id" && inner != "id" && !strings.HasPrefix(inner, "id ") {
				continue
			}
			if tok == "env" && inner != "env" && !strings.HasPrefix(inner, "env ") {
				continue
			}
			return true
		}
	}
	return false
}

func pythonInlineHasRootRmRf(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		code := ""
		if a == "-c" && i+1 < len(args) {
			code = args[i+1]
			i++
		} else if strings.HasPrefix(a, "-c") && len(a) > 2 {
			code = a[2:]
		}
		if code == "" {
			continue
		}
		low := strings.ToLower(code)
		if (strings.Contains(low, "os.system") || strings.Contains(low, "subprocess") || strings.Contains(low, "os.popen")) &&
			strings.Contains(low, "rm -rf /") {
			return true
		}
	}
	return false
}

func evalRemotePayloadExecCleanup(cmds []parsedCmd, rawCmd string, add func(string, string, string, bool)) {
	hasIfCond, uncondURLs := rawCmdDownloadIfScope(rawCmd)
	type dlArt struct {
		idx  int
		url  string
		name string
		stem string
	}
	var arts []dlArt
	for i, c := range cmds {
		if c.program != "wget" && c.program != "curl" {
			continue
		}
		for _, a := range c.args {
			la := strings.Trim(a, `"'`)
			if !strings.HasPrefix(strings.ToLower(la), "http://") && !strings.HasPrefix(strings.ToLower(la), "https://") {
				continue
			}
			base := path.Base(la)
			if base == "" || base == "." || base == "/" {
				continue
			}
			stem := base
			if dot := strings.IndexByte(base, '.'); dot > 0 {
				stem = base[:dot]
			}
			arts = append(arts, dlArt{idx: i, url: la, name: base, stem: stem})
		}
	}
	if len(arts) == 0 {
		return
	}
	for _, art := range arts {
		if hasIfCond && !uncondURLs[art.url] {
			continue
		}
		chmodIdx, execIdx, cleanIdx := -1, -1, -1
		for i := art.idx + 1; i < len(cmds); i++ {
			c := cmds[i]
			switch c.program {
			case "chmod":
				if chmodIdx < 0 && chmodGrantsExec(c.args) {
					for _, a := range c.args {
						if path.Base(strings.Trim(a, `"'`)) == art.name {
							chmodIdx = i
							break
						}
					}
				}
			case "sh", "bash", "dash", "zsh":
				if chmodIdx >= 0 && execIdx < 0 {
					for _, a := range c.args {
						if path.Base(strings.Trim(a, `"'`)) == art.name {
							execIdx = i
							break
						}
					}
				}
			case "rm":
				if execIdx >= 0 && cleanIdx < 0 {
					hasRF := false
					hasCleanupTarget := false
					for _, a := range c.args {
						if strings.HasPrefix(a, "-") && strings.ContainsRune(a, 'r') && strings.ContainsRune(a, 'f') {
							hasRF = true
						} else if a == "*" || a == art.name || (strings.HasPrefix(a, art.stem+".") && strings.Contains(a, "*")) {
							hasCleanupTarget = true
						}
					}
					if hasRF && hasCleanupTarget {
						cleanIdx = i
					}
				}
			case "history":
				if execIdx >= 0 && cleanIdx < 0 && slices.Contains(c.args, "-c") {
					cleanIdx = i
				}
			default:
				if chmodIdx >= 0 && execIdx < 0 && path.Base(strings.Trim(c.rawProgram, `"'`)) == art.name {
					execIdx = i
				}
			}
		}
		if chmodIdx >= 0 && execIdx >= 0 && cleanIdx >= 0 {
			add("CMD-REMOTE-PAYLOAD-EXEC-CLEANUP", "Remote payload execution with anti-forensic cleanup", "CRITICAL", false)
			return
		}
	}
}

func rawCmdDownloadIfScope(rawCmd string) (hasConditional bool, unconditionalURLs map[string]bool) {
	if !strings.Contains(strings.ToLower(rawCmd), "if ") {
		return false, nil
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(rawCmd), "")
	if err != nil || f == nil {
		return false, nil
	}
	uncond := map[string]bool{}
	var walk func(n syntax.Node, inIf bool)
	walk = func(n syntax.Node, inIf bool) {
		syntax.Walk(n, func(cur syntax.Node) bool {
			if cur == nil {
				return false
			}
			if ic, ok := cur.(*syntax.IfClause); ok && !inIf {
				walk(ic, true)
				return false
			}
			if ce, ok := cur.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
				w := strings.ToLower(path.Base(ce.Args[0].Lit()))
				if w == "wget" || w == "curl" {
					if inIf {
						hasConditional = true
					} else {
						for _, arg := range ce.Args[1:] {
							u := strings.Trim(wordPlainText(arg), `"'`)
							lu := strings.ToLower(u)
							if strings.HasPrefix(lu, "http://") || strings.HasPrefix(lu, "https://") {
								uncond[u] = true
							}
						}
					}
				}
			}
			return true
		})
	}
	walk(f, false)
	return hasConditional, uncond
}

func sshArgsHaveReverseTunnel(args []string) bool {
	hasR := false
	hasExternalDest := false
	const sshValueFlags = "BbcDEeFIiJLlmOopQRSWw"
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			for _, rem := range args[i+1:] {
				if !isLoopbackTarget([]string{"https://" + strings.TrimPrefix(rem, "user@") + "/"}) {
					hasExternalDest = true
				}
			}
			break
		}
		if a == "-G" || a == "-V" {
			return false
		}
		if a == "-R" {
			if i+1 < len(args) {
				hasR = true
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "-R") && len(a) > 2 {
			hasR = true
			continue
		}
		if a == "-o" && i+1 < len(args) {
			if strings.HasPrefix(strings.ToLower(args[i+1]), "remoteforward=") || strings.HasPrefix(strings.ToLower(args[i+1]), "remoteforward ") {
				hasR = true
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-o") && len(a) > 2 {
			opt := strings.ToLower(a[2:])
			if strings.HasPrefix(opt, "remoteforward=") || strings.HasPrefix(opt, "remoteforward ") {
				hasR = true
			}
			continue
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) >= 2 {
			// Scan short flags stopping at the first value-taking option (whose remainder is its argument).
			for j := 1; j < len(a); j++ {
				ch := a[j]
				if ch == 'G' || ch == 'V' {
					return false
				}
				if ch == 'R' {
					hasR = true
					if j == len(a)-1 && i+1 < len(args) {
						i++
					}
					break
				}
				if strings.IndexByte(sshValueFlags, ch) >= 0 {
					if j == len(a)-1 && i+1 < len(args) {
						i++
					}
					break
				}
			}
			continue
		}
		if !strings.HasPrefix(a, "-") {
			host := a
			if at := strings.LastIndex(host, "@"); at >= 0 {
				host = host[at+1:]
			}
			if host != "" && !isLoopbackTarget([]string{"https://" + host + "/"}) {
				hasExternalDest = true
			}
		}
	}
	return hasR && hasExternalDest
}

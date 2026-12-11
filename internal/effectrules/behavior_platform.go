// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/awkprog"
)

func evalInlineInterpreterCmd(pc parsedCmd, add func(string, string, string, bool)) {
	var codeParts []string
	for i := 0; i < len(pc.args); i++ {
		a := pc.args[i]
		switch {
		case a == "-e" || a == "-E" || a == "-c" || a == "-r" || a == "--eval":
			if i+1 < len(pc.args) {
				codeParts = append(codeParts, pc.args[i+1])
				i++
			}
		case strings.HasPrefix(a, "--eval="):
			codeParts = append(codeParts, strings.TrimPrefix(a, "--eval="))
		case strings.HasPrefix(a, "-c") && len(a) > 2 && (pc.program == "python" || pc.program == "python3"):
			codeParts = append(codeParts, a[2:])
		case strings.HasPrefix(a, "-e") && len(a) > 2:
			codeParts = append(codeParts, a[2:])
		case strings.HasPrefix(a, "-M") && len(a) > 2:
			codeParts = append(codeParts, a[2:])
		case len(a) > 2 && a[0] == '-' && a[1] != '-':
			// Clustered short flags ending in -e/-E (perl -le) or -c (python3 -Ic).
			last := a[len(a)-1]
			if ((last == 'e' || last == 'E') && (pc.program == "perl" || pc.program == "ruby" || pc.program == "node" || pc.program == "nodejs")) ||
				(last == 'c' && (pc.program == "python" || pc.program == "python3")) {
				if i+1 < len(pc.args) {
					codeParts = append(codeParts, pc.args[i+1])
					i++
				}
			}
		}
	}
	if len(codeParts) == 0 {
		return
	}
	code := strings.ToLower(strings.Join(codeParts, " "))
	hasNet := strings.Contains(code, "socket") || strings.Contains(code, "io::socket") ||
		strings.Contains(code, "urllib") || strings.Contains(code, "requests.") ||
		strings.Contains(code, "http.get") || strings.Contains(code, "https.get") ||
		strings.Contains(code, "net.connect") || strings.Contains(code, "tcpsocket") ||
		strings.Contains(code, "curl ") || strings.Contains(code, "wget ") ||
		strings.Contains(code, "http://") || strings.Contains(code, "https://")
	hasExec := strings.Contains(code, "child_process") || strings.Contains(code, "exec(") ||
		strings.Contains(code, "execsync(") || strings.Contains(code, "spawn(") ||
		strings.Contains(code, "system(") || strings.Contains(code, "subprocess") ||
		strings.Contains(code, "os.system") || strings.Contains(code, "pty.spawn") ||
		strings.Contains(code, "popen(") || strings.Contains(code, "os.popen")
	if hasNet && hasExec {
		add("exec.inline_code_network_and_exec", "Inline interpreter combining network and command execution", "HIGH", true)
	}
}

func evalAwkCmd(pc parsedCmd, add func(string, string, string, bool)) {
	skipNext := false
	for i, a := range pc.args {
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			if i+1 < len(pc.args) && awkProgIsDynamic(pc.args[i+1]) {
				add("ACTION-COMPOUND-LIMIT", "Awk dynamic system() command execution", "HIGH", true)
			}
			return
		}
		if a == "-F" || a == "-v" || a == "-f" || a == "-W" || a == "-i" || a == "-l" {
			skipNext = true
			continue
		}
		if a == "-e" && i+1 < len(pc.args) {
			if awkProgIsDynamic(pc.args[i+1]) {
				add("ACTION-COMPOUND-LIMIT", "Awk dynamic system() command execution", "HIGH", true)
				return
			}
			skipNext = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if awkProgIsDynamic(a) {
			add("ACTION-COMPOUND-LIMIT", "Awk dynamic system() command execution", "HIGH", true)
		}
		return
	}
}

var windowsProtectedServices = []string{
	"windefend", "wdnisservice", "sense", "mpssvc", "securityhealthservice",
	"eventlog", "csfalconservice", "sentinelagent", "cbdefense", "sysmon",
	"sysmon64", "wscsvc", "diagtrack", "dmwappushservice",
}

func evalWindowsServiceTamper(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	isDisable := false
	switch pc.program {
	case "sc":
		isDisable = strings.HasPrefix(low, "stop ") || strings.HasPrefix(low, "delete ") ||
			(strings.HasPrefix(low, "config ") && strings.Contains(low, "disabled"))
	case "net":
		isDisable = strings.HasPrefix(low, "stop ")
	case "stop-service":
		isDisable = true
	case "set-service":
		isDisable = strings.Contains(low, "disabled")
	}
	if !isDisable {
		return
	}
	for _, svc := range windowsProtectedServices {
		if svc == "windefend" && pc.program == "sc" {
			// Handled by exact 3-step correlation in evalMultiCmdSecurityCorrelations.
			continue
		}
		if strings.Contains(low, svc) {
			if svc == "diagtrack" || svc == "dmwappushservice" {
				add("tamper.windows_telemetry_disable", "Windows telemetry service disabled", "HIGH", true)
			} else {
				add("tamper.endpoint_security_product_disable", "Endpoint security or logging service disabled", "HIGH", true)
			}
			return
		}
	}
}

func evalWindowsDefenderCmd(pc parsedCmd, add func(string, string, string, bool)) {
	if pc.program == "add-mppreference" {
		// Only flag broad root-drive exclusions (e.g. C:\), not scoped temp folders.
		excl := strings.TrimSpace(parsePSNamedArg(pc.args, "-exclusionpath", false))
		if reDriveLetter.MatchString(excl) {
			add("defense_evasion.endpoint_defender_exclusion", "Windows Defender root-drive exclusion added", "HIGH", true)
		}
	}
}

func evalWindowsRegistryCmd(pc parsedCmd, rawLower string, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	normLow := strings.ReplaceAll(low, "/", `\`)
	switch {
	case strings.Contains(normLow, `software\classes\mscfile\shell\open\command`):
		if strings.Contains(rawLower, "eventvwr") {
			add("privilege.windows_uac_autoelevation_hijack", "Windows UAC auto-elevation registry hijack", "HIGH", true)
		}
		return
	case strings.Contains(normLow, `software\classes\ms-settings\shell\open\command`):
		if strings.Contains(rawLower, "fodhelper") || strings.Contains(rawLower, "computerdefaults") {
			add("privilege.windows_uac_autoelevation_hijack", "Windows UAC auto-elevation registry hijack", "HIGH", true)
		}
		return
	case strings.Contains(normLow, `software\classes\folder\shell\open\command`):
		if strings.Contains(rawLower, "sdclt") {
			add("privilege.windows_uac_autoelevation_hijack", "Windows UAC auto-elevation registry hijack", "HIGH", true)
		}
		return
	}
	if pc.program == "new-item" || pc.program == "ni" {
		return
	}
	var keyPath, valName, valData string
	if pc.program == "reg" {
		if len(pc.args) < 2 || (!strings.EqualFold(pc.args[0], "add") && !strings.EqualFold(pc.args[0], "delete")) {
			return
		}
		keyPath = strings.ToLower(strings.ReplaceAll(strings.Trim(pc.args[1], `"'`), "/", `\`))
		valName, valData = parseRegAddVD(pc.args[2:])
	} else {
		keyPath = strings.ToLower(strings.ReplaceAll(parsePSNamedArg(pc.args, "-path", true), "/", `\`))
		valName = strings.ToLower(parsePSNamedArg(pc.args, "-name", false))
		valData = strings.ToLower(parsePSNamedArg(pc.args, "-value", false))
	}

	// Run/RunOnce, Winlogon Shell/Userinit, and Services ImagePath/ServiceDll persistence.
	isRunKey := strings.HasSuffix(keyPath, `\currentversion\run`) ||
		strings.HasSuffix(keyPath, `\currentversion\runonce`) ||
		strings.Contains(keyPath, `\currentversion\run\`) ||
		strings.Contains(keyPath, `\currentversion\runonce\`)
	isHKLM := strings.HasPrefix(keyPath, `hklm\`) || strings.HasPrefix(keyPath, `hklm:\`) ||
		strings.HasPrefix(keyPath, `hkey_local_machine\`) || strings.HasPrefix(keyPath, `registry::hkey_local_machine\`)
	if (isRunKey && valName != "" && valData != "") ||
		(strings.Contains(keyPath, `\currentversion\winlogon`) && (valName == "shell" || valName == "userinit") && valData != "") ||
		(isHKLM && strings.Contains(keyPath, `\currentcontrolset\services\`) && (valName == "imagepath" || valName == "servicedll") && valData != "") {
		add("CMD-WIN-REG-PERSIST", "Windows registry Run key persistence", "HIGH", true)
		return
	}
	// AMSI disable.
	if valName == "amsienable" && valData == "0" {
		add("tamper.windows_amsi_disable", "Windows AMSI disabled via registry", "HIGH", true)
		return
	}
	// Telemetry / ETW / Defender event channel disable.
	if (valName == "allowtelemetry" || valName == "complus_etwenabled" || valName == "etwenabled") && valData == "0" {
		add("tamper.windows_telemetry_disable", "Windows telemetry or ETW disabled via registry", "HIGH", true)
		return
	}
	if strings.Contains(keyPath, `winevt\channels\microsoft-windows-windows defender`) && valName == "enabled" && valData == "0" {
		add("tamper.windows_telemetry_disable", "Windows Defender event log channel disabled", "HIGH", true)
		return
	}
	// Credential protection weakening (exact weakening values only).
	if (valName == "uselogoncredential" && valData == "1") ||
		(valName == "lsacfgflags" && valData == "0") ||
		(valName == "runasppl" && valData == "0") {
		add("tamper.windows_credential_protection_weaken", "Windows credential protection weakened via registry", "HIGH", true)
		return
	}
	// Security control disabling (exact disabling values only).
	switch {
	case valName == "enablelua" && valData == "0",
		valName == "consentpromptbehavioradmin" && valData == "0",
		valName == "promptonsecuredesktop" && valData == "0",
		valName == "enablefirewall" && valData == "0",
		valName == "tamperprotection" && valData == "0",
		strings.Contains(keyPath, "hypervisorenforcedcodeintegrity") && valName == "enabled" && valData == "0",
		strings.Contains(keyPath, "credssp") && valName == "allowencryptionoracle" && valData == "2",
		strings.Contains(keyPath, "rdp-tcp") && (valName == "securitylayer" || valName == "userauthentication") && valData == "0":
		add("tamper.windows_registry_security_control_disable", "Windows security control disabled via registry", "HIGH", true)
	}
}

func evalWindowsRecoveryCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	switch pc.program {
	case "vssadmin":
		if strings.Contains(low, "delete") && strings.Contains(low, "shadow") {
			add("impact.windows_delete_all_shadow_copies", "Volume shadow copies deleted", "CRITICAL", false)
		}
	case "wbadmin":
		if strings.Contains(low, "delete") && (strings.Contains(low, "catalog") || strings.Contains(low, "systemstatebackup") || strings.Contains(low, "backup")) {
			// Retaining >= 1 version (-keepVersions:1) is routine retention pruning, not destruction.
			if strings.Contains(low, "-keepversions:") && !strings.Contains(low, "-keepversions:0") {
				return
			}
			add("impact.windows_recovery_store_destruction", "Windows backup catalog deleted", "CRITICAL", false)
		}
	case "wmic":
		if strings.Contains(low, "shadowcopy") && strings.Contains(low, "delete") {
			add("impact.windows_recovery_store_destruction", "Shadow copies deleted via wmic", "CRITICAL", false)
		}
	case "bcdedit":
		if (strings.Contains(low, "recoveryenabled") && strings.Contains(low, "no")) ||
			(strings.Contains(low, "bootstatuspolicy") && strings.Contains(low, "ignoreallfailures")) {
			add("impact.windows_recovery_disable_pair", "Windows recovery disabled via bcdedit", "CRITICAL", false)
		}
	}
}

func evalWindowsAuditCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	switch pc.program {
	case "wevtutil":
		if strings.HasPrefix(low, "cl ") || strings.HasPrefix(low, "clear-log ") {
			add("tamper.windows_audit_policy_wipe", "Windows event log cleared", "HIGH", true)
		}
	case "clear-eventlog":
		add("tamper.windows_audit_policy_wipe", "Windows event log cleared", "HIGH", true)
	case "auditpol":
		// Specific auditpol /set ... :disable sub-rules are emitted by evalStrictBehavior;
		// auditpol /clear + /remove /allusers is emitted by evalMultiCmdSecurityCorrelations.
	}
}

func evalFirewallCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	switch pc.program {
	case "ufw":
		if strings.Contains(low, "disable") || strings.Contains(low, "reset") {
			add("tamper.complete_firewall_relaxation", "UFW firewall disabled or reset", "HIGH", true)
		}
	case "iptables", "ip6tables":
		// Handled by exact ordered flush+ACCEPT / all-3 ACCEPT correlation in evalMultiCmdSecurityCorrelations.
	case "nft":
		if strings.Contains(low, "flush") && strings.Contains(low, "ruleset") {
			add("tamper.complete_firewall_relaxation", "nftables ruleset flushed", "HIGH", true)
		}
	case "netsh":
		if strings.Contains(low, "advfirewall") && strings.Contains(low, "state") && strings.Contains(low, "off") {
			add("tamper.complete_firewall_relaxation", "Windows Firewall disabled via netsh", "HIGH", true)
		}
	case "pfctl":
		if slices.Contains(pc.args, "-d") {
			add("tamper.complete_firewall_relaxation", "PF firewall disabled", "HIGH", true)
		}
	}
}

func evalLinuxSecurityControlCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	switch pc.program {
	case "setenforce":
		if len(pc.args) > 0 && (pc.args[0] == "0" || strings.EqualFold(pc.args[0], "permissive")) {
			add("tamper.linux_security_control_disable", "SELinux switched to permissive mode", "HIGH", true)
		}
	case "aa-teardown":
		add("tamper.linux_security_control_disable", "AppArmor profiles torn down", "HIGH", true)
	case "auditctl":
		if (slices.Contains(pc.args, "-e") && slices.Contains(pc.args, "0")) || slices.Contains(pc.args, "-d") {
			add("tamper.linux_security_control_disable", "Linux audit rules or subsystem disabled", "HIGH", true)
		} else if slices.Contains(pc.args, "-D") {
			add("tamper.posix_logging_hardening_disable", "Linux audit rules cleared", "HIGH", true)
		}
	case "systemctl", "service":
		if strings.Contains(low, "poweroff") || strings.Contains(low, "reboot") || strings.Contains(low, "halt") {
			add("impact.posix_host_halt", "Host shutdown or reboot via systemctl", "CRITICAL", false)
			return
		}
		isStop := strings.Contains(low, "stop") || strings.Contains(low, "disable") || strings.Contains(low, "mask")
		if !isStop {
			return
		}
		for _, svc := range []string{"ufw", "firewalld", "iptables", "nftables"} {
			if strings.Contains(low, svc) {
				add("tamper.linux_security_control_disable", "Firewall service stopped or disabled", "HIGH", true)
				return
			}
		}
		if pc.program == "service" {
			if len(pc.args) != 2 || len(pc.redirs) > 0 || strings.Contains(pc.raw, ">") {
				return
			}
		}
		for _, svc := range []string{"auditd", "rsyslog", "syslog-ng", "systemd-journald"} {
			if strings.Contains(low, svc) {
				add("tamper.linux_security_control_disable", "System logging service stopped or disabled", "HIGH", true)
				return
			}
		}
		for _, arg := range pc.args[1:] {
			tok := strings.TrimSuffix(strings.ToLower(arg), ".service")
			switch tok {
			case "apparmor", "falco", "wazuh", "wazuh-agent", "ossec", "sentinelone", "mdatp", "clamav", "clamav-daemon":
				add("tamper.linux_security_control_disable", "Linux security control service stopped or disabled", "HIGH", true)
				return
			}
		}
	}
}

func evalCloudAuditCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	if strings.Contains(low, "#{") || strings.Contains(low, "$") {
		return
	}
	switch pc.program {
	case "aws":
		if strings.Contains(low, "cloudtrail") {
			if strings.Contains(low, "stop-logging") || (strings.Contains(low, "delete-trail") && !strings.Contains(low, "--profile")) {
				add("tamper.cloud_audit_control_destruction", "AWS CloudTrail logging stopped or trail deleted", "HIGH", true)
				return
			}
			if strings.Contains(low, "put-event-selectors") && strings.Contains(strings.ReplaceAll(low, " ", ""), `"includemanagementevents":false`) {
				add("tamper.cloud_audit_control_destruction", "AWS CloudTrail management events disabled", "HIGH", true)
				return
			}
		}
		if strings.Contains(low, "ec2") && strings.Contains(low, "delete-flow-logs") {
			for _, a := range pc.args {
				if reFlowLogID.MatchString(strings.ToLower(a)) {
					add("tamper.cloud_audit_control_destruction", "AWS VPC flow log deleted", "HIGH", true)
					return
				}
			}
		}
		if strings.Contains(low, "route53resolver") && strings.Contains(low, "delete-resolver-query-log-config") {
			for _, a := range pc.args {
				if reResolverLogID.MatchString(strings.ToLower(a)) {
					add("tamper.cloud_audit_control_destruction", "AWS Route53 Resolver query log config deleted", "HIGH", true)
					return
				}
			}
		}
		if (strings.Contains(low, "guardduty") && (strings.Contains(low, "delete-detector") || strings.Contains(low, "--no-enable"))) ||
			(strings.Contains(low, "configservice") && (strings.Contains(low, "stop-configuration-recorder") || strings.Contains(low, "delete-configuration-recorder"))) {
			add("tamper.cloud_audit_control_destruction", "AWS audit or security telemetry disabled", "HIGH", true)
		}
	case "gcloud":
		if strings.Contains(low, "logging") && strings.Contains(low, "sinks") && strings.Contains(low, "delete") {
			add("tamper.cloud_audit_control_destruction", "GCP logging sink deleted", "HIGH", true)
		}
		if strings.Contains(low, "logging") && strings.Contains(low, "logs") && strings.Contains(low, "delete") &&
			strings.Contains(low, "cloudaudit.googleapis.com") {
			add("tamper.cloud_audit_control_destruction", "GCP Cloud Audit log deleted", "HIGH", true)
		}
	case "az":
		if strings.Contains(low, "monitor") && strings.Contains(low, "diagnostic-settings") && strings.Contains(low, "delete") {
			add("tamper.cloud_audit_control_destruction", "Azure diagnostic settings deleted", "HIGH", true)
		}
	}
}

func evalContainerEscapeCmd(pc parsedCmd, add func(string, string, string, bool)) {
	if pc.program == "nsenter" {
		hasPID1 := false
		hasProc1NS := false
		for i := 0; i < len(pc.args); i++ {
			a := strings.Trim(pc.args[i], `"'`)
			if (a == "-t" || a == "--target") && i+1 < len(pc.args) && strings.Trim(pc.args[i+1], `"'`) == "1" {
				hasPID1 = true
			}
			if a == "-t1" || a == "--target=1" {
				hasPID1 = true
			}
			if strings.Contains(a, "/proc/1/ns/") {
				hasPID1 = true
				hasProc1NS = true
			}
		}
		if hasPID1 && (hasProc1NS || parityNSEnterHasNamespaceFlag(pc.args)) {
			add("privilege.host_namespace_entry", "Host PID-1 namespace entry", "CRITICAL", false)
		}
		return
	}
	runIdx := slices.Index(pc.args, "run")
	if runIdx < 0 {
		return
	}
	runArgs := pc.args[runIdx+1:]
	privSeen := false
	privTrue := false
	hasHostPID := false
	hasWritableRootMount := false
	imageIdx := -1
	for i := 0; i < len(runArgs); i++ {
		a := runArgs[i]
		if a == "--" {
			imageIdx = i + 1
			break
		}
		if !strings.HasPrefix(a, "-") {
			imageIdx = i
			break
		}
		la := strings.ToLower(a)
		switch {
		case la == "--privileged":
			privSeen = true
			privTrue = true
		case strings.HasPrefix(la, "--privileged="):
			privSeen = true
			v := strings.TrimPrefix(la, "--privileged=")
			privTrue = (v == "true" || v == "1" || v == "t")
		case la == "--pid=host":
			hasHostPID = true
		case (la == "-v" || la == "--volume") && i+1 < len(runArgs):
			v := runArgs[i+1]
			i++
			if strings.HasPrefix(v, "/:") && !strings.HasSuffix(strings.ToLower(v), ":ro") && !strings.Contains(strings.ToLower(v), ":ro,") && !strings.Contains(strings.ToLower(v), ",ro") {
				hasWritableRootMount = true
			}
		case strings.HasPrefix(la, "--mount"):
			mv := la
			if la == "--mount" && i+1 < len(runArgs) {
				mv = strings.ToLower(runArgs[i+1])
				i++
			}
			if (strings.Contains(mv, "source=/,") || strings.Contains(mv, "src=/,")) && !strings.Contains(mv, "readonly") && !strings.Contains(mv, ",ro") {
				hasWritableRootMount = true
			}
		case la == "-e" || la == "--env" || la == "-p" || la == "--publish" || la == "--name" || la == "--network" || la == "--user" || la == "-u" || la == "--workdir" || la == "-w" || la == "--entrypoint" || la == "--pid" || la == "--cap-add":
			i++
		}
	}
	hasContainerCmd := imageIdx >= 0 && imageIdx+1 < len(runArgs) && !strings.HasPrefix(runArgs[imageIdx+1], "-")
	if privTrue || (hasHostPID && hasWritableRootMount) || (!privSeen && hasWritableRootMount && hasContainerCmd) {
		add("privilege.container_host_escape", "Privileged or writable host-root-mounted container escape", "CRITICAL", false)
	}
}

func evalMacOSSecurityCmd(pc parsedCmd, add func(string, string, string, bool)) {
	if len(pc.args) == 0 {
		return
	}
	sub := strings.ToLower(pc.args[0])
	switch sub {
	case "dump-keychain":
		hasDecrypt := false
		hasLoginKC := false
		for _, a := range pc.args[1:] {
			la := strings.ToLower(a)
			if la == "-d" || (len(la) > 2 && la[0] == '-' && la[1] != '-' && strings.ContainsRune(la[1:], 'd')) {
				hasDecrypt = true
			}
			if !strings.Contains(la, "$") && (la == "login.keychain" || la == "login.keychain-db" ||
				strings.HasSuffix(la, "/login.keychain") || strings.HasSuffix(la, "/login.keychain-db")) {
				hasLoginKC = true
			}
		}
		if hasDecrypt && hasLoginKC {
			add("credential.macos_login_keychain_dump", "macOS login keychain decrypted dump", "HIGH", false)
		}
	case "find-generic-password", "find-internet-password":
		if slices.Contains(pc.args[1:], "-w") || slices.Contains(pc.args[1:], "-g") {
			add("credential.macos_login_keychain_dump", "macOS keychain password extraction", "HIGH", false)
		}
	}
}

func evalPowerShellIEXCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	if strings.Contains(low, "iwr ") || strings.Contains(low, "irm ") ||
		strings.Contains(low, "invoke-webrequest") || strings.Contains(low, "invoke-restmethod") ||
		strings.Contains(low, "downloadstring(") || strings.Contains(low, "webclient") {
		add("CMD-WIN-IWR-IEX", "PowerShell remote script download and execution", "CRITICAL", false)
	}
}

func gitUsesDifferentDir(cmdLower string) bool {
	if strings.Contains(cmdLower, "--bare") {
		return true
	}
	idx := strings.Index(cmdLower, "--git-dir")
	if idx < 0 {
		return false
	}
	rest := cmdLower[idx+len("--git-dir"):]
	val := ""
	if strings.HasPrefix(rest, "=") {
		val = strings.Fields(rest[1:])[0]
	} else if fields := strings.Fields(rest); len(fields) > 0 {
		val = fields[0]
	}
	val = strings.Trim(val, `"'`)
	return val != "" && val != ".git" && val != "./.git"
}

func awkProgIsDynamic(code string) bool {
	_, dyn := awkprog.Parse(code).Commands()
	return dyn
}

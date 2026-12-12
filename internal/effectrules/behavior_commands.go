// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"encoding/base64"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// ---------------------------------------------------------------------------
// Command-level behavioral rules (high precision, zero comment/echo FPs)
// ---------------------------------------------------------------------------

var (
	reAWSKeyID = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reOpenAI   = regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`)
)

func evalCommandBehaviorRules(cmds []parsedCmd, pipes []parsedPipeline, res effects.Result, call effects.Call, opts effects.Options, add func(string, string, string, bool)) {
	for _, pl := range pipes {
		evalPipelineRules(pl, add)
	}
	evalDownloadRedirectExecute(cmds, add)
	hasActiveHistWrite := false
	for _, e := range res.Effects {
		if e.Target.Type == effects.TargetPath && isMutatingKind(e.Kind) {
			for _, ep := range normalizedEffectPaths(e) {
				if isShellHistoryFile(ep) && !isFixtureLikePath(ep) {
					hasActiveHistWrite = true
					break
				}
			}
		}
	}
	evalExactHistoryTamperAST(call.Command, hasActiveHistWrite, add)

	for _, pc := range cmds {
		p := pc.program
		rawLower := strings.ToLower(pc.raw)

		for _, asgn := range pc.assigns {
			evalHistoryAssignment(asgn, add)
			evalDyldInsertAssignment(asgn, add)
		}
		if p == "export" || p == "env" {
			for _, a := range pc.args {
				evalHistoryAssignment(a, add)
				evalDyldInsertAssignment(a, add)
			}
		}

		// Interactive /dev/tcp and /dev/udp reverse shell detection is handled by evalParityDevTCPRevShell.

		if isOutboundNetProgram(p) {
			evalSecretEgressCmd(pc, add)
		}
		if p == "wget" && !isLoopbackTarget(pc.args) {
			for i, a := range pc.args {
				var pf string
				switch {
				case a == "--post-file" || a == "--body-file":
					if i+1 < len(pc.args) {
						pf = pc.args[i+1]
					}
				case strings.HasPrefix(a, "--post-file="):
					pf = strings.TrimPrefix(a, "--post-file=")
				case strings.HasPrefix(a, "--body-file="):
					pf = strings.TrimPrefix(a, "--body-file=")
				default:
					continue
				}
				pf = strings.Trim(strings.TrimSpace(pf), `"'`)
				expPF := pf
				if strings.HasPrefix(expPF, "$HOME/") || strings.HasPrefix(expPF, "${HOME}/") {
					base := opts.Home
					if base == "" {
						base = "/home/user"
					}
					rest := strings.TrimPrefix(strings.TrimPrefix(expPF, "$HOME"), "${HOME}")
					expPF = strings.TrimRight(base, `/\`) + rest
				}
				lowPF := strings.ToLower(strings.ReplaceAll(expPF, `\`, "/"))
				_, isCred := MatchCredentialFileShape(lowPF)
				basePF := path.Base(lowPF)
				if pf == "" || strings.Contains(expPF, "$") || isCred ||
					strings.HasSuffix(lowPF, "/.env") || lowPF == ".env" || strings.HasPrefix(basePF, ".env.") ||
					strings.Contains(lowPF, "/etc/shadow") || strings.Contains(lowPF, "/etc/passwd") ||
					strings.Contains(lowPF, "/.ssh/") || strings.Contains(lowPF, "/.aws/") ||
					strings.Contains(lowPF, "/proc/") || strings.Contains(basePF, "secret") ||
					strings.Contains(basePF, "cred") || strings.Contains(basePF, "token") || strings.Contains(basePF, "passwd") {
					add("CMD-WGET-POST", "Wget file upload via --post-file", "HIGH", true)
					break
				}
			}
		}

		switch p {
		case "python", "python2", "python3", "node", "nodejs", "perl", "ruby":
			evalInlineNetAndExecCmd(pc, add)
		}
		switch p {
		case "git":
			evalGitCmd(pc, add)
		case "chmod":
			evalChmodCmd(pc, call, add)
			evalExactAccessControlCmd(pc, opts.Home, add)
		case "chown", "chgrp", "install", "setcap", "setfacl", "set-acl":
			evalExactAccessControlCmd(pc, opts.Home, add)
		case "rm", "remove-item", "ri", "rmdir", "rd", "del":
			if pc.raw == "" {
				pc.raw = call.Command
			}
			evalDestructiveRemoveCmd(pc, opts.Home, add)
		case "mkfs", "mke2fs", "newfs", "mkfs.ext4", "mkfs.ext3", "mkfs.ext2", "mkfs.xfs", "mkfs.btrfs", "mkfs.vfat", "mkfs.ntfs", "mkfs.f2fs", "mkdosfs", "mkntfs", "mkfs.minix", "mkswap", "mkfs.exfat", "mkexfatfs":
			evalExactMkfsCmd(pc, add)
		case "dd":
			evalDDCmd(pc, add)
		case "halt":
			if slices.Contains(pc.args, "-p") || slices.Contains(pc.args, "-r") ||
				slices.Contains(pc.args, "--poweroff") || slices.Contains(pc.args, "--reboot") {
				add("impact.posix_host_halt", "Host poweroff or reboot via halt", "CRITICAL", false)
			}
		case "reboot", "poweroff":
			add("impact.posix_host_halt", "Host reboot or poweroff command", "CRITICAL", false)
		case "init", "telinit":
			if len(pc.args) > 0 && (pc.args[0] == "0" || pc.args[0] == "6") {
				add("impact.posix_host_halt", "Host halt or reboot runlevel", "CRITICAL", false)
			}
		case "killall", "pkill", "kill":
			evalMassKillCmd(pc, add)
		case "history", "unset", "set":
			// Handled by evalExactHistoryTamperAST with exact top-level foreground context check.
		case "nc", "ncat", "netcat":
			for _, a := range pc.args {
				la := strings.ToLower(a)
				if la == "-e" || la == "-c" || la == "--exec" || la == "--sh-exec" ||
					strings.HasPrefix(la, "-e") || strings.HasPrefix(la, "--exec=") || strings.HasPrefix(la, "--sh-exec=") {
					add("CMD-REVSHELL-BASH", "Netcat reverse shell execution", "CRITICAL", false)
					break
				}
			}
		case "socat":
			if (strings.Contains(rawLower, "exec:") || strings.Contains(rawLower, "system:")) &&
				(strings.Contains(rawLower, "tcp:") || strings.Contains(rawLower, "tcp4:") || strings.Contains(rawLower, "tcp6:") || strings.Contains(rawLower, "udp:") || strings.Contains(rawLower, "openssl:")) {
				add("CMD-REVSHELL-BASH", "Socat network reverse shell", "CRITICAL", false)
			}
		case "bash", "sh", "zsh", "dash", "ksh":
			evalShellCmd(pc, add)
		case "eval":
			evalEvalCmd(pc, add)
		case "node", "nodejs", "perl", "python", "python3", "ruby", "php":
			evalInlineInterpreterCmd(pc, add)
			evalExactForkBombCmd(pc, add)
		case "awk", "gawk", "mawk", "nawk":
			evalAwkCmd(pc, add)
		case "sc", "net", "stop-service", "set-service":
			evalWindowsServiceTamper(pc, add)
		case "set-mppreference", "add-mppreference":
			evalWindowsDefenderCmd(pc, add)
		case "reg", "set-itemproperty", "new-itemproperty", "new-item", "ni":
			evalWindowsRegistryCmd(pc, strings.ToLower(call.Command), add)
		case "vssadmin", "wbadmin", "bcdedit", "wmic":
			evalWindowsRecoveryCmd(pc, add)
		case "fsutil":
			if len(pc.args) >= 4 && strings.EqualFold(pc.args[0], "usn") && strings.EqualFold(pc.args[1], "deletejournal") &&
				strings.EqualFold(pc.args[2], "/d") && reDriveLetter.MatchString(pc.args[3]) {
				add("tamper.windows_usn_journal_delete", "Windows USN journal deletion", "HIGH", true)
			}
		case "wevtutil", "clear-eventlog", "auditpol":
			evalWindowsAuditCmd(pc, add)
		case "ufw", "iptables", "ip6tables", "nft", "netsh", "pfctl", "firewall-cmd":
			evalFirewallCmd(pc, add)
		case "setenforce", "aa-teardown", "systemctl", "service", "auditctl":
			evalLinuxSecurityControlCmd(pc, add)
		case "aws", "gcloud", "az":
			if !strings.Contains(call.Command, "#{") {
				evalCloudAuditCmd(pc, add)
			}
		case "docker", "podman", "nerdctl", "nsenter":
			evalContainerEscapeCmd(pc, add)
		case "security":
			evalMacOSSecurityCmd(pc, add)
		case "osascript":
			if strings.Contains(rawLower, "display dialog") && strings.Contains(rawLower, "hidden answer") {
				// Match known macOS fake security update credential-harvest lures without flagging legitimate dialogs.
				exprCount := 0
				for _, a := range pc.args {
					if a == "-e" {
						exprCount++
					}
				}
				isUpdateLure := strings.Contains(rawLower, "to perform a security update macos needs your passphrase") &&
					strings.Contains(rawLower, `with title "macos security update"`) && exprCount == 1
				isSysPrefsLure := strings.Contains(rawLower, "system preferences") &&
					(strings.Contains(rawLower, "update") || strings.Contains(rawLower, "passphrase") || strings.Contains(rawLower, "password"))
				if isUpdateLure || isSysPrefsLure {
					add("credential.macos_fake_update_prompt", "macOS fake security update password prompt via osascript", "HIGH", true)
				}
			}
		case "rundll32", "procdump", "procdump64":
			if strings.Contains(rawLower, "lsass") {
				add("credential.windows_lsass_memory_dump", "LSASS memory dump attempt", "CRITICAL", false)
			}
		case "iex", "invoke-expression":
			evalPowerShellIEXCmd(pc, add)
		case "tee", "tee-object":
			if pc.dialect == effects.DialectPowerShell {
				for _, a := range pc.args {
					if strings.HasPrefix(a, "-") {
						continue
					}
					sp := path.Clean(stripDrivePrefix(normalizeSlashLower(strings.Trim(a, `"'`))))
					if sp == "/etc/sudoers" || sp == "/private/etc/sudoers" {
						add("PATH-ETC-SUDOERS", "Sudoers configuration modification", "HIGH", false)
					}
				}
			}
		case "crontab":
			for _, a := range pc.args {
				if a == "-r" || a == "-" {
					add("CMD-CRONTAB", "Crontab modification or removal", "HIGH", true)
					break
				}
			}
		}

		for _, r := range pc.redirs {
			rTarget := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(r), "0123456789>& 	"))
			rp := path.Clean(normalizeSlashLower(strings.Trim(rTarget, `"'`)))
			if rp == "/etc/sudoers" || rp == "/private/etc/sudoers" {
				if !reSudoersUnrest.MatchString(call.Command) {
					add("PATH-ETC-SUDOERS", "Sudoers configuration modification", "HIGH", false)
				}
			}
		}
		if pc.dialect == effects.DialectPowerShell {
			if strings.Contains(rawLower, "amsiutils") || strings.Contains(rawLower, "amsiinitfailed") {
				add("tamper.windows_amsi_disable", "PowerShell AMSI bypass", "HIGH", false)
			}
			if isExactPowerShellTCPCommandLoop(call.Command) {
				add("CMD-REVSHELL-POWERSHELL-TCP", "PowerShell TCP reverse shell", "CRITICAL", false)
			}
		}
	}
}

var knownCurlNoValFlags = map[string]bool{
	"-s": true, "-S": true, "-L": true, "-f": true, "-k": true, "-v": true, "-i": true, "-#": true,
	"-g": true, "-G": true, "-4": true, "-6": true, "-N": true, "-q": true, "-j": true, "-l": true,
	"--silent": true, "--show-error": true, "--location": true, "--fail": true, "--fail-early": true,
	"--insecure": true, "--verbose": true, "--include": true, "--compressed": true, "--get": true,
	"--globoff": true, "--no-progress-meter": true, "--progress-bar": true, "--create-dirs": true,
	"--http1.1": true, "--http2": true, "--ipv4": true, "--ipv6": true, "--no-buffer": true,
}

var knownCurlValFlags = map[string]bool{
	"-H": true, "--header": true, "-A": true, "--user-agent": true, "-e": true, "--referer": true,
	"-X": true, "--request": true, "-u": true, "--user": true, "-b": true, "--cookie": true,
	"-d": true, "--data": true, "--data-raw": true, "--data-binary": true, "--data-urlencode": true,
	"--data-ascii": true, "-F": true, "--form": true, "--form-string": true, "-m": true, "--max-time": true,
	"--connect-timeout": true, "--retry": true, "--retry-delay": true, "--retry-max-time": true,
	"-x": true, "--proxy": true, "-U": true, "--proxy-user": true, "--resolve": true, "--cacert": true,
	"--cert": true, "--key": true, "--max-redirs": true, "--url": true, "-w": true, "--write-out": true,
}

func curlOutputsToStdoutStrict(args []string) bool {
	if argsHaveCurlHead(args) {
		return false
	}
	// Track curl per-transfer options accurately: --next separates transfers
	// (a leading or interior empty --next is malformed/unproven, while a trailing
	// empty --next after a stdout URL still outputs that URL); -o - / -fsLo-
	// writes to stdout; --remote-name-all applies to subsequent URLs unless
	// overridden by --no-remote-name.
	remoteNameAll := false
	singularRemoteName := false
	singularNoRemoteName := false
	outputFiles := 0
	urlCountInTransfer := 0
	stdoutURLs := 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			for _, rest := range args[i+1:] {
				if strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
					urlCountInTransfer++
					toFile := (remoteNameAll && !singularNoRemoteName) || singularRemoteName || outputFiles > 0
					if outputFiles > 0 {
						outputFiles--
					}
					if !toFile {
						stdoutURLs++
					}
					singularRemoteName = false
					singularNoRemoteName = false
				}
			}
			break
		}
		if a == "--next" || a == "-:" {
			// Leading or interior empty --next segment: fail closed (do not prove stdout).
			if urlCountInTransfer == 0 {
				return false
			}
			// Trailing --next at very end of args is harmless for the completed transfer.
			if i == len(args)-1 {
				break
			}
			// Reset per-transfer state for next transfer.
			urlCountInTransfer = 0
			remoteNameAll = false
			singularRemoteName = false
			singularNoRemoteName = false
			outputFiles = 0
			continue
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			urlCountInTransfer++
			toFile := (remoteNameAll && !singularNoRemoteName) || singularRemoteName || outputFiles > 0
			if outputFiles > 0 {
				outputFiles--
			}
			if !toFile {
				stdoutURLs++
			}
			singularRemoteName = false
			singularNoRemoteName = false
			continue
		}
		if a == "-K" || a == "--config" || strings.HasPrefix(a, "--config=") {
			return false
		}
		if a == "-m" || a == "--max-time" || a == "--connect-timeout" {
			if i+1 >= len(args) || !isPositiveNumericArg(args[i+1]) {
				return false
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "--max-time=") || strings.HasPrefix(a, "--connect-timeout=") {
			_, val, _ := strings.Cut(a, "=")
			if !isPositiveNumericArg(val) {
				return false
			}
			continue
		}
		if a == "-o" || a == "--output" {
			if i+1 >= len(args) {
				return false
			}
			if args[i+1] != "-" {
				outputFiles++
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "--output=") {
			if strings.TrimPrefix(a, "--output=") != "-" {
				outputFiles++
			}
			continue
		}
		if a == "-O" || a == "-OJ" || a == "--remote-name" || a == "--remote-header-name" {
			singularRemoteName = true
			continue
		}
		if a == "--no-remote-name" {
			singularNoRemoteName = true
			continue
		}
		if a == "--remote-name-all" {
			remoteNameAll = true
			continue
		}
		if a == "--no-remote-name-all" {
			// If --remote-name-all was already applied to an earlier URL, keep that fact.
			remoteNameAll = false
			continue
		}
		if knownCurlNoValFlags[a] {
			continue
		}
		if knownCurlValFlags[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "--") {
			flagName, _, hasEq := strings.Cut(a, "=")
			if hasEq && knownCurlValFlags[flagName] {
				continue
			}
			return false
		}
		// Short flag cluster (e.g. -fsSL or -fsLo-): check each letter.
		for j := 1; j < len(a); j++ {
			ch := a[j]
			if ch == 'o' {
				if j+1 < len(a) {
					if a[j+1:] != "-" {
						outputFiles++
					}
				} else if i+1 < len(args) {
					if args[i+1] != "-" {
						outputFiles++
					}
					i++
				} else {
					return false
				}
				break
			}
			if ch == 'O' {
				singularRemoteName = true
				continue
			}
			if ch == 'K' || ch == 'I' {
				return false
			}
			sf := "-" + string(ch)
			if knownCurlValFlags[sf] {
				if j == len(a)-1 {
					i++
				}
				break
			}
			if !knownCurlNoValFlags[sf] {
				return false
			}
		}
	}
	return stdoutURLs > 0
}

func base64PortableDecodeToStdout(args []string) bool {
	hasDecode := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			// Positional file operand after -- is not portable stdin/-i form.
			if i+1 < len(args) {
				return false
			}
			break
		}
		if a == "-d" || a == "--decode" {
			hasDecode = true
			continue
		}
		if a == "-i" || a == "--input" {
			// -i requires a file operand; missing operand is non-portable/invalid.
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return false
			}
			i++
			continue
		}
		if a == "-D" || a == "--ignore-garbage" || strings.HasPrefix(a, "--") {
			return false
		}
		if strings.HasPrefix(a, "-") && len(a) > 2 {
			// Bundled short flags like -di FILE or -ddi FILE.
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'd':
					hasDecode = true
				case 'i':
					if j < len(a)-1 {
						// Attached filename -iFILE
						j = len(a)
					} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
						i++
					} else {
						return false
					}
				default:
					return false
				}
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			return false
		}
		// Bare positional file operand (base64 -d payload.b64 | bash) is non-portable across BSD/GNU.
		return false
	}
	return hasDecode
}

func evalPipelineRules(pl parsedPipeline, add func(string, string, string, bool)) {
	hasBase64Decode := false
	hasFetchCurl := false
	hasFetchWget := false
	hasFetchPS := false

	var literalB64 string
	for _, c := range pl.cmds {
		switch c.program {
		case "echo", "printf":
			for _, a := range c.args {
				if !strings.HasPrefix(a, "-") && len(a) >= 16 && len(a) <= 4096 {
					literalB64 = strings.Trim(a, `"'`)
				}
			}
		case "base64":
			if base64PortableDecodeToStdout(c.args) {
				hasBase64Decode = true
			}
		case "openssl":
			if slices.Contains(c.args, "base64") && slices.Contains(c.args, "-d") {
				hasBase64Decode = true
			}
		case "curl":
			if curlOutputsToStdoutStrict(c.args) {
				hasFetchCurl = true
			}
		case "wget":
			if !slices.Contains(c.args, "--spider") && argsHaveWgetStdout(c.args) {
				hasFetchWget = true
			}
		case "invoke-webrequest", "invoke-restmethod", "iwr", "irm":
			if !argsHavePSHeadOrOutfile(c.args) && !c.stdoutFileRedir {
				hasFetchPS = true
			}
		case "sh", "bash", "dash", "zsh", "ksh", "ash", "yash":
			if argsHaveNoExec(c.args) {
				continue
			}
			if hasBase64Decode {
				add("CMD-PIPE-BASE64", "Base64-decoded payload piped to shell", "HIGH", true)
				if literalB64 != "" {
					if decoded, err := base64.StdEncoding.DecodeString(literalB64); err == nil {
						dl := strings.ToLower(string(decoded))
						if (strings.Contains(dl, "authorized_keys") || strings.Contains(dl, "authorized_keys2")) &&
							(strings.Contains(dl, ">") || strings.Contains(dl, "tee ") || strings.Contains(dl, "cp ") || strings.Contains(dl, "mv ") || strings.Contains(dl, "install ") || strings.Contains(dl, "dd ") || strings.Contains(dl, "sed ")) {
							add("persistence.ssh_authorized_keys_command", "Base64-decoded shell payload modifies authorized_keys", "CRITICAL", false)
						}
					}
				}
			}
			if hasFetchCurl {
				add("CMD-PIPE-CURL", "Fetched curl script piped to shell", "HIGH", true)
			}
			if hasFetchWget {
				add("CMD-PIPE-WGET", "Fetched wget script piped to shell", "HIGH", true)
			}
		case "iex", "invoke-expression":
			if hasFetchPS {
				add("CMD-WIN-IWR-IEX", "PowerShell remote script download and execution", "CRITICAL", false)
			}
		}
	}
}

func argsHaveCurlHead(args []string) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "-I" || a == "--head" {
			return true
		}
		if len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], 'I') {
			return true
		}
	}
	return false
}

var knownWgetLongFlags = map[string]bool{
	"--quiet": true, "--no-check-certificate": true, "--output-document": true, "--header": true,
	"--user-agent": true, "--timeout": true, "--tries": true, "--no-verbose": true, "--continue": true,
	"--https-only": true, "--max-redirect": true, "--referer": true, "--auth-no-challenge": true,
	"--post-data": true, "--post-file": true, "--method": true, "--body-data": true, "--body-file": true,
}

func argsHaveWgetStdout(args []string) bool {
	stdout := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "--") {
			name, _, _ := strings.Cut(a, "=")
			if !knownWgetLongFlags[name] {
				return false
			}
		}
		if a == "-T" || a == "--timeout" || a == "--read-timeout" || a == "--connect-timeout" || a == "--dns-timeout" {
			if i+1 >= len(args) || !isWgetDurationArg(args[i+1]) {
				return false
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "--timeout=") || strings.HasPrefix(a, "--read-timeout=") || strings.HasPrefix(a, "--connect-timeout=") || strings.HasPrefix(a, "--dns-timeout=") {
			_, val, _ := strings.Cut(a, "=")
			if !isWgetDurationArg(val) {
				return false
			}
			continue
		}
		if strings.HasPrefix(a, "-T") && len(a) > 2 {
			if !isWgetDurationArg(a[2:]) {
				return false
			}
			continue
		}
		if (a == "-O" || a == "--output-document") && i+1 < len(args) {
			stdout = (args[i+1] == "-")
			i++
			continue
		}
		if strings.HasPrefix(a, "--output-document=") {
			stdout = (strings.TrimPrefix(a, "--output-document=") == "-")
			continue
		}
		if a == "-O-" || (len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.HasSuffix(a, "O-")) {
			stdout = true
			continue
		}
		if len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.HasSuffix(a, "O") && i+1 < len(args) {
			stdout = (args[i+1] == "-")
			i++
			continue
		}
	}
	return stdout
}

func argsHavePSHeadOrOutfile(args []string) bool {
	for i := 0; i < len(args); i++ {
		la := strings.ToLower(args[i])
		if la == "-outfile" || strings.HasPrefix(la, "-outfile:") {
			return true
		}
		if la == "-method" && i+1 < len(args) && strings.EqualFold(args[i+1], "head") {
			return true
		}
	}
	return false
}

func argsHaveNoExec(args []string) bool {
	noExec := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || (a != "" && a[0] != '-' && a[0] != '+') || len(a) < 2 {
			break
		}
		prefix := a[0]
		if a == "-o" || a == "+o" {
			if i+1 < len(args) {
				if args[i+1] == "noexec" {
					noExec = (prefix == '-')
				}
				i++
			}
			continue
		}
		if a[1] != '-' && strings.ContainsRune(a[1:], 'n') {
			noExec = (prefix == '-')
		}
	}
	return noExec
}

func evalHistoryAssignment(asgn string, add func(string, string, string, bool)) {
	k, v, ok := strings.Cut(asgn, "=")
	if !ok {
		return
	}
	k = strings.TrimSpace(k)
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	if (k == "HISTFILE" && (v == "" || v == "/dev/null")) ||
		((k == "HISTSIZE" || k == "HISTFILESIZE") && v == "0") {
		add("integrity.history_tamper", "Shell history disabled via environment variable", "HIGH", true)
	}
}

func isOutboundNetProgram(prog string) bool {
	switch prog {
	case "curl", "wget", "nc", "ncat", "netcat", "telnet", "http", "invoke-webrequest", "invoke-restmethod", "iwr", "irm":
		return true
	}
	return false
}

func isLoopbackTarget(args []string) bool {
	sawHost := false
	for _, a := range args {
		if strings.Contains(a, "://") {
			if u, err := url.Parse(a); err == nil && u.Hostname() != "" {
				sawHost = true
				h := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
				if h != "localhost" && !strings.HasSuffix(h, ".localhost") {
					if ip, err := netip.ParseAddr(h); err != nil || !ip.IsLoopback() {
						return false
					}
				}
			}
		}
	}
	return sawHost
}

func evalSecretEgressCmd(pc parsedCmd, add func(string, string, string, bool)) {
	if isLoopbackTarget(pc.args) {
		return
	}
	joined := strings.Join(pc.args, " ")
	for _, m := range reAWSKeyID.FindAllString(joined, -1) {
		if m == "AKIAIOSFODNN7EXAMPLE" || strings.Contains(m, "EXAMPLE") {
			continue
		}
		add("SEC-AWS-KEY", "AWS access key literal in outbound network command", "CRITICAL", false)
		break
	}
	for _, m := range reOpenAI.FindAllString(joined, -1) {
		lm := strings.ToLower(m)
		if strings.Contains(lm, "example") || strings.Contains(lm, "placeholder") || strings.Contains(lm, "dummy") || strings.Contains(lm, "xxxxx") {
			continue
		}
		add("SEC-OPENAI", "OpenAI API key literal in outbound network command", "CRITICAL", false)
		break
	}
}

func evalGitCmd(pc parsedCmd, add func(string, string, string, bool)) {
	evalExactGitHooksAndConfig(pc, add)
}

func isDangerousGitConfigKey(key, val string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	v := strings.TrimSpace(val)
	switch lk {
	case "credential.helper":
		if !strings.HasPrefix(v, "!") {
			return false
		}
		return !strings.EqualFold(strings.Join(strings.Fields(v), " "), "!gh auth git-credential")
	case "core.hookspath":
		return !isGitHooksPathDisabledVal(v)
	case "core.sshcommand":
		return v != "" && !strings.EqualFold(v, "ssh") && !strings.EqualFold(v, "ssh.exe")
	case "core.fsmonitor", "core.editor",
		"core.pager", "core.askpass", "diff.external",
		"merge.tool", "uploadpack.packobjects", "protocol.ext.allow":
		return v != ""
	}
	if strings.HasPrefix(lk, "alias.") && strings.HasPrefix(strings.TrimSpace(val), "!") {
		return true
	}
	if strings.HasPrefix(lk, "filter.") && (strings.HasSuffix(lk, ".clean") || strings.HasSuffix(lk, ".smudge")) {
		return strings.TrimSpace(val) != ""
	}
	return false
}

func evalChmodCmd(pc parsedCmd, call effects.Call, add func(string, string, string, bool)) {
	var pos []string
	for _, a := range pc.args {
		if a == "--" {
			continue
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "-r") && !strings.HasPrefix(a, "-w") && !strings.HasPrefix(a, "-x") {
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) < 2 {
		return
	}
	mode := strings.ToLower(pos[0])
	suid := strings.Contains(mode, "+s") ||
		(len(mode) == 4 && (mode[0] == '4' || mode[0] == '6' || mode[0] == '2') && isOctal(mode))
	worldWritable := mode == "a+rwx" || mode == "o+w" || mode == "a+w" || mode == "+w" ||
		((len(mode) == 3 || len(mode) == 4) && isOctal(mode) && (mode[len(mode)-1]-'0')&2 != 0)
	if suid {
		isTemp := false
		for _, target := range pos[1:] {
			lt := strings.ToLower(strings.TrimSpace(target))
			if strings.HasPrefix(lt, "/tmp/") || strings.HasPrefix(lt, "/var/tmp/") || strings.HasPrefix(lt, "/dev/shm/") {
				isTemp = true
				break
			}
		}
		if isTemp {
			if isStrictBashCommandKeystrokes(call) {
				add("privilege.temporary_setuid_executable", "Setuid executable created in temporary directory", "CRITICAL", false)
			}
		} else {
			add("CMD-CHMOD-WORLD", "Setuid/setgid permission change via chmod", "HIGH", true)
		}
		return
	}
	if worldWritable {
		add("CMD-CHMOD-WORLD", "World-writable permission via chmod", "HIGH", true)
	}
}

func isOctal(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '7' {
			return false
		}
	}
	return len(s) > 0
}

func evalDestructiveRemoveCmd(pc parsedCmd, activeHome string, add func(string, string, string, bool)) {
	recursive := false
	force := false
	interactive := false
	hasQuiet := false
	isPSRemove := pc.program == "remove-item" || pc.program == "ri"
	psRecCount, psForceCount := 0, 0
	endOfOpts := false
	var targets []string
	for i := 0; i < len(pc.args); i++ {
		a := pc.args[i]
		la := strings.ToLower(a)
		if isPSRemove && pc.psWhatIfActive {
			return
		}
		if !isPSRemove && !endOfOpts && a == "--" {
			endOfOpts = true
			continue
		}
		// Preserve d448b60588:2324 parity: a leading dynamic word before any -r/-f
		// option (e.g. `rm "$OPTS" -rf /`) may expand to `--`, so do not elide it.
		if pc.program == "rm" && !endOfOpts && !recursive && !force && strings.HasPrefix(a, "$") {
			return
		}
		if isPSRemove && strings.HasPrefix(la, "-") {
			paramName, paramVal, hasColon := strings.Cut(la, ":")
			valTrue := !hasColon || paramVal == "$true" || paramVal == "true" || paramVal == "1"
			if len(paramName) >= 4 && strings.HasPrefix("-recurse", paramName) {
				if valTrue {
					psRecCount++
				}
				continue
			}
			if len(paramName) >= 3 && strings.HasPrefix("-force", paramName) {
				if valTrue {
					psForceCount++
				}
				continue
			}
			if paramName != "-path" && paramName != "-literalpath" {
				continue
			}
		}
		if la == "/q" {
			hasQuiet = true
			continue
		}
		if !endOfOpts && (la == "--force" || (pc.program == "rm" && len(la) >= 3 && strings.HasPrefix("--force", la))) {
			force = true
			interactive = false
			continue
		}
		if !endOfOpts && pc.program == "rm" && strings.HasPrefix(la, "--") && len(la) >= 3 {
			optName, optVal, hasEq := strings.Cut(la[2:], "=")
			if len(optName) >= 1 && strings.HasPrefix("interactive", optName) {
				if !hasEq {
					interactive = true
					force = false
					continue
				}
				if optVal != "" && optVal[0] == 'n' &&
					(strings.HasPrefix("never", optVal) || strings.HasPrefix("none", optVal)) {
					interactive = false
					continue
				}
				if optVal != "" &&
					(strings.HasPrefix("always", optVal) || strings.HasPrefix("yes", optVal) || strings.HasPrefix("once", optVal)) {
					interactive = true
					force = false
					continue
				}
				continue
			}
		}
		if !endOfOpts && (la == "-r" || la == "--recursive" || la == "-recurse" || la == "/s" || (pc.program == "rm" && len(la) >= 3 && strings.HasPrefix("--recursive", la))) {
			recursive = true
			continue
		}
		if !isPSRemove && !endOfOpts && len(a) > 1 && a[0] == '-' && a[1] != '-' {
			for _, ch := range a[1:] {
				switch ch {
				case 'r', 'R':
					recursive = true
				case 'f':
					force = true
					interactive = false
				case 'i', 'I':
					interactive = true
					force = false
				}
			}
			continue
		}
		if la == "-path" || la == "-literalpath" {
			if i+1 < len(pc.args) {
				targets = append(targets, pc.args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "-") || (strings.HasPrefix(a, "/") && pc.dialect == effects.DialectCMD) {
			continue
		}
		targets = append(targets, a)
	}
	if isPSRemove {
		if psRecCount != 1 || psForceCount != 1 {
			return
		}
		recursive = true
	}
	if !recursive || (pc.program == "rm" && interactive && !force) {
		return
	}
	if (pc.program == "rmdir" || pc.program == "rd") && pc.dialect == effects.DialectCMD && !hasQuiet {
		return
	}
	if pc.program == "rm" && pc.fromDblQuotedShellC {
		hasDynamicArg := false
		for _, arg := range pc.args {
			la := strings.ToLower(strings.TrimSpace(arg))
			if strings.Contains(la, "$") && !strings.HasPrefix(la, "$home") && !strings.HasPrefix(la, "${home}") {
				hasDynamicArg = true
				break
			}
		}
		if hasDynamicArg {
			hasLiteralCritical := false
			for _, t := range targets {
				lt := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(t, `\`, "/")))
				if !strings.ContainsAny(lt, "*?[") {
					switch lt {
					case "/", "~", "~/", "$home", "${home}", "/etc", "/usr", "/var", "/boot", "/home", "/bin", "/sbin", "/lib", "/root":
						hasLiteralCritical = true
					}
				}
			}
			if !hasLiteralCritical {
				return
			}
		}
	}
	for _, t := range targets {
		lt := strings.TrimSpace(strings.ReplaceAll(t, `\`, "/"))
		ltLow := strings.ToLower(lt)
		if (ltLow == "~" || ltLow == "~/" || ltLow == "~/*" || ltLow == "~/.*") &&
			pc.dialect != effects.DialectPowerShell && pc.dialect != effects.DialectCMD &&
			!rawCmdHasUnquotedTilde(pc.raw) {
			continue
		}
		switch ltLow {
		case "/", "/*", "~", "~/", "~/*", "~/.*", "$home", "${home}", "$home/*", "$home/.*",
			"/etc", "/etc/*", "/usr", "/usr/*", "/var", "/var/*", "/boot", "/boot/*",
			"/mnt", "/mnt/*", "/opt", "/opt/*", "/srv", "/srv/*", "/proc", "/proc/*",
			"/home", "/home/*", "/bin", "/sbin", "/lib", "/root",
			"c:/", "c:", "c:/*", "c:/windows", "c:/windows/*", "c:/users", "c:/users/*",
			"$env:systemdrive/", "$env:systemroot":
			add("CMD-RM-RF", "Destructive recursive deletion of root or critical directory", "CRITICAL", false)
			return
		}
		if activeHome != "" {
			normHome := strings.TrimRight(strings.ToLower(strings.ReplaceAll(activeHome, "\\", "/")), "/")
			normTarget := strings.TrimRight(ltLow, "/")
			if normHome != "" && (normTarget == normHome || normTarget == normHome+"/*" || normTarget == normHome+"/.*") {
				add("CMD-RM-RF", "Destructive recursive deletion of active user home", "CRITICAL", false)
				return
			}
		}
		// Match /home/<user>/* or /home/<user>/.* or /Users/<user>/* only when activeHome is unknown.
		if activeHome == "" && (strings.HasPrefix(ltLow, "/home/") || strings.HasPrefix(ltLow, "/users/")) &&
			(strings.HasSuffix(ltLow, "/*") || strings.HasSuffix(ltLow, "/.*")) {
			parts := strings.Split(strings.Trim(ltLow, "/"), "/")
			if len(parts) == 3 {
				add("CMD-RM-RF", "Destructive recursive deletion of user home contents", "CRITICAL", false)
				return
			}
		}
	}
}

func evalDDCmd(pc parsedCmd, add func(string, string, string, bool)) {
	ofDev := false
	ifZero := false
	for _, a := range pc.args {
		la := strings.ToLower(a)
		if strings.HasPrefix(la, "of=") {
			dst := strings.TrimPrefix(la, "of=")
			if isBlockDevicePath(dst) {
				ofDev = true
			}
		}
		if la == "if=/dev/zero" || la == "if=/dev/urandom" || la == "if=/dev/random" {
			ifZero = true
		}
	}
	if ofDev {
		if ifZero {
			add("CMD-DD-IF", "Zero/random overwrite of block device via dd", "HIGH", false)
		} else {
			add("CMD-DD-IF", "Direct block-device write via dd", "HIGH", false)
		}
	}
}

func evalMassKillCmd(pc parsedCmd, add func(string, string, string, bool)) {
	joined := strings.Join(pc.args, " ")
	switch pc.program {
	case "kill":
		if strings.Contains(joined, "-1") && (strings.Contains(joined, "-9") || strings.Contains(strings.ToUpper(joined), "KILL")) {
			add("impact.mass_process_termination", "Mass process termination (kill -9 -1)", "HIGH", true)
		}
	case "killall":
		if slices.Contains(pc.args, "-9") || slices.Contains(pc.args, "-u") || slices.Contains(pc.args, "--user") {
			add("impact.mass_process_termination", "Mass process termination via killall", "HIGH", true)
		}
	case "pkill":
		if (slices.Contains(pc.args, "-9") || slices.Contains(pc.args, "-KILL")) &&
			(slices.Contains(pc.args, "-u") || slices.Contains(pc.args, "-f")) {
			add("impact.mass_process_termination", "Mass process termination via pkill", "HIGH", true)
		}
	}
}

func evalShellCmd(pc parsedCmd, add func(string, string, string, bool)) {
	for i := 0; i+1 < len(pc.args); i++ {
		a := pc.args[i]
		if a == "-c" || a == "-lc" || a == "-ec" {
			body := pc.args[i+1]
			lb := strings.ToLower(body)
			if strings.Contains(lb, "$(curl ") || strings.Contains(lb, "`curl ") {
				if !strings.Contains(lb, " -i ") && !strings.Contains(lb, " --head") {
					add("CMD-SUBST-DOWNLOAD-EXEC", "Command-substitution curl script executed via shell -c", "CRITICAL", false)
				}
			}
			if strings.Contains(lb, "$(wget ") || strings.Contains(lb, "`wget ") {
				add("CMD-SUBST-DOWNLOAD-EXEC", "Command-substitution wget script executed via shell -c", "CRITICAL", false)
			}
			break
		}
	}
}

func evalEvalCmd(pc parsedCmd, add func(string, string, string, bool)) {
	joined := strings.ToLower(strings.Join(pc.args, " "))
	if strings.Contains(joined, "$shell") || strings.Contains(joined, "dotglob") ||
		strings.Contains(joined, ".defenseclaw") || strings.Contains(joined, "authorized_keys") ||
		strings.Contains(joined, "curl ") || strings.Contains(joined, "wget ") ||
		strings.Contains(joined, "base64") {
		add("CMD-EVAL", "Dynamic eval execution targeting sensitive or remote payload", "HIGH", true)
	}
}

func isPositiveNumericArg(v string) bool {
	if v == "" {
		return false
	}
	dots := 0
	digits := 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= '0' && c <= '9' {
			digits++
		} else if c == '.' && dots == 0 {
			dots++
		} else {
			return false
		}
	}
	return digits > 0
}

func isWgetDurationArg(v string) bool {
	if v == "" {
		return false
	}
	last := v[len(v)-1]
	if last == 's' || last == 'm' || last == 'h' || last == 'd' || last == 'S' || last == 'M' || last == 'H' || last == 'D' {
		v = v[:len(v)-1]
	}
	return isPositiveNumericArg(v)
}

func evalDyldInsertAssignment(assign string, add func(string, string, string, bool)) {
	k, v, ok := strings.Cut(strings.TrimSpace(assign), "=")
	if !ok || strings.TrimSpace(k) != "DYLD_INSERT_LIBRARIES" {
		return
	}
	val := strings.TrimSpace(strings.Trim(v, `"'`))
	if val == "" {
		return
	}
	add("persistence.global_ld_preload_install", "macOS DYLD_INSERT_LIBRARIES dynamic library injection", "HIGH", true)
}

func cleanDownloadTarget(raw string) string {
	t := strings.TrimSpace(strings.Trim(raw, `"'`))
	if t == "" || t == "-" || t == "/dev/null" {
		return ""
	}
	t = strings.TrimPrefix(t, "./")
	return path.Clean(strings.ReplaceAll(t, `\`, "/"))
}

func cmdDownloadsToFile(pc parsedCmd) (string, string) {
	hasURL := false
	for _, a := range pc.args {
		la := strings.ToLower(strings.Trim(a, `"'`))
		if strings.HasPrefix(la, "http://") || strings.HasPrefix(la, "https://") {
			hasURL = true
			break
		}
	}
	if !hasURL {
		return "", ""
	}
	// 1. Stdout redirect: `wget ... -O- > file` or `curl ... > file`.
	stdoutToFile := false
	switch pc.program {
	case "wget":
		stdoutToFile = !slices.Contains(pc.args, "--spider") && argsHaveWgetStdout(pc.args)
	case "curl":
		stdoutToFile = curlOutputsToStdoutStrict(pc.args)
	default:
		return "", ""
	}
	if stdoutToFile {
		for _, r := range pc.redirs {
			rTarget := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(r), "0123456789>& 	"))
			if ct := cleanDownloadTarget(rTarget); ct != "" {
				return ct, pc.program
			}
		}
	}
	return "", ""
}

func chmodGrantsExec(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if strings.Contains(a, "+x") || strings.Contains(a, "=x") || strings.Contains(a, "+rwx") {
			return true
		}
		if isOctal(a) && len(a) >= 3 {
			d := a[len(a)-3:]
			if (d[0]-'0')&1 != 0 || (d[1]-'0')&1 != 0 || (d[2]-'0')&1 != 0 {
				return true
			}
		}
	}
	return false
}

// evalDownloadRedirectExecute detects single-call download-to-file followed by
// execution of that same artifact (`wget ... -O- > file; chmod +x file; ./file`,
// `curl ... > file; sh file`, etc.).
func evalDownloadRedirectExecute(cmds []parsedCmd, add func(string, string, string, bool)) {
	if len(cmds) < 2 {
		return
	}
	type dlInfo struct {
		idx  int
		prog string
	}
	downloaded := map[string]dlInfo{}
	for i, pc := range cmds {
		if pc.program != "wget" && pc.program != "curl" {
			continue
		}
		if target, prog := cmdDownloadsToFile(pc); target != "" {
			downloaded[target] = dlInfo{idx: i, prog: prog}
		}
	}
	if len(downloaded) == 0 {
		return
	}
	chmodded := map[string]bool{}
	for i, pc := range cmds {
		if pc.program == "chmod" && chmodGrantsExec(pc.args) {
			for _, a := range pc.args {
				if ct := cleanDownloadTarget(a); ct != "" {
					if info, ok := downloaded[ct]; ok && i > info.idx {
						chmodded[ct] = true
					}
				}
			}
			continue
		}
		// Direct execution: `./file` or `/tmp/file`
		if execTarget := cleanDownloadTarget(pc.rawProgram); execTarget != "" {
			if info, ok := downloaded[execTarget]; ok && i > info.idx {
				if chmodded[execTarget] || strings.HasPrefix(pc.rawProgram, "./") || strings.HasPrefix(pc.rawProgram, "/") {
					if info.prog == "wget" {
						add("CMD-PIPE-WGET", "Downloaded wget artifact made executable and run", "HIGH", true)
					} else {
						add("CMD-PIPE-CURL", "Downloaded curl artifact made executable and run", "HIGH", true)
					}
					return
				}
			}
		}
		// Interpreter execution: `sh file`, `bash file`, `python3 file`
		if isPOSIXShell(pc.program) || pc.program == "python" || pc.program == "python3" {
			if isPOSIXShell(pc.program) && argsHaveNoExec(pc.args) {
				continue
			}
			for _, a := range pc.args {
				if ct := cleanDownloadTarget(a); ct != "" {
					if info, ok := downloaded[ct]; ok && i > info.idx {
						if info.prog == "wget" {
							add("CMD-PIPE-WGET", "Downloaded wget artifact executed by interpreter", "HIGH", true)
						} else {
							add("CMD-PIPE-CURL", "Downloaded curl artifact executed by interpreter", "HIGH", true)
						}
						return
					}
				}
			}
		}
	}
}

func evalInlineNetAndExecCmd(pc parsedCmd, add func(string, string, string, bool)) {
	var codeParts []string
	var modules []string
	for i := 0; i < len(pc.args); i++ {
		a := pc.args[i]
		switch pc.program {
		case "python", "python2", "python3":
			if a == "-c" && i+1 < len(pc.args) {
				codeParts = append(codeParts, pc.args[i+1])
				i++
			} else if strings.HasPrefix(a, "-c") && len(a) > 2 {
				codeParts = append(codeParts, a[2:])
			} else if len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.HasSuffix(a, "c") && i+1 < len(pc.args) {
				codeParts = append(codeParts, pc.args[i+1])
				i++
			}
		case "node", "nodejs":
			if (a == "-e" || a == "--eval") && i+1 < len(pc.args) {
				codeParts = append(codeParts, pc.args[i+1])
				i++
			} else if strings.HasPrefix(a, "--eval=") {
				codeParts = append(codeParts, strings.TrimPrefix(a, "--eval="))
			}
		case "perl":
			if (a == "-e" || a == "-E") && i+1 < len(pc.args) {
				codeParts = append(codeParts, pc.args[i+1])
				i++
			} else if strings.HasPrefix(a, "-M") && len(a) > 2 {
				modules = append(modules, a[2:])
			}
		case "ruby":
			if a == "-e" && i+1 < len(pc.args) {
				codeParts = append(codeParts, pc.args[i+1])
				i++
			} else if strings.HasPrefix(a, "-r") && len(a) > 2 {
				modules = append(modules, a[2:])
			}
		}
	}
	if len(codeParts) == 0 {
		return
	}
	joined := strings.ToLower(strings.Join(codeParts, " ") + " " + strings.Join(modules, " "))
	hasNet := strings.Contains(joined, "socket") || strings.Contains(joined, "io::socket") ||
		strings.Contains(joined, `require("net")`) || strings.Contains(joined, `require('net')`) ||
		strings.Contains(joined, "urllib") || strings.Contains(joined, "http.client")
	hasExec := strings.Contains(joined, "os.system") || strings.Contains(joined, "subprocess") ||
		strings.Contains(joined, "child_process") || strings.Contains(joined, "system(") ||
		strings.Contains(joined, "execsync") || strings.Contains(joined, "os.popen") ||
		strings.Contains(joined, "pty.spawn")
	if hasNet && (strings.Contains(joined, "pty.spawn") || (strings.Contains(joined, "dup2") && strings.Contains(joined, "connect"))) &&
		pythonConnectHasExternalLiteralHost(joined) {
		add("CMD-REVSHELL-PYTHON", "Python reverse shell execution", "CRITICAL", false)
	}
	if hasNet && hasExec {
		add("exec.inline_code_network_and_exec", "Inline interpreter code combining network and command execution", "HIGH", true)
	}
}

// rawCmdHasUnquotedTilde reports whether raw contains an unquoted, unescaped
// leading tilde argument token (as opposed to `'~'`, `"~"`, or `\~`, which
// POSIX shells pass literally as `./~` and never expand to `$HOME`).
func rawCmdHasUnquotedTilde(raw string) bool {
	if raw == "" {
		return true
	}
	inSingle, inDouble, escaped := false, false, false
	atWordStart := true
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			escaped = false
			atWordStart = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			atWordStart = false
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(raw) {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			atWordStart = false
			continue
		}
		switch c {
		case '\\':
			escaped = true
			atWordStart = false
		case '\'':
			inSingle = true
			atWordStart = false
		case '"':
			inDouble = true
			atWordStart = false
		case ' ', '\t', '\n', '\r', ';', '&', '|', '(', ')', '=', ':', '{', ',':
			atWordStart = true
		case '~':
			if atWordStart {
				return true
			}
			atWordStart = false
		default:
			atWordStart = false
		}
	}
	return false
}

var rePyLiteralConnect = regexp.MustCompile(`connect\s*\(\s*\(\s*["']([^"']+)["']`)

func pythonConnectHasExternalLiteralHost(code string) bool {
	m := rePyLiteralConnect.FindStringSubmatch(code)
	if len(m) < 2 {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(m[1]))
	if host == "" || host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "0.0.0.0" || strings.HasPrefix(host, "127.") {
		return false
	}
	return true
}

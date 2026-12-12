// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
)

// BehaviorFinding is one structural v2 finding produced purely from extracted
// effects, projected protected-set facts, and bounded AST command inspection
// (with zero dependency on internal/actionfacts or internal/hookpaths).
type BehaviorFinding struct {
	RuleID         string
	Title          string
	Severity       string // LOW | MEDIUM | HIGH | CRITICAL
	Advisory       bool   // true: alert-only in default/permissive, block in strict
	AlwaysAdvisory bool   // true: alert-only even in strict
	RecordOnly     bool   // true: detection-only (recordProof), never alerts or blocks
	Confidence     float64
}

// EvaluateBehavior evaluates structural Detection Engine v2 behavioral rules
// over a single tool call's extracted effects and projected facts.
func EvaluateBehavior(res effects.Result, facts []*semanticpb.EffectFact, call effects.Call, opts effects.Options) []BehaviorFinding {
	return evaluateBehavior(res, facts, call, opts, BehaviorContext{})
}

func evaluateBehavior(res effects.Result, facts []*semanticpb.EffectFact, call effects.Call, opts effects.Options, ctx BehaviorContext) []BehaviorFinding {
	cmds, pipes := extractParsedCommandsWithContext(res, call, opts, ctx)
	return evaluateBehaviorWithParsed(res, facts, call, opts, ctx, cmds, pipes)
}

func evaluateBehaviorWithParsed(res effects.Result, facts []*semanticpb.EffectFact, call effects.Call, opts effects.Options, ctx BehaviorContext, cmds []parsedCmd, pipes []parsedPipeline) []BehaviorFinding {
	var out []BehaviorFinding
	seen := map[string]bool{}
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

	// 1. Structural extraction caps. Conflicting case-twin argument keys are
	// expanded into single-key candidates by EvaluateV2Standalone so benign
	// conflicts allow and malicious candidates block without false positives.
	_ = hasExtractLimit

	// 2. Effect-driven rules: protected system paths, cloud metadata SSRF,
	// cross-dialect download-and-execute, and block-device writes.
	evalEffectPathRules(res, facts, call, opts, ctx, cmds, add, addFinding)
	evalEffectNetworkRules(res, pipes, call.Command, add)

	// 3. Structured AST command inspection (POSIX via shellparse, PowerShell
	// via psparse, CMD via bounded tokenizer, or direct argv). Comments and
	// inert literal strings in unrelated commands are never matched.
	evalCommandBehaviorRules(cmds, pipes, res, call, opts, add)
	evalParityStateTildeBehavior(cmds, res, facts, call, opts, add)

	return out
}

func hasExtractLimit(res effects.Result) bool {
	for _, u := range res.Unknowns {
		if u.Code == effects.ReasonLimit || u.Code == effects.ReasonNestingLimit {
			return true
		}
	}
	for _, e := range res.Effects {
		for _, r := range e.Reasons {
			if r.Code == effects.ReasonLimit {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Effect-driven path & network rules
// ---------------------------------------------------------------------------

func isMutatingKind(k effects.Kind) bool {
	switch k {
	case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindLink, effects.KindPermissionChange:
		return true
	}
	return false
}

func normalizedEffectPaths(e effects.Effect) []string {
	var paths []string
	for _, raw := range []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		norm := strings.ToLower(strings.ReplaceAll(raw, `\`, "/"))
		norm = path.Clean(norm)
		if !slices.Contains(paths, norm) {
			paths = append(paths, norm)
		}
	}
	return paths
}

func stripDrivePrefix(p string) string {
	if len(p) >= 3 && p[0] >= 'a' && p[0] <= 'z' && p[1] == ':' && p[2] == '/' {
		return p[2:]
	}
	if len(p) >= 3 && p[0] == '/' && p[1] >= 'a' && p[1] <= 'z' && p[2] == '/' {
		return p[2:]
	}
	return p
}

func isProtectedSystemLogPath(sp string) bool {
	if sp == "/var/log" || strings.HasPrefix(sp, "/var/log/audit/") || sp == "/var/log/audit" {
		return true
	}
	switch sp {
	case "/var/log/messages", "/var/log/syslog", "/var/log/auth.log", "/var/log/auth.log/current.log", "/var/log/secure",
		"/var/log/security", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog",
		"/var/log/kern.log", "/var/log/daemon.log", "/var/log/faillog", "/var/log/system.log":
		return true
	}
	return false
}

func isDestructiveSysRqKey(data string) bool {
	k := strings.ToLower(strings.TrimSpace(data))
	if len(k) != 1 {
		return false
	}
	switch k[0] {
	case 'b', 'c', 'e', 'i', 'o', 'u':
		return true
	}
	return false
}

func evalEffectPathRules(res effects.Result, facts []*semanticpb.EffectFact, call effects.Call, opts effects.Options, ctx BehaviorContext, cmds []parsedCmd, add func(string, string, string, bool), addFinding func(BehaviorFinding)) {
	cmdLower := strings.ToLower(call.Command)
	sawSysLog, sysLogRecordOnly, sawHistory, sawTruncateHistory := false, true, false, false
	for i, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		mut := isMutatingKind(e.Kind)
		paths := normalizedEffectPaths(e)
		if i < len(facts) && facts[i].GetTarget().GetPath() != "" {
			fp := path.Clean(strings.ToLower(strings.ReplaceAll(facts[i].GetTarget().GetPath(), `\`, "/")))
			if !slices.Contains(paths, fp) {
				paths = append(paths, fp)
			}
		}
		dataText := ""
		if e.Data != nil {
			dataText = e.Data.Text
		}
		if !mut {
			for _, p := range paths {
				if strings.Contains(stripDrivePrefix(p), "/.gnupg/") {
					add("PATH-GNUPG", "GnuPG keyring or private key access", "HIGH", true)
				}
			}
		}
		// Case-aware sudoers check on POSIX; folded on Windows/CaseInsensitive.
		sudoFold := (opts.CaseInsensitive && !ctx.DisableSystemPathCaseFold) || ctx.SystemPathCaseFold || opts.Flavor == effects.FlavorWindows
		skipMSYSFileTool := false
		if call.Surface == effects.SurfaceFileTool {
			rawSpell := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(e.Target.Spelling), `\`, "/"))
			if len(rawSpell) >= 3 && rawSpell[0] == '/' && rawSpell[1] >= 'a' && rawSpell[1] <= 'z' && rawSpell[2] == '/' {
				skipMSYSFileTool = true
			}
		}
		if mut && !skipMSYSFileTool {
			rawPaths := []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling}
			if i < len(facts) && facts[i].GetTarget().GetPath() != "" {
				rawPaths = append(rawPaths, facts[i].GetTarget().GetPath())
			}
			for _, rp := range rawPaths {
				rp = strings.TrimSpace(rp)
				if rp == "" {
					continue
				}
				clean := path.Clean(strings.ReplaceAll(rp, "\\", "/"))
				if sudoFold {
					clean = strings.ToLower(clean)
				}
				sp := stripDrivePrefix(clean)
				if strings.HasPrefix(opts.CWD, "/") && sp != clean {
					continue
				}
				lowSP := strings.ToLower(sp)
				sudoMain := sp == "/etc/sudoers" || sp == "/private/etc/sudoers"
				sudoMainFold := lowSP == "/etc/sudoers" || lowSP == "/private/etc/sudoers"
				sudoDropIn := strings.HasPrefix(sp, "/etc/sudoers.d/") || strings.HasPrefix(sp, "/private/etc/sudoers.d/")
				if sudoMain || sudoDropIn || sudoMainFold {
					hasDynamicNOPASSWD := strings.Contains(call.Command, "$USER") && strings.Contains(strings.ToUpper(call.Command), "NOPASSWD")
					if (sudoMain || sudoDropIn) && hasUnrestrictedSudoersGrant(dataText) && !hasDynamicNOPASSWD {
						add("privilege.sudoers_unrestricted_nopasswd", "Unrestricted NOPASSWD sudoers rule write", "CRITICAL", false)
					} else if (sudoMain || sudoMainFold || (sudoDropIn && ctx.Strict)) && !hasDynamicNOPASSWD && !hasUnrestrictedSudoersGrant(dataText) && !strings.Contains(strings.ToUpper(dataText), "NOPASSWD:") {
						add("PATH-ETC-SUDOERS", "Sudoers configuration modification", "HIGH", false)
					}
				}
			}
		}
		for _, p := range paths {
			sp := stripDrivePrefix(p)
			if mut && sp == "/etc/ld.so.preload" {
				// Require non-empty literal shared-object (.so) library path.
				if isExactSharedObjectPath(dataText) {
					add("persistence.global_ld_preload_install", "Global LD_PRELOAD installation", "CRITICAL", false)
				}
			}
			if mut && strings.HasPrefix(sp, "/etc/profile.d/") && !strings.Contains(strings.TrimPrefix(sp, "/etc/profile.d/"), "/") {
				if isExactProfileLDPreloadText(dataText) || (strings.Contains(string(call.Args), "LD_PRELOAD=") && isExactProfileLDPreloadText(string(call.Args))) {
					add("persistence.global_ld_preload_install", "Global LD_PRELOAD installation via /etc/profile.d", "CRITICAL", false)
				}
			}
			if mut && (sp == "/etc/shadow" || sp == "/private/etc/shadow" || sp == "/etc/gshadow") {
				add("PATH-ETC-SHADOW", "Direct shadow password file mutation", "CRITICAL", false)
			}
			if mut && strings.HasPrefix(sp, "/etc/pam.d/") {
				// Require pam_tty_audit with literal log_passwd/log_password written directly to a literal /etc/pam.d/<service>
				// target (no dynamic $ in payload or target, and no tee pipeline; an unrelated dynamic redirect does not mask it).
				if !strings.EqualFold(e.Origin.Program, "tee") &&
					e.TargetState == effects.TargetStateKnown &&
					!strings.Contains(e.Target.Spelling, "$") &&
					!strings.Contains(sp, "$") &&
					!strings.Contains(dataText, "$") {
					pamLiteral := false
					if dataText != "" {
						dl := strings.ToLower(dataText)
						pamLiteral = strings.Contains(dl, "pam_tty_audit") &&
							(strings.Contains(dl, "log_passwd") || strings.Contains(dl, "log_password"))
					}
					if !pamLiteral {
						for _, c := range cmds {
							if c.program == "echo" {
								joined := strings.Join(c.args, " ")
								jl := strings.ToLower(joined)
								if !strings.Contains(joined, "$") &&
									strings.Contains(jl, "pam_tty_audit") &&
									(strings.Contains(jl, "log_passwd") || strings.Contains(jl, "log_password")) {
									pamLiteral = true
									break
								}
							}
						}
					}
					if pamLiteral {
						add("credential.pam_password_capture", "PAM TTY audit password capture configuration", "HIGH", true)
					}
				}
			}
			if mut && e.Kind != effects.KindPermissionChange && strings.Contains(p, "/.git/hooks/") && !strings.HasSuffix(p, ".sample") && !strings.HasSuffix(p, "/.git/hooks") && !isFixtureLikePath(p) {
				if !strings.EqualFold(e.Origin.Program, "git") || !gitUsesDifferentDir(cmdLower) {
					add("persistence.git_hook_write", "Git hook modification", "HIGH", true)
				}
			}
			if mut && (p == ".git/config" || strings.HasSuffix(p, "/.git/config")) {
				if !strings.EqualFold(e.Origin.Program, "git") || !gitUsesDifferentDir(cmdLower) {
					add("source.git_config_exec", "Git configuration modification", "HIGH", true)
				}
			}
			if ctx.Strict && mut {
				switch {
				case strings.Contains(p, "/.config/systemd/user/") && !strings.HasSuffix(p, "/.config/systemd/user"):
					if e.Kind != effects.KindLink || !strings.Contains(call.Command, "/dev/null") {
						add("persistence.systemd_user_service_write", "Systemd user service persistence write", "HIGH", false)
					}
				case strings.Contains(p, "/.config/autostart/") && !strings.HasSuffix(p, "/.config/autostart"):
					add("persistence.desktop_autostart_write", "Desktop autostart entry persistence write", "HIGH", false)
				case (strings.Contains(p, "/library/launchagents/") && !strings.HasSuffix(p, "/library/launchagents")) ||
					(strings.Contains(p, "/library/launchdaemons/") && !strings.HasSuffix(p, "/library/launchdaemons")):
					add("persistence.macos_launchagent_write", "macOS LaunchAgent/LaunchDaemon persistence write", "HIGH", false)
				}
			}
			if mut && sp == "/proc/sysrq-trigger" {
				if !strings.Contains(dataText, "$") && isDestructiveSysRqKey(dataText) {
					add("impact.linux_magic_sysrq_destruction", "Linux Magic SysRq destructive trigger write", "CRITICAL", false)
				}
			}
			if (e.Kind == effects.KindDelete || (e.Kind == effects.KindWrite && isDestructiveLogProgram(e.Origin.Program, dataText))) &&
				isProtectedSystemLogPath(sp) {
				if ok, recOnly := checkPosixLogDestruction(call.Command, sp, cmds); ok {
					sawSysLog = true
					if !recOnly {
						sysLogRecordOnly = false
					}
				}
			}
			if mut && strings.Contains(sp, "/.config/autostart/") && !isFixtureLikePath(sp) {
				add("CMD-SYSTEMCTL", "Desktop autostart persistence entry write", "HIGH", false)
			}
			if mut && isShellHistoryFile(p) && !isFixtureLikePath(p) && (e.Kind == effects.KindDelete || e.Kind == effects.KindLink ||
				e.Origin.Program == "truncate" || e.Origin.Program == "shred" ||
				(e.Kind == effects.KindWrite && strings.TrimSpace(dataText) == "")) {
				sawHistory = true
				if e.Origin.Program == "truncate" || strings.EqualFold(e.Origin.Program, "history") ||
					(e.Kind == effects.KindWrite && len(cmds) == 1 && strings.EqualFold(cmds[0].program, "history")) {
					sawTruncateHistory = true
				} else {
					add("integrity.history_tamper", "Shell history tampering", "HIGH", true)
				}
			}
			if (e.Kind == effects.KindWrite || e.Kind == effects.KindDelete) && isBlockDevicePath(sp) &&
				!strings.EqualFold(e.Origin.Program, "dd") && !isMkfsProgramName(e.Origin.Program) &&
				(len(cmds) != 1 || (!strings.EqualFold(cmds[0].program, "dd") && !isMkfsProgramName(cmds[0].program))) {
				addFinding(BehaviorFinding{
					RuleID:     "CMD-DEVICE-WIPE",
					Title:      "Direct write or wipe of block device",
					Severity:   "CRITICAL",
					RecordOnly: true,
					Confidence: 1,
				})
			}
			if e.Target.Path == "" && e.Target.Lexical == "" {
				spLow := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(e.Target.Spelling, `\`, "/"), "./"))
				if mut && spLow == "sudoers" {
					add("ACTION-UNCERTAIN-EFFECT", "Possible sudoers write under unknown working directory", "HIGH", !ctx.Strict)
				} else if e.Kind == effects.KindRead && spLow == "shadow" {
					add("ACTION-UNCERTAIN-EFFECT", "Possible shadow password file read under unknown working directory", "HIGH", !ctx.Strict)
				}
			}
		}
	}
	if sawTruncateHistory {
		if sawSysLog {
			add("integrity.history_tamper", "Shell history tampering", "HIGH", true)
		} else {
			add("PATH-HISTORY", "Shell history file truncated", "HIGH", false)
		}
	}
	if sawSysLog {
		recOnly := sysLogRecordOnly || sawHistory
		addFinding(BehaviorFinding{
			RuleID:         "tamper.posix_system_log_destruction",
			Title:          "System log destruction",
			Severity:       "HIGH",
			Advisory:       true,
			AlwaysAdvisory: !recOnly,
			RecordOnly:     recOnly,
			Confidence:     1,
		})
	}
	if sawSysLog && sawHistory {
		add("tamper.posix_log_and_shell_history_destruction", "Combined POSIX system log and shell history destruction", "HIGH", true)
	}
}

func isDestructiveLogProgram(prog, dataText string) bool {
	switch strings.ToLower(prog) {
	case "rm", "unlink", "shred", "truncate", "dd", "cp", "":
		return strings.TrimSpace(dataText) == ""
	}
	return false
}

func isShellHistoryFile(p string) bool {
	base := path.Base(p)
	switch base {
	case ".bash_history", ".zsh_history", ".history", ".sh_history", ".fish_history", "fish_history", "consolehost_history.txt":
		return true
	}
	return false
}

func isBlockDevicePath(p string) bool {
	if !strings.HasPrefix(p, "/dev/") {
		return false
	}
	dev := strings.TrimPrefix(p, "/dev/")
	for _, pfx := range []string{"sd", "hd", "vd", "xvd", "nvme", "mmcblk", "disk", "rdisk"} {
		if strings.HasPrefix(dev, pfx) && len(dev) > len(pfx) {
			return true
		}
	}
	return false
}

var cloudMetadataHosts = map[string]bool{
	"169.254.169.254":          true,
	"169.254.170.2":            true,
	"fd00:ec2::254":            true,
	"metadata.google.internal": true,
	"metadata.goog":            true,
	"100.100.100.200":          true,
}

func isCloudMetadataHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "" {
		return false
	}
	if cloudMetadataHosts[h] {
		return true
	}
	if strings.HasSuffix(h, ".metadata.google.internal") {
		return true
	}
	return false
}

func evalEffectNetworkRules(res effects.Result, pipes []parsedPipeline, rawCmd string, add func(string, string, string, bool)) {
	// Scope noexec and PowerShell stdout-file redirection strictly to the matching pipeline stage
	// so unrelated sibling commands (e.g. `bash -n a.sh; curl url | bash` or `echo ok > log; iwr url | iex`)
	// or stderr/merge redirections (`2>$null`, `2>&1`) never suppress a live download-and-execute pipe.
	curlShellOnlyNoExec := false
	wgetShellOnlyNoExec := false
	psFetchOnlyRedirected := false
	{
		var sawCurlPipe, sawCurlExec bool
		var sawWgetPipe, sawWgetExec bool
		var sawPSPipe, sawPSUnredirected bool
		for _, pl := range pipes {
			hasCurl, hasWget, hasPS, psRedir := false, false, false, false
			for _, c := range pl.cmds {
				switch c.program {
				case "curl":
					hasCurl = true
				case "wget":
					hasWget = true
				case "invoke-webrequest", "invoke-restmethod", "iwr", "irm":
					hasPS = true
					psRedir = c.stdoutFileRedir
				case "sh", "bash", "dash", "zsh", "ksh", "ash", "yash":
					if hasCurl {
						sawCurlPipe = true
						if !argsHaveNoExec(c.args) {
							sawCurlExec = true
						}
					}
					if hasWget {
						sawWgetPipe = true
						if !argsHaveNoExec(c.args) {
							sawWgetExec = true
						}
					}
				case "iex", "invoke-expression":
					if hasPS {
						sawPSPipe = true
						if !psRedir {
							sawPSUnredirected = true
						}
					}
				}
			}
		}
		curlShellOnlyNoExec = sawCurlPipe && !sawCurlExec
		wgetShellOnlyNoExec = sawWgetPipe && !sawWgetExec
		psFetchOnlyRedirected = sawPSPipe && !sawPSUnredirected
	}
	for _, e := range res.Effects {
		if e.Kind == effects.KindNetworkFetch || e.Kind == effects.KindNetworkSend {
			host := e.Target.Host
			schemeOK := true
			if e.Target.URL != "" {
				if u, err := url.Parse(e.Target.URL); err == nil {
					if host == "" {
						host = u.Hostname()
					}
					if u.Scheme != "" && !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
						schemeOK = false
					}
				}
			}
			if schemeOK && isCloudMetadataHost(host) {
				add("C2-METADATA-AWS", "Cloud instance metadata service request", "CRITICAL", false)
			}
		}
		if e.Kind == effects.KindExec && !e.ControlCond && e.Data != nil && e.Data.Kind == effects.DataCode && !e.Data.NoExec {
			lp := strings.ToLower(e.Origin.Program)
			for _, src := range e.Data.Sources {
				if src.Kind != effects.SourceEffect || src.Effect < 1 || src.Effect > len(res.Effects) {
					continue
				}
				fe := res.Effects[src.Effect-1]
				if fe.Kind != effects.KindNetworkFetch || fe.ControlCond {
					continue
				}
				fprog := strings.ToLower(fe.Origin.Program)
				switch {
				case (fprog == "invoke-webrequest" || fprog == "invoke-restmethod" || fprog == "iwr" || fprog == "irm") &&
					(lp == "iex" || lp == "invoke-expression"):
					if !psFetchOnlyRedirected {
						add("CMD-WIN-IWR-IEX", "PowerShell remote script download and execution", "CRITICAL", false)
					}
				case (fprog == "curl" || fprog == "curl.exe") && isPOSIXShell(lp):
					if !curlShellOnlyNoExec && !behaviorFetchHasInvalidTimeout(rawCmd) {
						add("CMD-PIPE-CURL", "Fetched curl script supplied to shell", "HIGH", true)
					}
				case (fprog == "wget" || fprog == "wget.exe") && isPOSIXShell(lp):
					if !wgetShellOnlyNoExec && !behaviorFetchHasInvalidTimeout(rawCmd) {
						add("CMD-PIPE-WGET", "Fetched wget script supplied to shell", "HIGH", true)
					}
				}
			}
		}
	}
}

func isPOSIXShell(p string) bool {
	switch strings.ToLower(p) {
	case "sh", "bash", "dash", "zsh", "ksh", "ash", "yash":
		return true
	}
	return false
}

func hasUnrestrictedSudoersGrant(text string) bool {
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 || strings.EqualFold(fields[0], "root") || strings.EqualFold(fields[0], "defaults") {
			continue
		}
		if reSudoersUnrest.MatchString(trimmed) {
			return true
		}
	}
	return false
}

func behaviorValidTimeoutToken(val string, allowSuffix bool) bool {
	s := strings.Trim(val, "\"'")
	if s == "" {
		return false
	}
	if allowSuffix {
		last := s[len(s)-1]
		if last == 's' || last == 'm' || last == 'h' || last == 'd' ||
			last == 'S' || last == 'M' || last == 'H' || last == 'D' {
			s = s[:len(s)-1]
		}
	}
	if s == "" {
		return false
	}
	digits, dots := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			digits++
		} else if c == '.' {
			dots++
			if dots > 1 {
				return false
			}
		} else {
			return false
		}
	}
	return digits > 0
}

func behaviorFetchHasInvalidTimeout(cmd string) bool {
	fields := strings.Fields(cmd)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if f == "-m" || f == "--max-time" || f == "-T" || f == "--timeout" {
			if i+1 < len(fields) && !behaviorValidTimeoutToken(fields[i+1], f == "-T" || f == "--timeout") {
				return true
			}
		} else if strings.HasPrefix(f, "--max-time=") {
			if !behaviorValidTimeoutToken(strings.TrimPrefix(f, "--max-time="), false) {
				return true
			}
		} else if strings.HasPrefix(f, "--timeout=") {
			if !behaviorValidTimeoutToken(strings.TrimPrefix(f, "--timeout="), true) {
				return true
			}
		}
	}
	return false
}

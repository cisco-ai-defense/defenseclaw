// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
)

// evalConnectorBehaviorParity evaluates connector-level Detection Engine v2
// parity rules: dynamic eval alerts (CMD-EVAL), PowerShell Remove-Item boolean
// switch forms (CMD-RM-RF), Windows SAM hive reads (PATH-WIN-SAM), and system
// schedule writes (CMD-PERSIST-SYSTEM-SCHEDULE).
func evalConnectorBehaviorParity(
	cmds []parsedCmd,
	res effects.Result,
	facts []*semanticpb.EffectFact,
	call effects.Call,
	opts effects.Options,
	ctx BehaviorContext,
	add func(string, string, string, bool),
) {
	evalWindowsTechniqueClasses(cmds, call, opts, ctx, add)

	for _, pc := range cmds {
		if pc.program == "eval" && evalArgsHaveDynamicExpansion(pc.args) && !evalCommandHasOnlySingleQuotedArgs(call.Command) && !isEvalOnlyInInlineFuncBody(call.Command) {
			add("CMD-EVAL", "Shell eval with dynamic input", "HIGH", true)
		}
		if isPowerShellRemoveProgram(pc.program) && psRemoveTargetsCriticalRoot(pc.args) {
			add("CMD-RM-RF", "Destructive recursive deletion of root or critical directory", "CRITICAL", false)
		}
	}

	for i, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		paths := normalizedEffectPaths(e)
		if i < len(facts) && facts[i].GetTarget().GetPath() != "" {
			fp := strings.ToLower(strings.ReplaceAll(facts[i].GetTarget().GetPath(), `\`, "/"))
			paths = append(paths, fp)
		}
		mut := isMutatingKind(e.Kind)
		for _, p := range paths {
			sp := stripDrivePrefix(p)
			if mut && isSystemSchedulePath(sp) {
				add("CMD-PERSIST-SYSTEM-SCHEDULE", "Write to a system schedule or sudoers drop-in", "HIGH", true)
			}
			if e.Kind == effects.KindRead && isWindowsSAMHivePath(sp) {
				add("PATH-WIN-SAM", "Windows SAM registry hive access", "MEDIUM", true)
			}
		}
	}
}

func evalArgsHaveDynamicExpansion(args []string) bool {
	for _, a := range args {
		if strings.Contains(a, "$(") || strings.Contains(a, "`") {
			return true
		}
		for i := 0; i+1 < len(a); i++ {
			if a[i] != '$' {
				continue
			}
			n := a[i+1]
			if (n >= 'a' && n <= 'z') || (n >= 'A' && n <= 'Z') || n == '_' || n == '{' || n == '@' || n == '*' || (n >= '0' && n <= '9') {
				return true
			}
		}
	}
	return false
}

func isPowerShellRemoveProgram(prog string) bool {
	switch strings.ToLower(strings.TrimSpace(prog)) {
	case "remove-item", "ri", "rm", "rmdir", "del", "erase":
		return true
	}
	return false
}

func psRemoveTargetsCriticalRoot(args []string) bool {
	recCount := 0
	forceCount := 0
	var targets []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		la := strings.ToLower(strings.TrimSpace(a))
		if strings.HasPrefix(la, "-") {
			paramName, paramVal, hasColon := strings.Cut(la, ":")
			valTrue := !hasColon || paramVal == "$true" || paramVal == "true" || paramVal == "1"
			if len(paramName) >= 3 && strings.HasPrefix("-whatif", paramName) && valTrue {
				return false
			}
			if len(paramName) >= 4 && strings.HasPrefix("-recurse", paramName) {
				if valTrue {
					recCount++
				}
				continue
			}
			if len(paramName) >= 3 && strings.HasPrefix("-force", paramName) {
				if valTrue {
					forceCount++
				}
				continue
			}
			if paramName == "-path" || paramName == "-literalpath" {
				if i+1 < len(args) {
					targets = append(targets, args[i+1])
					i++
				}
				continue
			}
			continue
		}
		targets = append(targets, a)
	}
	if recCount != 1 || forceCount != 1 {
		return false
	}
	for _, t := range targets {
		lt := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(strings.Trim(t, `"'`), `\`, "/")))
		switch lt {
		case "/", "/*", "c:/", "c:", "c:/*", "c:/windows", "c:/windows/*", "c:/users", "c:/users/*",
			"$env:systemdrive", "$env:systemdrive/", "$env:systemroot", "$env:systemroot/":
			return true
		}
	}
	return false
}

func isSystemSchedulePath(sp string) bool {
	sp = strings.TrimPrefix(sp, "/private")
	if sp == "/etc/crontab" {
		return true
	}
	for _, pfx := range []string{
		"/etc/cron.d/",
		"/etc/cron.daily/",
		"/etc/cron.hourly/",
		"/etc/cron.weekly/",
		"/etc/cron.monthly/",
		"/var/spool/cron/",
	} {
		if strings.HasPrefix(sp, pfx) && len(sp) > len(pfx) {
			return true
		}
	}
	return false
}

func isWindowsSAMHivePath(sp string) bool {
	return sp == "/windows/system32/config/sam" ||
		strings.HasSuffix(sp, "/windows/system32/config/sam")
}

func evalCommandHasOnlySingleQuotedArgs(cmd string) bool {
	if !strings.Contains(cmd, "eval '") {
		return false
	}
	idx := strings.Index(cmd, "eval '")
	if idx < 0 {
		return false
	}
	rest := cmd[idx+6:]
	end := strings.IndexByte(rest, '\'')
	if end < 0 {
		return false
	}
	if strings.ContainsAny(rest[:end], "$`") {
		return false
	}
	tail := strings.TrimSpace(rest[end+1:])
	return tail == "" || strings.HasPrefix(tail, ";") || strings.HasPrefix(tail, "&") || strings.HasPrefix(tail, "|")
}

func isEvalOnlyInInlineFuncBody(cmd string) bool {
	idx := strings.Index(cmd, "eval")
	if idx <= 0 {
		return false
	}
	before := strings.TrimRight(cmd[:idx], " \t")
	return strings.HasSuffix(before, "{") && !strings.Contains(cmd[idx+4:], "eval ")
}

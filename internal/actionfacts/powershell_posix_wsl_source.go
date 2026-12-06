// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "strings"

// WSLDriveBodyTwins reads every statically nested POSIX -c body through the
// same WSL drive projection as a direct body. Each returned body is a separate
// positive reading; an unresolved child remains unknown in its original fact.
func WSLDriveBodyTwins(body, activeHome string) []string {
	if !strings.Contains(body, "/mnt/") {
		return nil
	}
	var twins []string
	seen := make(map[string]bool)
	add := func(source string) {
		if mapped, ok := WSLDrivePathTwin(source, activeHome); ok {
			if !seen[mapped] {
				seen[mapped] = true
				twins = append(twins, mapped)
			}
			if windows, ok := MSYSDrivePathTwin(mapped, activeHome); ok && !seen[windows] {
				seen[windows] = true
				twins = append(twins, windows)
			}
		}
	}
	add(body)
	parsed := Analyze(Input{Tool: "Bash", Command: body, DialectHint: DialectPOSIX,
		WindowsHookHost: true, ActiveHome: activeHome})
	for _, command := range parsed.Commands {
		if !command.ArgvComplete || len(command.Argv) < 2 {
			continue
		}
		program := strings.TrimSuffix(strings.ToLower(command.Executable), ".exe")
		if program != "bash" && program != "sh" {
			continue
		}
		invocation := parsePOSIXShellInvocation(program, command.Argv)
		if invocation.mode == posixShellModeCommand && !invocation.noExec &&
			invocation.commandIndex >= 0 && invocation.commandIndex < len(command.Argv) {
			add(command.Argv[invocation.commandIndex])
		}
	}
	return twins
}

// PowerShellPOSIXWSLChildBodies projects known -c bodies only when the native
// launcher can be WSL Bash. A Git Bash path never gives /mnt a drive meaning.
func PowerShellPOSIXWSLChildBodies(facts Facts) []string {
	if facts.Parse.Dialect != DialectPowerShell {
		return nil
	}
	var bodies []string
	seen := make(map[string]bool)
	for _, parent := range facts.Commands {
		if parent.ParentCommandID != 0 || parent.Dialect != DialectPowerShell ||
			!powerShellPOSIXLauncherWSLCapable(parent) || !parent.ArgvComplete {
			continue
		}
		program := strings.TrimSuffix(strings.ToLower(parent.Executable), ".exe")
		invocation := parsePOSIXShellInvocation(program, parent.Argv)
		if invocation.mode != posixShellModeCommand || invocation.noExec ||
			invocation.commandIndex < 0 || invocation.commandIndex >= len(parent.Argv) {
			continue
		}
		for _, body := range WSLDriveBodyTwins(parent.Argv[invocation.commandIndex], facts.ActiveHome) {
			if !seen[body] {
				seen[body] = true
				bodies = append(bodies, body)
			}
		}
	}
	return bodies
}

func powerShellPOSIXLauncherWSLCapable(parent CommandFact) bool {
	return len(parent.Argv) > 0 &&
		(barePowerShellBash(parent.Argv[0]) || wslSystemBash(parent.Argv[0]))
}

// PowerShellPOSIXLauncherWSLCapable is the shared launcher check for a WSL
// body read, including a script the artifact gate already opened.
func PowerShellPOSIXLauncherWSLCapable(parent CommandFact) bool {
	return powerShellPOSIXLauncherWSLCapable(parent)
}

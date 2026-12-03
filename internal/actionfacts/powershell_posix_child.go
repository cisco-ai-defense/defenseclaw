// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"slices"
	"strings"
)

// readPowerShellPOSIXChildren follows a literal native shell invocation after
// PowerShell has established the executable and its argv boundaries. The
// child is parsed in its own grammar; later path projection maps MSYS drive
// mounts when the trusted working directory is a Windows path.
func readPowerShellPOSIXChildren(out *parseOutput, activeHome string) {
	parents := append([]CommandFact(nil), out.commands...)
	for _, parent := range parents {
		program := strings.TrimSuffix(strings.ToLower(parent.Executable), ".exe")
		if program != "bash" && program != "sh" {
			continue
		}
		if !parent.ArgvComplete || len(parent.Argv) < 2 {
			out.markPartial(IssueUnsupportedConstruct)
			continue
		}
		invocation := parsePOSIXShellInvocation(program, parent.Argv)
		if (!invocation.valid && !invocation.startupInput) ||
			invocation.mode != posixShellModeCommand || invocation.noExec ||
			invocation.commandIndex < 0 ||
			invocation.commandIndex >= len(parent.Argv) ||
			strings.TrimSpace(parent.Argv[invocation.commandIndex]) == "" {
			out.markPartial(IssueUnsupportedConstruct)
			continue
		}
		body := parent.Argv[invocation.commandIndex]
		if legacyNativeArgvAmbiguous(body) {
			out.markPartial(IssueUnsupportedConstruct)
		}
		bareBash := barePowerShellBash(parent.Argv[0])
		if wslSystemBash(parent.Argv[0]) {
			if mapped, ok := WSLDrivePathTwin(body, activeHome); ok {
				body = mapped
			}
		}
		if home, ok := normalizeActiveHome(activeHome); ok {
			if rewrite, ok := rewriteTrustedPOSIXHomeTilde(body, home); ok {
				body = rewrite.source
			}
		}
		child := parsePOSIX(body, out.nextID, 1)
		if invocation.startupInput {
			out.markPartial(IssueUnsupportedConstruct)
		}
		// A nested parser cannot make an uncertain outer native invocation exact.
		if child.status == StatusInvalid || child.status == StatusLimitExceeded {
			out.markPartial(IssueUnsupportedConstruct)
			continue
		}
		child.dialect = out.dialect
		attachStructuredChild(out, parent, child)
		// A bare bash name on Windows can resolve to Git Bash or the WSL
		// launcher. Keep the original reading and add the WSL mount reading
		// only when its drive mapping is proved by the trusted home.
		if bareBash {
			if mapped, ok := WSLDrivePathTwin(body, activeHome); ok {
				mappedChild := parsePOSIX(mapped, out.nextID, 1)
				if mappedChild.status != StatusInvalid && mappedChild.status != StatusLimitExceeded {
					mappedChild.dialect = out.dialect
					attachStructuredChild(out, parent, mappedChild)
				}
			}
		}
	}
}

// HasPowerShellPOSIXLauncher covers a static shell name even when its command
// string is dynamic. Such a call has no child facts and remains unresolved.
func HasPowerShellPOSIXLauncher(facts Facts) bool {
	if facts.Parse.Dialect != DialectPowerShell {
		return false
	}
	for _, command := range facts.Commands {
		if command.ParentCommandID != 0 || command.Dialect != DialectPowerShell || command.Executable == "" {
			continue
		}
		program := strings.TrimSuffix(strings.ToLower(command.Executable), ".exe")
		if program == "bash" || program == "sh" {
			return true
		}
	}
	return false
}

// PowerShellPOSIXChildCommands returns complete native -c bodies whose argv
// PowerShell established. The gateway judges each body as a POSIX shell call
// so command rules and compound effects see the same action they see when it
// is submitted directly to a Bash tool.
func PowerShellPOSIXChildCommands(facts Facts) []string {
	if facts.Parse.Dialect != DialectPowerShell {
		return nil
	}
	var bodies []string
	for _, parent := range facts.Commands {
		if parent.ParentCommandID != 0 || parent.Dialect != DialectPowerShell ||
			!parent.ArgvComplete || len(parent.Argv) < 2 {
			continue
		}
		program := strings.TrimSuffix(strings.ToLower(parent.Executable), ".exe")
		if program != "bash" && program != "sh" {
			continue
		}
		invocation := parsePOSIXShellInvocation(program, parent.Argv)
		if (!invocation.valid && !invocation.startupInput) || invocation.noExec || invocation.mode != posixShellModeCommand ||
			invocation.commandIndex < 0 || invocation.commandIndex >= len(parent.Argv) {
			continue
		}
		body := parent.Argv[invocation.commandIndex]
		if strings.TrimSpace(body) != "" {
			bodies = append(bodies, body)
			if barePowerShellBash(parent.Argv[0]) {
				if mapped, ok := WSLDrivePathTwin(body, facts.ActiveHome); ok {
					bodies = append(bodies, mapped)
				}
			}
		}
	}
	return bodies
}

// PowerShellPOSIXScriptFiles returns complete, literal file operands of
// native bash/sh launches. The caller may read only files that it can place
// on the decision host; an unresolved operand keeps the original reading.
func PowerShellPOSIXScriptFiles(facts Facts) []string {
	if facts.Parse.Dialect != DialectPowerShell {
		return nil
	}
	var files []string
	for _, parent := range facts.Commands {
		if parent.ParentCommandID != 0 || parent.Dialect != DialectPowerShell ||
			!parent.ArgvComplete || len(parent.Argv) < 2 {
			continue
		}
		program := strings.TrimSuffix(strings.ToLower(parent.Executable), ".exe")
		if program != "bash" && program != "sh" {
			continue
		}
		invocation := parsePOSIXShellInvocation(program, parent.Argv)
		if !invocation.valid || invocation.noExec || invocation.startupInput ||
			invocation.mode != posixShellModeScript || invocation.scriptIndex < 0 ||
			invocation.scriptIndex >= len(parent.Argv) ||
			parent.Argv[invocation.scriptIndex] == "" {
			continue
		}
		// An earlier statement could change the file or the working directory.
		// The run-time shell twin handles the same-call writes it can prove;
		// an unresolved earlier statement keeps the prior call's reading.
		if slices.ContainsFunc(facts.Commands, func(earlier CommandFact) bool {
			return earlier.ParentCommandID == 0 && earlier.ID < parent.ID
		}) {
			continue
		}
		files = append(files, parent.Argv[invocation.scriptIndex])
	}
	return files
}

// PowerShellPOSIXChildUnread reports a shell launcher whose body was not
// recovered as a child command. It is an unknown execution body, not an
// empty or successfully modeled shell action.
func PowerShellPOSIXChildUnread(facts Facts) bool {
	if !HasPowerShellPOSIXLauncher(facts) {
		return false
	}
	for _, parent := range facts.Commands {
		if parent.ParentCommandID != 0 || parent.Dialect != DialectPowerShell {
			continue
		}
		program := strings.TrimSuffix(strings.ToLower(parent.Executable), ".exe")
		if program != "bash" && program != "sh" {
			continue
		}
		if parent.ArgvComplete && len(parent.Argv) >= 2 {
			invocation := parsePOSIXShellInvocation(program, parent.Argv)
			if invocation.mode == posixShellModeCommand && invocation.commandIndex >= 0 &&
				invocation.commandIndex < len(parent.Argv) &&
				legacyNativeArgvAmbiguous(parent.Argv[invocation.commandIndex]) {
				return true
			}
		}
		found := false
		for _, child := range facts.Commands {
			if child.ParentCommandID == parent.ID && child.Dialect == DialectPOSIX {
				found = true
				break
			}
		}
		if !found {
			if staticPowerShellPOSIXSource(facts, parent) {
				continue
			}
			return true
		}
	}
	return false
}

// Windows PowerShell 5.1 joins native arguments through its legacy quoting
// conversion. A double quote or a trailing backslash in a quoted argument
// can change a -c body before Bash sees it. Hooks do not convey the shell
// edition, so these bodies retain their positive reading and also stay
// unknown on every Windows PowerShell route.
func legacyNativeArgvAmbiguous(body string) bool {
	return strings.Contains(body, `"`) || strings.HasSuffix(body, `\`)
}

func barePowerShellBash(executable string) bool {
	return strings.EqualFold(executable, "bash") || strings.EqualFold(executable, "bash.exe")
}

func wslSystemBash(executable string) bool {
	path := strings.ToLower(strings.ReplaceAll(executable, `\`, "/"))
	if len(path) < 4 || path[0] < 'a' || path[0] > 'z' || path[1] != ':' {
		return false
	}
	switch path[2:] {
	case "/windows/system32/bash.exe", "/windows/sysnative/bash.exe":
		return true
	default:
		return false
	}
}

// staticPowerShellPOSIXSource recognizes an invocation whose script source is
// a complete literal file operand or one complete literal pipeline producer.
// Other stdin sources remain unknown, including multiple producers and
// constructed argv. The POSIX reading separately judges a literal stdin body.
func staticPowerShellPOSIXSource(facts Facts, parent CommandFact) bool {
	if !parent.ArgvComplete {
		return false
	}
	program := strings.TrimSuffix(strings.ToLower(parent.Executable), ".exe")
	invocation := parsePOSIXShellInvocation(program, parent.Argv)
	if !invocation.valid || invocation.noExec || invocation.startupInput {
		return false
	}
	if invocation.mode == posixShellModeScript && invocation.scriptIndex >= 0 &&
		invocation.scriptIndex < len(parent.Argv) && parent.Argv[invocation.scriptIndex] != "" {
		return true
	}
	if invocation.mode != posixShellModeStdin || parent.PipelineID == 0 {
		return false
	}
	var producer *CommandFact
	for i := range facts.Commands {
		candidate := &facts.Commands[i]
		if candidate.PipelineID != parent.PipelineID || candidate.ParentCommandID != parent.ParentCommandID || candidate.ID == parent.ID {
			continue
		}
		if producer != nil {
			return false
		}
		producer = candidate
	}
	if producer == nil || producer.ID >= parent.ID || !producer.ArgvComplete || len(producer.Argv) == 0 {
		return false
	}
	switch strings.TrimSuffix(strings.ToLower(producer.Executable), ".exe") {
	case "echo":
		return len(producer.Argv) == 2
	case "printf":
		return len(producer.Argv) == 3 && producer.Argv[1] == "%s"
	default:
		return false
	}
}

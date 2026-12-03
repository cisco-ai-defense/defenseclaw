// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import "strings"

// WindowsPowerShellReadsPositionalCommand reports a command that runs Windows
// PowerShell (powershell or powershell.exe) with its command text as a plain
// argument, with no -Command, -File or -EncodedCommand before it: Windows
// PowerShell takes that argument as -Command. The readers take a nested body
// only after -Command, -c or -EncodedCommand, so they do not read this one,
// and the gateway marks the call unmodeled. The call counts at the start of a
// statement or pipeline stage, behind the call operator, and behind cmd /c,
// /k or /r. pwsh is not one: its first plain argument is a script file;
// nor is a lone script path (powershell .\build.ps1), which runs as -File.
// The command is read in the PowerShell grammar and in the plain one.
func WindowsPowerShellReadsPositionalCommand(command string) bool {
	return windowsPositionalPowerShellCommand(command, 0)
}

func windowsPositionalPowerShellCommand(command string, depth int) bool {
	if depth > 3 {
		return false
	}
	for _, grammar := range []actionWindowsGrammar{0, actionWindowsPlainGrammar} {
		scan := actionWindowsScan(command, grammar|actionWindowsLiteralDollar)
		if !scan.ok {
			continue
		}
		start := 0
		for i := 0; i <= len(scan.words); i++ {
			if i < len(scan.words) && scan.words[i] != "|" && !windowsStatementSeparator(scan.words[i]) {
				continue
			}
			if i > start && windowsStagePositionalPowerShell(scan.words[start:i], depth) {
				return true
			}
			start = i + 1
		}
	}
	return false
}

// windowsStagePositionalPowerShell reports a stage that runs Windows
// PowerShell with a positional command (WindowsPowerShellReadsPositionalCommand),
// directly or behind cmd /c, /k or /r.
func windowsStagePositionalPowerShell(stage []string, depth int) bool {
	if stage[0] == "." {
		stage = stage[1:] // the dot-source call operator (. powershell ...)
		if len(stage) == 0 {
			return false
		}
	}
	switch programBase(strings.ReplaceAll(stage[0], `\`, "/")) {
	case "powershell":
		return windowsPowerShellPositionalCommand(stage[1:])
	case "cmd":
		for i, word := range stage[1:] {
			if lower := strings.ToLower(word); lower == "/c" || lower == "/k" || lower == "/r" {
				rest := stage[i+2:]
				if len(rest) == 1 {
					// cmd /c "powershell ..." passes the whole command as one word.
					return windowsPositionalPowerShellCommand(rest[0], depth+1)
				}
				return len(rest) > 0 && windowsStagePositionalPowerShell(rest, depth)
			}
		}
	}
	return false
}

// windowsPowerShellPositionalCommand reports the arguments of Windows
// PowerShell that give it its command as a plain argument: the first word
// that is not an option or an option value comes before any -Command, -File,
// -EncodedCommand or - (standard input), and is not a lone script path.
func windowsPowerShellPositionalCommand(args []string) bool {
	abbreviates := func(word, name string, least int) bool {
		return len(word) >= least && strings.HasPrefix(name, word)
	}
	for i := 0; i < len(args); i++ {
		word := strings.ToLower(args[i])
		if strings.HasPrefix(word, "/") {
			word = "-" + word[1:]
		}
		if word == "-" {
			return false // standard input (WindowsShellReadsPipedProgram)
		}
		if !strings.HasPrefix(word, "-") {
			// The command text (the default parameter is -Command), unless it
			// is a lone script path: powershell .\build.ps1 runs the script as
			// powershell -File .\build.ps1 does, and is judged so.
			return !windowsPowerShellScriptPath(args[i])
		}
		option := strings.TrimLeft(word, "-")
		switch {
		case abbreviates(option, "command", 1), abbreviates(option, "file", 1), abbreviates(option, "encodedcommand", 1),
			option == "ec", abbreviates(option, "commandwithargs", 4), option == "cwa":
			return false
		case abbreviates(option, "executionpolicy", 2), option == "ep", abbreviates(option, "workingdirectory", 2),
			option == "wd", abbreviates(option, "inputformat", 2), option == "if", abbreviates(option, "outputformat", 2),
			option == "of", option == "w", abbreviates(option, "windowstyle", 2), abbreviates(option, "configurationname", 2),
			abbreviates(option, "settingsfile", 2), abbreviates(option, "custompipename", 2), abbreviates(option, "version", 1):
			i++ // the option value
		}
	}
	return false
}

// windowsPowerShellScriptPath reports a word that is only the path of a
// PowerShell script: it ends in .ps1 and holds no blank, quote, variable or
// operator, so Windows PowerShell runs it as the script and nothing else.
func windowsPowerShellScriptPath(word string) bool {
	return strings.HasSuffix(strings.ToLower(word), ".ps1") &&
		!strings.ContainsAny(word, " \t\r\n;|&(){}$`'\"@,<>\u2018\u2019\u201c\u201d")
}

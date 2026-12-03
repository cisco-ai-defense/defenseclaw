// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import "strings"

// WindowsShellReadsPipedProgram reports a command in which a pipeline stage
// feeds a later stage that runs its standard input as its program: a POSIX
// shell with no script operand and no -c, pwsh or powershell reading
// -Command - (or given no command at all), cmd with no /c or /k, or
// Invoke-Expression with no argument. The command is read in the PowerShell
// grammar and in the plain one; a stage launched through env, busybox or wsl,
// or with a PowerShell call operator (& powershell ..., . powershell ...),
// counts too.
// The readers of a Windows host do not read such a program, which is the
// text an earlier stage prints, so the gateway marks the call unmodeled.
func WindowsShellReadsPipedProgram(command string) bool {
	for _, grammar := range []actionWindowsGrammar{0, actionWindowsPlainGrammar} {
		scan := actionWindowsScan(command, grammar|actionWindowsLiteralDollar)
		if scan.ok && windowsPipesProgramIntoShell(scan.words) {
			return true
		}
	}
	return false
}

func windowsPipesProgramIntoShell(words []string) bool {
	for i := 1; i < len(words); i++ {
		if words[i] != "|" || windowsStatementSeparator(words[i-1]) {
			continue
		}
		// Right after a pipe, & is the call operator (| & powershell -c -),
		// not a statement separator, and . is the dot-source call operator.
		start := i + 1
		if start < len(words) && (words[start] == "&" || words[start] == ".") {
			start++
		}
		end := start
		for end < len(words) && words[end] != "|" && !windowsStatementSeparator(words[end]) {
			end++
		}
		if windowsStageReadsStdinProgram(words[start:end]) {
			return true
		}
	}
	return false
}

func windowsStatementSeparator(word string) bool {
	switch word {
	case ";", "&", "&&", "||", "\n":
		return true
	}
	return false
}

// windowsStageReadsStdinProgram reports a pipeline stage whose program runs
// its standard input as a program (WindowsShellReadsPipedProgram).
func windowsStageReadsStdinProgram(stage []string) bool {
wrappers:
	for len(stage) > 0 {
		switch programBase(strings.ReplaceAll(stage[0], `\`, "/")) {
		case "busybox":
			stage = stage[1:] // busybox APPLET ARGS: the applet is the program
			continue
		case "wsl":
			rest, ok := windowsWSLProgram(stage[1:])
			if !ok {
				return false
			}
			if len(rest) == 0 {
				return true // wsl alone runs the default shell on its input
			}
			stage = rest
			continue
		}
		break wrappers
	}
	for len(stage) > 0 && programBase(strings.ReplaceAll(stage[0], `\`, "/")) == "env" {
		// env [-i] [NAME=VALUE]... PROGRAM: the program is the first other word.
		rest := stage[1:]
		for len(rest) > 0 && (rest[0] == "-i" || rest[0] == "--ignore-environment" || rest[0] == "--" ||
			strings.Contains(rest[0], "=") && !strings.HasPrefix(rest[0], "-")) {
			rest = rest[1:]
		}
		if len(rest) == len(stage)-1 && len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
			return false // an env option this reader does not follow
		}
		stage = rest
	}
	if len(stage) == 0 {
		return false
	}
	args := stage[1:]
	switch programBase(strings.ReplaceAll(stage[0], `\`, "/")) {
	case "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash":
		for _, word := range args {
			if !strings.HasPrefix(word, "-") && !strings.HasPrefix(word, "+") ||
				!strings.HasPrefix(word, "--") && strings.Contains(word[1:], "c") {
				return false // a script operand or -c: the program is not stdin
			}
		}
		return true
	case "pwsh", "powershell":
		return windowsPowerShellReadsStdinProgram(args)
	case "cmd":
		for _, word := range args {
			if lower := strings.ToLower(word); lower == "/c" || lower == "/k" || lower == "/r" {
				return false
			}
		}
		return true
	case "iex", "invoke-expression":
		return len(args) == 0
	}
	return false
}

// windowsWSLProgram is the command wsl runs from its arguments, after the
// options it reads (a distribution, a user, a folder, --exec), and whether
// this reader follows them all.
func windowsWSLProgram(args []string) ([]string, bool) {
	for len(args) > 0 {
		switch strings.ToLower(args[0]) {
		case "-d", "--distribution", "-u", "--user", "--cd", "--shell-type":
			if len(args) < 2 {
				return nil, false
			}
			args = args[2:]
		case "-e", "--exec", "--":
			return args[1:], true
		default:
			// A word that is an option this reader does not follow is the
			// program word here, and never a shell.
			return args, true
		}
	}
	return nil, true
}

// windowsPowerShellReadsStdinProgram reports the arguments of pwsh or
// powershell that make it run its standard input: -Command - (any accepted
// abbreviation), a lone -, or no command, file or encoded command at all.
func windowsPowerShellReadsStdinProgram(args []string) bool {
	abbreviates := func(word, name string, least int) bool {
		return len(word) >= least && strings.HasPrefix(name, word)
	}
	for i := 0; i < len(args); i++ {
		word := strings.ToLower(args[i])
		if strings.HasPrefix(word, "/") {
			word = "-" + word[1:]
		}
		if word == "-" {
			return true
		}
		if !strings.HasPrefix(word, "-") {
			return false // a command text (the default parameter is -Command)
		}
		option := strings.TrimLeft(word, "-")
		switch {
		case abbreviates(option, "command", 1):
			return i+1 < len(args) && args[i+1] == "-"
		case abbreviates(option, "file", 1), abbreviates(option, "encodedcommand", 1),
			option == "ec", abbreviates(option, "commandwithargs", 4), option == "cwa":
			return false
		case abbreviates(option, "executionpolicy", 2), option == "ep", abbreviates(option, "workingdirectory", 2),
			option == "wd", abbreviates(option, "inputformat", 2), option == "if", abbreviates(option, "outputformat", 2),
			option == "of", option == "w", abbreviates(option, "windowstyle", 2), abbreviates(option, "configurationname", 2),
			abbreviates(option, "settingsfile", 2), abbreviates(option, "custompipename", 2), abbreviates(option, "version", 1):
			i++ // the option's value
		}
	}
	return true
}
